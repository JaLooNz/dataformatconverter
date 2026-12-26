/*
 * Line-based text diff with moved-block detection, word-level highlights and unified output.
 * Browser: window.TextDiff (needs window.ByteDiff from lib/diff.js). Node: require('./textdiff.js').
 *
 *   const r = TextDiff.diff(aText, bText, {
 *     ignoreWhitespace: 'none',  // 'none' | 'trailing' | 'all'
 *     ignoreCase: false,
 *     ignoreEol: true,           // CRLF / LF / CR line endings (and a missing last newline) compare equal
 *     moves: true,               // detect moved blocks
 *   });
 *   r.a / r.b: { lines: [text without line ending], eols: ['\n' | '\r\n' | '\r' | ''] , eol: 'LF' | 'CRLF' | 'CR' | 'mixed' | 'none' }
 *   r.ops:   line ops as in ByteDiff ({ kind, aStart, aLen, bStart, bLen }), on the normalised lines.
 *   r.moves: [{ aStart, bStart, len }] blocks of deleted A lines that reappear as inserted B lines.
 *   r.aMove / r.bMove: Int32Array, index into r.moves for each line, -1 if not moved.
 *   r.rows:  aligned rows for a side-by-side view: { a, b, ka, kb } with a / b the line index or -1
 *            (gap) and ka / kb 'eq' | 'chg' | 'del' (A only) | 'ins' (B only) | 'mov' | ''.
 *            Changed line pairs share a row; moved lines get their own row with a gap opposite.
 *   r.blocks: differences for navigation: { r0, r1 (rows, end exclusive), kind, move }.
 *   r.stats: { added, removed, changed, moved, movedBlocks, differences, identical }
 *
 *   TextDiff.inline(aLine, bLine, opts) -> { a: [[start, end]], b: [[start, end]] } changed parts
 *       (word-level: runs of letters / digits, runs of white space, single other characters).
 *   TextDiff.unified(r, { context: 3, nameA, nameB }) -> standard unified diff ('' if identical).
 *   TextDiff.decode(bytes) -> { text, encoding, bom, valid } (UTF-8, or UTF-16 LE / BE with a BOM).
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory(require('./diff.js'));
  else root.TextDiff = factory(root.ByteDiff);
})(typeof self !== 'undefined' ? self : this, function (ByteDiff) {
  'use strict';

  const LINE_MAX_D = 5000;
  const MOVE_MIN_LINES = 2;
  const MOVE_MIN_CHARS_MULTI = 6; // non-blank characters a block of MOVE_MIN_LINES+ lines needs
  const MOVE_MIN_CHARS = 20; // ... or a single line
  const MOVE_MAX_LIST = 64;
  const MOVE_MAX_WORK = 20000000;
  const INLINE_MAX = 20000; // longer lines are highlighted as a whole

  // ---------- decoding ----------
  function decode(bytes) {
    const u = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
    let enc = 'utf-8';
    let bom = 0;
    if (u.length >= 3 && u[0] === 0xef && u[1] === 0xbb && u[2] === 0xbf) bom = 3;
    else if (u.length >= 2 && u[0] === 0xff && u[1] === 0xfe) { enc = 'utf-16le'; bom = 2; }
    else if (u.length >= 2 && u[0] === 0xfe && u[1] === 0xff) { enc = 'utf-16be'; bom = 2; }
    const body = u.subarray(bom);
    const name = enc === 'utf-8' ? 'UTF-8' : enc === 'utf-16le' ? 'UTF-16LE' : 'UTF-16BE';
    try {
      return { text: new TextDecoder(enc, { fatal: true, ignoreBOM: true }).decode(body), encoding: name, bom: bom > 0, valid: true };
    } catch (e) {
      return { text: new TextDecoder(enc, { fatal: false, ignoreBOM: true }).decode(body), encoding: name, bom: bom > 0, valid: false };
    }
  }

  // ---------- lines ----------
  function splitLines(text) {
    const s = String(text == null ? '' : text);
    const lines = [];
    const eols = [];
    const re = /\r\n|\n|\r/g;
    let pos = 0;
    let m;
    while ((m = re.exec(s))) {
      lines.push(s.slice(pos, m.index));
      eols.push(m[0]);
      pos = m.index + m[0].length;
    }
    if (pos < s.length) { lines.push(s.slice(pos)); eols.push(''); }
    return { lines, eols };
  }
  function eolStyle(eols) {
    let lf = 0;
    let crlf = 0;
    let cr = 0;
    for (const e of eols) { if (e === '\n') lf++; else if (e === '\r\n') crlf++; else if (e === '\r') cr++; }
    const kinds = (lf ? 1 : 0) + (crlf ? 1 : 0) + (cr ? 1 : 0);
    if (!kinds) return 'none';
    if (kinds > 1) return 'mixed';
    return lf ? 'LF' : crlf ? 'CRLF' : 'CR';
  }

  function normOpts(o) {
    const opts = o || {};
    return {
      ws: opts.ignoreWhitespace === 'all' || opts.ignoreWhitespace === 'trailing' ? opts.ignoreWhitespace : 'none',
      icase: !!opts.ignoreCase,
      ieol: opts.ignoreEol !== false,
      moves: opts.moves !== false,
      maxD: opts.maxD > 0 ? opts.maxD | 0 : LINE_MAX_D,
    };
  }
  function lineKey(line, eol, o) {
    let s = line;
    if (o.ws === 'trailing') s = s.replace(/\s+$/u, '');
    else if (o.ws === 'all') s = s.replace(/\s+/gu, '');
    if (o.icase) s = s.toLowerCase();
    if (!o.ieol) s += '\u0000' + eol;
    return s;
  }
  function nonBlank(line) {
    let n = 0;
    for (let i = 0; i < line.length; i++) {
      const c = line.charCodeAt(i);
      if (c !== 32 && c !== 9 && c !== 10 && c !== 13 && c !== 12 && c !== 11 && c !== 0xa0) n++;
    }
    return n;
  }

  // ---------- moved blocks ----------
  function findMoves(idsA, idsB, aDel, bIns, chars) {
    const nA = idsA.length;
    const nB = idsB.length;
    const pos = new Map();
    for (let j = 0; j < nB; j++) {
      if (!bIns[j]) continue;
      let l = pos.get(idsB[j]);
      if (!l) { l = []; pos.set(idsB[j], l); }
      l.push(j);
    }
    const match = (i, j) => i >= 0 && j >= 0 && i < nA && j < nB && aDel[i] === 1 && bIns[j] === 1 && idsA[i] === idsB[j];
    const rare = (id) => { const l = pos.get(id); return !!l && l.length <= MOVE_MAX_LIST; };
    const cands = [];
    let work = 0;
    scan:
    for (let i = 0; i < nA; i++) {
      if (!aDel[i]) continue;
      const l = pos.get(idsA[i]);
      if (!l || l.length > MOVE_MAX_LIST) continue;
      for (const j of l) {
        // The first rare line of a run reports it; later ones skip.
        let s = 1;
        let skip = false;
        while (match(i - s, j - s)) { if (rare(idsA[i - s])) { skip = true; break; } s++; }
        work += s;
        if (skip) continue;
        let e = 1;
        while (match(i + e, j + e)) e++;
        work += e;
        cands.push({ a: i - s + 1, b: j - s + 1, len: s - 1 + e });
        if (work > MOVE_MAX_WORK) break scan;
      }
    }
    const pre = new Float64Array(nA + 1);
    for (let i = 0; i < nA; i++) pre[i + 1] = pre[i] + chars[i];
    return ByteDiff.pickMoves(cands, nA, nB, (a, b, len) => {
      const c = pre[a + len] - pre[a];
      return (len >= MOVE_MIN_LINES && c >= MOVE_MIN_CHARS_MULTI) || c >= MOVE_MIN_CHARS;
    });
  }

  // ---------- diff ----------
  function diff(aText, bText, options) {
    const o = normOpts(options);
    const t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
    const A = splitLines(aText);
    const B = splitLines(bText);
    A.eol = eolStyle(A.eols);
    B.eol = eolStyle(B.eols);
    const nA = A.lines.length;
    const nB = B.lines.length;
    const intern = new Map();
    const idOf = (k) => { let v = intern.get(k); if (v === undefined) { v = intern.size; intern.set(k, v); } return v; };
    const idsA = new Int32Array(nA);
    const idsB = new Int32Array(nB);
    for (let i = 0; i < nA; i++) idsA[i] = idOf(lineKey(A.lines[i], A.eols[i], o));
    for (let j = 0; j < nB; j++) idsB[j] = idOf(lineKey(B.lines[j], B.eols[j], o));
    const seq = ByteDiff.diffSequence(idsA, idsB, { maxD: o.maxD });
    const ops = seq.ops;

    const aDel = new Uint8Array(nA);
    const bIns = new Uint8Array(nB);
    for (const op of ops) {
      if (op.kind === 'equal') continue;
      aDel.fill(1, op.aStart, op.aStart + op.aLen);
      bIns.fill(1, op.bStart, op.bStart + op.bLen);
    }
    let moves = [];
    if (o.moves) {
      const chars = new Int32Array(nA);
      for (let i = 0; i < nA; i++) if (aDel[i]) chars[i] = nonBlank(o.ws === 'none' ? A.lines[i] : lineKey(A.lines[i], '', o));
      moves = findMoves(idsA, idsB, aDel, bIns, chars);
    }
    const aMove = new Int32Array(nA).fill(-1);
    const bMove = new Int32Array(nB).fill(-1);
    moves.forEach((m, k) => { aMove.fill(k, m.aStart, m.aStart + m.len); bMove.fill(k, m.bStart, m.bStart + m.len); });

    // Rows.
    const rows = [];
    const st = { added: 0, removed: 0, changed: 0, moved: 0, movedBlocks: moves.length, differences: 0, identical: false };
    for (const m of moves) st.moved += m.len;
    for (let oi = 0; oi < ops.length; oi++) {
      const op = ops[oi];
      if (op.kind === 'equal') {
        for (let k = 0; k < op.aLen; k++) rows.push({ a: op.aStart + k, b: op.bStart + k, ka: 'eq', kb: 'eq' });
        continue;
      }
      // adjacent non-equal ops (a replace followed by a delete / insert) form one change
      let ie = op.aStart + op.aLen;
      let je = op.bStart + op.bLen;
      while (oi + 1 < ops.length && ops[oi + 1].kind !== 'equal') { oi++; ie = ops[oi].aStart + ops[oi].aLen; je = ops[oi].bStart + ops[oi].bLen; }
      let i = op.aStart;
      let j = op.bStart;
      while (i < ie && j < je) {
        if (aMove[i] >= 0) { rows.push({ a: i++, b: -1, ka: 'mov', kb: '' }); continue; }
        if (bMove[j] >= 0) { rows.push({ a: -1, b: j++, ka: '', kb: 'mov' }); continue; }
        rows.push({ a: i++, b: j++, ka: 'chg', kb: 'chg' });
        st.changed++;
      }
      for (; i < ie; i++) {
        if (aMove[i] >= 0) rows.push({ a: i, b: -1, ka: 'mov', kb: '' });
        else { rows.push({ a: i, b: -1, ka: 'del', kb: '' }); st.removed++; }
      }
      for (; j < je; j++) {
        if (bMove[j] >= 0) rows.push({ a: -1, b: j, ka: '', kb: 'mov' });
        else { rows.push({ a: -1, b: j, ka: '', kb: 'ins' }); st.added++; }
      }
    }
    // Differences: runs of non-equal rows, split where the moved block changes.
    const blocks = [];
    const moveOf = (r) => (r.ka === 'mov' ? aMove[r.a] : r.kb === 'mov' ? bMove[r.b] : -1);
    for (let r = 0; r < rows.length;) {
      if (rows[r].ka === 'eq') { r++; continue; }
      const mv = moveOf(rows[r]);
      let e = r + 1;
      while (e < rows.length && rows[e].ka !== 'eq' && moveOf(rows[e]) === mv) e++;
      let kind;
      if (mv >= 0) kind = rows[r].ka === 'mov' ? 'moved-out' : 'moved-in';
      else {
        let c = 0, d = 0, n = 0;
        for (let k = r; k < e; k++) { const x = rows[k]; if (x.ka === 'chg') c++; else if (x.ka === 'del') d++; else n++; }
        kind = c && !d && !n ? 'changed' : d && !c && !n ? 'removed' : n && !c && !d ? 'added' : 'mixed';
      }
      blocks.push({ r0: r, r1: e, kind, move: mv });
      r = e;
    }
    st.differences = blocks.length;
    st.identical = blocks.length === 0;
    const t1 = typeof performance !== 'undefined' ? performance.now() : Date.now();
    return {
      a: A, b: B, ops, moves, aMove, bMove, rows, blocks, stats: st,
      fallback: seq.fallback, options: o, timeMs: t1 - t0,
    };
  }

  // ---------- word-level highlights ----------
  const TOKEN = /\s+|[\p{L}\p{N}_]+|[\s\S]/gu;
  function tokens(line, o) {
    const out = [];
    TOKEN.lastIndex = 0;
    let m;
    while ((m = TOKEN.exec(line))) out.push([m.index, m.index + m[0].length, m[0]]);
    if (o.ws === 'trailing') while (out.length && /^\s+$/u.test(out[out.length - 1][2])) out.pop();
    if (o.ws === 'all') return out.filter((t) => !/^\s+$/u.test(t[2]));
    return out;
  }
  function inline(aLine, bLine, options) {
    const o = normOpts(options);
    if (aLine.length > INLINE_MAX || bLine.length > INLINE_MAX) {
      return { a: aLine.length ? [[0, aLine.length]] : [], b: bLine.length ? [[0, bLine.length]] : [] };
    }
    const ta = tokens(aLine, o);
    const tb = tokens(bLine, o);
    const intern = new Map();
    const idOf = (t) => {
      let k = t[2];
      if (o.icase) k = k.toLowerCase();
      if (o.ws === 'none' && /^\s+$/u.test(k)) k = ' ' + k; // whitespace runs compare exactly
      let v = intern.get(k);
      if (v === undefined) { v = intern.size; intern.set(k, v); }
      return v;
    };
    const ia = Int32Array.from(ta, idOf);
    const ib = Int32Array.from(tb, idOf);
    const seq = ByteDiff.diffSequence(ia, ib, { maxD: 2000 });
    const ra = [];
    const rb = [];
    const add = (list, toks, s, e, text) => {
      if (s >= e) return;
      const cs = toks[s][0];
      const ce = toks[e - 1][1];
      const last = list[list.length - 1];
      // join two highlighted parts separated only by white space
      if (last && /^\s*$/u.test(text.slice(last[1], cs))) last[1] = ce;
      else list.push([cs, ce]);
    };
    for (const op of seq.ops) {
      if (op.kind === 'equal') continue;
      add(ra, ta, op.aStart, op.aStart + op.aLen, aLine);
      add(rb, tb, op.bStart, op.bStart + op.bLen, bLine);
    }
    return { a: ra, b: rb };
  }

  // ---------- unified diff ----------
  function unified(r, options) {
    const opts = options || {};
    const C = opts.context >= 0 ? opts.context | 0 : 3;
    const A = r.a;
    const B = r.b;
    const changes = [];
    for (const op of r.ops) {
      if (op.kind === 'equal') continue;
      const last = changes[changes.length - 1];
      if (last && last.a1 === op.aStart && last.b1 === op.bStart) { last.a1 += op.aLen; last.b1 += op.bLen; }
      else changes.push({ a0: op.aStart, a1: op.aStart + op.aLen, b0: op.bStart, b1: op.bStart + op.bLen });
    }
    if (!changes.length) return '';
    const groups = [];
    for (const c of changes) {
      const g = groups[groups.length - 1];
      if (g && c.a0 - g[g.length - 1].a1 <= 2 * C) g.push(c);
      else groups.push([c]);
    }
    const out = ['--- ' + (opts.nameA || 'A'), '+++ ' + (opts.nameB || 'B')];
    const nA = A.lines.length;
    const nB = B.lines.length;
    const text = (S, i) => S.lines[i] + (S.eols[i] === '\r\n' ? '\r' : '');
    const line = (sign, S, i, n) => {
      out.push(sign + text(S, i));
      if (i === n - 1 && S.eols[i] === '') out.push('\\ No newline at end of file');
    };
    const range = (s, l) => (l === 0 ? s : s + 1) + (l === 1 ? '' : ',' + l);
    for (const g of groups) {
      const first = g[0];
      const last = g[g.length - 1];
      const ha0 = Math.max(0, first.a0 - C);
      const ha1 = Math.min(nA, last.a1 + C);
      const hb0 = first.b0 - (first.a0 - ha0);
      const hb1 = Math.min(nB, last.b1 + (ha1 - last.a1));
      out.push('@@ -' + range(ha0, ha1 - ha0) + ' +' + range(hb0, hb1 - hb0) + ' @@');
      let a = ha0;
      for (const c of g) {
        for (; a < c.a0; a++) line(' ', A, a, nA);
        for (let i = c.a0; i < c.a1; i++) line('-', A, i, nA);
        for (let j = c.b0; j < c.b1; j++) line('+', B, j, nB);
        a = c.a1;
      }
      for (; a < ha1; a++) line(' ', A, a, nA);
    }
    return out.join('\n') + '\n';
  }

  return {
    diff, inline, unified, decode, splitLines, eolStyle,
    MOVE_MIN_LINES, MOVE_MIN_CHARS,
  };
});
