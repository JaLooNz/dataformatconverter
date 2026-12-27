/*
 * Byte-level diff of two Uint8Arrays.
 * Browser: window.ByteDiff. Node: require('./diff.js').
 *
 *   const r = ByteDiff.diff(a, b, {
 *     mode: 'aligned',      // 'aligned' (Myers O(ND), default) or 'positional' (same offsets)
 *     maxD: 2000,           // edit-distance limit for the aligned mode
 *     maxWork: 200000000,   // limit on the aligned search's inner-loop steps
 *   });
 *   r.ops:   [{ kind: 'equal' | 'replace' | 'insert' | 'delete', aStart, aLen, bStart, bLen }]
 *            in order; together they cover all of A and all of B. 'replace' has aLen === bLen;
 *            'insert' has aLen 0, 'delete' has bLen 0.
 *   r.stats: { equal, changed, inserted, deleted, differences, firstDiff: { a, b } | null,
 *              moved, movedBlocks, diffOps }
 *            Bytes that belong to a move count only as moved: changed / inserted / deleted leave
 *            them out (a replaced byte whose A side moved counts as inserted, whose B side moved as
 *            deleted), and differences counts each move once plus each non-equal op that still has
 *            bytes of its own. diffOps is the number of non-equal ops (the rows of a difference list).
 *   r.moves: [{ aStart, bStart, len }] sorted by aStart: runs of at least MIN_MOVE (option
 *            minMove) bytes deleted from A (delete / replace ops) that appear unchanged among the
 *            bytes inserted in B (insert / replace ops), so the block was moved, not rewritten. A move
 *            may span up to 8 bytes that the alignment happened to match as equal inside it.
 *            Each byte is in at most one move; the ops are not changed. Option moves: false
 *            skips the search; r.movesSkipped is true when the changed data was too large to search.
 *   r.mode:  the mode used; r.fallback: why an aligned compare fell back to positional ('' if not);
 *   r.identical, r.aLength, r.bLength, r.editDistance (aligned mode, inserted + deleted bytes
 *   of the edit script, where a replace counts once on each side).
 *
 * The aligned mode trims the common prefix and suffix, then runs Myers' greedy O((N+M)·D)
 * algorithm on the rest, keeping only the band of each V array (O(D²) integers in total).
 * When D exceeds maxD or the work exceeds maxWork it gives up and compares positionally,
 * so time and memory stay bounded for large, very different inputs. No O(N·M) tables.
 *
 * diffSequence(a, b, { maxD, maxWork }) runs the same aligned diff on any indexable sequence
 * (Int32Array of interned line ids, strings, ...) and is used by lib/textdiff.js; pickMoves is
 * the greedy longest-first move matcher shared with it.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.ByteDiff = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const DEFAULT_MAX_D = 2000;
  const DEFAULT_MAX_WORK = 200000000;

  function asBytes(x) {
    if (x instanceof Uint8Array) return x;
    if (x instanceof ArrayBuffer) return new Uint8Array(x);
    if (ArrayBuffer.isView(x)) return new Uint8Array(x.buffer, x.byteOffset, x.byteLength);
    return new Uint8Array(x || 0);
  }

  // Appends an op, merging with the previous one when it has the same kind.
  function push(ops, kind, aStart, aLen, bStart, bLen) {
    if (aLen === 0 && bLen === 0) return;
    const last = ops[ops.length - 1];
    if (last && last.kind === kind && last.aStart + last.aLen === aStart && last.bStart + last.bLen === bStart) {
      last.aLen += aLen;
      last.bLen += bLen;
      return;
    }
    ops.push({ kind, aStart, aLen, bStart, bLen });
  }

  // A run of dc deleted A bytes and ic inserted B bytes with no equal bytes in between.
  function pushChange(ops, aStart, dc, bStart, ic) {
    const r = Math.min(dc, ic);
    push(ops, 'replace', aStart, r, bStart, r);
    if (dc > r) push(ops, 'delete', aStart + r, dc - r, bStart + r, 0);
    if (ic > r) push(ops, 'insert', aStart + r, 0, bStart + r, ic - r);
  }

  function positionalOps(a, b) {
    const ops = [];
    const n = Math.min(a.length, b.length);
    let i = 0;
    while (i < n) {
      const same = a[i] === b[i];
      let j = i + 1;
      while (j < n && (a[j] === b[j]) === same) j++;
      push(ops, same ? 'equal' : 'replace', i, j - i, i, j - i);
      i = j;
    }
    if (a.length > n) push(ops, 'delete', n, a.length - n, n, 0);
    if (b.length > n) push(ops, 'insert', n, 0, n, b.length - n);
    return ops;
  }

  // Myers' greedy forward search on a[aS..aE) vs b[bS..bE). Returns ops (absolute offsets) or null.
  function myers(a, aS, aE, b, bS, bE, maxD, maxWork) {
    const N = aE - aS;
    const M = bE - bS;
    const out = [];
    if (N === 0 && M === 0) return { ops: out, d: 0 };
    if (N === 0) { push(out, 'insert', aS, 0, bS, M); return { ops: out, d: M }; }
    if (M === 0) { push(out, 'delete', aS, N, bS, 0); return { ops: out, d: N }; }
    const MAX = Math.min(N + M, maxD);
    const off = MAX + 1;
    const V = new Int32Array(2 * MAX + 3);
    const trace = []; // trace[d] = V[-d..d] after step d
    let work = 0;
    let D = -1;
    outer:
    for (let d = 0; d <= MAX; d++) {
      for (let k = -d; k <= d; k += 2) {
        let x;
        if (k === -d || (k !== d && V[off + k - 1] < V[off + k + 1])) x = V[off + k + 1];
        else x = V[off + k - 1] + 1;
        let y = x - k;
        const x0 = x;
        while (x < N && y < M && a[aS + x] === b[bS + y]) { x++; y++; }
        work += 1 + (x - x0);
        V[off + k] = x;
        if (x >= N && y >= M) {
          trace.push(V.slice(off - d, off + d + 1));
          D = d;
          break outer;
        }
      }
      trace.push(V.slice(off - d, off + d + 1));
      if (work > maxWork) return null;
    }
    if (D < 0) return null;

    // Backtrack into reversed edit steps: ['E', len] | ['D'] | ['I'] with the position before the step.
    const steps = []; // [type, x, y, len]: type 0 equal run starting at (x,y) of len; 1 delete a[x]; 2 insert b[y]
    let x = N;
    let y = M;
    for (let d = D; d > 0; d--) {
      const prev = trace[d - 1];
      const get = (kk) => prev[kk + d - 1];
      const k = x - y;
      let prevK;
      if (k === -d || (k !== d && get(k - 1) < get(k + 1))) prevK = k + 1;
      else prevK = k - 1;
      const px = get(prevK);
      const py = px - prevK;
      const mx = prevK === k + 1 ? px : px + 1; // point after the single edit
      const my = mx - k;
      if (x > mx) steps.push([0, mx, my, x - mx]);
      if (prevK === k + 1) steps.push([2, px, py, 1]);
      else steps.push([1, px, py, 1]);
      x = px;
      y = py;
    }
    if (x > 0) steps.push([0, 0, 0, x]);
    steps.reverse();

    let dc = 0;
    let ic = 0;
    let gA = 0;
    let gB = 0;
    for (const s of steps) {
      if (s[0] === 0) {
        if (dc || ic) { pushChange(out, aS + gA, dc, bS + gB, ic); dc = ic = 0; }
        push(out, 'equal', aS + s[1], s[3], bS + s[2], s[3]);
      } else {
        if (!dc && !ic) { gA = s[1]; gB = s[2]; }
        if (s[0] === 1) dc++; else ic++;
      }
    }
    if (dc || ic) pushChange(out, aS + gA, dc, bS + gB, ic);
    return { ops: out, d: D };
  }

  function stats(ops) {
    const s = { equal: 0, changed: 0, inserted: 0, deleted: 0, differences: 0, firstDiff: null };
    for (const o of ops) {
      if (o.kind === 'equal') { s.equal += o.aLen; continue; }
      s.differences++;
      if (!s.firstDiff) s.firstDiff = { a: o.aStart, b: o.bStart };
      if (o.kind === 'replace') s.changed += o.aLen;
      else if (o.kind === 'insert') s.inserted += o.bLen;
      else s.deleted += o.aLen;
    }
    return s;
  }

  // Recount changed / inserted / deleted / differences without the bytes of the moves (see r.stats).
  function excludeMoved(st, ops, moves) {
    const mA = moves.map((m) => [m.aStart, m.aStart + m.len]); // moves are sorted by aStart
    const mB = moves.map((m) => [m.bStart, m.bStart + m.len]).sort((x, y) => x[0] - y[0]);
    let ia = 0, ib = 0; // ops ascend on both sides, so each side's cursor only moves forward
    const inA = (p) => { while (ia < mA.length && mA[ia][1] <= p) ia++; return ia < mA.length && mA[ia][0] <= p; };
    const inB = (p) => { while (ib < mB.length && mB[ib][1] <= p) ib++; return ib < mB.length && mB[ib][0] <= p; };
    // bytes of [start, end) covered by the intervals in list (sorted, not overlapping)
    function coveredBy(list, start, end) {
      let n = 0;
      let lo = 0, hi = list.length;
      while (lo < hi) { const mid = (lo + hi) >> 1; if (list[mid][1] <= start) lo = mid + 1; else hi = mid; }
      for (let k = lo; k < list.length && list[k][0] < end; k++) n += Math.min(end, list[k][1]) - Math.max(start, list[k][0]);
      return n;
    }
    let changed = 0, inserted = 0, deleted = 0, differences = moves.length;
    for (const o of ops) {
      let own = 0;
      if (o.kind === 'delete') { own = o.aLen - coveredBy(mA, o.aStart, o.aStart + o.aLen); deleted += own; }
      else if (o.kind === 'insert') { own = o.bLen - coveredBy(mB, o.bStart, o.bStart + o.bLen); inserted += own; }
      else if (o.kind === 'replace') {
        if (!coveredBy(mA, o.aStart, o.aStart + o.aLen) && !coveredBy(mB, o.bStart, o.bStart + o.bLen)) { own = o.aLen; changed += own; }
        else {
          for (let i = 0; i < o.aLen; i++) {
            const a = inA(o.aStart + i), b = inB(o.bStart + i);
            if (!a && !b) changed++; else if (a && !b) inserted++; else if (b && !a) deleted++; else continue;
            own++;
          }
        }
      }
      if (own) differences++;
    }
    Object.assign(st, { changed, inserted, deleted, differences });
  }

  // Aligned diff of two indexable sequences (Uint8Array, Int32Array of interned ids, strings...):
  // common prefix / suffix trimmed, Myers on the rest. Returns { ops, editDistance } or, past the
  // limits, positional ops with fallback: true.
  function diffSequence(a, b, options) {
    const opts = options || {};
    const maxD = opts.maxD > 0 ? opts.maxD | 0 : DEFAULT_MAX_D;
    const maxWork = opts.maxWork > 0 ? opts.maxWork : DEFAULT_MAX_WORK;
    const n = Math.min(a.length, b.length);
    let p = 0;
    while (p < n && a[p] === b[p]) p++;
    let s = 0;
    while (s < n - p && a[a.length - 1 - s] === b[b.length - 1 - s]) s++;
    const mid = myers(a, p, a.length - s, b, p, b.length - s, maxD, maxWork);
    if (!mid) return { ops: positionalOps(a, b), editDistance: null, fallback: true };
    const ops = [];
    push(ops, 'equal', 0, p, 0, p);
    for (const o of mid.ops) push(ops, o.kind, o.aStart, o.aLen, o.bStart, o.bLen);
    push(ops, 'equal', a.length - s, s, b.length - s, s);
    return { ops, editDistance: mid.d, fallback: false };
  }

  // ---------- moved blocks ----------
  // Greedy, longest first: cands [{ a, b, len }] (runs of equal items, A side deleted, B side
  // inserted). A candidate that overlaps an accepted move is cut into its unused pieces, which go
  // back into the queue. accept(a, b, len) decides whether a run is worth reporting. Each item
  // of A and of B ends up in at most one move. Returns moves sorted by aStart.
  function pickMoves(cands, nA, nB, accept) {
    const heap = cands.slice();
    const less = (x, y) => x.len < y.len || (x.len === y.len && x.a > y.a);
    const up = (i) => {
      while (i > 0) {
        const pa = (i - 1) >> 1;
        if (!less(heap[pa], heap[i])) break;
        const t = heap[pa]; heap[pa] = heap[i]; heap[i] = t; i = pa;
      }
    };
    const down = (i) => {
      for (;;) {
        const l = 2 * i + 1;
        const r = l + 1;
        let m = i;
        if (l < heap.length && less(heap[m], heap[l])) m = l;
        if (r < heap.length && less(heap[m], heap[r])) m = r;
        if (m === i) return;
        const t = heap[m]; heap[m] = heap[i]; heap[i] = t; i = m;
      }
    };
    for (let i = (heap.length >> 1) - 1; i >= 0; i--) down(i);
    const usedA = new Uint8Array(nA);
    const usedB = new Uint8Array(nB);
    const moves = [];
    while (heap.length) {
      const c = heap[0];
      const last = heap.pop();
      if (heap.length) { heap[0] = last; down(0); }
      let free = true;
      for (let k = 0; k < c.len; k++) if (usedA[c.a + k] || usedB[c.b + k]) { free = false; break; }
      if (free) {
        if (!accept(c.a, c.b, c.len)) continue;
        usedA.fill(1, c.a, c.a + c.len);
        usedB.fill(1, c.b, c.b + c.len);
        moves.push({ aStart: c.a, bStart: c.b, len: c.len });
        continue;
      }
      let k = 0;
      while (k < c.len) {
        while (k < c.len && (usedA[c.a + k] || usedB[c.b + k])) k++;
        const k0 = k;
        while (k < c.len && !usedA[c.a + k] && !usedB[c.b + k]) k++;
        if (k > k0) { heap.push({ a: c.a + k0, b: c.b + k0, len: k - k0 }); up(heap.length - 1); }
      }
    }
    moves.sort((x, y) => x.aStart - y.aStart);
    return moves;
  }

  // Maximal runs of the non-equal ops on one side: [[start, end), ...]. Runs separated by at most
  // gap equal items are joined (Myers often aligns a few coincidentally equal bytes inside a block
  // that really moved, which would otherwise cut it into pieces shorter than the minimum).
  function changedRanges(ops, side, gap) {
    const g = gap > 0 ? gap : 0;
    const out = [];
    for (const o of ops) {
      if (o.kind === 'equal') continue;
      const st = side === 'a' ? o.aStart : o.bStart;
      const len = side === 'a' ? o.aLen : o.bLen;
      if (!len) continue;
      const last = out[out.length - 1];
      if (last && st - last[1] <= g) last[1] = st + len;
      else out.push([st, st + len]);
    }
    return out;
  }

  const MIN_MOVE = 8;
  const MOVE_GAP = 8; // equal bytes inside a changed region that a move may span
  const MOVE_MAX_INDEX = 8 << 20; // inserted bytes indexed at most
  const MOVE_MAX_SCAN = 16 << 20; // deleted bytes scanned at most
  const MOVE_MAX_WORK = 40000000;
  const MOVE_MAX_LIST = 32; // 4-byte keys seen more often than this in B are not used as anchors

  // Byte runs deleted from A (delete / replace ops) that reappear as inserted bytes in B
  // (insert / replace ops), at least minMove bytes long. B is indexed by 4-byte keys at every
  // 4th offset of each inserted range, so any common run of 7 or more bytes is found; each hit
  // is extended both ways and marked per diagonal so a run is reported once.
  // Returns { moves: [{ aStart, bStart, len }], skipped }.
  function findMoves(aIn, bIn, ops, options) {
    const opts = options || {};
    const a = asBytes(aIn);
    const b = asBytes(bIn);
    const minLen = Math.max(4, opts.minMove > 0 ? opts.minMove | 0 : MIN_MOVE);
    const del = changedRanges(ops, 'a', MOVE_GAP).filter((r) => r[1] - r[0] >= minLen);
    const ins = changedRanges(ops, 'b', MOVE_GAP).filter((r) => r[1] - r[0] >= minLen);
    if (!del.length || !ins.length) return { moves: [], skipped: false };
    let insBytes = 0;
    let delBytes = 0;
    for (const r of ins) insBytes += r[1] - r[0];
    for (const r of del) delBytes += r[1] - r[0];
    if (insBytes > MOVE_MAX_INDEX || delBytes > MOVE_MAX_SCAN) return { moves: [], skipped: true };
    const key = (u, i) => ((u[i] << 24) | (u[i + 1] << 16) | (u[i + 2] << 8) | u[i + 3]) >>> 0;
    const index = new Map();
    for (let ri = 0; ri < ins.length; ri++) {
      const [s, e] = ins[ri];
      for (let j = s; j + 4 <= e; j += 4) {
        const k = key(b, j);
        let l = index.get(k);
        if (l === undefined) { l = []; index.set(k, l); }
        if (l === null) continue;
        if (l.length >= MOVE_MAX_LIST) { index.set(k, null); continue; }
        l.push(j);
      }
    }
    const rangeOf = (j) => {
      let lo = 0;
      let hi = ins.length - 1;
      while (lo < hi) {
        const m = (lo + hi + 1) >> 1;
        if (ins[m][0] <= j) lo = m; else hi = m - 1;
      }
      return ins[lo];
    };
    const lastEnd = new Map(); // diagonal (i - j) -> end in A of the last run found on it
    const cands = [];
    let work = 0;
    let skipped = false;
    scan:
    for (const [as, ae] of del) {
      for (let i = as; i + 4 <= ae; i++) {
        const l = index.get(key(a, i));
        if (!l) continue;
        for (const j of l) {
          const dg = i - j;
          const le = lastEnd.get(dg);
          if (le !== undefined && le > i) continue;
          const [bs, be] = rangeOf(j);
          let s = 0;
          while (i - s > as && j - s > bs && a[i - s - 1] === b[j - s - 1]) s++;
          let e = 0;
          while (i + e < ae && j + e < be && a[i + e] === b[j + e]) e++;
          lastEnd.set(dg, i + e);
          work += s + e + 1;
          if (s + e >= minLen) cands.push({ a: i - s, b: j - s, len: s + e });
          if (work > MOVE_MAX_WORK) { skipped = true; break scan; }
        }
      }
    }
    const moves = pickMoves(cands, a.length, b.length, (x, y, len) => len >= minLen);
    return { moves, skipped };
  }

  function diff(aIn, bIn, options) {
    const opts = options || {};
    const a = asBytes(aIn);
    const b = asBytes(bIn);
    const t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
    const maxD = opts.maxD > 0 ? opts.maxD | 0 : DEFAULT_MAX_D;
    let mode = opts.mode === 'positional' ? 'positional' : 'aligned';
    let fallback = '';
    let ops = null;
    let editDistance = null;

    if (mode === 'aligned') {
      const r = diffSequence(a, b, opts);
      if (!r.fallback) {
        ops = r.ops;
        editDistance = r.editDistance;
      } else {
        mode = 'positional';
        fallback = 'The inputs differ too much to align within the limit (' + maxD +
          ' inserted / deleted bytes); they were compared byte by byte at the same offsets instead.';
      }
    }
    if (!ops) ops = positionalOps(a, b);
    const st = stats(ops);
    let moves = [];
    let movesSkipped = false;
    if (opts.moves !== false && st.differences) {
      const m = findMoves(a, b, ops, opts);
      moves = m.moves;
      movesSkipped = m.skipped;
    }
    st.diffOps = st.differences;
    st.moved = 0;
    for (const m of moves) st.moved += m.len;
    st.movedBlocks = moves.length;
    if (moves.length) excludeMoved(st, ops, moves);
    const t1 = typeof performance !== 'undefined' ? performance.now() : Date.now();
    return {
      ops, stats: st, mode, fallback, editDistance, moves, movesSkipped,
      identical: st.differences === 0,
      aLength: a.length, bLength: b.length,
      timeMs: t1 - t0,
    };
  }

  // Rebuilds B from A and the ops (B supplies replaced / inserted bytes); used by tests and as a check.
  function apply(aIn, bIn, ops) {
    const a = asBytes(aIn);
    const b = asBytes(bIn);
    let len = 0;
    for (const o of ops) len += o.bLen;
    const out = new Uint8Array(len);
    let pos = 0;
    let ai = 0;
    for (const o of ops) {
      if (o.aStart !== ai) throw new Error('ops are not contiguous in A at ' + ai);
      if (o.bStart !== pos) throw new Error('ops are not contiguous in B at ' + pos);
      if (o.kind === 'equal') {
        if (o.aLen !== o.bLen) throw new Error('equal op with different lengths');
        out.set(a.subarray(o.aStart, o.aStart + o.aLen), pos);
      } else if (o.kind === 'replace' || o.kind === 'insert') {
        out.set(b.subarray(o.bStart, o.bStart + o.bLen), pos);
      }
      pos += o.bLen;
      ai += o.aLen;
    }
    if (ai !== a.length) throw new Error('ops do not cover A');
    return out;
  }

  return { diff, apply, diffSequence, findMoves, pickMoves, MIN_MOVE, DEFAULT_MAX_D, DEFAULT_MAX_WORK };
});
