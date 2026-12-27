/*
 * Compare tab: side-by-side byte diff of two inputs (lib/diff.js, window.ByteDiff).
 *
 * Inputs A and B: text box (hex / Base64 / binary / text, auto-detected with Codec), a file,
 * or the shared buffer (window.AppBuffer). Output: summary, two synchronised virtualised
 * hex + ASCII panes on one aligned row grid (gaps where bytes were inserted / deleted),
 * Next / Previous difference (n / p keys) and a list of difference ranges.
 * window.AppPanels.compare = { loadA(bytes, name), loadB(bytes, name) } for drop.js.
 *
 * lib/hexview.js maps rows to offsets linearly (row r = bytes r*16..), which cannot show
 * alignment gaps, so the panes use their own small virtualised renderer with the same
 * .hv-* row styles. DOM content is built with textContent only; no network access.
 *
 * "Diff as Text" (lib/textdiff.js, window.TextDiff) compares the inputs line by line instead:
 * side-by-side or unified table, word-level highlights in changed lines, moved blocks, ignore
 * options and a unified diff to copy. Loaded files / the buffer are decoded as UTF-8 (or UTF-16
 * with a BOM); switching modes converts what is in the text boxes where that is lossless.
 */
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const panel = $('tab-compare');
  if (!panel || typeof ByteDiff === 'undefined' || typeof Codec === 'undefined') return;

  const ROW_H = 20; // px, same as .hv-row
  const BUFFER_ROWS = 6;
  const MAX_SPACER = 8000000;
  const TEXT_MAX = 256 * 1024; // larger loaded data is kept out of the text box
  const LIST_MAX = 2000;
  const HEX = [];
  for (let i = 0; i < 256; i++) HEX.push((i < 16 ? '0' : '') + i.toString(16).toUpperCase());
  const ASC = [];
  for (let i = 0; i < 256; i++) ASC.push(i >= 0x20 && i < 0x7f ? String.fromCharCode(i) : '.');
  const KIND_CLS = { equal: '', replace: ' df-rep', insert: ' df-ins', delete: ' df-del' };
  const KIND_WORD = { replace: 'changed', insert: 'inserted in B', delete: 'deleted from A' };
  const TEXT_BOX_MAX = 1000000; // characters of decoded text kept in the text box
  const TEXT_ROWS_MAX = 5000; // rows rendered in the text view

  const els = {
    compare: $('cmpCompare'), swap: $('cmpSwap'), mode: $('cmpMode'), prev: $('cmpPrev'), next: $('cmpNext'),
    summary: $('cmpSummary'), fallback: $('cmpFallback'), view: $('cmpView'), cur: $('cmpCur'),
    list: $('cmpList'), listNote: $('cmpListNote'), listWrap: $('cmpListWrap'),
    asBin: $('cmpAsBinary'), asText: $('cmpAsText'), modeWrap: $('cmpModeWrap'), binMoves: $('cmpBinMoves'),
    binMovesWrap: $('cmpBinMovesWrap'), textOpts: $('cmpTextOpts'), txtView: $('cmpTxtView'), txtWs: $('cmpTxtWs'),
    txtCase: $('cmpTxtCase'), txtEol: $('cmpTxtEol'), txtMoves: $('cmpTxtMoves'), copy: $('cmpCopyUnified'),
    copyStatus: $('cmpCopyStatus'), textView: $('cmpTextView'), textNote: $('cmpTextNote'), textOut: $('cmpTextOut'),
    textCur: $('cmpTextCur'), unifiedBox: $('cmpUnifiedBox'), unified: $('cmpUnified'),
  };
  const hasText = typeof TextDiff !== 'undefined' && !!els.asText;
  const textMode = () => hasText && els.asText.checked;
  const side = {};
  for (const s of ['A', 'B']) {
    side[s] = {
      name: s, input: $('cmpIn' + s), fmt: $('cmpFmt' + s), file: $('cmpFile' + s), buf: $('cmpBuf' + s),
      note: $('cmpNote' + s), err: $('cmpErr' + s), det: $('cmpDet' + s), host: $('cmpPane' + s),
      loaded: null, loadedName: '', src: null, bigText: null, srcText: null,
    };
    side[s].ariaBin = side[s].input.getAttribute('aria-label');
    side[s].phBin = side[s].input.getAttribute('placeholder');
  }

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }
  const hexOff = (n) => '0x' + n.toString(16).toUpperCase();
  const num = (n) => n.toLocaleString('en-US');
  const plural = (n, w) => num(n) + ' ' + w + (n === 1 ? '' : 's');
  function toHex(u8) {
    const parts = new Array(u8.length);
    for (let i = 0; i < u8.length; i++) parts[i] = HEX[u8[i]];
    return parts.join(' ');
  }

  // ---------- inputs ----------
  function setNote(sd, t) { sd.note.textContent = t; sd.note.hidden = !t; }
  function setErr(sd, msg) {
    sd.err.textContent = msg || '';
    if (msg) sd.input.setAttribute('aria-invalid', 'true');
    else sd.input.removeAttribute('aria-invalid');
  }
  function detect(text) {
    const c = typeof Codec.detectCandidates === 'function' ? Codec.detectCandidates(text)[0] : { format: Codec.detectFormat(text) };
    return c && c.format !== 'json' ? c.format : 'text';
  }
  // Bytes of one side, or null (error shown).
  function bytesOf(sd) {
    setErr(sd, '');
    sd.det.textContent = '';
    if (sd.loaded) return sd.loaded;
    const text = sd.input.value;
    if (!text.trim()) return new Uint8Array(0);
    let fmt = sd.fmt.value;
    if (fmt === 'auto') {
      fmt = detect(text);
      sd.det.textContent = 'detected: ' + (fmt === 'base64' ? 'Base64' : fmt);
    }
    try {
      return Codec.toBytes(fmt === 'text' ? text : text.trim(), fmt);
    } catch (e) {
      setErr(sd, 'Input ' + sd.name + ' is not valid ' + fmt + ': ' + (e && e.message || e));
      return null;
    }
  }
  function hasData(sd) { return !!(sd.loaded || sd.bigText || sd.input.value.trim()); }

  function load(sd, u8, name) {
    const b = u8 instanceof Uint8Array ? u8 : new Uint8Array(u8 || 0);
    sd.src = { bytes: b, name: name || '', note: '' };
    showSrc(sd);
  }
  function decodedNote(sd, dec, b, how) {
    let t = (how || 'Loaded ' + (sd.src.name || 'data')) + ' (' + plural(b.length, 'byte') + ') as ' + dec.encoding + ' text' + (dec.bom ? ' (with byte order mark)' : '');
    if (!dec.valid) t += ' — not valid ' + dec.encoding + ': the invalid bytes are shown as U+FFFD';
    return t + '.';
  }
  // Shows the raw bytes of a side (sd.src) in the form the current mode uses.
  function showSrc(sd) {
    const b = sd.src.bytes;
    const name = sd.src.name;
    setErr(sd, '');
    sd.det.textContent = '';
    sd.loadedName = name;
    if (textMode()) {
      const dec = TextDiff.decode(b);
      sd.loaded = null;
      sd.srcText = dec.text; // the text box would turn CRLF into LF
      if (dec.text.length <= TEXT_BOX_MAX) { sd.bigText = null; sd.input.value = dec.text; }
      else { sd.bigText = dec.text; sd.input.value = ''; }
      let note = sd.src.note || (name ? decodedNote(sd, dec, b) : dec.valid && !dec.bom ? '' : decodedNote(sd, dec, b, 'Data'));
      if (sd.bigText !== null) note += ' Too large to show in the text box; type or paste to replace it.';
      setNote(sd, note);
      return;
    }
    sd.bigText = null;
    sd.srcText = null;
    if (b.length <= TEXT_MAX) {
      sd.loaded = null;
      sd.input.value = toHex(b);
      sd.fmt.value = 'hex';
      setNote(sd, name ? 'Loaded ' + name + ' (' + plural(b.length, 'byte') + ')' : '');
    } else {
      sd.loaded = b;
      sd.input.value = '';
      setNote(sd, 'Loaded ' + (name || 'data') + ' (' + plural(b.length, 'byte') + ') — too large to show as text; type or paste to replace it.');
    }
  }

  for (const s of ['A', 'B']) {
    const sd = side[s];
    sd.input.addEventListener('input', () => {
      sd.src = null;
      sd.srcText = null;
      if (sd.loaded || sd.bigText !== null) { sd.loaded = null; sd.bigText = null; setNote(sd, ''); }
    });
    sd.input.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } });
    sd.file.addEventListener('change', (e) => {
      const f = e.target.files && e.target.files[0];
      if (!f) return;
      const reader = new FileReader();
      reader.onload = () => { load(sd, new Uint8Array(reader.result), f.name); if ((textMode() ? tres : result) || hasData(side[s === 'A' ? 'B' : 'A'])) run(); };
      reader.onerror = () => setErr(sd, 'Could not read ' + f.name);
      reader.readAsArrayBuffer(f);
      e.target.value = '';
    });
    sd.buf.addEventListener('click', () => {
      const b = typeof AppBuffer !== 'undefined' ? AppBuffer.get() : null;
      if (!b || !b.length) { setErr(sd, 'The buffer is empty. Load or paste data in the Convert tab first.'); return; }
      const nm = (typeof AppBuffer.name === 'function' && AppBuffer.name()) || 'the buffer';
      load(sd, b.slice(), nm);
    });
  }

  // ---------- model ----------
  let result = null; // ByteDiff result
  let aBytes = new Uint8Array(0);
  let bBytes = new Uint8Array(0);
  let slotStart = new Float64Array(1); // slotStart[i] = first aligned slot of ops[i]
  let totalSlots = 0;
  let diffIdx = []; // indexes of non-equal ops
  let cur = -1; // position in diffIdx
  let bpr = 16;
  let movesA = []; // result.moves sorted by aStart
  let movesB = []; // ... by bStart

  // The move covering offset idx on one side, or null.
  function moveAt(list, idx, isA) {
    let lo = 0;
    let hi = list.length - 1;
    while (lo <= hi) {
      const m = (lo + hi) >> 1;
      const st = isA ? list[m].aStart : list[m].bStart;
      if (idx < st) hi = m - 1;
      else if (idx >= st + list[m].len) lo = m + 1;
      else return list[m];
    }
    return null;
  }
  // Moves overlapping [start, start + len) on one side.
  function movesIn(list, start, len, isA) {
    const out = [];
    let lo = 0;
    let hi = list.length;
    while (lo < hi) {
      const m = (lo + hi) >> 1;
      const st = isA ? list[m].aStart : list[m].bStart;
      if (st + list[m].len <= start) lo = m + 1; else hi = m;
    }
    for (let k = lo; k < list.length; k++) {
      const st = isA ? list[k].aStart : list[k].bStart;
      if (st >= start + len) break;
      out.push(list[k]);
    }
    return out;
  }
  // Op index and aligned slot of offset pos on one side (for jumping to a move's other end).
  function slotOf(pos, isA) {
    const ops = result.ops;
    let lo = 0;
    let hi = ops.length - 1;
    while (lo < hi) {
      const m = (lo + hi + 1) >> 1;
      if ((isA ? ops[m].aStart : ops[m].bStart) <= pos) lo = m; else hi = m - 1;
    }
    while (lo < ops.length - 1 && (isA ? ops[lo].aLen : ops[lo].bLen) === 0) lo++;
    const o = ops[lo];
    return { oi: lo, slot: slotStart[lo] + pos - (isA ? o.aStart : o.bStart) };
  }

  function buildModel() {
    const ops = result.ops;
    slotStart = new Float64Array(ops.length + 1);
    let t = 0;
    diffIdx = [];
    for (let i = 0; i < ops.length; i++) {
      slotStart[i] = t;
      t += Math.max(ops[i].aLen, ops[i].bLen);
      if (ops[i].kind !== 'equal') diffIdx.push(i);
    }
    slotStart[ops.length] = t;
    totalSlots = t;
    movesA = (result.moves || []).slice();
    movesB = movesA.slice().sort((x, y) => x.bStart - y.bStart);
  }
  function opAtSlot(s) {
    let lo = 0;
    let hi = result.ops.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (slotStart[mid] <= s) lo = mid; else hi = mid - 1;
    }
    return lo;
  }

  // ---------- panes ----------
  const panes = [];

  // Scroll the other pane to the same row (and horizontal position) as p.
  function syncFrom(p) {
    const other = panes[p.isA ? 1 : 0];
    if (!other) return;
    const t = other.topFor(p.rowAt(p.scroller.scrollTop));
    const o = other.scroller;
    if (Math.abs(o.scrollTop - t) < 1 && o.scrollLeft === p.scroller.scrollLeft) return;
    o.scrollTop = t;
    o.scrollLeft = p.scroller.scrollLeft;
    other.expect = [o.scrollTop, o.scrollLeft];
    other.render(false);
  }

  function createPane(sd, isA) {
    const root = el('div', 'hv cmp-hv');
    const head = el('div', 'hv-row hv-head');
    head.setAttribute('aria-hidden', 'true');
    const scroller = el('div', 'hv-scroll');
    scroller.tabIndex = 0;
    scroller.setAttribute('role', 'group');
    scroller.setAttribute('aria-roledescription', 'hex viewer');
    scroller.setAttribute('aria-label', 'Bytes of ' + sd.name + ', aligned with ' + (isA ? 'B' : 'A') +
      '. Arrow keys and Page Up / Page Down scroll both panes; n / p go to the next / previous difference.');
    const spacer = el('div', 'hv-spacer');
    const layer = el('div', 'hv-layer');
    spacer.appendChild(layer);
    scroller.appendChild(spacer);
    root.append(head, scroller);
    sd.host.textContent = '';
    sd.host.appendChild(root);
    const p = { sd, isA, root, head, scroller, spacer, layer, rows: [], first: 0 };

    p.buildHead = function () {
      head.textContent = '';
      head.appendChild(el('span', 'df-mark', ' '));
      head.appendChild(el('span', 'hv-off', 'Offset'));
      const hx = el('span', 'hv-hex');
      const positional = result && result.mode === 'positional';
      for (let c = 0; c < bpr; c++) hx.appendChild(el('span', 'hv-b', positional ? HEX[c] : '  '));
      head.append(hx, el('span', 'hv-asc', 'ASCII'));
    };
    p.makeRow = function () {
      const r = el('div', 'hv-row');
      const mark = el('span', 'df-mark');
      const off = el('span', 'hv-off');
      const hx = el('span', 'hv-hex');
      const asc = el('span', 'hv-asc');
      r._b = [];
      r._c = [];
      for (let c = 0; c < bpr; c++) {
        const b = el('span', 'hv-b');
        hx.appendChild(b);
        r._b.push(b);
        const a = el('span', 'hv-c');
        asc.appendChild(a);
        r._c.push(a);
      }
      r.append(mark, off, hx, asc);
      r._mark = mark;
      r._off = off;
      r._row = -1;
      return r;
    };
    p.reset = function () { layer.textContent = ''; p.rows = []; p.buildHead(); };
    p.fillRow = function (r, row) {
      r._row = row;
      const bytes = isA ? aBytes : bBytes;
      const ops = result ? result.ops : [];
      const curOp = cur >= 0 ? diffIdx[cur] : -1;
      const s0 = row * bpr;
      let oi = ops.length && s0 < totalSlots ? opAtSlot(s0) : 0;
      let firstOff = -1;
      let anyDiff = false;
      let anyCur = false;
      let anyMov = false;
      const mlist = isA ? movesA : movesB;
      for (let c = 0; c < bpr; c++) {
        const s = s0 + c;
        const b = r._b[c];
        const a = r._c[c];
        if (s >= totalSlots) {
          b.textContent = '  ';
          a.textContent = ' ';
          b.className = 'hv-b pad';
          a.className = 'hv-c pad';
          b._s = a._s = -1;
          continue;
        }
        while (oi + 1 < ops.length && slotStart[oi + 1] <= s) oi++;
        const o = ops[oi];
        const t = s - slotStart[oi];
        const len = isA ? o.aLen : o.bLen;
        const idx = t < len ? (isA ? o.aStart : o.bStart) + t : -1;
        let cls = KIND_CLS[o.kind];
        if (o.kind !== 'equal') anyDiff = true;
        if (oi === curOp) { cls += ' df-cur'; anyCur = true; if (t === 0) cls += ' df-cur-s'; if (s === slotStart[oi + 1] - 1) cls += ' df-cur-e'; }
        b._s = a._s = s;
        if (idx < 0) {
          b.textContent = '··';
          a.textContent = '·';
          b.className = 'hv-b df-gap' + (oi === curOp ? ' df-cur' : '');
          a.className = 'hv-c df-gap' + (oi === curOp ? ' df-cur' : '');
          continue;
        }
        if (firstOff < 0) firstOff = idx;
        if (o.kind !== 'equal' && mlist.length && moveAt(mlist, idx, isA)) { cls += ' df-mov'; anyMov = true; }
        const v = bytes[idx];
        b.textContent = HEX[v];
        a.textContent = ASC[v];
        b.className = 'hv-b' + cls;
        a.className = 'hv-c' + cls;
      }
      r._off.textContent = firstOff >= 0 ? firstOff.toString(16).toUpperCase().padStart(8, '0') : '        ';
      r._mark.textContent = anyCur ? '▶' : anyMov ? '⇅' : anyDiff ? '•' : ' ';
      r._mark.className = 'df-mark' + (anyCur ? ' df-mark-cur' : '');
    };
    p.totalRows = () => Math.ceil(totalSlots / bpr);
    p.viewH = () => scroller.clientHeight || ROW_H * 10;
    p.spacerH = () => Math.min(p.totalRows() * ROW_H, MAX_SPACER);
    p.rowAt = function (top) {
      const range = p.spacerH() - p.viewH();
      const rowsRange = p.totalRows() - p.viewH() / ROW_H;
      if (range <= 0 || rowsRange <= 0) return 0;
      if (p.totalRows() * ROW_H <= MAX_SPACER) return top / ROW_H;
      return Math.min(rowsRange, (top / range) * rowsRange);
    };
    p.topFor = function (row) {
      if (p.totalRows() * ROW_H <= MAX_SPACER) return row * ROW_H;
      const range = p.spacerH() - p.viewH();
      const rowsRange = p.totalRows() - p.viewH() / ROW_H;
      return rowsRange > 0 ? (row / rowsRange) * range : 0;
    };
    p.render = function (force) {
      const n = p.totalRows();
      spacer.style.height = p.spacerH() + 'px';
      const top = p.rowAt(scroller.scrollTop);
      const want = Math.min(n, Math.ceil(p.viewH() / ROW_H) + 1 + 2 * BUFFER_ROWS);
      while (p.rows.length < want) { const r = p.makeRow(); p.rows.push(r); layer.appendChild(r); }
      while (p.rows.length > want) p.rows.pop().remove();
      const first = Math.max(0, Math.min(n - want, Math.floor(top) - BUFFER_ROWS));
      p.first = first;
      layer.style.transform = 'translateY(' + Math.round(scroller.scrollTop - (top - first) * ROW_H) + 'px)';
      for (let k = 0; k < p.rows.length; k++) {
        if (force || p.rows[k]._row !== first + k) p.fillRow(p.rows[k], first + k);
      }
    };
    let raf = 0;
    p.expect = null; // [top, left] set when the other pane scrolled this one
    scroller.addEventListener('scroll', () => {
      const ex = p.expect;
      p.expect = null;
      const mine = ex && Math.abs(scroller.scrollTop - ex[0]) < 1 && Math.abs(scroller.scrollLeft - ex[1]) < 1;
      if (!mine) syncFrom(p);
      if (raf) return;
      raf = requestAnimationFrame(() => { raf = 0; p.render(false); });
    }, { passive: true });
    layer.addEventListener('click', (e) => {
      let t = e.target;
      while (t && t !== layer && typeof t._s !== 'number') t = t.parentNode;
      if (!t || t === layer || t._s < 0 || !result) return;
      const oi = opAtSlot(t._s);
      const k = diffIdx.indexOf(oi);
      if (k >= 0) go(k, false);
    });
    return p;
  }

  function probeWidth() {
    const probe = el('span', 'hv-probe', '0000000000');
    probe.setAttribute('aria-hidden', 'true');
    const host = panes[0] ? panes[0].root : els.view;
    host.appendChild(probe);
    const w = probe.getBoundingClientRect().width / 10;
    probe.remove();
    return w;
  }
  // marker + offset + 3 gaps of 1.5ch + hex (3ch each, +1ch middle gap) + ASCII, plus padding
  function pickBpr() {
    const w = Math.min(side.A.host.clientWidth || 0, side.B.host.clientWidth || 0);
    if (w <= 0) return bpr;
    const cw = probeWidth();
    if (!cw) return bpr;
    return w < (1 + 8 + 4.5 + 16 * 4 + 1) * cw + 26 ? 8 : 16;
  }
  function relayout(force) {
    const nb = pickBpr();
    if (nb !== bpr || force) {
      const keepSlot = panes[0] ? panes[0].first * bpr : 0;
      bpr = nb;
      for (const p of panes) {
        p.root.classList.toggle('hv-narrow', bpr <= 8);
        p.reset();
        p.scroller.scrollTop = p.topFor(Math.floor(keepSlot / bpr));
        p.expect = [p.scroller.scrollTop, p.scroller.scrollLeft];
        p.render(true);
      }
    } else {
      for (const p of panes) p.render(false);
    }
  }
  function repaint() { for (const p of panes) p.render(true); }

  function ensurePanes() {
    if (panes.length) return;
    panes.push(createPane(side.A, true), createPane(side.B, false));
    if (typeof ResizeObserver !== 'undefined') {
      const ro = new ResizeObserver(() => { if (!els.view.hidden) relayout(false); });
      ro.observe(side.A.host);
      ro.observe(side.B.host);
    }
  }

  function scrollToSlot(s) {
    const row = Math.floor(s / bpr);
    for (const p of panes) {
      const top = p.rowAt(p.scroller.scrollTop);
      const vis = p.viewH() / ROW_H;
      if (row >= Math.ceil(top) && row + 1 <= top + vis - 0.01) continue;
      p.scroller.scrollTop = p.topFor(Math.max(0, row - Math.floor(vis / 3)));
      p.expect = [p.scroller.scrollTop, p.scroller.scrollLeft];
    }
  }

  // ---------- navigation ----------
  // Moved parts of a difference: [{ text, isA (the other end is in A), pos }].
  function opMoves(o) {
    const out = [];
    for (const m of movesIn(movesA, o.aStart, o.aLen, true)) {
      out.push({ text: plural(m.len, 'byte') + ' moved from A ' + hexOff(m.aStart) + ' to B ' + hexOff(m.bStart), isA: false, pos: m.bStart });
    }
    for (const m of movesIn(movesB, o.bStart, o.bLen, false)) {
      out.push({ text: plural(m.len, 'byte') + ' moved to B ' + hexOff(m.bStart) + ' from A ' + hexOff(m.aStart), isA: true, pos: m.aStart });
    }
    return out;
  }
  function describeOp(o) {
    const len = o.kind === 'insert' ? o.bLen : o.aLen;
    let t = plural(len, 'byte') + ' ' + KIND_WORD[o.kind] + ' at A ' + hexOff(o.aStart) + ', B ' + hexOff(o.bStart);
    const mv = movesA.length ? opMoves(o) : [];
    if (mv.length) t += '; ' + mv.slice(0, 3).map((m) => m.text).join('; ') + (mv.length > 3 ? '; and ' + num(mv.length - 3) + ' more moved blocks' : '');
    return t;
  }
  // Jump to the difference holding offset pos of A (isA) or B, and scroll to that byte.
  function jumpTo(pos, isA) {
    const t = slotOf(pos, isA);
    const k = diffIdx.indexOf(t.oi);
    if (k < 0) return;
    go(k, false);
    scrollToSlot(t.slot);
    repaint();
  }
  function go(k, scroll) {
    if (!diffIdx.length) return;
    cur = Math.max(0, Math.min(diffIdx.length - 1, k));
    const oi = diffIdx[cur];
    const o = result.ops[oi];
    if (scroll !== false) scrollToSlot(slotStart[oi]);
    repaint();
    els.cur.textContent = 'Difference ' + num(cur + 1) + ' of ' + num(diffIdx.length) + (movesA.length ? ' in the list' : '') + ': ' + describeOp(o);
    els.prev.disabled = cur <= 0;
    els.next.disabled = cur >= diffIdx.length - 1;
    const old = els.list.querySelector('tr[aria-current]');
    if (old) old.removeAttribute('aria-current');
    const tr = cur < LIST_MAX ? els.list.children[cur] : null;
    if (tr) {
      tr.setAttribute('aria-current', 'true');
      const wrap = tr.closest('.cmp-list-wrap');
      if (wrap) {
        const top = tr.offsetTop;
        if (top < wrap.scrollTop || top + tr.offsetHeight > wrap.scrollTop + wrap.clientHeight) wrap.scrollTop = Math.max(0, top - wrap.clientHeight / 3);
      }
    }
  }
  function next() { if (diffIdx.length) go(cur < 0 ? 0 : cur + 1); }
  function prev() { if (diffIdx.length) go(cur < 0 ? 0 : cur - 1); }
  els.next.addEventListener('click', () => (textMode() ? tNext() : next()));
  els.prev.addEventListener('click', () => (textMode() ? tPrev() : prev()));
  panel.addEventListener('keydown', (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    if (textMode() ? !tres : !result) return;
    const t = e.target;
    const tag = t && t.tagName ? t.tagName.toLowerCase() : '';
    if (tag === 'textarea' || tag === 'select' || (tag === 'input' && !/^(checkbox|radio|button|file)$/i.test(t.type || 'text'))) return;
    if (e.key === 'n' || e.key === 'N') { e.preventDefault(); if (textMode()) tNext(); else next(); }
    else if (e.key === 'p' || e.key === 'P') { e.preventDefault(); if (textMode()) tPrev(); else prev(); }
  });

  // ---------- list ----------
  function renderList() {
    els.list.textContent = '';
    const n = Math.min(diffIdx.length, LIST_MAX);
    const frag = document.createDocumentFragment();
    for (let k = 0; k < n; k++) {
      const o = result.ops[diffIdx[k]];
      const tr = el('tr', 'cmp-k-' + o.kind);
      const th = el('th');
      th.scope = 'row';
      const b = el('button', 'cmp-go he-mini', String(k + 1));
      b.type = 'button';
      b.dataset.k = String(k);
      b.setAttribute('aria-label', 'Show difference ' + (k + 1));
      th.appendChild(b);
      tr.append(th, el('td', null, KIND_WORD[o.kind]), el('td', null, hexOff(o.aStart)), el('td', null, hexOff(o.bStart)),
        el('td', null, num(o.kind === 'insert' ? o.bLen : o.aLen)));
      const mtd = el('td', 'cmp-moved-cell');
      const mv = movesA.length ? opMoves(o) : [];
      for (const m of mv.slice(0, 3)) {
        const mb = el('button', 'cmp-go-move he-mini', '⇅ ' + m.text);
        mb.type = 'button';
        mb.dataset.pos = String(m.pos);
        mb.dataset.side = m.isA ? 'A' : 'B';
        mb.title = 'Go to the other end of this moved block';
        mtd.appendChild(mb);
      }
      if (mv.length > 3) mtd.appendChild(el('span', 'muted', ' +' + num(mv.length - 3) + ' more'));
      if (mv.length) tr.classList.add('cmp-has-move');
      tr.appendChild(mtd);
      frag.appendChild(tr);
    }
    els.list.appendChild(frag);
    els.listWrap.hidden = diffIdx.length === 0;
    els.listNote.textContent = (diffIdx.length > LIST_MAX
      ? 'Showing the first ' + num(LIST_MAX) + ' of ' + num(diffIdx.length) + ' differences; Next / Previous reach all of them. ' : '') +
      (movesA.length ? 'A moved block is listed at both ends: where it was deleted from A and where it was inserted in B (⇅).' : '');
  }
  els.list.addEventListener('click', (e) => {
    const mb = e.target.closest && e.target.closest('.cmp-go-move');
    if (mb) { jumpTo(parseInt(mb.dataset.pos, 10) || 0, mb.dataset.side === 'A'); return; }
    const b = e.target.closest && e.target.closest('.cmp-go');
    if (!b) return;
    go(parseInt(b.dataset.k, 10) || 0);
  });

  // ---------- compare ----------
  function summaryText(r) {
    const s = r.stats;
    const sizes = 'A: ' + plural(r.aLength, 'byte') + ', B: ' + plural(r.bLength, 'byte');
    if (r.identical) return 'A and B are identical (' + plural(r.aLength, 'byte') + ').';
    // Bytes of a moved block count only as moved (ByteDiff stats), and each move is one difference.
    return sizes + ' — ' + plural(s.differences, 'difference') + ': ' + num(s.changed) + ' changed, ' + num(s.inserted) +
      ' inserted, ' + num(s.deleted) + ' deleted, ' + (s.movedBlocks ? num(s.movedBlocks) + ' moved (' + plural(s.moved, 'byte') + ', ⇅), ' : '') +
      num(s.equal) + ' equal. First difference at A ' + hexOff(s.firstDiff.a) +
      ', B ' + hexOff(s.firstDiff.b) + '. (' + (r.mode === 'aligned' ? 'aligned' : 'positional') + ', ' +
      (r.timeMs < 1 ? '<1' : Math.round(r.timeMs)) + ' ms)' +
      (r.movesSkipped ? ' Too much data changed to look for moved blocks.' : '');
  }

  function run() {
    if (textMode()) { runText(); return; }
    const a = bytesOf(side.A);
    const b = bytesOf(side.B);
    if (!a || !b) return;
    if (!a.length && !b.length) {
      setErr(side.A, 'Enter or load data for A and B.');
      return;
    }
    aBytes = a;
    bBytes = b;
    result = ByteDiff.diff(a, b, { mode: els.mode.value, moves: !els.binMoves || els.binMoves.checked });
    buildModel();
    cur = -1;
    els.summary.textContent = summaryText(result);
    els.fallback.textContent = result.fallback;
    els.fallback.hidden = !result.fallback;
    els.view.hidden = false;
    if (els.textView) els.textView.hidden = true;
    ensurePanes();
    relayout(true);
    for (const p of panes) {
      p.scroller.scrollTop = 0;
      p.scroller.scrollLeft = 0;
      p.expect = [0, 0];
      p.render(true);
    }
    renderList();
    els.prev.disabled = true;
    els.next.disabled = diffIdx.length === 0;
    // With moved blocks the list has more rows than the summary has differences (a move is listed at both ends).
    els.cur.textContent = !diffIdx.length ? ''
      : movesA.length ? 'Press Next difference (or n) to step through the ' + plural(diffIdx.length, 'row') + ' of the Differences list.'
        : 'Press Next difference (or n) to step through the ' + plural(diffIdx.length, 'difference') + '.';
  }
  els.compare.addEventListener('click', run);
  els.mode.addEventListener('change', () => { if (result) run(); });
  if (els.binMoves) els.binMoves.addEventListener('change', () => { if (result) run(); });

  els.swap.addEventListener('click', () => {
    const A = side.A;
    const B = side.B;
    for (const k of ['loaded', 'loadedName', 'src', 'bigText', 'srcText']) { const t = A[k]; A[k] = B[k]; B[k] = t; }
    let t = A.input.value; A.input.value = B.input.value; B.input.value = t;
    t = A.fmt.value; A.fmt.value = B.fmt.value; B.fmt.value = t;
    t = A.note.textContent; setNote(A, B.note.textContent); setNote(B, t);
    setErr(A, ''); setErr(B, '');
    if (textMode() ? tres : result) run();
  });

  function loadSide(s, u8, name) {
    load(side[s], u8, name);
    if (window.AppPanels && typeof window.AppPanels.showTab === 'function' && window.AppPanels.activeTab() !== 'compare') window.AppPanels.showTab('compare');
    if (hasData(side[s === 'A' ? 'B' : 'A'])) run();
  }

  // ---------- text mode ----------
  let tres = null; // TextDiff result
  let tcur = -1; // current block
  let tBlockTrs = []; // per block: rendered <tr>s
  let tRowCount = 0;
  let unifiedCache = null;
  const inlineCache = new Map();

  function textOf(sd) { return sd.src && sd.srcText !== null ? sd.srcText : sd.input.value; }
  function textOpts() {
    return {
      ignoreWhitespace: els.txtWs.value, ignoreCase: els.txtCase.checked,
      ignoreEol: els.txtEol.checked, moves: els.txtMoves.checked,
    };
  }
  const SIGN = { eq: ' ', chg: '~', del: '−', ins: '+', mov: '⇅' };
  const SIGN_WORD = { chg: 'changed', del: 'removed', ins: 'added', mov: 'moved' };
  const EOL_NAME = { '\n': 'LF', '\r\n': 'CRLF', '\r': 'CR', '': 'no newline' };

  function inlineFor(ri) {
    let v = inlineCache.get(ri);
    if (!v) {
      const r = tres.rows[ri];
      v = TextDiff.inline(tres.a.lines[r.a], tres.b.lines[r.b], textOpts());
      inlineCache.set(ri, v);
    }
    return v;
  }
  function moveLabel(k, isA) {
    const m = tres.moves[tres.blocks[k].move];
    const n = m.len;
    return isA ? '⇅ moved to B ' + lineSpan(m.bStart, n) : '⇅ moved from A ' + lineSpan(m.aStart, n);
  }
  // Text cell content: the line with highlighted parts, an end-of-line marker where line
  // endings differ, and the jump button on the first line of a moved block.
  function fillText(td, S, li, kind, ri, isA, jumpBlock) {
    const line = S.lines[li];
    if (kind === 'chg') {
      const hl = inlineFor(ri)[isA ? 'a' : 'b'];
      let p = 0;
      for (const [s, e] of hl) {
        if (s > p) td.appendChild(document.createTextNode(line.slice(p, s)));
        td.appendChild(el('span', isA ? 'td-hl-del' : 'td-hl-ins', line.slice(s, e)));
        p = e;
      }
      if (p < line.length) td.appendChild(document.createTextNode(line.slice(p)));
      const r = tres.rows[ri];
      if (!tres.options.ieol && tres.a.eols[r.a] !== tres.b.eols[r.b]) td.appendChild(el('span', 'td-eol', EOL_NAME[S.eols[li]]));
    } else {
      td.appendChild(document.createTextNode(line));
    }
    if (jumpBlock >= 0) {
      const b = el('button', 'td-jump he-mini', moveLabel(jumpBlock, isA));
      b.type = 'button';
      b.dataset.k = String(jumpBlock);
      td.appendChild(b);
    }
  }
  function signCell(kind) {
    const td = el('td', 'td-sign');
    if (kind && kind !== 'eq') {
      const g = el('span', null, SIGN[kind]);
      g.setAttribute('aria-hidden', 'true');
      td.append(g, el('span', 'visually-hidden', SIGN_WORD[kind]));
    }
    return td;
  }
  function headRow(cols) {
    const thead = el('thead');
    const tr = el('tr');
    for (const [txt, cls, hidden] of cols) {
      const th = el('th', cls);
      th.scope = 'col';
      if (hidden === true) th.appendChild(el('span', 'visually-hidden', txt));
      else if (hidden) th.append(txt, el('span', 'visually-hidden', hidden));
      else th.textContent = txt;
      tr.appendChild(th);
    }
    thead.appendChild(tr);
    return thead;
  }

  function renderText() {
    const out = els.textOut;
    out.textContent = '';
    inlineCache.clear();
    tBlockTrs = tres.blocks.map(() => []);
    const unified = els.txtView.value === 'unified';
    const table = el('table', 'td-table ' + (unified ? 'td-unified' : 'td-split'));
    table.appendChild(unified
      ? headRow([['Current', 'td-mark', true], ['A', 'td-num', ' line'], ['B', 'td-num', ' line'], ['Change', 'td-sign', true], ['Text', 'td-text']])
      : headRow([['Current', 'td-mark', true], ['#', 'td-num', ' line in A'], ['Change in A', 'td-sign', true], ['A (original)', 'td-text'],
        ['#', 'td-num', ' line in B'], ['Change in B', 'td-sign', true], ['B (changed)', 'td-text']]));
    const tbody = el('tbody');
    const rows = tres.rows;
    const blockOf = new Int32Array(rows.length).fill(-1);
    tres.blocks.forEach((b, k) => blockOf.fill(k, b.r0, b.r1));
    let count = 0;
    const cap = TEXT_ROWS_MAX;
    const addTr = (tr, ri) => {
      const k = blockOf[ri];
      if (k >= 0) { tr.dataset.k = String(k); tBlockTrs[k].push(tr); }
      tbody.appendChild(tr);
      count++;
    };
    const mvCls = (kind) => (kind === 'mov' ? ' td-mov' : '');
    // the jump button goes on the first line of each end of a moved block
    const seenEnd = new Set();
    const jumpAt = (ri, isA) => {
      const k = blockOf[ri];
      if (k < 0 || tres.blocks[k].move < 0) return -1;
      const key = tres.blocks[k].move + (isA ? 'a' : 'b');
      if (seenEnd.has(key)) return -1;
      seenEnd.add(key);
      return k;
    };
    if (!unified) {
      for (let ri = 0; ri < rows.length && count < cap; ri++) {
        const r = rows[ri];
        const tr = el('tr', 'td-row td-k-' + (r.ka || 'gap') + '-' + (r.kb || 'gap'));
        tr.appendChild(el('td', 'td-mark'));
        tr.appendChild(el('td', 'td-num', r.a >= 0 ? String(r.a + 1) : ''));
        tr.appendChild(signCell(r.ka));
        const ta = el('td', 'td-text td-' + (r.ka || 'gap') + mvCls(r.ka));
        if (r.a >= 0) fillText(ta, tres.a, r.a, r.ka, ri, true, r.ka === 'mov' ? jumpAt(ri, true) : -1);
        tr.appendChild(ta);
        tr.appendChild(el('td', 'td-num', r.b >= 0 ? String(r.b + 1) : ''));
        tr.appendChild(signCell(r.kb));
        const tb = el('td', 'td-text td-' + (r.kb || 'gap') + mvCls(r.kb));
        if (r.b >= 0) fillText(tb, tres.b, r.b, r.kb, ri, false, r.kb === 'mov' ? jumpAt(ri, false) : -1);
        tr.appendChild(tb);
        addTr(tr, ri);
      }
      tRowCount = rows.length;
    } else {
      const line = (ri, isA) => {
        const r = rows[ri];
        const kind = isA ? r.ka : r.kb;
        const tr = el('tr', 'td-row td-u-' + kind);
        tr.appendChild(el('td', 'td-mark'));
        tr.appendChild(el('td', 'td-num', isA || kind === 'eq' ? String(r.a + 1) : ''));
        tr.appendChild(el('td', 'td-num', !isA || kind === 'eq' ? String(r.b + 1) : ''));
        tr.appendChild(signCell(kind === 'chg' ? (isA ? 'del' : 'ins') : kind));
        const td = el('td', 'td-text td-' + (kind === 'chg' ? (isA ? 'del' : 'ins') : kind) + mvCls(kind));
        fillText(td, isA ? tres.a : tres.b, isA ? r.a : r.b, kind, ri, isA, kind === 'mov' ? jumpAt(ri, isA) : -1);
        tr.appendChild(td);
        addTr(tr, ri);
      };
      let total = 0;
      for (let ri = 0; ri < rows.length;) {
        const r = rows[ri];
        if (r.ka === 'eq') { if (count < cap) line(ri, true); total++; ri++; continue; }
        const b = tres.blocks[blockOf[ri]];
        for (let x = b.r0; x < b.r1; x++) if (rows[x].a >= 0) { if (count < cap) line(x, true); total++; }
        for (let x = b.r0; x < b.r1; x++) if (rows[x].b >= 0) { if (count < cap) line(x, false); total++; }
        ri = b.r1;
      }
      tRowCount = total;
    }
    table.appendChild(tbody);
    out.appendChild(table);
    const truncated = tRowCount > count;
    els.textNote.textContent = truncated
      ? 'Showing the first ' + num(count) + ' of ' + num(tRowCount) + ' rows. The summary, Next / Previous difference and the unified diff cover everything.' : '';
    els.textNote.hidden = !truncated;
  }

  function lineSpan(from, n) { return n <= 0 ? '' : n === 1 ? 'line ' + num(from + 1) : 'lines ' + num(from + 1) + '–' + num(from + n); }
  function describeBlock(k) {
    const b = tres.blocks[k];
    let a0 = -1, a1 = -1, b0 = -1, b1 = -1;
    for (let x = b.r0; x < b.r1; x++) {
      const r = tres.rows[x];
      if (r.a >= 0) { if (a0 < 0) a0 = r.a; a1 = r.a; }
      if (r.b >= 0) { if (b0 < 0) b0 = r.b; b1 = r.b; }
    }
    const nA = a0 < 0 ? 0 : a1 - a0 + 1;
    const nB = b0 < 0 ? 0 : b1 - b0 + 1;
    if (b.kind === 'moved-out' || b.kind === 'moved-in') {
      const m = tres.moves[b.move];
      return plural(m.len, 'line') + ' moved from A ' + lineSpan(m.aStart, m.len) + ' to B ' + lineSpan(m.bStart, m.len) +
        (b.kind === 'moved-out' ? ' (old position)' : ' (new position)');
    }
    if (b.kind === 'added') return plural(nB, 'line') + ' added: B ' + lineSpan(b0, nB);
    if (b.kind === 'removed') return plural(nA, 'line') + ' removed: A ' + lineSpan(a0, nA);
    if (b.kind === 'changed') return plural(nA, 'line') + ' changed: A ' + lineSpan(a0, nA) + ', B ' + lineSpan(b0, nB);
    return 'Lines changed: A ' + lineSpan(a0, nA) + ', B ' + lineSpan(b0, nB);
  }
  function tGo(k, focusJump) {
    if (!tres || !tres.blocks.length) return;
    tcur = Math.max(0, Math.min(tres.blocks.length - 1, k));
    for (const tr of els.textOut.querySelectorAll('tr.td-cur')) {
      tr.classList.remove('td-cur', 'td-cur-s', 'td-cur-e');
      tr.firstChild.textContent = '';
    }
    const trs = tBlockTrs[tcur] || [];
    trs.forEach((tr, i) => {
      tr.classList.add('td-cur');
      if (i === 0) { tr.classList.add('td-cur-s'); tr.firstChild.textContent = '▶'; }
      if (i === trs.length - 1) tr.classList.add('td-cur-e');
    });
    els.textCur.textContent = 'Difference ' + num(tcur + 1) + ' of ' + num(tres.blocks.length) + ': ' + describeBlock(tcur) +
      (trs.length ? '' : ' (beyond the rows shown)');
    els.prev.disabled = tcur <= 0;
    els.next.disabled = tcur >= tres.blocks.length - 1;
    if (trs.length) {
      const sc = els.textOut;
      const head = sc.querySelector('thead');
      const hh = head ? head.offsetHeight : 0;
      const top = trs[0].offsetTop;
      const bottom = trs[trs.length - 1].offsetTop + trs[trs.length - 1].offsetHeight;
      if (top - hh < sc.scrollTop || bottom > sc.scrollTop + sc.clientHeight) sc.scrollTop = Math.max(0, top - hh - sc.clientHeight / 4);
      if (focusJump) {
        const b = trs[0].querySelector('.td-jump');
        if (b) b.focus({ preventScroll: true });
      }
    }
  }
  function tNext() { if (tres && tres.blocks.length) tGo(tcur < 0 ? 0 : tcur + 1); }
  function tPrev() { if (tres && tres.blocks.length) tGo(tcur < 0 ? 0 : tcur - 1); }

  els.textOut.addEventListener('click', (e) => {
    const t = e.target;
    const jb = t.closest && t.closest('.td-jump');
    if (jb) {
      const k = parseInt(jb.dataset.k, 10);
      const mv = tres.blocks[k].move;
      const kind = tres.blocks[k].kind;
      const other = tres.blocks.findIndex((b) => b.move === mv && b.kind !== kind);
      if (other >= 0) tGo(other, true);
      return;
    }
    const tr = t.closest && t.closest('tr[data-k]');
    if (tr) tGo(parseInt(tr.dataset.k, 10));
  });

  function textSummary(r, ta, tb) {
    const s = r.stats;
    const o = r.options;
    const ign = [];
    if (o.ws !== 'none') ign.push(o.ws === 'all' ? 'white space' : 'trailing white space');
    if (o.icase) ign.push('case');
    if (o.ieol) ign.push('line endings');
    const eol = ' Line endings: A ' + r.a.eol + ', B ' + r.b.eol + (r.a.eol !== r.b.eol ? (o.ieol ? ' (ignored)' : ' (compared)') : '') + '.';
    const sizes = 'A: ' + plural(r.a.lines.length, 'line') + ', B: ' + plural(r.b.lines.length, 'line');
    if (s.identical) {
      return ta === tb ? 'A and B are identical (' + plural(r.a.lines.length, 'line') + ').'
        : sizes + ' — no differences' + (ign.length ? ' when ignoring ' + ign.join(', ') : '') + '.' + eol;
    }
    return sizes + ' — ' + plural(s.differences, 'difference') + ': ' + num(s.added) + ' added, ' + num(s.removed) + ' removed, ' +
      num(s.changed) + ' changed, ' + num(s.moved) + ' moved' + (s.movedBlocks ? ' (in ' + plural(s.movedBlocks, 'block') + ')' : '') +
      '.' + eol + (ign.length ? ' Ignoring ' + ign.join(', ') + '.' : '') + ' (' + (r.timeMs < 1 ? '<1' : Math.round(r.timeMs)) + ' ms)';
  }

  function runText() {
    for (const s of ['A', 'B']) { setErr(side[s], ''); side[s].det.textContent = ''; }
    const ta = textOf(side.A);
    const tb = textOf(side.B);
    if (!ta && !tb) { setErr(side.A, 'Enter or load text for A and B.'); return; }
    tres = TextDiff.diff(ta, tb, textOpts());
    tcur = -1;
    unifiedCache = null;
    els.summary.textContent = textSummary(tres, ta, tb);
    els.fallback.textContent = tres.fallback ? 'The texts differ too much to align within the limit; lines were compared at the same positions instead.' : '';
    els.fallback.hidden = !tres.fallback;
    els.view.hidden = true;
    els.textView.hidden = false;
    renderText();
    els.textOut.scrollTop = 0;
    els.prev.disabled = true;
    els.next.disabled = tres.blocks.length === 0;
    els.copy.disabled = false;
    els.copyStatus.textContent = '';
    els.textCur.textContent = tres.blocks.length ? 'Press Next difference (or n) to step through the ' + plural(tres.blocks.length, 'difference') + '.' : '';
    if (els.unifiedBox.open) fillUnified();
  }
  function unifiedText() {
    if (unifiedCache === null) {
      unifiedCache = TextDiff.unified(tres, { context: 3, nameA: side.A.loadedName || 'A', nameB: side.B.loadedName || 'B' });
    }
    return unifiedCache;
  }
  function fillUnified() { if (tres) els.unified.value = unifiedText() || '(no differences)'; }
  els.unifiedBox.addEventListener('toggle', () => { if (els.unifiedBox.open) fillUnified(); });

  // Synchronous execCommand copy works without a secure context; navigator.clipboard is the fallback.
  function writeClipboard(text) {
    let ok = false;
    const onCopy = (e) => { e.clipboardData.setData('text/plain', text); e.preventDefault(); ok = true; };
    document.addEventListener('copy', onCopy, true);
    try { document.execCommand('copy'); } catch (err) { ok = false; }
    document.removeEventListener('copy', onCopy, true);
    if (ok) return Promise.resolve(true);
    if (navigator.clipboard && navigator.clipboard.writeText) return navigator.clipboard.writeText(text).then(() => true, () => false);
    return Promise.resolve(false);
  }
  els.copy.addEventListener('click', () => {
    if (!tres) return;
    const t = unifiedText();
    if (!t) { els.copyStatus.textContent = 'No differences to copy.'; return; }
    const lines = t.split('\n').length - 1;
    writeClipboard(t).then((ok) => {
      els.copyStatus.textContent = ok ? 'Copied the unified diff (' + plural(lines, 'line') + ').'
        : 'Could not copy; open “Unified diff” below and copy the text from there.';
      if (!ok) { els.unifiedBox.open = true; fillUnified(); }
    });
  });

  for (const c of [els.txtWs, els.txtCase, els.txtEol, els.txtMoves]) c.addEventListener('change', () => { if (tres && textMode()) runText(); });
  els.txtView.addEventListener('change', () => {
    if (!tres || !textMode()) return;
    const k = tcur;
    renderText();
    if (k >= 0) tGo(k);
  });

  // Switching between binary and text: show loaded bytes in the new form; typed data in a
  // binary format becomes text when it decodes as valid UTF-8, typed text is kept as text.
  function setAs(text) {
    const ftext = !!text;
    els.textOpts.hidden = !ftext;
    els.modeWrap.hidden = ftext;
    if (els.binMovesWrap) els.binMovesWrap.hidden = ftext;
    for (const s of ['A', 'B']) {
      const sd = side[s];
      sd.fmt.disabled = ftext;
      sd.input.setAttribute('aria-label', ftext ? 'Text ' + s : sd.ariaBin);
      sd.input.setAttribute('placeholder', ftext ? 'Paste or type text for ' + s : sd.phBin);
      if (sd.src) { showSrc(sd); continue; }
      const v = sd.input.value;
      if (!v.trim()) continue;
      if (ftext) {
        let fmt = sd.fmt.value;
        if (fmt === 'auto') fmt = detect(v);
        if (fmt === 'text') continue;
        let bytes = null;
        try { bytes = Codec.toBytes(v.trim(), fmt); } catch (e) { bytes = null; }
        if (!bytes) continue;
        const dec = TextDiff.decode(bytes);
        if (!dec.valid) continue;
        sd.src = { bytes, name: '', note: 'The ' + (fmt === 'base64' ? 'Base64' : fmt) + ' input is shown as its ' + dec.encoding + ' text; switch back to Binary to see it as bytes.' };
        showSrc(sd);
      } else {
        sd.fmt.value = 'text';
      }
    }
    const had = ftext ? result : tres;
    if (ftext) { els.view.hidden = true; } else { els.textView.hidden = true; }
    els.prev.disabled = true;
    els.next.disabled = true;
    if (had || (ftext ? tres : result)) run();
    else { els.summary.textContent = ''; els.fallback.hidden = true; }
  }
  if (hasText) {
    els.asText.addEventListener('change', () => { if (els.asText.checked) setAs(true); });
    els.asBin.addEventListener('change', () => { if (els.asBin.checked) setAs(false); });
    if (els.asText.checked) setAs(true);
  } else if (els.asText) {
    els.asText.disabled = true;
  }

  window.AppPanels = window.AppPanels || {};
  window.AppPanels.compare = {
    loadA: (u8, name) => loadSide('A', u8, name),
    loadB: (u8, name) => loadSide('B', u8, name),
  };
})();
