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

  const els = {
    compare: $('cmpCompare'), swap: $('cmpSwap'), mode: $('cmpMode'), prev: $('cmpPrev'), next: $('cmpNext'),
    summary: $('cmpSummary'), fallback: $('cmpFallback'), view: $('cmpView'), cur: $('cmpCur'),
    list: $('cmpList'), listNote: $('cmpListNote'), listWrap: $('cmpListWrap'),
  };
  const side = {};
  for (const s of ['A', 'B']) {
    side[s] = {
      name: s, input: $('cmpIn' + s), fmt: $('cmpFmt' + s), file: $('cmpFile' + s), buf: $('cmpBuf' + s),
      note: $('cmpNote' + s), err: $('cmpErr' + s), det: $('cmpDet' + s), host: $('cmpPane' + s),
      loaded: null, loadedName: '',
    };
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
  function hasData(sd) { return !!(sd.loaded || sd.input.value.trim()); }

  function load(sd, u8, name) {
    const b = u8 instanceof Uint8Array ? u8 : new Uint8Array(u8 || 0);
    setErr(sd, '');
    sd.det.textContent = '';
    sd.loadedName = name || '';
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
    sd.input.addEventListener('input', () => { if (sd.loaded) { sd.loaded = null; setNote(sd, ''); } });
    sd.input.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } });
    sd.file.addEventListener('change', (e) => {
      const f = e.target.files && e.target.files[0];
      if (!f) return;
      const reader = new FileReader();
      reader.onload = () => { load(sd, new Uint8Array(reader.result), f.name); if (result || hasData(side[s === 'A' ? 'B' : 'A'])) run(); };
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
        const v = bytes[idx];
        b.textContent = HEX[v];
        a.textContent = ASC[v];
        b.className = 'hv-b' + cls;
        a.className = 'hv-c' + cls;
      }
      r._off.textContent = firstOff >= 0 ? firstOff.toString(16).toUpperCase().padStart(8, '0') : '        ';
      r._mark.textContent = anyCur ? '▶' : anyDiff ? '•' : ' ';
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
  function describeOp(o) {
    const len = o.kind === 'insert' ? o.bLen : o.aLen;
    return plural(len, 'byte') + ' ' + KIND_WORD[o.kind] + ' at A ' + hexOff(o.aStart) + ', B ' + hexOff(o.bStart);
  }
  function go(k, scroll) {
    if (!diffIdx.length) return;
    cur = Math.max(0, Math.min(diffIdx.length - 1, k));
    const oi = diffIdx[cur];
    const o = result.ops[oi];
    if (scroll !== false) scrollToSlot(slotStart[oi]);
    repaint();
    els.cur.textContent = 'Difference ' + num(cur + 1) + ' of ' + num(diffIdx.length) + ': ' + describeOp(o);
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
  els.next.addEventListener('click', next);
  els.prev.addEventListener('click', prev);
  panel.addEventListener('keydown', (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey || !result) return;
    const t = e.target;
    const tag = t && t.tagName ? t.tagName.toLowerCase() : '';
    if (tag === 'textarea' || tag === 'select' || (tag === 'input' && !/^(checkbox|radio|button|file)$/i.test(t.type || 'text'))) return;
    if (e.key === 'n' || e.key === 'N') { e.preventDefault(); next(); }
    else if (e.key === 'p' || e.key === 'P') { e.preventDefault(); prev(); }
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
      frag.appendChild(tr);
    }
    els.list.appendChild(frag);
    els.listWrap.hidden = diffIdx.length === 0;
    els.listNote.textContent = diffIdx.length > LIST_MAX
      ? 'Showing the first ' + num(LIST_MAX) + ' of ' + num(diffIdx.length) + ' differences; Next / Previous reach all of them.' : '';
  }
  els.list.addEventListener('click', (e) => {
    const b = e.target.closest && e.target.closest('.cmp-go');
    if (!b) return;
    go(parseInt(b.dataset.k, 10) || 0);
  });

  // ---------- compare ----------
  function summaryText(r) {
    const s = r.stats;
    const sizes = 'A: ' + plural(r.aLength, 'byte') + ', B: ' + plural(r.bLength, 'byte');
    if (r.identical) return 'A and B are identical (' + plural(r.aLength, 'byte') + ').';
    return sizes + ' — ' + plural(s.differences, 'difference') + ': ' + num(s.changed) + ' changed, ' + num(s.inserted) +
      ' inserted, ' + num(s.deleted) + ' deleted, ' + num(s.equal) + ' equal. First difference at A ' + hexOff(s.firstDiff.a) +
      ', B ' + hexOff(s.firstDiff.b) + '. (' + (r.mode === 'aligned' ? 'aligned' : 'positional') + ', ' +
      (r.timeMs < 1 ? '<1' : Math.round(r.timeMs)) + ' ms)';
  }

  function run() {
    const a = bytesOf(side.A);
    const b = bytesOf(side.B);
    if (!a || !b) return;
    if (!a.length && !b.length) {
      setErr(side.A, 'Enter or load data for A and B.');
      return;
    }
    aBytes = a;
    bBytes = b;
    result = ByteDiff.diff(a, b, { mode: els.mode.value });
    buildModel();
    cur = -1;
    els.summary.textContent = summaryText(result);
    els.fallback.textContent = result.fallback;
    els.fallback.hidden = !result.fallback;
    els.view.hidden = false;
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
    els.cur.textContent = diffIdx.length ? 'Press Next difference (or n) to step through the ' + plural(diffIdx.length, 'difference') + '.' : '';
  }
  els.compare.addEventListener('click', run);
  els.mode.addEventListener('change', () => { if (result) run(); });

  els.swap.addEventListener('click', () => {
    const A = side.A;
    const B = side.B;
    for (const k of ['loaded', 'loadedName']) { const t = A[k]; A[k] = B[k]; B[k] = t; }
    let t = A.input.value; A.input.value = B.input.value; B.input.value = t;
    t = A.fmt.value; A.fmt.value = B.fmt.value; B.fmt.value = t;
    t = A.note.textContent; setNote(A, B.note.textContent); setNote(B, t);
    setErr(A, ''); setErr(B, '');
    if (result) run();
  });

  function loadSide(s, u8, name) {
    load(side[s], u8, name);
    if (window.AppPanels && typeof window.AppPanels.showTab === 'function' && window.AppPanels.activeTab() !== 'compare') window.AppPanels.showTab('compare');
    if (hasData(side[s === 'A' ? 'B' : 'A'])) run();
  }
  window.AppPanels = window.AppPanels || {};
  window.AppPanels.compare = {
    loadA: (u8, name) => loadSide('A', u8, name),
    loadB: (u8, name) => loadSide('B', u8, name),
  };
})();
