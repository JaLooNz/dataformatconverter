/*
 * Structure tab: identifies binary file formats and shows them as a field
 * tree with byte ranges (Kaitai Struct parsers, see lib/kaitai/README.md).
 *
 * Works on the shared buffer (window.AppBuffer). Detection and parsing run
 * in a Web Worker (lib/kaitai/structure-worker.js) that is terminated when it
 * takes too long; if workers are unavailable the same code runs on the page.
 * DOM content is built with textContent only.
 */
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const panel = $('tab-structure');
  if (!panel || typeof AppBuffer === 'undefined' || typeof KaitaiFormats === 'undefined') return;

  const WORKER_URL = 'lib/kaitai/structure-worker.js';
  const TIMEOUT_MS = 20000;
  const UI_LIMITS = { maxFields: 20000, timeMs: 6000 };
  const hasViews = typeof FieldTree !== 'undefined' && typeof HexView !== 'undefined';

  const els = {
    format: $('stFormat'), parse: $('stParse'), file: $('stFile'), showBytes: $('stShowBytes'),
    info: $('stInfo'), detected: $('stDetected'), errors: $('stErrors'), view: $('stView'),
    tree: $('stTree'), pane: $('stHexPane'), hex: $('stHex'), cap: $('stHexCap'), status: $('stHexStatus'),
  };

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }
  const hexOff = (n) => '0x' + n.toString(16).toUpperCase();
  const plural = (n, w) => n + ' ' + w + (n === 1 ? '' : 's');
  const posOf = (f) => (f && typeof f.offset === 'number' && typeof f.length === 'number' ? f : null);

  // ---------- format selector ----------
  (function fillFormats() {
    const byCat = new Map();
    for (const f of KaitaiFormats.list()) {
      if (!byCat.has(f.category)) byCat.set(f.category, []);
      byCat.get(f.category).push(f);
    }
    for (const [cat, list] of byCat) {
      const g = el('optgroup');
      g.label = cat;
      list.sort((a, b) => a.title.localeCompare(b.title));
      for (const f of list) {
        const o = el('option', null, f.title + ' (' + f.id + ')');
        o.value = f.id;
        g.appendChild(o);
      }
      els.format.appendChild(g);
    }
  })();

  // ---------- state ----------
  let bytes = new Uint8Array(0);
  let filename = '';
  let lastConvertFile = '';
  let stale = true;
  let seq = 0;
  let worker = null;
  let workerBusy = false;
  let workerFailed = typeof Worker === 'undefined';
  let timer = null;
  let pending = null; // { seq, resolve, reject }
  let tree = null;
  // Outline panel beside the tree, with the tree's context menu (lib/outline.js)
  const outline = typeof Outline !== 'undefined' && typeof OutlineModel !== 'undefined' ? Outline.forFieldTree({
    host: els.view, id: 'stOutline', label: 'File structure outline', treeContainer: els.tree, getTree: () => tree,
    status: (m, e) => { const p = window.AppPanels; if (p && typeof p.status === 'function') p.status(m, e); },
  }) : null;
  let hv = null;
  let fields = [];
  let selLine = '';
  let reparseTimer = null;

  const isActive = () => panel.classList.contains('active');

  // ---------- worker ----------
  function killWorker() {
    if (worker) worker.terminate();
    worker = null;
    workerBusy = false;
    clearTimeout(timer);
  }
  function getWorker() {
    if (worker && !workerBusy) return worker;
    killWorker();
    worker = new Worker(WORKER_URL);
    worker.addEventListener('message', (ev) => {
      const m = ev.data || {};
      if (!pending || m.seq !== pending.seq) return;
      const p = pending;
      pending = null;
      workerBusy = false;
      clearTimeout(timer);
      if (m.ok) p.resolve(m); else p.reject(new Error(m.error || 'worker error'));
    });
    worker.addEventListener('error', (ev) => {
      ev.preventDefault();
      const p = pending;
      pending = null;
      killWorker();
      if (p) p.reject(new Error(ev.message || 'the parser stopped unexpectedly (out of memory?)'));
    });
    return worker;
  }
  function runInWorker(msg) {
    return new Promise((resolve, reject) => {
      if (pending) pending.reject(Object.assign(new Error('cancelled'), { cancelled: true }));
      let w;
      try { w = getWorker(); } catch (e) { workerFailed = true; reject(Object.assign(e, { noWorker: true })); return; }
      pending = { seq: msg.seq, resolve, reject };
      workerBusy = true;
      clearTimeout(timer);
      timer = setTimeout(() => {
        const p = pending;
        pending = null;
        killWorker();
        if (p) p.reject(new Error('Parsing took longer than ' + TIMEOUT_MS / 1000 + ' s and was stopped. The file may be too large or malformed for this format.'));
      }, TIMEOUT_MS);
      const copy = bytes.slice().buffer;
      w.postMessage(Object.assign({}, msg, { bytes: copy }), [copy]);
    });
  }

  // Fallback without workers: same core on the page (parsers loaded with <script>).
  async function runOnPage(msg) {
    const core = window.StructureCore;
    if (!core) throw new Error('parser core failed to load');
    const opts = Object.assign({ filename: msg.filename }, UI_LIMITS);
    const detected = core.detect(bytes, opts);
    if (msg.format && msg.format !== 'auto') {
      await KaitaiFormats.load(msg.format);
      const r = core.parse(msg.format, bytes, opts);
      return Object.assign(r, { id: msg.format, detected });
    }
    for (const d of detected.slice(0, 3)) await KaitaiFormats.load(d.id);
    const r = core.autoParse(bytes, opts);
    return r;
  }

  // ---------- rendering ----------
  function setLine(t) { els.status.textContent = t; }
  function describePath(path) { return path.map((f) => f.name).join(' › '); }

  function ensureHex() {
    if (hv || !hasViews) return;
    hv = HexView.create(els.hex, { label: 'File bytes', onHover: onHexHover, onSelect: onHexSelect });
  }
  // Deepest field gets `main`; ancestors that do not span the whole file get `anc`.
  function ranges(path, main, anc) {
    const out = [{ cls: main, start: 0, end: 0 }, { cls: anc, start: 0, end: 0 }];
    const last = posOf(path[path.length - 1]);
    if (last) out.push({ cls: main, start: last.offset, end: last.offset + Math.max(1, last.length) });
    for (let i = 0; i < path.length - 1; i++) {
      const a = posOf(path[i]);
      if (a && !(a.offset === 0 && a.length >= bytes.length)) out.push({ cls: anc, start: a.offset, end: a.offset + a.length });
    }
    return out;
  }
  function onTreeSelect(field, path) {
    if (!hv) return;
    hv.highlight(ranges(path, 'hl-primary', 'hl-secondary'));
    const p = posOf(field);
    if (p) {
      if (hv.setCursor) hv.setCursor(p.offset); else hv.scrollTo(p.offset);
      selLine = 'Selected: ' + describePath(path) + ' — ' + plural(p.length, 'byte') + ' at ' + hexOff(p.offset);
    } else {
      selLine = 'Selected: ' + describePath(path) + ' — computed or decoded value, no position in the file';
    }
    setLine(selLine);
  }
  function onTreeHover(field) {
    if (!hv) return;
    const p = posOf(field);
    hv.highlight([{ cls: 'hl-hover', start: p ? p.offset : 0, end: p ? p.offset + Math.max(1, p.length) : 0 }, { cls: 'hl-hover-anc', start: 0, end: 0 }]);
  }
  function onHexHover(off) {
    if (!tree || !hv) return;
    if (off === null || off === undefined) {
      tree.hoverByOffset(null);
      hv.highlight([{ cls: 'hl-hover', start: 0, end: 0 }, { cls: 'hl-hover-anc', start: 0, end: 0 }]);
      setLine(selLine);
      return;
    }
    const path = tree.hoverByOffset(off) || [];
    hv.highlight(ranges(path, 'hl-hover', 'hl-hover-anc'));
    const b = bytes[off];
    setLine(hexOff(off) + ' = ' + (b < 16 ? '0' : '') + b.toString(16).toUpperCase() + ': ' + (path.length ? describePath(path) : 'not part of a parsed field'));
  }
  function onHexSelect(off) {
    if (!tree) return;
    if (!tree.selectByOffset(off)) setLine(hexOff(off) + ': not part of a parsed field');
  }

  function applyToggle() {
    const on = els.showBytes.checked;
    els.pane.hidden = !on;
    els.view.classList.toggle('no-hex', !on);
  }
  els.showBytes.addEventListener('change', applyToggle);

  function clearTree() {
    if (tree) tree.destroy();
    tree = null;
    if (outline) outline.clear();
    fields = [];
    els.tree.textContent = '';
    setLine('');
  }

  function showDetected(list, usedId) {
    els.detected.textContent = '';
    if (!list || !list.length) return;
    els.detected.appendChild(el('span', 'muted', 'Detected:'));
    for (const d of list.slice(0, 6)) {
      const b = el('button', 'st-cand' + (d.id === usedId ? ' st-used' : ''));
      b.type = 'button';
      b.dataset.id = d.id;
      b.title = d.reason;
      b.appendChild(el('span', null, d.title));
      b.appendChild(el('span', 'st-conf', Math.round(d.confidence * 100) + '%'));
      if (d.id === usedId) b.setAttribute('aria-current', 'true');
      els.detected.appendChild(b);
    }
  }

  function showErrors(errors, notes) {
    els.errors.textContent = '';
    for (const n of notes || []) els.errors.appendChild(el('p', 'st-note', n));
    for (const e of errors || []) {
      const p = el('p', e.severity === 'warn' ? 'st-warn' : 'st-error');
      p.appendChild(document.createTextNode(e.message));
      if (typeof e.offset === 'number') {
        p.appendChild(document.createTextNode(' '));
        const a = el('button', 'st-goto', 'at ' + hexOff(e.offset));
        a.type = 'button';
        a.dataset.offset = String(e.offset);
        a.title = 'Show this offset';
        p.appendChild(a);
      }
      els.errors.appendChild(p);
    }
  }

  els.errors.addEventListener('click', (e) => {
    const b = e.target.closest && e.target.closest('.st-goto');
    if (!b) return;
    const off = parseInt(b.dataset.offset, 10);
    if (hv) hv.scrollTo(off);
    if (tree && !tree.selectByOffset(off) && hv) {
      hv.highlight([{ cls: 'hl-primary', start: off, end: off + 1 }, { cls: 'hl-secondary', start: 0, end: 0 }]);
    }
  });
  els.detected.addEventListener('click', (e) => {
    const b = e.target.closest && e.target.closest('.st-cand');
    if (!b) return;
    els.format.value = b.dataset.id;
    parse();
  });

  function render(res) {
    clearTree();
    const entry = res.id ? KaitaiFormats.get(res.id) : null;
    const notes = [];
    if (!res.id) {
      notes.push(bytes.length ? 'No known format signature found in these ' + plural(bytes.length, 'byte') + '. Choose a format from the list to parse them anyway.' : '');
    }
    showDetected(res.detected, res.id);
    showErrors(res.errors, notes.filter(Boolean));
    if (!res.id) {
      els.view.hidden = true;
      els.info.textContent = '';
      return;
    }
    els.info.textContent = 'Parsed as ' + (entry ? entry.title : res.id) + (res.stats ? ' — ' + plural(res.stats.fields, 'field') + ' in ' + res.stats.ms + ' ms' : '') +
      (entry ? ' · spec license ' + entry.license + ' · ' + entry.sourceUrl : '');
    fields = res.fields || [];
    if (!hasViews) { els.tree.textContent = 'Viewer failed to load.'; return; }
    ensureHex();
    els.view.hidden = false;
    applyToggle();
    hv.setBytes(bytes);
    els.cap.textContent = plural(bytes.length, 'byte');
    selLine = 'Hover a byte to see its field; click a field or a byte to select it.';
    tree = FieldTree.render(els.tree, fields, { openDepth: 2, label: 'File structure', onSelect: onTreeSelect, onHover: onTreeHover });
    if (outline) outline.setNodes(OutlineModel.fromFields(fields, { depth: 4 }));
    setLine(selLine);
  }

  function setBusy(on, text) {
    els.parse.disabled = on;
    panel.classList.toggle('st-busy', on);
    if (on) els.info.textContent = text || 'Parsing…';
  }

  async function parse() {
    stale = false;
    clearTimeout(reparseTimer);
    bytes = AppBuffer.get() || new Uint8Array(0);
    const my = ++seq;
    if (!bytes.length) {
      if (pending) { const p = pending; pending = null; killWorker(); p.reject(Object.assign(new Error('cancelled'), { cancelled: true })); }
      clearTree();
      els.view.hidden = true;
      showDetected([], null);
      showErrors([], ['The buffer is empty. Load a file here or in the Convert tab.']);
      els.info.textContent = '';
      setBusy(false);
      return;
    }
    setBusy(true, 'Parsing ' + plural(bytes.length, 'byte') + '…');
    // Let the browser paint the busy state before any heavy work.
    await new Promise((r) => setTimeout(r, 0));
    const msg = { seq: my, cmd: 'parse', format: els.format.value, filename, limits: UI_LIMITS };
    let res;
    try {
      if (!workerFailed) {
        try { res = await runInWorker(msg); } catch (e) {
          if (!e.noWorker) throw e;
          res = await runOnPage(msg);
        }
      } else {
        res = await runOnPage(msg);
      }
    } catch (e) {
      if (e && e.cancelled) return;
      if (my !== seq) return;
      setBusy(false);
      clearTree();
      els.view.hidden = true;
      els.info.textContent = '';
      showErrors([{ message: String(e && e.message || e) }]);
      return;
    }
    if (my !== seq) return;
    els.info.textContent = 'Rendering…';
    await new Promise((r) => setTimeout(r, 0));
    if (my !== seq) return;
    setBusy(false);
    render(res);
  }

  // ---------- events ----------
  els.parse.addEventListener('click', parse);
  els.format.addEventListener('change', parse);

  els.file.addEventListener('change', (e) => {
    const f = e.target.files && e.target.files[0];
    if (!f) return;
    const reader = new FileReader();
    reader.onload = () => {
      filename = f.name;
      AppBuffer.set(new Uint8Array(reader.result), 'structure');
      // onChange triggers the parse
    };
    reader.onerror = () => showErrors([{ message: 'Could not read ' + f.name }]);
    reader.readAsArrayBuffer(f);
    e.target.value = '';
  });

  // Remember the name of a file loaded in the Convert tab (extension hint).
  // Capture phase: that handler clears the input after reading it.
  document.addEventListener('change', (e) => {
    const t = e.target;
    if (t && t.id === 'fileInput' && t.files && t.files[0]) lastConvertFile = t.files[0].name;
  }, true);

  AppBuffer.onChange((u8, source) => {
    if (source === 'file') filename = (AppBuffer.name && AppBuffer.name()) || lastConvertFile;
    else if (source !== 'structure') filename = '';
    stale = true;
    if (isActive()) {
      clearTimeout(reparseTimer);
      reparseTimer = setTimeout(parse, 250);
    }
  });

  // Parse when the tab is shown and the buffer changed since the last parse.
  new MutationObserver(() => {
    if (isActive() && stale) parse();
  }).observe(panel, { attributes: true, attributeFilter: ['class'] });
  if (isActive() && stale) parse();
})();
