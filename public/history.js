/*
 * Optional "recent inputs" history (off by default).
 *
 * When the user turns it on (History button in the header), the input of each
 * action they run (Convert, Decode, Compare, Format, Parse, Encode, a file load
 * into the hex editor / Convert / Structure) is kept in this browser's
 * localStorage, on this device only: nothing is ever sent anywhere. Turning it
 * off removes the storage key. While it is off nothing is written at all.
 *
 * The EMV crypto and Crypto tabs (keys, PINs) and the Download tab are never recorded: the
 * core rejects them (DENY_TABS) and only accepts tabs on an allow-list, whatever
 * the caller passes.
 *
 * createHistory() is pure (storage and clock injected) and UMD-exported for the
 * Node tests (test/history.test.js); the browser UI is installed only when a
 * document exists.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else {
    root.InputHistory = api;
    if (typeof document !== 'undefined') api.installUi(root);
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const KEY = 'dfc.history.v1';
  const MAX_ENTRIES = 20;
  const ENTRY_MAX = 256 * 1024; // per entry: characters of text, or bytes of a binary buffer
  const BUDGET = 2 * 1024 * 1024; // characters of the whole stored JSON
  const PREVIEW_LEN = 60;
  // Never recorded, even when add() is called directly.
  const DENY_TABS = Object.freeze(['emvcrypto', 'crypto', 'download']);
  // The only tabs that can be recorded.
  const ALLOW_TABS = Object.freeze(['convert', 'hexeditor', 'compare', 'apdu', 'tlv', 'structure', 'asn1', 'json']);
  const KINDS = ['text', 'binary', 'pair'];
  const OPT_MAX = 200; // small option strings (format, mode, tag, file name)

  const TAB_TITLES = {
    convert: 'Convert', hexeditor: 'Hex editor', compare: 'Compare', apdu: 'APDU / Card', tlv: 'TLV',
    structure: 'Structure', asn1: 'ASN.1', json: 'JSON / XML',
  };

  // ---------- base64 (no btoa / Buffer dependency) ----------
  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  function toBase64(u8) {
    let s = '';
    let i = 0;
    for (; i + 2 < u8.length; i += 3) {
      const n = (u8[i] << 16) | (u8[i + 1] << 8) | u8[i + 2];
      s += B64[n >> 18] + B64[(n >> 12) & 63] + B64[(n >> 6) & 63] + B64[n & 63];
    }
    const rest = u8.length - i;
    if (rest === 1) {
      const n = u8[i] << 16;
      s += B64[n >> 18] + B64[(n >> 12) & 63] + '==';
    } else if (rest === 2) {
      const n = (u8[i] << 16) | (u8[i + 1] << 8);
      s += B64[n >> 18] + B64[(n >> 12) & 63] + B64[(n >> 6) & 63] + '=';
    }
    return s;
  }
  function fromBase64(s) {
    const clean = String(s || '').replace(/[^A-Za-z0-9+/]/g, '');
    const out = new Uint8Array(Math.floor(clean.length * 3 / 4));
    let o = 0;
    for (let i = 0; i < clean.length; i += 4) {
      const a = B64.indexOf(clean[i]);
      const b = B64.indexOf(clean[i + 1]);
      const c = i + 2 < clean.length ? B64.indexOf(clean[i + 2]) : -1;
      const d = i + 3 < clean.length ? B64.indexOf(clean[i + 3]) : -1;
      const n = (a << 18) | ((b < 0 ? 0 : b) << 12) | ((c < 0 ? 0 : c) << 6) | (d < 0 ? 0 : d);
      if (b >= 0 && o < out.length) out[o++] = (n >> 16) & 255;
      if (c >= 0 && o < out.length) out[o++] = (n >> 8) & 255;
      if (d >= 0 && o < out.length) out[o++] = n & 255;
    }
    return out.subarray(0, o);
  }

  // ---------- helpers ----------
  function oneLine(s) { return String(s).replace(/\s+/g, ' ').trim(); }
  function cut(s, n) { return s.length > n ? s.slice(0, n - 1) + '…' : s; }
  function hexPreview(u8) {
    let s = '';
    for (let i = 0; i < u8.length && i < 20; i++) s += (i ? ' ' : '') + (u8[i] < 16 ? '0' : '') + u8[i].toString(16).toUpperCase();
    return u8.length > 20 ? s + ' …' : s;
  }
  function makePreview(kind, data) {
    if (kind === 'binary') return cut(hexPreview(data), PREVIEW_LEN);
    if (kind === 'pair') return cut('A: ' + cut(oneLine(data.a), 26) + ' | B: ' + oneLine(data.b), PREVIEW_LEN);
    return cut(oneLine(data), PREVIEW_LEN);
  }
  function cleanOpts(o) {
    const out = {};
    if (!o || typeof o !== 'object') return out;
    for (const k of Object.keys(o).slice(0, 10)) {
      if (typeof o[k] === 'string' && o[k].length <= OPT_MAX) out[k] = o[k];
    }
    return out;
  }
  function fmtSize(n) {
    if (n < 1024) return n + (n === 1 ? ' byte' : ' bytes');
    if (n < 1024 * 1024) return (n / 1024).toFixed(n < 10240 ? 1 : 0) + ' KB';
    return (n / 1048576).toFixed(1) + ' MB';
  }
  function relTime(t, now) {
    const s = Math.max(0, Math.round((now - t) / 1000));
    if (s < 45) return 'just now';
    const m = Math.round(s / 60);
    if (m < 60) return m + (m === 1 ? ' minute ago' : ' minutes ago');
    const h = Math.round(m / 60);
    if (h < 24) return h + (h === 1 ? ' hour ago' : ' hours ago');
    const d = Math.round(h / 24);
    return d + (d === 1 ? ' day ago' : ' days ago');
  }
  function isDenied(tab) {
    return typeof tab !== 'string' || DENY_TABS.includes(tab) || !ALLOW_TABS.includes(tab);
  }
  function validEntry(e) {
    return e && typeof e === 'object' && !isDenied(e.tab) && KINDS.includes(e.kind) && typeof e.id === 'string' &&
      typeof e.time === 'number' && (e.kind === 'pair' ? e.data && typeof e.data.a === 'string' && typeof e.data.b === 'string' : typeof e.data === 'string');
  }

  // ---------- core ----------
  // opts.storage: a Web Storage-like object (getItem / setItem / removeItem) or null.
  // opts.now: () => ms. All storage errors are caught; nothing is written while disabled.
  function createHistory(opts) {
    const o = opts || {};
    const storage = o.storage || null;
    const now = typeof o.now === 'function' ? o.now : () => Date.now();
    let seq = 0;

    function read() {
      if (!storage) return null;
      let raw;
      try { raw = storage.getItem(KEY); } catch (e) { return null; }
      if (raw === null || raw === undefined) return null;
      let parsed;
      try { parsed = JSON.parse(raw); } catch (e) { parsed = null; }
      const list = parsed && Array.isArray(parsed.entries) ? parsed.entries : [];
      return list.filter(validEntry).slice(0, MAX_ENTRIES);
    }
    function serialize(entries) { return JSON.stringify({ v: 1, entries }); }
    // Writes the list (newest first), dropping the oldest entries to fit the budget or on a quota
    // error, but never going below `keep` entries. Returns the entries kept, or null when nothing
    // could be written (a failed setItem leaves the stored value as it was).
    function write(entries, keep) {
      if (!storage) return null;
      const min = keep || 0;
      let list = entries.slice(0, MAX_ENTRIES);
      while (list.length > Math.max(min, 1) && serialize(list).length > BUDGET) list = list.slice(0, -1);
      for (;;) {
        try {
          storage.setItem(KEY, serialize(list));
          return list;
        } catch (e) {
          if (list.length <= min) return null;
          list = list.slice(0, -1);
        }
      }
    }

    const api = {
      KEY, MAX_ENTRIES, ENTRY_MAX, BUDGET, DENY_TABS, ALLOW_TABS,
      available() {
        if (!storage) return false;
        try { storage.getItem(KEY); return true; } catch (e) { return false; }
      },
      isEnabled() { return read() !== null; },
      // Returns true when history is on afterwards.
      enable() {
        if (read() !== null) return true;
        return write([]) !== null;
      },
      // Turning history off removes everything stored.
      disable() {
        if (!storage) return true;
        try { storage.removeItem(KEY); return true; } catch (e) { return false; }
      },
      clear() {
        if (read() === null) return true;
        return write([]) !== null;
      },
      list() { return read() || []; },
      get(id) { return (read() || []).find((e) => e.id === id) || null; },
      remove(id) {
        const list = read();
        if (list === null) return false;
        return write(list.filter((e) => e.id !== id)) !== null;
      },
      // input: { tab, kind: 'text' | 'binary' | 'pair', data, label?, opts? }
      //   text: data is a string; binary: a Uint8Array; pair: { a, b } strings.
      // Returns { ok, reason?, entry? }; reason: 'denied' | 'disabled' | 'empty' | 'invalid' | 'too-large' | 'storage'.
      add(input) {
        const inp = input || {};
        // Deny-list first: nothing about a denied tab is even looked at.
        if (isDenied(inp.tab)) return { ok: false, reason: 'denied' };
        const list = read();
        if (list === null) return { ok: false, reason: 'disabled' };
        const kind = inp.kind || 'text';
        let data;
        let size;
        if (kind === 'text') {
          if (typeof inp.data !== 'string') return { ok: false, reason: 'invalid' };
          data = inp.data;
          size = data.length;
          if (!data.trim()) return { ok: false, reason: 'empty' };
        } else if (kind === 'binary') {
          if (!(inp.data instanceof Uint8Array)) return { ok: false, reason: 'invalid' };
          size = inp.data.length;
          if (!size) return { ok: false, reason: 'empty' };
        } else if (kind === 'pair') {
          const d = inp.data || {};
          if (typeof d.a !== 'string' || typeof d.b !== 'string') return { ok: false, reason: 'invalid' };
          data = { a: d.a, b: d.b };
          size = d.a.length + d.b.length;
          if (!(d.a + d.b).trim()) return { ok: false, reason: 'empty' };
        } else {
          return { ok: false, reason: 'invalid' };
        }
        if (size > ENTRY_MAX) return { ok: false, reason: 'too-large', size };
        const preview = makePreview(kind, kind === 'binary' ? inp.data : data);
        if (kind === 'binary') data = toBase64(inp.data);
        const entry = {
          id: now().toString(36) + '-' + (seq++).toString(36) + '-' + Math.floor(Math.random() * 1e6).toString(36),
          tab: inp.tab, kind,
          label: cut(oneLine(typeof inp.label === 'string' ? inp.label : ''), OPT_MAX),
          opts: cleanOpts(inp.opts),
          preview, size, time: now(), data,
        };
        const top = list[0];
        const same = (a, b) => a.tab === b.tab && a.kind === b.kind && JSON.stringify(a.opts) === JSON.stringify(b.opts) &&
          JSON.stringify(a.data) === JSON.stringify(b.data);
        let next;
        if (top && same(top, entry)) {
          next = [Object.assign({}, top, { time: entry.time, label: entry.label || top.label })].concat(list.slice(1));
        } else {
          next = [entry].concat(list);
        }
        const kept = write(next, 1);
        if (kept === null) return { ok: false, reason: 'storage' };
        return { ok: true, entry: kept[0], deduped: next[0] !== entry };
      },
    };
    return api;
  }

  // Bytes of a stored binary entry.
  function entryBytes(e) { return e && e.kind === 'binary' ? fromBase64(e.data) : null; }

  // ---------- browser UI ----------
  function installUi(win) {
    const doc = win.document;
    const $ = (id) => doc.getElementById(id);
    let storage = null;
    try { storage = win.localStorage; } catch (e) { storage = null; }
    const hist = createHistory({ storage });
    const P = () => win.AppPanels || null;
    let restoring = false;
    let lastNote = '';

    function el(tag, cls, text) {
      const e = doc.createElement(tag);
      if (cls) e.className = cls;
      if (text !== undefined) e.textContent = text;
      return e;
    }

    // ----- header button + dialog -----
    const header = doc.querySelector('header');
    if (!header || typeof doc.createElement('dialog').showModal !== 'function') return;
    const openBtn = el('button', 'hist-open', 'History');
    openBtn.type = 'button';
    openBtn.id = 'histOpen';
    openBtn.setAttribute('aria-haspopup', 'dialog');
    openBtn.title = 'Recent inputs (off by default; stored only in this browser)';
    const h1 = header.querySelector('h1');
    if (h1 && h1.nextSibling) header.insertBefore(openBtn, h1.nextSibling); else header.appendChild(openBtn);

    const dlg = el('dialog', 'hist-dialog');
    dlg.id = 'histDialog';
    dlg.setAttribute('aria-labelledby', 'histTitle');
    const head = el('div', 'hist-head');
    const title = el('h2', null, 'Recent inputs');
    title.id = 'histTitle';
    const closeBtn = el('button', null, 'Close');
    closeBtn.type = 'button';
    closeBtn.id = 'histClose';
    head.append(title, closeBtn);

    const toggleLabel = el('label', 'hist-toggle');
    const toggle = el('input');
    toggle.type = 'checkbox';
    toggle.id = 'histEnable';
    toggle.setAttribute('aria-describedby', 'histExplain');
    toggleLabel.append(toggle, doc.createTextNode(' Remember recent inputs on this device'));
    const explain = el('p', 'muted hist-explain', 'Off by default. When on, the input of each action you run (Convert, Decode, Compare, Format, ' +
      'Parse, Encode, a file loaded into the hex editor) is stored only in this browser\'s localStorage on this device and is never sent anywhere. ' +
      'At most ' + MAX_ENTRIES + ' entries are kept, newest first; inputs over ' + (ENTRY_MAX / 1024) + ' KB are not remembered. ' +
      'The EMV crypto, Crypto and Download tabs are never recorded. Turning this off deletes everything stored.');
    explain.id = 'histExplain';
    const note = el('p', 'muted hist-note');
    note.id = 'histNote';
    note.setAttribute('aria-live', 'polite');
    const listHead = el('h3', 'hist-list-head', 'Entries');
    listHead.id = 'histListHead';
    const list = el('ul', 'hist-list');
    list.id = 'histList';
    list.setAttribute('aria-labelledby', 'histListHead');
    const empty = el('p', 'muted', 'No recent inputs.');
    empty.id = 'histEmpty';
    const foot = el('div', 'row hist-foot');
    const clearBtn = el('button', null, 'Clear history');
    clearBtn.type = 'button';
    clearBtn.id = 'histClear';
    foot.append(clearBtn);
    dlg.append(head, toggleLabel, explain, note, listHead, list, empty, foot);
    doc.body.appendChild(dlg);

    function setNote(t) { note.textContent = t || ''; }

    function render() {
      const on = hist.isEnabled();
      toggle.checked = on;
      const entries = on ? hist.list() : [];
      list.replaceChildren();
      const t = Date.now();
      for (const e of entries) {
        const li = el('li', 'hist-item');
        li.dataset.id = e.id;
        const meta = el('div', 'hist-meta');
        meta.append(el('strong', null, TAB_TITLES[e.tab] || e.tab));
        if (e.label) meta.append(doc.createTextNode(' · ' + e.label));
        meta.append(el('span', 'muted', ' · ' + fmtSize(e.size) + ' · ' + relTime(e.time, t)));
        const pre = el('code', 'hist-preview', e.preview);
        const btns = el('div', 'hist-btns');
        const r = el('button', 'hist-restore', 'Restore');
        r.type = 'button';
        r.dataset.act = 'restore';
        r.setAttribute('aria-label', 'Restore ' + (TAB_TITLES[e.tab] || e.tab) + ' input: ' + e.preview);
        const d = el('button', 'hist-del', 'Delete');
        d.type = 'button';
        d.dataset.act = 'delete';
        d.setAttribute('aria-label', 'Delete ' + (TAB_TITLES[e.tab] || e.tab) + ' input: ' + e.preview);
        btns.append(r, d);
        li.append(meta, pre, btns);
        list.appendChild(li);
      }
      list.hidden = !entries.length;
      listHead.hidden = !entries.length;
      empty.hidden = !!entries.length;
      empty.textContent = on ? 'No recent inputs yet.' : 'History is off: nothing is stored.';
      clearBtn.disabled = !entries.length;
    }

    openBtn.addEventListener('click', () => {
      if (!hist.available()) setNote('This browser does not allow localStorage here, so history is not available.');
      else setNote(lastNote);
      render();
      dlg.showModal();
    });
    closeBtn.addEventListener('click', () => dlg.close());
    dlg.addEventListener('click', (e) => { if (e.target === dlg) dlg.close(); }); // backdrop
    toggle.addEventListener('change', () => {
      if (toggle.checked) {
        if (hist.enable()) setNote('History is on. Inputs are stored only in this browser.');
        else setNote('Could not turn history on: localStorage is not available or full.');
      } else {
        hist.disable();
        lastNote = '';
        setNote('History is off. Everything stored was deleted.');
      }
      render();
    });
    clearBtn.addEventListener('click', () => {
      hist.clear();
      setNote('History cleared.');
      render();
      toggle.focus();
    });
    list.addEventListener('click', (e) => {
      const b = e.target.closest('button[data-act]');
      if (!b) return;
      const li = b.closest('li');
      const id = li && li.dataset.id;
      if (!id) return;
      if (b.dataset.act === 'delete') {
        const items = [...list.children];
        const i = items.indexOf(li);
        hist.remove(id);
        setNote('Entry deleted.');
        render();
        const next = list.children[Math.min(i, list.children.length - 1)];
        (next ? next.querySelector('.hist-del') : toggle).focus();
        return;
      }
      const entry = hist.get(id);
      if (!entry) { render(); return; }
      dlg.close();
      restore(entry);
    });

    // ----- recording -----
    function record(input) {
      if (restoring || !hist.isEnabled()) return;
      const r = hist.add(input);
      if (r.reason === 'too-large') lastNote = 'The last ' + (TAB_TITLES[input.tab] || input.tab) + ' input (' + fmtSize(r.size) + ') was too large to remember.';
      else if (r.reason === 'storage') lastNote = 'The last input could not be stored (localStorage is full or not available).';
      else if (r.ok) lastNote = '';
    }
    const val = (id) => { const e = $(id); return e ? e.value : ''; };
    const hasError = (id) => { const e = $(id); return !!(e && e.textContent.trim()); };
    const buf = () => (win.AppBuffer && win.AppBuffer.get()) || new Uint8Array(0);

    const actions = {
      convert() {
        if (hasError('inputError')) return;
        record({ tab: 'convert', kind: 'text', data: val('input'), label: 'Convert', opts: { format: val('inFormat'), form: $('inForm') && $('inForm').checked ? '1' : '' } });
      },
      heFromInput() {
        if (hasError('inputError')) return;
        record({ tab: 'hexeditor', kind: 'text', data: val('input'), label: 'Load from Convert input', opts: { format: val('inFormat') } });
      },
      compare() {
        record({ tab: 'compare', kind: 'pair', data: { a: val('cmpInA'), b: val('cmpInB') }, label: 'Compare', opts: { fmtA: val('cmpFmtA'), fmtB: val('cmpFmtB') } });
      },
      apdu() {
        record({ tab: 'apdu', kind: 'text', data: val('apduInput'), label: 'Decode', opts: { mode: val('apduMode'), tag: val('apduTag') } });
      },
      tlvDecode() {
        record({ tab: 'tlv', kind: 'text', data: val('tlvInput'), label: 'TLV decode', opts: { mode: 'decode', format: val('tlvInFormat') } });
      },
      tlvEncode() {
        record({ tab: 'tlv', kind: 'text', data: val('tlvJson'), label: 'TLV encode', opts: { mode: 'encode' } });
      },
      json() {
        if (hasError('jsonError')) return;
        record({ tab: 'json', kind: 'text', data: val('jsonText'), label: /^\s*</.test(val('jsonText')) ? 'XML' : 'JSON' });
      },
      structure() {
        const name = (win.AppBuffer && win.AppBuffer.name && win.AppBuffer.name()) || '';
        record({ tab: 'structure', kind: 'binary', data: buf(), label: name || 'Structure parse', opts: { format: val('stFormat'), name } });
      },
      asn1() {
        if (hasError('asn1Error')) return;
        record({ tab: 'asn1', kind: 'text', data: val('asn1Input'), label: 'ASN.1 decode' });
      },
    };
    const CLICK = {
      convertBtn: 'convert', heFromInput: 'heFromInput', cmpCompare: 'compare', apduDecodeBtn: 'apdu', apduFromInput: 'apdu', apduExampleReload: 'apdu',
      tlvDecodeBtn: 'tlvDecode', tlvEncodeBtn: 'tlvEncode', jsonFormat: 'json', jsonMinify: 'json', jsonValidate: 'json',
      stParse: 'structure', asn1Decode: 'asn1',
    };
    const CTRL_ENTER = { input: 'convert', cmpInA: 'compare', cmpInB: 'compare', apduInput: 'apdu', asn1Input: 'asn1' };
    const CHANGE = { apduExample: 'apdu', asn1Example: 'asn1' };
    // Bubble phase on the document: the tab's own handler has already run (results and errors are in place).
    function run(name) { try { actions[name](); } catch (e) { /* history must never break the app */ } }
    doc.addEventListener('click', (e) => {
      const b = e.target && e.target.closest && e.target.closest('button');
      if (b && CLICK[b.id] && !b.disabled) run(CLICK[b.id]);
    });
    doc.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && e.target && CTRL_ENTER[e.target.id]) run(CTRL_ENTER[e.target.id]);
    });
    doc.addEventListener('change', (e) => {
      if (e.target && CHANGE[e.target.id]) run(CHANGE[e.target.id]);
    });
    // Files loaded into the working buffer (Convert / hex editor / Structure file inputs, drag and drop).
    if (win.AppBuffer && typeof win.AppBuffer.onChange === 'function') {
      win.AppBuffer.onChange((u8, source) => {
        if (source !== 'file' && source !== 'structure') return;
        if (restoring || !hist.isEnabled()) return;
        const name = (win.AppBuffer.name && win.AppBuffer.name()) || '';
        const data = u8.slice();
        // The tab is switched after the load (drop.js): look once it has settled.
        setTimeout(() => {
          const t = P() && P().activeTab ? P().activeTab() : '';
          const tab = t === 'convert' || t === 'structure' ? t : 'hexeditor';
          record({ tab, kind: 'binary', data, label: name ? 'File ' + name : 'File', opts: tab === 'structure' ? { format: val('stFormat'), name } : { name } });
        }, 0);
      });
    }

    // ----- restore -----
    function setVal(id, v) {
      const e = $(id);
      if (!e || typeof v !== 'string') return;
      if (e.tagName === 'SELECT' && ![...e.options].some((o) => o.value === v)) return;
      e.value = v;
    }
    function typed(id, v) {
      setVal(id, v);
      const e = $(id);
      if (e) e.dispatchEvent(new win.Event('input', { bubbles: true }));
    }
    function restore(e) {
      const p = P();
      if (!p || isDenied(e.tab)) return;
      const o = e.opts || {};
      restoring = true;
      try {
        if (e.kind === 'binary') {
          const b = entryBytes(e);
          const tab = e.tab === 'convert' || e.tab === 'structure' ? e.tab : 'hexeditor';
          if (tab === 'structure' && o.format) setVal('stFormat', o.format);
          if (p[tab] && p[tab].load) p[tab].load(b, o.name || 'restored.bin');
        } else if (e.tab === 'convert' || e.tab === 'hexeditor') {
          p.showTab('convert');
          setVal('inFormat', o.format || 'auto');
          if ($('inForm')) $('inForm').checked = o.form === '1';
          typed('input', e.data);
          if ($('inFormat')) $('inFormat').dispatchEvent(new win.Event('change', { bubbles: true }));
          $('convertBtn').click();
          if (e.tab === 'hexeditor') p.showTab('hexeditor');
        } else if (e.kind === 'pair') {
          p.showTab('compare');
          setVal('cmpFmtA', o.fmtA);
          setVal('cmpFmtB', o.fmtB);
          typed('cmpInA', e.data.a);
          typed('cmpInB', e.data.b);
          $('cmpCompare').click();
        } else if (e.tab === 'apdu') {
          setVal('apduTag', o.tag || '');
          p.apdu.load(e.data, o.mode || 'auto');
        } else if (e.tab === 'tlv' && o.mode === 'encode') {
          p.showTab('tlv');
          setVal('tlvJson', e.data);
          $('tlvEncodeBtn').click();
        } else if (e.tab === 'tlv') {
          p.tlv.load(e.data, o.format || 'auto');
        } else if (e.tab === 'json') {
          p.json.load(e.data);
        } else if (e.tab === 'asn1') {
          p.showTab('asn1');
          typed('asn1Input', e.data);
          $('asn1Decode').click();
        }
        if (p.status) p.status('Restored ' + (TAB_TITLES[e.tab] || e.tab) + ' input from history');
      } finally {
        restoring = false;
      }
    }
  }

  return { createHistory, installUi, toBase64, fromBase64, entryBytes, relTime, fmtSize, isDenied, KEY, MAX_ENTRIES, ENTRY_MAX, BUDGET, DENY_TABS, ALLOW_TABS };
});
