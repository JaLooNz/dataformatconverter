/*
 * Crypto tab: hashes, block ciphers (AES, DES / TDES, SM4), MACs, RSA, ECC (ECDSA, EC-SDSA,
 * SM2, ECDH, point compression).
 *
 * Libraries: lib/hashes.js (CryptoHash), lib/symcrypto.js (SymCrypto), lib/rsa.js (RsaCrypto),
 * lib/ecc.js (EccCrypto). A section whose library is missing says so instead of breaking the tab.
 *
 * Input data is shared by every operation: typed data (hex, UTF-8 text or Base64) or the working
 * buffer (window.AppBuffer): the whole buffer, the hex editor selection or an offset + length.
 * Byte outputs can be copied as hex, made the working buffer, or spliced back into the buffer in
 * place of the input range (before + output + after).
 *
 * Keys stay in this page: they are kept only in the input fields and in memory, never stored (no
 * Web Storage, cookies, IndexedDB or URL), sent or logged; History (history.js) denies this tab.
 * "Clear keys" and pagehide empty every key field and every result. DOM content is set with
 * textContent only; no network access.
 */
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const panel = $('tab-crypto');
  const host = $('crOps');
  if (!panel || !host || typeof Codec === 'undefined') return;

  const HEX_SHOW_MAX = 64 * 1024; // output bytes shown as hex in a result box
  const PREVIEW = 16; // bytes in the input preview
  const lib = (name) => (typeof window[name] !== 'undefined' ? window[name] : null);

  const num = (n) => n.toLocaleString('en-US');
  const plural = (n, w) => num(n) + ' ' + w + (n === 1 ? '' : 's');
  const hexOff = (n) => '0x' + n.toString(16).toUpperCase();
  const toHex = (u8, sep) => Codec.bytesToHex(u8, sep === undefined ? ' ' : sep);
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }
  function status(msg, isError) {
    const p = window.AppPanels;
    if (p && typeof p.status === 'function') p.status(msg, isError);
  }
  const errMsg = (e) => String((e && e.message) || e || 'Unknown error');
  function u8(x) {
    if (x instanceof Uint8Array) return x;
    if (x instanceof ArrayBuffer) return new Uint8Array(x);
    if (ArrayBuffer.isView(x)) return new Uint8Array(x.buffer, x.byteOffset, x.byteLength);
    if (Array.isArray(x)) return Uint8Array.from(x);
    if (typeof x === 'string' && /^[0-9a-fA-F\s]*$/.test(x) && x.replace(/\s/g, '').length % 2 === 0) return Codec.hexToBytes(x);
    return null;
  }
  // Hex field -> bytes. '' gives an empty array (or an error when required).
  function hexField(v, name, required) {
    const s = String(v || '').trim();
    if (!s) {
      if (required) throw new Error(name + ' is required');
      return new Uint8Array(0);
    }
    try { return Codec.hexToBytes(s); } catch (e) { throw new Error(name + ': ' + errMsg(e)); }
  }
  function intField(v, name, def) {
    const s = String(v || '').trim();
    if (!s) return def;
    if (!/^\d+$/.test(s)) throw new Error(name + ' must be a whole number of bytes');
    return parseInt(s, 10);
  }

  // ---------- shared input ----------
  const inp = {};
  for (const id of ['crSrcTyped', 'crSrcBuf', 'crTypedBox', 'crBufBox', 'crInFmt', 'crIn', 'crRangeAll', 'crRangeSel', 'crRangeOff',
    'crOffBox', 'crOff', 'crLen', 'crNumBase', 'crInErr', 'crInInfo']) inp[id] = $(id);

  let bufVersion = 0; // bumped on every buffer change (seen through AppBuffer.onChange)
  if (window.AppBuffer && typeof window.AppBuffer.onChange === 'function') {
    window.AppBuffer.onChange(() => { bufVersion++; if (panel.classList.contains('active')) refreshInfo(); });
  }
  const getBuf = () => (window.AppBuffer && window.AppBuffer.get()) || new Uint8Array(0);

  function parseNum(s, name, base) {
    const t = String(s || '').trim();
    if (base === 'hex') {
      const h = t.replace(/^0x/i, '');
      if (!/^[0-9a-fA-F]+$/.test(h)) throw new Error(name + ' must be a hex number (e.g. 1F or 0x1F)');
      return parseInt(h, 16);
    }
    if (!/^\d+$/.test(t)) throw new Error(name + ' must be a decimal number');
    return parseInt(t, 10);
  }

  // The current input: { bytes, desc } where desc = { src: 'typed' } or
  // { src: 'buffer', start, end, all, version }. Throws with a message for the user.
  function readInput() {
    if (inp.crSrcTyped.checked) {
      const v = inp.crIn.value;
      const fmt = inp.crInFmt.value;
      let bytes;
      if (fmt === 'text') bytes = Codec.textToBytes(v);
      else {
        try { bytes = fmt === 'hex' ? Codec.hexToBytes(v) : Codec.base64ToBytes(v); } catch (e) {
          throw new Error('Input data is not valid ' + (fmt === 'hex' ? 'hex' : 'Base64') + ': ' + errMsg(e));
        }
      }
      return { bytes, desc: { src: 'typed' } };
    }
    const buf = getBuf();
    let start = 0;
    let end = buf.length;
    let all = false;
    if (inp.crRangeAll.checked) all = true;
    else if (inp.crRangeSel.checked) {
      const s = window.AppBuffer && typeof window.AppBuffer.selection === 'function' ? window.AppBuffer.selection() : null;
      if (!s) throw new Error('Nothing is selected in the hex editor: select a range there (click, then Shift+click or Shift+arrow keys), or choose another range.');
      start = s.start; end = s.end;
    } else {
      const base = inp.crNumBase.value;
      start = parseNum(inp.crOff.value || '0', 'Offset', base);
      if (start > buf.length) throw new Error('Offset ' + hexOff(start) + ' (' + num(start) + ') is past the end of the buffer (' + plural(buf.length, 'byte') + ')');
      if (String(inp.crLen.value).trim() === '') end = buf.length;
      else {
        const len = parseNum(inp.crLen.value, 'Length', base);
        end = start + len;
        if (end > buf.length) throw new Error('Offset + length (' + num(start) + ' + ' + num(len) + ') goes past the end of the buffer (' + plural(buf.length, 'byte') + ')');
      }
    }
    return { bytes: buf.subarray(start, end), desc: { src: 'buffer', start, end, all, version: bufVersion } };
  }

  function rangeText(d) {
    if (d.src !== 'buffer') return 'typed data';
    if (d.all) return 'the whole buffer';
    return d.end > d.start ? 'buffer bytes ' + hexOff(d.start) + ' to ' + hexOff(d.end - 1) : 'an empty range at ' + hexOff(d.start);
  }

  function refreshInfo() {
    const typed = inp.crSrcTyped.checked;
    inp.crTypedBox.hidden = !typed;
    inp.crBufBox.hidden = typed;
    inp.crOffBox.hidden = !inp.crRangeOff.checked;
    let r;
    try { r = readInput(); } catch (e) {
      inp.crInErr.textContent = errMsg(e);
      inp.crInInfo.textContent = '';
      for (const id of ['crIn', 'crOff', 'crLen']) inp[id].removeAttribute('aria-invalid');
      const bad = typed ? 'crIn' : inp.crRangeOff.checked ? (/Length|length/.test(errMsg(e)) ? 'crLen' : 'crOff') : null;
      if (bad) inp[bad].setAttribute('aria-invalid', 'true');
      return;
    }
    for (const id of ['crIn', 'crOff', 'crLen']) inp[id].removeAttribute('aria-invalid');
    inp.crInErr.textContent = '';
    const b = r.bytes;
    let t = 'Input: ' + plural(b.length, 'byte');
    if (r.desc.src === 'buffer') {
      t += ' from ' + rangeText(r.desc);
      if (!r.desc.all) t += ' (offset ' + num(r.desc.start) + ', length ' + num(r.desc.end - r.desc.start) + ')';
      t += ' of ' + plural(getBuf().length, 'byte');
    }
    if (b.length) t += ': ' + toHex(b.subarray(0, PREVIEW)) + (b.length > PREVIEW ? ' …' : '');
    inp.crInInfo.textContent = t;
  }
  for (const id of ['crSrcTyped', 'crSrcBuf', 'crRangeAll', 'crRangeSel', 'crRangeOff', 'crInFmt', 'crNumBase']) inp[id].addEventListener('change', refreshInfo);
  for (const id of ['crIn', 'crOff', 'crLen']) inp[id].addEventListener('input', refreshInfo);
  // The hex editor selection can change while this tab is hidden: refresh when it is shown.
  new MutationObserver(() => { if (panel.classList.contains('active')) refreshInfo(); }).observe(panel, { attributes: true, attributeFilter: ['class'] });

  // ---------- copy ----------
  function copyText(text, live, label) {
    if (!text) { live.textContent = 'Nothing to copy'; return; }
    let ok = false;
    const onCopy = (e) => { e.clipboardData.setData('text/plain', text); e.preventDefault(); ok = true; };
    document.addEventListener('copy', onCopy, true);
    try { document.execCommand('copy'); } catch (err) { ok = false; }
    document.removeEventListener('copy', onCopy, true);
    const done = (y) => { live.textContent = y ? 'Copied ' + label : 'Clipboard not available: select the field and copy it'; };
    if (ok || !(navigator.clipboard && navigator.clipboard.writeText)) { done(ok); return; }
    navigator.clipboard.writeText(text).then(() => done(true), () => done(false));
  }

  // ---------- libraries: small adapters ----------
  const H = () => lib('CryptoHash');
  const S = () => lib('SymCrypto');
  const R = () => lib('RsaCrypto');
  const E = () => lib('EccCrypto');
  function hashList() {
    const h = H();
    if (!h || typeof h.list !== 'function') return [];
    try { return h.list(); } catch (e) { return []; }
  }
  const isXof = (id) => /^shake/.test(id);
  function hashOptions(filter) {
    return hashList().filter((h) => !isXof(h.id) && (!filter || filter(h))).map((h) => [h.id, h.name]);
  }
  function curveList() {
    const e = E();
    if (!e || typeof e.curves !== 'function') return [];
    let list;
    try { list = e.curves(); } catch (err) { return []; }
    return (list || []).map((c) => (typeof c === 'string' ? { id: c, name: c } : { id: c.id || c.name, name: c.name || c.id, bits: c.bits, aliases: c.aliases }));
  }

  // ---------- sections ----------
  // Field: [id, label, kind, extra]. kind: select | key | keyarea | hex | area | text | digits | check.
  // extra: { options: [[value, label]] | () => [[value, label]], placeholder, showIf(values), value, wide }
  // Output: [id, label, { buf?: true (byte output with buffer actions), area?: true, verdict?: true, showIf(values) }]
  // Action: { id, label, primary?, run(values, ctx) -> result | Promise<result> }
  //   result: { out: { id: Uint8Array | string }, steps: [[label, value]], set: { fieldId: value },
  //             verdict: { ok, text }, table: { caption, head, rows }, done: 'status text' }
  const sections = {};
  const keyFields = [];

  function buildSection(spec) {
    const pre = 'cr-' + spec.id + '-';
    const det = el('details', 'ec-sec cr-sec');
    det.id = 'cr-' + spec.id;
    if (spec.open) det.open = true;
    const sum = el('summary');
    sum.appendChild(el('h3', 'ec-title', spec.title));
    det.appendChild(sum);
    const body = el('div', 'ec-body');
    det.appendChild(body);
    if (spec.intro) body.appendChild(el('p', 'muted ec-intro', spec.intro));
    const missing = (spec.needs || []).filter((n) => !lib(n));
    if (missing.length) {
      body.appendChild(el('p', 'field-error', 'Not available: ' + missing.join(', ') + ' did not load.'));
      host.appendChild(det);
      return;
    }

    const grid = el('div', 'ec-grid');
    body.appendChild(grid);
    const inputs = {};
    const rows = {};
    for (const [id, label, kind, extra] of spec.fields) {
      const x = extra || {};
      const wide = kind === 'area' || kind === 'keyarea' || kind === 'key' || x.wide;
      const row = el('div', 'ec-field' + (wide ? ' ec-wide' : '') + (kind === 'check' ? ' cr-check' : ''));
      let input;
      if (kind === 'select') {
        input = el('select');
        const opts = typeof x.options === 'function' ? x.options() : x.options;
        for (const [val, text] of opts) {
          const o = el('option', null, text);
          o.value = val;
          input.appendChild(o);
        }
      } else if (kind === 'area' || kind === 'keyarea') {
        input = el('textarea', 'ec-area cr-area');
        input.rows = kind === 'keyarea' ? 5 : 3;
      } else {
        input = el('input');
        input.type = kind === 'check' ? 'checkbox' : 'text';
        if (kind === 'digits') input.inputMode = 'numeric';
      }
      input.id = pre + id;
      if (kind !== 'select' && kind !== 'check') {
        input.setAttribute('autocomplete', 'off');
        input.setAttribute('spellcheck', 'false');
        input.setAttribute('autocapitalize', 'off');
        input.setAttribute('autocorrect', 'off');
      }
      if (kind === 'key' || kind === 'keyarea') {
        input.dataset.key = '1';
        input.classList.add('ec-key');
        keyFields.push(input);
      }
      if (kind === 'hex' || kind === 'key' || kind === 'area') input.placeholder = 'hex, spaces allowed';
      if (x.placeholder) input.placeholder = x.placeholder;
      if (x.value !== undefined) {
        if (kind === 'check') input.checked = !!x.value;
        else input.value = x.value;
      }
      const lab = el('label', null, label);
      lab.htmlFor = input.id;
      if (kind === 'check') row.append(input, lab);
      else row.append(lab, input);
      grid.appendChild(row);
      inputs[id] = input;
      rows[id] = { row, showIf: x.showIf };
    }

    const bar = el('div', 'row ec-actions');
    const buttons = {};
    for (const a of spec.actions) {
      const b = el('button', a.primary ? 'primary' : null, a.label);
      b.type = 'button';
      b.id = pre + 'do-' + a.id;
      bar.appendChild(b);
      buttons[a.id] = b;
    }
    body.appendChild(bar);

    const err = el('p', 'field-error');
    err.id = pre + 'error';
    err.setAttribute('role', 'alert');
    body.appendChild(err);

    const live = el('p', 'muted ec-live');
    live.id = pre + 'live';
    live.setAttribute('aria-live', 'polite');

    const outBox = el('div', 'ec-outs');
    const outs = {};
    for (const [id, label, ox] of spec.outputs || []) {
      const o = ox || {};
      if (o.verdict) {
        const p = el('p', 'cr-verdict');
        p.id = pre + 'out-' + id;
        p.hidden = true;
        p.setAttribute('aria-live', 'polite');
        outBox.appendChild(p);
        outs[id] = { verdict: true, node: p, label };
        continue;
      }
      const row = el('div', 'ec-out cr-out');
      const lab = el('label', null, label);
      lab.htmlFor = pre + 'out-' + id;
      let field;
      if (o.area || o.buf) {
        field = el('textarea', 'ec-out-val cr-out-area');
        field.rows = o.area ? 5 : 2;
      } else {
        field = el('input', 'ec-out-val');
        field.type = 'text';
      }
      field.readOnly = true;
      field.id = pre + 'out-' + id;
      field.setAttribute('autocomplete', 'off');
      field.setAttribute('spellcheck', 'false');
      const tools = el('div', 'cr-out-tools');
      const rec = { node: field, label, buf: !!o.buf, bytes: null, text: '', desc: null };
      const cp = el('button', 'ec-copy', 'Copy');
      cp.type = 'button';
      cp.id = pre + 'copy-' + id;
      cp.setAttribute('aria-label', 'Copy ' + label);
      cp.addEventListener('click', () => copyText(rec.bytes ? toHex(rec.bytes, rec.bytes.length > HEX_SHOW_MAX ? '' : ' ') : rec.text, live, label));
      tools.appendChild(cp);
      if (o.buf) {
        const use = el('button', null, 'Use as buffer');
        use.type = 'button';
        use.id = pre + 'use-' + id;
        use.disabled = true;
        use.setAttribute('aria-label', 'Use as buffer: ' + label);
        use.addEventListener('click', () => useAsBuffer(rec, live));
        const rep = el('button', null, 'Replace range in buffer');
        rep.type = 'button';
        rep.id = pre + 'replace-' + id;
        rep.disabled = true;
        rep.setAttribute('aria-label', 'Replace range in buffer with ' + label);
        rep.title = 'Only when the input came from the working buffer: buffer = bytes before the range + this output + bytes after it';
        rep.addEventListener('click', () => replaceRange(rec, live));
        tools.append(use, rep);
        rec.use = use;
        rec.rep = rep;
      }
      row.append(lab, field, tools);
      outBox.appendChild(row);
      outs[id] = rec;
      if (o.showIf) rows['out:' + id] = { row, showIf: o.showIf };
    }
    const note = el('p', 'muted cr-note');
    note.id = pre + 'note';
    note.hidden = true;
    const tableBox = el('div', 'cr-table-box');
    tableBox.id = pre + 'table';
    tableBox.hidden = true;
    tableBox.tabIndex = 0; // scrollable: reachable by keyboard
    tableBox.setAttribute('role', 'region');
    tableBox.setAttribute('aria-label', spec.title + ' results');
    body.append(outBox, note, tableBox, live);
    const stepsHead = el('h4', 'ec-steps-head', 'Details');
    stepsHead.hidden = true;
    const steps = el('dl', 'ec-steps');
    steps.id = pre + 'steps';
    steps.hidden = true;
    body.append(stepsHead, steps);

    const sec = {
      spec, det, inputs, outs, buttons, err, live, busy: false,
      values() {
        const v = {};
        for (const k in inputs) v[k] = inputs[k].type === 'checkbox' ? inputs[k].checked : inputs[k].value;
        return v;
      },
    };
    function applyShow() {
      const v = sec.values();
      for (const k in rows) if (rows[k].showIf) rows[k].row.hidden = !rows[k].showIf(v);
    }
    sec.applyShow = applyShow;
    function showSteps(list) {
      steps.textContent = '';
      for (const [k, val] of list || []) {
        steps.appendChild(el('dt', null, k));
        const dd = el('dd');
        dd.appendChild(el('code', null, val));
        steps.appendChild(dd);
      }
      steps.hidden = stepsHead.hidden = !steps.childNodes.length;
    }
    function showTable(t) {
      tableBox.textContent = '';
      tableBox.hidden = !t;
      if (!t) return;
      const table = el('table', 'cr-table');
      table.appendChild(el('caption', null, t.caption));
      const thead = el('thead');
      const hr = el('tr');
      for (const h of t.head) { const th = el('th', null, h); th.scope = 'col'; hr.appendChild(th); }
      thead.appendChild(hr);
      const tb = el('tbody');
      for (const r of t.rows) {
        const tr = el('tr');
        r.forEach((c, i) => {
          const cell = el(i === 0 ? 'th' : 'td', i ? 'cr-mono' : null, c);
          if (i === 0) cell.scope = 'row';
          tr.appendChild(cell);
        });
        tb.appendChild(tr);
      }
      table.append(thead, tb);
      tableBox.appendChild(table);
    }
    function setOut(rec, val, desc) {
      if (rec.verdict) {
        rec.node.hidden = !val;
        rec.node.className = 'cr-verdict' + (val ? (val.ok ? ' cr-ok' : ' cr-bad') : '');
        rec.node.textContent = val ? (val.ok ? 'Valid: ' : 'Invalid: ') + val.text : '';
        return;
      }
      rec.bytes = null;
      rec.text = '';
      rec.desc = null;
      if (val instanceof Uint8Array) {
        rec.bytes = val;
        rec.desc = desc || null;
        rec.node.value = val.length > HEX_SHOW_MAX
          ? toHex(val.subarray(0, HEX_SHOW_MAX)) + ' … (' + plural(val.length, 'byte') + ' in all; Copy copies everything)'
          : toHex(val);
      } else {
        rec.text = val == null ? '' : String(val);
        rec.node.value = rec.text;
      }
      if (rec.use) rec.use.disabled = !rec.bytes;
      if (rec.rep) rec.rep.disabled = !(rec.bytes && rec.desc && rec.desc.src === 'buffer');
    }
    sec.clearOutputs = () => {
      for (const id in outs) setOut(outs[id], null);
      showSteps([]);
      showTable(null);
      err.textContent = '';
      note.hidden = true;
      live.textContent = '';
    };
    function apply(action, r, desc) {
      r = r || {};
      err.textContent = r.error || '';
      if (!r.error || r.out) {
        if (!r.keep) for (const id in outs) setOut(outs[id], null);
        for (const id in r.out || {}) if (outs[id]) setOut(outs[id], r.out[id], desc);
        if (r.verdict) for (const id in outs) if (outs[id].verdict) setOut(outs[id], r.verdict);
      }
      for (const id in r.set || {}) {
        const f = inputs[id];
        if (!f) continue;
        const v = r.set[id];
        if (f.type === 'checkbox') f.checked = !!v;
        else f.value = v instanceof Uint8Array ? toHex(v) : v;
      }
      if (r.set) applyShow();
      if (!r.keep) { showSteps(r.steps); showTable(r.table); }
      note.textContent = r.note || '';
      note.hidden = !r.note;
      live.textContent = r.error ? '' : (r.done || action.label + ': done');
    }
    function setBusy(on) {
      sec.busy = on;
      for (const k in buttons) buttons[k].disabled = on;
      det.setAttribute('aria-busy', on ? 'true' : 'false');
    }
    function run(action) {
      if (sec.busy) return;
      let desc = null;
      const ctx = {
        data() { const r = readInput(); desc = r.desc; return r.bytes; },
        progress(text) { live.textContent = text; },
      };
      let r;
      try { r = action.run(sec.values(), ctx); } catch (e) { r = { error: errMsg(e) }; }
      if (r && typeof r.then === 'function') {
        setBusy(true);
        live.textContent = action.busy || 'Working…';
        r.then((x) => apply(action, x, desc), (e) => apply(action, { error: errMsg(e) }))
          .finally(() => setBusy(false));
        return;
      }
      apply(action, r, desc);
    }
    sec.run = (id) => run(spec.actions.find((a) => a.id === id));
    for (const a of spec.actions) buttons[a.id].addEventListener('click', () => run(a));
    // Enter in a single-line field runs the primary action; Ctrl+Enter in a text area too.
    const primary = spec.actions.find((a) => a.primary);
    body.addEventListener('keydown', (e) => {
      if (e.key !== 'Enter' || !primary || !e.target.matches('input:not([type=checkbox]), textarea')) return;
      if (e.target.tagName === 'TEXTAREA' && !(e.ctrlKey || e.metaKey)) return;
      if (e.target.readOnly) return;
      e.preventDefault();
      run(primary);
    });
    body.addEventListener('change', (e) => { if (e.target.tagName === 'SELECT' || e.target.type === 'checkbox') applyShow(); });
    applyShow();
    host.appendChild(det);
    sections[spec.id] = sec;
  }

  // ---------- buffer actions ----------
  function useAsBuffer(rec, live) {
    if (!rec.bytes || !window.AppBuffer) return;
    window.AppBuffer.set(rec.bytes.slice(), 'crypto');
    live.textContent = rec.label + ' (' + plural(rec.bytes.length, 'byte') + ') is now the working buffer';
    status('Working buffer: ' + plural(rec.bytes.length, 'byte') + ' from Crypto');
  }
  function replaceRange(rec, live) {
    const d = rec.desc;
    if (!rec.bytes || !d || d.src !== 'buffer' || !window.AppBuffer) return;
    if (d.version !== bufVersion) {
      live.textContent = 'The buffer changed after this result was computed: run the operation again before replacing the range.';
      return;
    }
    const buf = getBuf();
    const out = rec.bytes;
    const next = new Uint8Array(d.start + out.length + (buf.length - d.end));
    next.set(buf.subarray(0, d.start), 0);
    next.set(out, d.start);
    next.set(buf.subarray(d.end), d.start + out.length);
    const oldLen = d.end - d.start;
    window.AppBuffer.set(next, 'crypto');
    // The output now sits at the same offset: point the offset + length range at it.
    if (inp.crRangeOff.checked) {
      const base = inp.crNumBase.value;
      inp.crOff.value = base === 'hex' ? d.start.toString(16).toUpperCase() : String(d.start);
      inp.crLen.value = base === 'hex' ? out.length.toString(16).toUpperCase() : String(out.length);
      refreshInfo();
    }
    const diff = out.length - oldLen;
    const change = diff === 0 ? 'the buffer length is unchanged' : 'the buffer ' + (diff > 0 ? 'grew' : 'shrank') + ' by ' + plural(Math.abs(diff), 'byte');
    const msg = 'Replaced ' + (d.all ? 'the whole buffer' : rangeText(d)) + ' (' + plural(oldLen, 'byte') + ') with ' + plural(out.length, 'byte') +
      '; ' + change + ' (now ' + plural(next.length, 'byte') + ').' + (inp.crRangeOff.checked ? ' The offset and length now select the new bytes.' : '');
    live.textContent = msg;
    status(msg);
  }

  // ---------- option lists ----------
  const SYM_ALGS = [['aes', 'AES (16, 24 or 32 byte key)'], ['tdes', 'TDES (16 or 24 byte key)'], ['des', 'DES (8 byte key)'], ['sm4', 'SM4 (16 byte key)']];
  const symList = (() => { try { return S() ? S().list() : null; } catch (e) { return null; } })();
  const AEAD = { gcm: 'GCM (AES, SM4)', ccm: 'CCM (AES, SM4)' };
  const MODES = symList ? symList.modes.map((m) => [m.id, AEAD[m.id] || m.name]) : [['ecb', 'ECB'], ['cbc', 'CBC']];
  const modeInfo = (id) => (symList ? symList.modes.find((m) => m.id === id) : null) || { iv: id !== 'ecb', aead: false, needsBlockMultiple: id === 'ecb' || id === 'cbc' };
  const PADS = symList ? symList.paddings.map((x) => [x.id, x.name]) : [['pkcs7', 'PKCS#7'], ['none', 'None']];
  const MAC_PADS = [['iso9797-2', 'ISO 9797-1 method 2 (80 00 ..)'], ['iso9797-1', 'ISO 9797-1 method 1 (zeros)'], ['none', 'None (whole blocks only)'], ['pkcs7', 'PKCS#7']];
  const MAC_TYPES = [['cmac', 'CMAC (NIST SP 800-38B)'], ['cbcmac', 'CBC-MAC (ISO 9797-1 alg. 1)'], ['retail', 'Retail MAC (ISO 9797-1 alg. 3 / ANSI X9.19; 16 or 24 byte key)'], ['hmac', 'HMAC'], ['gmac', 'GMAC (AES, SM4)']];
  const padded = (m) => !!modeInfo(m).needsBlockMultiple;
  const aead = (m) => !!modeInfo(m).aead;
  const defHash = (opts, want) => (opts.some((o) => o[0] === want) ? want : (opts[0] || [''])[0]);

  // ---------- section specs ----------
  const hashOpts = () => [['all', 'All algorithms (table)']].concat(hashList().map((h) => [h.id, h.name]));
  buildSection({
    id: 'hash', title: 'Hash', open: true, needs: ['CryptoHash'],
    intro: 'MD5, SHA-1, SHA-2, SHA-3, SHAKE, SM3 and RIPEMD-160 of the input data. "All algorithms" lists every digest in a table.',
    fields: [
      ['alg', 'Algorithm', 'select', { options: hashOpts, value: 'sha256' }],
      ['outLen', 'Output length in bytes (SHAKE; empty = 16 for SHAKE128, 32 for SHAKE256)', 'digits', { showIf: (v) => isXof(v.alg) || v.alg === 'all' }],
    ],
    outputs: [['digest', 'Digest', { buf: true }]],
    actions: [{
      id: 'run', label: 'Hash', primary: true,
      run(v, ctx) {
        const data = ctx.data();
        const h = H();
        const xofLen = (id) => intField(v.outLen, 'Output length', id === 'shake128' ? 16 : 32);
        if (v.alg === 'all') {
          const rows = hashList().map((x) => {
            const d = u8(h.digest(x.id, data, isXof(x.id) ? { outLen: xofLen(x.id) } : undefined));
            return [x.name, toHex(d, '')];
          });
          return { table: { caption: 'Digests of ' + plural(data.length, 'byte'), head: ['Algorithm', 'Digest (hex)'], rows }, done: 'Hash: ' + plural(rows.length, 'digest') + ' computed' };
        }
        const d = u8(h.digest(v.alg, data, isXof(v.alg) ? { outLen: xofLen(v.alg) } : undefined));
        const info = hashList().find((x) => x.id === v.alg);
        return { out: { digest: d }, steps: [['Algorithm', info ? info.name : v.alg], ['Input length', plural(data.length, 'byte')], ['Digest length', plural(d.length, 'byte')]], done: 'Hash: done (' + plural(d.length, 'byte') + ')' };
      },
    }],
  });

  buildSection({
    id: 'sym', title: 'Encrypt / decrypt (AES, DES, TDES, SM4)', needs: ['SymCrypto'],
    intro: 'Block ciphers in ECB, CBC, CFB, CFB-8, OFB, CTR, GCM or CCM mode. The input data is the plaintext (encrypt) or the ciphertext (decrypt). GCM and CCM give an authentication tag: Encrypt fills the Tag field, Decrypt checks it.',
    fields: [
      ['alg', 'Algorithm', 'select', { options: SYM_ALGS }],
      ['mode', 'Mode', 'select', { options: MODES, value: 'cbc' }],
      ['padding', 'Padding', 'select', { options: PADS, showIf: (v) => padded(v.mode) }],
      ['key', 'Key', 'key'],
      ['iv', 'IV / nonce (CBC, CFB, OFB: one block, empty = zeros; CTR: initial counter block; GCM: nonce, 12 bytes recommended; CCM: 7 to 13 bytes)', 'hex', { showIf: (v) => modeInfo(v.mode).iv, wide: true }],
      ['aad', 'Additional authenticated data (hex, optional)', 'hex', { showIf: (v) => aead(v.mode) }],
      ['tagLen', 'Tag length in bytes (empty = 16)', 'digits', { showIf: (v) => aead(v.mode) }],
      ['tag', 'Tag (filled by Encrypt, checked by Decrypt)', 'hex', { showIf: (v) => aead(v.mode), wide: true }],
    ],
    outputs: [['result', 'Result', { buf: true }], ['tag', 'Tag']],
    actions: [
      { id: 'enc', label: 'Encrypt', primary: true, run: (v, ctx) => symRun(v, ctx, true) },
      { id: 'dec', label: 'Decrypt', run: (v, ctx) => symRun(v, ctx, false) },
    ],
  });
  function symParams(v, data) {
    const p = { alg: v.alg, mode: v.mode, key: hexField(v.key, 'Key', true), data };
    if (padded(v.mode)) p.padding = v.padding;
    else p.padding = 'none';
    if (modeInfo(v.mode).iv) p.iv = hexField(v.iv, 'IV / nonce');
    if (aead(v.mode)) {
      p.aad = hexField(v.aad, 'AAD');
      p.tagLen = intField(v.tagLen, 'Tag length', 16);
    }
    return p;
  }
  function symRun(v, ctx, enc) {
    const p = symParams(v, ctx.data());
    const s = S();
    if (enc) {
      const r = s.encrypt(p);
      const data = u8(r && r.data !== undefined ? r.data : r);
      const tag = r && r.tag ? u8(r.tag) : null;
      const out = { result: data };
      const set = {};
      if (tag) { out.tag = toHex(tag); set.tag = toHex(tag); }
      if (r && r.iv && !String(v.iv || '').trim()) set.iv = toHex(u8(r.iv));
      return { out, set, steps: [['Cipher', v.alg.toUpperCase() + '-' + v.mode.toUpperCase()], ['Input', plural(p.data.length, 'byte')], ['Output', plural(data.length, 'byte')]], done: 'Encrypt: done (' + plural(data.length, 'byte') + ')' };
    }
    if (aead(v.mode)) p.tag = hexField(v.tag, 'Tag', true);
    let r;
    try { r = s.decrypt(p); } catch (e) {
      if (/tag/i.test(errMsg(e)) && aead(v.mode)) return { error: 'Decryption failed: the authentication tag does not match (wrong key, nonce, AAD, tag or data).' };
      throw e;
    }
    const data = u8(r && r.data !== undefined ? r.data : r);
    const res = { out: { result: data }, steps: [['Cipher', v.alg.toUpperCase() + '-' + v.mode.toUpperCase()], ['Input', plural(p.data.length, 'byte')], ['Output', plural(data.length, 'byte')]], done: 'Decrypt: done (' + plural(data.length, 'byte') + ')' };
    if (aead(v.mode)) res.out.tag = 'Tag verified';
    if (r && r.note) res.note = r.note;
    return res;
  }

  buildSection({
    id: 'mac', title: 'MAC generate / verify', needs: ['SymCrypto'],
    intro: 'CMAC, CBC-MAC, retail MAC (ISO 9797-1 algorithm 3), HMAC and GMAC of the input data. Verify compares the computed MAC with the expected one (truncated to the MAC length).',
    fields: [
      ['type', 'MAC type', 'select', { options: MAC_TYPES }],
      ['alg', 'Block cipher', 'select', { options: SYM_ALGS, showIf: (v) => v.type === 'cmac' || v.type === 'cbcmac' || v.type === 'gmac' }],
      ['hash', 'Hash', 'select', { options: () => hashOptions(), value: 'sha256', showIf: (v) => v.type === 'hmac' }],
      ['padding', 'Padding', 'select', { options: MAC_PADS, showIf: (v) => v.type === 'cbcmac' || v.type === 'retail' }],
      ['key', 'Key', 'key'],
      ['iv', 'IV (CBC-MAC, empty = zeros) / nonce (GMAC)', 'hex', { showIf: (v) => v.type === 'cbcmac' || v.type === 'gmac' || v.type === 'retail', wide: true }],
      ['macLen', 'MAC length in bytes (empty = full)', 'digits'],
      ['expected', 'Expected MAC (for Verify)', 'hex'],
    ],
    outputs: [['mac', 'MAC', { buf: true }], ['verdict', 'Verification', { verdict: true }]],
    actions: [
      { id: 'gen', label: 'Generate MAC', primary: true, run: (v, ctx) => macRun(v, ctx, false) },
      { id: 'verify', label: 'Verify MAC', run: (v, ctx) => macRun(v, ctx, true) },
    ],
  });
  function macRun(v, ctx, verify) {
    const p = { type: v.type, key: hexField(v.key, 'Key', true), data: ctx.data() };
    if (v.type === 'cmac' || v.type === 'cbcmac' || v.type === 'gmac') p.alg = v.alg;
    if (v.type === 'retail') p.alg = 'tdes';
    if (v.type === 'hmac') p.hash = v.hash;
    if (v.type === 'cbcmac' || v.type === 'retail') p.padding = v.padding;
    if (v.type === 'cbcmac' || v.type === 'gmac' || v.type === 'retail') { const iv = hexField(v.iv, 'IV / nonce'); if (iv.length) p.iv = iv; }
    const ml = intField(v.macLen, 'MAC length', 0);
    if (ml) p.macLen = ml;
    const name = (MAC_TYPES.find((t) => t[0] === v.type) || [0, v.type])[1];
    const s = S();
    if (!verify) {
      const r = s.mac(p);
      const m = u8(r && r.mac !== undefined ? r.mac : r);
      return { out: { mac: m }, steps: [['Algorithm', name + (p.alg ? ', ' + p.alg.toUpperCase() : '') + (p.hash ? ', ' + p.hash.toUpperCase() : '')], ['MAC length', plural(m.length, 'byte')]], done: 'MAC: done (' + plural(m.length, 'byte') + ')' };
    }
    p.mac = hexField(v.expected, 'Expected MAC', true);
    if (!p.macLen) p.macLen = p.mac.length;
    const r = s.macVerify(p);
    const computed = r && r.computed ? u8(r.computed) : null;
    return {
      out: computed ? { mac: computed } : {},
      verdict: r.valid ? { ok: true, text: 'the MAC matches (' + plural(p.mac.length, 'byte') + ')' } : { ok: false, text: 'the MAC does not match' + (computed ? '; computed ' + toHex(computed) : '') },
      done: 'Verify MAC: ' + (r.valid ? 'valid' : 'invalid'),
    };
  }

  // ----- RSA -----
  const RSA_ENC = [['oaep', 'OAEP (PKCS#1 v2)'], ['pkcs1', 'PKCS#1 v1.5'], ['raw', 'Raw (textbook, no padding)']];
  const RSA_SIG = [['pkcs1', 'PKCS#1 v1.5'], ['pss', 'PSS'], ['iso9796-2', 'ISO/IEC 9796-2 scheme 1 (message recovery; EMV)'], ['raw', 'Raw (textbook, no padding)']];
  let rsaCache = { text: null, key: null };
  function rsaKey() {
    const sec = sections.rsakey;
    const text = sec ? sec.inputs.key.value.trim() : '';
    if (!text) throw new Error('No RSA key: generate one or paste a key in the RSA key section');
    if (rsaCache.text === text) return rsaCache.key;
    let key;
    try { key = R().parseKey(text); } catch (e) { throw new Error('RSA key: ' + errMsg(e)); }
    rsaCache = { text, key };
    return key;
  }
  const rsaPublic = (k) => (k.isPrivate ? R().publicOf(k) : k);
  function bigHex(x) {
    if (typeof x !== 'bigint') return String(x);
    const h = x.toString(16).toUpperCase();
    return h.length % 2 ? '0' + h : h;
  }
  function rsaSteps(k) {
    const st = [['Key', (k.isPrivate ? 'Private' : 'Public') + ' key, ' + k.bits + ' bits (' + plural(k.bytes, 'byte') + ' modulus)']];
    if (k.e !== undefined) st.push(['Public exponent e', k.e.toString() + ' (0x' + bigHex(k.e) + ')']);
    st.push(['Modulus n', bigHex(k.n).replace(/(..)(?=.)/g, '$1 ')]);
    return st;
  }

  buildSection({
    id: 'rsakey', title: 'RSA key', needs: ['RsaCrypto'],
    intro: 'Generate an RSA key pair or paste a key (PEM: PKCS#1, PKCS#8 or SubjectPublicKeyInfo; DER as hex or Base64; JWK). The RSA encrypt and sign sections below use this key; a private key is needed to decrypt and sign.',
    fields: [
      ['bits', 'Key size', 'select', { options: [['1024', '1024 bits'], ['2048', '2048 bits'], ['3072', '3072 bits (slow)'], ['4096', '4096 bits (slow)']], value: '2048' }],
      ['e', 'Public exponent (decimal)', 'digits', { value: '65537' }],
      ['key', 'Key (PEM, DER as hex, or JWK)', 'keyarea', { placeholder: '-----BEGIN PRIVATE KEY----- …' }],
      ['fmt', 'Export format', 'select', { options: [['pkcs8', 'Private key, PKCS#8 (PRIVATE KEY)'], ['pkcs1', 'Private key, PKCS#1 (RSA PRIVATE KEY)'], ['spki', 'Public key, SubjectPublicKeyInfo (PUBLIC KEY)'], ['pkcs1-public', 'Public key, PKCS#1 (RSA PUBLIC KEY)'], ['jwk', 'JWK (JSON)']] }],
      ['enc', 'Export encoding', 'select', { options: [['pem', 'PEM'], ['hex', 'DER as hex']], showIf: (v) => v.fmt !== 'jwk' }],
    ],
    outputs: [['export', 'Exported key', { area: true }]],
    actions: [
      { id: 'gen', label: 'Generate key pair', primary: true, busy: 'Generating the RSA key pair… (larger keys take longer)', run: rsaGenerate },
      { id: 'check', label: 'Show key details', run() { return { steps: rsaSteps(rsaKey()), done: 'Key parsed' }; } },
      { id: 'export', label: 'Export', run: rsaExport },
    ],
  });
  function rsaGenerate(v, ctx) {
    const bits = parseInt(v.bits, 10);
    const e = intField(v.e, 'Public exponent', 65537);
    if (e < 3 || e % 2 === 0) throw new Error('The public exponent must be an odd number of at least 3');
    const r = R();
    const t0 = Date.now();
    const finish = (key) => {
      const pem = r.exportKey(key, 'pkcs8', 'pem');
      rsaCache = { text: pem.trim(), key };
      return { set: { key: pem }, steps: rsaSteps(key), done: 'Generated a ' + bits + '-bit RSA key pair in ' + ((Date.now() - t0) / 1000).toFixed(1) + ' s' };
    };
    if (typeof r.generateAsync === 'function') {
      return r.generateAsync(bits, BigInt(e), {
        onProgress(n) { ctx.progress('Generating the RSA key pair… (' + num(n) + ' candidates tested, ' + Math.round((Date.now() - t0) / 1000) + ' s)'); },
      }).then(finish);
    }
    // No async generator: let the "working" message paint first, then generate in one go.
    return new Promise((resolve, reject) => setTimeout(() => { try { resolve(finish(r.generate(bits, BigInt(e)))); } catch (err) { reject(err); } }, 30));
  }
  function rsaExport(v) {
    const k = rsaKey();
    const pub = v.fmt === 'spki' || v.fmt === 'pkcs1-public';
    if ((v.fmt === 'pkcs1' || v.fmt === 'pkcs8') && !k.isPrivate) throw new Error('The key is a public key: choose a public key export format');
    const key = pub ? rsaPublic(k) : k;
    const x = R().exportKey(key, v.fmt, v.fmt === 'jwk' ? 'pem' : v.enc);
    return { out: { export: typeof x === 'string' ? x : toHex(u8(x)) }, done: 'Exported' };
  }

  buildSection({
    id: 'rsaenc', title: 'RSA encrypt / decrypt', needs: ['RsaCrypto'],
    intro: 'Encrypt the input data with the public part of the RSA key, or decrypt it with the private key.',
    fields: [
      ['scheme', 'Scheme', 'select', { options: RSA_ENC }],
      ['hash', 'OAEP hash', 'select', { options: () => hashOptions(), value: 'sha256', showIf: (v) => v.scheme === 'oaep' }],
      ['mgfHash', 'MGF1 hash', 'select', { options: () => [['', 'Same as the OAEP hash']].concat(hashOptions()), showIf: (v) => v.scheme === 'oaep' }],
      ['label', 'OAEP label (hex, optional)', 'hex', { showIf: (v) => v.scheme === 'oaep' }],
    ],
    outputs: [['result', 'Result', { buf: true }]],
    actions: [
      { id: 'enc', label: 'Encrypt', primary: true, run: (v, ctx) => rsaCrypt(v, ctx, true) },
      { id: 'dec', label: 'Decrypt', run: (v, ctx) => rsaCrypt(v, ctx, false) },
    ],
  });
  function rsaCrypt(v, ctx, enc) {
    const k = rsaKey();
    const opts = { scheme: v.scheme };
    if (v.scheme === 'oaep') {
      opts.hash = v.hash;
      opts.mgf1Hash = v.mgfHash || v.hash;
      opts.label = hexField(v.label, 'Label');
    }
    const data = ctx.data();
    if (!enc && !k.isPrivate) throw new Error('Decryption needs the private key');
    const out = u8(enc ? R().encrypt(rsaPublic(k), data, opts) : R().decrypt(k, data, opts));
    return { out: { result: out }, done: (enc ? 'Encrypt' : 'Decrypt') + ': done (' + plural(out.length, 'byte') + ')' };
  }

  buildSection({
    id: 'rsasig', title: 'RSA sign / verify', needs: ['RsaCrypto'],
    intro: 'Sign the input data with the private RSA key, or verify a signature with the key. ISO/IEC 9796-2 (EMV certificates and signed data) puts the first part of the message into the signature: Verify recovers it and checks the hash over the recovered part plus the rest of the message.',
    fields: [
      ['scheme', 'Scheme', 'select', { options: RSA_SIG }],
      ['hash', 'Hash', 'select', { options: () => hashOptions(), value: 'sha256', showIf: (v) => v.scheme !== 'raw' }],
      ['saltLen', 'PSS salt length in bytes (empty = hash length; Verify: detected)', 'digits', { showIf: (v) => v.scheme === 'pss' }],
      ['trailer', 'ISO 9796-2 trailer', 'select', { options: [['implicit', 'Implicit (BC)'], ['explicit', 'Explicit (hash id, CC)']], showIf: (v) => v.scheme === 'iso9796-2' }],
      ['isoData', 'For Verify, the input data is', 'select', { options: [['message', 'The whole message (recovered part + rest)'], ['remainder', 'Only the non-recoverable rest of the message']], showIf: (v) => v.scheme === 'iso9796-2' }],
      ['prehashed', 'Input data is already the hash', 'check', { showIf: (v) => v.scheme === 'pkcs1' || v.scheme === 'pss' }],
      ['sig', 'Signature (hex; filled by Sign, checked by Verify)', 'area'],
    ],
    outputs: [['sig', 'Signature', { buf: true }], ['verdict', 'Verification', { verdict: true }], ['recovered', 'Recovered message part', { buf: true }], ['remainder', 'Non-recoverable rest of the message', { buf: true }]],
    actions: [
      { id: 'sign', label: 'Sign', primary: true, run: (v, ctx) => rsaSig(v, ctx, true) },
      { id: 'verify', label: 'Verify', run: (v, ctx) => rsaSig(v, ctx, false) },
    ],
  });
  function detailSteps(d) {
    const st = [];
    for (const key in d || {}) {
      const x = d[key];
      if (x === undefined || x === null || key === 'valid' || key === 'reason') continue;
      if (x instanceof Uint8Array) st.push([key, toHex(x)]);
      else if (typeof x !== 'object') st.push([key, typeof x === 'string' && /^[0-9A-F]{8,}$/.test(x) ? x.replace(/(..)(?=.)/g, '$1 ') : String(x)]);
    }
    return st;
  }
  function rsaSig(v, ctx, sign) {
    const k = rsaKey();
    const iso = v.scheme === 'iso9796-2';
    const opts = { scheme: v.scheme };
    if (v.scheme !== 'raw') opts.hash = v.hash;
    if (v.scheme === 'pss') { const sl = intField(v.saltLen, 'Salt length', -1); if (sl >= 0) opts.saltLength = sl; }
    if (iso) opts.trailer = v.trailer;
    if ((v.scheme === 'pkcs1' || v.scheme === 'pss') && v.prehashed) opts.prehashed = true;
    const data = ctx.data();
    if (sign) {
      if (!k.isPrivate) throw new Error('Signing needs the private key');
      const r = R().sign(k, data, opts);
      const s = u8(r.signature);
      const out = { sig: s };
      if (iso) { out.recovered = Codec.hexToBytes(r.recoverable); out.remainder = u8(r.remainder); }
      const steps = detailSteps(Object.assign({}, r, { signature: undefined, hex: undefined, remainder: undefined }));
      return { out, set: { sig: toHex(s) }, steps, done: 'Sign: done (' + plural(s.length, 'byte') + ')' + (iso ? ', ' + r.recovery + ' message recovery' : '') };
    }
    const sig = hexField(v.sig, 'Signature', true);
    const pub = rsaPublic(k);
    let r;
    let rest = data;
    if (iso && v.isoData === 'message') {
      // Recover the message part first, then check that the input data starts with it.
      const r0 = R().recover(pub, sig, opts);
      const m1 = r0 && r0.recovered;
      if (!m1) r = r0;
      else if (data.length < m1.length || toHex(data.subarray(0, m1.length), '') !== toHex(m1, '')) {
        r = { valid: false, reason: 'the recovered message part is not the start of the input data', recovered: m1, details: r0.details };
      } else {
        rest = data.subarray(m1.length);
        r = R().verify(pub, rest, sig, opts);
      }
    } else r = R().verify(pub, rest, sig, opts);
    const ok = !!(r && r.valid);
    const out = { sig }; // the signature that was checked (Copy / Use as buffer work after Verify too)
    if (r && r.recovered) out.recovered = u8(r.recovered);
    if (iso && out.recovered) out.remainder = rest.slice();
    return {
      out,
      verdict: ok ? { ok: true, text: 'the signature is correct' } : { ok: false, text: 'the signature does not verify' + (r && r.reason ? ' (' + r.reason + ')' : '') },
      steps: detailSteps(r && r.details),
      done: 'Verify: ' + (ok ? 'valid' : 'invalid'),
    };
  }

  // ----- ECC -----
  // EccCrypto returns { error } instead of throwing: turn that into an exception.
  function ec(r) {
    if (r && r.error) throw new Error(r.error);
    return r;
  }
  const curveOpts = () => curveList().map((c) => [c.id, c.name + (c.aliases && c.aliases.length ? ' (' + c.aliases[0] + ')' : '')]);
  function curveDefault() { const l = curveList(); return l.some((c) => c.id === 'P-256') ? 'P-256' : (l[0] || {}).id; }
  const isSm2 = (curve) => /^sm2/i.test(curve);
  function ecKey(needPriv) {
    const v = sections.eckey.values();
    const priv = v.priv.replace(/\s/g, '');
    let pub = v.pub.replace(/\s/g, '');
    if (priv) hexField(priv, 'Private key');
    if (pub) hexField(pub, 'Public key');
    if (needPriv && !priv) throw new Error('No EC private key: generate or import one in the ECC key section');
    if (!pub && priv) pub = ec(E().publicFromPrivate(v.curve, priv)).pub;
    if (!pub) throw new Error('No EC public key: generate or import one in the ECC key section');
    return { curve: v.curve, priv: priv || null, pub };
  }
  function ecKeySteps(k) {
    const st = [['Curve', k.curve + (k.oid ? ' (OID ' + k.oid + ')' : '')], ['Key', k.kind === 'private' ? 'Private key and public key' : 'Public key only']];
    if (k.container) st.push(['Read from', k.container + (k.pem ? ' (PEM "' + k.pem + '")' : '')]);
    st.push(['Public X', k.pubX], ['Public Y', k.pubY], ['Compressed', k.pubCompressed], ['Y parity', k.yParity === 1 || k.yParity === 'odd' ? 'odd' : String(k.yParity)]);
    if (k.warning) st.push(['Warning', k.warning]);
    return st.filter((x) => x[1] !== undefined && x[1] !== 'undefined');
  }

  buildSection({
    id: 'eckey', title: 'ECC key', needs: ['EccCrypto'],
    intro: 'NIST P-192 to P-521, secp256k1, Brainpool and the SM2 curve. Generate a key pair, derive the public key from a private key, or import a PEM / DER key (SEC 1, PKCS#8, SubjectPublicKeyInfo). The ECC sections below use this key.',
    fields: [
      ['curve', 'Curve', 'select', { options: curveOpts, value: curveDefault() }],
      ['emvGen', 'Generate with the even-Y / smaller-Y rule of EMV (x alone identifies the key)', 'check'],
      ['priv', 'Private key d (hex)', 'key'],
      ['pub', 'Public key Q (hex point: 04 || X || Y; 02 / 03 || X also accepted)', 'area'],
      ['import', 'Import a key (PEM, or DER as hex / Base64; raw hex uses the curve above)', 'keyarea', { placeholder: '-----BEGIN EC PRIVATE KEY----- / -----BEGIN PUBLIC KEY----- …' }],
      ['fmt', 'Export format', 'select', { options: [['pkcs8', 'Private key, PKCS#8 (PRIVATE KEY)'], ['sec1', 'Private key, SEC 1 (EC PRIVATE KEY)'], ['spki', 'Public key, SubjectPublicKeyInfo (PUBLIC KEY)']] }],
      ['enc', 'Export encoding', 'select', { options: [['pem', 'PEM'], ['der', 'DER as hex']] }],
      ['compressed', 'Export the public point compressed', 'check'],
    ],
    outputs: [['export', 'Exported key', { area: true }]],
    actions: [
      { id: 'gen', label: 'Generate key pair', primary: true, run: ecGenerate },
      { id: 'derive', label: 'Public key from private', run: ecDerive },
      { id: 'import', label: 'Import', run: ecImport },
      { id: 'export', label: 'Export', run: ecExport },
    ],
  });
  function ecGenerate(v) {
    const k = ec(E().generate(v.curve, v.emvGen ? { emv: true } : undefined));
    return { set: { priv: toHex(Codec.hexToBytes(k.priv)), pub: toHex(Codec.hexToBytes(k.pub)) }, steps: ecKeySteps(k), done: 'Generated a key pair on ' + k.curve };
  }
  function ecDerive(v) {
    hexField(v.priv, 'Private key', true);
    const k = ec(E().publicFromPrivate(v.curve, v.priv.replace(/\s/g, '')));
    return { set: { pub: toHex(Codec.hexToBytes(k.pub)) }, steps: ecKeySteps(k), done: 'Public key derived' };
  }
  function ecImport(v) {
    const text = v.import.trim();
    if (!text) throw new Error('Paste a PEM key (or DER as hex) into "Import a key" first');
    const k = ec(E().parseKey(text, { curve: v.curve }));
    if (![...sections.eckey.inputs.curve.options].some((o) => o.value === k.curve)) throw new Error('The key uses the curve ' + k.curve + ', which is not in the list');
    return {
      set: { curve: k.curve, priv: k.priv ? toHex(Codec.hexToBytes(k.priv)) : '', pub: toHex(Codec.hexToBytes(k.pub)) },
      steps: ecKeySteps(k), done: 'Imported a ' + k.kind + ' key on ' + k.curve,
    };
  }
  function ecExport(v) {
    const pub = v.fmt === 'spki';
    const k = ecKey(!pub);
    const r = ec(E().exportKey({ curve: k.curve, priv: pub ? undefined : k.priv, pub: k.pub, format: v.fmt, encoding: v.enc, compressed: !!v.compressed }));
    return { out: { export: v.enc === 'der' ? toHex(Codec.hexToBytes(r.der)) : r.pem }, done: 'Exported (' + r.label + ')' };
  }

  buildSection({
    id: 'ecpoint', title: 'EC public key: compress / decompress', needs: ['EccCrypto'],
    intro: 'Converts an EC point on the curve of the ECC key section between the uncompressed (04 || X || Y), compressed (02 / 03 || X) and x-only (X) forms. Decompressing solves the curve equation for Y; an x-only point has two Y candidates, picked by the rule below.',
    fields: [
      ['point', 'Point (hex; empty = the input data)', 'area'],
      ['xOnly', 'Y for an x-only point', 'select', { options: [['min', 'Smaller Y (EMV Point4x)'], ['even', 'Even Y (BIP 340 style)'], ['max', 'Larger Y'], ['odd', 'Odd Y']] }],
    ],
    outputs: [['uncompressed', 'Uncompressed', { buf: true }], ['compressed', 'Compressed', { buf: true }], ['xonly', 'X only', { buf: true }]],
    actions: [
      { id: 'convert', label: 'Convert', primary: true, run: ecConvert },
      { id: 'usepub', label: 'Use the ECC public key', run() { const v = sections.eckey.values(); if (!v.pub.trim()) throw new Error('The ECC key section has no public key'); return { set: { point: v.pub }, keep: true, done: 'Point set from the public key' }; } },
    ],
  });
  function ecConvert(v, ctx) {
    const curve = sections.eckey.values().curve;
    const typed = v.point.trim();
    const q = typed ? hexField(typed, 'Point', true) : ctx.data();
    if (!q.length) throw new Error('No point: type one, or put it in the input data');
    const e = E();
    const o = { xOnly: v.xOnly };
    const conv = (fmt) => ec(e.convertPoint(curve, q, fmt, o));
    const un = conv('uncompressed');
    const out = { uncompressed: Codec.hexToBytes(un.hex), compressed: Codec.hexToBytes(conv('compressed').hex), xonly: Codec.hexToBytes(conv('x-only').hex) };
    const chk = e.validatePoint ? e.validatePoint(curve, un.hex) : { valid: true };
    const n = (out.uncompressed.length - 1) / 2;
    const steps = [['Curve', un.curve], ['Input form', un.from + ' (' + plural(q.length, 'byte') + ')'],
      ['X', toHex(out.uncompressed.subarray(1, 1 + n))], ['Y', toHex(out.uncompressed.subarray(1 + n))],
      ['Y parity', (out.uncompressed[out.uncompressed.length - 1] & 1) ? 'odd (compressed prefix 03)' : 'even (compressed prefix 02)'],
      ['On the curve', chk.valid ? 'yes' : 'no: ' + (chk.problem || '')]];
    if (un.yCandidates) steps.push(['Y candidates', un.yCandidates.join(' / ')]);
    return { out, steps, done: 'Converted (' + un.from + ' point on ' + un.curve + ')' };
  }

  buildSection({
    id: 'ecsig', title: 'ECDSA / EC-SDSA (EMV) / SM2 sign and verify', needs: ['EccCrypto'],
    intro: 'Signs the input data with the private key of the ECC key section, or verifies a signature with its public key. ECDSA with a random or deterministic (RFC 6979) nonce; EC-SDSA (Schnorr) in the EMV Book 2 variant (EMV suite 10: P-256 + SHA-256, suite 11: P-521 + SHA-512) or the ISO/IEC 14888-3 variants; SM2 signatures (GB/T 32918.2, SM3 with the signer ID; SM2 curve).',
    fields: [
      ['scheme', 'Scheme', 'select', { options: [['ecdsa', 'ECDSA'], ['ecsdsa', 'EC-SDSA (Schnorr; EMV)'], ['sm2', 'SM2 (SM3 hash)']] }],
      ['hash', 'Hash', 'select', { options: () => hashOptions(), value: 'sha256', showIf: (v) => v.scheme !== 'sm2' }],
      ['variant', 'EC-SDSA variant', 'select', { options: [['emv', 'EMV (r = H(x(kG) || M); s field-length)'], ['iso-opt', 'ISO/IEC 14888-3 EC-SDSA-opt (x only)'], ['iso', 'ISO/IEC 14888-3 EC-SDSA (x and y)']], showIf: (v) => v.scheme === 'ecsdsa' }],
      ['deterministic', 'Deterministic nonce (RFC 6979)', 'check', { value: true, showIf: (v) => v.scheme === 'ecdsa' }],
      ['lowS', 'Low-S signature', 'check', { showIf: (v) => v.scheme === 'ecdsa' }],
      ['prehashed', 'Input data is already the hash (ECDSA) / e (SM2)', 'check', { showIf: (v) => v.scheme !== 'ecsdsa' }],
      ['format', 'Signature format (Sign; Verify accepts both)', 'select', { options: [['der', 'DER (SEQUENCE of r, s)'], ['raw', 'Raw r || s']], showIf: (v) => v.scheme !== 'ecsdsa' }],
      ['userId', 'SM2 signer ID (text, UTF-8)', 'text', { value: '1234567812345678', showIf: (v) => v.scheme === 'sm2' }],
      ['sig', 'Signature (hex; filled by Sign, checked by Verify)', 'area'],
    ],
    outputs: [['sig', 'Signature', { buf: true }], ['verdict', 'Verification', { verdict: true }],
      ['sigRaw', 'Signature as raw r || s', { buf: true, showIf: (v) => v.scheme !== 'ecsdsa' }],
      ['sigDer', 'Signature as DER', { buf: true, showIf: (v) => v.scheme !== 'ecsdsa' }]],
    actions: [
      { id: 'sign', label: 'Sign', primary: true, run: (v, ctx) => ecSig(v, ctx, true) },
      { id: 'verify', label: 'Verify', run: (v, ctx) => ecSig(v, ctx, false) },
    ],
  });
  // { sigRaw, sigDer } bytes from an EccCrypto result's raw / der hex (when it has them).
  function sigForms(r) {
    const f = {};
    if (r && r.raw) f.sigRaw = Codec.hexToBytes(r.raw);
    if (r && r.der) f.sigDer = Codec.hexToBytes(r.der);
    return f;
  }
  function ecSig(v, ctx, sign) {
    const k = ecKey(sign);
    if (v.scheme === 'sm2' && !isSm2(k.curve)) throw new Error('SM2 signatures need the SM2 curve: choose it in the ECC key section');
    const e = E();
    const o = { curve: k.curve, msg: ctx.data() };
    if (v.scheme !== 'sm2') o.hash = v.hash;
    if (v.scheme === 'ecsdsa') o.variant = v.variant;
    if (v.scheme === 'ecdsa') { o.deterministic = !!v.deterministic; o.lowS = !!v.lowS; }
    if (v.scheme === 'sm2') o.id = v.userId;
    if (v.scheme !== 'ecsdsa' && v.prehashed) o.prehashed = true;
    if (sign) {
      o.priv = k.priv;
      const r = ec(v.scheme === 'ecsdsa' ? e.sdsaSign(o) : v.scheme === 'sm2' ? e.sm2Sign(o) : e.sign(o));
      const hex = v.scheme === 'ecsdsa' ? r.sig : v.format === 'raw' ? r.raw : r.der;
      const s = Codec.hexToBytes(hex);
      return { out: Object.assign({ sig: s }, sigForms(r)), set: { sig: toHex(s) }, steps: detailSteps(Object.assign({}, r, { sig: undefined, raw: undefined, der: undefined })), done: 'Sign: done (' + plural(s.length, 'byte') + ')' };
    }
    o.pub = k.pub;
    o.sig = hexField(v.sig, 'Signature', true);
    const r = ec(v.scheme === 'ecsdsa' ? e.sdsaVerify(o) : v.scheme === 'sm2' ? e.sm2Verify(o) : e.verify(o));
    // The Signature output shows the bytes that were checked; ECDSA / SM2 also show them as raw r || s and DER.
    return {
      out: Object.assign({ sig: o.sig.slice() }, v.scheme === 'ecsdsa' ? {} : sigForms(r)),
      verdict: r.valid ? { ok: true, text: 'the signature is correct' } : { ok: false, text: 'the signature does not verify' + (r.reason ? ' (' + r.reason + ')' : '') },
      steps: detailSteps(Object.assign({}, r, { raw: undefined, der: undefined })),
      done: 'Verify: ' + (r.valid ? 'valid' : 'invalid'),
    };
  }

  buildSection({
    id: 'sm2enc', title: 'SM2 encrypt / decrypt', needs: ['EccCrypto'],
    intro: 'SM2 public key encryption (GB/T 32918.4) of the input data with the ECC key (SM2 curve). Ciphertext C1 || C3 || C2 (current standard), C1 || C2 || C3 (older) or ASN.1 DER (GM/T 0009; detected on decrypt).',
    fields: [
      ['order', 'Ciphertext layout', 'select', { options: [['c1c3c2', 'C1 || C3 || C2'], ['c1c2c3', 'C1 || C2 || C3'], ['der', 'ASN.1 DER (GM/T 0009)']] }],
      ['compressed', 'Compressed C1 point (Encrypt)', 'check'],
    ],
    outputs: [['result', 'Result', { buf: true }]],
    actions: [
      { id: 'enc', label: 'Encrypt', primary: true, run: (v, ctx) => sm2Crypt(v, ctx, true) },
      { id: 'dec', label: 'Decrypt', run: (v, ctx) => sm2Crypt(v, ctx, false) },
    ],
  });
  function sm2Crypt(v, ctx, enc) {
    const k = ecKey(!enc);
    if (!isSm2(k.curve)) throw new Error('SM2 encryption needs the SM2 curve: choose it in the ECC key section');
    const data = ctx.data();
    const e = E();
    if (enc) {
      const r = ec(e.sm2Encrypt({ pub: k.pub, msg: data, order: v.order, compressed: !!v.compressed }));
      const out = Codec.hexToBytes(r.hex);
      return { out: { result: out }, steps: [['C1', r.c1], ['C3 (SM3 hash)', r.c3], ['C2', r.c2]].map((x) => [x[0], x[1].replace(/(..)(?=.)/g, '$1 ')]), done: 'Encrypt: done (' + plural(out.length, 'byte') + ')' };
    }
    const r = ec(e.sm2Decrypt({ priv: k.priv, data, order: v.order }));
    const out = r.bytes ? u8(r.bytes) : Codec.hexToBytes(r.hex);
    return { out: { result: out }, steps: [['Layout', r.order]], done: 'Decrypt: done (' + plural(out.length, 'byte') + ')' };
  }

  buildSection({
    id: 'ecdh', title: 'ECDH shared secret', needs: ['EccCrypto'],
    intro: 'The shared secret (X coordinate of d · Q, SEC 1 3.3.1) of the private key in the ECC key section and the other party\'s public key on the same curve.',
    fields: [
      ['peer', 'Other party\'s public key (hex point)', 'area'],
    ],
    outputs: [['secret', 'Shared secret', { buf: true }]],
    actions: [{
      id: 'derive', label: 'Derive', primary: true,
      run(v) {
        const k = ecKey(true);
        const peer = hexField(v.peer, 'Other party\'s public key', true);
        const r = ec(E().ecdh(k.curve, k.priv, toHex(peer, '')));
        const s = Codec.hexToBytes(r.shared);
        return { out: { secret: s }, steps: [['Shared point Y', r.sharedY]], done: 'ECDH: done (' + plural(s.length, 'byte') + ')' };
      },
    }],
  });

  // When the curve changes, the old key belongs to another curve: clear it.
  if (sections.eckey) {
    sections.eckey.inputs.curve.addEventListener('change', () => {
      const s = sections.eckey;
      if (s.inputs.priv.value || s.inputs.pub.value) {
        s.inputs.priv.value = '';
        s.inputs.pub.value = '';
        s.live.textContent = 'Curve changed: the key fields were cleared';
      }
    });
  }

  // ---------- Clear keys ----------
  const clearStatus = $('crClearStatus');
  function clearKeys() {
    for (const f of keyFields) f.value = '';
    if (sections.eckey) sections.eckey.inputs.pub.value = '';
    rsaCache = { text: null, key: null };
    for (const id in sections) sections[id].clearOutputs();
    if (clearStatus) clearStatus.textContent = 'Keys and results cleared';
  }
  const clearBtn = $('crClearKeys');
  if (clearBtn) clearBtn.addEventListener('click', clearKeys);
  // Do not leave key material in the page when it is put into the back/forward cache.
  window.addEventListener('pagehide', clearKeys);

  refreshInfo();
})();
