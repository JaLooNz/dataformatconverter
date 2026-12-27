/* global Codec */
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);

  // ---------- Shared working buffer ----------
  // `bytes` is the single source of truth. The Convert input box, the output
  // previews, the hex editor, TLV, APDU and Download all read from it.
  let bytes = new Uint8Array(0);
  let bufVersion = 0; // bumped on every change to `bytes`

  const PREVIEW = 64 * 1024; // bytes shown in output previews and in the input box
  const BIN_PREVIEW = 16 * 1024; // binary is 9 characters per byte
  const JSON_MAX = 1024 * 1024; // JSON view is only attempted up to this size
  const SLOW = 1024 * 1024; // "Show all" warns above this size
  const fmtN = (n) => n.toLocaleString('en-US');
  const plural = (n, w) => fmtN(n) + ' ' + w + (n === 1 ? '' : 's');

  // ---------- Status ----------
  let statusTimer;
  function status(msg, isError) {
    const el = $('status');
    el.textContent = msg;
    el.className = 'status show' + (isError ? ' error' : '');
    clearTimeout(statusTimer);
    statusTimer = setTimeout(() => { el.className = 'status'; }, isError ? 6000 : 2500);
  }

  // ---------- Tabs ----------
  function activeTab() {
    const a = document.querySelector('.tab.active');
    return a ? a.dataset.tab : '';
  }
  // WAI-ARIA tabs: roving tabindex, automatic activation, active tab mirrored
  // in the URL hash (#convert, #apdu, ...). The hash is used for nothing else.
  const tabButtons = [...document.querySelectorAll('.tab')];
  const TAB_IDS = tabButtons.map((b) => b.dataset.tab);
  // opts.focus: move focus to the tab; opts.hash: 'push' | 'replace' | false
  function showTab(name, opts) {
    if (!TAB_IDS.includes(name)) return;
    const o = opts || {};
    tabButtons.forEach((b) => {
      const on = b.dataset.tab === name;
      b.classList.toggle('active', on);
      b.setAttribute('aria-selected', on ? 'true' : 'false');
      b.tabIndex = on ? 0 : -1;
      if (on && o.focus) b.focus();
    });
    document.querySelectorAll('.panel').forEach((p) => p.classList.toggle('active', p.id === 'tab-' + name));
    const hash = '#' + name;
    if (o.hash !== false && location.hash !== hash) {
      try {
        if (o.hash === 'push') history.pushState(null, '', hash);
        else history.replaceState(null, '', hash);
      } catch (e) { /* e.g. sandboxed iframe: the tab still switches */ }
    }
    if (name === 'convert') showConvert();
    if (name === 'hexeditor') renderHex();
    if (name === 'download') updateDlInfo();
  }
  function tabFromHash() {
    const h = decodeURIComponent(location.hash.slice(1));
    return TAB_IDS.includes(h) ? h : '';
  }
  tabButtons.forEach((btn) => {
    btn.addEventListener('click', () => showTab(btn.dataset.tab, { hash: 'push' }));
    btn.addEventListener('keydown', (e) => {
      if (e.altKey || e.ctrlKey || e.metaKey) return;
      const i = tabButtons.indexOf(btn);
      let j = -1;
      if (e.key === 'ArrowRight') j = (i + 1) % tabButtons.length;
      else if (e.key === 'ArrowLeft') j = (i - 1 + tabButtons.length) % tabButtons.length;
      else if (e.key === 'Home') j = 0;
      else if (e.key === 'End') j = tabButtons.length - 1;
      if (j < 0) return;
      e.preventDefault();
      showTab(tabButtons[j].dataset.tab, { focus: true, hash: 'replace' });
    });
  });
  window.addEventListener('hashchange', () => {
    const t = tabFromHash();
    if (t && t !== activeTab()) showTab(t, { hash: false });
  });
  // Skip link: focus <main> without touching the hash (it names the tab).
  const skip = document.querySelector('.skip-link');
  if (skip) {
    skip.addEventListener('click', (e) => {
      e.preventDefault();
      $('main').focus();
    });
  }

  // Persistent inline error under a control (role=alert); '' clears it.
  function fieldError(id, controlId, msg) {
    const el = $(id);
    if (!el) return;
    el.textContent = msg || '';
    const c = $(controlId);
    if (c) {
      if (msg) c.setAttribute('aria-invalid', 'true');
      else c.removeAttribute('aria-invalid');
    }
  }

  // ---------- Buffer change tracking ----------
  let outputsDirty = true; // output previews don't reflect `bytes`
  let inputStale = false; // #input doesn't reflect `bytes`
  let inputDetached = false; // buffer too large for #input: the box is empty on purpose
  let inputEdited = false; // user typed in #input since the last sync / convert
  let bufferLabel = ''; // e.g. "Loaded file.bin"
  let bufferName = ''; // name of the loaded file ('' when the buffer came from elsewhere)
  const DEFAULT_PLACEHOLDER = $('input').placeholder;

  // source: 'input' (parsed from #input), 'file', 'editor', 'tlv'
  function bufferChanged(source) {
    bufVersion++;
    outputsDirty = true;
    showAll.clear();
    if (source === 'input') {
      inputStale = false;
      inputDetached = false;
      inputEdited = false;
      bufferLabel = '';
      bufferName = '';
      setInputNote('');
    } else {
      inputStale = true;
      if (source !== 'file') { bufferLabel = ''; bufferName = ''; }
    }
    if (source !== 'editor') clearHistory();
    if (activeTab() === 'convert') showConvert();
    for (const cb of [...bufferListeners]) {
      try { cb(bytes, source); } catch (e) { console.error(e); }
    }
  }

  function setBytes(b, source) {
    bytes = b;
    bufferChanged(source || 'input');
  }

  // Shared buffer for other tabs / modules (e.g. structure.js).
  const bufferListeners = new Set();
  window.AppBuffer = {
    get: () => bytes,
    name: () => bufferName, // file name of the buffer, when it was loaded from a file
    // The hex editor's selected range { start, end (exclusive) }, or null when nothing is selected.
    selection() { const r = getRange(); return r ? { start: r.start, end: r.end } : null; },
    // Same path as a file load or TLV encode: views are marked dirty and the Convert input
    // is rewritten from the buffer (when small) the next time it is shown.
    set(u8, source) {
      if (!(u8 instanceof Uint8Array)) u8 = new Uint8Array(u8 || 0);
      setBytes(u8, source && source !== 'input' ? source : 'external');
      if (activeTab() === 'hexeditor') select(0, true);
    },
    onChange(cb) {
      if (typeof cb !== 'function') return () => {};
      bufferListeners.add(cb);
      return () => bufferListeners.delete(cb);
    },
  };

  function setInputNote(text) {
    $('inputNote').textContent = text;
    $('inputNote').hidden = !text;
    $('input').placeholder = text || DEFAULT_PLACEHOLDER;
  }

  // Rewrite #input from the buffer (or leave it empty when the buffer is large).
  function syncInput() {
    inputStale = false;
    inputEdited = false;
    clearDetect();
    if (bytes.length <= PREVIEW) {
      $('input').value = Codec.bytesToHex(bytes, ' ');
      $('inFormat').value = 'hex';
      inputDetached = false;
      setInputNote('');
    } else {
      $('input').value = '';
      $('inFormat').value = 'auto';
      inputDetached = true;
      setInputNote((bufferLabel || 'Working buffer') + ' (' + plural(bytes.length, 'byte') + ') — the input box shows data up to ' +
        PREVIEW / 1024 + ' KiB; type or paste here to replace the buffer.');
    }
  }

  function showConvert() {
    if (inputStale) syncInput();
    if (outputsDirty) scheduleRender();
  }

  // ---------- Outputs (previews; full text computed on demand) ----------
  let utf8Cache = { v: -1, ok: true };
  function bufferIsUtf8() {
    if (utf8Cache.v !== bufVersion) utf8Cache = { v: bufVersion, ok: Codec.isValidUtf8(bytes) };
    return utf8Cache.ok;
  }

  function jsonOutput() {
    if (!bytes.length) return '';
    if (bytes.length > JSON_MAX) {
      return '(JSON view skipped: the buffer is ' + plural(bytes.length, 'byte') + '; JSON is only parsed up to 1 MiB. Use the JSON tab for large documents.)';
    }
    if (!bufferIsUtf8()) return '(JSON view skipped: the data is not valid UTF-8)';
    try {
      return Codec.formatJson(Codec.bytesToText(bytes));
    } catch (e) {
      return '(not JSON: ' + e.message + ')';
    }
  }

  // full(b) builds the text for byte array b (the whole buffer or a preview prefix).
  const OUTPUTS = {
    outHex: { limit: PREVIEW, full: (b) => Codec.bytesToHex(b, $('hexSpaced').checked ? ' ' : '') },
    outB64: { limit: PREVIEW, full: (b) => Codec.bytesToBase64(b, $('b64Url').checked) },
    outBin: { limit: BIN_PREVIEW, full: (b) => Codec.bytesToBinary(b) },
    outText: {
      limit: PREVIEW,
      full: (b) => Codec.bytesToText(b) + (bufferIsUtf8() ? '' : '\n\n[warning: not valid UTF-8]'),
    },
    outJson: { limit: Infinity, full: jsonOutput },
    outOther: {
      // Text encodings are previewed like the other panes; binary results need the whole buffer.
      get limit() { return OTHER_TEXT.includes($('outFormat').value) ? PREVIEW : Infinity; },
      full: otherOutput,
    },
  };
  const OUT_IDS = Object.keys(OUTPUTS);

  // ---------- "Encode as" pane ----------
  const OTHER_TEXT = ['percent', 'base64url', 'base32', 'base32hex'];
  const OTHER_COMPRESS = ['gzip', 'zlib', 'deflate'];
  const OTHER_PREVIEW_BYTES = PREVIEW; // encoded bytes shown in the text box
  // Last binary result: { key, bytes, info, error, pending: Promise }
  let other = { key: '' };

  function otherKey() { return bufVersion + '|' + $('outFormat').value; }

  function otherText(u8) {
    const shown = u8.length > OTHER_PREVIEW_BYTES && !showAll.has('outOther') ? u8.subarray(0, OTHER_PREVIEW_BYTES) : u8;
    return $('outAs').value === 'base64' ? Codec.bytesToBase64(shown) : Codec.bytesToHex(shown, $('hexSpaced').checked ? ' ' : '');
  }

  function setOtherInfo(text) { $('outOtherInfo').textContent = text || ''; }

  // Compute the binary result for the current buffer and format (async for compression).
  function otherResult() {
    const key = otherKey();
    if (other.key === key) return other;
    const fmt = $('outFormat').value;
    other = { key };
    if (OTHER_COMPRESS.includes(fmt)) {
      const src = bytes;
      other.pending = Codec.compress(src, fmt).then((r) => {
        if (other.key !== key) return;
        other.bytes = r.bytes;
        other.info = FORMAT_NAMES[fmt] + ' via ' + r.method + ': ' + plural(src.length, 'byte') + ' -> ' + plural(r.bytes.length, 'byte') +
          (src.length ? ' (' + Math.round((r.bytes.length / src.length) * 100) + '%)' : '');
        other.pending = null;
        scheduleRender(['outOther']);
      }, (e) => {
        if (other.key !== key) return;
        other.error = e.message;
        other.pending = null;
        scheduleRender(['outOther']);
      });
      return other;
    }
    if (!bytes.length) { other.bytes = new Uint8Array(0); other.info = ''; return other; }
    if (bytes.length > JSON_MAX) { other.error = 'the buffer is ' + plural(bytes.length, 'byte') + '; ' + FORMAT_NAMES[fmt] + ' is only encoded from JSON up to 1 MiB'; return other; }
    if (!bufferIsUtf8()) { other.error = 'the buffer is not valid UTF-8 JSON, so there is nothing to encode as ' + FORMAT_NAMES[fmt]; return other; }
    try {
      const r = Codec.encodeStructured(Codec.bytesToText(bytes), fmt);
      other.bytes = r.bytes;
      other.info = 'JSON encoded as ' + FORMAT_NAMES[fmt] + ': ' + plural(r.bytes.length, 'byte') + (r.warnings.length ? '. Warning: ' + r.warnings.join('; ') : '');
    } catch (e) {
      other.error = (e instanceof SyntaxError ? 'not JSON: ' : '') + e.message;
    }
    return other;
  }

  function otherOutput(b) {
    const fmt = $('outFormat').value;
    if (OTHER_TEXT.includes(fmt)) {
      setOtherInfo('');
      return Codec.encodeText(b, fmt, { pad: $('outPad').checked, form: $('outForm').checked });
    }
    const r = otherResult();
    $('outOtherUse').disabled = !r.bytes;
    if (r.error) { setOtherInfo(''); return '(' + r.error + ')'; }
    if (!r.bytes) { setOtherInfo('Compressing…'); return ''; }
    let info = r.info;
    if (r.bytes.length > OTHER_PREVIEW_BYTES) {
      info += showAll.has('outOther') ? '. Showing all bytes.' : '. Showing the first ' + plural(OTHER_PREVIEW_BYTES, 'byte') + '; Copy copies everything.';
    }
    setOtherInfo(info);
    return otherText(r.bytes);
  }

  async function otherCopyText() {
    const fmt = $('outFormat').value;
    if (OTHER_TEXT.includes(fmt)) return otherOutput(bytes);
    const r = otherResult();
    if (r.pending) await r.pending;
    if (r.error || !r.bytes) return $('outOther').value;
    return $('outAs').value === 'base64' ? Codec.bytesToBase64(r.bytes) : Codec.bytesToHex(r.bytes, $('hexSpaced').checked ? ' ' : '');
  }

  function syncOutOptions() {
    const fmt = $('outFormat').value;
    const text = OTHER_TEXT.includes(fmt);
    $('outPadWrap').hidden = !(fmt === 'base32' || fmt === 'base32hex' || fmt === 'base64url');
    $('outFormWrap').hidden = fmt !== 'percent';
    $('outAsWrap').hidden = text;
    $('outOtherUse').hidden = text;
  }
  // RFC 4648: Base32 is padded, Base64url (section 5) is usually not.
  let padTouched = false;
  $('outPad').addEventListener('change', () => { padTouched = true; scheduleRender(['outOther']); });
  $('outFormat').addEventListener('change', () => {
    const fmt = $('outFormat').value;
    if (!padTouched) $('outPad').checked = fmt !== 'base64url';
    syncOutOptions();
    scheduleRender(['outOther']);
  });
  $('outForm').addEventListener('change', () => scheduleRender(['outOther']));
  $('outAs').addEventListener('change', () => scheduleRender(['outOther']));
  $('outOtherUse').addEventListener('click', async () => {
    const r = otherResult();
    if (r.pending) await r.pending;
    if (!r.bytes) return status(r.error || 'Nothing to use', true);
    const fmt = FORMAT_NAMES[$('outFormat').value];
    setBytes(r.bytes, 'external');
    bufferLabel = fmt + ' output';
    setConvertInfo([]);
    status('The buffer now holds the ' + fmt + ' output (' + plural(bytes.length, 'byte') + ')');
  });
  syncOutOptions();
  const showAll = new Set(); // outputs the user asked to show in full

  // One note line ("Showing first N of M bytes  [Show all]") under each output.
  for (const id of OUT_IDS) {
    if (OUTPUTS[id].limit === Infinity && id !== 'outOther') continue;
    const p = document.createElement('p');
    p.className = 'out-note muted';
    p.id = id + 'Note';
    p.hidden = true;
    const span = document.createElement('span');
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'show-all';
    btn.addEventListener('click', () => {
      if (showAll.has(id)) showAll.delete(id); else showAll.add(id);
      scheduleRender([id]);
    });
    p.append(span, ' ', btn);
    $(id).insertAdjacentElement('afterend', p);
  }

  function renderOne(id) {
    const o = OUTPUTS[id];
    const n = bytes.length;
    const all = showAll.has(id);
    const cut = !all && n > o.limit;
    $(id).value = o.full(cut ? bytes.subarray(0, o.limit) : bytes);
    const note = $(id + 'Note');
    if (!note) return;
    note.hidden = n <= o.limit;
    if (note.hidden) return;
    const [span, btn] = [note.firstChild, note.lastChild];
    if (cut) {
      span.textContent = 'Showing first ' + fmtN(o.limit) + ' of ' + plural(n, 'byte') + '. Copy copies everything.';
      btn.textContent = n > SLOW ? 'Show all (may be slow)' : 'Show all';
      btn.title = n > SLOW ? 'Rendering ' + plural(n, 'byte') + ' into the text box can take several seconds' : '';
    } else {
      span.textContent = 'Showing all ' + plural(n, 'byte') + '.';
      btn.textContent = 'Show preview only';
      btn.title = '';
    }
  }

  const pendingOutputs = new Set();
  let renderQueued = false;
  // Render outputs after the browser has painted (so tab switches stay instant).
  function scheduleRender(ids) {
    if (!ids) outputsDirty = false;
    for (const id of ids || OUT_IDS) pendingOutputs.add(id);
    $('byteCount').textContent = 'Rendering…';
    if (renderQueued) return;
    renderQueued = true;
    requestAnimationFrame(() => setTimeout(flushRender, 0));
  }
  function flushRender() {
    renderQueued = false;
    const ids = [...pendingOutputs];
    pendingOutputs.clear();
    for (const id of ids) renderOne(id);
    $('byteCount').textContent = plural(bytes.length, 'byte');
  }

  // ---------- Copy buttons ----------
  function fallbackCopy(text) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    return ok;
  }
  document.querySelectorAll('.copy').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.dataset.copy;
      const text = id === 'outOther' ? await otherCopyText() : OUTPUTS[id] ? OUTPUTS[id].full(bytes) : $(id).value;
      const msg = 'Copied ' + plural(text.length, 'character');
      try {
        await navigator.clipboard.writeText(text);
        status(msg);
      } catch (e) {
        if (fallbackCopy(text)) status(msg);
        else status('Copy failed: ' + e.message, true);
      }
    });
  });

  // ---------- Convert ----------
  function convert() {
    const input = $('input').value;
    if (inputDetached && !input.trim()) {
      if (Codec.CONTAINER_FORMATS.includes($('inFormat').value)) return convertBuffer($('inFormat').value);
      status('Input box is empty: keeping the ' + plural(bytes.length, 'byte') + ' buffer. Paste data to replace it.');
      return true;
    }
    const fmt = $('inFormat').value;
    try {
      const cands = fmt === 'auto' || chipChosen ? Codec.detectCandidates(input) : null;
      const used = fmt === 'auto' ? cands[0].format : fmt;
      if (cands) showDetect(cands, used); else clearDetect();
      const r = Codec.decodeInput(input, used, { form: $('inForm').checked });
      setBytes(r.bytes, 'input');
      fieldError('inputError', 'input', '');
      setConvertInfo(r.info);
      status('Converted ' + plural(bytes.length, 'byte') + ' from ' + (FORMAT_NAMES[used] || used));
      return true;
    } catch (e) {
      fieldError('inputError', 'input', e.message);
      setConvertInfo([]);
      status(e.message, true);
      return false;
    }
  }

  // Decompress / decode the working buffer itself (large files are not copied into #input).
  function convertBuffer(fmt) {
    try {
      const r = Codec.decodeBytes(bytes, fmt);
      const label = bufferLabel;
      setBytes(r.bytes, 'external');
      bufferLabel = label ? label + ' (' + FORMAT_NAMES[fmt] + ' decoded)' : '';
      fieldError('inputError', 'input', '');
      setConvertInfo(r.info);
      status('Decoded the buffer as ' + FORMAT_NAMES[fmt] + ': ' + plural(bytes.length, 'byte'));
      return true;
    } catch (e) {
      fieldError('inputError', 'input', e.message);
      setConvertInfo([]);
      status(e.message, true);
      return false;
    }
  }

  function setConvertInfo(lines) {
    const el = $('convertInfo');
    el.textContent = lines && lines.length ? lines.join('\n') : '';
    el.hidden = !el.textContent;
  }

  $('convertBtn').addEventListener('click', convert);
  $('input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) convert();
  });
  $('input').addEventListener('input', () => { inputEdited = true; });

  // ---------- Auto-detect label and candidate chips ----------
  // Detection runs in the browser on every (debounced) edit; only the label and
  // chips update live, the conversion itself still waits for Convert.
  const LIVE_DETECT_MAX = 64 * 1024;
  const FORMAT_NAMES = Object.assign({}, Codec.FORMAT_LABELS);
  // Readings that give the same bytes: one is not a real alternative to the other.
  const SAME_BYTES = { base64: 'base64url', base64url: 'base64' };
  // #inFormat was set by clicking a candidate chip. `var` so syncInput() may run before this line.
  var chipChosen = false;
  let liveDetectTimer = 0;

  function hideDetect() {
    $('detected').textContent = '';
    $('detectChips').replaceChildren();
    $('detectChips').hidden = true;
  }

  function clearDetect() {
    chipChosen = false;
    hideDetect();
  }

  // Show "Detected: x"; when the guess is uncertain (top two within 0.2, or the top
  // below 0.6) also show the candidates as toggle buttons. `used` is the format in use.
  function showDetect(cands, used) {
    const top = cands[0];
    if (!used) used = top.format;
    $('detected').textContent = 'Detected: ' + FORMAT_NAMES[top.format] +
      (used !== top.format ? ' (using ' + FORMAT_NAMES[used] + ')' : '');
    const box = $('detectChips');
    const rival = cands.find((c, i) => i > 0 && c.format !== SAME_BYTES[top.format]);
    const unsure = !!rival && (top.confidence < 0.6 || top.confidence - rival.confidence < 0.2);
    if (!unsure && !chipChosen) {
      box.replaceChildren();
      box.hidden = true;
      return;
    }
    const refocus = box.contains(document.activeElement) ? document.activeElement.dataset.format : null;
    const shown = cands.filter((c, i) => c.format === used || (i < 4 && c.confidence >= 0.1));
    box.replaceChildren(...shown.map((c) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'detect-chip';
      b.dataset.format = c.format;
      b.setAttribute('aria-pressed', String(c.format === used));
      b.title = c.reason;
      const name = document.createElement('span');
      name.textContent = FORMAT_NAMES[c.format];
      const conf = document.createElement('span');
      conf.className = 'detect-conf';
      conf.textContent = Math.round(c.confidence * 100) + '%';
      b.append(name, ' ', conf);
      return b;
    }));
    box.hidden = false;
    if (refocus) {
      const again = box.querySelector('[data-format="' + refocus + '"]');
      if (again) again.focus();
    }
  }

  function liveDetect() {
    const input = $('input').value;
    const fmt = $('inFormat').value;
    if (fmt !== 'auto' && !chipChosen) return;
    if (!input.trim() || input.length > LIVE_DETECT_MAX) { hideDetect(); return; }
    showDetect(Codec.detectCandidates(input), fmt === 'auto' ? null : fmt);
  }

  $('input').addEventListener('input', () => {
    clearTimeout(liveDetectTimer);
    liveDetectTimer = setTimeout(liveDetect, 200);
  });
  $('detectChips').addEventListener('click', (e) => {
    const chip = e.target.closest('button[data-format]');
    if (!chip) return;
    $('inFormat').value = chip.dataset.format;
    chipChosen = true;
    syncInOptions();
    convert();
  });
  function syncInOptions() {
    $('inFormWrap').hidden = $('inFormat').value !== 'percent';
  }
  $('inFormat').addEventListener('change', () => {
    chipChosen = false;
    syncInOptions();
    if ($('inFormat').value === 'auto') liveDetect(); else hideDetect();
  });

  $('clearBtn').addEventListener('click', () => {
    $('input').value = '';
    clearDetect();
    setConvertInfo([]);
    fieldError('inputError', 'input', '');
    setBytes(new Uint8Array(0), 'input');
  });
  $('hexSpaced').addEventListener('change', () => scheduleRender(['outHex', 'outOther']));
  $('b64Url').addEventListener('change', () => scheduleRender(['outB64']));

  // A file's bytes become the working buffer (file input, drop.js drag/drop/paste).
  function loadFileBytes(u8, name) {
    name = String(name || 'data.bin');
    $('dlName').value = name;
    bufferLabel = 'Loaded ' + name;
    bufferName = name;
    setBytes(u8, 'file');
  }

  $('fileInput').addEventListener('change', (e) => {
    const f = e.target.files[0];
    if (!f) return;
    const reader = new FileReader();
    reader.onload = () => {
      loadFileBytes(new Uint8Array(reader.result), f.name);
      status('Loaded ' + f.name + ' (' + plural(bytes.length, 'byte') + ')');
    };
    reader.onerror = () => status('Could not read ' + f.name, true);
    reader.readAsArrayBuffer(f);
    e.target.value = '';
  });

  // ---------- Hex editor ----------
  const PAGE = 4096; // bytes per page
  const COLS = 16;
  const HISTORY = 200; // undo steps
  let sel = 0;
  let anchor = null; // other end of the selected range (byte index), or null when nothing is selected
  let navPage = null; // page shown by the page buttons while a range is selected (the cursor stays put)
  let nibble = 0; // 0 = high nibble next, 1 = low nibble next
  let column = 'hex';
  let page = 0;
  let insertMode = false;
  const undoStack = [];
  const redoStack = [];
  const ed = $('hexEditor');
  const hasInspect = typeof Inspect !== 'undefined';
  // Inspector / checksum panel state (declared up here: updateHeInfo() uses it)
  const inspPanel = $('heInspPanel');
  const sumsPanel = $('heSumsPanel');
  const SUMS_CONFIRM = 32 * 1024 * 1024; // larger inputs need a click on "Compute now"
  const SUMS_CHUNK = 1024 * 1024;
  const SUMS_DEBOUNCE = 250;
  let sumsTimer = 0;
  let sumsJob = 0;
  let sumsKey = ''; // what the checksum table shows (or is computing): "bufVersion:start:end"

  function printable(b) {
    return b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.';
  }
  function hex2(b) {
    return (b < 16 ? '0' : '') + b.toString(16).toUpperCase();
  }
  const hx = (n) => '0x' + n.toString(16).toUpperCase();
  function escapeHtml(s) {
    return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  // In insert mode the cursor may sit one past the last byte (to append).
  function maxSel() {
    return Math.max(0, insertMode ? bytes.length : bytes.length - 1);
  }
  function cellCount() {
    return bytes.length + (insertMode ? 1 : 0);
  }
  // Selected range {start, end (exclusive)} or null. The insert-mode end cell is never part of it.
  function getRange() {
    if (anchor === null || !bytes.length) return null;
    const a = Math.min(anchor, bytes.length - 1);
    const b = Math.min(sel, bytes.length - 1);
    return { start: Math.min(a, b), end: Math.max(a, b) + 1 };
  }

  let cells = []; // [data-i] elements of the rendered page
  let painted = ''; // range currently painted ("start:end")

  function renderHex() {
    const total = cellCount();
    const pages = Math.max(1, Math.ceil(total / PAGE));
    if (sel > maxSel()) sel = maxSel();
    page = Math.min(navPage !== null ? navPage : Math.floor(sel / PAGE), pages - 1);
    const start = page * PAGE;
    const end = Math.min(total, start + PAGE);
    const rg = getRange();
    let h = '<div class="he-nav">';
    if (pages > 1) {
      h += '<button type="button" data-nav="first" aria-label="First page"' + (page === 0 ? ' disabled' : '') + '>&laquo;</button> ' +
        '<button type="button" data-nav="-1"' + (page === 0 ? ' disabled' : '') + '>&lsaquo; Prev</button> ' +
        'Page ' + fmtN(page + 1) + ' / ' + fmtN(pages) + ' <span class="muted">(0x' + start.toString(16).toUpperCase() +
        '–0x' + Math.max(start, end - 1).toString(16).toUpperCase() + ')</span> ' +
        '<button type="button" data-nav="1"' + (page === pages - 1 ? ' disabled' : '') + '>Next &rsaquo;</button> ' +
        '<button type="button" data-nav="last" aria-label="Last page"' + (page === pages - 1 ? ' disabled' : '') + '>&raquo;</button>';
    }
    h += '</div><div class="he-row he-head"><span class="he-off">Offset</span><span class="he-hex">';
    for (let c = 0; c < COLS; c++) h += '<span class="he-b">' + hex2(c) + '</span>';
    h += '</span><span class="he-asc">ASCII</span></div>';
    if (bytes.length === 0) {
      h += '<div class="muted he-empty">No data. Type hex digits to create bytes, convert some input, load a file, or press "Append 00".</div>';
    }
    for (let r = start; r < end; r += COLS) {
      let hex = '';
      let asc = '';
      for (let i = r; i < r + COLS; i++) {
        if (i < bytes.length) {
          const s = (i === sel ? ' sel' : '') + (rg && i >= rg.start && i < rg.end ? ' rng' : '');
          const cur = i === sel;
          hex += '<span class="he-b' + s + (cur && column === 'hex' ? ' focus' : '') + '" data-i="' + i + '" data-col="hex">' + hex2(bytes[i]) + '</span>';
          asc += '<span class="he-c' + s + (cur && column === 'asc' ? ' focus' : '') + '" data-i="' + i + '" data-col="asc">' + escapeHtml(printable(bytes[i])) + '</span>';
        } else if (i < end) { // insert-mode end-of-data cell
          const s = i === sel ? ' sel' : '';
          hex += '<span class="he-b he-end' + s + (s && column === 'hex' ? ' focus' : '') + '" data-i="' + i + '" data-col="hex" title="End of data: type to append">__</span>';
          asc += '<span class="he-c he-end' + s + (s && column === 'asc' ? ' focus' : '') + '" data-i="' + i + '" data-col="asc"> </span>';
        } else {
          hex += '<span class="he-b pad">  </span>';
        }
      }
      h += '<div class="he-row"><span class="he-off">' + r.toString(16).toUpperCase().padStart(8, '0') + '</span>' +
        '<span class="he-hex">' + hex + '</span><span class="he-asc">' + asc + '</span></div>';
    }
    ed.innerHTML = h;
    cells = Array.from(ed.querySelectorAll('[data-i]'), (e) => { e._i = +e.dataset.i; return e; });
    painted = rg ? rg.start + ':' + rg.end : '';
    updateHeInfo();
  }

  function rangeText(r) {
    const n = r.end - r.start;
    return 'Selection ' + hx(r.start) + '–' + hx(r.end - 1) + ' (' + r.start + '–' + (r.end - 1) + '), length ' + fmtN(n) + ' (' + hx(n) + ')';
  }

  function updateHeInfo() {
    const mode = insertMode ? 'INSERT' : 'OVERWRITE';
    const colName = column === 'hex' ? 'hex' : 'ASCII';
    const rg = getRange();
    let txt;
    if (!bytes.length) txt = '0 bytes';
    else if (sel >= bytes.length) txt = 'Offset 0x' + sel.toString(16).toUpperCase() + ' (' + sel + ') end of data  |  ' + plural(bytes.length, 'byte');
    else {
      const b = bytes[sel];
      txt = 'Offset 0x' + sel.toString(16).toUpperCase() + ' (' + sel + ')  value 0x' + hex2(b) + ' = ' + b + ' = ' +
        b.toString(2).padStart(8, '0') + '  |  ' + plural(bytes.length, 'byte');
    }
    if (rg) txt = rangeText(rg) + '  |  ' + txt;
    $('heInfo').textContent = txt + '  |  ' + mode + ', ' + colName + ' column';
    const m = $('heMode');
    m.setAttribute('aria-pressed', insertMode ? 'true' : 'false');
    m.textContent = insertMode ? 'Insert mode: on' : 'Insert mode: off';
    $('heCol').querySelectorAll('[data-c]').forEach((s) => s.classList.toggle('on', s.dataset.c === column));
    $('heUndo').disabled = !undoStack.length;
    $('heRedo').disabled = !redoStack.length;
    $('heSelClear').disabled = !rg;
    $('heDelete').textContent = rg ? 'Delete selection' : 'Delete byte';
    updateInspector();
    scheduleSums();
  }

  // Repaint the cursor and range without rebuilding the page.
  function paintSel() {
    ed.querySelectorAll('.sel').forEach((e) => e.classList.remove('sel', 'focus'));
    ed.querySelectorAll('[data-i="' + sel + '"]').forEach((e) => {
      e.classList.add('sel');
      if (e.dataset.col === column) e.classList.add('focus');
    });
    const rg = getRange();
    const key = rg ? rg.start + ':' + rg.end : '';
    if (key === painted) return;
    painted = key;
    for (const e of cells) e.classList.toggle('rng', !!rg && e._i >= rg.start && e._i < rg.end && e._i < bytes.length);
  }
  function updateCell(i) {
    ed.querySelectorAll('[data-i="' + i + '"]').forEach((e) => {
      e.textContent = e.dataset.col === 'hex' ? hex2(bytes[i]) : printable(bytes[i]);
    });
  }
  function scrollToSel() {
    const e = ed.querySelector('.sel');
    if (e) e.scrollIntoView({ block: 'nearest' });
  }

  // Move the cursor; `rebuild` forces a full page render (after inserts/deletes);
  // `extend` keeps (or starts) a range from the anchor to the new cursor position.
  function select(i, rebuild, extend) {
    if (extend && bytes.length) { if (anchor === null) anchor = Math.min(sel, bytes.length - 1); } else anchor = null;
    sel = Math.max(0, Math.min(maxSel(), i));
    nibble = 0;
    navPage = null;
    if (rebuild || Math.floor(sel / PAGE) !== page || !ed.querySelector('[data-i]')) renderHex();
    else { paintSel(); updateHeInfo(); }
    scrollToSel();
  }

  function rawInsert(i, value) {
    const n = new Uint8Array(bytes.length + 1);
    n.set(bytes.subarray(0, i), 0);
    n[i] = value;
    n.set(bytes.subarray(i), i + 1);
    bytes = n;
  }
  function rawDelete(i) {
    rawDeleteRange(i, 1);
  }
  function rawInsertRange(i, data) {
    const n = new Uint8Array(bytes.length + data.length);
    n.set(bytes.subarray(0, i), 0);
    n.set(data, i);
    n.set(bytes.subarray(i), i + data.length);
    bytes = n;
  }
  function rawDeleteRange(i, len) {
    const n = new Uint8Array(bytes.length - len);
    n.set(bytes.subarray(0, i), 0);
    n.set(bytes.subarray(i + len), i);
    bytes = n;
  }

  // History ops: {t:'set', i, old, v} | {t:'ins', i, v} | {t:'del', i, v}
  //   | {t:'setr', i, old: Uint8Array, v: Uint8Array} | {t:'insr', i, v: Uint8Array} | {t:'delr', i, v: Uint8Array}
  //   | {t:'grp', i, ops: [...]} (applied in order, undone in reverse: one undo step)
  function record(op) {
    undoStack.push(op);
    if (undoStack.length > HISTORY) undoStack.shift();
    redoStack.length = 0;
  }
  function clearHistory() {
    undoStack.length = 0;
    redoStack.length = 0;
    nibble = 0;
    anchor = null;
    navPage = null;
  }
  function applyOp(op, reverse) {
    if (op.t === 'grp') {
      const list = reverse ? op.ops.slice().reverse() : op.ops;
      for (const o of list) applyOp(o, reverse);
    } else if (op.t === 'set') bytes[op.i] = reverse ? op.old : op.v;
    else if (op.t === 'setr') bytes.set(reverse ? op.old : op.v, op.i);
    else if (op.t === 'insr' || op.t === 'delr') {
      if ((op.t === 'insr') !== reverse) rawInsertRange(op.i, op.v); else rawDeleteRange(op.i, op.v.length);
    } else if ((op.t === 'ins') !== reverse) rawInsert(op.i, op.v);
    else rawDelete(op.i);
  }
  // Cursor position after (re)doing an op.
  function opAfter(op) {
    if (op.t === 'grp') return opAfter(op.ops[op.ops.length - 1]);
    if (op.t === 'ins') return op.i + 1;
    if (op.t === 'insr' || op.t === 'setr') return op.i + op.v.length;
    return op.i;
  }
  function undo() {
    const op = undoStack.pop();
    if (!op) return status('Nothing to undo');
    applyOp(op, true);
    redoStack.push(op);
    edited();
    select(op.i, true);
  }
  function redo() {
    const op = redoStack.pop();
    if (!op) return status('Nothing to redo');
    applyOp(op, false);
    undoStack.push(op);
    edited();
    select(opAfter(op), true);
  }

  function edited() {
    bufferChanged('editor');
  }
  function insertByte(i, v) {
    rawInsert(i, v);
    record({ t: 'ins', i, v });
  }
  function deleteByte(i) {
    const v = bytes[i];
    rawDelete(i);
    record({ t: 'del', i, v });
  }
  function setByte(i, v) {
    const last = undoStack[undoStack.length - 1];
    const tail = last && last.t === 'grp' ? last.ops[last.ops.length - 1] : last;
    // The second nibble of a byte merges into the op of the first one.
    if (nibble === 1 && tail && tail.i === i && (tail.t === 'set' || tail.t === 'ins') && !redoStack.length) tail.v = v;
    else record({ t: 'set', i, old: bytes[i], v });
    bytes[i] = v;
  }
  // Remove range `r` (may be null) and insert `data` at its start (or at the cursor): one undo step.
  // Returns the offset just after the inserted bytes.
  function replaceRange(r, data) {
    const at = r ? r.start : Math.min(sel, bytes.length);
    const ops = [];
    if (r) {
      ops.push({ t: 'delr', i: at, v: bytes.slice(r.start, r.end) });
      rawDeleteRange(at, r.end - r.start);
    }
    if (data.length === 1) { ops.push({ t: 'ins', i: at, v: data[0] }); rawInsert(at, data[0]); }
    else if (data.length) { ops.push({ t: 'insr', i: at, v: data.slice() }); rawInsertRange(at, data); }
    if (ops.length) record(ops.length === 1 ? ops[0] : { t: 'grp', i: at, ops });
    anchor = null;
    return at + data.length;
  }
  function deleteRange(r) {
    replaceRange(r, new Uint8Array(0));
    edited();
    select(r.start, true);
  }

  function typeNibble(v) {
    if (nibble === 1) {
      setByte(sel, (bytes[sel] & 0xf0) | v);
      edited();
      updateCell(sel);
      // Overwrite mode never grows the buffer: the cursor stays on the last byte.
      if (sel < maxSel()) select(sel + 1);
      else { nibble = 0; updateHeInfo(); }
      return;
    }
    const rg = getRange();
    if (rg && insertMode) { // typing replaces the selection
      replaceRange(rg, Uint8Array.of(v << 4));
      edited();
      select(rg.start, true);
      nibble = 1;
      return;
    }
    if (rg) select(rg.start); // overwrite mode: start typing at the beginning of the selection
    if (insertMode || !bytes.length) {
      insertByte(sel, v << 4);
      edited();
      select(sel, true);
    } else {
      setByte(sel, (v << 4) | (bytes[sel] & 0x0f));
      edited();
      updateCell(sel);
      updateHeInfo();
    }
    nibble = 1;
  }

  function typeChar(c) {
    const rg = getRange();
    if (rg && insertMode) {
      replaceRange(rg, Uint8Array.of(c));
      edited();
      select(rg.start + 1, true);
      return;
    }
    if (rg) select(rg.start);
    if (insertMode || !bytes.length) {
      insertByte(sel, c);
      edited();
      select(sel + 1, true);
    } else {
      setByte(sel, c);
      edited();
      updateCell(sel);
      if (sel < maxSel()) select(sel + 1); else updateHeInfo();
    }
  }

  function backspace() {
    const rg = getRange();
    if (rg) return deleteRange(rg);
    if (!insertMode) { // overwrite mode: just move left
      if (nibble === 1) { nibble = 0; updateHeInfo(); } else select(sel - 1);
      return;
    }
    if (nibble === 1) { // half-typed new byte: remove it
      deleteByte(sel);
      edited();
      select(sel, true);
    } else if (sel > 0) {
      deleteByte(sel - 1);
      edited();
      select(sel - 1, true);
    }
  }

  function deleteAtCursor() {
    const rg = getRange();
    if (rg) return deleteRange(rg);
    if (sel >= bytes.length) return;
    deleteByte(sel);
    edited();
    select(sel, true);
  }

  // Paste bytes at the cursor: insert mode inserts (replacing a selection), overwrite mode
  // overwrites from the cursor / selection start and appends what runs past the end.
  function pasteBytes(data) {
    if (!data.length) return status('Nothing to paste');
    const rg = getRange();
    let end;
    if (insertMode || !bytes.length) {
      end = replaceRange(rg, data);
      status('Inserted ' + plural(data.length, 'byte') + (rg ? ' (replacing ' + plural(rg.end - rg.start, 'byte') + ')' : ''));
    } else {
      const at = rg ? rg.start : Math.min(sel, bytes.length);
      const n = Math.min(data.length, bytes.length - at);
      const ops = [{ t: 'setr', i: at, old: bytes.slice(at, at + n), v: data.slice(0, n) }];
      bytes.set(data.subarray(0, n), at);
      if (n < data.length) {
        ops.push({ t: 'insr', i: bytes.length, v: data.slice(n) });
        rawInsertRange(bytes.length, data.subarray(n));
      }
      record(ops.length === 1 ? ops[0] : { t: 'grp', i: at, ops });
      end = at + data.length;
      status('Overwrote ' + plural(n, 'byte') + (n < data.length ? ', appended ' + plural(data.length - n, 'byte') : ''));
    }
    edited();
    select(end, true);
  }
  function pasteText(text) {
    if (!hasInspect) return;
    let data;
    try { data = Inspect.parseHex(text); } catch (e) { status('Paste: ' + e.message, true); return false; }
    pasteBytes(data);
    return true;
  }

  function setInsertMode(on) {
    insertMode = on;
    select(sel, true, anchor !== null);
  }
  function setColumn(c) {
    column = c;
    nibble = 0;
    paintSel();
    updateHeInfo();
  }

  ed.addEventListener('click', (e) => {
    const nav = e.target.closest('[data-nav]');
    if (!nav) return;
    const pages = Math.max(1, Math.ceil(cellCount() / PAGE));
    const d = nav.dataset.nav;
    const p = d === 'first' ? 0 : d === 'last' ? pages - 1 : Math.max(0, Math.min(pages - 1, page + parseInt(d, 10)));
    if (anchor !== null) { navPage = p; renderHex(); } // keep the selection; Shift+click on this page extends it
    else select(p * PAGE, true);
    ed.scrollTop = 0;
    ed.focus();
  });

  // Mouse: click places the cursor, Shift+click extends the selection, dragging selects.
  let drag = null;
  ed.addEventListener('mousedown', (e) => {
    if (e.button !== 0 || e.target.closest('[data-nav]')) return;
    const t = e.target.closest('[data-i]');
    if (!t) return;
    e.preventDefault(); // no native text selection; focus is set below
    column = t.dataset.col;
    const i = parseInt(t.dataset.i, 10);
    if (e.shiftKey) select(i, false, true);
    else { select(i); drag = i; }
    ed.focus({ preventScroll: true });
  });
  ed.addEventListener('mousemove', (e) => {
    if (drag === null) return;
    if (!(e.buttons & 1)) { drag = null; return; }
    const t = e.target.closest && e.target.closest('[data-i]');
    if (!t) return;
    const i = parseInt(t.dataset.i, 10);
    if (i === sel && anchor !== null) return;
    if (i === drag && anchor === null) return;
    if (anchor === null) anchor = drag;
    select(i, false, true);
  });
  document.addEventListener('mouseup', () => { drag = null; });

  ed.addEventListener('keydown', (e) => {
    const k = e.key;
    if (e.ctrlKey || e.metaKey) {
      if (e.altKey) return;
      const lk = k.toLowerCase();
      if (lk === 'z' && !e.shiftKey) undo();
      else if (lk === 'y' || (lk === 'z' && e.shiftKey)) redo();
      else if (k === 'Home') select(0, false, e.shiftKey);
      else if (k === 'End') select(maxSel(), false, e.shiftKey);
      else if (lk === 'a') selectAll();
      else if (lk === 'c') copyAs();
      else return; // Ctrl+V: the paste event below
      e.preventDefault();
      return;
    }
    if (e.altKey) {
      if (k === 'ArrowLeft' || k === 'ArrowRight') {
        setColumn(k === 'ArrowLeft' ? 'hex' : 'asc');
        e.preventDefault();
      }
      return;
    }
    const x = e.shiftKey;
    let handled = true;
    if (k === 'ArrowLeft') select(sel - 1, false, x);
    else if (k === 'ArrowRight') select(sel + 1, false, x);
    else if (k === 'ArrowUp') select(sel - COLS, false, x);
    else if (k === 'ArrowDown') select(sel + COLS, false, x);
    else if (k === 'PageUp') select(sel - PAGE, false, x);
    else if (k === 'PageDown') select(sel + PAGE, false, x);
    else if (k === 'Home') select(sel - (sel % COLS), false, x);
    else if (k === 'End') select(sel - (sel % COLS) + COLS - 1, false, x);
    else if (k === 'Escape') { if (anchor !== null) select(sel); else handled = false; }
    else if (k === 'Insert') setInsertMode(!insertMode);
    else if (k === 'Backspace') backspace();
    else if (k === 'Delete') deleteAtCursor();
    else if (column === 'hex' && /^[0-9a-fA-F]$/.test(k)) typeNibble(parseInt(k, 16));
    else if (column === 'asc' && k.length === 1 && k.charCodeAt(0) >= 0x20 && k.charCodeAt(0) < 0x7f) typeChar(k.charCodeAt(0));
    else handled = false; // Tab / Shift+Tab move focus normally
    if (handled) e.preventDefault();
  });
  ed.addEventListener('paste', (e) => {
    const text = e.clipboardData ? e.clipboardData.getData('text/plain') : '';
    e.preventDefault();
    pasteText(text);
  });

  function selectAll() {
    if (!bytes.length) return status('No data to select');
    anchor = 0;
    select(bytes.length - 1, false, true);
  }

  function focusEditor() { ed.focus(); }
  $('heFromInput').addEventListener('click', () => {
    if (inputEdited) {
      if (!convert()) return;
    } else status('The buffer already matches the Convert input');
    select(0, true);
  });
  $('heShowConvert').addEventListener('click', () => showTab('convert'));
  $('heMode').addEventListener('click', () => { setInsertMode(!insertMode); focusEditor(); });
  $('heCol').addEventListener('click', () => { setColumn(column === 'hex' ? 'asc' : 'hex'); focusEditor(); });
  $('heUndo').addEventListener('click', () => { undo(); focusEditor(); });
  $('heRedo').addEventListener('click', () => { redo(); focusEditor(); });
  $('heInsert').addEventListener('click', () => {
    insertByte(Math.min(sel, bytes.length), 0);
    edited();
    select(sel, true);
    focusEditor();
  });
  $('heDelete').addEventListener('click', () => { deleteAtCursor(); focusEditor(); });
  $('heAppend').addEventListener('click', () => {
    insertByte(bytes.length, 0);
    edited();
    select(bytes.length - 1, true);
    focusEditor();
  });
  $('heGoto').addEventListener('keydown', (e) => {
    if (e.key !== 'Enter') return;
    const v = e.target.value.trim();
    const n = /^0x/i.test(v) ? parseInt(v.slice(2), 16) : /^[0-9]+$/.test(v) ? parseInt(v, 10) : /^[0-9a-f]+h?$/i.test(v) ? parseInt(v, 16) : NaN;
    if (isNaN(n)) return status('Invalid offset (use decimal, 0x… hex or …h)', true);
    if (n > maxSel()) status('Offset beyond end of data; moved to the last byte');
    select(n);
    focusEditor();
  });
  $('heSelAll').addEventListener('click', () => { selectAll(); focusEditor(); });
  $('heSelClear').addEventListener('click', () => { select(sel); focusEditor(); });

  // ---- Copy as / paste hex ----
  const COPY_WARN = 16 * 1024 * 1024; // ask before formatting more than this
  const COPY_SHOW = 2 * 1024 * 1024; // characters shown in the "copied text" box
  if (hasInspect) {
    for (const f of Inspect.FORMATS) {
      const o = document.createElement('option');
      o.value = f.id;
      o.textContent = f.name;
      $('heCopyFmt').appendChild(o);
    }
  }
  // Synchronous execCommand copy works without a secure context (plain http on a LAN host);
  // navigator.clipboard is the fallback.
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
  function copyAs() {
    if (!hasInspect) return;
    const rg = getRange();
    const r = rg || { start: 0, end: bytes.length };
    const n = r.end - r.start;
    if (!n) return status('No data to copy');
    if (n > COPY_WARN && !window.confirm('Format ' + plural(n, 'byte') + ' for the clipboard? This can take a while and use a lot of memory.')) return;
    const fmt = $('heCopyFmt').value;
    const name = $('heCopyFmt').selectedOptions[0].textContent;
    let out;
    try { out = Inspect.format(bytes.subarray(r.start, r.end), fmt, { base: r.start }); } catch (e) { return status(e.message, true); }
    const what = (rg ? 'selection (' + plural(n, 'byte') + ')' : 'whole buffer (' + plural(n, 'byte') + ')') + ' as ' + name;
    const box = $('heCopyOut');
    box.value = out.text.length > COPY_SHOW ? out.text.slice(0, COPY_SHOW) + '\n…' : out.text;
    $('heCopyWrap').hidden = false;
    writeClipboard(out.text).then((ok) => {
      const msg = (ok ? 'Copied ' : 'Clipboard not available: select the text below and copy it. Formatted ') + what +
        (out.warning ? '. ' + out.warning : '') + (out.text.length > COPY_SHOW ? ' (box shows the first ' + fmtN(COPY_SHOW) + ' characters)' : '');
      $('heCopyNote').textContent = msg;
      $('heCopyNote').classList.toggle('error-text', !!out.warning || !ok);
      status(ok ? 'Copied ' + what : 'Clipboard not available', !ok || !!out.warning);
      if (!ok) { box.focus(); box.select(); }
    });
  }
  $('heCopy').addEventListener('click', copyAs);
  $('heCopyHide').addEventListener('click', () => { $('heCopyWrap').hidden = true; focusEditor(); });

  function showPasteRow() {
    $('hePasteRow').hidden = false;
    $('hePasteInput').focus();
  }
  function hidePasteRow() {
    $('hePasteRow').hidden = true;
    $('hePasteInput').value = '';
  }
  $('hePaste').addEventListener('click', () => {
    if (navigator.clipboard && navigator.clipboard.readText) {
      navigator.clipboard.readText().then((t) => { if (pasteText(t)) focusEditor(); else showPasteRow(); }, showPasteRow);
    } else showPasteRow();
  });
  function applyPasteRow() {
    if (pasteText($('hePasteInput').value)) { hidePasteRow(); focusEditor(); }
  }
  $('hePasteApply').addEventListener('click', applyPasteRow);
  $('hePasteInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); applyPasteRow(); }
    else if (e.key === 'Escape') { e.preventDefault(); hidePasteRow(); focusEditor(); }
  });
  $('hePasteCancel').addEventListener('click', () => { hidePasteRow(); focusEditor(); });

  // ---- Data inspector ----
  function updateInspector() {
    if (!hasInspect || !inspPanel.open) return;
    const rg = getRange();
    const off = rg ? rg.start : sel;
    const cap = $('heInspCap');
    if (!bytes.length) cap.textContent = 'No data.';
    else if (off >= bytes.length) cap.textContent = 'Cursor is past the end of the data.';
    else cap.textContent = 'Bytes at offset ' + hx(off) + ' (' + off + ')' + (rg ? ', the start of the selection' : '') + '.';
    const body = $('heInspBody');
    const frag = document.createDocumentFragment();
    for (const r of Inspect.inspect(bytes, off, rg)) {
      const tr = document.createElement('tr');
      const th = document.createElement('th');
      th.scope = 'row';
      th.textContent = r.label;
      tr.appendChild(th);
      if (r.value !== undefined) {
        const td = document.createElement('td');
        td.colSpan = 2;
        td.textContent = r.value;
        tr.appendChild(td);
      } else {
        for (const k of ['le', 'be']) {
          const td = document.createElement('td');
          td.className = 'he-' + k;
          td.textContent = r[k];
          tr.appendChild(td);
        }
      }
      frag.appendChild(tr);
    }
    body.textContent = '';
    body.appendChild(frag);
  }
  function setEmphasis(v) {
    const t = $('heInspTable');
    t.classList.toggle('he-emph-le', v !== 'be');
    t.classList.toggle('he-emph-be', v === 'be');
  }
  document.querySelectorAll('input[name="heEndian"]').forEach((r) => r.addEventListener('change', () => { if (r.checked) setEmphasis(r.value); }));
  setEmphasis('le');
  inspPanel.addEventListener('toggle', updateInspector);

  // ---- Checksums & hashes (computed in the browser, in chunks, only while the panel is open) ----
  const useSubtle = !!(self.isSecureContext && self.crypto && crypto.subtle && crypto.subtle.digest);

  function sumsTarget() {
    const rg = getRange();
    return rg || { start: 0, end: bytes.length, all: true };
  }
  function scheduleSums() {
    if (!hasInspect || !sumsPanel.open) return;
    const t = sumsTarget();
    if (bufVersion + ':' + t.start + ':' + t.end + (t.all ? ':all' : '') === sumsKey) return;
    clearTimeout(sumsTimer);
    sumsTimer = setTimeout(() => runSums(false), SUMS_DEBOUNCE);
  }
  function sumsRows(values) {
    const body = $('heSumsBody');
    const frag = document.createDocumentFragment();
    for (const a of Inspect.ALGORITHMS) {
      const tr = document.createElement('tr');
      const th = document.createElement('th');
      th.scope = 'row';
      th.textContent = a.name;
      const td = document.createElement('td');
      const code = document.createElement('code');
      code.textContent = values[a.id] || '…';
      td.appendChild(code);
      const tb = document.createElement('td');
      if (values[a.id]) {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'he-mini';
        b.textContent = 'Copy';
        b.setAttribute('aria-label', 'Copy ' + a.name);
        b.dataset.copy = values[a.id].replace(/ \(.*\)$/, '');
        tb.appendChild(b);
      }
      tr.append(th, td, tb);
      frag.appendChild(tr);
    }
    body.textContent = '';
    body.appendChild(frag);
  }
  $('heSumsBody').addEventListener('click', (e) => {
    const b = e.target.closest('[data-copy]');
    if (!b) return;
    writeClipboard(b.dataset.copy).then((ok) => status(ok ? 'Copied ' + b.dataset.copy : 'Clipboard not available', !ok));
  });

  async function runSums(confirmed) {
    clearTimeout(sumsTimer);
    if (!hasInspect || !sumsPanel.open) return;
    const t = sumsTarget();
    const key = bufVersion + ':' + t.start + ':' + t.end + (t.all ? ':all' : '');
    const job = ++sumsJob;
    sumsKey = key;
    const n = t.end - t.start;
    const what = t.all ? 'Whole buffer (' + plural(n, 'byte') + ')' : 'Selection ' + hx(t.start) + '–' + hx(t.end - 1) + ' (' + plural(n, 'byte') + ')';
    const cap = $('heSumsCap');
    const go = $('heSumsGo');
    if (n > SUMS_CONFIRM && !confirmed) {
      cap.textContent = what + ': ' + (n / 1048576).toFixed(1) + ' MB is large, so checksums are not computed automatically.';
      go.hidden = false;
      $('heSumsBody').textContent = '';
      return;
    }
    go.hidden = true;
    const data = bytes.subarray(t.start, t.end);
    const values = {};
    const subtleJobs = [];
    const hashers = [];
    for (const a of Inspect.ALGORITHMS) {
      if (useSubtle && a.subtle) {
        subtleJobs.push(crypto.subtle.digest(a.subtle, data).then(
          (buf) => { values[a.id] = Inspect.toHex(new Uint8Array(buf)); },
          () => { hashers.push([a.id, Inspect.createHasher(a.id).update(data)]); } // unlikely: fall back to JS
        ));
      } else hashers.push([a.id, Inspect.createHasher(a.id)]);
    }
    const jsList = hashers.slice();
    cap.textContent = what + ': computing…';
    sumsRows(values);
    for (let o = 0; o < n; o += SUMS_CHUNK) {
      const chunk = data.subarray(o, o + SUMS_CHUNK);
      for (const h of jsList) h[1].update(chunk);
      if (n > SUMS_CHUNK) {
        cap.textContent = what + ': computing… ' + Math.min(100, Math.round(((o + chunk.length) / n) * 100)) + '%';
        await new Promise((r) => setTimeout(r, 0));
        if (job !== sumsJob) return;
      }
    }
    await Promise.all(subtleJobs);
    if (job !== sumsJob) return;
    for (const [id, h] of hashers) values[id] = h.digest().text;
    cap.textContent = what + (useSubtle ? '. SHA via Web Crypto; others in JavaScript.' : '. All computed in JavaScript.');
    sumsRows(values);
  }
  sumsPanel.addEventListener('toggle', () => { if (sumsPanel.open) { sumsKey = ''; runSums(false); } else { sumsJob++; clearTimeout(sumsTimer); } });
  $('heSumsGo').addEventListener('click', () => runSums(true));

  // ---------- APDU / card data ----------
  const decoder = (typeof Decoder !== 'undefined') ? Decoder.create(self.DecoderModules || []) : null;


  // Made-up reader / driver logs (invented values: public PPSE / Mastercard AIDs, a test PAN).
  const READER_LOG_EXAMPLE = [
    '        Host >> [ 4026B20C ]',
    '        Detect Card Start!!!',
    '                RF >> [ 26 ]',
    '                RF << [ 4400 ]',
    'phpalI14443p4a_Rats',
    '        bFsdi >> [ 08 ]',
    '        bCid >> [ 00 ]',
    'phpalI14443p4a_Rats (5 ms)',
    '        pAts << [ 067577810280 ]',
    '        status << [ 0000 ]',
    'DATA APDU-CMD = [ 00A404000E325041592E5359532E444446303100 ]',
    'phpalI14443p4_Exchange',
    '        wOption >> [ 0000 ]',
    '        pTxBuffer >> [ 00A404000E325041592E5359532E444446303100 ]',
    '                RF >> [ 0200A404000E325041592E5359532E444446303100 ]',
    'IsoHandling (Timeout) [43]',
    'IsoHandling (F=14/A=14/T=14 [0000])',
    'phpalI14443p4_Exchange (480 ms)',
    '        status << [ 0102 ]',
    'DATA APDU-CMD = [ 00A404000E325041592E5359532E444446303100 ]',
    'phpalI14443p4_Exchange',
    '        wOption >> [ 0000 ]',
    '        pTxBuffer >> [ 00A404000E325041592E5359532E444446303100 ]',
    '                RF >> [ 0300A404000E325041592E5359532E444446303100 ]',
    'phpalI14443p4_Exchange (14 ms)',
    '        ppRxBuffer << [ 6F2F840E325041592E5359532E4444463031A51DBF0C1A61184F07A0000000041010500A4D6173746572436172648701019000 ]',
    '        status << [ 0000 ]',
    'DATA APDU-RSP = [ 6F2F840E325041592E5359532E4444463031A51DBF0C1A61184F07A0000000041010500A4D6173746572436172648701019000 ]',
    'DATA APDU-CMD = [ 00A4040007A000000004101000 ]',
    'phpalI14443p4_Exchange',
    '        pTxBuffer >> [ 00A4040007A000000004101000 ]',
    'phpalI14443p4_Exchange (11 ms)',
    '        ppRxBuffer << [ 6F1F8407A0000000041010A514500A4D6173746572436172648701015F2D02656E9000 ]',
    '        status << [ 0000 ]',
    'DATA APDU-RSP = [ 6F1F8407A0000000041010A514500A4D6173746572436172648701015F2D02656E9000 ]',
    '40 26 [FB] (480 ms)',
  ].join('\n');
  const MASKED_LOG_EXAMPLE = [
    'DATA APDU-CMD = [ 00A4040007XXXXXXXX00 ]',
    'phpalI14443p4_Exchange',
    '        pTxBuffer >> [ 00A4040007XXXXXXXX00 ]',
    '                RF >> [ 0200A4040007A000000004101000 ]',
    'phpalI14443p4_Exchange (12 ms)',
    '        ppRxBuffer << [ 6F1F8407XXXXXXXXA514500A4D6173746572436172648701015F2D02656E9000 ]',
    '        status << [ 0000 ]',
    'DATA APDU-CMD = [ 00B2010C00 ]',
    'phpalI14443p4_Exchange',
    '        pTxBuffer >> [ 00B2010C00 ]',
    'phpalI14443p4_Exchange (9 ms)',
    '        ppRxBuffer << [ 702557135413XXXXXXXX0010D2512XXXXXXXXXXXXXXXXF5A085413XXXX00105F24032512319000 ]',
    '        status << [ 0000 ]',
  ].join('\n');
  const TLV_LOG_EXAMPLE = [
    '[L3] Transaction completed',
    'DATA FINAL OUTCOME = [ 9F02060000000010009F03060000000000009F26081122334455667788820219809F360200019F270180 ]',
    'VALUE Priority = [ 1 / 01\'h ]',
    'DATA Message = [ 0102 9F0206000000001000 5F2A020978 ]',
    '                        EMV record data [ 57135413330089600010D25122010000000000000F5F24032512315A08541333XXXXXX0010 ]',
    '                        +TLV [ 57 ]      [ 13 ][ 5413330089600010D25122010000000000000F ]',
    '                        +TLV [ 5F24 ]    [ 03 ][ 251231 ]',
    '        ppRxBuffer << [ 770A820219809404080101009000 ]',
    '                RF << [ 920000 ]',
    '40 26 [FB] (480 ms)',
  ].join('\n');

  // Made-up EMV Kernel 8 (Book C-8) exchange: invented AID (F0...), keys, MACs and cryptograms.
  const C8_TRACE_EXAMPLE = [
    '> 00A404000E325041592E5359532E444446303100',
    '< 6F31840E325041592E5359532E4444463031A51FBF0C1C611A4F07F000000008000150084B45524E454C20388701019F2A0108 9000',
    '> 00A4040007F000000008000100',
    '< 6F308407F0000000080001A52550084B45524E454C20388701019F38089F2B089E409F3704BF0C0A9F2C0702010203800000 9000',
    '> 80A800004E834C0280010102FF00000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F202122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F40A1B2C3D400',
    '< 776E82020109940808010100100101009F810340808182838485868788898A8B8C8D8E8F909192939495969798999A9B9C9D9E9FA0A1A2A3A4A5A6A7A8A9AAABACADAEAFB0B1B2B3B4B5B6B7B8B9BABBBCBDBEBF8C159F02069F03069F1A0295055F2A029A039C019F37049F36020001 9000',
    '> 80EA0000041122334400',
    '< 800A55667788001000300018 9000',
    '> 00B2010C00',
    '< 70145A0854133300896000105F24032712315F340101 9000',
    '> 00B2011400',
    '< DA100F1E2D3C4B5A69788796A5B4C3D2E1F0 9000',
    '> 84320000039F811100',
    '< 00112233445566778899AABBCCDDEEFF0102030405060708 9000',
    '> 80AE80801D00000000100000000000000002500000000080097826122500A1B2C3D400',
    '< 77439F2701809F360200019F810201029F81040500000000809F260811223344556677889F10120110A00000000000000000000000000000FF9F810508A1A2A3A4A5A6A7A8 9000',
    '> 8434000010FFEEDDCCBBAA9988776655443322110000',
    '< 1122334455667788 9000',
  ].join('\n');

  // Made-up EMV card with RSA offline data authentication (SDA, DDA, CDA): the CA, issuer and ICC keys were
  // generated for this example only (RID A000000999 is not assigned to any scheme). Choosing the example
  // offers to store its made-up CA key.
  const ODA_EXAMPLE = {
    trace: "> 00A4040007A000000999101000\n< 6F228407A0000009991010A51750095445535420434152449F38099F37049F02065F2A029000\n> 80A800000E830C55667788000000001000097800\n< 770E82023D00940808010201100101009000\n> 00B2010C00\n< 703B5A0847617390010100105F24033012318C159F02069F03069F1A0295055F2A029A039C019F37048D058A029F37049F49039F37048F01929F4A01829000\n> 00B2020C00\n< 7081BD9081902B10767F5855C09181A52FE1B2E36345D4F133F9724315B24979CB59948EBB3C7798D4F502FAE8C544F60796BD757D6F9F61A718E3742D02B340E9B1FB1291B9C7959D55BFF1F6B008483914AB0B1000BF577FD49C217ECB5FE166ED38FED84FBD13F08BFA1D946AEFEFA3D1F53333D1E95AEAFD601C3121D34596381D68C940FF5C3B44A7350F433D1AAC4EA47451A59224A6C11F64F3AC9E142364BCF2F9996972F338D41D60BCDF8E88CE3DD8DBE5FA00208E795F9F3201039000\n> 00B2011400\n< 7082014A9F468190F3063C57187F7925C70E78B7508389EBA72F4A20122D84A7580B1D090584D961EB11BF279550CDC461E3DBD275E8318892DACC27F917F2FA1B0F5B996C61740F1F01690C6E68415191679CB54259632052D08F4FA39066A30E70A4D8CC16E4C22C7A1C6C466882031DE0866A9451EC96C34379723925F9126D3325094DA04EF439B43E56D6D509410A24BB2000FE3A0A9F481A10E1CE819A3E3BBC8A5B21342C10094129B14E1C96B34FEB61AD9F4703010001938190F3ACC67A16993A23DDC7F7C0BAE17695FFB54EDD9B1A198729C68CFCD697C162F7F5866B3B3E4B54A077CE224E61033AB1B26B28ABABCD4EC1C3E63E584D64464BA54531EF9BF4E5E0AC3A6579707BBE7B2AD7B02E0E9A0808D4A2165254BD8AC34C808C9A43C5F8673878E1A87740294C775C3B9B4D46B978C2A33C7C3C6FE555A23A97A242D37FA2AA2897740450BC9000\n> 00880000041122334400\n< 8081801F6B39278D738360B0602F0CF8C3B62EA18A22708FFC1DBC4A129DAF98FC036AB8286300083DC8EF67051656265B298719412922AB84805D1DE20B6F837E50811C16C6BF6AB08F115E270BD20833B76D487BB956F9640759ABEBE8D61F5F2EFB95F2F8877EFE712C92D158094F9AD44E0040425FB1044D16A3BE18184231B6BB9000\n> 80AE90001D000000001000000000000000025000000000000978261226009988776600\n< 7781A29F2701809F360200129F4B8180503FEA3306B9BEC87192197F38F4C67119A911573CD3E76E344803E7EB1BE1DB9943E7D72EC6F9565EA650C1855FA24DFC9B9BBBE49AC584B173FC398BDD20B3E9E0118090E34DDC7889D528E2DB09878B79B867732B6E76A39C1151F7CDD9EFD90E82B3ECF4AFDE5DD1605F097BF3C83BEFB177679F5B41E01C8DC5D306B68A9F10120110A00003220000000000000000000000FF9000",
    capk: {"rid": "A000000999", "index": "92", "type": "rsa", "modulus": "E0548AB0036DC0307959A4C107A342A405116CF28F455C09FE1B1F30A935DD2F5FCEF33BDE946839239129BDC49E2DAD748F3DB8696EDEE005027DEA44A35A60D508CCB56519BFE32607D7FDB094670F4B38C345A31DE46E58879BBBEA7CB594E7512A3256FA89A00BD38BBF3AC57DF4BEC5455E6900B980BEE1E9DD8A15EF1C090C3DC65F0E8EAF10268052AE0A6EAF", "exponent": "03", "label": "Made-up test CA (example only)", "kind": "test", "checksum": "C5C3E43D74D17FD9EAB17AD958C0E11A6EFDCBCC"},
  };
  const APDU_EXAMPLES = [
    ['Reader log (driver + RF noise)', 'trace', READER_LOG_EXAMPLE],
    ['Reader log with masked card data (X)', 'trace', MASKED_LOG_EXAMPLE],
    ['Entry Point: SELECT PPSE + SEND POI INFORMATION (Book B, transit gate)', 'trace',
      "> 00A404000E325041592E5359532E444446303100\n< 6F47840E325041592E5359532E4444463031A535BF0C329F3E0200019F3F069F02069F1A0261104F07A00000000410108701019F2A010261104F07A00000009999018701029F2A0108 9000\n> 801A00000F830D0000000010000702000102000100\n< 6F27840E325041592E5359532E4444463031A515BF0C1261104F07A00000009999018701019F2A0108 9000"],
    ['EMV contactless trace (PPSE, SELECT, GPO, GENERATE AC)', 'trace',
      '> 00A404000E325041592E5359532E444446303100\n' +
      '< 6F2F840E325041592E5359532E4444463031A51DBF0C1A61184F07A0000000031010500A56495341204445424954870101 9000\n' +
      '> 00A4040007A000000003101000\n' +
      '< 6F328407A0000000031010A527500A564953412044454249548701019F38159F66049F02069F1A0295055F2A029A039C019F3704 9000\n' +
      '> 80A800001D831B36000000000000001000070200000000000702241225001234567800\n' +
      '< 800E1980080101001001020118010200 9000\n' +
      '> 80AE80001D000000001000000000000000070200000000000702241225001234567800\n' +
      '< 80128000123456789ABCDEF01206010A03A00000 9000'],
    ["EMV Kernel 2 (Mastercard) trace (PPSE, GPO, relay resistance, GET/PUT DATA, GENERATE AC with DS)", 'trace', "> 00A404000E325041592E5359532E444446303100\n< 6F33840E325041592E5359532E4444463031A521BF0C1E611C4F07A0000000041010500A4D4153544552434152448701019F2A0102 9000\n> 00A4040007A000000004101000\n< 6F368407A0000000041010A52B500A4D4153544552434152448701019F38069F35019F5C08BF0C109F5D030101019F6E07082600013031AB 9000\n> 80A800000B830922010203040506070800\n< 771D82021981940808010100100103019F6F01009F5F01809F7F0411223344 9000\n> 00B2010C00\n< 70685A0854123456001234595F24032912315F25032301015F3401019F420209789F0702FF009F080200028C1E9F02069F03069F1A0295055F2A029A039C019F37049F35019F34039F7C148E0E000000000000000042031E031F039F5B0CDF6008DF6108DF6201DF63A0 9000\n> 80EA000004A1B2C3D400\n< 800A11223344001000300018 9000\n> 80CA9F7000\n< 9F70050102030405 9000\n> 80DA9F7505AABBCCDDEE\n< 9000\n> 80AE90004A000000001500000000000000082600000080010826261226005A6B7C8D221F030200000000000000000000000000000000000000000102030405060708112233445566778880CAFEBABE00\n< 77319F2701809F360200129F4B1000112233445566778899AABBCCDDEEFF9F10120110A00003220000000000000000000000FF 9000"],
    ["EMV Kernel 3 (Visa) qVSDC trace (PPSE, GPO with TTQ, ARQC, record)", 'trace', "> 00A404000E325041592E5359532E444446303100\n< 6F34840E325041592E5359532E4444463031A522BF0C1F611D4F07A0000000031010500B56495341204352454449548701019F2A0103 9000\n> 00A4040007A000000003101000\n< 6F418407A0000000031010A536500B56495341204352454449548701019F38189F66049F02069F03069F1A0295055F2A029A039C019F3704BF0C089F5A053108260826 9000\n> 80A8000023832136004000000000001000000000000000082600000000000826261226001A2B3C4D00\n< 77568202204094041801010057134761739001010010D29122010000000000000F5F3401009F100706011203A000009F260811223344556677889F2701809F360200219F6C0200809F6E04207000009F5D06000000005000 9000\n> 00B2011C00\n< 70265F24032912319F690701A1B2C3D400809F4B1000112233445566778899AABBCCDDEEFF8F0192 9000"],
    ["EMV Kernel 4 (American Express) trace (PPSE, GPO, record, GENERATE AC)", 'trace', "> 00A404000E325041592E5359532E444446303100\n< 6F32840E325041592E5359532E4444463031A520BF0C1D611B4F07A000000025010950095445535420434152448701019F2A0104 9000\n> 00A4040007A000000025010900\n< 6F288407A0000000250109A51D50095445535420414D45588701019F380C9F35019F6E049F02069F3704 9000\n> 80A8000011830F229CE040030000000010001122334400\n< 7710820219C09404080101009F7103010302 9000\n> 00B2010C00\n< 70715A08374245455400126F5F24032712315F3401008C159F02069F03069F1A0295055F2A029A039C019F37049F70023C008E0C000000000000000001031F009F0D0500000000009F0E0500000000009F0F0500000000009F080200019F5A064D454D4230319F5B0A30303132333435363738 9000\n> 80AE80001D000000001000000000000000084000000000000840261225001122334400\n< 771F9F2701809F360200129F260811223344556677889F10080801320400112233 9000"],
    ["EMV Kernel 5 (JCB) trace (PPSE, GPO, records, GENERATE AC)", 'trace', "> 00A404000E325041592E5359532E444446303100\n< 6F32840E325041592E5359532E4444463031A520BF0C1D611B4F07A000000065101050095445535420434152448701019F2A0105 9000\n> 00A4040007A000000065101000\n< 6F278407A0000000651010A51C500854455354204A43428701019F380C9F52019F53039F35019F1A02 9000\n> 80A800000983070270800022039200\n< 770A82023980940410010200 9000\n> 00B2011400\n< 70545A0835401234567890165F24032712318C189F02069F03069F1A0295055F2A029A039C019F37049F53039F6E04210600009F7C0820039200000000009F0D0500000000009F0E0500000000009F0F050000000000 9000\n> 00B2021400\n< 702757133540123456789016D27122010000000000000F5F200F544553542F43415244484F4C444552 9000\n> 80AE80002000000000250000000000000003920000000000039226122500A1B2C3D470800000\n< 77289F2701809F360200019F260888776655443322119F5001319F10090F01020304050607089F600101 9000"],
    ["EMV Kernel 6 (Discover) trace (PPSE, data storage, GPO, PUT DATA)", 'trace', "> 00A404000E325041592E5359532E444446303100\n< 6F27840E325041592E5359532E4444463031A515BF0C1261104F07A00000015230108701019F2A0106 9000\n> 00A4040007A000000152301000\n< 6F3F8407A0000001523010A5345008444953434F5645528701019F380C9F66049F02069F37045F2A02BF0C15DF3A0102DF3B0E01A8020102030405060708090A0B 9000\n> 80CADF3D00\n< DF3D1C1122334455667788C0FFEE01010200031121C0FFEE0202030010112F 9000\n> 00B201AC00\n< 010548454C4C4F 9000\n> 80A8000019831036000000000000001500A1B2C3D40840DF3C044C4F473100\n< 774B820219809F360200079F260811223344556677889F100A011580200000000000009F2701809F7102009057136011123456789019D29122010000000000000F5F340101D106000000005000 9000\n> 80DADF3F14C0FFEE0100025452414E534954205A4F4E452032\n< 9000"],
    ["EMV Kernel 7 (UnionPay) trace (PPSE, GPO, record, transaction log, balance)", 'trace', "> 00A404000E325041592E5359532E444446303100\n< 6F28840E325041592E5359532E4444463031A516BF0C1361114F08A0000003330101028701019F2A0107 9000\n> 00A4040008A00000033301010200\n< 6F418408A000000333010102A53550095550204352454449548701019F38189F66049F02069F03069F1A0295055F2A029A039C019F3704BF0C099F4D020B0ADF610140 9000\n> 80A8000023832126000080000000001000000000000000015600000000000156261224000A0B0C0D00\n< 774282027C009404080101019F360200059F2608A1A2A3A4A5A6A7A89F100F07010103A00000010A0100000000009F2701409F6C0228009F5D060000000090005F340100 9000\n> 00B2010C00\n< 701B5A0862123456789012325F24032912319F69080111223344280000 9000\n> 80CA9F4F00\n< 9F4F0D9A039F21039F02065F2A029C01 9000\n> 00B2015C00\n< 261224101500000000001000015600 9000\n> 80CA9F5D00\n< 9F5D06000000009000 9000"],
    ['EMV Kernel 8 (C-8) trace (PPSE, SELECT, GPO, relay resistance, READ RECORD, READ DATA, GENERATE AC, WRITE DATA)', 'trace', C8_TRACE_EXAMPLE],
    ['EMV offline data authentication with a made-up CA key (SDA, DDA, CDA certificates and signatures)', 'trace', ODA_EXAMPLE.trace, null, 'oda'],
    ['SELECT PPSE command', 'command', '00A404000E325041592E5359532E444446303100'],
    ['GlobalPlatform secure channel (INITIALIZE UPDATE, EXTERNAL AUTHENTICATE)', 'trace',
      '> 80500000081122334455667788 00\n' +
      '< 00001234567890ABCDEF 2002 0001 A1B2C3D4E5F6 0102030405060708 9000\n' +
      '> 848201001011223344556677888877665544332211\n' +
      '< 9000'],
    ['GlobalPlatform GET STATUS (applications)', 'trace',
      '> 80F24002024F0000\n< E3124F07A0000000620001 9F700107C5030000 00 9000'],
    ['ATR (contact card)', 'atr', '3B8F8001804F0CA000000306030001000000006A'],
    ['ATS (ISO 14443-4)', 'iso14443:ats', '067577810280'],
    ['ISO 14443-4 I-block with CRC_A', 'iso14443:block', '0200A4040007A000000003101000563F'],
    ['ATQA', 'iso14443:atqa', '4400'],
    ['SAK', 'iso14443:sak', '20'],
    ['TVR data element (tag 95)', 'element', '0000048000', '95'],
    ['CVM List (tag 8E)', 'element', '000000000000000042031E031F00', '8E'],
    ['Terminal Capabilities (tag 9F33)', 'element', 'E0F8C8', '9F33'],
    ['Track 2 Equivalent Data (tag 57)', 'element', '4761739001010010D22122011143804400000F', '57'],
    ['ISO 8583 bitmap', 'emv:iso8583-bitmap', '7234054128C28805'],
    ['ISO 8583 0100 authorization request (binary/BCD, TPDU, DE 55 EMV data)', 'iso8583:message',
      '00EE60000100000100723C068020E082001647617390010100100000000000000010001225103000123456103000122525120051000100374761739001010010D25122011143804400000F5445524D303030314D45524348414E543030303030303141434D452053544F5245202020202020202020202020202020504152495320202020202020204652097800989F26081234567890ABCDEF9F2701809F10120110A00003220000000000000000000000FF9F370412345678950500000480009A032412259C01005F2A020978820239009F1A0202509F02060000000010009F360200019F3303E0F8C89F3403420300'],
    ['ISO 8583 0200 financial request (ASCII, 4-digit length header)', 'iso8583:message',
      '3032303430323030373233433434383130384530383430303136353431333333303038393031303433343030313030303030303030303030323535303132323531343330313530303030343231343330313531323235323731323534313130323130303036313233343536343336353132303030303432504F53303030343253484F503030303030303030303432434F524E45522047524F4345525920202020202020202020204E455720594F524B202020202055533834303032303130303138343043303030303030303030353030'],
    ['ISO 8583 0110 authorization response (DE 39, DE 55 issuer data, MAC)', 'iso8583:message',
      '0110722000000E808201164761739001010010000000000000001000122510300112345634333635313031323334353641314232433330305445524D3030303109780036910A1122334455667788303072169F180411223344860D842400000811223344556677880102030405060708'],
    ['Response with status word only', 'response', '63C2'],
    ['Masked response APDU (X, mask shorter than the length)', 'response', '6F1F8407XXXXXXXXA514500A4D6173746572436172648701015F2D02656E9000'],
  ];

  // Kernel selects (APDU and TLV tabs): Auto, Generic EMV, then one entry per loaded kernel module.
  function fillKernelSelect(sel) {
    if (!sel || !decoder || typeof decoder.kernels !== 'function') return;
    for (const k of decoder.kernels()) {
      if ([...sel.options].some((o) => o.value === k.id)) continue;
      const o = document.createElement('option');
      o.value = k.id;
      o.textContent = k.name;
      if (k.title) o.title = k.title;
      sel.appendChild(o);
    }
  }
  // EMV CA public keys stored in this browser (capk-store.js): the decoders recover certificates and check
  // signatures with them. Looking keys up never writes to storage.
  const capkStore = typeof CapkStore !== 'undefined' ? CapkStore.browser() : null;
  function capkOpts() { return capkStore ? { capk: (rid, index) => capkStore.lookup(rid, index) } : {}; }
  function apduKernelOpts() { return Object.assign({ kernel: $('apduKernel').value }, capkOpts()); }

  function initApdu() {
    if (!decoder) return;
    fillKernelSelect($('apduKernel'));
    fillKernelSelect($('tlvKernel'));
    const sel = $('apduMode');
    const opts = [['auto', 'Auto-detect'], ['trace', 'Trace (> command / < response lines)'], ['element', 'Data element (tag + value)']];
    for (const d of decoder.listDecoders()) {
      if (d.id === 'auto') continue;
      opts.push([d.module && d.module !== 'core' && d.id.indexOf(':') === -1 ? d.module + ':' + d.id : d.id, d.name || d.id]);
    }
    for (const [v, t] of opts) {
      const o = document.createElement('option');
      o.value = v;
      o.textContent = t;
      sel.appendChild(o);
    }
    APDU_EXAMPLES.forEach((ex, i) => {
      const o = document.createElement('option');
      o.value = String(i);
      o.textContent = ex[0];
      $('apduExample').appendChild(o);
    });
  }

  function setApduMode(mode) {
    const sel = $('apduMode');
    if ([...sel.options].some((o) => o.value === mode)) sel.value = mode;
    else {
      // decoder ids may be listed without a module prefix
      const short = mode.split(':').pop();
      const m = [...sel.options].find((o) => o.value === short || o.value.endsWith(':' + short));
      if (m) sel.value = m.value;
    }
    $('apduTagWrap').hidden = sel.value !== 'element';
  }

  function textOf(input) {
    // Strip whitespace; accept hex or base64 for byte-based modes
    const fmt = Codec.detectFormat(input);
    return Codec.toBytes(input, fmt === 'binary' || fmt === 'base64' ? fmt : 'hex');
  }

  // Trace detection: test each line separately (a multiline /^\s*.../m regex is quadratic on whitespace-heavy input).
  const TRACE_LINE_RE = /^(>|<|-?>|<-?|c-?apdu|r-?apdu|tx|rx|cmd|rsp|command|response)/i;
  function looksLikeTrace(input) {
    const lines = input.split('\n');
    if (lines.length < 2) return false;
    for (let i = 0; i < lines.length && i < 10000; i++) {
      if (TRACE_LINE_RE.test(lines[i].trimStart())) return true;
    }
    return !!logSource(input); // reader / driver log or frame-capture CSV
  }

  // ---------- Reader logs and frame captures (APDU and TLV tabs) ----------
  const hasTraceLog = typeof TraceLog !== 'undefined';
  const hasMasked = typeof Masked !== 'undefined';
  const hasFrames = () => typeof Trace14443 !== 'undefined' && Trace14443 && typeof Trace14443.isFrameTrace === 'function';
  const maskOpts = hasMasked ? { unmask: Masked.unmask, mark: Masked.markFields, notice: Masked.notice } : {};

  // 'frames' (contactless frame-capture CSV), 'reader' (labelled reader / driver log) or null.
  function logSource(input) {
    if (hasFrames()) {
      try { if (Trace14443.isFrameTrace(input)) return 'frames'; } catch (e) { /* not a capture */ }
    }
    try { if (hasTraceLog && TraceLog.isReaderLog(input)) return 'reader'; } catch (e) { /* not a log */ }
    return null;
  }

  // Channel checkboxes + summary for one tab. The extraction and the choices are kept while the
  // same input is shown.
  function createLogUi(ids, purpose, rerun) {
    const box = $(ids.fieldset);
    const host = $(ids.groups);
    const sum = $(ids.summary);
    let st = null; // { input, src, result, included: Set }
    host.addEventListener('change', (e) => {
      const t = e.target;
      if (!st || !t || t.type !== 'checkbox') return;
      if (t.checked) st.included.add(t.value); else st.included.delete(t.value);
      rerun();
    });
    function render() {
      host.textContent = '';
      const kinds = st.src === 'frames' && Trace14443.KINDS ? Trace14443.KINDS : null;
      for (const g of TraceLog.groups(st.result.channels, kinds)) {
        const fs = document.createElement('fieldset');
        fs.className = 'log-group';
        fs.appendChild(el('legend', null, g.title));
        for (const ch of g.channels) {
          const lab = el('label', 'log-ch');
          const cb = document.createElement('input');
          cb.type = 'checkbox';
          cb.value = ch.label;
          cb.checked = st.included.has(ch.label);
          lab.appendChild(cb);
          lab.appendChild(document.createTextNode(' ' + ch.label + ' '));
          lab.appendChild(el('span', 'muted', '×' + fmtN(ch.count)));
          fs.appendChild(lab);
        }
        host.appendChild(fs);
      }
    }
    return {
      // The extraction for `input` (re-used while the input is unchanged).
      use(input, src) {
        if (!st || st.input !== input || st.src !== src) {
          const result = src === 'frames' ? Trace14443.extract(input) : TraceLog.extract(input);
          const def = src === 'frames' && purpose !== 'tlv' && typeof Trace14443.defaultIncluded === 'function'
            ? Trace14443.defaultIncluded(result.channels) : TraceLog.defaultIncluded(result.channels, purpose);
          st = { input, src, result, included: new Set(def) };
          render();
        }
        box.hidden = false;
        return st;
      },
      summary(text) { sum.textContent = text; sum.hidden = !text; },
      hide() {
        st = null;
        host.textContent = '';
        box.hidden = true;
        sum.textContent = '';
        sum.hidden = true;
      },
    };
  }

  // Masked hex (X nibbles) for a byte-based APDU mode: { bytes, masks } or null.
  const MASK_KIND = { command: 'command', response: 'response', tlv: 'tlv', auto: 'auto', element: 'raw' };
  function maskedInput(input, mode) {
    if (!hasMasked || !Masked.isMaskedHex(input)) return null;
    const r = Masked.unmask(input, MASK_KIND[mode] || 'raw');
    return { bytes: Codec.hexToBytes(r.hex), masks: r.masks };
  }

  // Decode a reader log / frame capture with the chosen channels.
  function runApduLog(input, src) {
    const st = apduLog.use(input, src);
    const entries = TraceLog.cardEntries(st.result, [...st.included]);
    const fields = decoder.decodeTrace(entries, Object.assign({}, maskOpts, apduKernelOpts()));
    const ch = st.result.channels;
    const apduCount = entries.filter((e) => ch[e.label] && ch[e.label].kind === 'apdu' && (e.dir === 'C' || e.dir === 'R')).length;
    apduLog.summary(TraceLog.summary(st.result, [...st.included], 'apdu', apduCount,
      { merged: entries.merged, source: src === 'frames' ? 'Frame capture' : 'Reader log' }));
    return fields;
  }

  let apduExamplePick = null; // examplePicker()s, set up with their tabs
  let tlvExamplePick = null;
  function runApdu() {
    if (apduExamplePick) apduExamplePick.sync();
    apduView.clear();
    if (!decoder) { apduView.error('Decoder failed to load.'); return; }
    const mode = $('apduMode').value;
    const input = $('apduInput').value.trim();
    if (!input) { apduLog.hide(); return status('Nothing to decode', true); }
    try {
      let fields;
      let inputHex = '';
      let isTrace = false;
      const src = (mode === 'auto' || mode === 'trace') ? logSource(input) : null;
      if (src) {
        fields = runApduLog(input, src);
        isTrace = true;
      } else {
        apduLog.hide();
        if (mode === 'trace' || (mode === 'auto' && looksLikeTrace(input))) {
          fields = decoder.decodeTrace(input, Object.assign({}, maskOpts, apduKernelOpts()));
          isTrace = true;
        } else {
          const m = maskedInput(input, mode);
          let b;
          if (mode === 'element') {
            const tag = Codec.cleanHex($('apduTag').value).toUpperCase();
            if (!tag) throw new Error('Enter the tag of the data element');
            b = m ? m.bytes : textOf(input);
            fields = [decoder.describeElement(tag, b, undefined, apduKernelOpts())];
          } else {
            b = m ? m.bytes : textOf(input);
            fields = [mode === 'auto' ? decoder.decodeAuto(b, apduKernelOpts()) : decoder.decodeAs(mode, b, apduKernelOpts())];
            inputHex = Codec.bytesToHex(b);
          }
          if (m && m.masks.length) {
            rootBytes(fields[0], inputHex);
            Masked.markFields(fields[0], m.masks);
            fields.unshift(Masked.notice(m.masks));
          }
        }
      }
      apduView.show(fields, fields.map((f) => rootBytes(f, inputHex)), { separateRoots: isTrace || fields.length > 1, showUnsetBits: $('apduAllBits').checked, trace: isTrace });
      status('Decoded');
    } catch (e) {
      apduView.error(e.message);
      status(e.message, true);
    }
  }

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }

  // ---------- Decoded tree + hex pane (APDU and TLV tabs) ----------
  const hasViews = typeof FieldTree !== 'undefined' && typeof HexView !== 'undefined' && typeof FieldOffsets !== 'undefined';
  const hasOutline = typeof Outline !== 'undefined' && typeof OutlineModel !== 'undefined';

  // Bytes of one top-level decoded field, annotating the tree with byte offsets.
  function rootBytes(f, fallbackHex) {
    if (!hasViews || !f) return new Uint8Array(0);
    if (typeof f.hex === 'string' && f.hex.length && /^[0-9A-Fa-f]*$/.test(f.hex) && f.hex.length % 2 === 0) {
      FieldOffsets.annotate(f, 0);
      return Codec.hexToBytes(f.hex);
    }
    if (fallbackHex) {
      FieldOffsets.annotateList([f], fallbackHex, 0);
      return Codec.hexToBytes(fallbackHex);
    }
    return new Uint8Array(0);
  }

  const posOf = (f) => (f && typeof f.offset === 'number' && typeof f.length === 'number' ? f : null);
  const fieldLabel = (f) => f.name + (f.tag && f.name.indexOf(f.tag) === -1 ? ' (' + f.tag + ')' : '');
  const hexOff = (n) => '0x' + n.toString(16).toUpperCase();

  function createDecodeView(ids) {
    const view = $(ids.view);
    const treeEl = $(ids.tree);
    const pane = $(ids.pane);
    const cap = $(ids.caption);
    const line = $(ids.status);
    const toggle = $(ids.toggle);
    let hv = null;
    let tree = null;
    let roots = []; // [{ field, bytes }]
    let cur = -1; // index into roots shown in the hex pane
    let sep = false;
    let selLine = '';

    // Outline panel beside the tree, and the tree's context menu (lib/outline.js).
    const outline = hasOutline && ids.outline ? Outline.forFieldTree({
      host: view, id: ids.outline.id, label: ids.outline.label, treeContainer: treeEl,
      getTree: () => tree, status, pathText: (p) => describePath(p),
    }) : null;

    function setLine(t) { line.textContent = t; }
    function ensureHex() {
      if (hv || !hasViews) return;
      hv = HexView.create($(ids.hex), { label: ids.label, onHover: onHexHover, onSelect: onHexSelect });
    }
    function rootIndexOf(field) {
      if (!sep) return 0;
      const p = tree ? tree.pathOf(field) : [];
      return roots.findIndex((r) => r.field === p[0]);
    }
    function showRoot(i) {
      if (i === cur || !roots[i]) return;
      cur = i;
      hv.setBytes(roots[i].bytes);
      const n = roots[i].bytes.length;
      cap.textContent = (sep ? roots[i].field.name + ' — ' : '') + plural(n, 'byte');
    }
    // Range list for a path: deepest field gets `main`, ancestors (except a root covering everything) `anc`.
    function ranges(path, main, anc) {
      const out = [{ cls: main, start: 0, end: 0 }, { cls: anc, start: 0, end: 0 }];
      const last = posOf(path[path.length - 1]);
      if (last) out.push({ cls: main, start: last.offset, end: last.offset + Math.max(1, last.length) });
      const total = roots[cur] ? roots[cur].bytes.length : 0;
      for (let i = 0; i < path.length - 1; i++) {
        const a = posOf(path[i]);
        if (a && !(a.offset === 0 && a.length >= total)) out.push({ cls: anc, start: a.offset, end: a.offset + a.length });
      }
      return out;
    }
    function describePath(path) {
      return path.map(fieldLabel).join(' › ');
    }

    function onTreeSelect(field, path) {
      if (!hv) return;
      const ri = rootIndexOf(field);
      if (ri >= 0) showRoot(ri);
      hv.highlight(ranges(path, 'hl-primary', 'hl-secondary'));
      const p = posOf(field);
      if (p) {
        hv.setCursor(p.offset);
        selLine = 'Selected: ' + describePath(path) + ' — ' + plural(p.length, 'byte') + ' at ' + hexOff(p.offset) +
          (typeof field.valueOffset === 'number' ? ' (value at ' + hexOff(field.valueOffset) + ', ' + plural(field.valueLength, 'byte') + ')' : '');
      } else {
        selLine = 'Selected: ' + describePath(path) + ' — derived value, no byte position';
      }
      setLine(selLine);
    }
    function onTreeHover(field, info) {
      if (!hv) return;
      if (!field) { hv.highlight([{ cls: 'hl-hover', start: 0, end: 0 }, { cls: 'hl-hover-anc', start: 0, end: 0 }]); return; }
      if (rootIndexOf(field) !== cur) return;
      if (info && typeof info.offset === 'number') {
        hv.highlight([{ cls: 'hl-hover', start: info.offset, end: info.offset + 1 }, { cls: 'hl-hover-anc', start: 0, end: 0 }]);
        return;
      }
      const p = posOf(field);
      hv.highlight([{ cls: 'hl-hover', start: p ? p.offset : 0, end: p ? p.offset + Math.max(1, p.length) : 0 }, { cls: 'hl-hover-anc', start: 0, end: 0 }]);
    }
    function onHexHover(off) {
      if (!tree) return;
      const root = sep && roots[cur] ? roots[cur].field : undefined;
      const path = off === null ? tree.hoverByOffset(null) : tree.hoverByOffset(off, root);
      if (off === null) {
        hv.highlight([{ cls: 'hl-hover', start: 0, end: 0 }, { cls: 'hl-hover-anc', start: 0, end: 0 }]);
        setLine(selLine);
        return;
      }
      hv.highlight(ranges(path, 'hl-hover', 'hl-hover-anc'));
      const b = roots[cur].bytes[off];
      setLine(hexOff(off) + ' = ' + (b < 16 ? '0' : '') + b.toString(16).toUpperCase() + ': ' +
        (path.length ? describePath(path) : 'not part of a decoded field'));
    }
    function onHexSelect(off) {
      if (!tree) return;
      const root = sep && roots[cur] ? roots[cur].field : undefined;
      if (!tree.selectByOffset(off, root)) setLine(hexOff(off) + ': not part of a decoded field');
    }

    function applyToggle() {
      const on = toggle.checked;
      pane.hidden = !on;
      view.classList.toggle('no-hex', !on);
    }
    toggle.addEventListener('change', applyToggle);
    applyToggle();

    return {
      // rootBytesList[i] = bytes of fields[i] (already annotated with offsets)
      show(fields, rootBytesList, o) {
        const so = o || {};
        if (tree) tree.destroy();
        treeEl.textContent = '';
        if (!hasViews) { treeEl.textContent = 'Viewer failed to load.'; return; }
        ensureHex();
        sep = !!so.separateRoots;
        // Without separate roots every top-level field shares the first byte array.
        roots = sep ? fields.map((f, i) => ({ field: f, bytes: rootBytesList[i] || new Uint8Array(0) }))
          : [{ field: fields[0] || null, bytes: rootBytesList[0] || new Uint8Array(0) }];
        cur = -1;
        selLine = 'Hover a byte to see its field; click a field or a byte to select it.';
        tree = FieldTree.render(treeEl, fields, {
          showUnsetBits: !!so.showUnsetBits, separateRoots: sep, label: ids.label + ' fields',
          onSelect: onTreeSelect, onHover: onTreeHover,
        });
        view.hidden = false;
        applyToggle();
        if (outline) {
          try { outline.setNodes(ids.outline.model(fields, so)); } catch (e) { outline.clear(); }
        }
        // the first root with bytes (a notice such as "Masked data" has none)
        const first = roots.findIndex((r) => r.bytes.length);
        showRoot(first < 0 ? 0 : first);
        setLine(selLine);
      },
      error(msg) {
        this.clear();
        view.hidden = false;
        pane.hidden = true;
        treeEl.appendChild(el('p', 'error-text', msg));
      },
      clear() {
        if (tree) tree.destroy();
        tree = null;
        if (outline) outline.clear();
        roots = [];
        cur = -1;
        treeEl.textContent = '';
        if (hv) hv.setBytes(new Uint8Array(0));
        cap.textContent = '';
        setLine('');
      },
    };
  }

  const apduView = createDecodeView({
    view: 'apduView', tree: 'apduOut', pane: 'apduHexPane', hex: 'apduHex', caption: 'apduHexCap',
    status: 'apduHexStatus', toggle: 'apduShowBytes', label: 'APDU bytes',
    outline: { id: 'apduOutline', label: 'Decoded data outline', model: (fields, so) => (so.trace ? OutlineModel.fromTrace(fields) : OutlineModel.fromFields(fields)) },
  });
  const apduLog = hasTraceLog ? createLogUi({ fieldset: 'apduLogChannels', groups: 'apduLogGroups', summary: 'apduLogSummary' }, 'apdu', () => runApdu())
    : { use() { throw new Error('Log support failed to load'); }, summary() {}, hide() {} };

  // Example pickers (APDU / Card, TLV): the chosen example stays selected while the input holds it, so
  // the screen shows what is loaded. Editing the input, or loading other data into it, sets the picker
  // back to "Choose...". The Reload button (shown while an example is selected) loads it again, since
  // choosing the selected option again fires no change event.
  function examplePicker(selId, inputId, load) {
    const sel = $(selId);
    const input = $(inputId);
    const reload = $(selId + 'Reload');
    let loaded = null; // the input text the example put there
    function reset() {
      sel.value = '';
      loaded = null;
      if (reload) reload.hidden = true;
    }
    function pick() {
      if (sel.value === '') { reset(); return; }
      loaded = null; // not compared while the example loads (load() decodes, which calls sync())
      load(parseInt(sel.value, 10));
      loaded = input.value;
      if (reload) reload.hidden = false;
    }
    sel.addEventListener('change', pick);
    if (reload) reload.addEventListener('click', pick);
    input.addEventListener('input', () => { if (loaded !== null) reset(); });
    return { sync() { if (loaded !== null && input.value !== loaded) reset(); } };
  }

  if (decoder) {
    initApdu();
    $('apduMode').addEventListener('change', () => setApduMode($('apduMode').value));
    $('apduKernel').addEventListener('change', () => { if ($('apduInput').value.trim()) runApdu(); });
    $('apduDecodeBtn').addEventListener('click', runApdu);
    $('apduAllBits').addEventListener('change', () => { if ($('apduOut').childNodes.length) runApdu(); });
    $('apduInput').addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) runApdu(); });
    apduExamplePick = examplePicker('apduExample', 'apduInput', (i) => {
      const ex = APDU_EXAMPLES[i];
      if (!ex) return;
      setApduMode(ex[1]);
      $('apduInput').value = ex[2];
      if (ex[3]) $('apduTag').value = ex[3];
      const offer = $('apduCapkOffer');
      if (offer) { offer.dataset.want = ex[4] === 'oda' ? '1' : ''; offerExampleKey(); }
      runApdu();
    });
    if ($('apduCapkAdd')) {
      $('apduCapkAdd').addEventListener('click', () => {
        if (!capkStore) return;
        try { capkStore.put(ODA_EXAMPLE.capk, { replace: true }); status('Stored the made-up test CA key ' + ODA_EXAMPLE.capk.rid + ' / ' + ODA_EXAMPLE.capk.index); } catch (err) { status(err.message, true); }
      });
    }
    $('apduFromInput').addEventListener('click', () => {
      $('apduInput').value = Codec.bytesToHex(bytes);
      runApdu();
    });
  }


  // ---------- TLV ----------
  let lastTlv = null;
  const TLV_EXAMPLES = [
    ['Reader log (TLV values among other output)', TLV_LOG_EXAMPLE],
    ['FCI template (SELECT response data)', '6F1F8407A0000000041010A514500A4D6173746572436172648701015F2D02656E'],
    ['EMV Kernel 8 (C-8) Data Record (BF8102) and Outcome Parameter Set', 'BF81022982020109950580000000829F1D086C800090000000009F81040500000000829F810D0270FC9F2701809F8210081020F0F0B0F0FF00'],
    ['Masked record (X, one mask shorter than its length)', '702557135413XXXXXXXX0010D2512XXXXXXXXXXXXXXXXF5A085413XXXX00105F2403251231'],
  ];

  // Raw TLV nodes (Codec.decodeTlv) as Fields with byte positions, for the tree + hex pane.
  function tlvNodesToFields(nodes, b) {
    return nodes.map((n) => {
      const tagLen = n.tag.length / 2;
      const l0 = b[n.offset + tagLen];
      const lenLen = l0 === undefined || l0 <= 0x80 ? 1 : 1 + (l0 & 0x7f);
      const header = tagLen + lenLen;
      const f = {
        name: n.tag,
        value: 'len ' + n.length + (n.indefinite ? ' (indefinite)' : '') + '  @' + n.offset + ' ' + n.tagClass + (n.constructed ? ', constructed' : ''),
        offset: n.offset,
        length: Math.min(b.length - n.offset, header + n.length + (n.indefinite ? 2 : 0)),
        valueOffset: n.offset + header,
        valueLength: n.length,
      };
      if (n.children) f.children = tlvNodesToFields(n.children, b);
      else {
        f.hex = n.value || '';
        const v = Codec.hexToBytes(n.value || '');
        f.note = v.length ? 'ASCII "' + Array.from(v).map(printable).join('') + '"' : '(empty)';
      }
      return f;
    });
  }

  const tlvView = createDecodeView({
    view: 'tlvView', tree: 'tlvTree', pane: 'tlvHexPane', hex: 'tlvHex', caption: 'tlvHexCap',
    status: 'tlvHexStatus', toggle: 'tlvShowBytes', label: 'TLV bytes',
    outline: { id: 'tlvOutline', label: 'TLV outline', model: (fields) => OutlineModel.fromFields(fields, { tagged: true }) },
  });

  const tlvLog = hasTraceLog ? createLogUi({ fieldset: 'tlvLogChannels', groups: 'tlvLogGroups', summary: 'tlvLogSummary' }, 'tlv', () => runTlv())
    : { use() { throw new Error('Log support failed to load'); }, summary() {}, hide() {} };

  // Kernel chosen for kernel-dependent tags (Auto = detected from the data).
  function tlvKernelOpts() { return Object.assign({ kernel: $('tlvKernel').value }, capkOpts()); }
  // Decode again when the stored CA keys change (added, deleted, imported or changed in another tab).
  if (capkStore) {
    capkStore.onChange(() => {
      if (decoder && $('apduInput').value.trim() && $('apduOut').childNodes.length) runApdu();
      if ($('tlvInput').value.trim() && $('tlvTree').childNodes.length) runTlv();
      offerExampleKey();
    });
  }
  // The ODA example's made-up CA key: a note with an "Add" button while the key is not stored.
  function offerExampleKey() {
    const box = $('apduCapkOffer');
    if (!box) return;
    const want = box.dataset.want === '1' && capkStore && !capkStore.get(ODA_EXAMPLE.capk.rid, ODA_EXAMPLE.capk.index);
    box.hidden = !want;
  }

  // TLV values in a reader log: each one its own root ("Line 6 · DATA FINAL OUTCOME").
  function runTlvLog(input, src) {
    const st = tlvLog.use(input, src);
    const items = TraceLog.tlvItems(st.result, [...st.included]);
    const named = decoder && $('tlvNamed').checked;
    const raw = { describeTlv: (b) => tlvNodesToFields(Codec.decodeTlv(b, { skipPadding: $('tlvSkipPad').checked }), b) };
    const kernel = { describeTlv: (b) => decoder.describeTlv(b, undefined, tlvKernelOpts()) };
    const fields = TraceLog.decodeTlvItems(items, named ? kernel : raw, hasMasked ? Masked : null);
    lastTlv = null;
    tlvLog.summary(TraceLog.summary(st.result, [...st.included], 'tlv', items.length, { source: src === 'frames' ? 'Frame capture' : 'Reader log' }));
    if (!fields.length) throw new Error('No TLV values in the chosen channels');
    tlvView.show(fields, fields.map((f) => rootBytes(f, '')), { separateRoots: true });
    status('Decoded ' + plural(items.length, 'TLV value') + ' from the log');
  }

  function runTlv() {
    if (tlvExamplePick) tlvExamplePick.sync();
    tlvView.clear();
    try {
      const fmt = $('tlvInFormat').value;
      const input = $('tlvInput').value;
      const src = fmt === 'auto' && input.indexOf('\n') !== -1 ? logSource(input) : null;
      if (src) { runTlvLog(input, src); return; }
      tlvLog.hide();
      let b;
      let masks = [];
      if ((fmt === 'auto' || fmt === 'hex') && hasMasked && Masked.isMaskedHex(input)) {
        const r = Masked.unmaskTlv(input);
        b = Codec.hexToBytes(r.hex);
        masks = r.masks;
      } else {
        const used = fmt === 'auto' ? bestByteFormat(input) : fmt;
        if (used !== 'hex' && used !== 'base64' && used !== 'binary') throw new Error('TLV input must be hex, Base64 or binary');
        b = Codec.toBytes(input, used);
      }
      lastTlv = Codec.decodeTlv(b, { skipPadding: $('tlvSkipPad').checked });
      let fields;
      if (decoder && $('tlvNamed').checked) {
        fields = decoder.describeTlv(b, undefined, tlvKernelOpts());
        if (hasViews) FieldOffsets.annotateList(fields, Codec.bytesToHex(b), 0);
      } else {
        fields = tlvNodesToFields(lastTlv, b);
      }
      if (masks.length) {
        Masked.markFields({ name: '', offset: 0, length: b.length, children: fields }, masks);
        fields.unshift(Masked.notice(masks));
      }
      tlvView.show(fields, [b], { separateRoots: false });
      status('Decoded ' + lastTlv.length + ' top-level TLV object(s)');
    } catch (e) {
      lastTlv = null;
      tlvView.error(e.message);
      status(e.message, true);
    }
  }
  $('tlvDecodeBtn').addEventListener('click', runTlv);
  $('tlvKernel').addEventListener('change', () => { if ($('tlvInput').value.trim()) runTlv(); });
  TLV_EXAMPLES.forEach((ex, i) => {
    const o = document.createElement('option');
    o.value = String(i);
    o.textContent = ex[0];
    $('tlvExample').appendChild(o);
  });
  tlvExamplePick = examplePicker('tlvExample', 'tlvInput', (i) => {
    const ex = TLV_EXAMPLES[i];
    if (!ex) return;
    $('tlvInput').value = ex[1];
    $('tlvInFormat').value = 'auto';
    runTlv();
  });

  $('tlvFromInput').addEventListener('click', () => {
    $('tlvInput').value = Codec.bytesToHex(bytes);
    $('tlvInFormat').value = 'hex';
    if (tlvExamplePick) tlvExamplePick.sync();
  });

  $('tlvToJson').addEventListener('click', () => {
    if (!lastTlv) return status('Decode some TLV first', true);
    $('tlvJson').value = JSON.stringify(Codec.tlvToEncodable(lastTlv), null, 2);
  });

  $('tlvEncodeBtn').addEventListener('click', () => {
    try {
      const enc = Codec.encodeTlv(JSON.parse($('tlvJson').value));
      $('tlvEncoded').value = Codec.bytesToHex(enc);
      setBytes(enc, 'tlv');
      status('Encoded ' + enc.length + ' bytes (also loaded into the working buffer)');
    } catch (e) {
      status(e.message, true);
    }
  });

  // ---------- JSON ----------
  function indentValue() {
    const v = $('jsonIndent').value;
    return v === 'tab' ? '\t' : parseInt(v, 10);
  }
  function listSome(items, max) {
    const shown = items.slice(0, max);
    return shown.join(', ') + (items.length > max ? ' and ' + (items.length - max) + ' more' : '');
  }
  // Non-blocking warnings about things JSON.parse silently loses.
  function jsonWarnings(src) {
    const w = $('jsonWarn');
    w.textContent = '';
    w.hidden = true;
    if (typeof Codec.analyzeJson !== 'function') return;
    let a;
    try { a = Codec.analyzeJson(src); } catch (e) { return; }
    if (!a || !a.valid) return;
    const parts = [];
    const dups = a.duplicateKeys || [];
    const bigs = a.bigNumbers || [];
    if (dups.length) {
      parts.push('Duplicate keys (only the last value is kept): ' + listSome(dups.map((d) =>
        (d.path || JSON.stringify(d.key)) + (d.line ? ' (line ' + d.line + ', column ' + d.column + ')' : '')), 10) + '.');
    }
    if (bigs.length) {
      parts.push('Numbers JavaScript would round: ' + listSome(bigs.map((n) => (n.path ? n.path + ' = ' : '') + n.text), 10) + '.');
    }
    if (!parts.length) return;
    w.textContent = 'Warning: ' + parts.join(' ');
    w.hidden = false;
  }
  // JSON or XML, from the content (XML starts with "<" and a name, "?" or "!").
  const hasXml = typeof XmlText !== 'undefined';
  function docKind(src) { return hasXml && XmlText.looksLikeXml(src) ? 'xml' : 'json'; }
  function xmlWarnings(doc) {
    const w = $('jsonWarn');
    w.textContent = doc && doc.warnings && doc.warnings.length ? 'Warning: ' + doc.warnings.join(' ') : '';
    w.hidden = !w.textContent;
  }
  // act: 'format' | 'minify' | 'validate'
  function docAction(act) {
    const src = $('jsonText').value;
    const kind = docKind(src);
    const name = kind === 'xml' ? 'XML' : 'JSON';
    try {
      let out = src;
      let doc = null;
      if (kind === 'xml') {
        if (act === 'format') out = XmlText.format(src, indentValue());
        else if (act === 'minify') out = XmlText.minify(src);
        doc = XmlText.parse(src);
      } else if (act === 'format') out = Codec.formatJson(src, indentValue());
      else if (act === 'minify') out = Codec.minifyJson(src);
      else JSON.parse(src);
      $('jsonText').value = out;
      fieldError('jsonError', 'jsonText', '');
      status(act === 'format' ? 'Formatted ' + name : act === 'minify' ? 'Minified ' + name : 'Valid ' + name);
      if (kind === 'xml') xmlWarnings(doc); else jsonWarnings(src);
    } catch (e) {
      $('jsonWarn').hidden = true;
      fieldError('jsonError', 'jsonText', 'Invalid ' + name + ': ' + e.message);
      status('Invalid ' + name + ': ' + e.message, true);
    }
    buildDocTree();
  }
  $('jsonFormat').addEventListener('click', () => docAction('format'));
  $('jsonMinify').addEventListener('click', () => docAction('minify'));
  $('jsonValidate').addEventListener('click', () => docAction('validate'));

  // Tree of the JSON / XML text (an outline panel beside the text area): choosing an item selects its
  // range in the text area and scrolls it into view.
  const DOC_TREE_AUTO_MAX = 4 * 1024 * 1024; // larger texts get their tree on Format / Minify / Validate
  const docOutline = hasOutline ? Outline.create({
    host: $('jsonText'), id: 'jsonOutline', title: 'Tree', label: 'Document tree',
    onChoose: (node) => { if (node.target && typeof node.target.start === 'number') selectTextRange($('jsonText'), node.target.start, node.target.end); },
  }) : null;
  function buildDocTree() {
    if (!docOutline) return;
    const src = $('jsonText').value;
    $('jsonKind').textContent = src.trim() ? 'Detected: ' + (docKind(src) === 'xml' ? 'XML' : 'JSON') : '';
    if (!src.trim()) { docOutline.clear(); return; }
    const kind = docKind(src);
    try {
      const r = kind === 'xml' ? OutlineModel.fromXml(XmlText.parse(src)) : OutlineModel.fromJson(src, Codec);
      docOutline.setNodes(r.nodes, { note: (r.truncated ? 'Only the first ' + r.count.toLocaleString('en-US') + ' nodes are shown. ' : '') });
    } catch (e) {
      docOutline.setMessage('Not valid ' + (kind === 'xml' ? 'XML' : 'JSON') + ': ' + e.message, true);
    }
  }
  let docTreeTimer = 0;
  $('jsonText').addEventListener('input', () => {
    clearTimeout(docTreeTimer);
    if ($('jsonText').value.length > DOC_TREE_AUTO_MAX) return;
    docTreeTimer = setTimeout(buildDocTree, 300);
  });
  // Select [start, end) in a text area and scroll it there (measured with a hidden copy of the text
  // before the range, laid out like the text area, since wrapped lines have no fixed height).
  function selectTextRange(ta, start, end) {
    const len = ta.value.length;
    const a = Math.max(0, Math.min(start, len));
    const b = Math.max(a, Math.min(end < 0 ? a : end, len));
    ta.focus({ preventScroll: true });
    ta.setSelectionRange(a, b);
    const cs = getComputedStyle(ta);
    const m = document.createElement('div');
    m.setAttribute('aria-hidden', 'true');
    m.className = 'ta-measure';
    for (const p of ['fontFamily', 'fontSize', 'fontWeight', 'lineHeight', 'letterSpacing', 'tabSize', 'wordSpacing']) m.style[p] = cs[p];
    m.style.width = Math.max(10, ta.clientWidth - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight)) + 'px';
    m.textContent = ta.value.slice(0, a) + '.';
    document.body.appendChild(m);
    const y = m.scrollHeight;
    m.remove();
    ta.scrollTop = Math.max(0, y - ta.clientHeight / 3);
    const r = ta.getBoundingClientRect();
    if (r.top < 0 || r.top > window.innerHeight - 40) ta.scrollIntoView({ block: 'nearest' });
  }

  // For byte-oriented tools (TLV), pick the most likely of hex / Base64 / binary.
  function bestByteFormat(input) {
    const c = typeof Codec.detectCandidates === 'function'
      ? Codec.detectCandidates(input).find((x) => x.format === 'hex' || x.format === 'base64' || x.format === 'binary')
      : null;
    return c ? c.format : Codec.detectFormat(input);
  }

  // ---------- Download ----------
  // Default: build the file in the browser with a Blob (no upload, no size limit).
  // Optional: POST to /api/download for a server response with Content-Disposition.
  const DL_SAFE_TYPES = new Set(['application/octet-stream', 'text/plain', 'application/json', 'application/pdf',
    'image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/bmp', 'audio/wav', 'audio/mpeg', 'video/mp4']);
  function dlMode() {
    const r = document.querySelector('input[name="dlMode"]:checked');
    return r ? r.value : 'browser';
  }
  function updateDlInfo() {
    const mode = dlMode();
    $('dlTypeWrap').hidden = mode !== 'browser' || $('dlDisp').value !== 'inline';
    $('dlTypeNote').hidden = $('dlTypeWrap').hidden;
    $('dlInfo').textContent = plural(bytes.length, 'byte') +
      (mode === 'browser' ? ' will be saved directly from this page.' : ' will be sent to the server and returned as application/octet-stream.');
  }
  function safeFilename(name) {
    let n = String(name || '').replace(/[\/\\]/g, '_')
      .replace(/[\x00-\x1f\x7f"\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g, '').trim();
    if (!n || n === '.' || n === '..') n = 'data.bin';
    return n.slice(0, 200);
  }
  function browserDownload() {
    const inline = $('dlDisp').value === 'inline';
    let type = inline ? $('dlType').value : 'application/octet-stream';
    if (!DL_SAFE_TYPES.has(type)) type = 'application/octet-stream';
    if (type === 'text/plain') type = 'text/plain;charset=utf-8';
    const blob = new Blob([bytes], { type: type });
    const url = URL.createObjectURL(blob);
    if (inline) {
      const w = window.open(url, '_blank', 'noopener');
      if (!w) status('The browser blocked the new tab; allow pop-ups for this page or use attachment', true);
      else status('Opened ' + plural(bytes.length, 'byte') + ' as ' + type.split(';')[0]);
    } else {
      const a = document.createElement('a');
      a.href = url;
      a.download = safeFilename($('dlName').value);
      document.body.appendChild(a);
      a.click();
      a.remove();
      status('Saved ' + a.download + ' (' + plural(bytes.length, 'byte') + ')');
    }
    // Give the browser time to start reading the Blob before releasing it.
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  }
  $('dlForm').addEventListener('submit', (e) => {
    if (!bytes.length) {
      e.preventDefault();
      return status('Nothing to download: convert or load some data first', true);
    }
    if (dlMode() === 'browser') {
      e.preventDefault();
      browserDownload();
      return;
    }
    $('dlData').value = Codec.bytesToBase64(bytes);
    // Inline opens a new tab; attachment can stay on this page.
    e.target.target = $('dlDisp').value === 'inline' ? '_blank' : '_self';
  });
  document.querySelectorAll('input[name="dlMode"]').forEach((r) => r.addEventListener('change', updateDlInfo));
  $('dlDisp').addEventListener('change', updateDlInfo);
  updateDlInfo();

  // Hooks for other scripts (drop.js): load data into a tab without simulating
  // DOM events. Every load* also makes the bytes the shared working buffer.
  window.AppPanels = {
    showTab: (name) => showTab(name, { hash: 'push' }),
    activeTab,
    status,
    looksLikeTrace,
    bestByteFormat,
    loadFile: loadFileBytes,
    convert: { load(u8, name) { loadFileBytes(u8, name); showTab('convert', { hash: 'push' }); } },
    hexeditor: {
      load(u8, name) {
        loadFileBytes(u8, name);
        showTab('hexeditor', { hash: 'push' });
        select(0, true);
      },
    },
    structure: { load(u8, name) { loadFileBytes(u8, name); showTab('structure', { hash: 'push' }); } },
    // JSON or XML text (detected from the content)
    json: {
      load(text) {
        showTab('json', { hash: 'push' });
        $('jsonText').value = text;
        docAction('validate');
      },
    },
    // mode: an APDU decoder id ('auto', 'trace', 'module:id', ...)
    apdu: {
      load(text, mode) {
        showTab('apdu', { hash: 'push' });
        $('apduInput').value = text;
        if (decoder) { setApduMode(mode || 'auto'); runApdu(); }
      },
    },
    // fmt: 'auto' | 'hex' | 'base64' | 'binary'
    tlv: {
      load(text, fmt) {
        showTab('tlv', { hash: 'push' });
        $('tlvInput').value = text;
        $('tlvInFormat').value = fmt || 'auto';
        $('tlvDecodeBtn').click();
      },
    },
  };

  scheduleRender();
  // Restore the tab named in the URL (after all state above is initialised).
  if (tabFromHash() && tabFromHash() !== activeTab()) showTab(tabFromHash(), { hash: false });
})();
