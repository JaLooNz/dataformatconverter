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
  function showTab(name) {
    document.querySelectorAll('.tab').forEach((b) => {
      const on = b.dataset.tab === name;
      b.classList.toggle('active', on);
      b.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    document.querySelectorAll('.panel').forEach((p) => p.classList.toggle('active', p.id === 'tab-' + name));
    if (name === 'convert') showConvert();
    if (name === 'hexeditor') renderHex();
    if (name === 'download') updateDlInfo();
  }
  document.querySelectorAll('.tab').forEach((btn) => {
    btn.addEventListener('click', () => showTab(btn.dataset.tab));
  });

  // ---------- Buffer change tracking ----------
  let outputsDirty = true; // output previews don't reflect `bytes`
  let inputStale = false; // #input doesn't reflect `bytes`
  let inputDetached = false; // buffer too large for #input: the box is empty on purpose
  let inputEdited = false; // user typed in #input since the last sync / convert
  let bufferLabel = ''; // e.g. "Loaded file.bin"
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
      setInputNote('');
    } else {
      inputStale = true;
      if (source !== 'file') bufferLabel = '';
    }
    if (source !== 'editor') clearHistory();
    if (activeTab() === 'convert') showConvert();
  }

  function setBytes(b, source) {
    bytes = b;
    bufferChanged(source || 'input');
  }

  function setInputNote(text) {
    $('inputNote').textContent = text;
    $('inputNote').hidden = !text;
    $('input').placeholder = text || DEFAULT_PLACEHOLDER;
  }

  // Rewrite #input from the buffer (or leave it empty when the buffer is large).
  function syncInput() {
    inputStale = false;
    inputEdited = false;
    $('detected').textContent = '';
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
  };
  const OUT_IDS = Object.keys(OUTPUTS);
  const showAll = new Set(); // outputs the user asked to show in full

  // One note line ("Showing first N of M bytes  [Show all]") under each output.
  for (const id of OUT_IDS) {
    if (OUTPUTS[id].limit === Infinity) continue;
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
      const text = OUTPUTS[id] ? OUTPUTS[id].full(bytes) : $(id).value;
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
      status('Input box is empty: keeping the ' + plural(bytes.length, 'byte') + ' buffer. Paste data to replace it.');
      return true;
    }
    const fmt = $('inFormat').value;
    try {
      const used = fmt === 'auto' ? Codec.detectFormat(input) : fmt;
      const b = Codec.toBytes(input, used);
      $('detected').textContent = fmt === 'auto' ? 'Detected: ' + used : '';
      setBytes(b, 'input');
      status('Converted ' + plural(bytes.length, 'byte') + ' from ' + used);
      return true;
    } catch (e) {
      status(e.message, true);
      return false;
    }
  }

  $('convertBtn').addEventListener('click', convert);
  $('input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) convert();
  });
  $('input').addEventListener('input', () => { inputEdited = true; });
  $('clearBtn').addEventListener('click', () => {
    $('input').value = '';
    $('detected').textContent = '';
    setBytes(new Uint8Array(0), 'input');
  });
  $('hexSpaced').addEventListener('change', () => scheduleRender(['outHex']));
  $('b64Url').addEventListener('change', () => scheduleRender(['outB64']));

  $('fileInput').addEventListener('change', (e) => {
    const f = e.target.files[0];
    if (!f) return;
    const reader = new FileReader();
    reader.onload = () => {
      $('dlName').value = f.name;
      bufferLabel = 'Loaded ' + f.name;
      setBytes(new Uint8Array(reader.result), 'file');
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
  let nibble = 0; // 0 = high nibble next, 1 = low nibble next
  let column = 'hex';
  let page = 0;
  let insertMode = false;
  const undoStack = [];
  const redoStack = [];
  const ed = $('hexEditor');

  function printable(b) {
    return b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.';
  }
  function hex2(b) {
    return (b < 16 ? '0' : '') + b.toString(16).toUpperCase();
  }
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

  function renderHex() {
    const total = cellCount();
    const pages = Math.max(1, Math.ceil(total / PAGE));
    if (sel > maxSel()) sel = maxSel();
    page = Math.min(Math.floor(sel / PAGE), pages - 1);
    const start = page * PAGE;
    const end = Math.min(total, start + PAGE);
    let h = '<div class="he-nav">';
    if (pages > 1) {
      h += '<button type="button" data-nav="first"' + (page === 0 ? ' disabled' : '') + '>&laquo;</button> ' +
        '<button type="button" data-nav="-1"' + (page === 0 ? ' disabled' : '') + '>&lsaquo; Prev</button> ' +
        'Page ' + fmtN(page + 1) + ' / ' + fmtN(pages) + ' <span class="muted">(0x' + start.toString(16).toUpperCase() +
        '–0x' + Math.max(start, end - 1).toString(16).toUpperCase() + ')</span> ' +
        '<button type="button" data-nav="1"' + (page === pages - 1 ? ' disabled' : '') + '>Next &rsaquo;</button> ' +
        '<button type="button" data-nav="last"' + (page === pages - 1 ? ' disabled' : '') + '>&raquo;</button>';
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
          const s = i === sel ? ' sel' : '';
          hex += '<span class="he-b' + s + (s && column === 'hex' ? ' focus' : '') + '" data-i="' + i + '" data-col="hex">' + hex2(bytes[i]) + '</span>';
          asc += '<span class="he-c' + s + (s && column === 'asc' ? ' focus' : '') + '" data-i="' + i + '" data-col="asc">' + escapeHtml(printable(bytes[i])) + '</span>';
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
    updateHeInfo();
  }

  function updateHeInfo() {
    const mode = insertMode ? 'INSERT' : 'OVERWRITE';
    const colName = column === 'hex' ? 'hex' : 'ASCII';
    let txt;
    if (!bytes.length) txt = '0 bytes';
    else if (sel >= bytes.length) txt = 'Offset 0x' + sel.toString(16).toUpperCase() + ' (' + sel + ') end of data  |  ' + plural(bytes.length, 'byte');
    else {
      const b = bytes[sel];
      txt = 'Offset 0x' + sel.toString(16).toUpperCase() + ' (' + sel + ')  value 0x' + hex2(b) + ' = ' + b + ' = ' +
        b.toString(2).padStart(8, '0') + '  |  ' + plural(bytes.length, 'byte');
    }
    $('heInfo').textContent = txt + '  |  ' + mode + ', ' + colName + ' column';
    const m = $('heMode');
    m.setAttribute('aria-pressed', insertMode ? 'true' : 'false');
    m.textContent = insertMode ? 'Insert mode: on' : 'Insert mode: off';
    $('heCol').querySelectorAll('[data-c]').forEach((s) => s.classList.toggle('on', s.dataset.c === column));
    $('heUndo').disabled = !undoStack.length;
    $('heRedo').disabled = !redoStack.length;
  }

  // Repaint the selection without rebuilding the page.
  function paintSel() {
    ed.querySelectorAll('.sel').forEach((e) => e.classList.remove('sel', 'focus'));
    ed.querySelectorAll('[data-i="' + sel + '"]').forEach((e) => {
      e.classList.add('sel');
      if (e.dataset.col === column) e.classList.add('focus');
    });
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

  // Move the cursor; `rebuild` forces a full page render (after inserts/deletes).
  function select(i, rebuild) {
    sel = Math.max(0, Math.min(maxSel(), i));
    nibble = 0;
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
    const n = new Uint8Array(bytes.length - 1);
    n.set(bytes.subarray(0, i), 0);
    n.set(bytes.subarray(i + 1), i);
    bytes = n;
  }

  // History ops: {t:'set', i, old, v} | {t:'ins', i, v} | {t:'del', i, v}
  function record(op) {
    undoStack.push(op);
    if (undoStack.length > HISTORY) undoStack.shift();
    redoStack.length = 0;
  }
  function clearHistory() {
    undoStack.length = 0;
    redoStack.length = 0;
    nibble = 0;
  }
  function applyOp(op, reverse) {
    if (op.t === 'set') bytes[op.i] = reverse ? op.old : op.v;
    else if ((op.t === 'ins') !== reverse) rawInsert(op.i, op.v);
    else rawDelete(op.i);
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
    select(op.t === 'set' ? op.i : op.t === 'ins' ? op.i + 1 : op.i, true);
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
    // The second nibble of a byte merges into the op of the first one.
    if (nibble === 1 && last && last.i === i && (last.t === 'set' || last.t === 'ins') && !redoStack.length) last.v = v;
    else record({ t: 'set', i, old: bytes[i], v });
    bytes[i] = v;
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
    if (sel >= bytes.length) return;
    deleteByte(sel);
    edited();
    select(sel, true);
  }

  function setInsertMode(on) {
    insertMode = on;
    select(sel, true);
  }
  function setColumn(c) {
    column = c;
    nibble = 0;
    paintSel();
    updateHeInfo();
  }

  ed.addEventListener('click', (e) => {
    const nav = e.target.closest('[data-nav]');
    if (nav) {
      const pages = Math.max(1, Math.ceil(cellCount() / PAGE));
      const d = nav.dataset.nav;
      const p = d === 'first' ? 0 : d === 'last' ? pages - 1 : Math.max(0, Math.min(pages - 1, page + parseInt(d, 10)));
      select(p * PAGE, true);
      ed.scrollTop = 0;
      ed.focus();
      return;
    }
    const t = e.target.closest('[data-i]');
    if (!t) return;
    column = t.dataset.col;
    select(parseInt(t.dataset.i, 10));
    ed.focus();
  });

  ed.addEventListener('keydown', (e) => {
    const k = e.key;
    if (e.ctrlKey || e.metaKey) {
      if (e.altKey) return;
      const lk = k.toLowerCase();
      if (lk === 'z' && !e.shiftKey) undo();
      else if (lk === 'y' || (lk === 'z' && e.shiftKey)) redo();
      else if (k === 'Home') select(0);
      else if (k === 'End') select(maxSel());
      else return;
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
    let handled = true;
    if (k === 'ArrowLeft') select(sel - 1);
    else if (k === 'ArrowRight') select(sel + 1);
    else if (k === 'ArrowUp') select(sel - COLS);
    else if (k === 'ArrowDown') select(sel + COLS);
    else if (k === 'PageUp') select(sel - PAGE);
    else if (k === 'PageDown') select(sel + PAGE);
    else if (k === 'Home') select(sel - (sel % COLS));
    else if (k === 'End') select(sel - (sel % COLS) + COLS - 1);
    else if (k === 'Insert') setInsertMode(!insertMode);
    else if (k === 'Backspace') backspace();
    else if (k === 'Delete') deleteAtCursor();
    else if (column === 'hex' && /^[0-9a-fA-F]$/.test(k)) typeNibble(parseInt(k, 16));
    else if (column === 'asc' && k.length === 1 && k.charCodeAt(0) >= 0x20 && k.charCodeAt(0) < 0x7f) typeChar(k.charCodeAt(0));
    else handled = false; // Tab / Shift+Tab move focus normally
    if (handled) e.preventDefault();
  });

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

  // ---------- APDU / card data ----------
  const decoder = (typeof Decoder !== 'undefined') ? Decoder.create(self.DecoderModules || []) : null;

  const APDU_EXAMPLES = [
    ['EMV contactless trace (PPSE, SELECT, GPO, GENERATE AC)', 'trace',
      '> 00A404000E325041592E5359532E444446303100\n' +
      '< 6F2F840E325041592E5359532E4444463031A51DBF0C1A61184F07A0000000031010500A56495341204445424954870101 9000\n' +
      '> 00A4040007A000000003101000\n' +
      '< 6F328407A0000000031010A527500A564953412044454249548701019F38159F66049F02069F1A0295055F2A029A039C019F3704 9000\n' +
      '> 80A800001D831B36000000000000001000070200000000000702241225001234567800\n' +
      '< 800E1980080101001001020118010200 9000\n' +
      '> 80AE80001D000000001000000000000000070200000000000702241225001234567800\n' +
      '< 80128000123456789ABCDEF01206010A03A00000 9000'],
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
    ['Response with status word only', 'response', '63C2'],
  ];

  function initApdu() {
    if (!decoder) return;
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

  function runApdu() {
    const out = $('apduOut');
    out.innerHTML = '';
    if (!decoder) { out.textContent = 'Decoder failed to load.'; return; }
    const mode = $('apduMode').value;
    const input = $('apduInput').value.trim();
    if (!input) return status('Nothing to decode', true);
    try {
      let fields;
      if (mode === 'trace') {
        fields = decoder.decodeTrace(input);
      } else if (mode === 'element') {
        const tag = Codec.cleanHex($('apduTag').value).toUpperCase();
        if (!tag) throw new Error('Enter the tag of the data element');
        fields = [decoder.describeElement(tag, textOf(input))];
      } else if (mode === 'auto' && /^\s*(>|<|-?>|<-?|c-?apdu|r-?apdu|tx|rx|cmd|rsp|command|response)/im.test(input) && input.split(/\n/).length > 1) {
        fields = decoder.decodeTrace(input);
      } else {
        const bytes = textOf(input);
        fields = [mode === 'auto' ? decoder.decodeAuto(bytes) : decoder.decodeAs(mode, bytes)];
      }
      out.appendChild(renderFields(fields, 0));
      status('Decoded');
    } catch (e) {
      const p = document.createElement('p');
      p.className = 'error-text';
      p.textContent = e.message;
      out.appendChild(p);
      status(e.message, true);
    }
  }

  // Render the decoder Field model as a collapsible tree (DOM only, no innerHTML).
  function renderFields(fields, depth) {
    const ul = document.createElement('ul');
    for (const f of fields || []) ul.appendChild(renderField(f, depth));
    return ul;
  }

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }

  function renderField(f, depth) {
    const li = el('li', f.severity ? 'sev-' + f.severity : '');
    const hasKids = (f.children && f.children.length) || (f.bits && f.bits.length);
    const head = el('div', 'fnode');
    head.appendChild(el('span', 'fname', f.name));
    if (f.tag) head.appendChild(el('span', 'ftag', f.tag));
    if (f.value) head.appendChild(el('span', 'fval', f.value));
    if (f.hex && f.hex !== f.value) head.appendChild(el('code', 'fhex', f.hex.length > 96 ? f.hex.slice(0, 96) + '… (' + f.hex.length / 2 + ' bytes)' : f.hex));
    let container = li;
    if (hasKids) {
      const det = el('details');
      det.open = depth < 4;
      const sum = el('summary');
      sum.appendChild(head);
      det.appendChild(sum);
      li.appendChild(det);
      container = det;
    } else {
      li.appendChild(head);
    }
    if (f.note) container.appendChild(el('div', 'fnote', f.note));
    if (f.bits && f.bits.length) container.appendChild(renderBits(f.bits));
    if (f.children && f.children.length) container.appendChild(renderFields(f.children, depth + 1));
    return li;
  }

  function renderBits(bits) {
    const all = $('apduAllBits').checked;
    const t = el('table', 'bits');
    let lastByte = 0;
    for (const b of bits) {
      const single = b.mask && (b.mask & (b.mask - 1)) === 0;
      const show = all || (b.rfu ? b.value !== 0 : (b.set || !single));
      if (!show) continue;
      const tr = el('tr', (b.set ? 'on' : 'off') + (b.rfu ? ' rfu' : '') + (b.rfu && b.value ? ' warn' : ''));
      tr.appendChild(el('td', 'bbyte', b.byte !== lastByte ? 'Byte ' + b.byte : ''));
      lastByte = b.byte;
      tr.appendChild(el('td', 'bpat', b.pattern));
      tr.appendChild(el('td', 'btext', b.text || (b.rfu ? 'RFU' : '')));
      t.appendChild(tr);
    }
    return t;
  }

  if (decoder) {
    initApdu();
    $('apduMode').addEventListener('change', () => setApduMode($('apduMode').value));
    $('apduDecodeBtn').addEventListener('click', runApdu);
    $('apduAllBits').addEventListener('change', () => { if ($('apduOut').childNodes.length) runApdu(); });
    $('apduInput').addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) runApdu(); });
    $('apduExample').addEventListener('change', (e) => {
      const ex = APDU_EXAMPLES[parseInt(e.target.value, 10)];
      if (!ex) return;
      setApduMode(ex[1]);
      $('apduInput').value = ex[2];
      if (ex[3]) $('apduTag').value = ex[3];
      e.target.value = '';
      runApdu();
    });
    $('apduFromInput').addEventListener('click', () => {
      $('apduInput').value = Codec.bytesToHex(bytes);
      runApdu();
    });
  }


  // ---------- TLV ----------
  let lastTlv = null;

  function renderTlvNodes(nodes) {
    const ul = document.createElement('ul');
    for (const n of nodes) {
      const li = document.createElement('li');
      const head = document.createElement('div');
      head.className = 'tlv-node' + (n.constructed ? ' constructed' : '');
      head.innerHTML = '<span class="tlv-tag">' + n.tag + '</span>' +
        '<span class="tlv-len">len ' + n.length + (n.indefinite ? ' (indef)' : '') + '</span>' +
        '<span class="muted">@' + n.offset + ' ' + n.tagClass + (n.constructed ? ', constructed' : '') + '</span>';
      li.appendChild(head);
      if (n.children) {
        li.appendChild(renderTlvNodes(n.children));
      } else {
        const v = document.createElement('div');
        v.className = 'tlv-val';
        const b = Codec.hexToBytes(n.value);
        const ascii = Array.from(b).map(printable).join('');
        v.innerHTML = '<code>' + (n.value || '(empty)') + '</code>' +
          (b.length ? ' <span class="muted">"' + escapeHtml(ascii) + '"</span>' : '');
        li.appendChild(v);
      }
      ul.appendChild(li);
    }
    return ul;
  }

  $('tlvDecodeBtn').addEventListener('click', () => {
    const out = $('tlvTree');
    out.innerHTML = '';
    try {
      const fmt = $('tlvInFormat').value;
      const input = $('tlvInput').value;
      const used = fmt === 'auto' ? Codec.detectFormat(input) : fmt;
      if (used !== 'hex' && used !== 'base64' && used !== 'binary') throw new Error('TLV input must be hex, Base64 or binary');
      const b = Codec.toBytes(input, used);
      lastTlv = Codec.decodeTlv(b, { skipPadding: $('tlvSkipPad').checked });
      if (decoder && $('tlvNamed').checked) out.appendChild(renderFields(decoder.describeTlv(b), 0));
      else out.appendChild(renderTlvNodes(lastTlv));
      status('Decoded ' + lastTlv.length + ' top-level TLV object(s)');
    } catch (e) {
      lastTlv = null;
      out.innerHTML = '<p class="error-text"></p>';
      out.firstChild.textContent = e.message;
      status(e.message, true);
    }
  });

  $('tlvFromInput').addEventListener('click', () => {
    $('tlvInput').value = Codec.bytesToHex(bytes);
    $('tlvInFormat').value = 'hex';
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
  function jsonAction(fn, label) {
    const src = $('jsonText').value;
    try {
      $('jsonText').value = fn(src);
      status(label);
      jsonWarnings(src);
    } catch (e) {
      $('jsonWarn').hidden = true;
      status('Invalid JSON: ' + e.message, true);
    }
  }
  $('jsonFormat').addEventListener('click', () => jsonAction((s) => Codec.formatJson(s, indentValue()), 'Formatted'));
  $('jsonMinify').addEventListener('click', () => jsonAction(Codec.minifyJson, 'Minified'));
  $('jsonValidate').addEventListener('click', () => jsonAction((s) => { JSON.parse(s); return s; }, 'Valid JSON'));

  // ---------- Download ----------
  function updateDlInfo() {
    $('dlInfo').textContent = plural(bytes.length, 'byte') + ' will be sent.';
  }
  $('dlForm').addEventListener('submit', (e) => {
    if (!bytes.length) {
      e.preventDefault();
      return status('Nothing to download: convert or load some data first', true);
    }
    $('dlData').value = Codec.bytesToBase64(bytes);
    // Inline opens a new tab; attachment can stay on this page.
    e.target.target = $('dlDisp').value === 'inline' ? '_blank' : '_self';
  });

  scheduleRender();
})();
