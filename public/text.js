/*
 * Text tab: line endings and character encodings (lib/textenc.js, window.TextEnc).
 *
 * Input: typed text (used as it is), or bytes given as hex / Base64, a loaded file or the
 * shared buffer (window.AppBuffer), decoded from the source encoding (or auto-detected).
 * The report lists the detected encoding and why, line-ending counts and invalid byte
 * sequences. Output: the text re-encoded in the target encoding with the chosen line
 * endings and BOM, as text and hex, with Copy, Use as buffer and Download (a Blob built in
 * the browser). window.AppPanels.text = { load(bytes, name) } for drop.js.
 * DOM content is built with textContent only; no network access.
 */
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const panel = $('tab-text');
  if (!panel || typeof TextEnc === 'undefined' || typeof Codec === 'undefined') return;

  const TEXT_MAX = 256 * 1024; // loaded data larger than this is kept out of the text box (bytes)
  const HEX_SHOW_MAX = 256 * 1024; // output bytes shown in the hex box
  const AUTO_MAX = 2 * 1024 * 1024; // auto-convert while typing below this input size
  const LIST_MAX = 20;
  const UNREP_MAX = 10;

  const els = {};
  for (const id of ['txInFmt', 'txFile', 'txBuf', 'txClear', 'txIn', 'txInErr', 'txInNote', 'txFrom', 'txTo', 'txEol', 'txBom',
    'txUnrep', 'txNel', 'txConvert', 'txDetected', 'txInEol', 'txInvalidBox', 'txInvalid', 'txInvalidList', 'txOutErr',
    'txUnrepNote', 'txOutText', 'txOutHex', 'txOutEol', 'txOutInfo', 'txCopyText', 'txCopyHex', 'txUse', 'txDlName', 'txDownload']) {
    els[id] = $(id);
  }

  let loaded = null; // large loaded bytes not shown in the text box
  let result = null; // { bytes, text, to }
  let timer = 0;

  const num = (n) => n.toLocaleString('en-US');
  const plural = (n, w) => num(n) + ' ' + w + (n === 1 ? '' : 's');
  const hexOff = (n) => '0x' + n.toString(16).toUpperCase();
  function status(msg, isError) {
    const p = window.AppPanels;
    if (p && typeof p.status === 'function') p.status(msg, isError);
  }
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }

  // ---------- encoding selects ----------
  function fill(sel, withAuto) {
    if (withAuto) sel.appendChild(new Option('Auto-detect', 'auto'));
    for (const e of TextEnc.ENCODINGS) sel.appendChild(new Option(e.label, e.id));
  }
  fill(els.txFrom, true);
  fill(els.txTo, false);
  els.txFrom.value = 'auto';
  els.txTo.value = 'utf-8';

  // ---------- input ----------
  function setInErr(msg) {
    els.txInErr.textContent = msg || '';
    if (msg) els.txIn.setAttribute('aria-invalid', 'true');
    else els.txIn.removeAttribute('aria-invalid');
  }
  function setInNote(t) { els.txInNote.textContent = t || ''; els.txInNote.hidden = !t; }
  function syncFromState() { els.txFrom.disabled = els.txInFmt.value === 'text' && !loaded; }

  // { text } for typed text, { bytes } for byte input, null when the input is empty, or throws.
  function readInput() {
    if (loaded) return { bytes: loaded };
    const v = els.txIn.value;
    const fmt = els.txInFmt.value;
    if (fmt === 'text') return v ? { text: v } : null;
    if (!v.trim()) return null;
    try {
      return { bytes: fmt === 'hex' ? Codec.hexToBytes(v) : Codec.base64ToBytes(v) };
    } catch (e) {
      throw new Error('The input is not valid ' + (fmt === 'hex' ? 'hex' : 'Base64') + ': ' + (e && e.message || e));
    }
  }

  function loadBytes(u8, name) {
    const b = u8 instanceof Uint8Array ? u8 : new Uint8Array(u8 || 0);
    setInErr('');
    if (b.length <= TEXT_MAX) {
      loaded = null;
      els.txIn.value = Codec.bytesToHex(b, ' ');
      els.txInFmt.value = 'hex';
      setInNote(name ? 'Loaded ' + name + ' (' + plural(b.length, 'byte') + ')' : '');
    } else {
      loaded = b;
      els.txIn.value = '';
      setInNote('Loaded ' + (name || 'data') + ' (' + plural(b.length, 'byte') + '), too large to show as hex here; type or paste to replace it.');
    }
    if (name) els.txDlName.value = name;
    syncFromState();
    run();
  }

  // ---------- report ----------
  function eolText(r, withNel) {
    const parts = [plural(r.crlf, 'CRLF'), plural(r.lf, 'LF'), plural(r.cr, 'lone CR')];
    if (withNel || r.nel) parts.push(num(r.nel) + ' NEL' + (withNel ? '' : ' (not counted as line breaks)'));
    const kind = r.kind === 'none' ? 'no line breaks' : r.kind === 'mixed' ? 'mixed' : 'all ' + r.kind;
    return parts.join(', ') + ' (' + kind + '); final newline: ' + (r.finalNewline ? 'yes' : 'no') + '; ' + plural(r.lines, 'line');
  }
  function clearOutput() {
    result = null;
    els.txOutText.value = '';
    els.txOutHex.value = '';
    els.txOutEol.textContent = '';
    els.txOutInfo.textContent = '';
    els.txUnrepNote.hidden = true;
    els.txUnrepNote.textContent = '';
    els.txOutErr.textContent = '';
    els.txUse.disabled = true;
    els.txDownload.disabled = true;
  }
  function clearReport() {
    els.txDetected.textContent = 'No input yet.';
    els.txInEol.textContent = '';
    els.txInEol.hidden = true;
    els.txInvalidBox.hidden = true;
    els.txInvalidList.textContent = '';
  }

  function showInvalid(dec, encLabel) {
    els.txInvalidList.textContent = '';
    if (!dec || !dec.errorCount) { els.txInvalidBox.hidden = true; return; }
    els.txInvalid.textContent = plural(dec.errorCount, 'invalid byte sequence') + ' in the ' + encLabel + ' input, decoded as U+FFFD (\uFFFD)' +
      (dec.errorCount > LIST_MAX ? '; the first ' + LIST_MAX + ':' : ':');
    for (const e of dec.errors.slice(0, LIST_MAX)) {
      els.txInvalidList.appendChild(el('li', null, 'offset ' + hexOff(e.offset) + ' (' + num(e.offset) + '), ' + plural(e.length, 'byte') + ': ' + e.message));
    }
    els.txInvalidBox.hidden = false;
  }

  // ---------- convert ----------
  function run() {
    clearTimeout(timer);
    clearOutput();
    setInErr('');
    syncFromState();
    let input;
    try { input = readInput(); } catch (e) { clearReport(); setInErr(e.message); return; }
    if (!input) { clearReport(); return; }
    const nel = els.txNel.checked;
    let text;
    let hadBom = false;
    if (input.text !== undefined) {
      text = input.text;
      hadBom = text.charCodeAt(0) === 0xfeff;
      if (hadBom) text = text.slice(1);
      els.txDetected.textContent = 'Typed text: ' + plural([...text].length, 'character') + (hadBom ? ', starting with a BOM (U+FEFF)' : '') +
        '; the source encoding does not apply. Text boxes always store line breaks as LF: to see the original line endings, load the file or give its bytes as hex / Base64.';
      showInvalid(null);
    } else {
      const bytes = input.bytes;
      let from = els.txFrom.value;
      let how;
      if (from === 'auto') {
        const d = TextEnc.detect(bytes);
        from = d.encoding;
        how = 'detected ' + TextEnc.info(from).label + ': ' + d.reason;
      } else how = TextEnc.info(from).label + ' (chosen)';
      const dec = TextEnc.decode(bytes, from);
      text = dec.text;
      hadBom = dec.bom;
      els.txDetected.textContent = plural(bytes.length, 'byte') + ', ' + how + '; BOM: ' + (dec.bom ? 'yes' : 'no') + '; ' + plural([...text].length, 'character') + '.';
      showInvalid(dec, TextEnc.info(from).label);
    }
    els.txInEol.hidden = false;
    els.txInEol.textContent = 'Line endings: ' + eolText(TextEnc.lineEndings(text, { nel }), nel);

    const to = TextEnc.info(els.txTo.value);
    let r;
    try {
      r = TextEnc.convertText(text, { to: to.id, eol: els.txEol.value, bom: els.txBom.value, unrepresentable: els.txUnrep.value, nel, hadBom });
    } catch (e) {
      els.txOutErr.textContent = 'Cannot convert: ' + (e && e.message || e);
      return;
    }
    result = { bytes: r.bytes, text: r.text, to };
    els.txOutText.value = r.text;
    const shown = r.bytes.length > HEX_SHOW_MAX ? r.bytes.subarray(0, HEX_SHOW_MAX) : r.bytes;
    els.txOutHex.value = Codec.bytesToHex(shown, ' ');
    els.txOutInfo.textContent = plural(r.bytes.length, 'byte') + ' in ' + to.label + (r.bomOut ? ', with a BOM' : '') +
      (shown.length < r.bytes.length ? '; the first ' + plural(shown.length, 'byte') + ' are shown, Copy copies all' : '') + '.';
    els.txOutEol.textContent = 'Line endings: ' + eolText(r.eolOut, nel);
    const u = r.encoded;
    if (u.unrepresentableCount) {
      els.txUnrepNote.textContent = plural(u.unrepresentableCount, 'character') + ' cannot be represented in ' + to.label + ' and ' +
        (u.unrepresentableCount === 1 ? 'was' : 'were') + ' replaced with ?: ' +
        u.unrepresentable.slice(0, UNREP_MAX).map(TextEnc.describePosition).join('; ') + (u.unrepresentableCount > UNREP_MAX ? '; ...' : '');
      els.txUnrepNote.hidden = false;
    }
    els.txUse.disabled = false;
    els.txDownload.disabled = false;
  }
  function schedule() {
    clearTimeout(timer);
    const size = loaded ? loaded.length : els.txIn.value.length;
    if (size <= AUTO_MAX) timer = setTimeout(run, 200);
  }

  // ---------- events ----------
  els.txIn.addEventListener('input', () => {
    if (loaded) { loaded = null; setInNote(''); }
    schedule();
  });
  els.txIn.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } });
  els.txConvert.addEventListener('click', run);
  for (const s of [els.txInFmt, els.txFrom, els.txTo, els.txEol, els.txBom, els.txUnrep, els.txNel]) s.addEventListener('change', run);
  els.txClear.addEventListener('click', () => {
    loaded = null;
    els.txIn.value = '';
    setInNote('');
    run();
    els.txIn.focus();
  });
  els.txFile.addEventListener('change', (e) => {
    const f = e.target.files && e.target.files[0];
    if (!f) return;
    const reader = new FileReader();
    reader.onload = () => loadBytes(new Uint8Array(reader.result), f.name);
    reader.onerror = () => setInErr('Could not read ' + f.name);
    reader.readAsArrayBuffer(f);
    e.target.value = '';
  });
  els.txBuf.addEventListener('click', () => {
    const b = typeof AppBuffer !== 'undefined' ? AppBuffer.get() : null;
    if (!b || !b.length) { setInErr('The buffer is empty. Load or paste data in the Convert tab first.'); return; }
    const nm = (typeof AppBuffer.name === 'function' && AppBuffer.name()) || '';
    loadBytes(b, nm);
    if (!nm) setInNote('Loaded the buffer (' + plural(b.length, 'byte') + ')');
  });

  // Synchronous execCommand copy works without a secure context; navigator.clipboard is the fallback.
  function copyText(text, what) {
    let ok = false;
    const onCopy = (e) => { e.clipboardData.setData('text/plain', text); e.preventDefault(); ok = true; };
    document.addEventListener('copy', onCopy, true);
    try { document.execCommand('copy'); } catch (err) { ok = false; }
    document.removeEventListener('copy', onCopy, true);
    const done = (y) => status(y ? 'Copied ' + what + ' (' + plural(text.length, 'character') + ')' : 'Copy failed: the clipboard is not available', !y);
    if (ok) return done(true);
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(() => done(true), () => done(false));
    else done(false);
  }
  els.txCopyText.addEventListener('click', () => {
    if (!result) return status('Nothing to copy: convert some text first', true);
    copyText(result.text, 'the output text');
  });
  els.txCopyHex.addEventListener('click', () => {
    if (!result) return status('Nothing to copy: convert some text first', true);
    copyText(Codec.bytesToHex(result.bytes, ' '), 'the output bytes as hex');
  });
  els.txUse.addEventListener('click', () => {
    if (!result || typeof AppBuffer === 'undefined') return;
    AppBuffer.set(result.bytes, 'text');
    status('The buffer now holds the ' + plural(result.bytes.length, 'byte') + ' of ' + result.to.label + ' output');
  });

  function safeFilename(name) {
    let n = String(name || '').replace(/[/\\]/g, '_')
      .replace(/[\x00-\x1f\x7f"\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g, '').trim();
    if (!n || n === '.' || n === '..') n = 'converted.txt';
    return n.slice(0, 200);
  }
  els.txDownload.addEventListener('click', () => {
    if (!result) return status('Nothing to download: convert some text first', true);
    const url = URL.createObjectURL(new Blob([result.bytes], { type: 'application/octet-stream' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = safeFilename(els.txDlName.value);
    document.body.appendChild(a);
    a.click();
    a.remove();
    status('Saved ' + a.download + ' (' + plural(result.bytes.length, 'byte') + ')');
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  });

  clearOutput();
  clearReport();
  syncFromState();

  window.AppPanels = window.AppPanels || {};
  window.AppPanels.text = {
    load(u8, name) {
      const p = window.AppPanels;
      if (p && typeof p.showTab === 'function' && p.activeTab() !== 'text') p.showTab('text');
      loadBytes(u8, name);
    },
  };
})();
