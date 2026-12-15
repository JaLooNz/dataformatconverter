/* global Codec */
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  let bytes = new Uint8Array(0); // shared working buffer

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
  document.querySelectorAll('.tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach((b) => b.classList.toggle('active', b === btn));
      document.querySelectorAll('.panel').forEach((p) => p.classList.toggle('active', p.id === 'tab-' + btn.dataset.tab));
      if (btn.dataset.tab === 'convert') renderOutputs();
      if (btn.dataset.tab === 'hexeditor') renderHex();
      if (btn.dataset.tab === 'download') updateDlInfo();
    });
  });

  // ---------- Copy buttons ----------
  document.querySelectorAll('.copy').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const el = $(btn.dataset.copy);
      try {
        await navigator.clipboard.writeText(el.value);
        status('Copied');
      } catch (e) {
        el.select();
        document.execCommand('copy');
        status('Copied');
      }
    });
  });

  // ---------- Convert ----------
  function setBytes(b) {
    bytes = b;
    renderOutputs();
  }

  function renderOutputs() {
    $('outHex').value = Codec.bytesToHex(bytes, $('hexSpaced').checked ? ' ' : '');
    $('outB64').value = Codec.bytesToBase64(bytes, $('b64Url').checked);
    $('outBin').value = Codec.bytesToBinary(bytes);
    const text = Codec.bytesToText(bytes);
    $('outText').value = Codec.isValidUtf8(bytes) ? text : text + '\n\n[warning: not valid UTF-8]';
    let json = '';
    try { json = Codec.formatJson(text); } catch (e) { json = bytes.length ? '(not JSON: ' + e.message + ')' : ''; }
    $('outJson').value = json;
    $('byteCount').textContent = bytes.length + ' byte' + (bytes.length === 1 ? '' : 's');
  }

  function convert() {
    const input = $('input').value;
    const fmt = $('inFormat').value;
    try {
      const used = fmt === 'auto' ? Codec.detectFormat(input) : fmt;
      $('detected').textContent = fmt === 'auto' ? 'Detected: ' + used : '';
      setBytes(Codec.toBytes(input, used));
      status('Converted ' + bytes.length + ' bytes from ' + used);
    } catch (e) {
      status(e.message, true);
    }
  }

  $('convertBtn').addEventListener('click', convert);
  $('input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) convert();
  });
  $('clearBtn').addEventListener('click', () => {
    $('input').value = '';
    $('detected').textContent = '';
    setBytes(new Uint8Array(0));
  });
  $('hexSpaced').addEventListener('change', renderOutputs);
  $('b64Url').addEventListener('change', renderOutputs);

  $('fileInput').addEventListener('change', (e) => {
    const f = e.target.files[0];
    if (!f) return;
    const reader = new FileReader();
    reader.onload = () => {
      const b = new Uint8Array(reader.result);
      $('input').value = Codec.bytesToHex(b, ' ');
      $('inFormat').value = 'hex';
      $('dlName').value = f.name;
      setBytes(b);
      status('Loaded ' + f.name + ' (' + b.length + ' bytes)');
    };
    reader.readAsArrayBuffer(f);
    e.target.value = '';
  });

  // ---------- Hex editor ----------
  const PAGE = 4096; // bytes per page
  const COLS = 16;
  let sel = 0;
  let nibble = 0; // 0 = high nibble next, 1 = low nibble next
  let column = 'hex';
  let page = 0;

  function printable(b) {
    return b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.';
  }

  function renderHex() {
    const ed = $('hexEditor');
    const pages = Math.max(1, Math.ceil(bytes.length / PAGE));
    if (page >= pages) page = pages - 1;
    const start = page * PAGE;
    const end = Math.min(bytes.length, start + PAGE);
    const frag = document.createDocumentFragment();

    const nav = document.createElement('div');
    nav.className = 'he-nav';
    if (pages > 1) {
      nav.innerHTML = '<button data-nav="-1">&lsaquo; Prev</button> Page ' + (page + 1) + ' / ' + pages +
        ' <button data-nav="1">Next &rsaquo;</button>';
    }
    frag.appendChild(nav);

    const head = document.createElement('div');
    head.className = 'he-row he-head';
    let h = '<span class="he-off">Offset</span><span class="he-hex">';
    for (let c = 0; c < COLS; c++) h += '<span class="he-b">' + c.toString(16).toUpperCase().padStart(2, '0') + '</span>';
    head.innerHTML = h + '</span><span class="he-asc">ASCII</span>';
    frag.appendChild(head);

    if (bytes.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'muted he-empty';
      empty.textContent = 'No data. Convert some input, load a file, or press "Append 00".';
      frag.appendChild(empty);
    }

    for (let r = start; r < end; r += COLS) {
      const row = document.createElement('div');
      row.className = 'he-row';
      let hex = '';
      let asc = '';
      for (let i = r; i < r + COLS; i++) {
        if (i < end) {
          const s = i === sel ? ' sel' : '';
          hex += '<span class="he-b' + s + (column === 'hex' && s ? ' focus' : '') + '" data-i="' + i + '" data-col="hex">' +
            bytes[i].toString(16).toUpperCase().padStart(2, '0') + '</span>';
          asc += '<span class="he-c' + s + (column === 'asc' && s ? ' focus' : '') + '" data-i="' + i + '" data-col="asc">' +
            escapeHtml(printable(bytes[i])) + '</span>';
        } else {
          hex += '<span class="he-b pad">  </span>';
        }
      }
      row.innerHTML = '<span class="he-off">' + r.toString(16).toUpperCase().padStart(8, '0') + '</span>' +
        '<span class="he-hex">' + hex + '</span><span class="he-asc">' + asc + '</span>';
      frag.appendChild(row);
    }
    ed.innerHTML = '';
    ed.appendChild(frag);
    updateHeInfo();
  }

  function updateHeInfo() {
    if (!bytes.length) { $('heInfo').textContent = '0 bytes'; return; }
    const b = bytes[sel];
    $('heInfo').textContent = 'Offset 0x' + sel.toString(16).toUpperCase() + ' (' + sel + ')  value 0x' +
      (b === undefined ? '--' : b.toString(16).toUpperCase().padStart(2, '0') + ' = ' + b + ' = ' + b.toString(2).padStart(8, '0')) +
      '  |  ' + bytes.length + ' bytes';
  }

  function escapeHtml(s) {
    return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function select(i) {
    if (!bytes.length) { sel = 0; return renderHex(); }
    sel = Math.max(0, Math.min(bytes.length - 1, i));
    nibble = 0;
    const newPage = Math.floor(sel / PAGE);
    if (newPage !== page) page = newPage;
    renderHex();
    const el = $('hexEditor').querySelector('[data-i="' + sel + '"]');
    if (el) el.scrollIntoView({ block: 'nearest' });
  }

  function insertAt(i, value) {
    const n = new Uint8Array(bytes.length + 1);
    n.set(bytes.subarray(0, i), 0);
    n[i] = value;
    n.set(bytes.subarray(i), i + 1);
    bytes = n;
  }

  function deleteAt(i) {
    if (!bytes.length) return;
    const n = new Uint8Array(bytes.length - 1);
    n.set(bytes.subarray(0, i), 0);
    n.set(bytes.subarray(i + 1), i);
    bytes = n;
  }

  $('hexEditor').addEventListener('click', (e) => {
    const nav = e.target.closest('[data-nav]');
    if (nav) {
      page += parseInt(nav.dataset.nav, 10);
      select(page * PAGE);
      return;
    }
    const t = e.target.closest('[data-i]');
    if (!t) return;
    column = t.dataset.col;
    select(parseInt(t.dataset.i, 10));
    $('hexEditor').focus();
  });

  $('hexEditor').addEventListener('keydown', (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    const k = e.key;
    let handled = true;
    if (k === 'ArrowLeft') select(sel - 1);
    else if (k === 'ArrowRight') select(sel + 1);
    else if (k === 'ArrowUp') select(sel - COLS);
    else if (k === 'ArrowDown') select(sel + COLS);
    else if (k === 'PageUp') select(sel - PAGE);
    else if (k === 'PageDown') select(sel + PAGE);
    else if (k === 'Home') select(sel - (sel % COLS));
    else if (k === 'End') select(sel - (sel % COLS) + COLS - 1);
    else if (k === 'Tab') { column = column === 'hex' ? 'asc' : 'hex'; renderHex(); }
    else if (k === 'Delete' || k === 'Backspace') {
      if (!bytes.length) return;
      const target = k === 'Backspace' && sel > 0 && nibble === 0 ? sel - 1 : sel;
      deleteAt(target);
      select(Math.min(target, bytes.length - 1));
    } else if (k === 'Insert') { insertAt(sel, 0); renderHex(); }
    else if (column === 'hex' && /^[0-9a-fA-F]$/.test(k)) {
      if (!bytes.length) insertAt(0, 0);
      const v = parseInt(k, 16);
      if (nibble === 0) {
        bytes[sel] = (v << 4) | (bytes[sel] & 0x0f);
        nibble = 1;
        renderHex();
      } else {
        bytes[sel] = (bytes[sel] & 0xf0) | v;
        if (sel === bytes.length - 1) insertAt(bytes.length, 0); // typing at the end extends the buffer
        select(sel + 1);
      }
    } else if (column === 'asc' && k.length === 1 && k.charCodeAt(0) >= 0x20 && k.charCodeAt(0) < 0x7f) {
      if (!bytes.length) insertAt(0, 0);
      bytes[sel] = k.charCodeAt(0);
      if (sel === bytes.length - 1) insertAt(bytes.length, 0);
      select(sel + 1);
    } else handled = false;
    if (handled) e.preventDefault();
  });

  $('heFromInput').addEventListener('click', () => { convert(); select(0); });
  $('heToInput').addEventListener('click', () => {
    $('input').value = Codec.bytesToHex(bytes, ' ');
    $('inFormat').value = 'hex';
    renderOutputs();
    status('Sent ' + bytes.length + ' bytes to Convert');
  });
  $('heInsert').addEventListener('click', () => { insertAt(Math.min(sel, bytes.length), 0); renderHex(); $('hexEditor').focus(); });
  $('heDelete').addEventListener('click', () => { deleteAt(sel); select(Math.min(sel, bytes.length - 1)); $('hexEditor').focus(); });
  $('heAppend').addEventListener('click', () => { insertAt(bytes.length, 0); select(bytes.length - 1); $('hexEditor').focus(); });
  $('heGoto').addEventListener('keydown', (e) => {
    if (e.key !== 'Enter') return;
    const v = e.target.value.trim();
    const n = /^0x/i.test(v) ? parseInt(v, 16) : parseInt(v, 10);
    if (isNaN(n)) return status('Invalid offset', true);
    select(n);
    $('hexEditor').focus();
  });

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
      out.appendChild(renderTlvNodes(lastTlv));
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
      setBytes(enc);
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
  function jsonAction(fn, label) {
    try {
      $('jsonText').value = fn($('jsonText').value);
      status(label);
    } catch (e) {
      status('Invalid JSON: ' + e.message, true);
    }
  }
  $('jsonFormat').addEventListener('click', () => jsonAction((s) => Codec.formatJson(s, indentValue()), 'Formatted'));
  $('jsonMinify').addEventListener('click', () => jsonAction(Codec.minifyJson, 'Minified'));
  $('jsonValidate').addEventListener('click', () => jsonAction((s) => { JSON.parse(s); return s; }, 'Valid JSON'));

  // ---------- Download ----------
  function updateDlInfo() {
    $('dlInfo').textContent = bytes.length + ' byte(s) will be sent.';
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

  renderOutputs();
})();
