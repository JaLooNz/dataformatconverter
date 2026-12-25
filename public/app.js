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
