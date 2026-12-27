/*
 * Drop or paste a file on any tab.
 *
 * Page-wide drag-and-drop target plus clipboard file paste (outside text
 * fields). The file is read locally (FileReader, never uploaded), sniffed by
 * route() below, loaded into the best tab and shown there; a bar under the
 * status line says which tab was chosen and why, with buttons to open the
 * same file in another tab instead.
 *
 * route() is pure (no DOM) and UMD-exported for the Node tests
 * (test/drop.test.js); the browser UI is installed only when a document exists.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else {
    root.DropRoute = api;
    if (typeof document !== 'undefined') api.installUi(root);
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const MAX_FILE = 64 * 1024 * 1024; // files above this are not opened
  const TEXT_MAX = 16 * 1024 * 1024; // larger files are not sniffed as text
  const TEXTAREA_MAX = 1024 * 1024; // binary larger than this is not hex-dumped into a textarea
  const TLV_BIN_MIN = 8;

  const TAB_TITLES = {
    hexeditor: 'Hex editor', structure: 'Structure', tlv: 'TLV', apdu: 'APDU / Card', asn1: 'ASN.1', json: 'JSON / XML', convert: 'Convert',
    compareA: 'Compare A', compareB: 'Compare B', text: 'Text', archive: 'Archive',
  };
  const CHOOSER_ORDER = ['hexeditor', 'archive', 'structure', 'tlv', 'apdu', 'asn1', 'json', 'convert', 'compareA', 'compareB', 'text'];

  // Same rule as app.js looksLikeTrace (used when app.js does not expose it).
  const TRACE_LINE_RE = /^(>|<|-?>|<-?|c-?apdu|r-?apdu|tx|rx|cmd|rsp|command|response)/i;
  function looksLikeTraceFallback(input) {
    const lines = input.split('\n');
    if (lines.length < 2) return false;
    for (let i = 0; i < lines.length && i < 10000; i++) {
      if (TRACE_LINE_RE.test(lines[i].trimStart())) return true;
    }
    return false;
  }

  // UTF-8 text without NULs and with at most 1% other control characters, or null.
  function asText(u8) {
    if (!u8.length || u8.length > TEXT_MAX || typeof TextDecoder === 'undefined') return null;
    let s;
    try { s = new TextDecoder('utf-8', { fatal: true }).decode(u8); } catch (e) { return null; }
    if (s.charCodeAt(0) === 0xfeff) s = s.slice(1);
    const n = Math.min(s.length, 65536);
    let bad = 0;
    for (let i = 0; i < n; i++) {
      const c = s.charCodeAt(i);
      if (c === 0) return null;
      if ((c < 32 && c !== 9 && c !== 10 && c !== 13 && c !== 12) || c === 127) bad++;
    }
    return bad > n / 100 ? null : s;
  }

  const XML_NAME_RE = /\.(xml|xsd|xsl|xslt|svg|plist|wsdl|rss|atom|xhtml|xaml|kml|gpx|csproj|pom)$/i;
  const PEM_RE = /-----BEGIN ([A-Z0-9 #-]+)-----([\s\S]*?)-----END \1-----/;

  // Strict BER-TLV: everything parses, no padding skipped, something constructed or several objects.
  function strictTlv(Codec, b) {
    if (!Codec || typeof Codec.decodeTlv !== 'function' || b.length < 3) return null;
    let nodes;
    try { nodes = Codec.decodeTlv(b, { skipPadding: false }); } catch (e) { return null; }
    if (!nodes || !nodes.length) return null;
    if (!nodes.some((n) => n.constructed) && nodes.length < 2) return null;
    return nodes;
  }

  function hexOf(Codec, u8) {
    if (Codec && Codec.bytesToHex) return Codec.bytesToHex(u8);
    let s = '';
    for (let i = 0; i < u8.length; i++) s += (u8[i] < 16 ? '0' : '') + u8[i].toString(16).toUpperCase();
    return s;
  }

  function plural(n, w) { return n.toLocaleString('en-US') + ' ' + w + (n === 1 ? '' : 's'); }

  // Decide the tab for a file.
  //   u8:  Uint8Array (the file)
  //   env: { name, Codec, looksLikeTrace(text), structureDetect(u8, { filename }) -> [{ id, title, confidence, reason }],
  //          asn1: { looksLikeDer(u8) } | null (only when the ASN.1 tab can load data),
  //          iso8583: { looksLike(u8), mode } | null,
  //          archive: { sniff(u8) -> 'zip' | '7z' | 'tar' | 'gzip' | null } | null (only when the Archive tab can load data),
  //          xml: { validate(text) } | null (XmlText, lib/xml.js) }
  // Returns { tab, reason, text (string | null), apduText?, apduMode?, tlvText?, tlvFormat? }.
  function route(u8, env) {
    const e = env || {};
    const Codec = e.Codec;
    const trace = typeof e.looksLikeTrace === 'function' ? e.looksLikeTrace : looksLikeTraceFallback;
    const text = asText(u8);
    const out = (tab, reason, extra) => Object.assign({ tab, reason, text }, extra || {});
    if (!u8.length) return out('hexeditor', 'the file is empty');
    const trimmed = text === null ? '' : text.trim();

    // 1. JSON (objects and arrays only: a bare number or word is also plain text)
    if (trimmed && (trimmed[0] === '{' || trimmed[0] === '[')) {
      try { JSON.parse(trimmed); return out('json', 'the text is valid JSON'); } catch (err) { /* not JSON */ }
    }
    // 1b. XML (the JSON / XML tab): well-formed XML, or any text in a file named *.xml
    if (trimmed && /^<[?!A-Za-z_:]/.test(trimmed)) {
      const named = XML_NAME_RE.test(e.name || '');
      const X = e.xml && typeof e.xml.validate === 'function' ? e.xml : null;
      let err = null;
      if (X) { try { X.validate(trimmed); } catch (ex) { err = ex; } }
      if (X && !err) return out('json', 'the text is well-formed XML');
      if (named) return out('json', 'it is an XML file' + (err ? ' (not well-formed: ' + err.message + ')' : ''));
      if (!X && /^<\?xml[\s?]/.test(trimmed)) return out('json', 'the text starts with an XML declaration');
    }
    // 2. APDU trace
    if (trimmed && trace(trimmed)) return out('apdu', 'the text looks like an APDU trace (> command / < response lines)', { apduText: trimmed, apduMode: 'trace' });
    // 2b. Archives (ZIP, 7z, TAR, gzip) open in the Archive tab; Structure stays in the chooser
    if (e.archive && text === null) {
      const fmt = safe(() => e.archive.sniff(u8));
      if (fmt) return out('archive', 'it is a ' + (ARCHIVE_TITLES[fmt] || fmt) + ' archive');
    }
    // 3. ASN.1: PEM text or DER bytes
    const pem = trimmed ? PEM_RE.exec(trimmed) : null;
    if (pem && e.asn1) return out('asn1', 'the text is a PEM block (' + pem[1].trim() + ')');
    if (!text && e.asn1 && safe(() => e.asn1.looksLikeDer(u8))) return out('asn1', 'the bytes are DER-encoded ASN.1');
    // 4. ISO 8583 (raw bytes, or the bytes of hex text)
    const cands = trimmed && Codec && typeof Codec.detectCandidates === 'function' && trimmed.length <= TEXTAREA_MAX * 2
      ? safe(() => Codec.detectCandidates(trimmed)) || [] : [];
    const top = cands[0];
    const decoded = top && (top.format === 'hex' || top.format === 'base64') && top.confidence >= 0.6
      ? safe(() => Codec.toBytes(trimmed, top.format)) : null;
    if (e.iso8583) {
      if (safe(() => e.iso8583.looksLike(u8))) {
        return out('apdu', 'the bytes look like an ISO 8583 message', { apduText: hexOf(Codec, u8), apduMode: e.iso8583.mode || 'auto' });
      }
      if (decoded && safe(() => e.iso8583.looksLike(decoded))) {
        return out('apdu', 'the ' + top.format + ' text decodes to an ISO 8583 message', { apduText: trimmed, apduMode: e.iso8583.mode || 'auto' });
      }
    }
    // 5. Binary formats known to the Structure tab (Kaitai magic numbers)
    if (typeof e.structureDetect === 'function') {
      const det = safe(() => e.structureDetect(u8, { filename: e.name || '' })) || [];
      const min = text === null ? 0.5 : 0.75; // text that merely starts with "BM" or "MZ" is still text
      const best = det.find((d) => d.confidence >= min && !/^file extension/.test(d.reason || ''));
      if (best) return out('structure', 'it was recognised as ' + best.title + ' (' + best.reason + ')');
    }
    // 6. BER-TLV: hex / Base64 text, or binary
    if (decoded && strictTlv(Codec, decoded)) {
      return out('tlv', 'the ' + (top.format === 'hex' ? 'hex' : 'Base64') + ' text decodes to BER-TLV', { tlvText: trimmed, tlvFormat: top.format });
    }
    if (pem) {
      return out('tlv', 'the text is a PEM block (' + pem[1].trim() + '); its DER bytes are shown as BER-TLV', {
        tlvText: pem[2].replace(/^[A-Za-z-]+:.*$/gm, '').replace(/\s+/g, ''), tlvFormat: 'base64',
      });
    }
    if (text === null && u8.length >= TLV_BIN_MIN && u8.length <= TEXTAREA_MAX && (u8[0] & 0x20) && strictTlv(Codec, u8)) {
      return out('tlv', 'the bytes parse completely as BER-TLV', { tlvText: hexOf(Codec, u8), tlvFormat: 'hex' });
    }
    // 7. Other text
    if (text !== null) return out('convert', 'it is text' + (top && top.format !== 'text' ? ' (' + top.format + ')' : ''));
    // 8. Anything else
    return out('hexeditor', u8.length > TEXT_MAX ? 'it is large binary data' : 'no known format was recognised');
  }

  function safe(fn) { try { return fn(); } catch (e) { return null; } }
  const ARCHIVE_TITLES = { zip: 'ZIP', '7z': '7z', tar: 'TAR', gzip: 'gzip', 'tar.gz': 'TAR.GZ' };

  // ---------------------------------------------------------------------------
  // Browser UI
  function installUi(win) {
    const doc = win.document;
    const $ = (id) => doc.getElementById(id);
    const P = () => win.AppPanels || null;
    const statusEl = $('status');
    if (!statusEl || !win.AppBuffer) return;

    function say(msg, isError) {
      const p = P();
      if (p && p.status) p.status(msg, isError);
      else { statusEl.textContent = msg; }
    }

    // Optional modules (other scripts may add them later): looked up at drop time.
    function asn1Env() {
      const A = win.Asn1;
      const AP = win.Asn1Panel;
      return A && typeof A.looksLikeDer === 'function' && AP && typeof AP.load === 'function' ? A : null;
    }
    function iso8583Env() {
      const mods = win.DecoderModules || [];
      const mod = mods.find((m) => m && /8583/.test(String(m.id || '')));
      const g = win.Iso8583;
      const fn = (g && typeof g.looksLike8583 === 'function' && g.looksLike8583) ||
        (mod && typeof mod.looksLike8583 === 'function' && mod.looksLike8583);
      if (!fn) return null;
      let mode = 'auto';
      if (mod && mod.decoders) {
        const key = Object.keys(mod.decoders).find((k) => /8583/.test(k) && !/bitmap/i.test(k)) || Object.keys(mod.decoders)[0];
        if (key) mode = key.indexOf(':') === -1 ? mod.id + ':' + key : key;
      }
      return { looksLike: (b) => !!fn(b), mode };
    }
    function archiveEnv() {
      const A = win.Archive;
      return A && typeof A.sniff === 'function' && win.AppPanels && win.AppPanels.archive ? A : null;
    }
    function env(name) {
      const p = P();
      return {
        name,
        Codec: win.Codec,
        looksLikeTrace: p && p.looksLikeTrace,
        structureDetect: win.StructureCore && typeof win.StructureCore.detect === 'function' ? win.StructureCore.detect : null,
        asn1: asn1Env(),
        iso8583: iso8583Env(),
        archive: archiveEnv(),
        xml: win.XmlText && typeof win.XmlText.validate === 'function' ? win.XmlText : null,
      };
    }

    // ----- overlay -----
    const overlay = doc.createElement('div');
    overlay.className = 'drop-overlay';
    overlay.hidden = true;
    overlay.setAttribute('aria-hidden', 'true');
    const box = doc.createElement('div');
    box.className = 'drop-box';
    const t1 = doc.createElement('p');
    t1.className = 'drop-title';
    t1.textContent = 'Drop a file to open it';
    const t2 = doc.createElement('p');
    t2.className = 'drop-sub';
    t2.textContent = 'It is read in this browser only and opened in the best matching tab. Esc cancels.';
    box.append(t1, t2);
    overlay.appendChild(box);
    doc.body.appendChild(overlay);

    // ----- result bar with the "Open in" chooser -----
    const bar = doc.createElement('div');
    bar.className = 'drop-bar';
    bar.id = 'dropBar';
    bar.hidden = true;
    bar.setAttribute('role', 'group');
    bar.setAttribute('aria-labelledby', 'dropMsg');
    const msg = doc.createElement('span');
    msg.id = 'dropMsg';
    msg.className = 'drop-msg';
    const choose = doc.createElement('span');
    choose.className = 'drop-choose';
    const close = doc.createElement('button');
    close.type = 'button';
    close.className = 'drop-close';
    close.textContent = 'Dismiss';
    close.setAttribute('aria-label', 'Dismiss the file message');
    bar.append(msg, choose, close);
    statusEl.insertAdjacentElement('afterend', bar);

    let current = null; // { u8, name, decision, tab }
    let reader = null;
    let depth = 0;
    let cancelled = false;

    function hasFiles(e) {
      const dt = e.dataTransfer;
      return !!dt && [...(dt.types || [])].includes('Files');
    }
    function showOverlay(on) {
      overlay.hidden = !on;
      doc.documentElement.classList.toggle('drop-active', on);
    }

    function tabAvailable(tab) {
      if (tab === 'asn1') return !!asn1Env();
      if (tab === 'compareA' || tab === 'compareB') return !!(win.AppPanels && win.AppPanels.compare);
      if (tab === 'text') return !!(win.AppPanels && win.AppPanels.text);
      if (tab === 'archive') return !!(win.AppPanels && win.AppPanels.archive);
      return !!doc.querySelector('.tab[data-tab="' + tab + '"]');
    }
    // Why a tab cannot show this file ('' when it can).
    function unsuitable(tab, c) {
      if (tab === 'json' && c.decision.text === null) return 'not text';
      if ((tab === 'apdu' || tab === 'tlv') && c.decision.text === null && c.u8.length > TEXTAREA_MAX) return 'too large for this tab';
      return '';
    }

    function renderBar(c, reasonText) {
      msg.textContent = reasonText;
      choose.textContent = '';
      const lbl = doc.createElement('span');
      lbl.className = 'drop-choose-label';
      lbl.textContent = 'Open in:';
      choose.appendChild(lbl);
      for (const tab of CHOOSER_ORDER) {
        if (!tabAvailable(tab)) continue;
        const b = doc.createElement('button');
        b.type = 'button';
        b.className = 'drop-pick';
        b.dataset.tab = tab;
        b.textContent = TAB_TITLES[tab];
        const why = unsuitable(tab, c);
        if (tab === c.tab) b.setAttribute('aria-pressed', 'true');
        else b.setAttribute('aria-pressed', 'false');
        if (why) { b.disabled = true; b.title = TAB_TITLES[tab] + ': ' + why; }
        choose.appendChild(b);
      }
      bar.hidden = false;
    }

    // Load the file into `tab` (decision supplies the text / mode for it).
    function openIn(tab, c) {
      const p = P();
      if (!p) throw new Error('the page did not finish loading');
      const d = c.decision;
      const Codec = win.Codec;
      if (tab === 'json') {
        p.loadFile(c.u8, c.name);
        p.json.load(d.text);
      } else if (tab === 'apdu') {
        p.loadFile(c.u8, c.name);
        const txt = d.tab === 'apdu' ? d.apduText : (d.text !== null ? d.text.trim() : hexOf(Codec, c.u8));
        const mode = d.tab === 'apdu' ? d.apduMode : (d.text !== null && (p.looksLikeTrace || looksLikeTraceFallback)(d.text.trim()) ? 'trace' : 'auto');
        p.apdu.load(txt, mode);
      } else if (tab === 'tlv') {
        p.loadFile(c.u8, c.name);
        if (d.tab === 'tlv') p.tlv.load(d.tlvText, d.tlvFormat);
        else if (d.text !== null) p.tlv.load(d.text.trim(), 'auto');
        else p.tlv.load(hexOf(Codec, c.u8), 'hex');
      } else if (tab === 'compareA' || tab === 'compareB') {
        p.compare[tab === 'compareA' ? 'loadA' : 'loadB'](c.u8, c.name); // the shared buffer is left as it is
      } else if (tab === 'asn1') {
        p.loadFile(c.u8, c.name);
        win.Asn1Panel.load(c.u8, c.name);
        if (p.activeTab() !== 'asn1' && doc.querySelector('.tab[data-tab="asn1"]')) p.showTab('asn1');
      } else if (p[tab] && typeof p[tab].load === 'function') {
        p[tab].load(c.u8, c.name);
      } else {
        p.loadFile(c.u8, c.name);
        p.showTab(tab);
      }
      c.tab = tab;
    }

    function openAndReport(tab, c, auto) {
      try {
        openIn(tab, c);
      } catch (e) {
        say('Could not open ' + c.name + ' in ' + TAB_TITLES[tab] + ': ' + (e && e.message || e), true);
        return;
      }
      const what = c.name + ' (' + plural(c.u8.length, 'byte') + ')';
      const text = auto
        ? 'Opened ' + what + ' in ' + TAB_TITLES[tab] + ' because ' + c.decision.reason + '.'
        : 'Opened ' + what + ' in ' + TAB_TITLES[tab] + '.';
      renderBar(c, text);
      say(text + ' Use "Open in" below the status line to choose another tab.');
    }

    function handleFile(file) {
      if (!file) return;
      const name = file.name || 'pasted.bin';
      if (file.size > MAX_FILE) {
        say(name + ' is ' + (file.size / 1048576).toFixed(1) + ' MiB; files over ' + MAX_FILE / 1048576 + ' MiB are not opened so the page stays responsive.', true);
        return;
      }
      if (reader) reader.abort();
      const r = new FileReader();
      reader = r;
      say('Reading ' + name + '… (Esc cancels)');
      r.onload = () => {
        if (reader !== r) return;
        reader = null;
        const u8 = new Uint8Array(r.result);
        const c = { u8, name, decision: route(u8, env(name)), tab: null };
        current = c;
        openAndReport(c.decision.tab, c, true);
      };
      r.onerror = () => {
        if (reader !== r) return;
        reader = null;
        say('Could not read ' + name, true);
      };
      r.onabort = () => { if (reader === r) reader = null; };
      r.readAsArrayBuffer(file);
    }

    // Open bytes from another tab (e.g. an archive entry) as if the file had been dropped.
    win.DropRoute.open = function (u8, name) {
      const nm = String(name || 'data.bin');
      const c = { u8, name: nm, decision: route(u8, env(nm)), tab: null };
      current = c;
      openAndReport(c.decision.tab, c, true);
    };

    function hideBar() {
      bar.hidden = true;
      current = null;
    }

    // ----- events -----
    doc.addEventListener('dragenter', (e) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      if (depth === 0) cancelled = false;
      depth++;
      if (!cancelled) {
        if (overlay.hidden) say('Drop a file to open it. Esc cancels.');
        showOverlay(true);
      }
    });
    doc.addEventListener('dragover', (e) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = cancelled ? 'none' : 'copy';
    });
    doc.addEventListener('dragleave', (e) => {
      if (!hasFiles(e)) return;
      depth = Math.max(0, depth - 1);
      if (depth === 0 || !e.relatedTarget) { depth = 0; showOverlay(false); }
    });
    doc.addEventListener('drop', (e) => {
      if (!hasFiles(e)) return;
      e.preventDefault(); // never let the browser navigate to the file
      depth = 0;
      showOverlay(false);
      if (cancelled) { cancelled = false; say('Drop cancelled'); return; }
      const files = e.dataTransfer.files;
      if (files && files.length > 1) say('Only the first of ' + files.length + ' files is opened');
      handleFile(files && files[0]);
    });

    function isTextField(t) {
      if (!t || !t.tagName) return false;
      if (t.isContentEditable) return true;
      const tag = t.tagName.toLowerCase();
      if (tag === 'textarea' || tag === 'select') return true;
      if (tag !== 'input') return false;
      return !/^(checkbox|radio|button|submit|reset|file|range|color|image)$/i.test(t.type || 'text');
    }
    doc.addEventListener('paste', (e) => {
      if (isTextField(e.target) || isTextField(doc.activeElement)) return; // normal text paste
      const cd = e.clipboardData;
      const file = cd && cd.files && cd.files[0];
      if (!file) return;
      e.preventDefault();
      e.stopPropagation();
      handleFile(file.name ? file : new File([file], 'pasted' + (file.type === 'image/png' ? '.png' : '.bin'), { type: file.type }));
    }, true);

    doc.addEventListener('keydown', (e) => {
      if (e.key !== 'Escape') return;
      if (!overlay.hidden) {
        cancelled = true;
        showOverlay(false);
        say('Drop cancelled');
        e.preventDefault();
      } else if (reader) {
        reader.abort();
        reader = null;
        say('Reading cancelled');
        e.preventDefault();
      } else if (!bar.hidden && bar.contains(doc.activeElement)) {
        hideBar();
        const main = $('main');
        if (main) main.focus();
        e.preventDefault();
      }
    });

    choose.addEventListener('click', (e) => {
      const b = e.target.closest && e.target.closest('.drop-pick');
      if (!b || b.disabled || !current) return;
      if (b.dataset.tab === current.tab) { P().showTab(/^compare/.test(current.tab) ? 'compare' : current.tab); return; }
      const c = current;
      openAndReport(b.dataset.tab, c, false);
      const again = choose.querySelector('.drop-pick[data-tab="' + c.tab + '"]');
      if (again) again.focus();
    });
    close.addEventListener('click', hideBar);
  }

  return { route, installUi, looksLikeTrace: looksLikeTraceFallback, asText, MAX_FILE, TEXT_MAX };
});
