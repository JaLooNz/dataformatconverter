/*
 * ASN.1 tab: certificate / key / CSR / CRL viewer (BER / DER, PEM).
 *
 * Input: PEM (one or more blocks), Base64 or hex in the text box, a file, an example, or the
 * shared buffer (window.AppBuffer). Output: summary line, fingerprints (certificates), the
 * issues found, and a field tree (lib/dec-asn1.js) linked both ways to a hex view of the DER.
 * window.Asn1Panel.load(bytes, name) lets other features route DER / PEM files here.
 * DOM content is built with textContent only; no network access.
 */
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const panel = $('tab-asn1');
  if (!panel || typeof Asn1 === 'undefined') return;

  const hasViews = typeof FieldTree !== 'undefined' && typeof HexView !== 'undefined';
  const LIMITS = { maxNodes: 20000, maxDepth: 64 };
  const TEXT_MAX = 256 * 1024; // larger binary input is not echoed into the text box as hex

  const els = {
    input: $('asn1Input'), decode: $('asn1Decode'), file: $('asn1File'), example: $('asn1Example'),
    fromBuffer: $('asn1FromBuffer'), showBytes: $('asn1ShowBytes'), error: $('asn1Error'), note: $('asn1Note'),
    blocksRow: $('asn1BlocksRow'), block: $('asn1Block'), summary: $('asn1Summary'), prints: $('asn1Prints'),
    issues: $('asn1Issues'), view: $('asn1View'), tree: $('asn1Tree'), pane: $('asn1HexPane'),
    hex: $('asn1Hex'), cap: $('asn1HexCap'), status: $('asn1HexStatus'),
  };

  // Test vectors generated with OpenSSL for this viewer (throwaway keys, used nowhere else).
  const EXAMPLES = [
    ['X.509 certificate, RSA 2048 (self-signed, SAN, EKU)', [
      '-----BEGIN CERTIFICATE-----',
      'MIIDszCCApugAwIBAgIUeBI7hgra0UvtXsSW/eu8MWqS17owDQYJKoZIhvcNAQEL',
      'BQAwOTELMAkGA1UEBhMCVVMxFDASBgNVBAoMC0V4YW1wbGUgT3JnMRQwEgYDVQQD',
      'DAtleGFtcGxlLmNvbTAeFw0yNjEyMjUxMDUxMjRaFw0zNjEyMjIxMDUxMjRaMDkx',
      'CzAJBgNVBAYTAlVTMRQwEgYDVQQKDAtFeGFtcGxlIE9yZzEUMBIGA1UEAwwLZXhh',
      'bXBsZS5jb20wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDCakYmHNJc',
      'qwHfd4BDG3Q40cPuRkUygizApLjodW7u97X5ofAFloh9B+FP/itIpu+semh/OoM8',
      'i/EDrsEkW0uiam2SvKPDMPuWZrpY2hrHTJOAw3ubEyN3cMCFDYjINheYeFkMdOKQ',
      '5bHPEmnM4FLMKdQ2E8F6R+IOkdIz9tJi2HcGcy2jdBBshEI95s6ZsH7yMjgaOdm/',
      'FV8BmysLF0XkcM6zHAKAhAV5Q1o7YjtIGMDuw/4IArQqZs/GJyp2YY709B5HFsrZ',
      'gsh1+L8KPjCoo+E8ysqRy/zXPGeU/0keJubi84kLJ8Rf3hDr0fUtb/bhHqcL2aaM',
      'X/A5pj9rIzpXAgMBAAGjgbIwga8wHQYDVR0OBBYEFLlPiAA6BNESX9XOs7Iu6Uvq',
      'a6WkMB8GA1UdIwQYMBaAFLlPiAA6BNESX9XOs7Iu6Uvqa6WkMA8GA1UdEwEB/wQF',
      'MAMBAf8wLQYDVR0RBCYwJIILZXhhbXBsZS5jb22CD3d3dy5leGFtcGxlLmNvbYcE',
      'wAACATAOBgNVHQ8BAf8EBAMCBaAwHQYDVR0lBBYwFAYIKwYBBQUHAwEGCCsGAQUF',
      'BwMCMA0GCSqGSIb3DQEBCwUAA4IBAQAAliu9oFGEOnXnUpbn9fbtgpsompUWNAu2',
      '7dkDc5yDZUwJkfhQqt/WVUdhy/x84fzK03ZObRtQva+85C1mIEreFGjdMzCX6HOr',
      '7Qq8Q06mSibEhcapJsfkWhfOk6JOk0EmLTaIWeBo2bL/P9OWVEC+2mBACwl08oNN',
      'MUsH5vHhvHwdc+8L1FA+XD4eS+kR4ZGrHtuh/2z6HsW88xfeT43KKVCICseLwEyW',
      '5cLYslvz5eYrI+pgSEKzn3gojDa/gRRHxzmgaqu3GqR65dzH9Gs9psLWi+LHEFF+',
      'a+2C2y0nKw1MuUIS0FbrZQB8vIKtuuO28XkTK0x2Mn7pvJskIzk3',
      '-----END CERTIFICATE-----',
    ].join('\n')],
    ['X.509 CA certificate, EC P-256', [
      '-----BEGIN CERTIFICATE-----',
      'MIIBtjCCAVygAwIBAgIUYsq2Fvs/oqGtw6cKwlIPnQswJ20wCgYIKoZIzj0EAwIw',
      'JzETMBEGA1UEAwwKRUMgVGVzdCBDQTEQMA4GA1UECgwHRXhhbXBsZTAeFw0yNjEy',
      'MjUxMDUxMjRaFw0yOTAzMjkxMDUxMjRaMCcxEzARBgNVBAMMCkVDIFRlc3QgQ0Ex',
      'EDAOBgNVBAoMB0V4YW1wbGUwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARlsbRb',
      'lcl57gMz/3p/YygIv27zvozN0jQn8MLVfW024VTSuE/H5ZFBv7xxCP0/SKXkqX2f',
      '43TDyxtP0jAAdWhto2YwZDAdBgNVHQ4EFgQUEcgMlO6Yu4bW3vTIY6AA2q1zDwMw',
      'HwYDVR0jBBgwFoAUEcgMlO6Yu4bW3vTIY6AA2q1zDwMwEgYDVR0TAQH/BAgwBgEB',
      '/wIBADAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSAAwRQIgAZliYKQy1AJ2',
      '+7pw51kJR9ZmnWd99DrggyGj6LSKzA0CIQD6IvWvIagoxUrbEucmJz+F37N15fXE',
      'PbKRvEijKryHRg==',
      '-----END CERTIFICATE-----',
    ].join('\n')],
    ['PKCS#10 CSR, EC P-256', [
      '-----BEGIN CERTIFICATE REQUEST-----',
      'MIIBFDCBuwIBADAsMRgwFgYDVQQDDA9jc3IuZXhhbXBsZS5vcmcxEDAOBgNVBAoM',
      'B0V4YW1wbGUwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARlsbRblcl57gMz/3p/',
      'YygIv27zvozN0jQn8MLVfW024VTSuE/H5ZFBv7xxCP0/SKXkqX2f43TDyxtP0jAA',
      'dWhtoC0wKwYJKoZIhvcNAQkOMR4wHDAaBgNVHREEEzARgg9jc3IuZXhhbXBsZS5v',
      'cmcwCgYIKoZIzj0EAwIDSAAwRQIhAPwMrdd8oM2KsfhmQ/6/G24oeBZOGbIzqlzW',
      'JHsMrXBgAiBNZ2/b2Fyb8O7GRtunE3UD+Jh4VxqSSOPC0536VpW7og==',
      '-----END CERTIFICATE REQUEST-----',
    ].join('\n')],
    ['PKCS#8 private key, EC P-256', [
      '-----BEGIN PRIVATE KEY-----',
      'MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgzPJZMS8ARlMUtEhD',
      'EAtJH+mNNUHxOWwWm3SoaEPdSDihRANCAARlsbRblcl57gMz/3p/YygIv27zvozN',
      '0jQn8MLVfW024VTSuE/H5ZFBv7xxCP0/SKXkqX2f43TDyxtP0jAAdWht',
      '-----END PRIVATE KEY-----',
    ].join('\n')],
    ['PKCS#8 private key, Ed25519', [
      '-----BEGIN PRIVATE KEY-----',
      'MC4CAQAwBQYDK2VwBCIEIIg3+cJLl9/ZWZkCabVokq8puDqWtdiOxkcYXqeKFKUx',
      '-----END PRIVATE KEY-----',
    ].join('\n')],
    ['CRL (X.509 v2)', [
      '-----BEGIN X509 CRL-----',
      'MIG/MGYCAQEwCgYIKoZIzj0EAwIwJzETMBEGA1UEAwwKRUMgVGVzdCBDQTEQMA4G',
      'A1UECgwHRXhhbXBsZRcNMjYxMjI1MTA1MTM1WhcNMjcwMTI0MTA1MTM1WqAOMAww',
      'CgYDVR0UBAMCAQEwCgYIKoZIzj0EAwIDSQAwRgIhAMbIa/Dd2wWP7BkrZxtTRgqp',
      'j4N3Zf1PeU/HiSFLWd1uAiEApxdyXrrnf3h1F0Y4ZGYFH6JllyORhR10WDBa6acG',
      'U6w=',
      '-----END X509 CRL-----',
    ].join('\n')],
    ['PEM bundle: two certificates', [
      '-----BEGIN CERTIFICATE-----',
      'MIIDszCCApugAwIBAgIUeBI7hgra0UvtXsSW/eu8MWqS17owDQYJKoZIhvcNAQEL',
      'BQAwOTELMAkGA1UEBhMCVVMxFDASBgNVBAoMC0V4YW1wbGUgT3JnMRQwEgYDVQQD',
      'DAtleGFtcGxlLmNvbTAeFw0yNjEyMjUxMDUxMjRaFw0zNjEyMjIxMDUxMjRaMDkx',
      'CzAJBgNVBAYTAlVTMRQwEgYDVQQKDAtFeGFtcGxlIE9yZzEUMBIGA1UEAwwLZXhh',
      'bXBsZS5jb20wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDCakYmHNJc',
      'qwHfd4BDG3Q40cPuRkUygizApLjodW7u97X5ofAFloh9B+FP/itIpu+semh/OoM8',
      'i/EDrsEkW0uiam2SvKPDMPuWZrpY2hrHTJOAw3ubEyN3cMCFDYjINheYeFkMdOKQ',
      '5bHPEmnM4FLMKdQ2E8F6R+IOkdIz9tJi2HcGcy2jdBBshEI95s6ZsH7yMjgaOdm/',
      'FV8BmysLF0XkcM6zHAKAhAV5Q1o7YjtIGMDuw/4IArQqZs/GJyp2YY709B5HFsrZ',
      'gsh1+L8KPjCoo+E8ysqRy/zXPGeU/0keJubi84kLJ8Rf3hDr0fUtb/bhHqcL2aaM',
      'X/A5pj9rIzpXAgMBAAGjgbIwga8wHQYDVR0OBBYEFLlPiAA6BNESX9XOs7Iu6Uvq',
      'a6WkMB8GA1UdIwQYMBaAFLlPiAA6BNESX9XOs7Iu6Uvqa6WkMA8GA1UdEwEB/wQF',
      'MAMBAf8wLQYDVR0RBCYwJIILZXhhbXBsZS5jb22CD3d3dy5leGFtcGxlLmNvbYcE',
      'wAACATAOBgNVHQ8BAf8EBAMCBaAwHQYDVR0lBBYwFAYIKwYBBQUHAwEGCCsGAQUF',
      'BwMCMA0GCSqGSIb3DQEBCwUAA4IBAQAAliu9oFGEOnXnUpbn9fbtgpsompUWNAu2',
      '7dkDc5yDZUwJkfhQqt/WVUdhy/x84fzK03ZObRtQva+85C1mIEreFGjdMzCX6HOr',
      '7Qq8Q06mSibEhcapJsfkWhfOk6JOk0EmLTaIWeBo2bL/P9OWVEC+2mBACwl08oNN',
      'MUsH5vHhvHwdc+8L1FA+XD4eS+kR4ZGrHtuh/2z6HsW88xfeT43KKVCICseLwEyW',
      '5cLYslvz5eYrI+pgSEKzn3gojDa/gRRHxzmgaqu3GqR65dzH9Gs9psLWi+LHEFF+',
      'a+2C2y0nKw1MuUIS0FbrZQB8vIKtuuO28XkTK0x2Mn7pvJskIzk3',
      '-----END CERTIFICATE-----',
      '-----BEGIN CERTIFICATE-----',
      'MIIBtjCCAVygAwIBAgIUYsq2Fvs/oqGtw6cKwlIPnQswJ20wCgYIKoZIzj0EAwIw',
      'JzETMBEGA1UEAwwKRUMgVGVzdCBDQTEQMA4GA1UECgwHRXhhbXBsZTAeFw0yNjEy',
      'MjUxMDUxMjRaFw0yOTAzMjkxMDUxMjRaMCcxEzARBgNVBAMMCkVDIFRlc3QgQ0Ex',
      'EDAOBgNVBAoMB0V4YW1wbGUwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARlsbRb',
      'lcl57gMz/3p/YygIv27zvozN0jQn8MLVfW024VTSuE/H5ZFBv7xxCP0/SKXkqX2f',
      '43TDyxtP0jAAdWhto2YwZDAdBgNVHQ4EFgQUEcgMlO6Yu4bW3vTIY6AA2q1zDwMw',
      'HwYDVR0jBBgwFoAUEcgMlO6Yu4bW3vTIY6AA2q1zDwMwEgYDVR0TAQH/BAgwBgEB',
      '/wIBADAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSAAwRQIgAZliYKQy1AJ2',
      '+7pw51kJR9ZmnWd99DrggyGj6LSKzA0CIQD6IvWvIagoxUrbEucmJz+F37N15fXE',
      'PbKRvEijKryHRg==',
      '-----END CERTIFICATE-----',
    ].join('\n')],
    ['BER with indefinite lengths (CMS data)', [
      '30 80 06 09 2A 86 48 86 F7 0D 01 07 01 A0 80 24 80 04 09 68 65 6C 6C 6F 20 42 45 52 00 00 00 00 00 00',
    ].join('\n')],
  ];

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }
  const hexOff = (n) => '0x' + n.toString(16).toUpperCase();
  const plural = (n, w) => n + ' ' + w + (n === 1 ? '' : 's');
  const posOf = (f) => (f && typeof f.offset === 'number' && typeof f.length === 'number' ? f : null);
  const fieldLabel = (f) => f.name;
  function toHex(u8, sep) {
    const parts = new Array(u8.length);
    for (let i = 0; i < u8.length; i++) parts[i] = (u8[i] < 16 ? '0' : '') + u8[i].toString(16).toUpperCase();
    return parts.join(sep || '');
  }

  // ---------- state ----------
  let blocks = []; // [{ label, bytes, error? }]
  let cur = -1;
  let tree = null;
  // Outline panel beside the tree, with the tree's context menu (lib/outline.js)
  const outline = typeof Outline !== 'undefined' && typeof OutlineModel !== 'undefined' ? Outline.forFieldTree({
    host: els.view, id: 'asn1Outline', label: 'ASN.1 outline', treeContainer: els.tree, getTree: () => tree,
    status: (m, e) => { const p = window.AppPanels; if (p && typeof p.status === 'function') p.status(m, e); },
  }) : null;
  let hv = null;
  let bytes = new Uint8Array(0);
  let selLine = '';
  let loadedBytes = null; // binary input that is not mirrored in the text box
  let loadedName = '';
  let seq = 0;

  // ---------- hex <-> tree linking (same model as the Structure tab) ----------
  function setLine(t) { els.status.textContent = t; }
  function describePath(path) { return path.map(fieldLabel).join(' › '); }
  function ensureHex() {
    if (hv || !hasViews) return;
    hv = HexView.create(els.hex, { label: 'ASN.1 bytes', onHover: onHexHover, onSelect: onHexSelect });
  }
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
      hv.setCursor(p.offset);
      selLine = 'Selected: ' + describePath(path) + ' — ' + plural(p.length, 'byte') + ' at ' + hexOff(p.offset) +
        (typeof field.valueOffset === 'number' ? ' (value at ' + hexOff(field.valueOffset) + ', ' + plural(field.valueLength, 'byte') + ')' : '');
    } else {
      selLine = 'Selected: ' + describePath(path);
    }
    setLine(selLine);
  }
  function onTreeHover(field, info) {
    if (!hv) return;
    if (info && typeof info.offset === 'number') {
      hv.highlight([{ cls: 'hl-hover', start: info.offset, end: info.offset + 1 }, { cls: 'hl-hover-anc', start: 0, end: 0 }]);
      return;
    }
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
    setLine(hexOff(off) + ' = ' + (b < 16 ? '0' : '') + b.toString(16).toUpperCase() + ': ' + (path.length ? describePath(path) : 'not part of a decoded element'));
  }
  function onHexSelect(off) {
    if (!tree) return;
    if (!tree.selectByOffset(off)) setLine(hexOff(off) + ': not part of a decoded element');
  }
  function applyToggle() {
    const on = els.showBytes.checked;
    els.pane.hidden = !on;
    els.view.classList.toggle('no-hex', !on);
  }
  els.showBytes.addEventListener('change', applyToggle);

  // ---------- fingerprints ----------
  const useSubtle = !!(self.isSecureContext && self.crypto && crypto.subtle && crypto.subtle.digest);
  async function digest(alg, data) {
    if (useSubtle) {
      try { return new Uint8Array(await crypto.subtle.digest(alg, data)); } catch (e) { /* fall back below */ }
    }
    if (typeof Inspect !== 'undefined' && Inspect.createHasher) {
      const h = Inspect.createHasher(alg === 'SHA-1' ? 'sha1' : 'sha256').update(data).digest();
      if (h.value instanceof Uint8Array) return h.value;
      if (typeof h.hex === 'string') return new Uint8Array(h.hex.match(/../g).map((x) => parseInt(x, 16)));
    }
    return null;
  }
  async function showFingerprints(der, my) {
    els.prints.textContent = '';
    els.prints.hidden = true;
    const rows = [];
    for (const alg of ['SHA-256', 'SHA-1']) {
      const d = await digest(alg, der);
      if (my !== seq) return;
      if (d) rows.push([alg + ' fingerprint', toHex(d, ':')]);
    }
    if (!rows.length) return;
    for (const [k, v] of rows) {
      els.prints.appendChild(el('dt', null, k));
      const dd = el('dd');
      dd.appendChild(el('code', null, v));
      els.prints.appendChild(dd);
    }
    els.prints.hidden = false;
  }

  // ---------- rendering ----------
  function clearOutput() {
    if (tree) tree.destroy();
    tree = null;
    if (outline) outline.clear();
    els.tree.textContent = '';
    els.summary.textContent = '';
    els.issues.textContent = '';
    els.prints.textContent = '';
    els.prints.hidden = true;
    els.view.hidden = true;
    setLine('');
  }
  function setError(msg) {
    els.error.textContent = msg || '';
    if (msg) els.input.setAttribute('aria-invalid', 'true');
    else els.input.removeAttribute('aria-invalid');
  }

  function showIssues(issues) {
    els.issues.textContent = '';
    const MAX = 50;
    for (const i of issues.slice(0, MAX)) {
      const p = el('p', i.severity === 'error' ? 'st-error' : 'st-warn');
      p.appendChild(document.createTextNode((i.severity === 'error' ? 'Error: ' : 'Warning: ') + i.message + ' — ' + i.name + ' '));
      const a = el('button', 'st-goto', 'at ' + hexOff(i.offset));
      a.type = 'button';
      a.dataset.offset = String(i.offset);
      a.title = 'Select this element';
      p.appendChild(a);
      els.issues.appendChild(p);
    }
    if (issues.length > MAX) els.issues.appendChild(el('p', 'st-note', '… and ' + (issues.length - MAX) + ' more'));
  }
  els.issues.addEventListener('click', (e) => {
    const b = e.target.closest && e.target.closest('.st-goto');
    if (!b || !tree) return;
    const off = parseInt(b.dataset.offset, 10);
    tree.selectByOffset(off);
  });

  function renderBlock(i) {
    const my = ++seq;
    cur = i;
    clearOutput();
    const blk = blocks[i];
    if (!blk) return;
    if (blk.error && !blk.bytes.length) {
      els.summary.textContent = (blk.label ? blk.label + ': ' : '') + blk.error;
      return;
    }
    bytes = blk.bytes;
    const res = Asn1.describe(bytes, LIMITS);
    const head = blk.label ? 'PEM "' + blk.label + '" — ' : '';
    els.summary.textContent = head + res.summary + ' (' + plural(bytes.length, 'byte') + ')';
    if (blk.error) els.summary.textContent += ' — ' + blk.error;
    if (res.stats.limited) els.summary.textContent += ' — element limit reached, the rest is not shown';
    showIssues(res.issues);
    if (res.kind === 'certificate' && res.fields[0]) {
      const f = res.fields[0];
      showFingerprints(bytes.subarray(f.offset, f.offset + f.length), my);
    }
    if (!hasViews) { els.tree.textContent = 'Viewer failed to load.'; return; }
    ensureHex();
    els.view.hidden = false;
    applyToggle();
    hv.setBytes(bytes);
    els.cap.textContent = plural(bytes.length, 'byte') + (res.kind !== 'unknown' ? ' — ' + res.title : '');
    selLine = 'Hover a byte to see its element; click an element or a byte to select it.';
    tree = FieldTree.render(els.tree, res.fields, { openDepth: 4, label: 'ASN.1 elements', onSelect: onTreeSelect, onHover: onTreeHover });
    if (outline) outline.setNodes(OutlineModel.fromFields(res.fields, { depth: 6 }));
    setLine(selLine);
  }

  function fillBlockSelect() {
    els.block.textContent = '';
    blocks.forEach((b, i) => {
      const o = el('option', null, (i + 1) + '. ' + (b.label || 'DER') + ' (' + plural(b.bytes.length, 'byte') + ')' + (b.error ? ' — error' : ''));
      o.value = String(i);
      els.block.appendChild(o);
    });
    els.blocksRow.hidden = blocks.length < 2;
  }

  function show(list, name) {
    blocks = list;
    fillBlockSelect();
    setNote(name ? 'Loaded ' + name : '');
    renderBlock(0);
  }

  function setNote(t) {
    els.note.textContent = t;
    els.note.hidden = !t;
  }

  // ---------- inputs ----------
  function decodeText() {
    setError('');
    if (loadedBytes) { show([{ label: '', bytes: loadedBytes }], loadedName); return; }
    const r = Asn1.parseInput(els.input.value);
    if (r.error || !r.blocks.length) {
      blocks = [];
      fillBlockSelect();
      clearOutput();
      setError(r.error || (els.input.value.trim() ? 'Nothing to decode' : 'Paste PEM, Base64 or hex, or load a file.'));
      return;
    }
    show(r.blocks, '');
  }

  // Bytes from a file or the buffer: PEM text is shown as text, DER as hex.
  function isPemText(u8) {
    const n = Math.min(u8.length, 1 << 20);
    let s = '';
    for (let i = 0; i < n; i++) {
      const c = u8[i];
      if (c > 0x7e || (c < 0x20 && c !== 9 && c !== 10 && c !== 13)) return '';
      s += String.fromCharCode(c);
    }
    return s.indexOf('-----BEGIN ') >= 0 ? s : '';
  }
  function load(u8, name) {
    const b = u8 instanceof Uint8Array ? u8 : new Uint8Array(u8 || 0);
    setError('');
    loadedBytes = null;
    loadedName = name || '';
    const text = isPemText(b);
    if (text) {
      els.input.value = text;
      const r = Asn1.parseInput(text);
      show(r.blocks, name);
      if (r.error) setError(r.error);
      return;
    }
    if (b.length <= TEXT_MAX) {
      els.input.value = toHex(b, ' ');
    } else {
      els.input.value = '';
      loadedBytes = b;
    }
    show([{ label: '', bytes: b }], name);
    if (loadedBytes) setNote('Loaded ' + (name || 'data') + ' (' + plural(b.length, 'byte') + ') — too large to show as text; type or paste to replace it.');
  }
  window.Asn1Panel = { load };

  els.input.addEventListener('input', () => { if (loadedBytes) { loadedBytes = null; setNote(''); } });
  els.input.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); decodeText(); } });
  els.decode.addEventListener('click', decodeText);
  els.block.addEventListener('change', () => renderBlock(parseInt(els.block.value, 10) || 0));

  els.file.addEventListener('change', (e) => {
    const f = e.target.files && e.target.files[0];
    if (!f) return;
    const reader = new FileReader();
    reader.onload = () => load(new Uint8Array(reader.result), f.name);
    reader.onerror = () => setError('Could not read ' + f.name);
    reader.readAsArrayBuffer(f);
    e.target.value = '';
  });

  els.fromBuffer.addEventListener('click', () => {
    const b = typeof AppBuffer !== 'undefined' ? AppBuffer.get() : null;
    if (!b || !b.length) { setError('The buffer is empty. Load or paste data in the Convert tab first.'); return; }
    load(b, 'the buffer');
  });

  // ---------- examples ----------
  EXAMPLES.forEach((ex, i) => {
    const o = el('option', null, ex[0]);
    o.value = String(i);
    els.example.appendChild(o);
  });
  els.example.addEventListener('change', (e) => {
    const ex = EXAMPLES[parseInt(e.target.value, 10)];
    e.target.value = '';
    if (!ex) return;
    loadedBytes = null;
    els.input.value = ex[1];
    decodeText();
  });
})();
