/*
 * Text encodings and line endings, without TextDecoder / TextEncoder (so Node and every
 * browser give the same results). Browser: window.TextEnc. Node: require('./textenc.js').
 *
 *   TextEnc.ENCODINGS                 [{ id, label, bom: bool, unicode: bool }]
 *   TextEnc.decode(u8, id, { stripBom = true })
 *     -> { text, bom: bool (a BOM was at the start), errors: [{ offset, length, message }],
 *          errorCount }   invalid sequences decode to U+FFFD; errors lists the first 1000
 *   TextEnc.encode(text, id, { bom = false, unrepresentable = 'replace' | 'error' })
 *     -> { bytes, unrepresentable: [{ index, line, column, char, codePoint }], unrepresentableCount }
 *        'replace' writes '?' (in the target encoding) for each character the target cannot
 *        represent; 'error' throws an EncodeError (err.positions, err.count) instead.
 *        UTF encoders always reject lone surrogates with an EncodeError.
 *   TextEnc.detect(u8)       -> { encoding, reason, bom: bool }
 *   TextEnc.lineEndings(text, { nel })
 *     -> { crlf, lf, cr, nel, kind: 'none' | 'LF' | 'CRLF' | 'CR' | 'NEL' | 'mixed', finalNewline, lines }
 *   TextEnc.convertLineEndings(text, 'keep' | 'lf' | 'crlf' | 'cr', { nel })
 *   TextEnc.convert(u8, { from: id | 'auto', to, eol, bom: 'keep' | 'add' | 'remove', unrepresentable, nel })
 *     -> { bytes, text, detected, decoded, eolIn, eolOut, encoded, bomOut }
 *
 * Single-byte encodings use 256-entry tables (Windows-1252's five unassigned bytes map to the
 * C1 controls with the same number, as in the WHATWG Encoding Standard; US-ASCII bytes >= 0x80
 * are invalid). EBCDIC IBM037 and IBM1047 map NL 0x15 to U+0085 and LF 0x25 to U+000A.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.TextEnc = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const MAX_ERRORS = 1000;
  const MAX_POSITIONS = 1000;

  // ---------- single-byte tables ----------
  // Each table is 256 code points (-1 = byte not defined), written as 4-hex-digit groups.
  function parseTable(s, size) {
    const parts = s.trim().split(/\s+/);
    if (parts.length !== (size || 256)) throw new Error('table needs ' + (size || 256) + ' entries, has ' + parts.length);
    return parts.map((p) => (p === '----' ? -1 : parseInt(p, 16)));
  }
  function identity(n) { const t = []; for (let i = 0; i < 256; i++) t.push(i < n ? i : -1); return t; }

  const LATIN1 = identity(256);
  const ASCII = identity(128);

  const ISO8859_15 = LATIN1.slice();
  Object.entries({ 0xa4: 0x20ac, 0xa6: 0x0160, 0xa8: 0x0161, 0xb4: 0x017d, 0xb8: 0x017e, 0xbc: 0x0152, 0xbd: 0x0153, 0xbe: 0x0178 })
    .forEach(([b, c]) => { ISO8859_15[b] = c; });

  const CP1252 = LATIN1.slice();
  [
    0x20ac, 0x0081, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021, 0x02c6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008d, 0x017d, 0x008f,
    0x0090, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014, 0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0x009d, 0x017e, 0x0178,
  ].forEach((c, i) => { CP1252[0x80 + i] = c; });

  // IBM PC code page 437: ASCII in 0x00-0x7F (control codes kept as controls), graphics above.
  const CP437 = identity(128).slice(0, 128).concat(parseTable(
    '00C7 00FC 00E9 00E2 00E4 00E0 00E5 00E7 00EA 00EB 00E8 00EF 00EE 00EC 00C4 00C5 ' +
    '00C9 00E6 00C6 00F4 00F6 00F2 00FB 00F9 00FF 00D6 00DC 00A2 00A3 00A5 20A7 0192 ' +
    '00E1 00ED 00F3 00FA 00F1 00D1 00AA 00BA 00BF 2310 00AC 00BD 00BC 00A1 00AB 00BB ' +
    '2591 2592 2593 2502 2524 2561 2562 2556 2555 2563 2551 2557 255D 255C 255B 2510 ' +
    '2514 2534 252C 251C 2500 253C 255E 255F 255A 2554 2569 2566 2560 2550 256C 2567 ' +
    '2568 2564 2565 2559 2558 2552 2553 256B 256A 2518 250C 2588 2584 258C 2590 2580 ' +
    '03B1 00DF 0393 03C0 03A3 03C3 00B5 03C4 03A6 0398 03A9 03B4 221E 03C6 03B5 2229 ' +
    '2261 00B1 2265 2264 2320 2321 00F7 2248 00B0 2219 00B7 221A 207F 00B2 25A0 00A0', 128));

  // EBCDIC IBM037 (US / Canada).
  const IBM037 = parseTable(
    '0000 0001 0002 0003 009C 0009 0086 007F 0097 008D 008E 000B 000C 000D 000E 000F ' + // 0x
    '0010 0011 0012 0013 009D 0085 0008 0087 0018 0019 0092 008F 001C 001D 001E 001F ' + // 1x
    '0080 0081 0082 0083 0084 000A 0017 001B 0088 0089 008A 008B 008C 0005 0006 0007 ' + // 2x
    '0090 0091 0016 0093 0094 0095 0096 0004 0098 0099 009A 009B 0014 0015 009E 001A ' + // 3x
    '0020 00A0 00E2 00E4 00E0 00E1 00E3 00E5 00E7 00F1 00A2 002E 003C 0028 002B 007C ' + // 4x
    '0026 00E9 00EA 00EB 00E8 00ED 00EE 00EF 00EC 00DF 0021 0024 002A 0029 003B 00AC ' + // 5x
    '002D 002F 00C2 00C4 00C0 00C1 00C3 00C5 00C7 00D1 00A6 002C 0025 005F 003E 003F ' + // 6x
    '00F8 00C9 00CA 00CB 00C8 00CD 00CE 00CF 00CC 0060 003A 0023 0040 0027 003D 0022 ' + // 7x
    '00D8 0061 0062 0063 0064 0065 0066 0067 0068 0069 00AB 00BB 00F0 00FD 00FE 00B1 ' + // 8x
    '00B0 006A 006B 006C 006D 006E 006F 0070 0071 0072 00AA 00BA 00E6 00B8 00C6 00A4 ' + // 9x
    '00B5 007E 0073 0074 0075 0076 0077 0078 0079 007A 00A1 00BF 00D0 00DD 00DE 00AE ' + // Ax
    '005E 00A3 00A5 00B7 00A9 00A7 00B6 00BC 00BD 00BE 005B 005D 00AF 00A8 00B4 00D7 ' + // Bx
    '007B 0041 0042 0043 0044 0045 0046 0047 0048 0049 00AD 00F4 00F6 00F2 00F3 00F5 ' + // Cx
    '007D 004A 004B 004C 004D 004E 004F 0050 0051 0052 00B9 00FB 00FC 00F9 00FA 00FF ' + // Dx
    '005C 00F7 0053 0054 0055 0056 0057 0058 0059 005A 00B2 00D4 00D6 00D2 00D3 00D5 ' + // Ex
    '0030 0031 0032 0033 0034 0035 0036 0037 0038 0039 00B3 00DB 00DC 00D9 00DA 009F'    // Fx
  );
  // EBCDIC IBM1047 (Latin-1 / Open Systems): IBM037 with [ ] ^ ¬ Ý ¨ in other places.
  const IBM1047 = IBM037.slice();
  Object.entries({ 0x5f: 0x005e, 0xad: 0x005b, 0xb0: 0x00ac, 0xba: 0x00dd, 0xbb: 0x00a8, 0xbd: 0x005d })
    .forEach(([b, c]) => { IBM1047[b] = c; });

  const SINGLE = {
    'us-ascii': ASCII, 'iso-8859-1': LATIN1, 'iso-8859-15': ISO8859_15, 'windows-1252': CP1252,
    ibm437: CP437, ibm037: IBM037, ibm1047: IBM1047,
  };
  const REVERSE = {};
  function reverseOf(id) {
    if (!REVERSE[id]) {
      const m = new Map();
      SINGLE[id].forEach((c, b) => { if (c >= 0 && !m.has(c)) m.set(c, b); });
      REVERSE[id] = m;
    }
    return REVERSE[id];
  }

  const ENCODINGS = [
    { id: 'utf-8', label: 'UTF-8', bom: true, unicode: true },
    { id: 'utf-16le', label: 'UTF-16LE', bom: true, unicode: true },
    { id: 'utf-16be', label: 'UTF-16BE', bom: true, unicode: true },
    { id: 'utf-32le', label: 'UTF-32LE', bom: true, unicode: true },
    { id: 'utf-32be', label: 'UTF-32BE', bom: true, unicode: true },
    { id: 'us-ascii', label: 'US-ASCII', bom: false, unicode: false },
    { id: 'iso-8859-1', label: 'ISO-8859-1 (Latin-1)', bom: false, unicode: false },
    { id: 'iso-8859-15', label: 'ISO-8859-15 (Latin-9)', bom: false, unicode: false },
    { id: 'windows-1252', label: 'Windows-1252', bom: false, unicode: false },
    { id: 'ibm437', label: 'IBM437 (CP437, DOS)', bom: false, unicode: false },
    { id: 'ibm037', label: 'EBCDIC IBM037 (US / Canada)', bom: false, unicode: false },
    { id: 'ibm1047', label: 'EBCDIC IBM1047 (Latin-1 / Open Systems)', bom: false, unicode: false },
  ];
  const BY_ID = {};
  ENCODINGS.forEach((e) => { BY_ID[e.id] = e; });
  function info(id) {
    const e = BY_ID[String(id || '').toLowerCase()];
    if (!e) throw new Error('Unknown encoding: ' + id);
    return e;
  }

  const BOMS = {
    'utf-8': [0xef, 0xbb, 0xbf],
    'utf-16le': [0xff, 0xfe],
    'utf-16be': [0xfe, 0xff],
    'utf-32le': [0xff, 0xfe, 0x00, 0x00],
    'utf-32be': [0x00, 0x00, 0xfe, 0xff],
  };
  // Encoding of a BOM at the start of u8 ('' if none). UTF-32LE is checked before UTF-16LE.
  function bomOf(u8) {
    for (const id of ['utf-32le', 'utf-32be', 'utf-8', 'utf-16le', 'utf-16be']) {
      const b = BOMS[id];
      if (u8.length >= b.length && b.every((x, i) => u8[i] === x)) return id;
    }
    return '';
  }

  function asBytes(x) {
    if (x instanceof Uint8Array) return x;
    if (x instanceof ArrayBuffer) return new Uint8Array(x);
    if (ArrayBuffer.isView(x)) return new Uint8Array(x.buffer, x.byteOffset, x.byteLength);
    return new Uint8Array(x || 0);
  }
  const hex2 = (b) => (b < 16 ? '0' : '') + b.toString(16).toUpperCase();
  const uplus = (c) => 'U+' + c.toString(16).toUpperCase().padStart(4, '0');

  // Builds a string from code points in chunks (String.fromCodePoint has an argument limit).
  function Sink() {
    const chunks = [];
    let buf = [];
    return {
      push(c) { buf.push(c); if (buf.length >= 8192) { chunks.push(String.fromCodePoint.apply(null, buf)); buf = []; } },
      done() { if (buf.length) chunks.push(String.fromCodePoint.apply(null, buf)); return chunks.join(''); },
    };
  }

  // ---------- decoders ----------
  function decodeUtf8(u8, start, sink, err) {
    let i = start;
    const n = u8.length;
    while (i < n) {
      const b = u8[i];
      if (b < 0x80) { sink.push(b); i++; continue; }
      let need = 0;
      let cp = 0;
      let lo = 0x80;
      let hi = 0xbf;
      if (b >= 0xc2 && b <= 0xdf) { need = 1; cp = b & 0x1f; } else if (b >= 0xe0 && b <= 0xef) {
        need = 2; cp = b & 0x0f;
        if (b === 0xe0) lo = 0xa0;
        if (b === 0xed) hi = 0x9f; // no UTF-16 surrogates
      } else if (b >= 0xf0 && b <= 0xf4) {
        need = 3; cp = b & 0x07;
        if (b === 0xf0) lo = 0x90;
        if (b === 0xf4) hi = 0x8f; // <= U+10FFFF
      } else {
        err(i, 1, b >= 0x80 && b <= 0xbf ? 'unexpected continuation byte ' + hex2(b) : 'invalid UTF-8 lead byte ' + hex2(b));
        sink.push(0xfffd); i++; continue;
      }
      let j = i + 1;
      let ok = true;
      for (let k = 0; k < need; k++, j++) {
        const c = u8[j];
        if (j >= n) { ok = false; err(i, j - i, 'truncated UTF-8 sequence at the end of the input'); break; }
        if (c < lo || c > hi) { ok = false; err(i, j - i, 'invalid UTF-8 sequence ' + Array.from(u8.subarray(i, j + 1), hex2).join(' ')); break; }
        lo = 0x80; hi = 0xbf;
        cp = (cp << 6) | (c & 0x3f);
      }
      if (ok) { sink.push(cp); i = j; } else { sink.push(0xfffd); i = j; } // the offending byte is read again
    }
  }

  function decodeUtf16(u8, start, le, sink, err) {
    const n = u8.length;
    const end = n - ((n - start) % 2);
    const at = (i) => (le ? u8[i] | (u8[i + 1] << 8) : (u8[i] << 8) | u8[i + 1]);
    let i = start;
    while (i < end) {
      const u = at(i);
      if (u >= 0xd800 && u <= 0xdbff) {
        if (i + 2 < end) {
          const v = at(i + 2);
          if (v >= 0xdc00 && v <= 0xdfff) { sink.push(0x10000 + ((u - 0xd800) << 10) + (v - 0xdc00)); i += 4; continue; }
        }
        err(i, 2, 'unpaired high surrogate ' + uplus(u)); sink.push(0xfffd); i += 2; continue;
      }
      if (u >= 0xdc00 && u <= 0xdfff) { err(i, 2, 'unpaired low surrogate ' + uplus(u)); sink.push(0xfffd); i += 2; continue; }
      sink.push(u); i += 2;
    }
    if (end < n) { err(end, 1, 'odd number of bytes: 1 byte left over at the end'); sink.push(0xfffd); }
  }

  function decodeUtf32(u8, start, le, sink, err) {
    const n = u8.length;
    const end = n - ((n - start) % 4);
    for (let i = start; i < end; i += 4) {
      const c = le
        ? (u8[i] | (u8[i + 1] << 8) | (u8[i + 2] << 16) | (u8[i + 3] << 24)) >>> 0
        : ((u8[i] << 24) | (u8[i + 1] << 16) | (u8[i + 2] << 8) | u8[i + 3]) >>> 0;
      if (c > 0x10ffff) { err(i, 4, 'value 0x' + c.toString(16).toUpperCase() + ' is above U+10FFFF'); sink.push(0xfffd); } else if (c >= 0xd800 && c <= 0xdfff) { err(i, 4, 'surrogate code point ' + uplus(c)); sink.push(0xfffd); } else sink.push(c);
    }
    if (end < n) { err(end, n - end, (n - end) + ' byte' + (n - end === 1 ? '' : 's') + ' left over at the end (not a multiple of 4)'); sink.push(0xfffd); }
  }

  function decode(input, id, opts) {
    const o = opts || {};
    const u8 = asBytes(input);
    const enc = info(id);
    const errors = [];
    let errorCount = 0;
    const err = (offset, length, message) => {
      errorCount++;
      if (errors.length < MAX_ERRORS) errors.push({ offset, length, message });
    };
    const sink = Sink();
    let start = 0;
    let bom = false;
    if (enc.bom) {
      const b = BOMS[enc.id];
      if (u8.length >= b.length && b.every((x, i) => u8[i] === x)) {
        bom = true;
        if (o.stripBom !== false) start = b.length;
      }
    }
    if (enc.id === 'utf-8') decodeUtf8(u8, start, sink, err);
    else if (enc.id === 'utf-16le' || enc.id === 'utf-16be') decodeUtf16(u8, start, enc.id === 'utf-16le', sink, err);
    else if (enc.id === 'utf-32le' || enc.id === 'utf-32be') decodeUtf32(u8, start, enc.id === 'utf-32le', sink, err);
    else {
      const t = SINGLE[enc.id];
      for (let i = 0; i < u8.length; i++) {
        const c = t[u8[i]];
        if (c < 0) { err(i, 1, 'byte ' + hex2(u8[i]) + ' is not defined in ' + enc.label); sink.push(0xfffd); } else sink.push(c);
      }
    }
    return { text: sink.done(), bom, errors, errorCount };
  }

  // ---------- encoders ----------
  function EncodeError(message, positions, count) {
    const e = new Error(message);
    e.name = 'EncodeError';
    e.positions = positions || [];
    e.count = count || 0;
    return e;
  }
  // Calls fn(codePoint, index, line, column) for each code point; lone surrogates come as
  // their own value. line / column are 1-based, the column counts code points.
  function eachCodePoint(s, fn) {
    let line = 1;
    let col = 1;
    for (let i = 0; i < s.length; i++) {
      let c = s.charCodeAt(i);
      const idx = i;
      if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
        const d = s.charCodeAt(i + 1);
        if (d >= 0xdc00 && d <= 0xdfff) { c = 0x10000 + ((c - 0xd800) << 10) + (d - 0xdc00); i++; }
      }
      fn(c, idx, line, col);
      if (c === 0x0a || (c === 0x0d && s.charCodeAt(i + 1) !== 0x0a)) { line++; col = 1; } else col++;
    }
  }
  function charOf(c) { return c >= 0xd800 && c <= 0xdfff ? '' : String.fromCodePoint(c); }

  function Out(size) {
    let buf = new Uint8Array(Math.max(16, size));
    let n = 0;
    return {
      push(b) { if (n === buf.length) { const nb = new Uint8Array(buf.length * 2); nb.set(buf); buf = nb; } buf[n++] = b; },
      done() { return buf.slice(0, n); },
    };
  }

  function encode(text, id, opts) {
    const o = opts || {};
    const s = String(text == null ? '' : text);
    const enc = info(id);
    const mode = o.unrepresentable === 'error' ? 'error' : 'replace';
    const out = Out(s.length * (enc.unicode ? 2 : 1) + 4);
    if (o.bom && enc.bom) BOMS[enc.id].forEach((b) => out.push(b));
    const bad = [];
    let badCount = 0;
    const note = (c, index, line, column) => {
      badCount++;
      if (bad.length < MAX_POSITIONS) bad.push({ index, line, column, char: charOf(c), codePoint: c });
    };

    if (enc.unicode) {
      const lone = [];
      let loneCount = 0;
      eachCodePoint(s, (c, index, line, column) => {
        if (c >= 0xd800 && c <= 0xdfff) {
          loneCount++;
          if (lone.length < MAX_POSITIONS) lone.push({ index, line, column, char: '', codePoint: c });
          return;
        }
        if (loneCount) return;
        if (enc.id === 'utf-8') {
          if (c < 0x80) out.push(c);
          else if (c < 0x800) { out.push(0xc0 | (c >> 6)); out.push(0x80 | (c & 0x3f)); } else if (c < 0x10000) { out.push(0xe0 | (c >> 12)); out.push(0x80 | ((c >> 6) & 0x3f)); out.push(0x80 | (c & 0x3f)); } else { out.push(0xf0 | (c >> 18)); out.push(0x80 | ((c >> 12) & 0x3f)); out.push(0x80 | ((c >> 6) & 0x3f)); out.push(0x80 | (c & 0x3f)); }
        } else if (enc.id === 'utf-16le' || enc.id === 'utf-16be') {
          const units = c >= 0x10000 ? [0xd800 + ((c - 0x10000) >> 10), 0xdc00 + ((c - 0x10000) & 0x3ff)] : [c];
          for (const u of units) {
            if (enc.id === 'utf-16le') { out.push(u & 0xff); out.push(u >> 8); } else { out.push(u >> 8); out.push(u & 0xff); }
          }
        } else {
          const b = [(c >>> 24) & 0xff, (c >>> 16) & 0xff, (c >>> 8) & 0xff, c & 0xff];
          if (enc.id === 'utf-32le') b.reverse();
          b.forEach((x) => out.push(x));
        }
      });
      if (loneCount) {
        const p = lone[0];
        throw EncodeError(loneCount + ' lone surrogate' + (loneCount === 1 ? '' : 's') + ' (half of a UTF-16 pair) cannot be encoded in ' + enc.label +
          '; first: ' + uplus(p.codePoint) + ' at line ' + p.line + ', column ' + p.column, lone, loneCount);
      }
      return { bytes: out.done(), unrepresentable: [], unrepresentableCount: 0 };
    }

    const rev = reverseOf(enc.id);
    const q = rev.get(0x3f);
    eachCodePoint(s, (c, index, line, column) => {
      const b = rev.get(c);
      if (b !== undefined) { out.push(b); return; }
      note(c, index, line, column);
      if (mode === 'replace') out.push(q);
    });
    if (badCount && mode === 'error') {
      const first = bad.slice(0, 5).map(describePosition).join('; ');
      throw EncodeError(badCount + ' character' + (badCount === 1 ? '' : 's') + ' cannot be represented in ' + enc.label + ': ' + first + (badCount > 5 ? '; ...' : ''), bad, badCount);
    }
    return { bytes: out.done(), unrepresentable: bad, unrepresentableCount: badCount };
  }
  function describePosition(p) {
    const ch = p.char && p.codePoint >= 0x20 && p.codePoint !== 0x7f && !(p.codePoint >= 0x80 && p.codePoint < 0xa0) ? '"' + p.char + '" ' : '';
    return ch + uplus(p.codePoint) + ' at line ' + p.line + ', column ' + p.column;
  }

  // ---------- detection ----------
  function utf8Check(u8) {
    let firstError = -1;
    let multi = 0;
    decodeUtf8(u8, 0, { push(c) { if (c >= 0x80 && c !== 0xfffd) multi++; } }, (off) => { if (firstError < 0) firstError = off; });
    return { valid: firstError < 0, firstError, multi };
  }
  function detect(input) {
    const u8 = asBytes(input);
    const bom = bomOf(u8);
    if (bom) return { encoding: bom, bom: true, reason: info(bom).label + ' byte order mark (' + BOMS[bom].map(hex2).join(' ') + ') at the start' };
    if (!u8.length) return { encoding: 'utf-8', bom: false, reason: 'the input is empty' };
    const n = Math.min(u8.length, 65536);
    // UTF-32: every 4-byte unit has two zero high bytes (and is <= U+10FFFF)
    if (u8.length % 4 === 0 && u8.length >= 4) {
      let le = true;
      let be = true;
      for (let i = 0; i + 3 < n; i += 4) {
        if (u8[i + 3] !== 0 || u8[i + 2] > 0x10) le = false;
        if (u8[i] !== 0 || u8[i + 1] > 0x10) be = false;
        if (!le && !be) break;
      }
      if (le && !be) return { encoding: 'utf-32le', bom: false, reason: 'every 4-byte unit ends with zero bytes (UTF-32LE pattern), no BOM' };
      if (be && !le) return { encoding: 'utf-32be', bom: false, reason: 'every 4-byte unit starts with zero bytes (UTF-32BE pattern), no BOM' };
    }
    let even = 0;
    let odd = 0;
    for (let i = 0; i < n; i++) if (u8[i] === 0) { if (i % 2) odd++; else even++; }
    const pairs = Math.floor(n / 2);
    if (pairs >= 1 && u8.length % 2 === 0) {
      if (odd >= pairs * 0.3 && even <= pairs * 0.05) return { encoding: 'utf-16le', bom: false, reason: 'zero bytes at odd offsets (' + odd + ' of ' + pairs + ' pairs): UTF-16LE pattern, no BOM' };
      if (even >= pairs * 0.3 && odd <= pairs * 0.05) return { encoding: 'utf-16be', bom: false, reason: 'zero bytes at even offsets (' + even + ' of ' + pairs + ' pairs): UTF-16BE pattern, no BOM' };
    }
    const u = utf8Check(u8);
    if (u.valid) {
      return { encoding: 'utf-8', bom: false, reason: u.multi ? 'valid UTF-8 with ' + u.multi + ' non-ASCII character' + (u.multi === 1 ? '' : 's') + ', no BOM' : 'only ASCII bytes (valid UTF-8), no BOM' };
    }
    return { encoding: 'windows-1252', bom: false, reason: 'not valid UTF-8 (first invalid byte at offset 0x' + u.firstError.toString(16).toUpperCase() + ') and no UTF-16 / UTF-32 pattern' };
  }

  // ---------- line endings ----------
  function lineEndings(text, opts) {
    const s = String(text || '');
    const withNel = !!(opts && opts.nel);
    let crlf = 0;
    let lf = 0;
    let cr = 0;
    let nel = 0;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c === 0x0d) {
        if (s.charCodeAt(i + 1) === 0x0a) { crlf++; i++; } else cr++;
      } else if (c === 0x0a) lf++;
      else if (c === 0x85) nel++;
    }
    const counted = [['CRLF', crlf], ['LF', lf], ['CR', cr]].concat(withNel ? [['NEL', nel]] : []).filter((x) => x[1] > 0);
    const kind = counted.length === 0 ? 'none' : counted.length === 1 ? counted[0][0] : 'mixed';
    const last = s.charCodeAt(s.length - 1);
    const finalNewline = last === 0x0a || last === 0x0d || (withNel && last === 0x85);
    const breaks = crlf + lf + cr + (withNel ? nel : 0);
    return { crlf, lf, cr, nel, kind, finalNewline, lines: s.length === 0 ? 0 : breaks + (finalNewline ? 0 : 1) };
  }
  const EOL = { lf: '\n', crlf: '\r\n', cr: '\r' };
  function convertLineEndings(text, to, opts) {
    const s = String(text || '');
    if (!to || to === 'keep') return s;
    const eol = EOL[to];
    if (eol === undefined) throw new Error('Unknown line ending: ' + to);
    return s.replace(opts && opts.nel ? /\r\n|\r|\n|\u0085/g : /\r\n|\r|\n/g, eol);
  }

  // ---------- whole conversion ----------
  function convert(input, opts) {
    const o = opts || {};
    const u8 = asBytes(input);
    let detected = null;
    let from = o.from || 'auto';
    if (from === 'auto') { detected = detect(u8); from = detected.encoding; }
    const decoded = decode(u8, from);
    decoded.encoding = from;
    return convertText(decoded.text, Object.assign({}, o, { hadBom: decoded.bom }), { detected, decoded });
  }
  // Text (already decoded) -> bytes in o.to. o.hadBom: the source had a BOM (for bom 'keep').
  function convertText(text, opts, extra) {
    const o = opts || {};
    const to = info(o.to || 'utf-8');
    const eolIn = lineEndings(text, { nel: o.nel });
    const outText = convertLineEndings(text, o.eol || 'keep', { nel: o.nel });
    const bomMode = o.bom || 'keep';
    const bomOut = to.bom && (bomMode === 'add' || (bomMode === 'keep' && !!o.hadBom));
    const encoded = encode(outText, to.id, { bom: bomOut, unrepresentable: o.unrepresentable });
    const back = decode(encoded.bytes, to.id);
    return Object.assign({
      bytes: encoded.bytes, text: back.text, eolIn, eolOut: lineEndings(back.text, { nel: o.nel }), encoded, bomOut,
      detected: null, decoded: null,
    }, extra || {});
  }

  return {
    ENCODINGS, BOMS, info, decode, encode, detect, bomOf, lineEndings, convertLineEndings, convert, convertText,
    describePosition, tables: SINGLE,
  };
});
