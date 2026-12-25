/*
 * Web Decoder codec library.
 * Pure functions for converting between hex, binary, base64, text and bytes,
 * plus BER-TLV decode/encode and JSON helpers.
 * Works in the browser (window.Codec) and in Node (module.exports).
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.Codec = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // Remove every trailing occurrence of a single character in linear time.
  function trimTrailing(str, ch) {
    let end = str.length;
    while (end > 0 && str[end - 1] === ch) end--;
    return end === str.length ? str : str.slice(0, end);
  }

  // ---------- Hex ----------
  function cleanHex(str) {
    // Accept "0x" prefixes, spaces, colons, commas, dashes and newlines.
    return String(str)
      .replace(/0x/gi, '')
      .replace(/[\s:,\-]/g, '');
  }

  function hexToBytes(str) {
    const hex = cleanHex(str);
    if (hex.length % 2 !== 0) throw new Error('Hex string has an odd number of digits');
    if (!/^[0-9a-fA-F]*$/.test(hex)) throw new Error('Hex string contains non-hex characters');
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }

  function bytesToHex(bytes, sep) {
    sep = sep || '';
    let parts = new Array(bytes.length);
    for (let i = 0; i < bytes.length; i++) parts[i] = bytes[i].toString(16).padStart(2, '0').toUpperCase();
    return parts.join(sep);
  }

  // ---------- Binary ----------
  function binaryToBytes(str) {
    const bin = String(str).replace(/0b/gi, '').replace(/[\s,_]/g, '');
    if (!/^[01]*$/.test(bin)) throw new Error('Binary string may contain only 0 and 1');
    if (bin.length % 8 !== 0) throw new Error('Binary length must be a multiple of 8 bits');
    const out = new Uint8Array(bin.length / 8);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(bin.substr(i * 8, 8), 2);
    return out;
  }

  function bytesToBinary(bytes, sep) {
    sep = sep === undefined ? ' ' : sep;
    let parts = new Array(bytes.length);
    for (let i = 0; i < bytes.length; i++) parts[i] = bytes[i].toString(2).padStart(8, '0');
    return parts.join(sep);
  }

  // ---------- Base64 ----------
  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const B64_LOOKUP = (function () {
    const t = {};
    for (let i = 0; i < B64.length; i++) t[B64[i]] = i;
    t['-'] = 62; // base64url
    t['_'] = 63;
    return t;
  })();

  function base64ToBytes(str) {
    // Strip padding with a loop: a /=+$/ regex is quadratic on input like 'A====...=!'
    let s = trimTrailing(String(str).replace(/\s/g, ''), '=');
    if (!/^[A-Za-z0-9+/\-_]*$/.test(s)) throw new Error('Invalid Base64 characters');
    if (s.length % 4 === 1) throw new Error('Invalid Base64 length');
    const out = new Uint8Array(Math.floor((s.length * 3) / 4));
    let o = 0;
    for (let i = 0; i < s.length; i += 4) {
      const a = B64_LOOKUP[s[i]];
      const b = B64_LOOKUP[s[i + 1]];
      const c = i + 2 < s.length ? B64_LOOKUP[s[i + 2]] : 0;
      const d = i + 3 < s.length ? B64_LOOKUP[s[i + 3]] : 0;
      const n = (a << 18) | (b << 12) | (c << 6) | d;
      out[o++] = (n >> 16) & 0xff;
      if (i + 2 < s.length) out[o++] = (n >> 8) & 0xff;
      if (i + 3 < s.length) out[o++] = n & 0xff;
    }
    return out.subarray(0, o);
  }

  function bytesToBase64(bytes, urlSafe) {
    let out = '';
    for (let i = 0; i < bytes.length; i += 3) {
      const a = bytes[i];
      const b = i + 1 < bytes.length ? bytes[i + 1] : 0;
      const c = i + 2 < bytes.length ? bytes[i + 2] : 0;
      const n = (a << 16) | (b << 8) | c;
      out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63];
      out += i + 1 < bytes.length ? B64[(n >> 6) & 63] : '=';
      out += i + 2 < bytes.length ? B64[n & 63] : '=';
    }
    if (urlSafe) out = trimTrailing(out.replace(/\+/g, '-').replace(/\//g, '_'), '=');
    return out;
  }

  // ---------- Text ----------
  function textToBytes(str) {
    return new TextEncoder().encode(String(str));
  }

  function bytesToText(bytes) {
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  }

  function isValidUtf8(bytes) {
    try {
      new TextDecoder('utf-8', { fatal: true }).decode(bytes);
      return true;
    } catch (e) {
      return false;
    }
  }

  // ---------- JSON ----------
  // A strict RFC 8259 tokenizer/validator. Formatting and minifying work from
  // the token stream, so number and string tokens are kept exactly as written
  // (no precision loss for big numbers, "1.0" stays "1.0", escapes untouched).
  // The scanner uses an explicit stack, so deep nesting cannot overflow.
  const J_VALUE = 0, J_VALUE_OR_CLOSE = 1, J_KEY = 2, J_KEY_OR_CLOSE = 3, J_COLON = 4, J_COMMA_OR_CLOSE = 5, J_END = 6;
  const JSON_NUMBER_RE = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
  const JSON_IDENT_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/;

  function jsonLineCol(str, offset) {
    let line = 1, lineStart = 0;
    for (let i = 0; i < offset && i < str.length; i++) {
      if (str.charCodeAt(i) === 10) { line++; lineStart = i + 1; }
    }
    return { line, column: offset - lineStart + 1 };
  }

  function jsonError(str, offset, msg) {
    const lc = jsonLineCol(str, offset);
    const e = new SyntaxError(msg + ' at line ' + lc.line + ', column ' + lc.column);
    e.line = lc.line;
    e.column = lc.column;
    e.offset = offset;
    e.reason = msg;
    return e;
  }

  function describeChar(str, i) {
    if (i >= str.length) return 'end of input';
    const cp = str.codePointAt(i);
    if (cp < 0x20 || cp === 0x7f) return 'character U+' + cp.toString(16).toUpperCase().padStart(4, '0');
    return 'character ' + JSON.stringify(String.fromCodePoint(cp));
  }

  function jsonPathSeg(key) {
    return JSON_IDENT_RE.test(key) ? '.' + key : '[' + JSON.stringify(key) + ']';
  }

  // Canonical form of a decimal number literal: "<digits>e<exp>" with no
  // leading/trailing zeros, or "0". Used to test for precision loss.
  function canonicalNumber(text) {
    const m = /^(-?)([0-9]*)(?:\.([0-9]*))?(?:[eE]([+-]?[0-9]+))?$/.exec(text);
    if (!m) return null;
    let digits = m[2] + (m[3] || '');
    let exp = (m[4] ? parseInt(m[4], 10) : 0) - (m[3] || '').length;
    digits = digits.replace(/^0+/, '');
    if (!digits) return '0';
    const trail = digits.length - trimTrailing(digits, '0').length;
    if (trail) { digits = digits.slice(0, digits.length - trail); exp += trail; }
    return m[1] + digits + 'e' + exp;
  }

  function numberLosesPrecision(text) {
    if (!/[.eE]/.test(text)) {
      const big = BigInt(text);
      return big > BigInt(Number.MAX_SAFE_INTEGER) || big < -BigInt(Number.MAX_SAFE_INTEGER);
    }
    const num = Number(text);
    if (!isFinite(num)) return true;
    return canonicalNumber(text) !== canonicalNumber(String(num));
  }

  // Scan the whole input. Returns { tokens, duplicateKeys, bigNumbers } or throws
  // a SyntaxError with .line/.column/.offset. Token: { t, s } where t is one of
  // '{' '}' '[' ']' ':' ',' 'key' 'str' 'num' 'lit' and s is the exact source text.
  function scanJson(str, analyze, partial) {
    str = String(str);
    const n = str.length;
    const tokens = [];
    const stack = [];
    const duplicateKeys = [];
    const bigNumbers = [];
    if (partial) { partial.duplicateKeys = duplicateKeys; partial.bigNumbers = bigNumbers; }
    let expect = J_VALUE;
    let i = 0;

    function top() { return stack[stack.length - 1]; }
    function valuePath() {
      const f = top();
      if (!f) return '$';
      return f.type === '{' ? f.path + jsonPathSeg(f.key) : f.path + '[' + f.index + ']';
    }
    function afterValue() { expect = stack.length ? J_COMMA_OR_CLOSE : J_END; }
    function readString() {
      const start = i;
      i++;
      for (;;) {
        if (i >= n) throw jsonError(str, start, 'Unterminated string');
        const c = str.charCodeAt(i);
        if (c === 0x22) { i++; break; }
        if (c < 0x20) throw jsonError(str, i, 'Unescaped control ' + describeChar(str, i) + ' in string');
        if (c === 0x5c) {
          const e = str[i + 1];
          if (e === 'u') {
            if (!/^[0-9a-fA-F]{4}$/.test(str.substr(i + 2, 4))) throw jsonError(str, i, 'Invalid \\u escape (expected 4 hex digits)');
            i += 6;
          } else if (e !== undefined && '"\\/bfnrt'.indexOf(e) >= 0) {
            i += 2;
          } else {
            throw jsonError(str, i, 'Invalid escape sequence ' + (e === undefined ? '\\' : JSON.stringify('\\' + e)));
          }
          continue;
        }
        i++;
      }
      return str.slice(start, i);
    }
    function readNumber() {
      const start = i;
      JSON_NUMBER_RE.lastIndex = i;
      const m = JSON_NUMBER_RE.exec(str);
      if (!m) {
        if (str[i] === '-') throw jsonError(str, i + 1, 'Expected digit after "-", found ' + describeChar(str, i + 1));
        throw jsonError(str, i, 'Unexpected ' + describeChar(str, i));
      }
      i += m[0].length;
      const next = str[i];
      if (next !== undefined && /[0-9]/.test(next) && /^-?0$/.test(m[0])) throw jsonError(str, start, 'Leading zeros are not allowed in numbers');
      if (next === '.') throw jsonError(str, i + 1, 'Expected digit after decimal point');
      if (next === 'e' || next === 'E') throw jsonError(str, i + 1, 'Expected digit in exponent');
      if (next !== undefined && /[A-Za-z0-9_+\-]/.test(next)) throw jsonError(str, i, 'Unexpected ' + describeChar(str, i) + ' after number');
      return m[0];
    }
    function fail(prefix) {
      const c = str[i];
      if (c === '/' && (str[i + 1] === '/' || str[i + 1] === '*')) throw jsonError(str, i, 'Comments are not allowed in JSON');
      if (c === "'") throw jsonError(str, i, 'Single-quoted strings are not allowed; use double quotes');
      throw jsonError(str, i, (prefix ? prefix + ', found ' : 'Unexpected ') + describeChar(str, i));
    }

    for (;;) {
      while (i < n) {
        const w = str.charCodeAt(i);
        if (w === 0x20 || w === 0x0a || w === 0x0d || w === 0x09) i++;
        else break;
      }
      if (i >= n) {
        if (expect === J_END) break;
        throw jsonError(str, i, tokens.length ? 'Unexpected end of input' : 'Empty input is not valid JSON');
      }
      const c = str[i];
      if (expect === J_END) throw jsonError(str, i, 'Unexpected ' + describeChar(str, i) + ' after the end of the JSON value');
      if (expect === J_COLON) {
        if (c !== ':') fail('Expected ":" after object key');
        tokens.push({ t: ':', s: ':' }); i++;
        expect = J_VALUE;
        continue;
      }
      if (expect === J_COMMA_OR_CLOSE) {
        const f = top();
        const close = f.type === '{' ? '}' : ']';
        if (c === ',') {
          tokens.push({ t: ',', s: ',' }); i++;
          if (f.type === '{') expect = J_KEY;
          else { f.index++; expect = J_VALUE; }
          continue;
        }
        if (c === close) {
          tokens.push({ t: close, s: close }); i++;
          stack.pop();
          afterValue();
          continue;
        }
        fail('Expected "," or "' + close + '"');
      }
      if (expect === J_KEY || expect === J_KEY_OR_CLOSE) {
        if (c === '}') {
          if (expect === J_KEY) throw jsonError(str, i, 'Trailing comma is not allowed before "}"');
          tokens.push({ t: '}', s: '}' }); i++;
          stack.pop();
          afterValue();
          continue;
        }
        if (c !== '"') fail(expect === J_KEY ? 'Expected a double-quoted property name' : 'Expected a double-quoted property name or "}"');
        const keyStart = i;
        const raw = readString();
        tokens.push({ t: 'key', s: raw });
        const f = top();
        if (analyze) {
          const key = JSON.parse(raw);
          f.key = key;
          if (f.keys.has(key)) {
            const lc = jsonLineCol(str, keyStart);
            duplicateKeys.push({ path: f.path + jsonPathSeg(key), key, line: lc.line, column: lc.column });
          } else {
            f.keys.add(key);
          }
        }
        expect = J_COLON;
        continue;
      }
      // expect is J_VALUE or J_VALUE_OR_CLOSE
      if (c === ']') {
        if (expect === J_VALUE_OR_CLOSE) {
          tokens.push({ t: ']', s: ']' }); i++;
          stack.pop();
          afterValue();
          continue;
        }
        if (stack.length && top().type === '[' && tokens[tokens.length - 1].t === ',') {
          throw jsonError(str, i, 'Trailing comma is not allowed before "]"');
        }
        fail('Expected a value');
      }
      if (c === '{' || c === '[') {
        const path = analyze ? valuePath() : '';
        tokens.push({ t: c, s: c }); i++;
        stack.push({ type: c, index: 0, path, key: null, keys: analyze && c === '{' ? new Set() : null });
        expect = c === '{' ? J_KEY_OR_CLOSE : J_VALUE_OR_CLOSE;
        continue;
      }
      if (c === '"') {
        tokens.push({ t: 'str', s: readString() });
        afterValue();
        continue;
      }
      if (c === '-' || (c >= '0' && c <= '9')) {
        const text = readNumber();
        tokens.push({ t: 'num', s: text });
        if (analyze && numberLosesPrecision(text)) bigNumbers.push({ path: valuePath(), text });
        afterValue();
        continue;
      }
      let lit = null;
      if (str.startsWith('true', i)) lit = 'true';
      else if (str.startsWith('false', i)) lit = 'false';
      else if (str.startsWith('null', i)) lit = 'null';
      if (lit && !/[A-Za-z0-9_$]/.test(str[i + lit.length] || '')) {
        tokens.push({ t: 'lit', s: lit }); i += lit.length;
        afterValue();
        continue;
      }
      fail(stack.length ? 'Expected a value' : null);
    }
    return { tokens, duplicateKeys, bigNumbers };
  }

  function indentUnit(indent) {
    if (indent === undefined || indent === null) return '  ';
    if (typeof indent === 'number') return isFinite(indent) && indent > 0 ? ' '.repeat(Math.min(10, Math.floor(indent))) : '';
    if (typeof indent === 'string') {
      if (/^\d+$/.test(indent)) return ' '.repeat(Math.min(10, parseInt(indent, 10)));
      if (indent === '\\t' || indent.toLowerCase() === 'tab') return '\t';
      return indent.slice(0, 10);
    }
    throw new Error('Indent must be a number of spaces or a string such as "\\t"');
  }

  function printJsonTokens(tokens, unit) {
    const out = [];
    const pretty = unit.length > 0;
    const pads = [''];
    let level = 0;
    function newline() {
      while (pads.length <= level) pads.push(pads[pads.length - 1] + unit);
      out.push('\n' + pads[level]);
    }
    for (let k = 0; k < tokens.length; k++) {
      const tok = tokens[k];
      switch (tok.t) {
        case '{':
        case '[': {
          const next = tokens[k + 1];
          if (next && (next.t === '}' || next.t === ']')) { out.push(tok.t === '{' ? '{}' : '[]'); k++; break; }
          out.push(tok.t);
          level++;
          if (pretty) newline();
          break;
        }
        case '}':
        case ']':
          level--;
          if (pretty) newline();
          out.push(tok.t);
          break;
        case ',':
          out.push(',');
          if (pretty) newline();
          break;
        case ':':
          out.push(pretty ? ': ' : ':');
          break;
        default:
          out.push(tok.s);
      }
    }
    return out.join('');
  }

  // Throws a SyntaxError (with .line/.column) when str is not valid JSON.
  function validateJson(str) {
    scanJson(str, false);
    return true;
  }

  function formatJson(str, indent) {
    return printJsonTokens(scanJson(str, false).tokens, indentUnit(indent === undefined ? 2 : indent));
  }

  function minifyJson(str) {
    return printJsonTokens(scanJson(str, false).tokens, '');
  }

  // { valid, error?: { message, line, column }, duplicateKeys: [{ path, key, line, column }],
  //   bigNumbers: [{ path, text }] }
  function analyzeJson(str) {
    const partial = {};
    try {
      const r = scanJson(str, true, partial);
      return { valid: true, duplicateKeys: r.duplicateKeys, bigNumbers: r.bigNumbers };
    } catch (e) {
      if (e.line === undefined) throw e;
      return {
        valid: false,
        error: { message: e.message, line: e.line, column: e.column },
        duplicateKeys: partial.duplicateKeys || [],
        bigNumbers: partial.bigNumbers || [],
      };
    }
  }

  // ---------- Format detection ----------
  function detectFormat(str) {
    const s = String(str).trim();
    if (!s) return 'text';
    if ((s[0] === '{' || s[0] === '[') ) {
      try { JSON.parse(s); return 'json'; } catch (e) { /* fall through */ }
    }
    const bin = s.replace(/0b/gi, '').replace(/[\s,_]/g, '');
    if (/^[01]+$/.test(bin) && bin.length % 8 === 0 && bin.length >= 8) return 'binary';
    const hex = cleanHex(s);
    if (/^[0-9a-fA-F]+$/.test(hex) && hex.length % 2 === 0) return 'hex';
    const b64 = s.replace(/\s/g, '');
    if (/^[A-Za-z0-9+/\-_]+={0,2}$/.test(b64) && trimTrailing(b64, '=').length % 4 !== 1) return 'base64';
    return 'text';
  }

  function toBytes(str, format) {
    if (!format || format === 'auto') format = detectFormat(str);
    switch (format) {
      case 'hex': return hexToBytes(str);
      case 'binary': return binaryToBytes(str);
      case 'base64': return base64ToBytes(str);
      case 'json': validateJson(str); return textToBytes(str);
      case 'text': return textToBytes(str);
      default: throw new Error('Unknown format: ' + format);
    }
  }

  // ---------- BER-TLV ----------
  function readTag(bytes, pos, end) {
    if (end === undefined) end = bytes.length;
    const start = pos;
    if (pos >= end) throw new Error('Unexpected end of data reading tag at offset ' + pos);
    const first = bytes[pos++];
    if ((first & 0x1f) === 0x1f) {
      let b;
      do {
        if (pos >= end) throw new Error('Unexpected end of data in multi-byte tag at offset ' + start);
        b = bytes[pos++];
      } while (b & 0x80);
    }
    const tagBytes = bytes.subarray(start, pos);
    return {
      tag: bytesToHex(tagBytes),
      tagClass: ['universal', 'application', 'context', 'private'][first >> 6],
      constructed: (first & 0x20) !== 0,
      next: pos,
    };
  }

  function readLength(bytes, pos, end) {
    if (end === undefined) end = bytes.length;
    if (pos >= end) throw new Error('Unexpected end of data reading length at offset ' + pos);
    const first = bytes[pos++];
    if (first < 0x80) return { length: first, next: pos };
    if (first === 0x80) return { length: -1, next: pos }; // indefinite
    const n = first & 0x7f;
    if (n > 4) throw new Error('Length field too long (' + n + ' bytes) at offset ' + (pos - 1));
    if (pos + n > end) throw new Error('Unexpected end of data in length at offset ' + (pos - 1));
    let len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + bytes[pos++];
    return { length: len, next: pos };
  }

  // Padding modes for opts.skipPadding:
  //   true / '00' / undefined (default): skip 0x00 bytes between objects (EMV Book 3 Annex B)
  //   'FF' / 'both': also skip 0xFF filler, but only where it cannot start a valid TLV
  //   false / 'none': no padding is skipped
  function paddingMode(opt) {
    if (opt === undefined || opt === null || opt === true) return 1;
    if (opt === false) return 0;
    const s = String(opt).toLowerCase();
    if (s === '00' || s === 'true') return 1;
    if (s === 'none' || s === 'false' || s === '') return 0;
    if (s === 'ff' || s === 'both' || s === '00ff' || s === 'ff00') return 2;
    throw new Error('Unknown skipPadding value: ' + opt + " (use true/'00', 'FF'/'both' or false/'none')");
  }

  // Could a TLV object start at pos and fit inside [pos, end)?
  function canStartTlv(bytes, pos, end) {
    try {
      const t = readTag(bytes, pos, end);
      const l = readLength(bytes, t.next, end);
      if (l.length === -1) return t.constructed;
      return l.next + l.length <= end;
    } catch (e) {
      return false;
    }
  }

  function allBytesAre(bytes, pos, end, v) {
    for (let i = pos; i < end; i++) if (bytes[i] !== v) return false;
    return true;
  }

  // Decode a sequence of BER-TLV objects. Returns an array of nodes:
  // { offset, tag, tagClass, constructed, length, value (hex), children?, parseError? }
  // A constructed tag whose value is not valid TLV keeps its raw value and gets a
  // parseError string instead of children (set opts.strict to throw instead).
  function decodeTlv(bytes, opts) {
    opts = Object.assign({}, opts || {});
    opts._pad = paddingMode(opts.skipPadding);
    const res = parseTlvSeq(bytes, 0, bytes.length, false, opts, 0);
    return res.nodes;
  }

  function parseTlvSeq(bytes, pos, end, untilEoc, opts, depth) {
    if (depth > 64) throw new Error('TLV nesting too deep');
    const pad = opts._pad === undefined ? paddingMode(opts.skipPadding) : opts._pad;
    const nodes = [];
    while (pos < end) {
      if (!untilEoc && pad > 0) {
        if (bytes[pos] === 0x00) { pos++; continue; }
        if (pad === 2 && bytes[pos] === 0xff &&
            (allBytesAre(bytes, pos, end, 0xff) || !canStartTlv(bytes, pos, end))) {
          pos++;
          continue;
        }
      }
      if (untilEoc && bytes[pos] === 0x00 && bytes[pos + 1] === 0x00) {
        return { nodes, next: pos + 2 };
      }
      const offset = pos;
      const t = readTag(bytes, pos, end);
      const l = readLength(bytes, t.next, end);
      const node = {
        offset,
        tag: t.tag,
        tagClass: t.tagClass,
        constructed: t.constructed,
        length: l.length,
      };
      let valueStart = l.next;
      let valueEnd;
      if (l.length === -1) {
        if (!t.constructed) throw new Error('Indefinite length on primitive tag ' + t.tag + ' at offset ' + offset);
        const inner = parseTlvSeq(bytes, valueStart, end, true, opts, depth + 1);
        node.children = inner.nodes;
        valueEnd = inner.next - 2;
        node.length = valueEnd - valueStart;
        node.indefinite = true;
        pos = inner.next;
      } else {
        valueEnd = valueStart + l.length;
        if (valueEnd > end) {
          throw new Error('Tag ' + t.tag + ' at offset ' + offset + ' declares length ' + l.length +
            ' but only ' + (end - valueStart) + ' bytes remain');
        }
        if (t.constructed) {
          try {
            node.children = parseTlvSeq(bytes, valueStart, valueEnd, false, opts, depth + 1).nodes;
          } catch (e) {
            if (opts.strict) throw e;
            node.parseError = 'Value of constructed tag ' + t.tag + ' is not valid BER-TLV: ' + e.message;
          }
        }
        pos = valueEnd;
      }
      node.value = bytesToHex(bytes.subarray(valueStart, valueEnd));
      nodes.push(node);
    }
    if (untilEoc) throw new Error('Missing end-of-contents (00 00) for indefinite length');
    return { nodes, next: pos };
  }

  function encodeLength(len) {
    if (len < 0x80) return [len];
    const out = [];
    while (len > 0) {
      out.unshift(len & 0xff);
      len = Math.floor(len / 256);
    }
    if (out.length > 4) throw new Error('Value too long to encode');
    return [0x80 | out.length].concat(out);
  }

  // Check that tag bytes form exactly one well-formed BER tag.
  function validateTagBytes(tag, label) {
    const first = tag[0];
    if ((first & 0x1f) === 0x1f) {
      if (tag.length < 2) {
        throw new Error('Tag ' + label + ': low 5 bits of the first byte are 11111, so at least one more tag byte must follow');
      }
      for (let i = 1; i < tag.length - 1; i++) {
        if (!(tag[i] & 0x80)) {
          throw new Error('Tag ' + label + ': byte ' + (i + 1) + ' (' + bytesToHex([tag[i]]) +
            ') has b8=0, which ends the tag, but more tag bytes follow');
        }
      }
      if (tag[tag.length - 1] & 0x80) {
        throw new Error('Tag ' + label + ': last byte (' + bytesToHex([tag[tag.length - 1]]) +
          ') has b8=1, which means another tag byte must follow');
      }
    } else if (tag.length !== 1) {
      throw new Error('Tag ' + label + ': first byte ' + bytesToHex([first]) +
        ' is a single-byte tag (low 5 bits are not 11111) but ' + tag.length + ' bytes were given');
    }
  }

  // Encode TLV from a JSON-friendly structure:
  //   [{ "tag": "6F", "children": [ { "tag": "84", "value": "A0000000031010" } ] }]
  // A node may use "value" (hex) or "text" (UTF-8) for primitive content,
  // or "children" for constructed content. Constructed tags may also carry a raw "value".
  function encodeTlv(nodes) {
    if (!Array.isArray(nodes)) nodes = [nodes];
    const out = [];
    for (const node of nodes) {
      if (!node || typeof node.tag !== 'string') throw new Error('Each TLV node needs a "tag" hex string');
      let tag;
      try { tag = hexToBytes(node.tag); } catch (e) { throw new Error('Tag "' + node.tag + '": ' + e.message); }
      if (tag.length === 0) throw new Error('Empty tag');
      const label = bytesToHex(tag);
      validateTagBytes(tag, label);
      const constructed = (tag[0] & 0x20) !== 0;
      let value;
      if (node.children !== undefined && node.children !== null) {
        if (!constructed) {
          throw new Error('Tag ' + label + ' is primitive (b6 of the first byte is 0) and cannot have "children"; use "value" or "text"');
        }
        if (!Array.isArray(node.children)) throw new Error('Tag ' + label + ': "children" must be an array');
        value = encodeTlv(node.children);
      } else if (typeof node.text === 'string') value = textToBytes(node.text);
      else if (typeof node.value === 'string') {
        try { value = hexToBytes(node.value); } catch (e) { throw new Error('Tag ' + label + ' value: ' + e.message); }
      } else value = new Uint8Array(0);
      for (const b of tag) out.push(b);
      for (const b of encodeLength(value.length)) out.push(b);
      for (const b of value) out.push(b);
    }
    return Uint8Array.from(out);
  }

  // Turn decoded nodes into the minimal structure accepted by encodeTlv.
  function tlvToEncodable(nodes) {
    return nodes.map(function (n) {
      return n.children ? { tag: n.tag, children: tlvToEncodable(n.children) } : { tag: n.tag, value: n.value };
    });
  }

  return {
    cleanHex, hexToBytes, bytesToHex, trimTrailing,
    binaryToBytes, bytesToBinary,
    base64ToBytes, bytesToBase64,
    textToBytes, bytesToText, isValidUtf8,
    formatJson, minifyJson, analyzeJson, validateJson,
    detectFormat, toBytes,
    decodeTlv, encodeTlv, encodeLength, tlvToEncodable,
  };
});
