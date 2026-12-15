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
    let s = String(str).replace(/\s/g, '').replace(/=+$/, '');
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
    if (urlSafe) out = out.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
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
  function formatJson(str, indent) {
    return JSON.stringify(JSON.parse(str), null, indent === undefined ? 2 : indent);
  }

  function minifyJson(str) {
    return JSON.stringify(JSON.parse(str));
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
    if (/^[A-Za-z0-9+/\-_]+={0,2}$/.test(b64) && b64.replace(/=+$/, '').length % 4 !== 1) return 'base64';
    return 'text';
  }

  function toBytes(str, format) {
    if (!format || format === 'auto') format = detectFormat(str);
    switch (format) {
      case 'hex': return hexToBytes(str);
      case 'binary': return binaryToBytes(str);
      case 'base64': return base64ToBytes(str);
      case 'json': return textToBytes(minifyJson(str));
      case 'text': return textToBytes(str);
      default: throw new Error('Unknown format: ' + format);
    }
  }

  // ---------- BER-TLV ----------
  function readTag(bytes, pos) {
    const start = pos;
    if (pos >= bytes.length) throw new Error('Unexpected end of data reading tag at offset ' + pos);
    const first = bytes[pos++];
    if ((first & 0x1f) === 0x1f) {
      let b;
      do {
        if (pos >= bytes.length) throw new Error('Unexpected end of data in multi-byte tag at offset ' + start);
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

  function readLength(bytes, pos) {
    if (pos >= bytes.length) throw new Error('Unexpected end of data reading length at offset ' + pos);
    const first = bytes[pos++];
    if (first < 0x80) return { length: first, next: pos };
    if (first === 0x80) return { length: -1, next: pos }; // indefinite
    const n = first & 0x7f;
    if (n > 4) throw new Error('Length field too long (' + n + ' bytes) at offset ' + (pos - 1));
    if (pos + n > bytes.length) throw new Error('Unexpected end of data in length at offset ' + (pos - 1));
    let len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + bytes[pos++];
    return { length: len, next: pos };
  }

  // Decode a sequence of BER-TLV objects. Returns an array of nodes:
  // { offset, tag, tagClass, constructed, length, value (hex), children? }
  function decodeTlv(bytes, opts) {
    opts = opts || {};
    const res = parseTlvSeq(bytes, 0, bytes.length, false, opts, 0);
    return res.nodes;
  }

  function parseTlvSeq(bytes, pos, end, untilEoc, opts, depth) {
    if (depth > 64) throw new Error('TLV nesting too deep');
    const nodes = [];
    while (pos < end) {
      // Skip 0x00 / 0xFF padding between objects (common in EMV)
      if (!untilEoc && opts.skipPadding !== false && (bytes[pos] === 0x00 || bytes[pos] === 0xff)) {
        pos++;
        continue;
      }
      if (untilEoc && bytes[pos] === 0x00 && bytes[pos + 1] === 0x00) {
        return { nodes, next: pos + 2 };
      }
      const offset = pos;
      const t = readTag(bytes, pos);
      const l = readLength(bytes, t.next);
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
          node.children = parseTlvSeq(bytes, valueStart, valueEnd, false, opts, depth + 1).nodes;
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

  // Encode TLV from a JSON-friendly structure:
  //   [{ "tag": "6F", "children": [ { "tag": "84", "value": "A0000000031010" } ] }]
  // A node may use "value" (hex) or "text" (UTF-8) for primitive content,
  // or "children" for constructed content.
  function encodeTlv(nodes) {
    if (!Array.isArray(nodes)) nodes = [nodes];
    const out = [];
    for (const node of nodes) {
      if (!node || typeof node.tag !== 'string') throw new Error('Each TLV node needs a "tag" hex string');
      const tag = hexToBytes(node.tag);
      if (tag.length === 0) throw new Error('Empty tag');
      let value;
      if (Array.isArray(node.children)) value = encodeTlv(node.children);
      else if (typeof node.text === 'string') value = textToBytes(node.text);
      else if (typeof node.value === 'string') value = hexToBytes(node.value);
      else value = new Uint8Array(0);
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
    cleanHex, hexToBytes, bytesToHex,
    binaryToBytes, bytesToBinary,
    base64ToBytes, bytesToBase64,
    textToBytes, bytesToText, isValidUtf8,
    formatJson, minifyJson,
    detectFormat, toBytes,
    decodeTlv, encodeTlv, encodeLength, tlvToEncodable,
  };
});
