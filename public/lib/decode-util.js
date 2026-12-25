/*
 * Shared helpers for the APDU / card data decoders.
 * Browser: window.DecodeUtil. Node: require('./decode-util.js').
 *
 * Field model used by every decoder (rendered by the UI as a tree):
 *   {
 *     name:      string            label, e.g. "CLA" or "Terminal Verification Results"
 *     tag?:      string            hex tag when the field is a TLV data element
 *     hex?:      string            raw bytes (uppercase hex, no spaces)
 *     value?:    string            human readable value
 *     note?:     string            extra explanation
 *     severity?: 'info'|'warn'|'error'
 *     bits?:     BitRow[]          bitmap breakdown
 *     children?: Field[]
 *   }
 *   BitRow: { byte: 1-based byte index, mask, pattern: e.g. "1.......", value, set: bool, text, rfu?: bool }
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.DecodeUtil = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // Remove trailing occurrences of one character in linear time (no /X+$/ regex).
  function trimTrailing(str, ch) {
    let end = str.length;
    while (end > 0 && str[end - 1] === ch) end--;
    return str.slice(0, end);
  }

  function hex(bytes) {
    let s = '';
    for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0').toUpperCase();
    return s;
  }

  function hexByte(b) {
    return b.toString(16).padStart(2, '0').toUpperCase();
  }

  function field(name, bytes, value, extra) {
    const f = { name: name };
    if (bytes !== undefined && bytes !== null) f.hex = typeof bytes === 'string' ? bytes : hex(bytes);
    if (value !== undefined && value !== null && value !== '') f.value = String(value);
    if (extra) Object.assign(f, extra);
    return f;
  }

  // Pattern string for a mask within one byte, e.g. mask 0x30 value 0x10 -> "..01...."
  function pattern(mask, value) {
    let s = '';
    for (let b = 7; b >= 0; b--) {
      const m = 1 << b;
      s += mask & m ? (value & m ? '1' : '0') : '.';
    }
    return s;
  }

  /*
   * Decode a bitmap.
   * spec: array indexed by byte (0-based) of entry arrays. Each entry:
   *   { mask: 0x80, text: 'SDA supported' }                       single bit
   *   { mask: 0xC0, text: 'Cryptogram type', values: {0x00:'AAC', 0x40:'TC'} }  multi-bit, value is (byte & mask)
   *   { mask: 0x0F, rfu: true }                                    reserved bits
   * Bytes with no spec are reported as RFU.
   */
  function bitmap(bytes, spec) {
    const rows = [];
    for (let i = 0; i < bytes.length; i++) {
      const b = bytes[i];
      const entries = spec[i] || [{ mask: 0xff, rfu: true }];
      for (const e of entries) {
        const v = b & e.mask;
        const multi = (e.mask & (e.mask - 1)) !== 0 && e.values;
        let text = e.text || (e.rfu ? 'RFU' : '');
        let set = v !== 0;
        if (multi) {
          const label = Object.prototype.hasOwnProperty.call(e.values, v) ? e.values[v] : 'RFU / unknown (' + hexByte(v) + ')';
          text = (e.text ? e.text + ': ' : '') + label;
          set = true;
        }
        const row = { byte: i + 1, mask: e.mask, value: v, pattern: pattern(e.mask, b), set: set, text: text };
        if (e.rfu) row.rfu = true;
        rows.push(row);
      }
    }
    return rows;
  }

  // Bitmap field: returns a Field with bits and a summary value listing the set bits.
  function bitmapField(name, bytes, spec, extra) {
    const bits = bitmap(bytes, spec);
    const setTexts = bits.filter(function (r) { return r.set && !r.rfu && r.mask && (r.mask & (r.mask - 1)) === 0; }).map(function (r) { return r.text; });
    const rfuSet = bits.some(function (r) { return r.rfu && r.value; });
    const f = field(name, bytes, setTexts.length ? setTexts.join('; ') : 'no bits set', extra);
    f.bits = bits;
    if (rfuSet) {
      f.severity = 'warn';
      f.note = (f.note ? f.note + ' ' : '') + 'RFU bits are set.';
    }
    return f;
  }

  // BCD digits (n format). Returns string of digits, nibbles > 9 shown as hex letters.
  function bcd(bytes) {
    let s = '';
    for (let i = 0; i < bytes.length; i++) s += hexByte(bytes[i]);
    return s;
  }

  // Compressed numeric (cn): digits left aligned, padded with F.
  function cn(bytes) {
    return trimTrailing(bcd(bytes), 'F');
  }

  function ascii(bytes) {
    let s = '';
    for (let i = 0; i < bytes.length; i++) {
      const c = bytes[i];
      s += c >= 0x20 && c < 0x7f ? String.fromCharCode(c) : '.';
    }
    return s;
  }

  function isPrintable(bytes) {
    for (let i = 0; i < bytes.length; i++) if (bytes[i] < 0x20 || bytes[i] > 0x7e) return false;
    return bytes.length > 0;
  }

  function uint(bytes) {
    let n = 0;
    for (let i = 0; i < bytes.length; i++) n = n * 256 + bytes[i];
    return n;
  }

  // YYMMDD in BCD -> "20YY-MM-DD"
  function bcdDate(bytes) {
    const d = bcd(bytes);
    if (d.length !== 6 || !/^\d{6}$/.test(d)) return d;
    const yy = parseInt(d.slice(0, 2), 10);
    const year = (yy < 50 ? 2000 : 1900) + yy;
    return year + '-' + d.slice(2, 4) + '-' + d.slice(4, 6);
  }

  // Look up a status word in a table whose keys may contain 'X' wildcards (e.g. '63CX', '61XX').
  function matchPattern(table, hexStr) {
    if (Object.prototype.hasOwnProperty.call(table, hexStr)) return table[hexStr];
    let best = null;
    let bestScore = -1;
    for (const k in table) {
      if (k.length !== hexStr.length || k.indexOf('X') === -1) continue;
      let ok = true;
      let score = 0;
      for (let i = 0; i < k.length; i++) {
        if (k[i] === 'X') continue;
        if (k[i] !== hexStr[i]) { ok = false; break; }
        score++;
      }
      if (ok && score > bestScore) { best = table[k]; bestScore = score; }
    }
    return best;
  }

  // Explicit positions (Field.offset / Field.length, absolute within the decoded root).
  // shiftPos moves every explicit position in a field tree by `delta` bytes, e.g. when a decoded
  // sub-structure is embedded at a known offset of a larger root; stripPos removes them so the UI
  // falls back to locating fields by their hex. Both modify the tree in place and return it.
  function walkPos(f, fn) {
    if (Array.isArray(f)) { f.forEach(function (x) { walkPos(x, fn); }); return; }
    if (!f || typeof f !== 'object') return;
    fn(f);
    if (f.children) walkPos(f.children, fn);
  }
  function shiftPos(field, delta) {
    walkPos(field, function (f) {
      if (typeof f.offset === 'number') f.offset += delta;
      if (typeof f.valueOffset === 'number') f.valueOffset += delta;
    });
    return field;
  }
  function stripPos(field) {
    walkPos(field, function (f) { delete f.offset; delete f.length; delete f.valueOffset; delete f.valueLength; });
    return field;
  }

  return { trimTrailing, hex, hexByte, field, pattern, bitmap, bitmapField, bcd, cn, ascii, isPrintable, uint, bcdDate, matchPattern, shiftPos, stripPos };
});
