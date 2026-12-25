/*
 * ISO 8583 financial transaction message decoder (domain module 'iso8583').
 * Browser: pushes onto self.DecoderModules (load after dec-emv.js, before dec-core.js).
 * Node: require('./dec-8583.js').
 *
 * Layout decoded: [length header] [TPDU] MTI primary-bitmap [secondary] data elements...
 *   length header  none | 2-byte binary (big endian) | 4 ASCII digits     (auto-detected or forced)
 *   TPDU           5 bytes starting 60 (ID, destination, originator)     (auto-detected or forced)
 *   MTI            4 BCD digits in 2 bytes, or 4 ASCII digits
 *   bitmaps        8 binary bytes or 16 hex ASCII characters each; tertiary bitmap (DE 65) for version 1993
 *   data elements  ISO 8583:1987 formats, "binary" (numeric as packed BCD, LL/LLL as BCD) or "ASCII" encoding
 * Every field carries absolute offset/length. Malformed data gives severity 'error' fields, never a throw.
 * See docs/DECODER-CONTRACT.md for the Field model.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory(require('./codec.js'), require('./decode-util.js'), require('./dec-emv.js'));
  } else {
    const mods = (root.DecoderModules = root.DecoderModules || []);
    let emv = null;
    for (let i = 0; i < mods.length; i++) if (mods[i] && mods[i].id === 'emv') emv = mods[i];
    mods.push(factory(root.Codec, root.DecodeUtil, emv));
  }
})(typeof self !== 'undefined' ? self : this, function (Codec, U, EMV) {
  'use strict';

  const SRC = 'ISO 8583:1987';
  function has(o, k) { return o != null && Object.prototype.hasOwnProperty.call(o, k); }
  function err(note, extra) { return Object.assign({ severity: 'error', note: note }, extra || {}); }
  function sub(b, a, e) { return b.subarray(a, e); }
  function isDigit(c) { return c >= 0x30 && c <= 0x39; }
  function isHexChar(c) { return (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66); }
  function allHexChars(b, a, e) { if (e > b.length || e <= a) return false; for (let i = a; i < e; i++) if (!isHexChar(b[i])) return false; return true; }
  function allDigits(b, a, e) { if (e > b.length || e <= a) return false; for (let i = a; i < e; i++) if (!isDigit(b[i])) return false; return true; }
  function asciiStr(b) { let s = ''; for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); return s; }
  function hexCharsToBytes(b) {
    const out = new Uint8Array(b.length >> 1);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(String.fromCharCode(b[2 * i], b[2 * i + 1]), 16);
    return out;
  }
  // digit string (0-9, D) -> packed bytes, padded with F on the right
  function packDigits(s) {
    const t = s.length % 2 ? s + 'F' : s;
    const out = new Uint8Array(t.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(t.substr(2 * i, 2), 16) || 0;
    return out;
  }

  // EMV module pieces reused here (tables, Track 2, POS entry mode, response code, currency).
  const ET = (EMV && EMV.tags) || {};
  const EH = (EMV && EMV.helpers) || {};
  function emvDecode(tag, bytes) {
    try { return ET[tag] && ET[tag].decode ? ET[tag].decode(bytes, {}) || {} : {}; } catch (e) { return {}; }
  }

  // Data element names: taken from the EMV module's ISO 8583 bitmap decoder (single list in the code base).
  const NAMES = (function () {
    const n = [];
    try {
      const all = new Uint8Array(16).fill(0xFF);
      const f = EH.decIso8583Bitmap ? EH.decIso8583Bitmap(all) : null;
      (f && f.children || []).forEach(function (c) { const de = parseInt(String(c.name).slice(3), 10); if (de) n[de] = c.value; });
    } catch (e) { /* fall back below */ }
    n[55] = 'ICC system related data (EMV)';
    for (let i = 1; i <= 192; i++) if (!n[i]) n[i] = i > 128 ? 'Data element ' + i + ' (tertiary bitmap)' : 'Data element ' + i;
    return n;
  })();

  // ISO 8583:1987 formats: [type, max length, length digits (0 fixed, 2 LLVAR, 3 LLLVAR)]
  // types: n numeric, z track 2 (digits + separator), xn 'C'/'D' + numeric, an, ans, ns, b binary (length in bytes)
  const FIELDS = {
    2: ['n', 19, 2], 3: ['n', 6], 4: ['n', 12], 5: ['n', 12], 6: ['n', 12], 7: ['n', 10], 8: ['n', 8], 9: ['n', 8], 10: ['n', 8],
    11: ['n', 6], 12: ['n', 6], 13: ['n', 4], 14: ['n', 4], 15: ['n', 4], 16: ['n', 4], 17: ['n', 4], 18: ['n', 4], 19: ['n', 3],
    20: ['n', 3], 21: ['n', 3], 22: ['n', 3], 23: ['n', 3], 24: ['n', 3], 25: ['n', 2], 26: ['n', 2], 27: ['n', 1],
    28: ['xn', 8], 29: ['xn', 8], 30: ['xn', 8], 31: ['xn', 8], 32: ['n', 11, 2], 33: ['n', 11, 2], 34: ['ns', 28, 2],
    35: ['z', 37, 2], 36: ['n', 104, 3], 37: ['an', 12], 38: ['an', 6], 39: ['an', 2], 40: ['an', 3], 41: ['ans', 8],
    42: ['ans', 15], 43: ['ans', 40], 44: ['an', 25, 2], 45: ['an', 76, 2], 46: ['an', 999, 3], 47: ['an', 999, 3],
    48: ['an', 999, 3], 49: ['n', 3], 50: ['n', 3], 51: ['n', 3], 52: ['b', 8], 53: ['n', 16], 54: ['an', 120, 3],
    55: ['b', 999, 3], 64: ['b', 8], 65: ['b', 1], 66: ['n', 1], 67: ['n', 2], 68: ['n', 3], 69: ['n', 3], 70: ['n', 3],
    71: ['n', 4], 72: ['n', 4], 73: ['n', 6], 90: ['n', 42], 91: ['an', 1], 92: ['an', 2], 93: ['an', 5], 94: ['an', 7],
    95: ['an', 42], 96: ['b', 8], 97: ['xn', 16], 98: ['ans', 25], 99: ['n', 11, 2], 100: ['n', 11, 2], 101: ['ans', 17, 2],
    102: ['ans', 28, 2], 103: ['ans', 28, 2], 104: ['ans', 100, 3], 128: ['b', 8],
  };
  for (let i = 56; i <= 63; i++) FIELDS[i] = ['ans', 999, 3];
  for (let i = 74; i <= 81; i++) FIELDS[i] = ['n', 10];
  for (let i = 82; i <= 85; i++) FIELDS[i] = ['n', 12];
  for (let i = 86; i <= 89; i++) FIELDS[i] = ['n', 16];
  for (let i = 105; i <= 127; i++) FIELDS[i] = ['ans', 999, 3];

  function formatText(def) {
    const t = def[0] === 'xn' ? 'x+n' : def[0];
    if (def[0] === 'b') return 'b ' + (def[2] ? '..' + def[1] + ' bytes ' + (def[2] === 2 ? 'LLVAR' : 'LLLVAR') : def[1] * 8 + ' bits');
    return t + (def[2] ? ' ..' + def[1] + ' ' + (def[2] === 2 ? 'LLVAR' : 'LLLVAR') : ' ' + def[1]);
  }

  // ---------------------------------------------------------------- layout parser

  function bcdNum(b, a, n) { // n bytes of BCD -> number, or -1 if a nibble > 9
    let v = 0;
    for (let i = a; i < a + n; i++) {
      const hi = b[i] >> 4; const lo = b[i] & 15;
      if (hi > 9 || lo > 9) return -1;
      v = v * 100 + hi * 10 + lo;
    }
    return v;
  }

  function mtiValid(d) {
    return /^[0129]\d{3}$/.test(d) && d[1] !== '0' && +d[2] <= 9 && +d[3] <= 5;
  }
  function bcdMtiAt(b, p) { return p + 2 <= b.length ? U.bcd(sub(b, p, p + 2)) : ''; }

  // opts: { lengthHeader: 'auto'|'none'|'binary2'|'ascii4', tpdu: 'auto'|true|false, encoding: 'auto'|'binary'|'ascii' }
  // 'auto' choices are resolved by parsing each candidate layout and keeping the one that fits best
  // (valid MTI, no error, ends exactly at the end of the data); at most 6 linear passes.
  function parse(bytes, opts) {
    opts = opts || {};
    const n = bytes.length;
    let lhs = [opts.lengthHeader || 'auto'];
    if (lhs[0] === 'auto') {
      lhs = [];
      if (n > 4 && allDigits(bytes, 0, 4) && parseInt(asciiStr(sub(bytes, 0, 4)), 10) === n - 4) lhs.push('ascii4');
      if (n > 2 && ((bytes[0] << 8) | bytes[1]) === n - 2) lhs.push('binary2');
      lhs.push('none');
    }
    let best = null;
    let bestScore = -1;
    for (const lh of lhs) {
      const pos = lh === 'ascii4' ? 4 : lh === 'binary2' ? 2 : 0;
      let tps = [opts.tpdu === undefined ? 'auto' : opts.tpdu];
      if (tps[0] === 'auto') tps = bytes[pos] === 0x60 ? [true, false] : [false];
      for (const tp of tps) {
        const L = parseLayout(bytes, lh, !!tp, opts.encoding || 'auto');
        const score = !L.mti || !L.mti.valid ? 0 : L.error ? 1 : L.end === n ? 3 : 2;
        if (score > bestScore) { best = L; bestScore = score; }
        if (score === 3) return best;
      }
    }
    return best;
  }

  function parseLayout(bytes, lh, tp, enc) {
    const n = bytes.length;
    const L = { n: n, issues: [], elements: [], bitmaps: [] };
    let pos = 0;

    // length header
    if (lh === 'ascii4' || lh === 'binary2') {
      const len = lh === 'ascii4' ? 4 : 2;
      if (n < len) { L.error = { offset: 0, msg: 'Too short for a length header' }; return L; }
      const v = lh === 'ascii4' ? (allDigits(bytes, 0, 4) ? parseInt(asciiStr(sub(bytes, 0, 4)), 10) : -1) : (bytes[0] << 8) | bytes[1];
      L.header = { kind: lh, offset: 0, length: len, value: v, ok: v === n - len };
      pos = len;
    }

    // TPDU
    if (tp) {
      if (pos + 5 > n) { L.error = { offset: pos, msg: 'Too short for a 5-byte TPDU' }; return L; }
      L.tpdu = { offset: pos, length: 5 };
      pos += 5;
    }

    // MTI
    const asciiMti = allDigits(bytes, pos, pos + 4);
    const mtiAscii = enc === 'ascii' || (enc === 'auto' && asciiMti);
    if (enc === 'auto') enc = asciiMti ? 'ascii' : 'binary';
    L.encoding = enc;
    const mlen = mtiAscii ? 4 : 2;
    if (pos + mlen > n) { L.error = { offset: pos, msg: 'Message too short for the MTI' }; return L; }
    const mdig = mtiAscii ? U.ascii(sub(bytes, pos, pos + 4)) : U.bcd(sub(bytes, pos, pos + 2));
    L.mti = { offset: pos, length: mlen, digits: mdig, ascii: mtiAscii, valid: mtiValid(mdig) };
    pos += mlen;
    const v1993 = mdig[0] === '1';

    // primary bitmap
    function readBitmap(index, at) {
      const hexForm = enc === 'ascii' && allHexChars(bytes, at, at + 16);
      const len = hexForm ? 16 : 8;
      if (at + len > n) return { error: 'Bitmap ' + (index + 1) + ' runs past the end of the message (needs ' + len + ' bytes, ' + (n - at) + ' left)' };
      const raw = sub(bytes, at, at + len);
      return { index: index, offset: at, length: len, hexForm: hexForm, bits: hexForm ? hexCharsToBytes(raw) : raw };
    }
    const pb = readBitmap(0, pos);
    if (pb.error) { L.error = { offset: pos, msg: pb.error }; return L; }
    L.bitmaps.push(pb);
    pos += pb.length;
    const bm = new Uint8Array(24);
    bm.set(pb.bits, 0);
    let maxDe = 64;
    if (bm[0] & 0x80) maxDe = 128;

    for (let de = 1; de <= maxDe; de++) {
      if (!(bm[(de - 1) >> 3] & (0x80 >> ((de - 1) & 7)))) continue;
      const start = pos;
      if (de === 1 || (de === 65 && v1993)) {
        const b2 = readBitmap(de === 1 ? 1 : 2, pos);
        if (b2.error) { L.error = { offset: pos, de: de, msg: 'DE ' + de + ': ' + b2.error }; return L; }
        bm.set(b2.bits, de === 1 ? 8 : 16);
        if (de === 65) maxDe = 192;
        L.bitmaps.push(b2);
        L.elements.push({ de: de, offset: start, length: b2.length, bitmap: b2 });
        pos += b2.length;
        continue;
      }
      if (de > 128) { L.error = { offset: pos, de: de, msg: 'DE ' + de + ' (tertiary bitmap) has no known format; cannot locate the following data' }; return L; }
      const def = FIELDS[de];
      const el = { de: de, offset: start, def: def, prefixLen: 0 };
      let count = def[1];
      if (def[2]) {
        const pl = enc === 'ascii' ? def[2] : (def[2] === 2 ? 1 : 2);
        if (pos + pl > n) { L.error = { offset: pos, de: de, msg: 'DE ' + de + ': length indicator runs past the end of the message' }; return L; }
        count = enc === 'ascii' ? (allDigits(bytes, pos, pos + pl) ? parseInt(asciiStr(sub(bytes, pos, pos + pl)), 10) : -1) : bcdNum(bytes, pos, pl);
        if (count < 0) { L.error = { offset: pos, de: de, length: pl, msg: 'DE ' + de + ': length indicator ' + U.hex(sub(bytes, pos, pos + pl)) + ' is not ' + (enc === 'ascii' ? 'ASCII digits' : 'BCD') }; return L; }
        el.prefixLen = pl;
        pos += pl;
        if (count > def[1]) el.tooLong = true;
      }
      el.count = count;
      let dl;
      const numeric = def[0] === 'n' || def[0] === 'z';
      if (enc === 'binary') {
        if (numeric) dl = (count + 1) >> 1;
        else if (def[0] === 'xn') dl = 1 + ((count + 1) >> 1);
        else dl = count;
      } else if (def[0] === 'xn') dl = 1 + count;
      else if (def[0] === 'b' && !def[2]) {
        el.hexForm = allHexChars(bytes, pos, pos + 2 * count);
        dl = el.hexForm ? 2 * count : count;
      } else dl = count;
      el.dataOffset = pos;
      el.dataLength = dl;
      if (pos + dl > n) {
        el.length = n - start;
        el.truncated = true;
        L.elements.push(el);
        L.error = { offset: start, de: de, msg: 'DE ' + de + ': ' + (el.prefixLen ? 'length indicator claims ' + count + (numeric ? ' digits' : ' bytes') + ' (' + dl + ' bytes), ' : 'needs ' + dl + ' bytes, ') + 'only ' + (n - pos) + ' left' };
        return L;
      }
      pos += dl;
      el.length = pos - start;
      L.elements.push(el);
    }
    L.end = pos;
    return L;
  }

  // ---------------------------------------------------------------- value helpers

  // Numeric digits of an element (n, z, xn digits part). Returns { digits, sign, padNote, nibble0 }.
  function numericValue(bytes, el, enc) {
    const d = sub(bytes, el.dataOffset, el.dataOffset + el.dataLength);
    let sign = null;
    let body = d;
    if (el.def[0] === 'xn') { sign = String.fromCharCode(d[0]); body = sub(d, 1); }
    if (enc === 'ascii') return { digits: asciiStr(body), sign: sign, nibble0: 0 };
    const nib = U.hex(body);
    const count = el.count;
    if (nib.length === count) return { digits: nib, sign: sign, nibble0: 0 };
    // odd count: one pad nibble
    const fixed = !el.def[2];
    if (!fixed && nib[nib.length - 1] === 'F') return { digits: nib.slice(0, count), sign: sign, nibble0: 0, padNote: 'odd length, right padded with F' };
    const pad = nib[0];
    return { digits: nib.slice(1), sign: sign, nibble0: 1, padNote: fixed && pad === '0' ? null : 'odd length, left padded with ' + pad, badPad: pad !== '0' && fixed };
  }

  // Raw value bytes (for b: decoded from hex ASCII when needed)
  function binaryValue(bytes, el) {
    const d = sub(bytes, el.dataOffset, el.dataOffset + el.dataLength);
    if (el.hexForm) return hexCharsToBytes(d);
    return d;
  }

  // Child field for digits [i, i+len) of a numeric element, with its byte position.
  function digitSpan(el, nv, enc, i, len, name, value, extra) {
    const skip = el.def[0] === 'xn' ? 1 : 0;
    let a; let e;
    if (enc === 'ascii') { a = el.dataOffset + skip + i; e = a + len; }
    else { a = el.dataOffset + skip + ((i + nv.nibble0) >> 1); e = el.dataOffset + skip + ((i + nv.nibble0 + len + 1) >> 1); }
    return U.field(name, srcBytes ? U.hex(sub(srcBytes, a, e)) : null, value, Object.assign({ offset: a, length: e - a }, extra || {}));
  }
  let srcBytes = null; // the message being decoded (set by decodeMessage; decoding is synchronous)

  function textSpan(el, i, len, name, value, extra) {
    const a = el.dataOffset + i;
    const e = Math.min(a + len, el.dataOffset + el.dataLength);
    return U.field(name, U.hex(sub(srcBytes, a, e)), value, Object.assign({ offset: a, length: e - a }, extra || {}));
  }

  function currencyInfo(code) {
    const C = EH.CURRENCIES || {};
    if (/^\d{3}$/.test(code)) return has(C, code) ? { num: code, alpha: C[code][0], exp: C[code][2], text: EH.currencyText(code) } : { num: code, text: code + ' (unknown ISO 4217 code)' };
    const up = String(code).toUpperCase();
    for (const k in C) if (C[k][0] === up) return { num: k, alpha: up, exp: C[k][2], text: up + ' (' + k + ', ' + C[k][1] + ')' };
    return { text: code + ' (unknown currency)' };
  }

  function amountText(digits, exp, cur) {
    if (!/^\d+$/.test(digits)) return digits;
    let s = digits.replace(/^0+/, '') || '0';
    if (exp > 0) {
      s = s.padStart(exp + 1, '0');
      s = s.slice(0, -exp) + '.' + s.slice(-exp);
    }
    return s + (cur && cur.alpha ? ' ' + cur.alpha : '');
  }

  function mmdd(s) { return s.slice(0, 2) + '-' + s.slice(2, 4); }
  function hms(s) { return s.slice(0, 2) + ':' + s.slice(2, 4) + ':' + s.slice(4, 6); }
  function checkMonthDay(m, d) { return +m >= 1 && +m <= 12 && +d >= 1 && +d <= 31; }
  function checkTime(h, m, s) { return +h <= 23 && +m <= 59 && +s <= 59; }

  const ACCOUNT_TYPES = { '00': 'Default / unspecified', '10': 'Savings', '20': 'Checking (current)', '30': 'Credit', '40': 'Universal', '50': 'Investment' };
  const PIN_CAP = { '0': 'Unspecified', '1': 'PIN entry capability', '2': 'No PIN entry capability', '6': 'PIN pad inoperative (network specific)', '8': 'PIN pad down / inoperative (network specific)', '9': 'Reserved' };
  const POS_COND = {
    '00': 'Normal presentment', '01': 'Customer not present', '02': 'Unattended terminal able to retain card', '03': 'Merchant suspicious',
    '04': 'Electronic cash register interface', '05': 'Customer present, card not present', '06': 'Preauthorized request', '07': 'Telephone device request',
    '08': 'Mail / telephone order', '10': 'Customer identity verified', '11': 'Suspected fraud', '12': 'Security reasons',
    '13': 'Representment of item', '14': 'Public utility terminal', '15': 'Customer terminal (home terminal)', '16': 'Administrative terminal',
    '17': 'Returned item (chargeback)', '18': 'No check in envelope (ATM deposit)', '19': 'Deposit out of balance', '20': 'Payment out of balance',
    '21': 'Manual reversal', '22': 'Terminal error / counted', '23': 'Terminal error / not counted', '51': 'Request for account number verification (network specific)',
    '59': 'E-commerce request (network specific)',
  };
  const MCC = {
    '4111': 'Local / suburban commuter transport', '4121': 'Taxicabs and limousines', '4814': 'Telecommunication services',
    '5045': 'Computers and peripherals', '5311': 'Department stores', '5411': 'Grocery stores, supermarkets', '5541': 'Service stations',
    '5542': 'Automated fuel dispensers', '5812': 'Eating places, restaurants', '5814': 'Fast food restaurants', '5999': 'Miscellaneous retail',
    '6010': 'Financial institutions, manual cash disbursements', '6011': 'Financial institutions, automated cash disbursements (ATM)',
    '6012': 'Financial institutions, merchandise and services', '7011': 'Lodging, hotels, motels', '7399': 'Business services',
  };
  const NMIC = { '001': 'Sign-on', '002': 'Sign-off', '101': 'Key change', '161': 'Key change (acquirer)', '162': 'Key change (issuer)', '201': 'Cutover', '301': 'Echo test' };
  const MTI_VERSION = { '0': 'ISO 8583:1987', '1': 'ISO 8583:1993', '2': 'ISO 8583:2003', '8': 'National use', '9': 'Private use' };
  const MTI_CLASS = { '1': 'Authorization', '2': 'Financial', '3': 'File actions', '4': 'Reversal / chargeback', '5': 'Reconciliation', '6': 'Administrative', '7': 'Fee collection', '8': 'Network management', '9': 'Reserved by ISO' };
  const MTI_FUNC = { '0': 'Request', '1': 'Request response', '2': 'Advice', '3': 'Advice response', '4': 'Notification', '5': 'Notification acknowledgement', '6': 'Instruction (2003)', '7': 'Instruction acknowledgement (2003)', '8': 'Reserved', '9': 'Reserved' };
  const MTI_ORIGIN = { '0': 'Acquirer', '1': 'Acquirer repeat', '2': 'Issuer', '3': 'Issuer repeat', '4': 'Other', '5': 'Other repeat' };

  // ---------------------------------------------------------------- element interpretation

  // Returns Partial<Field> (value, note, severity, children) for an element.
  function interpret(el, enc, ctx, state) {
    const de = el.de;
    const t = el.def[0];
    const out = {};
    const children = [];
    if (t === 'b') {
      const v = binaryValue(srcBytes, el);
      out.value = U.hex(v) + (el.hexForm ? ' (hex encoded in ASCII)' : '');
      if (de === 55) {
        let tlv = [];
        let data = v;
        if (enc === 'ascii' && !el.hexForm && v.length && v.length % 2 === 0 && allHexChars(v, 0, v.length)) { data = hexCharsToBytes(v); out.note = 'ICC data hex encoded in ASCII'; }
        try {
          tlv = ctx && typeof ctx.describeTlv === 'function' ? ctx.describeTlv(data)
            : Codec.decodeTlv(data).map(function (nd) { return U.field(nd.tag, nd.value, null, { tag: nd.tag }); });
        } catch (e) { tlv = [U.field('ICC data', data, null, err('TLV decode failed: ' + (e.message || e)))]; }
        if (data !== v) U.stripPos(tlv);
        out.value = (tlv.length || 0) + ' EMV data object' + (tlv.length === 1 ? '' : 's');
        out.note = (out.note ? out.note + '; ' : '') + 'ICC system related data, BER-TLV (EMV Book 3 / ISO 8583:1993 DE 55)';
        tlv.forEach(function (f) { children.push(f); });
      } else if (de === 52) {
        out.note = 'PIN block, normally enciphered under the PIN encryption key (ISO 9564); shown as hex only';
      } else if (de === 64 || de === 128) {
        out.note = 'Message authentication code over the message (algorithm and key per network agreement)';
      } else if (de === 96) {
        out.note = 'Message security code';
      }
      if (children.length) out.children = children;
      return out;
    }
    if (t === 'an' || t === 'ans' || t === 'ns') {
      const raw = sub(srcBytes, el.dataOffset, el.dataOffset + el.dataLength);
      const s = U.ascii(raw);
      out.value = U.isPrintable(raw) || !raw.length ? s : U.hex(raw) + ' (not printable: "' + s + '")';
      if (de === 39) {
        const r = emvDecode('8A', raw);
        if (r.value) out.value = r.value;
        out.note = 'Response code (meaning of most codes is network specific)';
        if (r.value && r.value.indexOf(':') < 0 && raw.length === 2) out.note += '; not a common value';
      } else if (de === 43 && raw.length >= 38) {
        children.push(textSpan(el, 0, 25, 'Name', s.slice(0, 25).trim()));
        children.push(textSpan(el, 25, 13, 'City', s.slice(25, 38).trim()));
        children.push(textSpan(el, 38, 2, 'Country / region', s.slice(38, 40).trim()));
        out.note = 'Layout 25 + 13 + 2 is the common Visa layout; other networks split the 40 characters differently';
      } else if (de === 45) {
        const r = emvDecode('56', raw);
        if (r.children) children.push.apply(children, U.stripPos(r.children));
        if (r.note) out.note = r.note;
        if (r.severity) out.severity = r.severity;
      } else if (de === 37) out.note = 'Retrieval reference number';
      else if (de === 38) out.note = 'Authorization (approval) code assigned by the issuer';
      else if (de === 41) out.note = 'Terminal ID';
      else if (de === 42) out.note = 'Merchant ID';
      if (children.length) out.children = children;
      return out;
    }
    // numeric
    const nv = numericValue(srcBytes, el, enc);
    const d = nv.digits;
    out.value = (nv.sign ? nv.sign + ' ' : '') + d;
    const notes = [];
    if (nv.padNote) notes.push(nv.padNote);
    const isCur = de === 49 || de === 50 || de === 51;
    if (t === 'n' && !/^\d*$/.test(d) && !(isCur && enc === 'ascii' && /^[A-Za-z]{3}$/.test(d))) {
      out.severity = 'warn';
      notes.push('Numeric field contains non-decimal digits');
    }
    if (nv.badPad) { out.severity = 'warn'; notes.push('pad nibble should be 0'); }
    const ok = /^\d+$/.test(d);
    const span = function (i, len, name, value, extra) { return digitSpan(el, nv, enc, i, len, name, value, extra); };

    if (de === 2 || de === 34) {
      const r = emvDecode('5A', packDigits(d));
      if (r.note) notes.push(r.note);
      if (r.severity && !out.severity) out.severity = r.severity;
      if (d.length >= 6 && ok) children.push(span(0, Math.min(8, d.length - 1), 'Issuer identification number (BIN)', d.slice(0, Math.min(8, d.length - 1))));
    } else if (de === 3 && d.length === 6 && ok) {
      const tt = emvDecode('9C', packDigits(d.slice(0, 2)));
      children.push(span(0, 2, 'Transaction type', tt.value || d.slice(0, 2)));
      children.push(span(2, 2, 'From account type', d.slice(2, 4) + ': ' + (ACCOUNT_TYPES[d.slice(2, 4)] || 'network specific')));
      children.push(span(4, 2, 'To account type', d.slice(4, 6) + ': ' + (ACCOUNT_TYPES[d.slice(4, 6)] || 'network specific')));
      out.value = d + ' (' + String(tt.value || '').replace(/^\d\d: /, '') + ')';
    } else if (de === 4 || de === 5 || de === 6 || de === 8 || (de >= 82 && de <= 89) || de === 95 || de === 97 || (de >= 28 && de <= 31)) {
      state.amounts.push({ de: de, field: out, digits: d, sign: nv.sign });
      out.value = (nv.sign ? (nv.sign === 'C' ? 'Credit ' : nv.sign === 'D' ? 'Debit ' : nv.sign + ' ') : '') + amountText(d, 2);
      notes.push('minor units; 2 decimals assumed');
      if (nv.sign && nv.sign !== 'C' && nv.sign !== 'D') { out.severity = 'warn'; notes.push('x must be C (credit) or D (debit)'); }
    } else if (de === 7 && d.length === 10 && ok) {
      out.value = mmdd(d) + ' ' + hms(d.slice(4)) + ' UTC';
      notes.push('MMDDhhmmss, GMT');
      if (!checkMonthDay(d.slice(0, 2), d.slice(2, 4)) || !checkTime(d.slice(4, 6), d.slice(6, 8), d.slice(8, 10))) { out.severity = 'warn'; notes.push('invalid date/time'); }
    } else if ((de === 9 || de === 10) && d.length === 8 && ok) {
      const dp = +d[0];
      const r = d.slice(1).replace(/^0+(?=\d)/, '');
      const rr = dp > 0 ? (r.padStart(dp + 1, '0').slice(0, -dp) + '.' + r.padStart(dp + 1, '0').slice(-dp)) : r;
      out.value = rr;
      notes.push('first digit = number of decimal places (' + dp + ')');
    } else if (de === 12 && d.length === 6 && ok) {
      out.value = hms(d);
      if (!checkTime(d.slice(0, 2), d.slice(2, 4), d.slice(4, 6))) { out.severity = 'warn'; notes.push('invalid time'); }
    } else if ((de === 13 || de === 15 || de === 16 || de === 17) && d.length === 4 && ok) {
      out.value = mmdd(d) + ' (MM-DD)';
      if (!checkMonthDay(d.slice(0, 2), d.slice(2, 4))) { out.severity = 'warn'; notes.push('invalid month/day'); }
    } else if (de === 14 && d.length === 4 && ok) {
      out.value = '20' + d.slice(0, 2) + '-' + d.slice(2, 4) + ' (YYMM)';
      if (+d.slice(2, 4) < 1 || +d.slice(2, 4) > 12) { out.severity = 'warn'; notes.push('invalid month'); }
    } else if (de === 18 && d.length === 4) {
      out.value = d + (MCC[d] ? ': ' + MCC[d] : '');
      notes.push('Merchant category code (ISO 18245)');
    } else if ((de === 19 || de === 20 || de === 21 || de === 68 || de === 69) && EH.countryText) {
      out.value = EH.countryText(d);
    } else if (isCur) {
      const ci = currencyInfo(d);
      out.value = ci.text;
      state.currency[de] = ci;
    } else if (de === 22 && d.length === 3) {
      const r = emvDecode('9F39', packDigits(d.slice(0, 2)));
      children.push(span(0, 2, 'PAN entry mode', r.value || d.slice(0, 2)));
      children.push(span(2, 1, 'PIN entry capability', d[2] + ': ' + (PIN_CAP[d[2]] || 'network specific')));
      out.value = d + ' (' + String(r.value || '').replace(/^\d\d: ?/, '') + ')';
    } else if (de === 23) {
      notes.push('Card sequence number (EMV 5F34)');
    } else if (de === 25 && d.length === 2) {
      out.value = d + (POS_COND[d] ? ': ' + POS_COND[d] : ': network specific');
    } else if (de === 35) {
      const s = d.replace(/=/g, 'D').toUpperCase();
      const r = emvDecode('57', packDigits(s));
      if (r.value) out.value = r.value;
      if (r.children) children.push.apply(children, U.stripPos(r.children));
      if (r.severity) out.severity = r.severity;
      if (r.note) notes.push(r.note);
      notes.push('raw: ' + d);
    } else if (de === 70 && d.length === 3) {
      out.value = d + (NMIC[d] ? ': ' + NMIC[d] : ': network specific');
    } else if (de === 90 && d.length === 42 && ok) {
      children.push(span(0, 4, 'Original MTI', d.slice(0, 4)));
      children.push(span(4, 6, 'Original STAN', d.slice(4, 10)));
      children.push(span(10, 10, 'Original transmission date and time', mmdd(d.slice(10, 14)) + ' ' + hms(d.slice(14, 20))));
      children.push(span(20, 11, 'Original acquiring institution ID', d.slice(20, 31)));
      children.push(span(31, 11, 'Original forwarding institution ID', d.slice(31, 42)));
    } else if (de === 11) {
      notes.push('System trace audit number');
    }
    if (el.def[0] === 'n' && de === 54) { /* not reached: DE 54 is an */ }
    if (notes.length) out.note = notes.join('; ');
    if (children.length) out.children = children;
    return out;
  }

  // DE 54 additional amounts (an..120): blocks of 20 characters
  function additionalAmounts(el, state) {
    const raw = sub(srcBytes, el.dataOffset, el.dataOffset + el.dataLength);
    const s = U.ascii(raw);
    const ch = [];
    for (let i = 0; i + 20 <= s.length && ch.length < 6; i += 20) {
      const b = s.slice(i, i + 20);
      const ci = currencyInfo(b.slice(4, 7));
      const amt = (b[7] === 'D' ? '-' : '') + amountText(b.slice(8), ci.exp == null ? 2 : ci.exp, ci);
      ch.push(textSpan(el, i, 20, 'Amount ' + (ch.length + 1), amt, { note: 'account type ' + b.slice(0, 2) + ', amount type ' + b.slice(2, 4) + ', currency ' + ci.text + ', ' + (b[7] === 'C' ? 'credit' : b[7] === 'D' ? 'debit' : 'sign ' + b[7]) }));
    }
    if (s.length % 20) ch.push(U.field('Remainder', null, s.slice(s.length - (s.length % 20)), { severity: 'warn', note: 'not a multiple of 20 characters' }));
    void state;
    return ch;
  }

  // ---------------------------------------------------------------- message decode

  function bitmapSpec(index) {
    const spec = [];
    for (let i = 0; i < 8; i++) {
      const row = [];
      for (let b = 0; b < 8; b++) {
        const de = index * 64 + i * 8 + b + 1;
        row.push({ mask: 0x80 >> b, text: 'DE ' + de + ': ' + NAMES[de] });
      }
      spec.push(row);
    }
    return spec;
  }

  function bitmapFieldOf(bmp, name) {
    const f = U.bitmapField(name, bmp.bits, bitmapSpec(bmp.index), { offset: bmp.offset, length: bmp.length });
    f.hex = U.hex(sub(srcBytes, bmp.offset, bmp.offset + bmp.length));
    const present = [];
    for (let i = 0; i < 64; i++) if (bmp.bits[i >> 3] & (0x80 >> (i & 7))) present.push(bmp.index * 64 + i + 1);
    f.value = present.length ? 'DE ' + present.join(', ') : 'no data elements';
    const bn = [bmp.hexForm ? 'Hex encoded in ASCII (16 characters)' : '', f.note || ''].filter(Boolean).join('. ');
    if (bn) f.note = bn; else delete f.note;
    f.bits.forEach(function (r) { r.offset = bmp.offset + (bmp.hexForm ? 2 : 1) * (r.byte - 1); });
    return f;
  }

  function mtiField(m, bytes) {
    const d = m.digits;
    const f = U.field('MTI', sub(bytes, m.offset, m.offset + m.length), null, { offset: m.offset, length: m.length, source: SRC });
    const name = (MTI_CLASS[d[1]] || 'Unknown class') + ' ' + String(MTI_FUNC[d[2]] || 'unknown function').toLowerCase();
    f.value = d + ': ' + name + (d[3] !== '0' && MTI_ORIGIN[d[3]] ? ' (' + MTI_ORIGIN[d[3]].toLowerCase() + ')' : '');
    const pos = function (i) { return m.ascii ? { offset: m.offset + i, length: 1 } : { offset: m.offset + (i >> 1), length: 1 }; };
    const kid = function (i, n, table) {
      const p = pos(i);
      return U.field(n, U.hex(sub(bytes, p.offset, p.offset + p.length)), d[i] + ': ' + (table[d[i]] || 'Reserved / unknown'), p);
    };
    f.children = [kid(0, 'Version', MTI_VERSION), kid(1, 'Message class', MTI_CLASS), kid(2, 'Message function', MTI_FUNC), kid(3, 'Message origin', MTI_ORIGIN)];
    f.note = m.ascii ? 'ASCII' : 'BCD';
    if (!m.valid) { f.severity = 'warn'; f.note += '; not a valid ISO 8583 MTI'; }
    return f;
  }

  function decodeMessage(input, opts, ctx) {
    const bytes = input instanceof Uint8Array ? input : (Array.isArray(input) ? Uint8Array.from(input) : Codec.hexToBytes(String(input || '')));
    opts = opts || {};
    const allHex = U.hex(bytes);
    const hs = function (a, e) { return allHex.slice(2 * a, 2 * (e === undefined ? bytes.length : e)); };
    const root = U.field('ISO 8583 message', allHex, null, { offset: 0, length: bytes.length, source: SRC, children: [] });
    const kids = root.children;
    if (!bytes.length) return Object.assign(root, err('No data'));
    const prev = srcBytes;
    srcBytes = bytes;
    try {
      const L = parse(bytes, opts);
      const state = { amounts: [], currency: {} };
      if (L.header) {
        const h = L.header;
        const hf = U.field('Length header', sub(bytes, 0, h.length), h.value < 0 ? 'invalid' : h.value + ' bytes', { offset: 0, length: h.length, note: h.kind === 'ascii4' ? '4 ASCII digits' : '2-byte binary, big endian' });
        if (!h.ok) Object.assign(hf, { severity: 'warn', note: hf.note + '; ' + (bytes.length - h.length) + ' bytes follow' });
        kids.push(hf);
      }
      if (L.tpdu) {
        const p = L.tpdu.offset;
        const t = sub(bytes, p, p + 5);
        kids.push(U.field('TPDU', t, null, {
          offset: p, length: 5, note: 'Transport Protocol Data Unit (NAC / NII routing header)',
          severity: t[0] === 0x60 || t[0] === 0x68 ? undefined : 'warn',
          children: [
            U.field('ID', sub(t, 0, 1), t[0] === 0x60 ? 'Transaction (60)' : t[0] === 0x68 ? 'Transaction, network management (68)' : 'Unexpected', { offset: p, length: 1 }),
            U.field('Destination address', sub(t, 1, 3), U.hex(sub(t, 1, 3)), { offset: p + 1, length: 2 }),
            U.field('Originator address', sub(t, 3, 5), U.hex(sub(t, 3, 5)), { offset: p + 3, length: 2 }),
          ],
        }));
        root.value = 'TPDU ' + U.hex(t) + ', ';
      }
      if (L.mti) {
        kids.push(mtiField(L.mti, bytes));
        root.value = (root.value || '') + 'MTI ' + kids[kids.length - 1].value;
      }
      if (L.bitmaps.length) kids.push(bitmapFieldOf(L.bitmaps[0], 'Primary bitmap'));
      const enc = L.encoding;
      for (const el of L.elements) {
        const name = 'DE ' + el.de + ': ' + NAMES[el.de];
        if (el.bitmap) {
          kids.push(bitmapFieldOf(el.bitmap, name));
          continue;
        }
        const f = U.field(name, hs(el.offset, el.offset + el.length), null, { offset: el.offset, length: el.length, note: formatText(el.def) });
        const ch = [];
        if (el.prefixLen) {
          const unit = el.def[0] === 'n' || el.def[0] === 'z' ? ' digits' : el.def[0] === 'b' && enc === 'binary' ? ' bytes' : ' characters';
          ch.push(U.field('Length indicator', sub(bytes, el.offset, el.offset + el.prefixLen), el.count + unit, Object.assign({ offset: el.offset, length: el.prefixLen },
            el.tooLong ? err('Exceeds the maximum length ' + el.def[1] + ' for this data element') : {})));
          if (el.tooLong) f.severity = 'error';
        }
        if (el.truncated) {
          Object.assign(f, err(L.error.msg), { children: ch });
          kids.push(f);
          continue;
        }
        let r = {};
        try { r = el.de === 54 ? { value: U.ascii(sub(bytes, el.dataOffset, el.dataOffset + el.dataLength)), children: additionalAmounts(el, state) } : interpret(el, enc, ctx, state); }
        catch (e) { r = err('Decoder error: ' + (e.message || e)); }
        if (r.value !== undefined) f.value = r.value;
        if (r.note) f.note = r.note + ' (' + f.note + ')';
        if (r.severity && f.severity !== 'error') f.severity = r.severity;
        if (r.children) ch.push.apply(ch, r.children);
        if (ch.length) f.children = ch;
        kids.push(f);
      }
      // amounts: apply currency exponent
      const curFor = { 4: 49, 5: 50, 6: 51 };
      state.amounts.forEach(function (a) {
        const ci = state.currency[curFor[a.de] || 49];
        if (!ci || ci.exp == null || !/^\d+$/.test(a.digits)) return;
        const f = kids.find(function (k) { return k.name.indexOf('DE ' + a.de + ':') === 0; });
        if (!f) return;
        const sign = a.sign ? (a.sign === 'C' ? 'Credit ' : a.sign === 'D' ? 'Debit ' : a.sign + ' ') : '';
        f.value = sign + amountText(a.digits, ci.exp, ci);
        f.note = String(f.note || '').replace('2 decimals assumed', ci.exp + ' decimals per DE ' + (curFor[a.de] || 49) + ' currency');
      });
      if (L.error) {
        const e = L.error;
        const off = Math.min(e.offset, bytes.length);
        const lastKid = kids[kids.length - 1];
        const covered = lastKid && lastKid.severity === 'error' && lastKid.offset === off;
        if (!covered) {
          kids.push(U.field('Undecoded data', hs(off), (bytes.length - off) + ' bytes', { offset: off, length: bytes.length - off, severity: 'error', note: e.msg + '. Decoding stopped.' }));
          if (bytes.length === off) { delete kids[kids.length - 1].hex; delete kids[kids.length - 1].offset; delete kids[kids.length - 1].length; }
        }
        root.severity = 'error';
        root.note = e.msg;
      } else if (L.end < bytes.length) {
        kids.push(U.field('Trailing data', hs(L.end), (bytes.length - L.end) + ' bytes', { offset: L.end, length: bytes.length - L.end, severity: 'warn', note: 'Bytes after the last data element in the bitmap' }));
        root.severity = 'warn';
      }
      const deCount = L.elements.length;
      root.value = (root.value || '') + (L.mti ? ', ' : '') + deCount + ' data element' + (deCount === 1 ? '' : 's') + ', ' + (enc === 'ascii' ? 'ASCII' : 'binary / BCD') + ' encoding';
      const nb = [];
      if (L.mti && L.mti.digits[0] !== '0') nb.push('ISO 8583:1987 data element formats assumed for an MTI of version ' + L.mti.digits[0]);
      if (nb.length) root.note = (root.note ? root.note + '. ' : '') + nb.join('. ');
      return root;
    } catch (e) {
      return Object.assign(root, err('Internal decoder error: ' + (e.message || e)));
    } finally {
      srcBytes = prev;
    }
  }

  // 0..1 confidence that bytes are an ISO 8583 message (cheap: layout only, no field interpretation).
  function detect8583(input) {
    try {
      const bytes = input instanceof Uint8Array ? input : Codec.hexToBytes(String(input || ''));
      if (bytes.length < 12) return 0;
      const L = parse(bytes, {});
      if (!L.mti || !L.mti.valid || L.error) return 0;
      const data = L.elements.filter(function (e) { return !e.bitmap; }).length;
      if (!data) return 0;
      if (L.end !== bytes.length) return L.mti.ascii ? 0.2 : 0.05;
      let s = L.mti.ascii ? 0.85 : 0.7;
      if (L.header && L.header.ok) s += 0.08;
      if (data >= 3) s += 0.05;
      return Math.min(0.97, s);
    } catch (e) { return 0; }
  }
  // true when the bytes parse as a complete ISO 8583 message (used by drag-and-drop sniffing).
  function looksLike8583(input) { return detect8583(input) >= 0.5; }

  // ---------------------------------------------------------------- encoder (tests / examples)

  // msg: { mti: '0100', fields: { 2: '4761...', 55: Uint8Array | hex, ... } }
  // opts: { encoding: 'binary'|'ascii', lengthHeader: 'none'|'binary2'|'ascii4', tpdu: hex | null, oddPad: 'left'|'right' }
  function encodeMessage(msg, opts) {
    opts = opts || {};
    const enc = opts.encoding || 'binary';
    const out = [];
    const push = function (arr) { for (let i = 0; i < arr.length; i++) out.push(arr[i]); };
    const ascii = function (s) { const a = []; for (let i = 0; i < s.length; i++) a.push(s.charCodeAt(i) & 0xFF); return a; };
    const hexb = function (h) { return Array.from(Codec.hexToBytes(h)); };
    const bcd = function (digits, leftPad) { let s = digits; if (s.length % 2) s = leftPad ? '0' + s : s + 'F'; return hexb(s); };
    if (opts.tpdu) push(hexb(opts.tpdu));
    push(enc === 'ascii' ? ascii(msg.mti) : hexb(msg.mti));
    const des = Object.keys(msg.fields || {}).map(Number).filter(function (d) { return d >= 2 && d <= 128; }).sort(function (a, b) { return a - b; });
    const bm = new Uint8Array(16);
    const secondary = des.some(function (d) { return d > 64; });
    if (secondary) bm[0] |= 0x80;
    des.forEach(function (d) { bm[(d - 1) >> 3] |= 0x80 >> ((d - 1) & 7); });
    const bmHex = U.hex(secondary ? bm : bm.subarray(0, 8));
    if (enc === 'ascii' && opts.asciiBitmap !== false) push(ascii(bmHex.slice(0, 16)));
    else push(hexb(bmHex.slice(0, 16)));
    const body = [];
    const bpush = function (arr) { for (let i = 0; i < arr.length; i++) body.push(arr[i]); };
    if (secondary) { if (enc === 'ascii' && opts.asciiBitmap !== false) bpush(ascii(bmHex.slice(16))); else bpush(hexb(bmHex.slice(16))); }
    des.forEach(function (d) {
      const def = FIELDS[d];
      let v = msg.fields[d];
      let data; let count;
      if (def[0] === 'b') {
        const raw = v instanceof Uint8Array ? Array.from(v) : hexb(String(v));
        count = raw.length;
        data = enc === 'ascii' ? ascii(U.hex(Uint8Array.from(raw))) : raw;
        if (enc === 'ascii') count = def[2] ? data.length : raw.length;
      } else if (def[0] === 'n' || def[0] === 'z' || def[0] === 'xn') {
        v = String(v);
        let sign = '';
        if (def[0] === 'xn') { sign = v[0]; v = v.slice(1); }
        count = v.length;
        if (enc === 'ascii') data = ascii(sign + v);
        else data = (sign ? ascii(sign) : []).concat(bcd(def[0] === 'z' ? v.replace(/=/g, 'D') : v, !def[2] || opts.oddPad !== 'right'));
      } else {
        v = String(v);
        count = v.length;
        data = ascii(v);
      }
      if (def[2]) {
        const s = String(count).padStart(def[2] === 3 ? (enc === 'ascii' ? 3 : 4) : 2, '0');
        bpush(enc === 'ascii' ? ascii(s) : hexb(s));
      }
      bpush(data);
    });
    push(body);
    let msgBytes = out;
    if (opts.lengthHeader === 'binary2') msgBytes = [(out.length >> 8) & 0xFF, out.length & 0xFF].concat(out);
    else if (opts.lengthHeader === 'ascii4') msgBytes = ascii(String(out.length).padStart(4, '0')).concat(out);
    return Uint8Array.from(msgBytes);
  }

  // ---------------------------------------------------------------- module

  function dec(o) { return function (bytes, ctx) { return decodeMessage(bytes, o, ctx); }; }

  return {
    id: 'iso8583',
    tags: {},
    commands: [],
    statusWords: {},
    decoders: {
      message: { name: 'ISO 8583 message (auto-detect encoding / headers)', decode: dec({}), detect: detect8583 },
      'message-binary': { name: 'ISO 8583 message (binary / BCD)', decode: dec({ encoding: 'binary' }) },
      'message-ascii': { name: 'ISO 8583 message (ASCII)', decode: dec({ encoding: 'ascii' }) },
    },
    decodeMessage: decodeMessage,
    looksLike8583: looksLike8583,
    detect8583: detect8583,
    encodeMessage: encodeMessage,
    parse: parse,
    FIELDS: FIELDS,
    NAMES: NAMES,
  };
});
