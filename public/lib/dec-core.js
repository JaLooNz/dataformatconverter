/*
 * APDU / card data decoder core (ISO/IEC 7816-3 / 7816-4 built in).
 * Browser: window.Decoder (Decoder.create(self.DecoderModules)). Node: require('./dec-core.js').
 * See docs/DECODER-CONTRACT.md for the module contract and Field model.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory(require('./codec.js'), require('./decode-util.js'), null);
  } else {
    root.Decoder = factory(root.Codec, root.DecodeUtil, root);
  }
})(typeof self !== 'undefined' ? self : this, function (Codec, U, globalRoot) {
  'use strict';

  const hex = U.hex;
  const H = U.hexByte;
  const has = function (o, k) { return o != null && Object.prototype.hasOwnProperty.call(o, k); };
  const ISO4 = 'ISO/IEC 7816-4';
  const ISO3 = 'ISO/IEC 7816-3';

  // ---------------------------------------------------------------- helpers

  function toBytes(input) {
    if (input instanceof Uint8Array) return input;
    if (Array.isArray(input)) return Uint8Array.from(input);
    if (input == null) return new Uint8Array(0);
    return Codec.hexToBytes(String(input));
  }

  function bin8(b) { return b.toString(2).padStart(8, '0'); }

  function errField(name, note, bytes) {
    return U.field(name, bytes, null, { severity: 'error', note: note });
  }

  function appendNote(f, text) {
    if (!text) return f;
    f.note = f.note ? f.note + ' ' + text : text;
    return f;
  }

  function worse(a, b) {
    const r = { info: 1, warn: 2, error: 3 };
    return (r[b] || 0) > (r[a] || 0) ? b : a;
  }

  // Values object { maskedValue: 'n' } for a multi-bit numeric field.
  function numValues(mask, fmt) {
    const out = {};
    let shift = 0;
    while (!((mask >> shift) & 1)) shift++;
    for (let v = 0; v <= 0xff; v++) {
      if ((v & mask) !== v) continue;
      out[v] = fmt ? fmt(v >> shift) : String(v >> shift);
    }
    return out;
  }

  // Single-byte bitmap field with an explicit summary value.
  function bitsField(name, byte, entries, value, extra) {
    const f = U.bitmapField(name, [byte], [entries], extra);
    if (value != null) f.value = String(value);
    return f;
  }

  function asciiIfPrintable(bytes) {
    return U.isPrintable(bytes) ? '"' + U.ascii(bytes) + '"' : null;
  }

  function fidPath(bytes) {
    const parts = [];
    for (let i = 0; i + 1 < bytes.length; i += 2) parts.push(H(bytes[i]) + H(bytes[i + 1]));
    if (bytes.length % 2) parts.push(H(bytes[bytes.length - 1]) + ' (odd length)');
    return parts.join('/');
  }

  function fidText(fid) {
    if (fid === '3F00') return '3F00 (MF)';
    if (fid === '3FFF') return '3FFF (reserved: path selection / current DF)';
    if (fid === 'FFFF') return 'FFFF (RFU)';
    return fid;
  }

  function intValue(bytes) {
    if (!bytes.length) return '';
    if (bytes.length <= 6) {
      let n = U.uint(bytes);
      if (bytes[0] & 0x80) n -= Math.pow(2, 8 * bytes.length);
      return String(n);
    }
    return '0x' + hex(bytes);
  }

  const KNOWN_OIDS = {
    '1.2.840.113549.1.1.1': 'rsaEncryption',
    '1.2.840.10045.2.1': 'ecPublicKey',
    '1.2.840.10045.3.1.7': 'prime256v1 (NIST P-256)',
    '1.3.132.0.34': 'secp384r1 (NIST P-384)',
    '1.3.132.0.35': 'secp521r1 (NIST P-521)',
    '1.3.14.3.2.26': 'SHA-1',
    '2.16.840.1.101.3.4.2.1': 'SHA-256',
    '2.16.840.1.101.3.4.2.2': 'SHA-384',
    '2.16.840.1.101.3.4.2.3': 'SHA-512',
    '1.3.36.3.3.2.8.1.1.7': 'brainpoolP256r1',
  };

  function decodeOid(bytes) {
    const parts = [];
    let v = 0;
    let first = true;
    let pending = false;
    for (let i = 0; i < bytes.length; i++) {
      v = v * 128 + (bytes[i] & 0x7f);
      pending = (bytes[i] & 0x80) !== 0;
      if (!pending) {
        if (first) {
          if (v < 40) parts.push(0, v);
          else if (v < 80) parts.push(1, v - 40);
          else parts.push(2, v - 80);
          first = false;
        } else parts.push(v);
        v = 0;
      }
    }
    if (pending || !bytes.length) return { error: 'Truncated OID encoding' };
    return { oid: parts.join('.') };
  }

  // Dates: 3-byte BCD YYMMDD, or 6-byte unpacked BCD (one digit per byte, CV certificates).
  function dateValue(bytes) {
    if (bytes.length === 6 && Array.prototype.every.call(bytes, function (b) { return b <= 9; })) {
      return '20' + bytes[0] + bytes[1] + '-' + bytes[2] + bytes[3] + '-' + bytes[4] + bytes[5];
    }
    if (bytes.length === 4 && /^\d{8}$/.test(U.bcd(bytes))) {
      const d = U.bcd(bytes);
      return d.slice(0, 4) + '-' + d.slice(4, 6) + '-' + d.slice(6, 8);
    }
    return U.bcdDate(bytes);
  }

  function timeValue(bytes) {
    const d = U.bcd(bytes);
    if (/^\d{6}$/.test(d)) return d.slice(0, 2) + ':' + d.slice(2, 4) + ':' + d.slice(4, 6);
    return d;
  }

  // ---------------------------------------------------------------- tolerant BER-TLV parser (partial results)

  function parseTlvTolerant(bytes, start, end, depth) {
    const nodes = [];
    let pos = start;
    if (depth > 64) return { nodes: nodes, error: 'TLV nesting too deep' };
    while (pos < end) {
      if (bytes[pos] === 0x00 || bytes[pos] === 0xff) { pos++; continue; }
      const offset = pos;
      const first = bytes[pos++];
      if ((first & 0x1f) === 0x1f) {
        let b;
        do {
          if (pos >= end) return { nodes: nodes, error: 'Truncated multi-byte tag at offset ' + offset };
          b = bytes[pos++];
        } while (b & 0x80);
      }
      const node = {
        offset: offset,
        tag: hex(bytes.subarray(offset, pos)),
        tagClass: ['universal', 'application', 'context', 'private'][first >> 6],
        constructed: (first & 0x20) !== 0,
      };
      if (pos >= end) return { nodes: nodes, error: 'Tag ' + node.tag + ' at offset ' + offset + ' has no length' };
      let len = bytes[pos++];
      if (len === 0x80) return { nodes: nodes, error: 'Tag ' + node.tag + ' at offset ' + offset + ': indefinite length not decodable here' };
      if (len > 0x80) {
        const n = len & 0x7f;
        if (n > 4 || pos + n > end) return { nodes: nodes, error: 'Tag ' + node.tag + ' at offset ' + offset + ': invalid or truncated length field' };
        len = U.uint(bytes.subarray(pos, pos + n));
        pos += n;
      }
      node.length = len;
      let vEnd = pos + len;
      let error = null;
      if (vEnd > end) {
        error = 'Tag ' + node.tag + ' at offset ' + offset + ' declares length ' + len + ' but only ' + (end - pos) + ' bytes remain';
        vEnd = end;
        node.truncated = true;
      }
      node.value = hex(bytes.subarray(pos, vEnd));
      if (node.constructed) {
        const inner = parseTlvTolerant(bytes, pos, vEnd, depth + 1);
        node.children = inner.nodes;
        if (inner.error) node.error = inner.error;
      }
      nodes.push(node);
      if (error) return { nodes: nodes, error: error };
      pos = vEnd;
    }
    return { nodes: nodes, error: null };
  }

  // Full strict parse: returns nodes or null.
  function strictTlv(bytes) {
    try { return Codec.decodeTlv(bytes, { strict: true }); } catch (e) { return null; }
  }

  // ---------------------------------------------------------------- ISO 7816-4 tables

  const RIDS = {
    A000000003: 'Visa', A000000004: 'Mastercard', A000000025: 'American Express', A000000065: 'JCB',
    A000000152: 'Discover', A000000333: 'UnionPay', A000000277: 'Interac', A000000151: 'GlobalPlatform',
    A000000308: 'NIST (PIV)', A000000306: 'PC/SC Workgroup', A000000063: 'RSA Laboratories (PKCS#15)',
    A000000247: 'ICAO (eMRTD)', D276000124: 'FSFE (OpenPGP card)', D276000085: 'NFC Forum',
  };

  function aidInfo(bytes) {
    const out = {};
    if (!bytes.length) return out;
    const rid = hex(bytes.subarray(0, 5));
    const cat = bytes[0] >> 4;
    const catText = cat === 0xA ? 'international registration (RID)' : cat === 0xD ? 'national registration (RID)'
      : cat === 0xF ? 'proprietary (non-registered)' : cat <= 9 ? 'issuer identification number (ISO/IEC 7812-1)' : 'RFU';
    const parts = [];
    if (RIDS[rid]) parts.push(RIDS[rid]);
    const a = asciiIfPrintable(bytes);
    if (a) parts.push(a);
    out.value = parts.join(' ') || undefined;
    if (a && cat !== 0xA && cat !== 0xD && cat !== 0xF) {
      out.note = 'Printable DF name (not a registered RID-based AID)';
      return out;
    }
    out.note = 'Category ' + H(bytes[0] & 0xf0).charAt(0) + ': ' + catText +
      (bytes.length >= 5 ? '; RID ' + rid + (bytes.length > 5 ? ', PIX ' + hex(bytes.subarray(5)) : '') : '');
    if (bytes.length > 16) out.note += ' AID longer than 16 bytes.';
    return out;
  }

  const FDB_STRUCT = {
    0: 'No information given', 1: 'Transparent structure', 2: 'Linear structure, fixed size, no further information',
    3: 'Linear structure, fixed size, TLV structure', 4: 'Linear structure, variable size, no further information',
    5: 'Linear structure, variable size, TLV structure', 6: 'Cyclic structure, fixed size, no further information',
    7: 'Cyclic structure, fixed size, TLV structure',
  };

  function fdbField(b) {
    let summary;
    if (b & 0x80) summary = 'Proprietary file descriptor (b8 = 1)';
    else {
      const cat = (b >> 3) & 7;
      const st = b & 7;
      if (cat === 7) {
        summary = st === 0 ? 'DF' : st === 1 ? 'EF with BER-TLV structure' : st === 2 ? 'EF with SIMPLE-TLV structure' : 'RFU';
      } else {
        summary = (cat === 0 ? 'Working EF' : cat === 1 ? 'Internal EF' : 'Proprietary EF category') + ', ' + FDB_STRUCT[st].toLowerCase();
      }
      summary += (b & 0x40) ? ', shareable' : ', not shareable';
    }
    const catVals = { 0x00: 'Working EF', 0x08: 'Internal EF', 0x10: 'Proprietary EF', 0x18: 'Proprietary EF', 0x20: 'Proprietary EF', 0x28: 'Proprietary EF', 0x30: 'Proprietary EF', 0x38: 'DF or TLV-structured EF' };
    const stVals = {};
    for (let i = 0; i < 8; i++) stVals[i] = FDB_STRUCT[i];
    return bitsField('File descriptor byte', b, [
      { mask: 0x80, text: 'Proprietary coding (b8 = 1)' },
      { mask: 0x40, text: 'Shareable file' },
      { mask: 0x38, text: 'File category', values: catVals },
      { mask: 0x07, text: 'EF structure (for b6-b4 = 111: 000 DF, 001 BER-TLV EF, 010 SIMPLE-TLV EF)', values: stVals },
    ], summary, { note: 'ISO/IEC 7816-4 Table 12' });
  }

  function dcbField(b) {
    const write = { 0x00: 'One-time write', 0x20: 'Proprietary', 0x40: 'Write OR', 0x60: 'Write AND' };
    const unit = b & 0x0f;
    const unitText = unit === 0 ? 'RFU' : (Math.pow(2, unit) / 2) + ' byte(s)';
    return bitsField('Data coding byte', b, [
      { mask: 0x80, text: 'EFs of BER-TLV structure supported' },
      { mask: 0x60, text: 'Behaviour of write functions', values: write },
      { mask: 0x10, text: "Value 'FF' valid as first byte of BER-TLV tag" },
      { mask: 0x0f, text: 'Data unit size (power of 2 quartets)', values: numValues(0x0f) },
    ], write[b & 0x60] + '; data unit ' + unitText + ((b & 0x10) ? "; 'FF' valid tag byte" : "; 'FF' is padding"),
    { note: 'ISO/IEC 7816-4 Table 117 (data coding byte)' });
  }

  function decodeFileDescriptor(v) {
    const children = [];
    if (!v.length) return { severity: 'error', note: 'Empty file descriptor' };
    const fdb = fdbField(v[0]);
    children.push(fdb);
    if (v.length >= 2) children.push(dcbField(v[1]));
    let mrs = null;
    let nr = null;
    if (v.length === 3) mrs = v.subarray(2, 3);
    else if (v.length >= 4) mrs = v.subarray(2, 4);
    if (v.length === 5) nr = v.subarray(4, 5);
    else if (v.length === 6) nr = v.subarray(4, 6);
    if (mrs) children.push(U.field('Maximum record size', mrs, U.uint(mrs) + ' bytes'));
    if (nr) children.push(U.field('Number of records', nr, String(U.uint(nr))));
    const r = { value: fdb.value, children: children };
    if (v.length > 6) { r.severity = 'warn'; r.note = 'Unexpected length (> 6 bytes)'; }
    return r;
  }

  function lcsText(b) {
    if (b === 0x00) return 'No information given';
    if (b === 0x01) return 'Creation state';
    if (b === 0x03) return 'Initialisation state';
    if ((b & 0xfd) === 0x05) return 'Operational state (activated)';
    if ((b & 0xfd) === 0x04) return 'Operational state (deactivated)';
    if ((b & 0xfc) === 0x0c) return 'Termination state';
    if (b >= 0x10) return 'Proprietary';
    return 'RFU';
  }

  const AM_BITS = [
    [0x40, 'DELETE FILE (self)'],
    [0x20, 'TERMINATE CARD USAGE / TERMINATE DF / TERMINATE EF'],
    [0x10, 'ACTIVATE FILE'],
    [0x08, 'DEACTIVATE FILE'],
    [0x04, 'DF: CREATE FILE (DF) / EF: WRITE BINARY, WRITE RECORD, APPEND RECORD'],
    [0x02, 'DF: CREATE FILE (EF) / EF: UPDATE BINARY, UPDATE RECORD, ERASE BINARY, ERASE RECORD'],
    [0x01, 'DF: DELETE FILE (child) / EF: READ BINARY, READ RECORD, SEARCH BINARY, SEARCH RECORD'],
  ];

  function scText(b) {
    if (b === 0x00) return 'Always';
    if (b === 0xff) return 'Never';
    const c = [];
    if (b & 0x40) c.push('secure messaging');
    if (b & 0x20) c.push('external authentication');
    if (b & 0x10) c.push('user authentication (e.g. PIN)');
    const se = b & 0x0f;
    return (b & 0x80 ? 'All of: ' : 'At least one of: ') + (c.join(', ') || 'none') +
      (se === 0 ? '' : se === 0x0f ? ' (SE number F = RFU)' : ', security environment #' + se);
  }

  function decodeCompactSecurity(v) {
    if (!v.length) return { note: 'Empty' };
    const am = v[0];
    const children = [];
    if (am & 0x80) {
      children.push(U.field('Access mode byte', [am], 'b8 = 1: command description format (CLA/INS/P1/P2 bytes follow)'));
      if (v.length > 1) children.push(U.field('Command description and security conditions', v.subarray(1)));
      return { value: 'Command-description access mode', children: children };
    }
    const amF = U.bitmapField('Access mode byte', [am], [[{ mask: 0x80, text: 'Command description format' }].concat(AM_BITS.map(function (x) { return { mask: x[0], text: x[1] }; }))]);
    children.push(amF);
    let pos = 1;
    for (const x of AM_BITS) {
      if (!(am & x[0])) continue;
      if (pos >= v.length) { children.push(errField('Security condition byte', 'Missing SC byte for: ' + x[1])); break; }
      children.push(U.field('SC: ' + x[1], [v[pos]], scText(v[pos])));
      pos++;
    }
    if (pos < v.length) children.push(U.field('Extra bytes', v.subarray(pos), null, { severity: 'warn' }));
    return { value: 'Compact format, ' + (pos - 1) + ' security condition(s)', children: children };
  }

  function sfiFcp(v) {
    if (!v.length) return { value: 'No short EF identifier supported' };
    const b = v[0];
    if (b & 0x07) return { value: 'SFI ' + (b >> 3) + ' (b3-b1 not 000: value ' + b + ')', note: 'ISO 7816-4: b8-b4 encode the SFI, b3-b1 = 000', severity: 'warn' };
    return { value: 'SFI ' + (b >> 3) };
  }

  function cardServiceField(b, name) {
    const access = { 0x08: 'by READ BINARY (transparent EF)', 0x00: 'by READ RECORD(S) (record EF)', 0x04: 'by GET DATA (TLV structure)' };
    return bitsField(name || 'Card service data', b, [
      { mask: 0x80, text: 'Application selection by full DF name' },
      { mask: 0x40, text: 'Application selection by partial DF name' },
      { mask: 0x20, text: 'BER-TLV data objects available in EF.DIR' },
      { mask: 0x10, text: 'BER-TLV data objects available in EF.ATR/INFO' },
      { mask: 0x0e, text: 'EF.DIR and EF.ATR/INFO access services', values: access },
      { mask: 0x01, text: 'Card without MF' },
    ], null, { note: 'ISO/IEC 7816-4 Table 116 (card service data byte)' });
  }

  function cardCapabilitiesFields(v) {
    const children = [];
    if (v.length >= 1) {
      children.push(U.bitmapField('Selection methods', [v[0]], [[
        { mask: 0x80, text: 'DF selection by full DF name' },
        { mask: 0x40, text: 'DF selection by partial DF name' },
        { mask: 0x20, text: 'DF selection by path' },
        { mask: 0x10, text: 'DF selection by file identifier' },
        { mask: 0x08, text: 'Implicit DF selection' },
        { mask: 0x04, text: 'Short EF identifier supported' },
        { mask: 0x02, text: 'Record number supported' },
        { mask: 0x01, text: 'Record identifier supported' },
      ]]));
    }
    if (v.length >= 2) children.push(dcbField(v[1]));
    if (v.length >= 3) {
      const b = v[2];
      const y = b & 0x07;
      const lc = (b & 0x18);
      children.push(bitsField('Command chaining, length fields and logical channels', b, [
        { mask: 0x80, text: 'Command chaining' },
        { mask: 0x40, text: 'Extended Lc and Le fields' },
        { mask: 0x20, text: 'Extended length information in EF.ATR/INFO' },
        { mask: 0x18, text: 'Logical channel number assignment', values: { 0x00: 'No logical channel', 0x08: 'By the interface device', 0x10: 'By the card', 0x18: 'By the card and by the interface device' } },
        { mask: 0x07, text: 'Maximum number of logical channels', values: numValues(0x07, function (n) { return n === 7 ? '8 or more' : String(n + 1); }) },
      ], [
        (b & 0x80) ? 'command chaining' : 'no command chaining',
        (b & 0x40) ? 'extended Lc/Le supported' : 'short Lc/Le only',
        lc ? 'logical channels: max ' + (y === 7 ? '8 or more' : (y + 1)) : 'no logical channels',
      ].join('; ')));
    }
    if (v.length > 3) children.push(U.field('Extra bytes', v.subarray(3), null, { severity: 'warn' }));
    return children;
  }

  // ---------------------------------------------------------------- status words

  function swCount(sw2) { return sw2 === 0 ? 256 : sw2; }

  const ISO_SW = {
    '9000': 'Normal processing: no further qualification',
    '61XX': function (s1, s2) {
      return 'Normal processing: ' + (s2 === 0 ? '256 or more' : s2) + ' bytes still available, use GET RESPONSE with Le=' + H(s2);
    },
    '62XX': 'Warning: state of non-volatile memory unchanged (SW2 RFU)',
    '6200': 'Warning: state of non-volatile memory unchanged, no information given',
    '6281': 'Warning: part of returned data may be corrupted',
    '6282': 'Warning: end of file or record reached before reading Ne bytes (or unsuccessful search)',
    '6283': 'Warning: selected file deactivated',
    '6284': 'Warning: file or data control information not formatted according to ISO 7816-4 7.4',
    '6285': 'Warning: selected file in termination state',
    '6286': 'Warning: no input data available from a sensor on the card',
    '6287': 'Warning: at least one of the referenced records is deactivated',
    '63XX': 'Warning: state of non-volatile memory changed (SW2 RFU)',
    '6300': 'Warning: state of non-volatile memory changed, no information given',
    '6381': 'Warning: file filled up by the last write',
    '63CX': function (s1, s2) {
      const x = s2 & 0x0f;
      return 'Warning: counter = ' + x + ' (e.g. VERIFY: ' + x + ' tries remaining; meaning depends on the command)';
    },
    '64XX': 'Execution error: state of non-volatile memory unchanged (SW2 RFU)',
    '6400': 'Execution error: state of non-volatile memory unchanged, no information given',
    '6401': 'Execution error: immediate response required by the card',
    '65XX': 'Execution error: state of non-volatile memory changed (SW2 RFU)',
    '6500': 'Execution error: state of non-volatile memory changed, no information given',
    '6581': 'Execution error: memory failure',
    '66XX': 'Execution error: security-related issue (reserved)',
    '6700': 'Checking error: wrong length, no further indication',
    '67XX': 'Checking error: wrong length (SW2 proprietary)',
    '68XX': 'Checking error: functions in CLA not supported (SW2 RFU)',
    '6800': 'Checking error: functions in CLA not supported, no information given',
    '6881': 'Checking error: logical channel not supported',
    '6882': 'Checking error: secure messaging not supported',
    '6883': 'Checking error: last command of the chain expected',
    '6884': 'Checking error: command chaining not supported',
    '69XX': 'Checking error: command not allowed (SW2 RFU)',
    '6900': 'Checking error: command not allowed, no information given',
    '6981': 'Checking error: command incompatible with file structure',
    '6982': 'Checking error: security status not satisfied',
    '6983': 'Checking error: authentication method blocked',
    '6984': 'Checking error: reference data not usable',
    '6985': 'Checking error: conditions of use not satisfied',
    '6986': 'Checking error: command not allowed (no current EF)',
    '6987': 'Checking error: expected secure messaging data objects missing',
    '6988': 'Checking error: incorrect secure messaging data objects',
    '6AXX': 'Checking error: wrong parameters P1-P2 (SW2 RFU)',
    '6A00': 'Checking error: wrong parameters P1-P2, no information given',
    '6A80': 'Checking error: incorrect parameters in the command data field',
    '6A81': 'Checking error: function not supported',
    '6A82': 'Checking error: file or application not found',
    '6A83': 'Checking error: record not found',
    '6A84': 'Checking error: not enough memory space in the file',
    '6A85': 'Checking error: Nc inconsistent with TLV structure',
    '6A86': 'Checking error: incorrect parameters P1-P2',
    '6A87': 'Checking error: Nc inconsistent with parameters P1-P2',
    '6A88': 'Checking error: referenced data or reference data not found (exact meaning depends on the command)',
    '6A89': 'Checking error: file already exists',
    '6A8A': 'Checking error: DF name already exists',
    '6B00': 'Checking error: wrong parameters P1-P2',
    '6CXX': function (s1, s2) {
      return 'Checking error: wrong Le field; ' + swCount(s2) + ' data bytes available, resend the command with Le=' + H(s2);
    },
    '6D00': 'Checking error: instruction code not supported or invalid',
    '6E00': 'Checking error: class not supported',
    '6F00': 'Checking error: no precise diagnosis',
  };
  // "Triggering by the card" ranges.
  for (let i = 0x02; i <= 0x80; i++) {
    ISO_SW['62' + H(i)] = 'Warning: triggering by the card (ISO 7816-4 7.5.4), SW2 = ' + H(i);
    if (i >= 0x02) ISO_SW['64' + H(i)] = 'Execution error: triggering by the card (ISO 7816-4 7.5.4), SW2 = ' + H(i);
  }

  function swSeverity(s1, s2) {
    if (s1 === 0x90 && s2 === 0x00) return 'info';
    if (s1 === 0x61) return 'info';
    if (s1 === 0x62 || s1 === 0x63) return 'warn';
    if (s1 >= 0x64 && s1 <= 0x6f) return 'error';
    return 'warn';
  }

  // ---------------------------------------------------------------- CLA

  const SM_FIRST = {
    0x00: 'No SM or no indication',
    0x04: 'Proprietary secure messaging format',
    0x08: 'SM according to ISO 7816-4 clause 6, command header not processed (not authenticated)',
    0x0c: 'SM according to ISO 7816-4 clause 6, command header authenticated',
  };

  function claInfo(cla) {
    const info = { cla: cla, kind: '', secureMessaging: false, logicalChannel: 0, chaining: false, smText: '' };
    if (cla === 0xff) { info.kind = 'invalid'; return info; }
    if ((cla & 0xe0) === 0x20) { info.kind = 'rfu'; return info; }
    const prop = (cla & 0x80) !== 0;
    if ((cla & 0x40) === 0 && (cla & 0x20) === 0) {
      // 000x xxxx (interindustry) or 100x xxxx (proprietary, ISO-like coding used by GP / EMV)
      info.kind = prop ? 'proprietary-first' : 'first';
      info.chaining = (cla & 0x10) !== 0;
      info.smText = SM_FIRST[cla & 0x0c];
      info.secureMessaging = (cla & 0x0c) !== 0;
      info.logicalChannel = cla & 0x03;
    } else if ((cla & 0x40) !== 0) {
      // 01xx xxxx (further interindustry) or 11xx xxxx (proprietary, further coding used by GP)
      info.kind = prop ? 'proprietary-further' : 'further';
      info.secureMessaging = (cla & 0x20) !== 0;
      info.smText = info.secureMessaging ? 'SM according to ISO 7816-4 clause 6, command header not processed' : 'No SM or no indication';
      info.chaining = (cla & 0x10) !== 0;
      info.logicalChannel = 4 + (cla & 0x0f);
    } else {
      info.kind = 'proprietary'; // 101x xxxx
    }
    return info;
  }

  function claField(cla) {
    const ci = claInfo(cla);
    const chain = ci.chaining ? 'command chaining (not the last command of a chain)' : 'last or only command of a chain';
    switch (ci.kind) {
      case 'invalid':
        return U.field('CLA', [cla], 'Invalid (FF is reserved for PPS)', { severity: 'error', note: ISO3 + ' 9: CLA FF is used for PPS' });
      case 'rfu':
        return U.field('CLA', [cla], 'RFU class (001x xxxx)', { severity: 'warn', note: ISO4 + ' 5.4.1' });
      case 'first':
      case 'proprietary-first':
        return bitsField('CLA', cla, [
          { mask: 0xe0, text: 'Class', values: { 0x00: 'First interindustry', 0x80: 'Proprietary (ISO-like coding)' } },
          { mask: 0x10, text: 'Command chaining' },
          { mask: 0x0c, text: 'Secure messaging', values: SM_FIRST },
          { mask: 0x03, text: 'Logical channel', values: numValues(0x03) },
        ], (ci.kind === 'first' ? 'Interindustry' : 'Proprietary') + '; ' + chain + '; ' + ci.smText + '; logical channel ' + ci.logicalChannel,
        { note: ci.kind === 'first' ? ISO4 + ' 5.4.1 Table 2 (first interindustry values)'
          : 'Proprietary class (b8 = 1). GlobalPlatform / EMV reuse the ISO b5-b1 coding for 80-9F (e.g. 84 = secure messaging).' });
      case 'further':
      case 'proprietary-further':
        return bitsField('CLA', cla, [
          { mask: 0xc0, text: 'Class', values: { 0x40: 'Further interindustry', 0xc0: 'Proprietary (further coding)' } },
          { mask: 0x20, text: 'Secure messaging (ISO 7816-4 clause 6, header not processed)' },
          { mask: 0x10, text: 'Command chaining' },
          { mask: 0x0f, text: 'Logical channel (4 + value)', values: numValues(0x0f, function (n) { return String(n + 4); }) },
        ], (ci.kind === 'further' ? 'Interindustry (further)' : 'Proprietary') + '; ' + chain + '; ' + ci.smText + '; logical channel ' + ci.logicalChannel,
        { note: ci.kind === 'further' ? ISO4 + ' 5.4.1 Table 3 (further interindustry values)'
          : 'Proprietary class (b8 = 1). GlobalPlatform reuses the further-interindustry coding for C0-FE (channels 4-19).' });
      default:
        return U.field('CLA', [cla], 'Proprietary class (101x xxxx)', { note: 'Coding defined by the application (e.g. A0 is used by GSM 11.11 / 3GPP TS 51.011 SIM).' });
    }
  }

  // ---------------------------------------------------------------- ISO commands

  const SELECT_P1 = {
    0x00: 'Select MF, DF or EF (data: file identifier, or absent for MF)',
    0x01: 'Select child DF (data: DF identifier)',
    0x02: 'Select EF under the current DF (data: EF identifier)',
    0x03: 'Select parent DF of the current DF (no data)',
    0x04: 'Select by DF name (data: e.g. application identifier)',
    0x08: 'Select from the MF (data: path without the MF identifier)',
    0x09: 'Select from the current DF (data: path without the current DF identifier)',
  };

  // File reference data for SELECT-like commands (SELECT, ACTIVATE, DEACTIVATE, TERMINATE, DELETE FILE).
  function fileRefData(p1, data, ctx) {
    if (!data.length) {
      return U.field('Data', '', p1 === 0x00 ? 'Absent: MF (SELECT) or current file' : 'Absent', { note: 'No command data' });
    }
    if (p1 === 0x04) {
      let f;
      try { f = ctx.describeElement('4F', data); } catch (e) { f = U.field('x', data); }
      const out = U.field('Data: DF name (AID)', data, f.value || asciiIfPrintable(data));
      const def = ctx.lookupTag('4F');
      if (def && def.moduleId !== 'iso' && f.name) out.note = 'Named by ' + def.moduleId + ': ' + f.name + '.';
      if (f.note) appendNote(out, f.note);
      if (f.children) out.children = f.children;
      if (data.length > 16) { out.severity = 'warn'; appendNote(out, 'DF name longer than 16 bytes.'); }
      return out;
    }
    if (p1 === 0x08 || p1 === 0x09) return U.field('Data: path', data, (p1 === 0x08 ? '3F00/' : './') + fidPath(data));
    if (data.length === 2) return U.field('Data: file identifier', data, fidText(hex(data)));
    const f = U.field('Data', data, asciiIfPrintable(data));
    if (p1 <= 0x02) { f.severity = 'warn'; f.note = 'Expected a 2-byte file identifier'; }
    return f;
  }

  function decSelect(cmd, ctx) {
    const out = [];
    const t = SELECT_P1[cmd.p1];
    out.push(U.field('P1', [cmd.p1], t || 'RFU / proprietary selection control', t ? null : { severity: 'warn' }));
    const resp = { 0x00: 'Return FCI template (optional use of FCI tag and length)', 0x04: 'Return FCP template', 0x08: 'Return FMD template', 0x0c: 'No response data if Le absent, or proprietary' };
    const occ = { 0: 'First or only occurrence', 1: 'Last occurrence', 2: 'Next occurrence', 3: 'Previous occurrence' };
    out.push(bitsField('P2', cmd.p2, [
      { mask: 0xf0, rfu: true },
      { mask: 0x0c, text: 'File control information', values: resp },
      { mask: 0x03, text: 'File occurrence', values: occ },
    ], resp[cmd.p2 & 0x0c] + '; ' + occ[cmd.p2 & 0x03], { note: ISO4 + ' 11.2.2 Table 64' }));
    out.push(fileRefData(cmd.p1, cmd.data, ctx));
    return out;
  }

  function decFileOp(cmd, ctx) {
    const t = SELECT_P1[cmd.p1];
    return [
      U.field('P1', [cmd.p1], t || 'RFU / proprietary', t ? { note: 'Same coding as SELECT P1 (ISO/IEC 7816-9)' } : { severity: 'warn' }),
      U.field('P2', [cmd.p2], cmd.p2 === 0 ? 'No further information' : 'RFU / proprietary', cmd.p2 ? { severity: 'warn' } : null),
      fileRefData(cmd.p1, cmd.data, ctx),
    ];
  }

  function binaryP1P2(cmd) {
    if (cmd.p1 & 0x80) {
      const sfi = cmd.p1 & 0x1f;
      const f = bitsField('P1', cmd.p1, [
        { mask: 0x80, text: 'Short EF identifier in b5-b1' },
        { mask: 0x60, rfu: true },
        { mask: 0x1f, text: 'Short EF identifier', values: numValues(0x1f) },
      ], 'SFI ' + sfi);
      return [f, U.field('P2', [cmd.p2], 'Offset ' + cmd.p2)];
    }
    const off = ((cmd.p1 & 0x7f) << 8) | cmd.p2;
    return [U.field('P1-P2', [cmd.p1, cmd.p2], 'Offset ' + off + ' (0x' + off.toString(16).toUpperCase().padStart(4, '0') + ') in the current EF', { note: '15-bit offset (P1 b8 = 0)' })];
  }

  function oddFileId(cmd) {
    const fid = (cmd.p1 << 8) | cmd.p2;
    let v;
    if (fid === 0x0000) v = 'Current EF';
    else if (fid === 0x3fff) v = 'Current DF';
    else if ((fid & 0xffe0) === 0) v = 'Short EF identifier ' + (fid & 0x1f);
    else v = 'File identifier ' + fidText(hex([cmd.p1, cmd.p2]));
    return U.field('P1-P2', [cmd.p1, cmd.p2], v);
  }

  function tlvData(cmd, ctx, parent, name) {
    if (!cmd.data.length) return U.field(name || 'Data', '', 'Absent');
    return U.field(name || 'Data', cmd.data, null, { children: ctx.describeTlv(cmd.data, parent) });
  }

  function decReadBinary(cmd) {
    const out = binaryP1P2(cmd);
    if (cmd.data.length) out.push(U.field('Data', cmd.data, null, { severity: 'warn', note: 'READ BINARY has no command data' }));
    return out;
  }

  function decWriteBinary(cmd) {
    const out = binaryP1P2(cmd);
    out.push(U.field('Data', cmd.data, asciiIfPrintable(cmd.data), { note: cmd.data.length + ' bytes to write' }));
    return out;
  }

  function decOddBinary(cmd, ctx) {
    const out = [oddFileId(cmd)];
    if (cmd.data.length) {
      const f = tlvData(cmd, ctx, null, 'Data');
      const nodes = strictTlv(cmd.data);
      const o = nodes && nodes.find(function (n) { return n.tag === '54'; });
      if (o) f.value = 'Offset ' + parseInt(o.value || '0', 16);
      out.push(f);
    }
    return out;
  }

  const REC_MODES = {
    0: 'First occurrence (P1 = record identifier)', 1: 'Last occurrence (P1 = record identifier)',
    2: 'Next occurrence (P1 = record identifier)', 3: 'Previous occurrence (P1 = record identifier)',
    4: 'Record number in P1', 5: 'All records from P1 up to the last', 6: 'All records from the last up to P1', 7: 'RFU',
  };

  function recordP1P2(cmd, modes) {
    const sfi = cmd.p2 >> 3;
    const mode = cmd.p2 & 0x07;
    const byNumber = mode >= 4;
    const p1 = U.field('P1', [cmd.p1], byNumber
      ? (cmd.p1 === 0 ? 'Current record' : 'Record number ' + cmd.p1)
      : (cmd.p1 === 0 ? 'Record identifier 00 (any)' : 'Record identifier ' + H(cmd.p1)));
    const mvals = {};
    for (let i = 0; i < 8; i++) mvals[i] = modes[i] || 'RFU';
    const sfiText = sfi === 0 ? 'Currently selected EF' : sfi === 31 ? 'RFU (11111)' : 'SFI ' + sfi;
    const p2 = bitsField('P2', cmd.p2, [
      { mask: 0xf8, text: 'Short EF identifier (00000 = current EF)', values: numValues(0xf8) },
      { mask: 0x07, text: 'Mode', values: mvals },
    ], sfiText + '; ' + mvals[mode], { note: ISO4 + ' 11.4' });
    if (sfi === 31 || !modes[mode]) p2.severity = 'warn';
    return [p1, p2];
  }

  function decReadRecord(cmd, ctx) {
    const out = recordP1P2(cmd, REC_MODES);
    if (cmd.data.length) out.push(tlvData(cmd, ctx, null, 'Data'));
    return out;
  }

  const UPD_MODES = { 0: 'First record', 1: 'Last record', 2: 'Next record', 3: 'Previous record', 4: 'Record number in P1' };
  function decWriteRecord(cmd) {
    const out = recordP1P2(cmd, UPD_MODES);
    out.push(U.field('Data', cmd.data, asciiIfPrintable(cmd.data), { note: cmd.data.length + ' bytes' }));
    return out;
  }
  function decAppendRecord(cmd) {
    const out = recordP1P2(cmd, { 0: 'Append' });
    if (cmd.p1 !== 0) { out[0].severity = 'warn'; out[0].value = 'Should be 00'; }
    out.push(U.field('Data', cmd.data, asciiIfPrintable(cmd.data), { note: cmd.data.length + ' bytes (new record)' }));
    return out;
  }
  function decEraseRecord(cmd) {
    return recordP1P2(cmd, { 4: 'Erase record P1', 5: 'Erase all records from P1 up to the last' });
  }
  // Absolute offset of the command data field within the command APDU (5 short, 7 extended).
  function dataOffset(cmd) {
    if (cmd && cmd.data && cmd.bytes && cmd.data.buffer === cmd.bytes.buffer) return cmd.data.byteOffset - cmd.bytes.byteOffset;
    return cmd && cmd.lcHex && cmd.lcHex.length > 2 ? 7 : 5;
  }

  const SEARCH_MODES = {
    4: 'Simple search: data field is the search string',
    6: 'Enhanced search: data field is search indication, search configuration and search string',
    7: 'Proprietary search: data field is proprietary',
  };

  // SEARCH RECORD (ISO/IEC 7816-4 11.4.7; 7.3.7 in the 2005 edition).
  function decSearchRecord(cmd) {
    const sfi = cmd.p2 >> 3;
    const mode = cmd.p2 & 0x07;
    const sfiText = sfi === 0 ? 'Currently selected EF' : sfi === 31 ? 'RFU (11111)' : 'SFI ' + sfi;
    const mvals = {};
    for (let i = 0; i < 8; i++) mvals[i] = SEARCH_MODES[i] || 'RFU';
    const p2 = bitsField('P2', cmd.p2, [
      { mask: 0xf8, text: 'Short EF identifier (00000 = current EF)', values: numValues(0xf8) },
      { mask: 0x07, text: 'Search type', values: mvals },
    ], sfiText + '; ' + (SEARCH_MODES[mode] ? SEARCH_MODES[mode].split(':')[0] : 'RFU search type ' + bin8(cmd.p2).slice(5)),
    { note: ISO4 + ' 11.4.7 (b3-b1: 100 simple, 110 enhanced, 111 proprietary search)' });
    if (sfi === 31 || !SEARCH_MODES[mode]) p2.severity = 'warn';
    const out = [
      U.field('P1', [cmd.p1], cmd.p1 === 0 ? 'Current record' : 'Record number ' + cmd.p1, { note: 'Record where the search starts' }),
      p2,
    ];
    const d = cmd.data;
    const base = dataOffset(cmd);
    if (!d.length) {
      out.push(errField('Data', 'SEARCH RECORD requires a data field'));
    } else if (mode === 6 && d.length >= 2) {
      out.push(atPos(U.field('Data', d, null, { children: [
        atPos(U.field('Search indication', [d[0]], 'b' + bin8(d[0]), { note: 'First data byte of an enhanced search (' + ISO4 + ' 11.4.7); not decoded further' }), base, 1),
        atPos(U.field('Search configuration', [d[1]], 'b' + bin8(d[1]), { note: 'Second data byte of an enhanced search; not decoded further' }), base + 1, 1),
        atPos(U.field('Search string', d.subarray(2), asciiIfPrintable(d.subarray(2)), { note: (d.length - 2) + ' bytes' }), base + 2, d.length - 2),
      ] }), base, d.length));
    } else if (mode === 7) {
      out.push(atPos(U.field('Data', d, null, { note: 'Proprietary search data, ' + d.length + ' bytes' }), base, d.length));
    } else {
      out.push(atPos(U.field('Data', d, asciiIfPrintable(d), { note: 'Search string, ' + d.length + ' bytes' }), base, d.length));
    }
    return out;
  }

  function respSearchRecord(data) {
    if (!data || !data.length) return null;
    const nums = Array.prototype.map.call(data, function (b) { return b; });
    return [U.field('Matching records', data, 'Record number' + (nums.length > 1 ? 's ' : ' ') + nums.join(', '),
      { note: 'One byte per record in which the search string was found (' + ISO4 + ' 11.4.7)' })];
  }

  function dataObjectTag(p1, p2) {
    if (p1 === 0x00) {
      if (p2 < 0x40) return { tag: null, text: 'RFU (0000-003F)' };
      return { tag: H(p2), text: 'BER-TLV tag ' + H(p2) + ' in P2' };
    }
    if (p1 === 0x01) return { tag: null, text: 'Proprietary (01XX)' };
    if (p1 === 0x02) return { tag: H(p2), simple: true, text: 'SIMPLE-TLV tag ' + H(p2) + ' in P2' };
    if (p1 === 0x03) return { tag: null, text: 'RFU (03XX)' };
    if (p1 >= 0x40) return { tag: H(p1) + H(p2), text: 'BER-TLV tag ' + H(p1) + H(p2) + ' in P1-P2' };
    return { tag: null, text: 'RFU / proprietary' };
  }

  function tagParamField(cmd, ctx) {
    const d = dataObjectTag(cmd.p1, cmd.p2);
    const f = U.field('P1-P2', [cmd.p1, cmd.p2], d.text);
    if (d.tag && !d.simple) {
      const def = ctx.lookupTag(d.tag);
      if (def) { f.value = 'Tag ' + d.tag + ': ' + def.name; f.note = d.text + (def.source ? ' (' + def.source + ')' : ''); }
      if (d.tag.length === 4 && (cmd.p1 & 0x1f) !== 0x1f) appendNote(f, 'P1 is not a valid first byte of a two-byte BER-TLV tag.');
    }
    return { field: f, tag: d.tag };
  }

  function decGetData(cmd, ctx) {
    const out = [tagParamField(cmd, ctx).field];
    if (cmd.data.length) out.push(tlvData(cmd, ctx, null, 'Data'));
    return out;
  }

  function decGetDataOdd(cmd, ctx) {
    return [oddFileId(cmd), tlvData(cmd, ctx, null, 'Data')];
  }

  function respGetData(data, sw, cmd, ctx) {
    if (!data.length) return null;
    const d = dataObjectTag(cmd.p1, cmd.p2);
    const nodes = strictTlv(data);
    if (nodes && nodes.length && (!d.tag || nodes[0].tag === d.tag)) return ctx.describeTlv(data);
    if (d.tag && !d.simple && ctx.lookupTag(d.tag)) return [ctx.describeElement(d.tag, data)];
    return null;
  }

  function decPutData(cmd, ctx) {
    const p = tagParamField(cmd, ctx);
    const out = [p.field];
    if (p.tag && ctx.lookupTag(p.tag)) {
      const e = ctx.describeElement(p.tag, cmd.data);
      e.name = 'Data: ' + e.name;
      out.push(e);
    } else if (cmd.data.length) {
      const nodes = strictTlv(cmd.data);
      out.push(nodes && nodes.length ? tlvData(cmd, ctx, null, 'Data') : U.field('Data', cmd.data, asciiIfPrintable(cmd.data)));
    }
    return out;
  }

  function refP2(p2, extra) {
    if (extra && has(extra, p2)) return U.field('P2', [p2], extra[p2]);
    if (p2 === 0x00) return U.field('P2', [p2], 'No information given (reference data known by other means)');
    return bitsField('P2', p2, [
      { mask: 0x80, text: 'Reference data', values: { 0x00: 'Global (e.g. card-level PIN or key)', 0x80: 'Specific (DF-specific PIN or key)' } },
      { mask: 0x60, rfu: true },
      { mask: 0x1f, text: 'Reference data number', values: numValues(0x1f) },
    ], ((p2 & 0x80) ? 'Specific' : 'Global') + ' reference data #' + (p2 & 0x1f), { note: ISO4 + ' 11.5.6 Table 74' });
  }

  function pinBlock(data) {
    if (data.length !== 8) return U.field('Data: verification data', data, data.length + ' bytes');
    const c = data[0] >> 4;
    const n = data[0] & 0x0f;
    if (c === 2 && n >= 4 && n <= 12) {
      return U.field('Data: plaintext PIN block', data, 'ISO 9564 format 2 style block, PIN length ' + n,
        { note: 'Control nibble 2, length ' + n + '; PIN digits not displayed. Remaining nibbles should be F.' });
    }
    return U.field('Data: verification data', data, '8 bytes', { note: 'Not an ISO 9564 format 2 block (control nibble ' + c + ')' });
  }

  function decVerify(cmd) {
    const out = [];
    if (cmd.p1 === 0xff) out.push(U.field('P1', [cmd.p1], 'Reset the verification status to "not verified"', { note: 'ISO/IEC 7816-4:2013' }));
    else out.push(U.field('P1', [cmd.p1], cmd.p1 === 0 ? 'No further information' : 'RFU', cmd.p1 ? { severity: 'warn' } : null));
    out.push(refP2(cmd.p2, { 0x80: 'EMV: plaintext PIN (Book 3 6.5.12)', 0x88: 'EMV: enciphered PIN (Book 3 6.5.12)' }));
    if (!cmd.data.length) {
      out.push(U.field('Data', '', 'Absent: query of the retry counter / verification status', {
        note: 'Card answers 63CX (X tries remaining) or 9000 if verification is not required / already done',
      }));
    } else if (cmd.p2 === 0x80) {
      out.push(pinBlock(cmd.data));
    } else if (cmd.p2 === 0x88) {
      out.push(U.field('Data: enciphered PIN', cmd.data, cmd.data.length + ' bytes', { note: 'PIN block enciphered with the ICC PIN encipherment / ICC public key' }));
    } else {
      out.push(U.field('Data: verification data', cmd.data, cmd.data.length + ' bytes', { note: 'Content not displayed' }));
    }
    return out;
  }

  function decChangeRef(cmd) {
    const p1 = { 0x00: 'Data: verification data followed by new reference data', 0x01: 'Data: new reference data only' };
    return [
      U.field('P1', [cmd.p1], p1[cmd.p1] || 'RFU', p1[cmd.p1] ? null : { severity: 'warn' }),
      refP2(cmd.p2),
      U.field('Data', cmd.data, cmd.data.length + ' bytes', { note: 'Content not displayed' }),
    ];
  }

  function decResetRetry(cmd) {
    const p1 = {
      0x00: 'Data: resetting code followed by new reference data', 0x01: 'Data: resetting code only',
      0x02: 'Data: new reference data only', 0x03: 'No data (reset the retry counter only)',
      0x04: 'Data: resetting code followed by new reference data (ISO 7816-4:2013 variant)', 0x05: 'Data: resetting code (2013 variant)',
    };
    return [
      U.field('P1', [cmd.p1], p1[cmd.p1] || 'RFU', p1[cmd.p1] ? null : { severity: 'warn' }),
      refP2(cmd.p2),
      U.field('Data', cmd.data, cmd.data.length ? cmd.data.length + ' bytes' : 'Absent', { note: 'Content not displayed' }),
    ];
  }

  function decEnableDisable(cmd) {
    const p1 = { 0x00: 'Data: verification data', 0x01: 'No data' };
    return [
      U.field('P1', [cmd.p1], p1[cmd.p1] || 'RFU', p1[cmd.p1] ? null : { severity: 'warn' }),
      refP2(cmd.p2),
      U.field('Data', cmd.data, cmd.data.length ? cmd.data.length + ' bytes' : 'Absent'),
    ];
  }

  function decManageChannel(cmd) {
    const out = [];
    if (cmd.p1 === 0x00) {
      out.push(U.field('P1', [cmd.p1], 'Open logical channel'));
      out.push(U.field('P2', [cmd.p2], cmd.p2 === 0 ? 'Channel number assigned by the card (returned in response, Le = 01)' : 'Open channel ' + cmd.p2,
        cmd.p2 > 19 ? { severity: 'warn', note: 'Channel numbers are 1-19' } : null));
    } else if (cmd.p1 === 0x80) {
      out.push(U.field('P1', [cmd.p1], 'Close logical channel'));
      out.push(U.field('P2', [cmd.p2], cmd.p2 === 0 ? 'Close the channel given in CLA' : 'Close channel ' + cmd.p2));
    } else {
      out.push(U.field('P1', [cmd.p1], 'RFU', { severity: 'warn' }));
      out.push(U.field('P2', [cmd.p2]));
    }
    return out;
  }

  function respManageChannel(data, sw, cmd) {
    if (cmd.p1 === 0x00 && data.length === 1) return [U.field('Assigned logical channel', data, String(data[0]))];
    return null;
  }

  const CRT_TAGS = {
    0xa4: 'Authentication (AT)', 0xa6: 'Key agreement (KAT)', 0xaa: 'Hash-code (HT)',
    0xb4: 'Cryptographic checksum (CCT)', 0xb6: 'Digital signature (DST)', 0xb8: 'Confidentiality (CT)',
  };

  function decMse(cmd, ctx) {
    const fn = cmd.p1 & 0x0f;
    const fnText = { 1: 'SET', 2: 'STORE', 3: 'RESTORE', 4: 'ERASE' }[fn] || 'RFU';
    const p1 = bitsField('P1', cmd.p1, [
      { mask: 0x80, text: 'Verification, encipherment, external authentication and key agreement' },
      { mask: 0x40, text: 'Computation, decipherment, internal authentication and key agreement' },
      { mask: 0x20, text: 'Secure messaging in response data field' },
      { mask: 0x10, text: 'Secure messaging in command data field' },
      { mask: 0x0f, text: 'Function', values: { 1: 'SET', 2: 'STORE', 3: 'RESTORE', 4: 'ERASE' } },
    ], fnText + (cmd.p1 & 0xf0 ? ' for: ' + [
      (cmd.p1 & 0x80) && 'verification/encipherment/external auth',
      (cmd.p1 & 0x40) && 'computation/decipherment/internal auth',
      (cmd.p1 & 0x20) && 'SM response',
      (cmd.p1 & 0x10) && 'SM command',
    ].filter(Boolean).join(', ') : ''), { note: ISO4 + ' 11.5.11' });
    const out = [p1];
    if (fn === 1) {
      const crt = CRT_TAGS[cmd.p2];
      out.push(U.field('P2', [cmd.p2], crt ? 'Control reference template ' + H(cmd.p2) + ': ' + crt : 'RFU / unknown CRT tag', crt ? null : { severity: 'warn' }));
      if (cmd.data.length) out.push(tlvData(cmd, ctx, crt ? H(cmd.p2) : null, 'Data: CRT content'));
    } else {
      out.push(U.field('P2', [cmd.p2], 'Security environment identifier (SEID) ' + cmd.p2));
      if (cmd.data.length) out.push(U.field('Data', cmd.data));
    }
    return out;
  }

  const PSO = {
    '9E9A': 'COMPUTE DIGITAL SIGNATURE (data: data to be signed or DigestInfo)',
    '9EAC': 'COMPUTE DIGITAL SIGNATURE (data: DOs to be signed)',
    '9EBC': 'COMPUTE DIGITAL SIGNATURE (data: DOs to be signed, input template)',
    '00A8': 'VERIFY DIGITAL SIGNATURE (data: DOs incl. signature)',
    '00AE': 'VERIFY CERTIFICATE (data: certificate DOs)',
    '00BE': 'VERIFY CERTIFICATE (data: certificate)',
    '00A2': 'VERIFY CRYPTOGRAPHIC CHECKSUM',
    '8E80': 'COMPUTE CRYPTOGRAPHIC CHECKSUM (data: plain value)',
    '8EA0': 'COMPUTE CRYPTOGRAPHIC CHECKSUM (data: DOs)',
    '9080': 'HASH (data: plain value)',
    '90A0': 'HASH (data: DOs)',
    '8680': 'ENCIPHER (response: cryptogram with padding indicator)',
    '8280': 'ENCIPHER (response: cryptogram, BER-TLV plain value)',
    '8480': 'ENCIPHER (response: cryptogram, BER-TLV plain value without SM DOs)',
    '8086': 'DECIPHER (data: padding indicator + cryptogram)',
    '8082': 'DECIPHER (data: cryptogram, BER-TLV plain value)',
    '8084': 'DECIPHER (data: cryptogram, BER-TLV plain value without SM DOs)',
  };
  const PSO_RESP = { 0x9e: 'Digital signature', 0x80: 'Plain value', 0x86: 'Cryptogram (padding indicator + cryptogram)', 0x82: 'Cryptogram', 0x84: 'Cryptogram', 0x8e: 'Cryptographic checksum', 0x90: 'Hash-code' };

  function decPso(cmd, ctx) {
    const key = H(cmd.p1) + H(cmd.p2);
    const t = PSO[key];
    const out = [U.field('P1-P2', [cmd.p1, cmd.p2], t || ('P1 ' + H(cmd.p1) + ' = tag of response DO' + (cmd.p1 === 0 ? ' (none)' : '') + ', P2 ' + H(cmd.p2) + ' = tag of command DO' + (cmd.p2 === 0 ? ' (none)' : '')),
      { note: 'ISO/IEC 7816-8 (PERFORM SECURITY OPERATION): P1 = tag of the DO in the response, P2 = tag of the DO in the command data' + (t ? '' : '; operation not in the built-in table') })];
    if (cmd.data.length) {
      if (cmd.p2 >= 0xa0 && (cmd.p2 & 0x01) === 0) out.push(tlvData(cmd, ctx, '7D', 'Data'));
      else if (cmd.p2 === 0x86 && cmd.data.length) {
        out.push(U.field('Data', cmd.data, 'Padding indicator ' + H(cmd.data[0]) + ' + ' + (cmd.data.length - 1) + ' bytes cryptogram'));
      } else out.push(U.field('Data', cmd.data, cmd.data.length + ' bytes'));
    }
    return out;
  }

  function respPso(data, sw, cmd) {
    if (!data.length) return null;
    const n = PSO_RESP[cmd.p1];
    if (!n) return null;
    return [U.field(n, data, data.length + ' bytes', n === 'Plain value' ? { note: asciiIfPrintable(data) || undefined } : null)];
  }

  function decAuth(cmd, ctx, dataName) {
    const out = [
      U.field('P1', [cmd.p1], cmd.p1 === 0 ? 'No information given (algorithm known before)' : 'Algorithm reference ' + H(cmd.p1)),
      refP2(cmd.p2),
    ];
    if (cmd.data.length) out.push(U.field('Data', cmd.data, dataName + ' (' + cmd.data.length + ' bytes)'));
    return out;
  }

  function decGenAuth(cmd, ctx) {
    return [
      U.field('P1', [cmd.p1], cmd.p1 === 0 ? 'No information given (algorithm known before)' : 'Algorithm reference ' + H(cmd.p1)),
      refP2(cmd.p2),
      tlvData(cmd, ctx, null, 'Data: dynamic authentication data'),
    ];
  }

  function decGetChallenge(cmd) {
    return [
      U.field('P1', [cmd.p1], cmd.p1 === 0 ? 'No information given' : 'Algorithm reference ' + H(cmd.p1)),
      U.field('P2', [cmd.p2], cmd.p2 === 0 ? 'No further information' : 'RFU / proprietary'),
    ];
  }

  function decGetResponse(cmd) {
    const ok = cmd.p1 === 0 && cmd.p2 === 0;
    return [U.field('P1-P2', [cmd.p1, cmd.p2], ok ? 'No further information' : 'Should be 0000', ok ? { note: 'Retrieves response data after SW 61XX; Le = number of bytes to fetch' } : { severity: 'warn' })];
  }

  function decEnvelope(cmd, ctx) {
    const out = [U.field('P1-P2', [cmd.p1, cmd.p2], cmd.p1 === 0 && cmd.p2 === 0 ? 'No further information' : 'RFU / proprietary')];
    if (cmd.ins === 0xc3) out.push(tlvData(cmd, ctx, null, 'Data'));
    else out.push(U.field('Data', cmd.data, cmd.data.length + ' bytes (part of a command APDU or data string)'));
    return out;
  }

  function decCreateFile(cmd, ctx) {
    const out = [];
    out.push(cmd.p1 === 0 ? U.field('P1', [cmd.p1], 'No information given') : Object.assign(fdbField(cmd.p1), { name: 'P1' }));
    out.push(U.field('P2', [cmd.p2], cmd.p2 === 0 ? 'No information given' : 'SFI ' + (cmd.p2 >> 3) + ((cmd.p2 & 7) ? ' (b3-b1 = ' + (cmd.p2 & 7) + ')' : '')));
    if (cmd.data.length) {
      const nodes = strictTlv(cmd.data);
      const parent = nodes && nodes.length && nodes[0].tag !== '62' ? '62' : null;
      out.push(tlvData(cmd, ctx, parent, 'Data: file control parameters'));
    }
    return out;
  }

  function decGenKeyPair(cmd, ctx) {
    const p1 = { 0x00: 'No information given', 0x80: 'Generate key pair', 0x81: 'Read existing public key' };
    const out = [
      U.field('P1', [cmd.p1], p1[cmd.p1] || 'RFU / proprietary', { note: 'ISO/IEC 7816-8; 80/81 as used e.g. by the OpenPGP card' }),
      U.field('P2', [cmd.p2], cmd.p2 === 0 ? 'No information given' : 'Key reference ' + H(cmd.p2)),
    ];
    if (cmd.data.length) out.push(tlvData(cmd, ctx, null, 'Data: control reference template'));
    return out;
  }

  function respGetChallenge(data) {
    return data.length ? [U.field('Challenge', data, data.length + ' bytes')] : null;
  }

  const VERIFY_SW = {
    '63CX': function (s1, s2) { return 'Verification failed: ' + (s2 & 0x0f) + ' tries remaining'; },
    '6983': 'Authentication method blocked (reference data / PIN blocked)',
    '6984': 'Reference data not usable',
  };

  const ISO_COMMANDS = [
    { ins: 0xa4, cla: 'any', name: 'SELECT', source: ISO4 + ' 11.2.2', decode: decSelect,
      statusWords: { '6A82': 'File or application not found', '6283': 'Selected file deactivated (e.g. application blocked)' } },
    { ins: 0xb0, cla: 'any', name: 'READ BINARY', source: ISO4 + ' 11.3.3', decode: decReadBinary },
    { ins: 0xb1, cla: 'iso', name: 'READ BINARY (odd INS)', source: ISO4 + ' 11.3.3', decode: decOddBinary },
    { ins: 0xd0, cla: 'iso', name: 'WRITE BINARY', source: ISO4 + ' 11.3.4', decode: decWriteBinary },
    { ins: 0xd1, cla: 'iso', name: 'WRITE BINARY (odd INS)', source: ISO4 + ' 11.3.4', decode: decOddBinary },
    { ins: 0xd6, cla: 'iso', name: 'UPDATE BINARY', source: ISO4 + ' 11.3.5', decode: decWriteBinary },
    { ins: 0xd7, cla: 'iso', name: 'UPDATE BINARY (odd INS)', source: ISO4 + ' 11.3.5', decode: decOddBinary },
    { ins: 0x0e, cla: 'iso', name: 'ERASE BINARY', source: ISO4 + ' 11.3.7', decode: decReadBinary },
    { ins: 0x0f, cla: 'iso', name: 'ERASE BINARY (odd INS)', source: ISO4 + ' 11.3.7', decode: decOddBinary },
    { ins: 0xa0, cla: 'iso', name: 'SEARCH BINARY', source: ISO4 + ' 11.3.6', decode: decWriteBinary },
    { ins: 0xa1, cla: 'iso', name: 'SEARCH BINARY (odd INS)', source: ISO4 + ' 11.3.6', decode: decOddBinary },
    { ins: 0xb2, cla: 'any', name: 'READ RECORD(S)', source: ISO4 + ' 11.4.3', decode: decReadRecord,
      statusWords: { '6A83': 'Record not found' } },
    { ins: 0xb3, cla: 'iso', name: 'READ RECORD(S) (odd INS)', source: ISO4 + ' 11.4.3', decode: decReadRecord },
    { ins: 0xd2, cla: 'iso', name: 'WRITE RECORD', source: ISO4 + ' 11.4.4', decode: decWriteRecord },
    { ins: 0xdc, cla: 'any', name: 'UPDATE RECORD', source: ISO4 + ' 11.4.5', decode: decWriteRecord },
    { ins: 0xdd, cla: 'iso', name: 'UPDATE RECORD (odd INS)', source: ISO4 + ' 11.4.5', decode: decWriteRecord },
    { ins: 0xe2, cla: 'iso', name: 'APPEND RECORD', source: ISO4 + ' 11.4.6', decode: decAppendRecord },
    { ins: 0x0c, cla: 'iso', name: 'ERASE RECORD(S)', source: ISO4 + ' 11.4.8', decode: decEraseRecord },
    { ins: 0xa2, cla: 'iso', name: 'SEARCH RECORD', source: ISO4 + ' 11.4.7', decode: decSearchRecord, decodeResponse: respSearchRecord },
    { ins: 0xca, cla: 'any', name: 'GET DATA', source: ISO4 + ' 11.5.3', decode: decGetData, decodeResponse: respGetData },
    { ins: 0xcb, cla: 'any', name: 'GET DATA (odd INS)', source: ISO4 + ' 11.5.3', decode: decGetDataOdd },
    { ins: 0xda, cla: 'any', name: 'PUT DATA', source: ISO4 + ' 11.5.4', decode: decPutData },
    { ins: 0xdb, cla: 'any', name: 'PUT DATA (odd INS)', source: ISO4 + ' 11.5.4', decode: decGetDataOdd },
    { ins: 0x20, cla: 'any', name: 'VERIFY', source: ISO4 + ' 11.5.6', decode: decVerify, statusWords: VERIFY_SW },
    { ins: 0x21, cla: 'iso', name: 'VERIFY (odd INS)', source: ISO4 + ' 11.5.6',
      decode: function (cmd, ctx) { return [U.field('P1', [cmd.p1]), refP2(cmd.p2), tlvData(cmd, ctx, null, 'Data')]; }, statusWords: VERIFY_SW },
    { ins: 0x24, cla: 'iso', name: 'CHANGE REFERENCE DATA', source: ISO4 + ' 11.5.7', decode: decChangeRef, statusWords: VERIFY_SW },
    { ins: 0x2c, cla: 'iso', name: 'RESET RETRY COUNTER', source: ISO4 + ' 11.5.10', decode: decResetRetry, statusWords: VERIFY_SW },
    { ins: 0x28, cla: 'iso', name: 'ENABLE VERIFICATION REQUIREMENT', source: ISO4 + ' 11.5.8', decode: decEnableDisable, statusWords: VERIFY_SW },
    { ins: 0x26, cla: 'iso', name: 'DISABLE VERIFICATION REQUIREMENT', source: ISO4 + ' 11.5.9', decode: decEnableDisable, statusWords: VERIFY_SW },
    { ins: 0x70, cla: 'any', name: 'MANAGE CHANNEL', source: ISO4 + ' 11.1.2', decode: decManageChannel, decodeResponse: respManageChannel },
    { ins: 0x22, cla: 'iso', name: 'MANAGE SECURITY ENVIRONMENT', source: ISO4 + ' 11.5.11', decode: decMse },
    { ins: 0x2a, cla: 'iso', name: 'PERFORM SECURITY OPERATION', source: 'ISO/IEC 7816-8', decode: decPso, decodeResponse: respPso },
    { ins: 0x88, cla: 'any', name: 'INTERNAL AUTHENTICATE', source: ISO4 + ' 11.5.12',
      decode: function (cmd, ctx) { return decAuth(cmd, ctx, 'Authentication-related data / challenge'); } },
    { ins: 0x82, cla: 'any', name: 'EXTERNAL AUTHENTICATE', source: ISO4 + ' 11.5.13', note: 'Also MUTUAL AUTHENTICATE',
      decode: function (cmd, ctx) { return decAuth(cmd, ctx, 'Authentication data'); } },
    { ins: 0x86, cla: 'iso', name: 'GENERAL AUTHENTICATE', source: ISO4 + ' 11.5.5', decode: decGenAuth },
    { ins: 0x87, cla: 'iso', name: 'GENERAL AUTHENTICATE (odd INS)', source: ISO4 + ' 11.5.5', decode: decGenAuth },
    { ins: 0x84, cla: 'any', name: 'GET CHALLENGE', source: ISO4 + ' 11.5.2', decode: decGetChallenge, decodeResponse: respGetChallenge },
    { ins: 0xc0, cla: 'any', name: 'GET RESPONSE', source: ISO4 + ' 11.6.2', decode: decGetResponse },
    { ins: 0xc2, cla: 'iso', name: 'ENVELOPE', source: ISO4 + ' 11.6.3', decode: decEnvelope },
    { ins: 0xc3, cla: 'iso', name: 'ENVELOPE (odd INS)', source: ISO4 + ' 11.6.3', decode: decEnvelope },
    { ins: 0x44, cla: 'iso', name: 'ACTIVATE FILE', source: 'ISO/IEC 7816-9', decode: decFileOp },
    { ins: 0x04, cla: 'iso', name: 'DEACTIVATE FILE', source: 'ISO/IEC 7816-9', decode: decFileOp },
    { ins: 0xe6, cla: 'iso', name: 'TERMINATE DF', source: 'ISO/IEC 7816-9', decode: decFileOp },
    { ins: 0xe8, cla: 'iso', name: 'TERMINATE EF', source: 'ISO/IEC 7816-9', decode: decFileOp },
    { ins: 0xfe, cla: 'iso', name: 'TERMINATE CARD USAGE', source: 'ISO/IEC 7816-9', decode: decGetResponse },
    { ins: 0xe0, cla: 'iso', name: 'CREATE FILE', source: 'ISO/IEC 7816-9', decode: decCreateFile },
    { ins: 0xe4, cla: 'iso', name: 'DELETE FILE', source: 'ISO/IEC 7816-9', decode: decFileOp },
    { ins: 0x46, cla: 'iso', name: 'GENERATE ASYMMETRIC KEY PAIR', source: 'ISO/IEC 7816-8', decode: decGenKeyPair },
    { ins: 0x47, cla: 'iso', name: 'GENERATE ASYMMETRIC KEY PAIR (odd INS)', source: 'ISO/IEC 7816-8', decode: decGenKeyPair },
    { ins: 0x10, cla: 'iso', name: 'PERFORM SCQL OPERATION', source: 'ISO/IEC 7816-7' },
    { ins: 0x12, cla: 'iso', name: 'PERFORM TRANSACTION OPERATION', source: 'ISO/IEC 7816-7' },
    { ins: 0x14, cla: 'iso', name: 'PERFORM USER OPERATION', source: 'ISO/IEC 7816-7' },
  ];

  // ---------------------------------------------------------------- ISO tags

  const T = function (name, format, decode, source) {
    const d = { name: name, format: format || 'b', source: source || ISO4 };
    if (decode) d.decode = decode;
    return d;
  };
  const C = function (name, source) { return { name: name, format: 'b', source: source || ISO4 }; };

  function decPath(v) { return { value: fidPath(v) }; }
  function decUint(v) { return { value: U.uint(v) + ' bytes' }; }
  function decTagList(v, ctx) {
    const children = [];
    let pos = 0;
    while (pos < v.length) {
      const s = pos;
      if ((v[pos++] & 0x1f) === 0x1f) { while (pos < v.length && (v[pos] & 0x80)) pos++; pos++; }
      if (pos > v.length) { children.push(errField('Truncated tag', 'Truncated tag', v.subarray(s))); break; }
      const tag = hex(v.subarray(s, pos));
      const def = ctx.lookupTag(tag);
      children.push(U.field(def ? def.name : 'Unknown tag', tag, null, { tag: tag }));
    }
    return { value: children.length + ' tag(s)', children: children };
  }

  function decStatusInfo(v, ctx) {
    const children = [];
    if (v.length === 1 || v.length === 3) children.push(U.field('Life cycle status', [v[0]], lcsText(v[0])));
    if (v.length >= 2) {
      const sw = v.subarray(v.length - 2);
      children.push(U.field('Status word', sw, swMeaningOnly(ctx, sw[0], sw[1])));
    }
    return { children: children };
  }

  function swMeaningOnly(ctx, s1, s2) {
    const t = U.matchPattern(ISO_SW, H(s1) + H(s2));
    return typeof t === 'function' ? t(s1, s2) : t || 'Unknown';
  }

  function decOidTag(v) {
    const r = decodeOid(v);
    if (r.error) return { severity: 'error', note: r.error };
    return { value: r.oid + (KNOWN_OIDS[r.oid] ? ' (' + KNOWN_OIDS[r.oid] + ')' : '') };
  }

  function decLanguage(v) {
    const s = U.ascii(v);
    const parts = s.match(/.{1,2}/g) || [];
    return { value: parts.join(', '), note: 'ISO 639-1 language codes in order of preference' };
  }

  function decExtLen(v, ctx) {
    const children = ctx.describeTlv(v, '7F66');
    const ints = children.filter(function (c) { return c.tag === '02'; });
    if (ints[0]) ints[0].name = 'Maximum number of bytes in command APDU';
    if (ints[1]) ints[1].name = 'Maximum number of bytes in response APDU';
    return { children: children };
  }

  function decSmPadding(v) {
    if (!v.length) return { severity: 'error', note: 'Empty' };
    const p = v[0];
    const t = p === 0x00 ? 'No further indication' : p === 0x01 ? 'Padding per ISO/IEC 9797-1 method 2 (80 00..)' : p === 0x02 ? 'No padding' : (p & 0xf0) === 0x10 ? 'Padding for proprietary key/algorithm' : 'RFU / proprietary';
    return { value: 'Padding indicator ' + H(p) + ' (' + t + '), cryptogram ' + (v.length - 1) + ' bytes' };
  }

  const ISO_TAGS = {
    '01': T('BOOLEAN', 'b', function (v) { return { value: v.length === 1 ? (v[0] ? 'TRUE' : 'FALSE') : hex(v) }; }, 'X.690'),
    '02': T('INTEGER', 'b', function (v) { return { value: intValue(v) }; }, 'X.690'),
    '03': T('BIT STRING', 'b', null, 'X.690'),
    '04': T('OCTET STRING', 'b', null, 'X.690'),
    '05': T('NULL', 'b', null, 'X.690'),
    '06': T('Object identifier', 'b', decOidTag, 'X.690'),
    '0C': T('UTF8String', 'b', function (v) { return { value: Codec.bytesToText(v) }; }, 'X.690'),
    '13': T('PrintableString', 'an', null, 'X.690'),
    '16': T('IA5String', 'ans', null, 'X.690'),
    '17': T('UTCTime', 'ans', null, 'X.690'),
    '18': T('GeneralizedTime', 'ans', null, 'X.690'),
    '30': C('SEQUENCE', 'X.690'),
    '31': C('SET', 'X.690'),
    '41': T('Country code and national data', 'n'),
    '42': T('Issuer identification number', 'cn'),
    '43': T('Card service data', 'b', function (v) { return v.length ? { children: [cardServiceField(v[0])] } : null; }),
    '44': T('Initial access data'),
    '45': T("Card issuer's data"),
    '46': T('Pre-issuing data'),
    '47': T('Card capabilities', 'b', function (v) { return { children: cardCapabilitiesFields(v) }; }),
    '48': T('Status information', 'b', decStatusInfo),
    '4D': C('Extended header list'),
    '4F': T('Application identifier (AID)', 'b', aidInfo),
    '50': T('Application label', 'ans'),
    '51': T('Path', 'b', decPath),
    '52': T('Command to perform', 'b', function (v, ctx) { const f = ctx.decodeCommand(v); return { value: f.value, children: stripPositions(f.children) }; }),
    '53': T('Discretionary data'),
    '54': T('Offset data object', 'b', function (v) { return { value: 'Offset ' + U.uint(v) }; }),
    '5C': T('Tag list', 'b', decTagList),
    '5D': T('Header list'),
    '5E': T('Login data'),
    '5F20': T('Cardholder name', 'ans'),
    '5F24': T('Expiration date', 'b', function (v) { return { value: dateValue(v) }; }),
    '5F25': T('Effective date', 'b', function (v) { return { value: dateValue(v) }; }),
    '5F28': T('Issuer country code', 'n'),
    '5F29': T('Interchange profile'),
    '5F2D': T('Language preference', 'an', decLanguage),
    '5F37': T('Signature'),
    '5F4C': T('Certificate holder authorization'),
    '5F4E': T('Certificate content'),
    '5F50': T('Uniform resource locator', 'ans'),
    '5F52': T('Historical bytes', 'b', function (v, ctx) { const f = ctx.decodeAs('historical', v); return { value: f.value, children: f.children }; }),
    '61': C('Application template'),
    '62': C('File control parameters (FCP template)'),
    '63': C('Wrapper'),
    '64': C('File management data (FMD template)'),
    '65': C('Cardholder related data'),
    '66': C('Card data'),
    '67': C('Authentication data'),
    '68': C('Special user requirements'),
    '6A': C('Login template'),
    '6E': C('Application related data'),
    '6F': C('File control information (FCI template)'),
    '73': C('Discretionary data objects'),
    '7B': C('Security environment template'),
    '7C': C('Dynamic authentication template'),
    '7D': C('Secure messaging template'),
    '7E': C('Interindustry template for nesting'),
    '7F20': C('Display control template'),
    '7F21': C('Cardholder certificate'),
    '7F2E': C('Biometric data template'),
    '7F49': C('Cardholder public key template'),
    '7F4C': C('Certificate holder authorization template'),
    '7F4E': C('Certificate body'),
    '7F60': C('Biometric information template group template'),
    '7F61': C('Biometric information template'),
    '7F66': T('Extended length information', 'b', decExtLen),
    '84': T('DF name', 'b', aidInfo),
    '87': T('Application priority indicator', 'b', null, 'ISO/IEC 7816 application template / EMV Book 1'),
    '88': T('Short EF identifier (SFI)', 'b', function (v) { return v.length === 1 ? { value: 'SFI ' + v[0] } : null; }, 'EMV Book 1 / ISO/IEC 7816-4'),
    'A4': C('Control reference template for authentication (AT)'),
    'A6': C('Control reference template for key agreement (KAT)'),
    'A5': C('Proprietary information (BER-TLV)'),
    'AA': C('Control reference template for hash-code (HT)'),
    'B4': C('Control reference template for cryptographic checksum (CCT)'),
    'B6': C('Control reference template for digital signature (DST)'),
    'B8': C('Control reference template for confidentiality (CT)'),
  };

  const FCP_CTX = {
    '80': T('Number of data bytes in the file (excluding structural information)', 'b', decUint),
    '81': T('Number of data bytes in the file (including structural information)', 'b', decUint),
    '82': T('File descriptor', 'b', decodeFileDescriptor),
    '83': T('File identifier', 'b', function (v) { return { value: fidText(hex(v)) }; }),
    '84': T('DF name', 'b', aidInfo),
    '85': T('Proprietary information (not BER-TLV)'),
    '86': T('Security attribute in proprietary format'),
    '87': T('Identifier of an EF containing an extension of the FCI'),
    '88': T('Short EF identifier', 'b', sfiFcp),
    '8A': T('Life cycle status byte', 'b', function (v) { return v.length ? { value: lcsText(v[0]), note: ISO4 + ' Table 15' } : null; }),
    '8B': T('Security attribute referencing the expanded format', 'b', function (v) {
      if (v.length < 3) return null;
      return { value: 'EF.ARR ' + hex(v.subarray(0, 2)) + ', record/SE data ' + hex(v.subarray(2)) };
    }),
    '8C': T('Security attribute in compact format', 'b', decodeCompactSecurity),
    '8D': T('Identifier of an EF containing security environment templates'),
    '8E': T('Channel security attribute'),
    'A0': C('Security attribute template for data objects'),
    'A1': C('Security attribute template in proprietary format'),
    'A2': C('Template of pairs of SFI (88) and path (51)'),
    'A5': C('Proprietary information (BER-TLV)'),
    'AB': C('Security attribute template in expanded format'),
    'AC': C('Cryptographic mechanism identifier template'),
    'C6': C('PIN status template DO', 'ETSI TS 102 221'),
  };
  // FCI 6F may carry FCP objects; only the ones that cannot clash with EMV FCI content.
  const FCI_CTX = {};
  ['80', '81', '82', '83', '8A', '8B', '8C', '86', 'AB', 'C6'].forEach(function (k) { FCI_CTX[k] = FCP_CTX[k]; });

  const CRT_CTX = {
    '80': T('Cryptographic mechanism reference'),
    '81': T('File reference (file identifier or path)', 'b', decPath),
    '82': T('DF name', 'b', aidInfo),
    '83': T('Key reference (direct use)'),
    '84': T('Key reference (for computing a session key / private key)'),
    '87': T('Initial check block / initial chaining value'),
    '90': T('Hash-code'),
    '91': T('Random number'),
    '92': T('Time stamp'),
    '93': T('Digital signature counter'),
    '94': T('Challenge or data element for deriving a key'),
    '95': T('Usage qualifier byte', 'b', function (v) {
      if (!v.length) return null;
      return { bits: U.bitmap([v[0]], [[
        { mask: 0x80, text: 'Verification, encipherment, external authentication, key agreement' },
        { mask: 0x40, text: 'Computation, decipherment, internal authentication, key agreement' },
        { mask: 0x20, text: 'Secure messaging in response data field' },
        { mask: 0x10, text: 'Secure messaging in command data field' },
        { mask: 0x08, text: 'User authentication, knowledge based' },
        { mask: 0x04, text: 'User authentication, biometric based' },
        { mask: 0x03, rfu: true },
      ]]) };
    }),
  };

  const SM_CTX = {
    '80': T('SM: plain value (not BER-TLV)'),
    '81': T('SM: plain value (not BER-TLV)'),
    '82': T('SM: cryptogram (plain value BER-TLV, including SM DOs)'),
    '83': T('SM: cryptogram (plain value BER-TLV, including SM DOs)'),
    '84': T('SM: cryptogram (plain value BER-TLV, not including SM DOs)'),
    '85': T('SM: cryptogram (plain value BER-TLV, not including SM DOs)'),
    '86': T('SM: padding-content indicator + cryptogram (plain value not BER-TLV)', 'b', decSmPadding),
    '87': T('SM: padding-content indicator + cryptogram (plain value not BER-TLV)', 'b', decSmPadding),
    '89': T('SM: command header (CLA INS P1 P2)'),
    '8E': T('SM: cryptographic checksum (MAC)'),
    '90': T('SM: hash-code'),
    '91': T('SM: hash-code'),
    '92': T('SM: certificate'),
    '93': T('SM: certificate'),
    '94': T('SM: security environment identifier'),
    '95': T('SM: security environment identifier'),
    '96': T('SM: Le of the unsecured command', 'b', function (v) { return { value: 'Le = ' + (U.uint(v) || (v.length === 2 ? 65536 : 256)) }; }),
    '97': T('SM: Le of the unsecured command', 'b', function (v) { return { value: 'Le = ' + (U.uint(v) || (v.length === 2 ? 65536 : 256)) }; }),
    '99': T('SM: processing status (SW1-SW2)', 'b', function (v, ctx) { return v.length === 2 ? { value: swMeaningOnly(ctx, v[0], v[1]) } : null; }),
    '9A': T('SM: input data element for computing a digital signature'),
    '9B': T('SM: input data element for computing a digital signature'),
    '9C': T('SM: public key'),
    '9D': T('SM: public key'),
    '9E': T('SM: digital signature'),
  };

  const PUBKEY_CTX = {
    '06': ISO_TAGS['06'],
    '81': T('Modulus (RSA) / prime p (ECC)', 'b', function (v) { return { value: (v.length * 8) + ' bits' }; }, 'ISO/IEC 7816-8'),
    '82': T('Public exponent (RSA) / coefficient a (ECC)', 'b', function (v) { return v.length <= 4 ? { value: String(U.uint(v)) } : null; }, 'ISO/IEC 7816-8'),
    '83': T('Coefficient b (ECC)', 'b', null, 'ISO/IEC 7816-8'),
    '84': T('Generator G (ECC)', 'b', null, 'ISO/IEC 7816-8'),
    '85': T('Order r of G (ECC)', 'b', null, 'ISO/IEC 7816-8'),
    '86': T('Public point Y (ECC)', 'b', null, 'ISO/IEC 7816-8'),
    '87': T('Cofactor f (ECC)', 'b', function (v) { return { value: String(U.uint(v)) }; }, 'ISO/IEC 7816-8'),
  };

  const CERT_CTX = {
    '5F29': T('Certificate profile identifier', 'b', function (v) { return { value: String(U.uint(v)) }; }),
    '42': T('Certification authority reference', 'ans'),
    '5F20': T('Certificate holder reference', 'ans'),
    '7F49': C('Public key'),
    '7F4C': C('Certificate holder authorization template'),
    '5F25': ISO_TAGS['5F25'],
    '5F24': ISO_TAGS['5F24'],
    '65': C('Certificate extensions'),
  };

  const DYNAUTH_CTX = {
    '80': T('Witness'), '81': T('Challenge'), '82': T('Response'), '83': T('Committed challenge'),
    '84': T('Authentication code'), '85': T('Exponential'), 'A0': C('Identification data template'),
  };

  const ISO_MODULE = {
    id: 'iso',
    name: 'ISO/IEC 7816-4',
    tags: ISO_TAGS,
    contextTags: {
      '62': FCP_CTX,
      '6F': FCI_CTX,
      '7D': SM_CTX,
      'A4': CRT_CTX, 'A6': CRT_CTX, 'AA': CRT_CTX, 'B4': CRT_CTX, 'B6': CRT_CTX, 'B8': CRT_CTX,
      '7F49': PUBKEY_CTX,
      '7F21': CERT_CTX,
      '7F4E': CERT_CTX,
      '7C': DYNAUTH_CTX,
      '7F66': { '02': T('Maximum length', 'b', function (v) { return { value: intValue(v) + ' bytes' }; }) },
    },
    commands: ISO_COMMANDS,
    statusWords: ISO_SW,
    decoders: {},
  };

  // ---------------------------------------------------------------- ATR / historical bytes (ISO 7816-3 / -4)

  const FI_TABLE = { 0: [372, 4], 1: [372, 5], 2: [558, 6], 3: [744, 8], 4: [1116, 12], 5: [1488, 16], 6: [1860, 20],
    9: [512, 5], 10: [768, 7.5], 11: [1024, 10], 12: [1536, 15], 13: [2048, 20] };
  const DI_TABLE = { 1: 1, 2: 2, 3: 4, 4: 8, 5: 16, 6: 32, 7: 64, 8: 12, 9: 20 };

  function ifaceField(letter, i, b, prevT) {
    const name = letter + i;
    if (i === 1 && letter === 'TA') {
      const fi = FI_TABLE[b >> 4];
      const di = DI_TABLE[b & 0x0f];
      const f = U.field(name, [b], (fi ? 'Fi=' + fi[0] + ', fmax=' + fi[1] + ' MHz' : 'Fi RFU (' + (b >> 4) + ')') + '; ' + (di ? 'Di=' + di : 'Di RFU (' + (b & 0x0f) + ')'),
        { note: 'Clock rate conversion / baud rate adjustment (' + ISO3 + ' Tables 7-8)' });
      if (fi && di) appendNote(f, 'Max ' + Math.round(fi[1] * 1e6 * di / fi[0]) + ' bit/s at fmax; ' + Math.round(3.5712e6 * di / fi[0]) + ' bit/s at 3.5712 MHz.');
      else f.severity = 'warn';
      return f;
    }
    if (i === 1 && letter === 'TB') return U.field(name, [b], b === 0 ? 'VPP not connected' : 'Deprecated programming voltage parameters', { note: 'TB1 deprecated in ' + ISO3 + ':2006; should be 00' });
    if (i === 1 && letter === 'TC') {
      return U.field(name, [b], b === 0xff ? 'N=255: minimum guard time (12 etu for T=0, 11 etu for T=1)' : 'Extra guard time N=' + b + ' etu');
    }
    if (i === 2 && letter === 'TA') {
      return bitsField(name, b, [
        { mask: 0x80, text: 'Unable to change mode (else capable to change to negotiable mode)' },
        { mask: 0x60, rfu: true },
        { mask: 0x10, text: 'Parameters defined implicitly (else by TA1)' },
        { mask: 0x0f, text: 'Protocol T', values: numValues(0x0f) },
      ], 'Specific mode, T=' + (b & 0x0f) + ((b & 0x80) ? ', unable to change' : ', capable to change') + ((b & 0x10) ? ', implicit parameters' : ', parameters from TA1'));
    }
    if (i === 2 && letter === 'TB') return U.field(name, [b], 'Deprecated programming voltage PI2', { note: 'Deprecated in ' + ISO3 + ':2006' });
    if (i === 2 && letter === 'TC') return U.field(name, [b], 'T=0 waiting time integer WI=' + b + (b === 0 ? ' (invalid)' : ''), { note: 'WT = WI x 960 x Fi/f (default WI=10)', severity: b === 0 ? 'error' : undefined });
    if (prevT === 1) {
      if (letter === 'TA') return U.field(name, [b], 'T=1 IFSC = ' + b + ' bytes', (b === 0 || b === 0xff) ? { severity: 'error', note: 'IFSC 00 and FF are invalid' } : null);
      if (letter === 'TB') {
        const bwi = b >> 4;
        const cwi = b & 0x0f;
        return U.field(name, [b], 'T=1 BWI=' + bwi + ', CWI=' + cwi, { note: 'CWT = (11 + 2^' + cwi + ') = ' + (11 + Math.pow(2, cwi)) + ' etu; BWT = 11 etu + 2^' + bwi + ' x 960 x 372/f' + (bwi > 9 ? '; BWI > 9 is RFU' : ''), severity: bwi > 9 ? 'warn' : undefined });
      }
      if (letter === 'TC') return U.field(name, [b], 'T=1 error detection: ' + ((b & 1) ? 'CRC' : 'LRC'), b & 0xfe ? { severity: 'warn', note: 'b8-b2 RFU' } : null);
    }
    if (prevT === 15) {
      if (letter === 'TA') {
        const cs = { 0: 'clock stop not supported', 1: 'clock stop in state L', 2: 'clock stop in state H', 3: 'clock stop, no preference' }[b >> 6];
        const cls = [];
        if (b & 1) cls.push('A (5 V)');
        if (b & 2) cls.push('B (3 V)');
        if (b & 4) cls.push('C (1.8 V)');
        return U.field(name, [b], 'T=15: ' + cs + '; class ' + (cls.join(', ') || 'none'), (b & 0x38) ? { severity: 'warn', note: 'Class indicator bits b6-b4 RFU' } : null);
      }
      if (letter === 'TB') return U.field(name, [b], b === 0 ? 'T=15: SPU not used' : (b & 0x80) ? 'T=15: SPU proprietary use' : 'T=15: SPU standard use (' + H(b & 0x7f) + ')');
      return U.field(name, [b], 'T=15 global interface byte (RFU)');
    }
    return U.field(name, [b], 'Specific to T=' + prevT);
  }

  // Explicit byte position (absolute within the ATR) so the UI does not have to search for repeated bytes.
  // Embedded decodes: explicit positions are relative to their own root, so drop them (the UI then searches by hex).
  function stripPositions(fields) {
    if (typeof U.stripPos === 'function') return U.stripPos(fields);
    (function walk(f) {
      if (Array.isArray(f)) { f.forEach(walk); return; }
      if (!f || typeof f !== 'object') return;
      delete f.offset; delete f.length; delete f.valueOffset; delete f.valueLength;
      if (f.children) walk(f.children);
    })(fields);
    return fields;
  }

  function atPos(f, offset, length) {
    if (f && typeof f === 'object' && length > 0) { f.offset = offset; f.length = length; }
    return f;
  }

  // Inverse convention (ISO/IEC 7816-3 8.1): bits are sent most significant first and logic 1 is state L.
  // Converting a byte read with the direct convention = reverse the bit order and complement.
  function inverseByte(b) {
    let r = 0;
    for (let i = 0; i < 8; i++) if (b & (1 << i)) r |= 0x80 >> i;
    return (~r) & 0xff;
  }
  function inverseBytes(bytes) {
    const out = new Uint8Array(bytes.length);
    for (let i = 0; i < bytes.length; i++) out[i] = inverseByte(bytes[i]);
    return out;
  }

  function parseAtr(bytes) {
    const res = { children: [], consistent: true, protocols: [], tckOk: null, severity: undefined, historical: null };
    const fail = function (f) { res.children.push(f); res.consistent = false; res.severity = 'error'; return res; };
    if (bytes.length < 2) return fail(errField('ATR', 'ATR needs at least TS and T0'));
    const ts = bytes[0];
    if (ts === 0x3b) res.children.push(atPos(U.field('TS', [ts], 'Direct convention'), 0, 1));
    else if (ts === 0x3f) {
      res.children.push(atPos(U.field('TS', [ts], 'Inverse convention', {
        note: 'Inverse convention (' + ISO3 + ' 8.1): logic 1 is state L and bit b8 is transmitted first. ' +
          'Each byte of the card is the bit-reversed complement of what a direct-convention receiver reads (TS 3F is seen as 03 on the line).',
      }), 0, 1));
    } else { res.children.push(atPos(U.field('TS', [ts], 'Invalid initial character', { severity: 'error', note: 'TS must be 3B (direct) or 3F (inverse)' }), 0, 1)); res.consistent = false; res.severity = 'error'; }
    res.convention = ts === 0x3f ? 'inverse' : 'direct';
    const t0 = bytes[1];
    let y = t0 >> 4;
    const k = t0 & 0x0f;
    const pres = function (yy) { return ['TA', 'TB', 'TC', 'TD'].filter(function (x, j) { return yy & (1 << j); }); };
    res.children.push(atPos(U.field('T0', [t0], 'Y1: ' + (pres(y).map(function (x) { return x + '1'; }).join(' ') || 'none') + '; K = ' + k + ' historical bytes'), 1, 1));
    let pos = 2;
    let i = 1;
    let prevT = null;
    let tckRequired = false;
    for (;;) {
      const letters = ['TA', 'TB', 'TC'];
      for (let j = 0; j < 3; j++) {
        if (!(y & (1 << j))) continue;
        if (pos >= bytes.length) return fail(errField(letters[j] + i, 'ATR truncated: ' + letters[j] + i + ' missing'));
        res.children.push(atPos(ifaceField(letters[j], i, bytes[pos], prevT), pos, 1));
        pos++;
      }
      if (!(y & 0x08)) break;
      if (pos >= bytes.length) return fail(errField('TD' + i, 'ATR truncated: TD' + i + ' missing'));
      const td = bytes[pos++];
      const t = td & 0x0f;
      if (t !== 0) tckRequired = true;
      if (t !== 15 && res.protocols.indexOf(t) === -1) res.protocols.push(t);
      res.children.push(atPos(U.field('TD' + i, [td], (t === 15 ? 'T=15 (global interface bytes follow)' : 'Protocol T=' + t + (t > 1 && t < 15 ? ' (RFU)' : '')) +
        '; Y' + (i + 1) + ': ' + (pres(td >> 4).map(function (x) { return x + (i + 1); }).join(' ') || 'none')), pos - 1, 1));
      y = td >> 4;
      prevT = t;
      i++;
    }
    if (!res.protocols.length) res.protocols.push(0);
    if (pos + k > bytes.length) {
      res.children.push(atPos(errField('Historical bytes', 'ATR truncated: ' + k + ' historical bytes announced, ' + (bytes.length - pos) + ' present', bytes.subarray(pos)), pos, bytes.length - pos));
      res.consistent = false;
      res.severity = 'error';
      return res;
    }
    const hist = bytes.subarray(pos, pos + k);
    res.historical = hist;
    if (k) res.children.push(atPos(decodeHistorical(hist), pos, k));
    pos += k;
    if (tckRequired) {
      if (pos >= bytes.length) return fail(errField('TCK', 'TCK missing (required because a protocol other than T=0 is indicated)'));
      let x = 0;
      for (let j = 1; j <= pos; j++) x ^= bytes[j];
      res.tckOk = x === 0;
      res.children.push(atPos(U.field('TCK', [bytes[pos]], res.tckOk ? 'Check byte correct' : 'Check byte wrong (expected ' + H(x ^ bytes[pos]) + ')',
        res.tckOk ? { note: 'XOR of T0..TCK = 00' } : { severity: 'error' }), pos, 1));
      if (!res.tckOk) res.severity = 'error';
      pos++;
    }
    if (pos < bytes.length) {
      res.children.push(atPos(U.field('Extra bytes', bytes.subarray(pos), null, { severity: 'warn', note: 'Bytes after the end of the ATR' + (!tckRequired && bytes.length - pos === 1 ? ' (TCK is not expected when only T=0 is indicated)' : '') }), pos, bytes.length - pos));
      res.consistent = false;
      res.severity = worse(res.severity, 'warn');
    }
    return res;
  }

  // Pick the reading of an ATR: as given, or after inverse-convention conversion.
  //   TS = 03: raw line bytes of an inverse-convention card read with the direct convention -> convert every byte.
  //   TS = 3F: normally already converted (what readers report); if that reading is inconsistent but converting
  //            the bytes after TS gives a consistent ATR, the input mixed a converted TS with raw bytes.
  function readAtr(bytes) {
    if (bytes.length >= 2 && bytes[0] === 0x03) {
      const conv = inverseBytes(bytes);
      const r = parseAtr(conv);
      if (r.consistent || !parseAtr(bytes).consistent) {
        return { r: r, conv: conv, note: 'TS = 03: raw inverse-convention bytes (read with the direct convention). Each byte was converted (bit order reversed and complemented) before decoding; TS becomes 3F.' };
      }
    }
    const r = parseAtr(bytes);
    if (bytes[0] === 0x3f && bytes.length >= 2) {
      if (r.consistent && r.tckOk !== false) return { r: r, note: 'Inverse convention: the bytes look already converted (as reported by most readers) and were decoded as given.' };
      const conv = new Uint8Array(bytes.length);
      conv[0] = 0x3f;
      conv.set(inverseBytes(bytes.subarray(1)), 1);
      const rc = parseAtr(conv);
      if (rc.consistent && rc.tckOk !== false) {
        return { r: rc, conv: conv, note: 'Inverse convention: decoding the bytes as given is inconsistent, but after converting each byte after TS (bit order reversed and complemented) the ATR is consistent; decoded the converted bytes.' };
      }
      return { r: r, note: 'Inverse convention: decoded as given (assumed already converted); converting the bytes did not give a consistent ATR either.' };
    }
    return { r: r };
  }

  function decodeAtr(bytes) {
    const rd = readAtr(bytes);
    const r = rd.r;
    const f = U.field('ATR', bytes, (r.convention ? r.convention + ' convention; ' : '') + 'protocols ' + r.protocols.map(function (t) { return 'T=' + t; }).join(', ') +
      (r.historical ? '; ' + r.historical.length + ' historical bytes' : ''), { note: ISO3 + ' 8.2', children: r.children });
    if (rd.note) appendNote(f, '— ' + rd.note);
    if (rd.conv) {
      f.converted = hex(rd.conv);
      f.children.unshift(U.field('Converted ATR (inverse convention)', null, hex(rd.conv), {
        note: 'Byte values after inverse-convention conversion; the fields below show converted values at the positions of the input bytes',
      }));
    }
    if (r.severity) f.severity = r.severity;
    return f;
  }

  const COMPACT_TAGS = {
    1: 'Country code and national data', 2: 'Issuer identification number', 3: 'Card service data', 4: 'Initial access data',
    5: "Card issuer's data", 6: 'Pre-issuing data', 7: 'Card capabilities', 8: 'Status indicator', 0xf: 'Application identifier',
  };

  const PCSC_STANDARDS = {
    0x00: 'No information', 0x01: 'ISO 14443 A, part 1', 0x02: 'ISO 14443 A, part 2', 0x03: 'ISO 14443 A, part 3',
    0x05: 'ISO 14443 B, part 1', 0x06: 'ISO 14443 B, part 2', 0x07: 'ISO 14443 B, part 3', 0x09: 'ISO 15693, part 1',
    0x0a: 'ISO 15693, part 2', 0x0b: 'ISO 15693, part 3', 0x0c: 'ISO 15693, part 4', 0x0d: 'Contact (7816-10) I2C',
    0x0e: 'Contact (7816-10) extended I2C', 0x0f: 'Contact (7816-10) 2WBP', 0x10: 'Contact (7816-10) 3WBP', 0x11: 'FeliCa',
    0x40: 'Low frequency contactless cards',
  };
  const PCSC_NAMES = {
    0x0001: 'MIFARE Classic 1K', 0x0002: 'MIFARE Classic 4K', 0x0003: 'MIFARE Ultralight', 0x0004: 'SLE55R_XXXX',
    0x0006: 'SR176', 0x0007: 'SRI X4K', 0x0008: 'AT88RF020', 0x0009: 'AT88SC0204CRF', 0x000a: 'AT88SC0808CRF',
    0x000b: 'AT88SC1616CRF', 0x000c: 'AT88SC3216CRF', 0x000d: 'AT88SC6416CRF', 0x000e: 'SRF55V10P', 0x000f: 'SRF55V02P',
    0x0010: 'SRF55V10S', 0x0011: 'SRF55V02S', 0x0012: 'TAG-IT', 0x0013: 'LRI512', 0x0014: 'ICODE SLI', 0x0015: 'TEMPSENS',
    0x0016: 'I.CODE1', 0x0017: 'PicoPass 2K', 0x0018: 'PicoPass 2KS', 0x0019: 'PicoPass 16K', 0x001a: 'PicoPass 16KS',
    0x001b: 'PicoPass 16K (8x2)', 0x001c: 'PicoPass 16KS (8x2)', 0x001d: 'PicoPass 32KS (16+16)', 0x001e: 'PicoPass 32KS (16+8x2)',
    0x001f: 'PicoPass 32KS (8x2+16)', 0x0020: 'PicoPass 32KS (8x2+8x2)', 0x0021: 'LRI64', 0x0022: 'I.CODE UID',
    0x0023: 'I.CODE EPC', 0x0024: 'LRI12', 0x0025: 'LRI128', 0x0026: 'MIFARE Mini',
  };

  function pcscAid(v) {
    const children = [U.field('RID', v.subarray(0, 5), hex(v.subarray(0, 5)) === 'A000000306' ? 'PC/SC Workgroup' : hex(v.subarray(0, 5)))];
    let value = 'AID ' + hex(v);
    if (hex(v.subarray(0, 5)) === 'A000000306' && v.length >= 8) {
      const ss = v[5];
      const nn = (v[6] << 8) | v[7];
      children.push(U.field('Standard (SS)', [ss], PCSC_STANDARDS[ss] || 'RFU / unknown'));
      children.push(U.field('Card name (NN)', v.subarray(6, 8), PCSC_NAMES[nn] || 'Unknown / not in table'));
      if (v.length > 8) children.push(U.field('RFU', v.subarray(8)));
      value = 'PC/SC storage card: ' + (PCSC_NAMES[nn] || 'card name ' + H(v[6]) + H(v[7])) + ', ' + (PCSC_STANDARDS[ss] || 'standard ' + H(ss));
    }
    return { value: value, children: children, note: 'PC/SC Part 3: contactless storage card ATR (BER tag 4F inside historical bytes)' };
  }

  function compactTlvFields(bytes, ctxSw) {
    const out = [];
    let pos = 0;
    while (pos < bytes.length) {
      const b = bytes[pos];
      // PC/SC Part 3: '4F' BER-TLV AID with explicit length byte (does not fit as compact-TLV).
      if (b === 0x4f && pos + 1 < bytes.length && pos + 1 + 15 > bytes.length && pos + 2 + bytes[pos + 1] <= bytes.length) {
        const len = bytes[pos + 1];
        const v = bytes.subarray(pos + 2, pos + 2 + len);
        out.push(Object.assign(U.field('Application identifier (PC/SC)', v), { tag: '4F' }, pcscAid(v)));
        pos += 2 + len;
        continue;
      }
      const tag = b >> 4;
      const len = b & 0x0f;
      if (pos + 1 + len > bytes.length) {
        out.push(errField('Compact-TLV', 'Object ' + H(b) + ' declares ' + len + ' bytes but only ' + (bytes.length - pos - 1) + ' remain', bytes.subarray(pos)));
        break;
      }
      const v = bytes.subarray(pos + 1, pos + 1 + len);
      const name = COMPACT_TAGS[tag] || 'RFU compact tag ' + tag.toString(16).toUpperCase();
      const f = U.field(name, v, null, { tag: H(b) });
      if (tag === 1 || tag === 2) f.value = U.cn(v);
      else if (tag === 3 && len >= 1) f.children = [cardServiceField(v[0])];
      else if (tag === 7) f.children = cardCapabilitiesFields(v);
      else if (tag === 8) {
        f.children = [];
        if (len === 1 || len === 3) f.children.push(U.field('Life cycle status', [v[0]], lcsText(v[0])));
        if (len >= 2) f.children.push(U.field('Status word', v.subarray(len - 2), ctxSw(v[len - 2], v[len - 1])));
      } else if (tag === 0xf) Object.assign(f, aidInfo(v));
      else if (U.isPrintable(v)) f.value = '"' + U.ascii(v) + '"';
      if (!COMPACT_TAGS[tag]) f.severity = 'warn';
      out.push(f);
      pos += 1 + len;
    }
    return out;
  }

  function isoSwText(s1, s2) {
    const t = U.matchPattern(ISO_SW, H(s1) + H(s2));
    return typeof t === 'function' ? t(s1, s2) : t || 'Unknown status';
  }

  function decodeHistorical(bytes) {
    const f = U.field('Historical bytes', bytes, null, { children: [], note: ISO4 + ' 12.1.1' });
    if (!bytes.length) { f.value = 'None'; return f; }
    const cat = bytes[0];
    if (cat === 0x00) {
      f.children.push(U.field('Category indicator', [cat], 'Compact-TLV objects followed by a mandatory status indicator (3 bytes)'));
      if (bytes.length < 4) {
        f.children.push(errField('Status indicator', 'Category 00 requires a 3-byte status indicator at the end', bytes.subarray(1)));
        f.severity = 'error';
        return f;
      }
      f.children = f.children.concat(compactTlvFields(bytes.subarray(1, bytes.length - 3), isoSwText));
      const st = bytes.subarray(bytes.length - 3);
      f.children.push(U.field('Status indicator', st, null, { children: [
        U.field('Life cycle status', [st[0]], lcsText(st[0])),
        U.field('Status word', st.subarray(1), isoSwText(st[1], st[2])),
      ] }));
      f.value = 'Compact-TLV with status indicator';
    } else if (cat === 0x80) {
      f.children.push(U.field('Category indicator', [cat], 'Compact-TLV objects (optional status indicator)'));
      f.children = f.children.concat(compactTlvFields(bytes.subarray(1), isoSwText));
      const pc = f.children.find(function (c) { return c.tag === '4F'; });
      f.value = pc ? pc.value : 'Compact-TLV';
    } else if (cat === 0x10) {
      f.children.push(U.field('Category indicator', [cat], 'DIR data reference follows'));
      if (bytes.length > 1) f.children.push(U.field('DIR data reference', [bytes[1]]));
      if (bytes.length > 2) f.children.push(U.field('Remaining bytes', bytes.subarray(2)));
      f.value = 'DIR data reference';
    } else if (cat >= 0x81 && cat <= 0x8f) {
      f.children.push(U.field('Category indicator', [cat], 'RFU', { severity: 'warn' }));
      f.value = 'RFU category';
    } else {
      f.children.push(U.field('Category indicator', [cat], 'Proprietary (not ISO 7816-4 coded)'));
      f.value = asciiIfPrintable(bytes) || 'Proprietary format';
    }
    if (f.children.some(function (c) { return c.severity === 'error'; })) f.severity = 'error';
    return f;
  }

  // ---------------------------------------------------------------- core

  function create(modules) {
    if (modules === undefined && globalRoot && globalRoot.DecoderModules) modules = globalRoot.DecoderModules;
    const domain = (modules || []).filter(function (m) { return m && typeof m === 'object' && m.id !== 'iso'; });
    const tagOrder = domain.concat([ISO_MODULE]);

    function withSource(def, m) {
      const out = Object.assign({}, def);
      out.moduleId = m.id;
      if (!out.source) out.source = m.name || m.id;
      return out;
    }

    // ---- contactless kernel context
    // Some tags mean different things in different contactless kernels (e.g. AIP '82' or TVR '95' in
    // Kernel 8). A kernel module lists those under kernelTags[kernelId][tag]. While a decode runs,
    // `kscope` holds the kernel in effect: { kernel: '8' | null, generic, basis }. `generic` = the
    // caller chose plain EMV meanings (no kernel overrides, no "In Kernel N" notes); `basis` says how
    // the kernel was found ('option', 'module', 'ppse' or 'rid'). The kernel comes from opts.kernel,
    // else from the modules' detectKernel({ history, command, data }), else from the core detector
    // (PPSE Kernel Identifier 9F2A of the selected AID, then the AID's RID as a heuristic).
    let kscope = null;
    const GENERIC = 'generic';
    function normKernel(k) {
      if (k == null) return null;
      const s = String(k).trim().toUpperCase().replace(/^(KERNEL|C-?|K)\s*/, '').replace(/^0+(?=\d)/, '');
      if (/^(GENERIC|GENERIC EMV|EMV|NONE)$/.test(s)) return GENERIC;
      return s && s !== 'AUTO' ? s : null;
    }
    function kernelOf(opts) { return opts && opts.kernel != null ? normKernel(opts.kernel) : null; }
    function kspec(k, basis) {
      if (k && typeof k === 'object') return k;
      if (k === GENERIC) return { kernel: null, generic: true, basis: 'option' };
      return { kernel: k || null, generic: false, basis: k ? (basis || 'option') : null };
    }
    function inKernel(k, fn) {
      const prev = kscope;
      kscope = kspec(k);
      try { return fn(); } finally { kscope = prev; }
    }
    // Run fn with opts.kernel in effect when the caller gave one.
    function withKernelOpt(opts, fn) {
      const k = kernelOf(opts);
      return k ? inKernel(k, fn) : fn();
    }

    // Core kernel detector (all kernels). Entry Point: the PPSE directory entry of the selected AID
    // may carry a Kernel Identifier 9F2A (EMV Contactless Book B 3.3.2); without one, the default
    // kernel follows the AID's payment system. The RID mapping below is a heuristic only.
    const PPSE_NAME = '325041592E5359532E4444463031';
    const PSE_NAME = '315041592E5359532E4444463031';
    const RID_KERNELS = { A000000004: '2', A000000003: '3', A000000025: '4', A000000065: '5', A000000152: '6', A000000333: '7' };
    function tlvNodesOf(bytes) {
      if (!bytes || !bytes.length) return [];
      return strictTlv(bytes) || parseTlvTolerant(bytes, 0, bytes.length, 0).nodes;
    }
    function walkNodes(nodes, fn) {
      (nodes || []).forEach(function (n) { fn(n); if (n.children) walkNodes(n.children, fn); });
    }
    function kernelFromId(h) {
      if (!h || h.length < 2) return null;
      const b = parseInt(h.slice(0, 2), 16);
      if (b >> 6) return null; // domestic kernels: no generic meaning here
      return (b & 0x3f) ? String(b & 0x3f) : null;
    }
    function ppseEntries(nodes) {
      const out = [];
      walkNodes(nodes, function (n) {
        if (n.tag !== '61' || !n.children) return;
        const e = { aid: null, kernel: null };
        n.children.forEach(function (c) {
          if (c.tag === '4F') e.aid = c.value;
          if (c.tag === '9F2A') e.kernel = kernelFromId(c.value);
        });
        if (e.aid) out.push(e);
      });
      return out;
    }
    function respDataOf(r) { return r && r.length > 2 ? r.subarray(0, r.length - 2) : null; }
    function coreStep(st, c, data) {
      if (!c || c.ins !== 0xa4 || c.p1 !== 0x04 || !c.data || !c.data.length) return st;
      const name = hex(c.data);
      if (name === PPSE_NAME) return { entries: ppseEntries(tlvNodesOf(data)), contact: false, aid: null };
      if (name === PSE_NAME) return { entries: [], contact: true, aid: null };
      let aid = name;
      walkNodes(tlvNodesOf(data), function (n) { if (n.tag === '84' && n.value) aid = n.value; });
      return { entries: st.entries, contact: st.contact, aid: aid };
    }
    function kernelForAid(st) {
      if (!st.aid) return null;
      const e = st.entries.filter(function (x) { return x.kernel && (x.aid === st.aid || st.aid.indexOf(x.aid) === 0 || x.aid.indexOf(st.aid) === 0); })[0];
      if (e) return { kernel: e.kernel, generic: false, basis: 'ppse' };
      if (st.contact) return null;
      const k = RID_KERNELS[st.aid.slice(0, 10)];
      return k ? { kernel: k, generic: false, basis: 'rid' } : null;
    }
    function coreDetect(info) {
      const h = info.history || [];
      if (info.command || h.length) {
        let st = { entries: [], contact: false, aid: null };
        h.forEach(function (c) { if (c && typeof c === 'object') st = coreStep(st, c, respDataOf(c.response)); });
        if (info.command) st = coreStep(st, info.command, info.data);
        return kernelForAid(st);
      }
      if (!info.data) return null;
      const nodes = tlvNodesOf(info.data);
      const ids = {};
      const rids = {};
      let contact = false;
      walkNodes(nodes, function (n) {
        if (n.tag === '9F2A') { const k = kernelFromId(n.value); if (k) ids[k] = true; }
        if ((n.tag === '4F' || n.tag === '84') && n.value) {
          if (n.value === PSE_NAME) contact = true;
          const k = RID_KERNELS[n.value.slice(0, 10)];
          if (k) rids[k] = true;
        }
      });
      const ks = Object.keys(ids);
      if (ks.length === 1) return { kernel: ks[0], generic: false, basis: 'ppse' };
      const rs = Object.keys(rids);
      if (!ks.length && !contact && rs.length === 1) return { kernel: rs[0], generic: false, basis: 'rid' };
      return null;
    }

    // Kernel modules first (they know their own kernel best), then the core detector.
    function detectSpec(info) {
      for (const m of domain) {
        if (typeof m.detectKernel !== 'function') continue;
        let k = null;
        try { k = normKernel(m.detectKernel(info)); } catch (e) { k = null; }
        if (k && k !== GENERIC) return { kernel: k, generic: false, basis: 'module', by: m.id };
      }
      let c = null;
      try { c = coreDetect(info); } catch (e) { c = null; }
      return c || { kernel: null, generic: false, basis: null };
    }
    function detectKernel(info) { return detectSpec(info).kernel; }
    // Kernel for a parsed command: explicit option, the enclosing decode, or detection.
    function cmdKernel(cmd, data) {
      if (cmd && cmd.kernelOpt) return kspec(cmd.kernelOpt);
      if (kscope) return kscope;
      return detectSpec({ history: cmd && Array.isArray(cmd.history) ? cmd.history : [], command: cmd || null, data: data || null });
    }
    // Kernel-specific meanings of `tag` other than the one in effect (only when the kernel is unknown).
    function kernelAlternatives(tag) {
      if (kscope && (kscope.kernel || kscope.generic)) return [];
      const out = [];
      for (const m of tagOrder) {
        if (!m.kernelTags) continue;
        for (const k in m.kernelTags) {
          if (has(m.kernelTags[k], tag)) out.push({ kernel: k, def: withSource(m.kernelTags[k][tag], m) });
        }
      }
      return out;
    }
    // Kernels that the loaded modules define meanings for (kernelTags keys and an optional `kernel` field).
    function kernelList() {
      const seen = {};
      const out = [];
      function add(k, m) {
        const n = normKernel(k);
        if (!n || n === GENERIC || seen[n]) return;
        seen[n] = true;
        out.push({ id: n, name: 'C-' + n, module: m.id, title: m.kernelName || m.name || m.id });
      }
      domain.forEach(function (m) {
        if (m.kernel != null) [].concat(m.kernel).forEach(function (k) { add(k, m); });
        if (m.kernelTags) Object.keys(m.kernelTags).forEach(function (k) { add(k, m); });
      });
      return out.sort(function (a, b) { return (parseInt(a.id, 10) || 99) - (parseInt(b.id, 10) || 99) || (a.id < b.id ? -1 : 1); });
    }

    function lookupTag(tag, parentTag) {
      if (tag == null) return null;
      tag = String(tag).toUpperCase();
      if (parentTag) {
        const p = String(parentTag).toUpperCase();
        for (const m of tagOrder) {
          const c = m.contextTags && m.contextTags[p];
          if (c && has(c, tag)) return Object.assign(withSource(c[tag], m), { contextOf: p });
        }
      }
      const k = kscope && kscope.kernel;
      if (k) {
        for (const m of tagOrder) {
          const kt = m.kernelTags && m.kernelTags[k];
          if (kt && has(kt, tag)) return Object.assign(withSource(kt[tag], m), { kernel: k });
        }
      }
      for (const m of tagOrder) if (m.tags && has(m.tags, tag)) return withSource(m.tags[tag], m);
      return null;
    }

    // Candidate command definitions for CLA/INS, best first. When `cmd` is given, a definition's
    // optional match(cmd, ctx) can exclude it (false) or rank it (true = 1, number = specificity;
    // anything else = 0). Ranking: match score, then CLA class specificity, then module order.
    function findCommands(cla, ins, cmd) {
      const cls = (cla & 0x80) ? 'proprietary' : 'iso';
      const order = cls === 'iso' ? [ISO_MODULE].concat(domain) : domain.concat([ISO_MODULE]);
      const matches = [];
      let mctx = null;
      order.forEach(function (m, mi) {
        (m.commands || []).forEach(function (c) {
          if (c.ins !== ins) return;
          let spec;
          const cc = c.cla || 'any';
          if (cc === cls) spec = 2;
          else if (cc === 'any') spec = (m === ISO_MODULE && cls === 'iso') ? 2 : 1;
          else return;
          let score = 0;
          if (typeof c.match === 'function' && cmd && cmd.bytes && cmd.bytes.length >= 4) {
            if (!mctx) mctx = ctxFor(cmd);
            let r;
            try { r = c.match(cmd, mctx); } catch (e) { r = 0; }
            if (r === false) return;
            score = r === true ? 1 : (typeof r === 'number' && isFinite(r)) ? r : 0;
          }
          matches.push({ def: c, module: m, spec: spec, order: mi, score: score });
        });
      });
      matches.sort(function (a, b) { return b.score - a.score || b.spec - a.spec || a.order - b.order; });
      return matches;
    }

    const HISTORY_MAX = 64;
    function normHistory(h) {
      if (!Array.isArray(h)) return [];
      return h.slice(-HISTORY_MAX).map(function (c) {
        if (c && typeof c === 'object' && !(c instanceof Uint8Array) && !Array.isArray(c)) return c;
        try { return parseCommand(c); } catch (e) { return null; }
      }).filter(Boolean);
    }

    // ---- command parsing

    function parseCommand(input, opts) {
      const bytes = toBytes(input);
      const cmd = { bytes: bytes, cla: bytes[0], ins: bytes[1], p1: bytes[2], p2: bytes[3], lc: 0, data: new Uint8Array(0), le: null,
        case: '1', insName: null, moduleId: null, secureMessaging: false, logicalChannel: 0 };
      // Trace context (previous commands, most recent last); non-enumerable so it is not serialised.
      Object.defineProperty(cmd, 'history', { value: normHistory(opts && opts.history), enumerable: false, writable: true, configurable: true });
      // Explicit contactless kernel (opts.kernel, e.g. '8' or 'C-8'); non-enumerable like history.
      Object.defineProperty(cmd, 'kernelOpt', { value: kernelOf(opts), enumerable: false, writable: true, configurable: true });
      if (bytes.length < 4) {
        cmd.error = 'Command APDU too short (' + bytes.length + ' bytes, at least 4 required)';
        cmd.case = null;
        return cmd;
      }
      const n = bytes.length;
      if (n === 5) {
        cmd.case = '2S'; cmd.le = bytes[4] || 256; cmd.leHex = H(bytes[4]);
      } else if (n > 5) {
        const b4 = bytes[4];
        if (b4 !== 0) {
          cmd.lc = b4; cmd.lcHex = H(b4);
          if (n === 5 + b4) cmd.case = '3S';
          else if (n === 6 + b4) { cmd.case = '4S'; cmd.le = bytes[n - 1] || 256; cmd.leHex = H(bytes[n - 1]); }
          else {
            cmd.case = n < 5 + b4 ? '3S' : '4S';
            cmd.error = 'Lc = ' + b4 + ' but ' + (n - 5) + ' bytes follow the header and Lc';
            if (n > 6 + b4) { cmd.le = bytes[5 + b4] || 256; cmd.leHex = H(bytes[5 + b4]); cmd.extra = bytes.subarray(6 + b4); }
          }
          cmd.data = bytes.subarray(5, Math.min(n, 5 + b4));
        } else if (n === 7) {
          cmd.case = '2E';
          const le = (bytes[5] << 8) | bytes[6];
          cmd.le = le || 65536; cmd.leHex = hex(bytes.subarray(4, 7));
        } else if (n >= 7) {
          const lc = (bytes[5] << 8) | bytes[6];
          cmd.lc = lc; cmd.lcHex = hex(bytes.subarray(4, 7));
          if (lc === 0) cmd.error = 'Extended Lc = 0000 is invalid';
          if (n === 7 + lc) cmd.case = '3E';
          else if (n === 9 + lc) {
            cmd.case = '4E';
            const le = (bytes[n - 2] << 8) | bytes[n - 1];
            cmd.le = le || 65536; cmd.leHex = hex(bytes.subarray(n - 2));
          } else {
            cmd.case = n < 7 + lc ? '3E' : '4E';
            cmd.error = cmd.error || 'Extended Lc = ' + lc + ' but ' + (n - 7) + ' bytes follow';
            if (n >= 9 + lc) { const le = (bytes[7 + lc] << 8) | bytes[8 + lc]; cmd.le = le || 65536; cmd.leHex = hex(bytes.subarray(7 + lc, 9 + lc)); }
            if (n > 9 + lc) cmd.extra = bytes.subarray(9 + lc);
          }
          cmd.data = bytes.subarray(7, Math.min(n, 7 + lc));
        } else {
          cmd.case = '3S';
          cmd.error = 'Byte 5 is 00 but the APDU is ' + n + ' bytes: neither short Lc (00 invalid) nor a complete extended length field';
          cmd.data = bytes.subarray(5);
        }
      }
      const ci = claInfo(cmd.cla);
      cmd.secureMessaging = ci.secureMessaging;
      cmd.logicalChannel = ci.logicalChannel;
      cmd.chaining = ci.chaining;
      const m = findCommands(cmd.cla, cmd.ins, cmd);
      if (m.length) {
        cmd.insName = m[0].def.name;
        cmd.moduleId = m[0].module.id;
      }
      return cmd;
    }

    function asCmd(c) {
      if (c == null) return null;
      if (c instanceof Uint8Array || Array.isArray(c) || typeof c === 'string') return parseCommand(c);
      return c;
    }

    function ctxFor(cmd) {
      return cmd ? Object.assign({}, baseCtx, { command: cmd, history: Array.isArray(cmd.history) ? cmd.history : [], kernel: cmdKernel(cmd).kernel }) : baseCtx;
    }

    function insField(cmd, matches) {
      const ins = cmd.ins;
      const f = U.field('INS', [ins], cmd.insName || 'Unknown instruction');
      if (matches.length) {
        const m = matches[0];
        f.note = (m.def.source || m.module.name || m.module.id) + (m.module.id !== 'iso' ? ' [' + m.module.id + ']' : '');
        if (m.def.note) appendNote(f, m.def.note + '.');
        const others = matches.slice(1).filter(function (x) { return x.def.name !== m.def.name || x.module.id !== m.module.id; });
        if (others.length) appendNote(f, 'Also: ' + others.map(function (x) { return x.def.name + ' [' + x.module.id + ']'; }).join(', ') + '.');
      } else if (cmd.cla & 0x80) {
        f.note = 'Proprietary class: INS meaning defined by the application';
      }
      if ((ins & 0xf0) === 0x60 || (ins & 0xf0) === 0x90) {
        f.severity = 'error';
        appendNote(f, 'Invalid INS: 6X and 9X values are reserved (' + ISO3 + ' 10.3.2, procedure bytes).');
      } else if (ins & 1) {
        appendNote(f, 'Odd INS: data field encoded in BER-TLV (' + ISO4 + ' 5.1).');
      }
      return f;
    }

    function rawDataField(cmd) {
      const d = cmd.data;
      if (cmd.secureMessaging && (cmd.cla & 0x80) === 0) {
        const nodes = strictTlv(d);
        if (nodes && nodes.length) return U.field('Data', d, 'Secure messaging data objects', { children: describeTlv(d, '7D') });
      }
      const nodes = strictTlv(d);
      if (nodes && nodes.length && d[0] !== 0x00 && d[0] !== 0xff &&
        ((cmd.ins & 1) || nodes.every(function (n) { return lookupTag(n.tag); }))) {
        return U.field('Data', d, null, { children: describeTlv(d) });
      }
      return U.field('Data', d, asciiIfPrintable(d), { note: d.length + ' bytes' });
    }

    function decodeCommand(input, opts) {
      let bytes;
      try { bytes = toBytes(input); } catch (e) { return errField('Command APDU', e.message); }
      const cmd = parseCommand(bytes, opts);
      return inKernel(cmdKernel(cmd), function () { return decodeParsedCommand(bytes, cmd); });
    }

    function decodeParsedCommand(bytes, cmd) {
      const root = U.field('Command APDU', bytes, cmd.insName || 'Unknown instruction', { children: [] });
      if (bytes.length < 4) {
        root.severity = 'error';
        root.note = cmd.error;
        if (bytes.length) root.children.push(claField(bytes[0]));
        if (bytes.length > 1) root.children.push(insField(cmd, findCommands(bytes[0], bytes[1])));
        return root;
      }
      const matches = findCommands(cmd.cla, cmd.ins, cmd);
      const slots = {
        cla: claField(cmd.cla),
        ins: insField(cmd, matches),
        p1: U.field('P1', [cmd.p1], null, { note: 'b' + bin8(cmd.p1) }),
        p2: U.field('P2', [cmd.p2], null, { note: 'b' + bin8(cmd.p2) }),
        lc: cmd.lcHex ? U.field('Lc', cmd.lcHex, cmd.lc + ' bytes' + (cmd.lcHex.length > 2 ? ' (extended)' : '')) : null,
        data: cmd.data.length ? Object.assign(rawDataField(cmd), { _core: true }) : null,
        le: cmd.leHex ? U.field('Le', cmd.leHex, cmd.le + ' bytes' + (cmd.le === 256 || cmd.le === 65536 ? ' (maximum, encoded ' + cmd.leHex.replace(/^00(?=....)/, '') + ')' : '') + (cmd.leHex.length > 2 ? ' (extended)' : '')) : null,
      };
      const extra = [];
      const dm = matches.find(function (x) { return typeof x.def.decode === 'function'; });
      if (dm) {
        let mf = null;
        try { mf = dm.def.decode(cmd, ctxFor(cmd)); } catch (e) {
          extra.push(errField('Decoder error', (dm.module.id) + ' decoder for ' + dm.def.name + ' failed: ' + e.message));
        }
        (Array.isArray(mf) ? mf : mf ? [mf] : []).forEach(function (f) {
          if (!f || typeof f !== 'object') return;
          const n = String(f.name || '').toUpperCase();
          if (/^P1[\s\-/]*P2/.test(n)) { slots.p1 = f; slots.p2 = null; }
          else if (/^P1\b/.test(n)) slots.p1 = f;
          else if (/^P2\b/.test(n)) slots.p2 = f;
          else if (/^(COMMAND )?DATA\b/.test(n)) {
            if (f.hex === undefined && cmd.data.length) f.hex = hex(cmd.data);
            slots.data = f;
          } else extra.push(f);
        });
        // Module described the data itself: keep the core data field as plain hex to avoid duplicates.
        if (slots.data && slots.data._core && extra.length) {
          slots.data = U.field('Data', cmd.data, null, { note: cmd.data.length + ' bytes' });
        }
      }
      if (slots.data) delete slots.data._core;
      root.children = [slots.cla, slots.ins, slots.p1, slots.p2, slots.lc, slots.data, slots.le].filter(Boolean).concat(extra);
      root.note = 'Case ' + cmd.case + (cmd.data.length ? ', Nc=' + cmd.data.length : '') + (cmd.le != null ? ', Ne=' + cmd.le : '') +
        (cmd.logicalChannel ? ', logical channel ' + cmd.logicalChannel : '') + (cmd.secureMessaging ? ', secure messaging' : '');
      if (cmd.extra) root.children.push(U.field('Trailing bytes', cmd.extra, null, { severity: 'error' }));
      if (cmd.error) {
        root.children.push(errField('Length error', cmd.error));
        root.severity = 'error';
        appendNote(root, '— ' + cmd.error);
      }
      if (slots.cla.severity === 'error' || slots.ins.severity === 'error') root.severity = 'error';
      return root;
    }

    // ---- status words

    function swLookup(s1, s2, cmd) {
      const swHex = H(s1) + H(s2);
      const meanings = [];
      const add = function (table, source) {
        if (!table) return;
        let t = U.matchPattern(table, swHex);
        if (t == null) return;
        if (typeof t === 'function') { try { t = t(s1, s2, swHex); } catch (e) { return; } }
        if (!t) return;
        t = String(t);
        if (meanings.some(function (m) { return m.text === t; })) return;
        meanings.push({ text: t, source: source });
      };
      if (cmd) {
        findCommands(cmd.cla, cmd.ins, cmd).forEach(function (m) { add(m.def.statusWords, m.module.id + ' ' + m.def.name); });
      }
      domain.forEach(function (m) { add(m.statusWords, m.id); });
      add(ISO_SW, 'iso');
      return meanings;
    }

    function swField(s1, s2, cmd) {
      const swHex = H(s1) + H(s2);
      const meanings = swLookup(s1, s2, cmd);
      const f = U.field('SW1-SW2', swHex);
      if (meanings.length) {
        f.value = meanings[0].text;
        f.note = 'Source: ' + meanings[0].source;
        if (meanings.length > 1) {
          appendNote(f, '| Also: ' + meanings.slice(1).map(function (m) { return m.source + ': ' + m.text; }).join(' | '));
          f.children = meanings.map(function (m) { return U.field(m.source, null, m.text); });
        }
        f.severity = swSeverity(s1, s2);
      } else if ((s1 & 0xf0) === 0x90) {
        f.value = 'Application-specific / proprietary status (SW1 = 9X)';
        f.severity = 'warn';
      } else if ((s1 & 0xf0) === 0x60) {
        f.value = 'Unknown status word (SW1 6X)';
        f.severity = 'error';
      } else {
        f.value = 'Not a valid ISO 7816 status word (SW1 must be 6X or 9X)';
        f.severity = 'error';
      }
      f.known = meanings.length > 0;
      return f;
    }

    // ---- responses

    function genericData(data) {
      const nodes = strictTlv(data);
      if (nodes && nodes.length && data[0] !== 0x00 && data[0] !== 0xff) return U.field('Response data', data, null, { children: describeTlv(data) });
      // Malformed but clearly TLV (known constructed first tag): show the partial decode.
      const t = parseTlvTolerant(data, 0, data.length, 0);
      if (t.nodes.length && t.nodes[0].offset === 0 && t.nodes[0].constructed && lookupTag(t.nodes[0].tag)) {
        return U.field('Response data', data, null, { severity: 'error', note: 'Malformed BER-TLV', children: describeTlv(data) });
      }
      const a = U.ascii(data);
      return U.field('Response data', data, U.isPrintable(data) ? '"' + a + '"' : data.length + ' bytes', { note: U.isPrintable(data) ? undefined : 'ASCII: ' + a });
    }

    function decodeResponse(input, cmdIn, opts) {
      let bytes;
      try { bytes = toBytes(input); } catch (e) { return errField('Response APDU', e.message); }
      let cmd = null;
      try { cmd = asCmd(cmdIn); } catch (e) { cmd = null; }
      if (cmd && cmd.bytes && cmd.bytes.length < 4) cmd = null;
      const k = kernelOf(opts) || (kscope || cmdKernel(cmd, bytes.length > 2 ? bytes.subarray(0, bytes.length - 2) : null));
      return inKernel(k, function () { return decodeResponseFor(bytes, cmd); });
    }

    function decodeResponseFor(bytes, cmd) {
      const root = U.field('Response APDU', bytes, null, { children: [] });
      if (bytes.length < 2) {
        root.severity = 'error';
        root.note = 'Response APDU needs at least SW1-SW2';
        return root;
      }
      const data = bytes.subarray(0, bytes.length - 2);
      const s1 = bytes[bytes.length - 2];
      const s2 = bytes[bytes.length - 1];
      const sw = swField(s1, s2, cmd);
      delete sw.known;
      if (data.length) {
        let fields = null;
        let df = null;
        if (cmd) {
          const ms = findCommands(cmd.cla, cmd.ins, cmd).filter(function (x) { return typeof x.def.decodeResponse === 'function'; });
          for (const m of ms) {
            try { fields = m.def.decodeResponse(data, H(s1) + H(s2), cmd, ctxFor(cmd)); } catch (e) {
              df = U.field('Response data', data, null, { children: [errField('Decoder error', m.module.id + ' response decoder for ' + m.def.name + ' failed: ' + e.message)] });
              fields = null;
              break;
            }
            if (fields) break;
          }
        }
        if (fields) df = U.field('Response data', data, null, { children: Array.isArray(fields) ? fields : [fields] });
        else if (df) { const g = genericData(data); df.children = df.children.concat(g.children || []); df.value = g.value; }
        else df = genericData(data);
        root.children.push(df);
      }
      root.children.push(sw);
      root.value = H(s1) + H(s2) + ' ' + sw.value;
      root.severity = sw.severity === 'error' ? 'error' : sw.severity === 'warn' ? 'warn' : undefined;
      if (!root.severity) delete root.severity;
      root.note = (data.length ? data.length + ' data bytes' : 'No data') + (cmd && cmd.insName ? '; response to ' + cmd.insName : '');
      if (cmd && cmd.le != null && data.length > cmd.le) appendNote(root, '(more data than Le = ' + cmd.le + ')');
      return root;
    }

    // ---- TLV

    function defaultFormat(def, v) {
      switch (def.format) {
        case 'n': return U.bcd(v);
        case 'cn': return U.cn(v);
        case 'a': case 'an': case 'ans': return U.ascii(v);
        case 'date': return U.bcdDate(v);
        case 'time': return timeValue(v);
        default: return null;
      }
    }

    function nodeField(node, parentTag) {
      let value;
      try { value = Codec.hexToBytes(node.value || ''); } catch (e) { value = new Uint8Array(0); }
      return elementField(node.tag, value, parentTag, node);
    }

    function elementField(tag, value, parentTag, node) {
      tag = String(tag).toUpperCase();
      let first = 0;
      try { first = parseInt(tag.slice(0, 2), 16) || 0; } catch (e) { first = 0; }
      const constructed = node ? !!node.constructed : (first & 0x20) !== 0;
      const def = lookupTag(tag, parentTag);
      const f = { name: def ? def.name : 'Unknown data element', tag: tag, hex: hex(value) };
      if (def && def.source) f.source = def.source;
      let res = null;
      if (def && typeof def.decode === 'function') {
        try { res = def.decode(value, baseCtx); } catch (e) {
          f.severity = 'error';
          f.note = 'Decoder error: ' + e.message;
        }
      }
      if (res && typeof res === 'object') {
        for (const k in res) {
          if (k === 'name' || k === 'tag' || k === 'hex') continue;
          if (res[k] !== undefined && res[k] !== null && res[k] !== '') f[k] = res[k];
        }
      }
      if (constructed) {
        if (!f.children) {
          if (node && node.children) {
            f.children = node.children.map(function (n) { return nodeField(n, tag); });
            if (node.error) f.children.push(errField('TLV error', node.error));
          } else {
            f.children = describeTlv(value, tag);
          }
        }
      } else if (f.value === undefined) {
        if (def) {
          const v = defaultFormat(def, value);
          if (v != null && v !== '') f.value = v;
        } else if (U.isPrintable(value)) {
          f.value = '"' + U.ascii(value) + '"';
        }
      }
      if (def && def.kernel && kscope && kscope.basis === 'rid') {
        appendNote(f, 'Kernel ' + def.kernel + ' meaning: the kernel was assumed from the RID of the selected AID (a heuristic, not an Entry Point result); choose the kernel to override.');
      }
      if (def && !def.contextOf) {
        kernelAlternatives(tag).forEach(function (a) {
          if (a.def.name === def.name && a.def.moduleId === def.moduleId) return;
          let v = '';
          if (!constructed && typeof a.def.decode === 'function') {
            try {
              const r = inKernel(a.kernel, function () { return a.def.decode(value, baseCtx); });
              if (r && r.value) v = String(r.value);
            } catch (e) { v = ''; }
          }
          appendNote(f, 'In Kernel ' + a.kernel + ': ' + a.def.name + (v ? ' = ' + v : '') + (a.def.source ? ' (' + a.def.source + ')' : '') + '.');
        });
      }
      if (!def) {
        const cls = node && node.tagClass ? node.tagClass : ['universal', 'application', 'context', 'private'][first >> 6];
        appendNote(f, cls + ' class, ' + (constructed ? 'constructed' : 'primitive'));
      }
      if (node && node.truncated) {
        f.severity = 'error';
        appendNote(f, 'Value truncated (declared ' + node.length + ' bytes).');
      }
      if (f.children && f.children.some(function (c) { return c.severity === 'error'; }) && !f.severity) f.severity = 'warn';
      return f;
    }

    // opts.kernel: decode with this contactless kernel's meanings ('8', 'C-8', '2', ...; 'auto' = detect).
    // opts.capk: (rid, index) => CA public key | null; certificates and signatures in the data are then
    // checked (annotate hook) and a summary root field is added.
    function describeTlv(input, parentTag, opts) {
      let bytes;
      try { bytes = toBytes(input); } catch (e) { return [errField('TLV error', e.message)]; }
      const k = kernelOf(opts);
      let out;
      let spec = kscope;
      if (k || !kscope) {
        spec = k || detectSpec({ history: [], command: null, data: bytes });
        out = inKernel(spec, function () { return describeTlvBytes(bytes, parentTag); });
      } else out = describeTlvBytes(bytes, parentTag);
      if (opts && typeof opts.capk === 'function' && !parentTag) {
        const ks = spec && typeof spec === 'object' ? spec : kspec(spec);
        runAnnotate({ kind: 'tlv', bytes: bytes, fields: out }, opts, ks ? ks.kernel : null, out);
      }
      return out;
    }

    function describeTlvBytes(bytes, parentTag) {
      let nodes;
      let topError = null;
      try { nodes = Codec.decodeTlv(bytes); } catch (e) {
        const r = parseTlvTolerant(bytes, 0, bytes.length, 0);
        nodes = r.nodes;
        topError = r.error || (r.nodes.some(function (n) { return n.error; }) ? null : e.message);
      }
      const out = [];
      for (const n of nodes) {
        try { out.push(nodeField(n, parentTag)); } catch (e) { out.push(errField('Data element ' + n.tag, 'Decoder error: ' + e.message)); }
      }
      if (topError) out.push(errField('TLV error', topError + (out.length ? ' (showing the objects decoded before the error)' : '')));
      return out;
    }

    function describeElement(tag, value, parentTag, opts) {
      try {
        const k = kernelOf(opts);
        if (k) return inKernel(k, function () { return elementField(tag, toBytes(value), parentTag, null); });
        return elementField(tag, toBytes(value), parentTag, null);
      } catch (e) { return errField('Data element ' + tag, 'Decoder error: ' + e.message); }
    }

    // ---- named decoders

    const CORE_DECODERS = {
      command: { name: 'Command APDU (ISO 7816-4)', decode: function (b) { return decodeCommand(b); } },
      response: { name: 'Response APDU (data + SW)', decode: function (b) { return decodeResponse(b); } },
      tlv: { name: 'BER-TLV data objects', decode: function (b) { const bb = toBytes(b); return U.field('BER-TLV', bb, null, { children: describeTlv(bb) }); } },
      atr: { name: 'ATR (ISO 7816-3)', decode: function (b) { return decodeAtr(toBytes(b)); } },
      historical: { name: 'Historical bytes (ISO 7816-4)', decode: function (b) { return decodeHistorical(toBytes(b)); } },
      auto: { name: 'Auto detect', decode: function (b) { return decodeAuto(b); } },
    };

    function findDecoder(name) {
      if (has(CORE_DECODERS, name)) return { d: CORE_DECODERS[name], core: true };
      let mid = null;
      let key = name;
      const idx = String(name).indexOf(':');
      if (idx > 0) { mid = name.slice(0, idx); key = name.slice(idx + 1); }
      for (const m of domain) {
        if (mid && m.id !== mid) continue;
        if (m.decoders && has(m.decoders, key)) return { d: m.decoders[key], module: m };
      }
      return null;
    }

    function decodeAs(name, input, opts) {
      if (kernelOf(opts)) return withKernelOpt(opts, function () { return decodeAs(name, input); });
      const found = findDecoder(name);
      if (!found) return errField('Decoder', 'Unknown decoder "' + name + '"');
      try {
        if (found.core) return found.d.decode(input);
        const r = found.d.decode(toBytes(input), baseCtx);
        return r || errField(found.d.name || name, 'Decoder returned nothing');
      } catch (e) {
        return errField(found.d.name || name, 'Decoder error: ' + e.message);
      }
    }

    function listDecoders() {
      const out = Object.keys(CORE_DECODERS).map(function (k) { return { id: k, name: CORE_DECODERS[k].name, module: 'core' }; });
      const seen = {};
      out.forEach(function (d) { seen[d.id] = true; });
      domain.forEach(function (m) {
        Object.keys(m.decoders || {}).forEach(function (k) {
          const id = seen[k] ? m.id + ':' + k : k;
          seen[id] = true;
          out.push({ id: id, name: m.decoders[k].name || k, module: m.id });
        });
      });
      return out;
    }

    // ---- auto

    function decodeAuto(input, opts) {
      if (kernelOf(opts)) return withKernelOpt(opts, function () { return decodeAuto(input); });
      let bytes;
      try { bytes = toBytes(input); } catch (e) { return errField('Input', e.message); }
      if (!bytes.length) return errField('Input', 'No data');
      const cands = [];
      // ATR
      if (bytes[0] === 0x3b || bytes[0] === 0x3f || bytes[0] === 0x03) {
        const r = readAtr(bytes).r;
        if (bytes[0] === 0x03) {
          // Raw inverse-convention ATR; CLA 03 commands also start with 03, so require a verified TCK for a high score.
          if (r.consistent) cands.push({ id: 'atr', label: 'ATR (raw inverse convention)', score: r.tckOk === true ? 0.8 : 0.45 });
        } else if (r.consistent) cands.push({ id: 'atr', label: 'ATR', score: r.tckOk === false ? 0.55 : 0.92 });
        else if (bytes.length > 2) cands.push({ id: 'atr', label: 'ATR', score: 0.15 });
      }
      // module decoders
      domain.forEach(function (m) {
        Object.keys(m.decoders || {}).forEach(function (k) {
          const d = m.decoders[k];
          if (typeof d.detect !== 'function') return;
          let s = 0;
          try { s = Number(d.detect(bytes)) || 0; } catch (e) { s = 0; }
          if (s > 0) cands.push({ id: k, module: m, label: d.name || k, score: Math.min(1, s) });
        });
      });
      // response
      if (bytes.length >= 2) {
        const s1 = bytes[bytes.length - 2];
        const s2 = bytes[bytes.length - 1];
        const known = swLookup(s1, s2, null).length > 0;
        if (known) {
          const data = bytes.subarray(0, bytes.length - 2);
          let s;
          if (!data.length) s = 0.8;
          else {
            const nodes = strictTlv(data);
            s = nodes && nodes.length && data[0] !== 0x00 && data[0] !== 0xff ? 0.85 : 0.4;
          }
          cands.push({ id: 'response', label: 'Response APDU', score: s });
        }
      }
      // command
      if (bytes.length >= 4) {
        const cmd = parseCommand(bytes);
        const insOk = (cmd.ins & 0xf0) !== 0x60 && (cmd.ins & 0xf0) !== 0x90;
        if (!cmd.error && insOk && cmd.cla !== 0xff) {
          let s = cmd.insName ? 0.75 : 0.2;
          if (cmd.case === '1' && cmd.insName) s = 0.5;
          if ((cmd.cla & 0xe0) === 0x20) s -= 0.1;
          cands.push({ id: 'command', label: 'Command APDU' + (cmd.insName ? ' (' + cmd.insName + ')' : ''), score: s });
        }
      }
      // TLV
      {
        const nodes = strictTlv(bytes);
        if (nodes && nodes.length && bytes[0] !== 0x00 && bytes[0] !== 0xff) {
          const known = nodes.filter(function (n) { return lookupTag(n.tag); }).length / nodes.length;
          let s = 0.35 + 0.25 * known;
          if (bytes.length < 3) s -= 0.2;
          cands.push({ id: 'tlv', label: 'BER-TLV', score: s });
        }
      }
      cands.push({ id: 'raw', label: 'Raw bytes', score: 0.05 });
      cands.sort(function (a, b) { return b.score - a.score; });
      const best = cands[0];
      let f;
      if (best.id === 'raw') {
        f = U.field('Raw data', bytes, asciiIfPrintable(bytes) || bytes.length + ' bytes', { note: 'ASCII: ' + U.ascii(bytes) });
      } else if (best.module) {
        try { f = best.module.decoders[best.id].decode(bytes, baseCtx) || errField(best.label, 'Decoder returned nothing'); } catch (e) { f = errField(best.label, 'Decoder error: ' + e.message); }
      } else {
        f = CORE_DECODERS[best.id].decode(bytes);
      }
      const alt = cands.slice(1).filter(function (c) { return c.id !== 'raw'; });
      const pct = function (c) { return Math.round(c.score * 100) + '%'; };
      const msg = 'Auto-detected as ' + best.label + ' (' + pct(best) + ').' + (alt.length ? ' Alternatives: ' + alt.map(function (c) { return c.label + ' (' + pct(c) + ')'; }).join(', ') + '.' : '');
      f.note = f.note ? msg + ' ' + f.note : msg;
      f.detected = best.module ? best.module.id + ':' + best.id : best.id;
      return f;
    }

    // ---- traces

    const MARK = /(\b(?:C-?APDU|R-?APDU|TX|RX|Command|Response|Cmd|Resp|Rsp)\b|->|<-|=>|<=|>>|<<|>|<)\s*[:=]?/i;

    function parseTraceLine(line, masked) {
      let s = line.replace(/(#|\/\/).*$/, '');
      if (!s.trim()) return null;
      let dir = null;
      let payload = s;
      const m = MARK.exec(s);
      if (m) {
        const tok = m[1].toLowerCase();
        dir = /^(c-?apdu|tx|command|cmd|->|=>|>>|>)$/.test(tok) ? 'C' : 'R';
        payload = s.slice(m.index + m[0].length);
      } else {
        payload = payload.replace(/^\s*\[[^\]]*\]\s*/, '').replace(/^\s*\d{1,4}[:\-/.]\d{1,2}(?:[:\-/.T ]\d{1,6})*\s+/, '');
      }
      payload = payload.replace(/0x/gi, '');
      const hm = (masked ? /^\s*([0-9A-Fa-fXx][0-9A-Fa-fXx\s:,\-]*)/ : /^\s*([0-9A-Fa-f][0-9A-Fa-f\s:,\-]*)/).exec(payload);
      if (!hm) return dir ? { dir: dir, error: 'No hex data after direction marker', text: line.trim() } : null;
      const rest = payload.slice(hm[0].length).trim();
      if (!dir && rest && /[0-9A-Za-z]/.test(rest)) return null; // free text line
      const h = Codec.cleanHex(hm[1]);
      if (h.length % 2) return { dir: dir, error: 'Odd number of hex digits', text: line.trim() };
      if (!h.length) return null;
      if (/[Xx]/.test(h)) return { dir: dir, maskedHex: h.toUpperCase() };
      return { dir: dir, bytes: Codec.hexToBytes(h) };
    }

    function msText(us) {
      if (us < 1000) return Math.round(us) + ' µs';
      const ms = us / 1000;
      return (ms >= 100 ? Math.round(ms) : Math.round(ms * 10) / 10) + ' ms';
    }

    // decodeTrace(text | entries, opts)
    //   text: "> command" / "< response" lines (direction inferred when missing)
    //   entries: [{ line, label|channel, dir: 'C'|'R'|null, hex, error?, as?, note?, responseTimeUs? }]
    //     (TraceLog.cardEntries); an entry with `as` (or no direction) decodes on its own via
    //     decodeAs and does not affect command/response pairing; a command followed by another
    //     command gets a "no response" line.
    //   opts.unmask(hexWithX, 'command'|'response'|'auto') -> { hex, masks }  (masked.js)
    //   opts.mark(field, masks)  marks masked fields; opts.notice(masks) -> top-level field
    // Module hook after a whole trace / TLV string is decoded (dec-emv.js: offline data authentication
    // with the CA public keys of opts.capk). A module returns a summary root field or null and may add
    // child fields to the decoded fields.
    function runAnnotate(info, o, kernel, out) {
      for (const m of tagOrder) {
        if (typeof m.annotate !== 'function') continue;
        try {
          const r = m.annotate(info, { capk: o.capk, now: o.now, kernel: kernel });
          if (r) out.push(r);
        } catch (e) {
          out.push(errField('Offline data authentication', 'Internal error: ' + e.message));
        }
      }
    }

    function decodeTrace(input, opts) {
      const o = opts || {};
      const out = [];
      const isEntries = Array.isArray(input);
      let last = null;
      let n = 0;
      let pending = null;
      let chainOrig = null; // command whose response continued with 61XX
      const history = []; // parsed commands so far (ctx.history for match / decode)
      const allMasks = [];
      const exchanges = []; // { n, cmd, cmdField, resp, respField } for the annotate hook (opts.capk)

      function srcText(src) {
        if (!src) return '';
        const ch = src.channel || src.label;
        return (src.line != null ? 'Line ' + src.line : '') + (ch ? (src.line != null ? ' · ' : '') + ch : '');
      }
      function finish(f, e) {
        const src = e.src;
        if (src) {
          const parts = [];
          const st = srcText(src);
          if (st) parts.push(st + '.');
          if (src.note) parts.push(String(src.note).replace(/\.?$/, '.'));
          if (typeof src.responseTimeUs === 'number' && isFinite(src.responseTimeUs)) parts.push('Card responded in ' + msText(src.responseTimeUs) + '.');
          if (parts.length) f.note = parts.join(' ') + (f.note ? ' ' + f.note : '');
          Object.defineProperty(f, 'traceEntry', { value: src, enumerable: false, configurable: true });
        }
        if (e.masks && e.masks.length) {
          allMasks.push.apply(allMasks, e.masks);
          if (typeof o.mark === 'function') { try { o.mark(f, e.masks); } catch (err) { /* marking is cosmetic */ } }
        }
        out.push(f);
      }
      function noResponse(p, why) {
        const f = U.field('Response ' + p.n + ': no response', null, 'No response', { severity: 'warn', note: why });
        out.push(f);
      }
      function bytesOf(e, kind) {
        if (e.maskedHex) {
          let r;
          if (typeof o.unmask === 'function') {
            try { r = o.unmask(e.maskedHex, kind); } catch (err) { r = null; }
          }
          if (!r || typeof r.hex !== 'string') r = { hex: e.maskedHex.replace(/X/gi, '0'), masks: [] };
          e.masks = r.masks || [];
          e.bytes = Codec.hexToBytes(r.hex);
        }
        return e.bytes;
      }

      function step(e) {
        if (e.error) {
          finish(errField(e.dir === 'C' ? 'Command' : e.dir === 'R' ? 'Response' : 'Entry', e.error + (e.text ? ': ' + e.text : '')), e);
          return;
        }
        if (e.as || (isEntries && !e.dir)) {
          const b = bytesOf(e, 'auto');
          const ko = { kernel: o.kernel };
          const f = e.as && e.as !== 'auto' ? decodeAs(e.as, b, ko) : decodeAuto(b, ko);
          if (e.src && e.src.label && f.name && f.name.indexOf(e.src.label) === -1 && !e.as) f.name = e.src.label + ': ' + f.name;
          finish(f, e);
          return;
        }
        if (e.dir === 'C') {
          if (isEntries && pending) noResponse(pending, 'The next card entry is another command');
          n++;
          const b = bytesOf(e, 'command');
          const opts2 = { history: history.slice(-HISTORY_MAX), kernel: o.kernel };
          const cmd = parseCommand(b, opts2);
          const f = decodeCommand(b, opts2);
          history.push(cmd);
          f.name = 'Command ' + n + ': ' + (cmd.insName || 'Unknown INS ' + H(cmd.ins == null ? 0 : cmd.ins));
          f.id = 'exchange-' + n; // link target (Field.id), see linkTrace
          finish(f, e);
          exchanges.push({ n: n, cmd: cmd, cmdField: f, resp: null, respField: null });
          let ctxCmd = cmd;
          if (cmd.ins === 0xc0 && chainOrig) ctxCmd = chainOrig;
          else chainOrig = null;
          pending = { n: n, cmd: cmd, ctxCmd: ctxCmd };
        } else {
          const b = bytesOf(e, 'response');
          const ctxCmd = pending ? pending.ctxCmd : null;
          const f = decodeResponse(b, ctxCmd, { kernel: o.kernel });
          // Keep the response on the history entry (non-enumerable) for later kernel detection / match().
          if (pending) Object.defineProperty(pending.cmd, 'response', { value: b, enumerable: false, writable: true, configurable: true });
          const swF = f.children && f.children[f.children.length - 1];
          const swText = b.length >= 2 ? H(b[b.length - 2]) + H(b[b.length - 1]) + ' ' + (swF && swF.value ? swF.value : '') : 'invalid';
          f.name = (pending ? 'Response ' + pending.n : 'Response (no command)') + ': ' + swText;
          if (pending) f.id = 'exchange-' + pending.n + '-response';
          if (pending && ctxCmd !== pending.cmd) appendNote(f, 'Decoded as the continuation of ' + (ctxCmd.insName || 'the previous command') + '.');
          finish(f, e);
          if (pending) {
            const x = exchanges[exchanges.length - 1];
            // A GET RESPONSE continuation counts as the response of the command it continues.
            if (x && x.n === pending.n) Object.assign(x, { cmd: ctxCmd || x.cmd, resp: b, respField: f });
          }
          if (b.length >= 2 && b[b.length - 2] === 0x61) chainOrig = ctxCmd;
          else chainOrig = null;
          pending = null;
        }
      }

      if (isEntries) {
        for (const src of input) {
          if (!src || typeof src !== 'object') continue;
          if (src.as === null && Object.prototype.hasOwnProperty.call(src, 'as')) {
            // "do not decode": a summary line such as a polling burst
            const f = U.field(src.label || src.channel || 'Entry', typeof src.hex === 'string' && /^[0-9A-Fa-f]*$/.test(src.hex) && src.hex.length % 2 === 0 && src.hex ? src.hex : null,
              src.note || 'Not decoded', { severity: 'info' });
            const st = srcText(src);
            if (st) f.note = st + '.';
            Object.defineProperty(f, 'traceEntry', { value: src, enumerable: false, configurable: true });
            out.push(f);
            continue;
          }
          const e = { dir: src.dir === 'C' || src.dir === 'R' ? src.dir : null, as: src.as || null, src: src };
          const h = String(src.hex == null ? '' : src.hex).replace(/[\s:]/g, '');
          if (src.error) e.error = src.error;
          else if (!h.length) e.error = 'No data';
          else if (h.length % 2) e.error = 'Odd number of hex digits';
          else if (/[^0-9A-Fa-fXx]/.test(h)) e.error = 'Not hex';
          else if (/[Xx]/.test(h)) e.maskedHex = h.toUpperCase();
          else e.bytes = Codec.hexToBytes(h);
          try { step(e); } catch (err) { out.push(errField('Entry', 'Decoder error: ' + err.message + (srcText(src) ? ' (' + srcText(src) + ')' : ''))); }
        }
        if (pending) noResponse(pending, 'The log ends before a response');
      } else {
        const lines = String(input == null ? '' : input).split(/\r?\n/);
        const masked = typeof o.unmask === 'function';
        for (const line of lines) {
          let e;
          try { e = parseTraceLine(line, masked); } catch (err) { e = { error: err.message, text: line.trim() }; }
          if (!e) continue;
          if (!e.dir) e.dir = last === 'C' ? 'R' : 'C';
          last = e.dir;
          step(e);
        }
      }
      // Module hook that links fields of different exchanges (dec-emv.js: AFL records <-> READ RECORD).
      if (exchanges.length) {
        for (const m of tagOrder) {
          if (typeof m.linkTrace !== 'function') continue;
          try { m.linkTrace({ kind: 'trace', exchanges: exchanges, fields: out }); } catch (err) {
            out.push(errField('Trace links', 'Internal error: ' + err.message));
          }
        }
      }
      if (typeof o.capk === 'function' && exchanges.length) {
        const last = exchanges[exchanges.length - 1].cmd;
        // The summary goes first, so it is seen before the (long) list of commands.
        const extra = [];
        runAnnotate({ kind: 'trace', exchanges: exchanges, fields: out }, o, cmdKernel(last).kernel, extra);
        out.unshift.apply(out, extra);
      }
      if (allMasks.length && typeof o.notice === 'function') {
        try { out.unshift(o.notice(allMasks)); } catch (err) { /* optional */ }
      }
      if (!out.length) out.push(U.field('Trace', null, 'No APDUs found', { severity: 'warn' }));
      return out;
    }

    const baseCtx = {
      Codec: Codec, U: U,
      get kernel() { return kscope ? kscope.kernel : null; },
      // How the kernel in effect was found: 'option', 'module', 'ppse', 'rid' (heuristic) or null.
      get kernelBasis() { return kscope ? (kscope.generic ? 'generic' : kscope.basis) : null; },
      describeTlv: describeTlv,
      lookupTag: lookupTag,
      describeElement: describeElement,
      decodeCommand: decodeCommand,
      decodeResponse: decodeResponse,
      decodeAs: decodeAs,
    };

    function safe(fn, name) {
      return function () {
        try { return fn.apply(null, arguments); } catch (e) { return errField(name, 'Internal decoder error: ' + e.message); }
      };
    }

    return {
      modules: tagOrder.slice(),
      parseCommand: function (b, opts) { return parseCommand(b, opts); },
      decodeCommand: safe(decodeCommand, 'Command APDU'),
      decodeResponse: safe(decodeResponse, 'Response APDU'),
      decodeTrace: function (t, o) { try { return decodeTrace(t, o); } catch (e) { return [errField('Trace', 'Internal decoder error: ' + e.message)]; } },
      describeTlv: function (b, p, o) { try { return describeTlv(b, p, o); } catch (e) { return [errField('TLV', 'Internal decoder error: ' + e.message)]; } },
      // The contactless kernel detected for a TLV string or a parsed command (with history), or null.
      detectKernel: function (info) {
        const i = Object.assign({ history: [], command: null, data: null }, info || {});
        try { if (i.data != null) i.data = toBytes(i.data); if (i.command) i.command = asCmd(i.command); } catch (e) { return null; }
        return detectKernel(i);
      },
      // Same as detectKernel, with how it was found: { kernel, basis: 'module' | 'ppse' | 'rid' | null, by? }.
      detectKernelInfo: function (info) {
        const i = Object.assign({ history: [], command: null, data: null }, info || {});
        try { if (i.data != null) i.data = toBytes(i.data); if (i.command) i.command = asCmd(i.command); } catch (e) { return { kernel: null, basis: null }; }
        const r = detectSpec(i);
        const out = { kernel: r.kernel, basis: r.basis };
        if (r.by) out.by = r.by;
        return out;
      },
      // Kernels the loaded modules define meanings for: [{ id: '8', name: 'C-8', module, title }].
      kernels: kernelList,
      describeElement: describeElement,
      lookupTag: lookupTag,
      decodeAs: decodeAs,
      decodeAuto: safe(decodeAuto, 'Auto'),
      listDecoders: listDecoders,
      decodeStatusWord: function (sw, cmd) {
        const b = toBytes(sw);
        const f = swField(b[0], b[1], asCmd(cmd));
        delete f.known;
        return f;
      },
      // findCommands(cla, ins) or findCommands(cmdBytesOrParsedCmd, opts?) to apply match() ranking.
      findCommands: function (a, b) {
        let cmd = null;
        let cla = a;
        let ins = b;
        if (typeof a !== 'number') {
          cmd = (a && typeof a === 'object' && !(a instanceof Uint8Array) && !Array.isArray(a)) ? a : parseCommand(a, b);
          cla = cmd.cla; ins = cmd.ins;
        }
        return findCommands(cla, ins, cmd).map(function (m) { return { moduleId: m.module.id, name: m.def.name, cla: m.def.cla || 'any', score: m.score }; });
      },
    };
  }

  return {
    create: create,
    isoModule: ISO_MODULE,
    claInfo: claInfo,
    decodeOid: decodeOid,
    parseTlvTolerant: function (b) { const bb = toBytes(b); return parseTlvTolerant(bb, 0, bb.length, 0); },
  };
});
