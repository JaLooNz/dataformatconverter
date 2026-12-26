/*
 * EMV Contactless Kernel 4 (American Express, EMV Contactless Book C-4 v2.12) domain module for the
 * APDU / card data decoder.
 *
 * - tags:        data objects that only Book C-4 defines among the EMV books (9F6D, 9F67).
 * - kernelTags:  Kernel 4 meanings of tags that are coded differently elsewhere (AIP 82, TVR 95, IACs,
 *                Terminal Type 9F35, 9F6E, 9F70, 9F71, 9F50, 9F5A, 9F5B, 9F77, CVM List 8E, CVM Results 9F34,
 *                ARC 8A, Issuer Authentication Data 91). The core uses them when the kernel in effect is 4
 *                and otherwise adds an "In Kernel 4: ..." note to the generic meaning.
 * - dictionary:  every tagged data element of Annex A (Table 14-1) with format, length rule and where it
 *                is found; the 'c4-data' decoder checks lengths against it.
 * - detectKernel: Kernel 4 evidence only (a PDOL asking for terminal data that only Kernel 4 defines).
 *                The PPSE Kernel Identifier (9F2A) and the AID RID are handled by the core.
 * - commands:    GET PROCESSING OPTIONS and GENERATE AC as Kernel 4 uses them (match() only in Kernel 4).
 * Section / table references are to Book C-4 v2.12. Descriptions are paraphrased, not quoted.
 * See docs/DECODER-CONTRACT.md for the module interface.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory(require('./codec.js'), require('./decode-util.js'), require('./dec-emv.js'));
  } else {
    const mods = (root.DecoderModules = root.DecoderModules || []);
    const emv = mods.filter(function (m) { return m && m.id === 'emv'; })[0] || null;
    mods.push(factory(root.Codec, root.DecodeUtil, emv));
  }
})(typeof self !== 'undefined' ? self : this, function (Codec, U, Emv) {
  'use strict';

  const SRC = 'EMV Contactless Book C-4';
  const KERNEL = '4';
  const EH = (Emv && Emv.helpers) || {};

  function has(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
  function hx(b) { return U.hexByte(b); }
  function sub(b, a, e) { return b.subarray(a, e); }
  function err(note, extra) { return Object.assign({ severity: 'error', note: note }, extra || {}); }
  function warn(note, extra) { return Object.assign({ severity: 'warn', note: note }, extra || {}); }
  function src(sec) { return SRC + ' ' + sec; }
  function addNote(r, note) { r.note = r.note ? r.note.replace(/\.?\s*$/, '. ') + note : note; return r; }
  function worst(r, sev) {
    if (sev === 'error' || (sev === 'warn' && r.severity !== 'error')) r.severity = sev;
    return r;
  }

  // Bitmap result without name/hex (the core adds those). The value lists the set single bits and the
  // meaning of every multi-bit field.
  function bm(bytes, spec, extra) {
    const f = U.bitmapField('x', bytes, spec, extra);
    delete f.name;
    delete f.hex;
    const parts = [];
    f.bits.forEach(function (r) {
      if (r.rfu || !r.mask) return;
      const single = (r.mask & (r.mask - 1)) === 0;
      if (single ? r.set : r.text && /: /.test(r.text)) parts.push(r.text);
    });
    f.value = parts.length ? parts.join('; ') : 'no bits set';
    return f;
  }

  // Run the generic (EMV Books 1-4) decoder of a tag, if the EMV module is loaded.
  function generic(tag, b, ctx) {
    const d = Emv && Emv.tags && Emv.tags[tag];
    if (!d || typeof d.decode !== 'function') return null;
    try { return Object.assign({}, d.decode(b, ctx) || {}); } catch (e) { return null; }
  }

  // ---------------------------------------------------------------- bit layouts

  // Application Interchange Profile in Kernel 4 (Table 5-2)
  const AIP_SPEC = [
    [
      { mask: 0x80, rfu: true },
      { mask: 0x40, text: 'SDA supported' },
      { mask: 0x20, text: 'DDA supported' },
      { mask: 0x10, text: 'Cardholder verification supported' },
      { mask: 0x08, text: 'Terminal risk management is to be performed' },
      { mask: 0x04, text: 'Issuer authentication supported' },
      { mask: 0x02, rfu: true },
      { mask: 0x01, text: 'CDA supported' },
    ],
    [
      { mask: 0x80, text: 'EMV and mag-stripe modes supported' },
      { mask: 0x40, text: 'Contactless Mobile supported' },
      { mask: 0x20, text: 'Host Card Emulation (HCE) supported' },
      { mask: 0x1F, rfu: true },
    ],
  ];

  // Terminal Verification Results in Kernel 4 (Table 10-1); also the IAC / TAC layout.
  const TVR_SPEC = [
    [
      { mask: 0x80, text: 'Offline data authentication was not performed' },
      { mask: 0x40, text: 'Offline static data authentication failed' },
      { mask: 0x20, text: 'Card data missing' },
      { mask: 0x10, text: 'Card appears on terminal exception file' },
      { mask: 0x08, rfu: true },
      { mask: 0x04, text: 'CDA failed' },
      { mask: 0x02, text: 'SDA selected' },
      { mask: 0x01, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Card and terminal have different application versions' },
      { mask: 0x40, text: 'Expired application' },
      { mask: 0x20, text: 'Application not yet effective' },
      { mask: 0x10, text: 'Requested service not allowed for card product' },
      { mask: 0x08, text: 'New card' },
      { mask: 0x07, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Cardholder verification failed' },
      { mask: 0x40, text: 'Unrecognised CVM' },
      { mask: 0x20, text: 'Mobile CVM Try Limit exceeded' },
      { mask: 0x10, text: 'PIN entry required and PIN pad not present or not working' },
      { mask: 0x08, text: 'PIN entry required, PIN pad present, but PIN was not entered' },
      { mask: 0x04, text: 'Online PIN entered' },
      { mask: 0x03, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Transaction exceeds floor limit' },
      { mask: 0x40, text: 'Lower consecutive offline limit exceeded' },
      { mask: 0x20, text: 'Upper consecutive offline limit exceeded' },
      { mask: 0x10, text: 'Transaction selected randomly for online processing' },
      { mask: 0x08, text: 'Merchant forced transaction online' },
      { mask: 0x07, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Default TDOL used' },
      { mask: 0x40, text: 'Issuer authentication was unsuccessful' },
      { mask: 0x20, text: 'Script processing failed before final GENERATE AC' },
      { mask: 0x10, text: 'Script processing failed after final GENERATE AC' },
      { mask: 0x0F, rfu: true },
    ],
  ];

  // Contactless Reader Capabilities (9F6D, Table 4-2): bits b8, b7 and b4. Same bits in Terminal Type -
  // Modified (Table 4-3).
  const CRC_VALUES = {
    0x00: 'Deprecated (or plain Terminal Type)', 0x08: 'Not available for use', 0x40: 'Deprecated', 0x48: 'Deprecated',
    0x80: 'Deprecated (EMV and mag-stripe, C-4 version 2.1)', 0x88: 'Not available for use',
    0xC0: 'Contactless EMV, CVM not required (C-4 version 2.2 or later)', 0xC8: 'Contactless EMV, CVM required (C-4 version 2.2 or later)',
  };
  const CRC_ENTRY = { mask: 0xC8, text: 'Contactless Reader Capabilities', values: CRC_VALUES };
  // Terminal Type (EMV Book 4 Annex A1, repeated in Table 4-1): digit 1 in b6-b5, digit 2 in b3-b1.
  const TT_OPERATOR = { mask: 0x30, text: 'Operational control', values: { 0x00: 'RFU', 0x10: 'Financial institution', 0x20: 'Merchant', 0x30: 'Cardholder' } };
  const TT_ENV = {
    mask: 0x07, text: 'Environment',
    values: { 0: 'RFU', 1: 'Attended, online only', 2: 'Attended, offline with online capability', 3: 'Attended, offline only', 4: 'Unattended, online only', 5: 'Unattended, offline with online capability', 6: 'Unattended, offline only', 7: 'RFU' },
  };
  const CRC_SPEC = [[{ mask: 0xC8, text: 'Contactless Reader Capabilities', values: CRC_VALUES }, { mask: 0x30, rfu: true }, { mask: 0x07, rfu: true }]];
  const TTM_SPEC = [[CRC_ENTRY, TT_OPERATOR, TT_ENV]];

  // Enhanced Contactless Reader Capabilities (9F6E, Table 4-4)
  const ECRC_SPEC = [
    [
      { mask: 0x80, text: 'Contact mode supported' },
      { mask: 0x40, text: 'Contactless mag-stripe mode supported' },
      { mask: 0x20, text: 'Contactless EMV full online mode supported (legacy, ignored)' },
      { mask: 0x10, text: 'Contactless EMV partial online mode supported' },
      { mask: 0x08, text: 'Contactless Mobile supported' },
      { mask: 0x04, text: 'Try Another Interface after a decline' },
      { mask: 0x03, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Mobile CVM supported' },
      { mask: 0x40, text: 'Online PIN supported' },
      { mask: 0x20, text: 'Signature supported' },
      { mask: 0x10, text: 'Plaintext offline PIN supported' },
      { mask: 0x0F, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Reader is unable to go online (offline only)' },
      { mask: 0x40, text: 'CVM required' },
      { mask: 0x3F, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Terminal exempt from No CVM checks' },
      { mask: 0x40, text: 'Delayed authorisation terminal' },
      { mask: 0x20, text: 'Transit terminal' },
      { mask: 0x18, rfu: true },
      { mask: 0x07, text: 'C-4 kernel version', values: { 0: 'RFU (not set)', 1: '2.2 - 2.3', 2: '2.4 - 2.6', 3: '2.7 or later', 4: 'RFU', 5: 'RFU', 6: 'RFU', 7: 'RFU' } },
    ],
  ];

  // Card Interface and Payment Capabilities (9F70, Table 5-1)
  const CIPC_SPEC = [
    [
      { mask: 0x80, text: 'Keyed data entry supported (embossed or printed PAN)' },
      { mask: 0x40, text: 'Physical magnetic stripe supported' },
      { mask: 0x20, text: 'Contact EMV interface supported' },
      { mask: 0x10, text: 'Contactless EMV interface supported' },
      { mask: 0x08, text: 'Mobile interface supported' },
      { mask: 0x04, text: 'Mag-stripe mode not supported' },
      { mask: 0x03, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Delayed authorisation usage information present' },
      { mask: 0x40, text: 'Valid at domestic terminals performing contactless delayed authorisation' },
      { mask: 0x20, text: 'Valid at international terminals performing contactless delayed authorisation' },
      { mask: 0x1F, rfu: true },
    ],
  ];

  // ---------------------------------------------------------------- enumerations

  // Mobile CVM Results (9F71, Table 8-1)
  const MCVM_PERFORMED = { 0x01: 'Mobile CVM performed', 0x3F: 'No CVM performed' };
  const MCVM_CONDITION = { 0x00: 'Mobile CVM not required', 0x03: 'Terminal required CVM' };
  const MCVM_RESULT = { 0x00: 'Unknown (Mobile CVM not performed)', 0x01: 'Mobile CVM failed', 0x02: 'Mobile CVM successful', 0x03: 'Mobile CVM blocked' };

  // Authorisation Response Code as Kernel 4 interprets it (Table 12-2)
  function arcMeaning(code) {
    if (code === '00' || code === '08' || code === '10' || code === '11') return 'issuer approved';
    if (code === '12') return 'try another interface if supported, otherwise decline';
    if (code === '13') return 'request online PIN if supported, otherwise try another interface';
    return 'issuer declined';
  }

  // ---------------------------------------------------------------- decoders

  function bitsDec(spec, note) { return function (b) { return bm(b, spec, note ? { note: note } : undefined); }; }

  function decAip(b) {
    const r = bm(b, AIP_SPEC, { note: 'AIP layout of Kernel 4 (Book C-4 Table 5-2)' });
    if (b.length > 0 && (b[0] & 0x60)) worst(addNote(r, 'Kernel 4 cards do not support SDA or DDA (only CDA).'), 'warn');
    if (b.length > 1 && !(b[1] & 0x80)) addNote(r, 'Byte 2 b8 = 0 means mag-stripe mode only, which Kernel 4 no longer supports (5.4).');
    return r;
  }

  function decTvr(b) { return bm(b, TVR_SPEC, { note: 'TVR layout of Kernel 4 (Book C-4 Table 10-1)' }); }

  function crcCheck(r, v) {
    const k = v & 0xC8;
    if (k === 0x08 || k === 0x88) worst(addNote(r, 'This combination is not available for use (Table 4-2).'), 'warn');
    else if (k !== 0xC0 && k !== 0xC8) addNote(r, 'Deprecated value, kept for backward compatibility only; Kernel 4 readers use 11xx0xxx or 11xx1xxx.');
    return r;
  }

  function decCrc(b) {
    const r = bm(b, CRC_SPEC, { note: 'Bits b8, b7 and b4 only; the reader ORs them into Terminal Type 9F35 for the GPO (Book C-4 4.3.3)' });
    if (b.length === 1) crcCheck(r, b[0]);
    return r;
  }

  // Terminal Type in Kernel 4: plain (Book 4 Annex A1) or Terminal Type - Modified (Table 4-3).
  function decTermType(b) {
    if (b.length !== 1) return err('Terminal Type must be 1 byte');
    const v = b[0];
    if ((v & 0xC8) === 0) {
      const g = generic('9F35', b);
      if (g && g.value) return addNote(g, 'Kernel 4: no Contactless Reader Capabilities bits set, so this is the unmodified Terminal Type.');
    }
    const r = bm(b, TTM_SPEC, { note: 'Terminal Type - Modified: Terminal Type ORed with Contactless Reader Capabilities 9F6D (Book C-4 Table 4-3)' });
    if ((v & 0xC8) === 0) r.note = 'Terminal Type (Book C-4 Table 4-1)';
    else crcCheck(r, v);
    if ((v & 0x30) === 0 || (v & 0x07) === 0 || (v & 0x07) === 7) worst(addNote(r, 'Terminal Type digits are not a valid EMV Terminal Type.'), 'warn');
    return r;
  }

  function decEcrc(b) {
    const r = bm(b, ECRC_SPEC, { note: 'Book C-4 Table 4-4; byte 1 b6 is ignored by the reader' });
    if (b.length > 0 && (b[0] & 0x40)) worst(addNote(r, 'Contactless mag-stripe mode is no longer supported; byte 1 b7 should be 0.'), 'warn');
    if (b.length > 0 && (b[0] & 0x80) && !(b[0] & 0x04)) addNote(r, 'With contact mode supported, Try Another Interface after a decline is expected to be set too (Table 4-4 note 1).');
    return r;
  }

  function enumField(name, byte, table, sec) {
    const ok = has(table, byte);
    return U.field(name, [byte], hx(byte) + ': ' + (ok ? table[byte] : 'RFU'), ok ? undefined : warn('RFU value (' + sec + ')'));
  }

  function decMobileCvm(b) {
    if (b.length !== 3) return err('Mobile CVM Results must be 3 bytes');
    const ch = [
      enumField('CVM Performed', b[0], MCVM_PERFORMED, 'Table 8-1'),
      enumField('CVM Condition', b[1], MCVM_CONDITION, 'Table 8-1'),
      enumField('CVM Result', b[2], MCVM_RESULT, 'Table 8-1'),
    ];
    const r = { value: ch.map(function (c) { return c.value.slice(4); }).join('; '), children: ch };
    if (ch.some(function (c) { return c.severity; })) r.severity = 'warn';
    if (b[2] === 0x03) addNote(r, 'Blocked: the reader treats Mobile CVM as unsuccessful (8.2.4).');
    return r;
  }

  function decArc(b) {
    if (b.length !== 2) return err('Authorisation Response Code must be 2 bytes');
    const code = U.ascii(b);
    return { value: '"' + code + '": ' + arcMeaning(code), note: 'As Kernel 4 interprets the ARC (Book C-4 Table 12-2)' };
  }

  function decIssuerAuth(b) {
    if (b.length < 8 || b.length > 16) return err('Issuer Authentication Data must be 8 to 16 bytes');
    const ch = [U.field('ARPC', sub(b, 0, 8), null, { note: 'Authorisation Response Cryptogram' })];
    if (b.length >= 10) {
      ch.push(Object.assign(U.field('Authorisation Response Code', sub(b, 8, 10), null, { tag: '8A' }), decArc(sub(b, 8, 10))));
      if (b.length > 10) ch.push(U.field('Additional data', sub(b, 10), null, { note: 'Proprietary' }));
    } else if (b.length > 8) ch.push(U.field('Additional data', sub(b, 8), null, warn('Expected the 2-byte ARC after the ARPC')));
    return { value: b.length >= 10 ? 'ARPC + ARC ' + ch[1].value : 'ARPC', children: ch, note: 'Kernel 4: first 8 bytes ARPC, then the ARC (Book C-4 Table 14-1)' };
  }

  // CVM code 01 (plaintext PIN by ICC) is Mobile CVM in Kernel 4 (8.2.3.3).
  const MOBILE = 'Mobile CVM (code 01, plaintext PIN by ICC in EMV)';
  function mobileText(s) {
    return String(s || '').replace(/Plaintext PIN verification performed by ICC|Plaintext PIN verified by ICC|Plaintext offline PIN/i, MOBILE);
  }
  function decCvmList(b, ctx) {
    const r = generic('8E', b, ctx) || { value: b.length + ' bytes' };
    let mobile = false;
    (r.children || []).forEach(function (c) {
      if (!/^CV Rule/.test(c.name) || !c.hex) return;
      if ((parseInt(c.hex.slice(0, 2), 16) & 0x3F) !== 0x01) return;
      mobile = true;
      const v = mobileText(c.value);
      c.value = v === c.value ? MOBILE + '; ' + c.value : v;
      (c.bits || []).forEach(function (row) { if (row.mask === 0x3F) row.text = 'CVM code: ' + MOBILE; });
    });
    if (mobile) addNote(r, 'In Kernel 4 the plaintext offline PIN CVM code means Mobile CVM (Book C-4 8.2.3.3).');
    return r;
  }
  function decCvmResults(b, ctx) {
    const r = generic('9F34', b, ctx) || { value: U.hex(b) };
    if (b.length === 3 && (b[0] & 0x3F) === 0x01) {
      const v = mobileText(r.value);
      r.value = v === r.value ? MOBILE + '; ' + r.value : v;
      addNote(r, 'In Kernel 4 CVM code 01 is Mobile CVM (Book C-4 8.2.3.3).');
    }
    return r;
  }

  function decCurrency(b, ctx) {
    const g = generic('9F42', b, ctx);
    if (g && g.value) return g;
    const d = U.bcd(b);
    return { value: typeof EH.currencyText === 'function' ? EH.currencyText(d) : d };
  }
  function decAn(b) { return { value: '"' + U.ascii(b) + '"' }; }
  function decN(b) { return { value: U.bcd(b) }; }
  function decFormFactor(b) {
    const d = U.bcd(b);
    return { value: d, note: 'n6; the coding of the digits is set by the payment system (not defined in Book C-4)' };
  }

  // len: exact number, array of allowed lengths, or { min, max }
  function lenOk(len, n) {
    if (len == null) return true;
    if (typeof len === 'number') return n === len;
    if (Array.isArray(len)) return len.indexOf(n) !== -1;
    return n >= (len.min || 0) && n <= (len.max == null ? Infinity : len.max);
  }
  function lenText(len) {
    if (typeof len === 'number') return String(len);
    if (Array.isArray(len)) return len.join(' or ');
    return len.min != null && len.min > 0 ? len.min + ' to ' + len.max : 'up to ' + len.max;
  }

  // Tag definition: name, format, Book C-4 section, length rule, decoder.
  function T(name, format, sec, len, decode, extra) {
    const d = { name: name, format: format, source: src(sec), length: len };
    const fn = decode || null;
    if (fn || len != null) {
      d.decode = function (b, ctx) {
        let r = fn ? fn(b, ctx) : null;
        if (!lenOk(len, b.length)) {
          r = Object.assign({}, r || {});
          if (r.severity !== 'error') r.severity = 'warn';
          r.note = 'Length ' + b.length + ', expected ' + lenText(len) + ' (' + src(sec) + ')' + (r.note ? '. ' + r.note : '');
        }
        return r;
      };
    }
    if (extra) Object.assign(d, extra);
    return d;
  }

  // Data objects defined only by Book C-4 among the EMV books.
  const TAGS = {
    '9F6D': T('Contactless Reader Capabilities', 'b', 'Table 4-2', 1, decCrc, { template: 'Terminal configuration' }),
    '9F67': T('Form Factor', 'n', 'Table 14-1', 3, decFormFactor, { template: '70 (READ RECORD)' }),
  };

  // Kernel 4 meanings of tags used differently by other kernels or by EMV Books 1-4.
  const KERNEL_TAGS = {
    '82': T('Application Interchange Profile', 'b', 'Table 5-2', 2, decAip, { template: '77 / 80 (GPO)' }),
    '95': T('Terminal Verification Results', 'b', 'Table 10-1', 5, decTvr, { template: 'Terminal' }),
    '9F0D': T('Issuer Action Code - Default', 'b', 'Table 10-1', 5, bitsDec(TVR_SPEC, 'Kernel 4 TVR layout (Book C-4 Table 10-1)'), { template: '70' }),
    '9F0E': T('Issuer Action Code - Denial', 'b', 'Table 10-1', 5, bitsDec(TVR_SPEC, 'Kernel 4 TVR layout (Book C-4 Table 10-1)'), { template: '70' }),
    '9F0F': T('Issuer Action Code - Online', 'b', 'Table 10-1', 5, bitsDec(TVR_SPEC, 'Kernel 4 TVR layout (Book C-4 Table 10-1)'), { template: '70' }),
    '9F35': T('Terminal Type', 'n', 'Tables 4-1, 4-3', 1, decTermType, { template: 'Terminal; PDOL data' }),
    '9F6D': TAGS['9F6D'],
    '9F6E': T('Enhanced Contactless Reader Capabilities', 'b', 'Table 4-4', 4, decEcrc, { template: 'PDOL data (GPO)' }),
    '9F70': T('Card Interface and Payment Capabilities', 'b', 'Table 5-1', 2, bitsDec(CIPC_SPEC, 'Book C-4 Table 5-1')),
    '9F71': T('Mobile CVM Results', 'b', 'Table 8-1', 3, decMobileCvm, { template: '77 (GPO)' }),
    '9F50': T('Application Dual Currency Code', 'n', 'Table 14-1', 2, decCurrency, { template: '70' }),
    '9F5A': T('Membership Product Identifier', 'an', 'section 14', { max: 8 }, decAn, { template: '70' }),
    '9F5B': T('Product Membership Number', 'an', 'section 14', { max: 32 }, decAn, { template: '70' }),
    '9F67': TAGS['9F67'],
    '9F77': T('Application Specification Version', 'an', 'Table 14-1', { max: 6 }, decAn, { template: '70' }),
    '8E': T('Cardholder Verification Method (CVM) List', 'b', '8.2.3.3', { min: 8, max: 32 }, decCvmList, { template: '70' }),
    '9F34': T('Cardholder Verification Method (CVM) Results', 'b', '8.2.3.3', 3, decCvmResults, { template: 'Terminal' }),
    '8A': T('Authorisation Response Code', 'an', 'Table 12-2', 2, decArc, { template: 'Issuer response' }),
    '91': T('Issuer Authentication Data', 'b', 'Table 14-1', { min: 8, max: 16 }, decIssuerAuth, { template: 'Issuer response' }),
  };

  // Annex A (Table 14-1): every tagged data element, with format, length rule and where it is found.
  // [tag, name, format, length rule, where]
  const DICT = [
    ['9F02', 'Amount, Authorised', 'n 12', 6, 'CDOL1 data'],
    ['9F03', 'Amount, Other', 'n 12', 6, 'CDOL1 data'],
    ['9F26', 'Application Cryptogram', 'b 64', 8, '77 / 80 (GENERATE AC)'],
    ['9F42', 'Application Currency Code', 'n 3', 2, '70'],
    ['4F', 'Application Identifier (ADF Name)', 'b', { min: 5, max: 16 }, '61 (PPSE)'],
    ['84', 'Dedicated File (DF) Name', 'b', { min: 5, max: 16 }, '6F (SELECT)'],
    ['9F05', 'Application Discretionary Data', 'b', { min: 1, max: 32 }, '70'],
    ['9F50', 'Application Dual Currency Code', 'n 3', 2, '70'],
    ['5F25', 'Application Effective Date', 'n 6 (YYMMDD)', 3, '70'],
    ['70', 'Application Elementary File (AEF) Data Template', 'var', null, 'READ RECORD'],
    ['5F24', 'Application Expiration Date', 'n 6 (YYMMDD)', 3, '70 (mandatory)'],
    ['94', 'Application File Locator', 'var', { max: 64 }, '77 / 80 (GPO, mandatory)'],
    ['82', 'Application Interchange Profile', 'b 16', 2, '77 / 80 (GPO, mandatory)'],
    ['50', 'Application Label', 'ans 1-16', { min: 1, max: 16 }, 'A5 / 61 (SELECT)'],
    ['5A', 'Application Primary Account Number (PAN)', 'cn up to 19', { max: 10 }, '70 (mandatory)'],
    ['5F34', 'Application PAN Sequence Number', 'n 2', 1, '70 (00 or predictable by the issuer)'],
    ['87', 'Application Priority Indicator', 'b 8', 1, 'A5 / 61 (SELECT)'],
    ['9F46', 'ICC Public Key Certificate', 'b', { max: 247 }, '70 (CDA)'],
    ['9F47', 'ICC Public Key Exponent', 'b', [1, 3], '70 (CDA)'],
    ['9F48', 'ICC Public Key Remainder', 'b', null, '70 (CDA)'],
    ['9F77', 'Application Specification Version', 'an', { max: 6 }, '70'],
    ['9F0A', 'Application Selection Registered Proprietary Data', 'b', null, '61 (PPSE) / BF0C'],
    ['61', 'Application Template', 'b', { max: 252 }, 'PPSE directory entry'],
    ['9F36', 'Application Transaction Counter', 'b 16', 2, '77 / 80 (GENERATE AC)'],
    ['9F07', 'Application Usage Control', 'b 16', 2, '70'],
    ['9F08', 'Application Version Number (card)', 'b 16', 2, '70 (always 0001 for Book C-4)'],
    ['9F09', 'Application Version Number (terminal)', 'b 16', 2, 'Terminal'],
    ['8A', 'Authorisation Response Code', 'an 2', 2, 'Issuer response'],
    ['9F70', 'Card Interface and Payment Capabilities', 'b 16', 2, '70'],
    ['8C', 'CDOL1', 'b', { max: 252 }, '70 (mandatory)'],
    ['8D', 'CDOL2', 'b', { max: 252 }, '70'],
    ['5F20', 'Cardholder Name', 'ans 2-26', { min: 2, max: 26 }, '70 (static value, 23 bytes at most recommended)'],
    ['9F0B', 'Cardholder Name - Extended', 'ans 27-45', { min: 27, max: 45 }, '70'],
    ['8E', 'CVM List', 'b', { max: 32 }, '70'],
    ['8F', 'Certification Authority Public Key Index', 'b 8', 1, '70 (ODA)'],
    ['9F6D', 'Contactless Reader Capabilities', 'b', 1, 'Terminal configuration'],
    ['9F27', 'Cryptogram Information Data', 'b 8', 1, '77 / 80 (GENERATE AC)'],
    ['9F6E', 'Enhanced Contactless Reader Capabilities', 'b 32', 4, 'PDOL data (GPO)'],
    ['A5', 'FCI Proprietary Template', 'var', null, '6F (SELECT)'],
    ['6F', 'FCI Template', 'var', { max: 64 }, 'SELECT response'],
    ['9F67', 'Form Factor', 'n 6', 3, '70'],
    ['9F4C', 'ICC Dynamic Number', 'b', 8, 'Signed Dynamic Application Data (CDA)'],
    ['9F0D', 'Issuer Action Code - Default', 'b 40', 5, '70'],
    ['9F0E', 'Issuer Action Code - Denial', 'b 40', 5, '70'],
    ['9F0F', 'Issuer Action Code - Online', 'b 40', 5, '70'],
    ['9F10', 'Issuer Application Data', 'b', { max: 32 }, '77 / 80 (GENERATE AC); carries the Cryptogram Version Number (01, 32 or 33) and the 4-byte CVR'],
    ['91', 'Issuer Authentication Data', 'b 64-128', { min: 8, max: 16 }, 'Issuer response (ARPC + ARC)'],
    ['9F11', 'Issuer Code Table Index', 'n 2', 1, 'A5 (SELECT)'],
    ['5F28', 'Issuer Country Code', 'n 3', 2, '70'],
    ['90', 'Issuer Public Key Certificate', 'b', { min: 64, max: 248 }, '70 (ODA)'],
    ['9F32', 'Issuer Public Key Exponent', 'b', [1, 3], '70 (ODA)'],
    ['92', 'Issuer Public Key Remainder', 'b', null, '70 (ODA)'],
    ['9F2A', 'Kernel Identifier', 'b', 1, '61 (PPSE); 04 = Kernel 4'],
    ['5F2D', 'Language Preference', 'an 2', { min: 2, max: 8 }, 'A5 (SELECT)'],
    ['9F25', 'Last 4 Digits of PAN', 'n 4', 2, '70'],
    ['9F5A', 'Membership Product Identifier', 'an', { max: 8 }, '70'],
    ['9F15', 'Merchant Category Code', 'n 4', 2, 'PDOL data'],
    ['9F4E', 'Merchant Name and Location', 'ans', null, 'PDOL data'],
    ['9F71', 'Mobile CVM Results', 'b 24', 3, '77 (GPO)'],
    ['9F24', 'Payment Account Reference (PAR)', 'an', 29, '70'],
    ['9F38', 'Processing Options Data Object List (PDOL)', 'b', null, 'A5 (SELECT; required for EMV mode)'],
    ['9F5B', 'Product Membership Number', 'an', { max: 32 }, '70 (only with 9F5A)'],
    ['5F30', 'Service Code', 'n 3', 2, '70'],
    ['88', 'Short File Identifier (SFI)', 'b 8', 1, 'A5 (SELECT)'],
    ['93', 'Signed Static Application Data', 'b', { min: 64, max: 248 }, '70'],
    ['9F4A', 'Static Data Authentication Tag List', 'b', null, '70 (only 82 allowed)'],
    ['9F33', 'Terminal Capabilities', 'b 24', 3, 'Terminal'],
    ['9F1A', 'Terminal Country Code', 'n 3', 2, 'CDOL1 data'],
    ['9F1B', 'Terminal Floor Limit', 'b 32', 4, 'Entry Point'],
    ['9F35', 'Terminal Type', 'n 2', 1, 'Terminal; PDOL data (may be Terminal Type - Modified)'],
    ['95', 'Terminal Verification Results', 'b 40', 5, 'CDOL1 data'],
    ['9F19', 'Token Requestor ID', 'n 11', 6, '70'],
    ['57', 'Track 2 Equivalent Data', 'cn', { max: 19 }, '70'],
    ['5F2A', 'Transaction Currency Code', 'n 3', 2, 'CDOL1 data'],
    ['9A', 'Transaction Date', 'n 6 (YYMMDD)', 3, 'CDOL1 data'],
    ['9C', 'Transaction Type', 'n 2', 1, 'CDOL1 data'],
    ['9F37', 'Unpredictable Number', 'b 32', 4, 'CDOL1 data'],
  ];
  const DICTIONARY = {};
  DICT.forEach(function (e) {
    DICTIONARY[e[0]] = { tag: e[0], name: e[1], format: e[2], length: e[3], where: e[4], source: src('Annex A Table 14-1') };
  });

  // ---------------------------------------------------------------- trace state

  const PPSE = '325041592E5359532E4444463031';
  function tlvNodes(bytes) {
    if (!bytes || !bytes.length) return [];
    try { return Codec.decodeTlv(bytes); } catch (e) { return []; }
  }
  function walk(nodes, fn) {
    for (const n of nodes) {
      if (fn(n) === false) return false;
      if (n.children && walk(n.children, fn) === false) return false;
    }
    return true;
  }
  function find(nodes, tag) {
    let v = null;
    walk(nodes, function (n) { if (n.tag === tag) { v = n.value; return false; } return true; });
    return v;
  }
  function respData(r) { return r && r.length >= 2 ? r.subarray(0, r.length - 2) : null; }
  function hexToBytesSafe(h) { try { return Codec.hexToBytes(h || ''); } catch (e) { return null; } }
  // DOL items [{ tag, len }]
  function dolItems(dolHex) {
    const b = hexToBytesSafe(dolHex);
    const out = [];
    let p = 0;
    while (b && p < b.length) {
      const s = p;
      if ((b[p++] & 0x1F) === 0x1F) {
        while (p < b.length && (b[p] & 0x80)) p++;
        p++;
      }
      if (p >= b.length) break; // truncated tag or missing length
      out.push({ tag: U.hex(sub(b, s, p)), len: b[p++] });
    }
    return out;
  }
  // Parsed response TLV of a history entry, cached per entry.
  const NODES = typeof WeakMap === 'function' ? new WeakMap() : null;
  function entryNodes(h) {
    const c = NODES ? NODES.get(h) : null;
    if (c && c.r === h.response) return c.n;
    const n = tlvNodes(respData(h.response));
    if (NODES) NODES.set(h, { r: h.response, n: n });
    return n;
  }

  // PDOL / CDOL1 / CDOL2 / number of GENERATE ACs since the last application SELECT.
  function traceState(history) {
    const st = { pdol: null, cdol1: null, cdol2: null, genAc: 0, k4: false };
    (history || []).forEach(function (h) {
      if (!h || typeof h !== 'object') return;
      const nodes = entryNodes(h);
      if (h.ins === 0xA4 && h.p1 === 0x04) {
        if (h.data && U.hex(h.data) === PPSE) return;
        st.pdol = find(nodes, '9F38');
        st.cdol1 = null; st.cdol2 = null; st.genAc = 0;
        st.k4 = pdolIsK4(st.pdol);
        return;
      }
      if (h.ins === 0xAE) st.genAc++;
      const c1 = find(nodes, '8C');
      const c2 = find(nodes, '8D');
      if (c1) st.cdol1 = c1;
      if (c2) st.cdol2 = c2;
    });
    return st;
  }

  // ---------------------------------------------------------------- kernel detection

  // Only Kernel 4 asks the reader for 9F6E (4 bytes, Enhanced Contactless Reader Capabilities) or 9F6D
  // in a PDOL; other kernels use 9F6E for card data.
  function pdolIsK4(pdolHex) {
    if (!pdolHex) return false;
    return dolItems(pdolHex).some(function (i) { return (i.tag === '9F6E' && i.len === 4) || i.tag === '9F6D'; });
  }
  function detectKernel(info) {
    const i = info || {};
    const data = typeof i.data === 'string' ? hexToBytesSafe(i.data) : i.data;
    if (data && data.length) {
      // a SELECT response (or a TLV string) carrying the PDOL
      const p = find(tlvNodes(data), '9F38');
      if (p) return pdolIsK4(p) ? KERNEL : null;
    }
    return traceState(i.history).k4 ? KERNEL : null;
  }

  // ---------------------------------------------------------------- commands

  function isK4(ctx) { return !!(ctx && ctx.kernel === KERNEL); }
  // Same commands as EMV Book 3: only take over (with Kernel 4 checks) when Kernel 4 is in effect.
  function matchK4(cmd, ctx) { return isK4(ctx) ? 3 : false; }

  function zeroP(cmd, which) {
    const v = cmd[which];
    const name = which === 'p1' ? 'P1' : 'P2';
    return U.field(name, [v], v === 0 ? '00' : null, v === 0 ? undefined : warn('EMV Book 3 requires ' + name + ' = 00'));
  }
  function dolSplit(dolHex, v, ctx) {
    const dol = hexToBytesSafe(dolHex);
    if (!dol || typeof EH.splitDolData !== 'function') return undefined;
    try { return EH.splitDolData(dol, v, ctx); } catch (e) { return undefined; }
  }
  function describe(ctx, data) { return ctx && ctx.describeTlv ? ctx.describeTlv(data) : []; }
  function element(ctx, tag, v) {
    return ctx && ctx.describeElement ? ctx.describeElement(tag, v) : U.field(tag, v, null, { tag: tag });
  }
  function mandatory(nodes, list, what) {
    const present = {};
    walk(nodes, function (n) { present[n.tag] = true; return true; });
    const miss = list.filter(function (t) { return !present[t]; });
    if (!miss.length) return null;
    return U.field('Mandatory data check', null, 'Missing: ' + miss.join(', '), warn(what));
  }
  function format1(data, ctx, split) {
    const nodes = tlvNodes(data);
    if (nodes.length !== 1 || nodes[0].tag !== '80') return null;
    const v = hexToBytesSafe(nodes[0].value) || new Uint8Array(0);
    return [U.field('Response Message Template Format 1', v, null, { tag: '80', children: split(v) })];
  }

  const COMMANDS = [
    {
      ins: 0xA8, cla: 'proprietary', name: 'GET PROCESSING OPTIONS', source: src('4.3'), match: matchK4,
      decode: function (cmd, ctx) {
        const f = [zeroP(cmd, 'p1'), zeroP(cmd, 'p2')];
        const d = cmd.data || new Uint8Array(0);
        const nodes = tlvNodes(d);
        if (nodes.length !== 1 || nodes[0].tag !== '83') {
          f.push(U.field('Data', d, null, err('PDOL related data must be Command Template 83')));
          return f;
        }
        const v = hexToBytesSafe(nodes[0].value) || new Uint8Array(0);
        const st = traceState(ctx && ctx.history);
        const kids = v.length && st.pdol ? dolSplit(st.pdol, v, ctx) : undefined;
        const items = st.pdol ? dolItems(st.pdol) : [];
        const tt = items.some(function (i) { return i.tag === '9F35'; });
        const ec = items.some(function (i) { return i.tag === '9F6E'; });
        let note = 'Values of the PDOL data objects without tags and lengths' + (kids ? '; split with the PDOL from the SELECT response' : '');
        if (tt && !ec) note += '. The PDOL asks for 9F35 but not 9F6E, so the reader sends Terminal Type - Modified (9F35 ORed with 9F6D, Book C-4 4.3.3)';
        else if (tt && ec) note += '. The PDOL asks for 9F6E, so 9F35 is the unmodified Terminal Type (Book C-4 4.3.3)';
        f.push(U.field('Data', d, null, {
          children: [U.field('Command Template', v, v.length ? v.length + ' bytes of PDOL related data' : 'empty (no PDOL)', { tag: '83', children: kids, note: note })],
        }));
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) {
        if (!data || !data.length) return null;
        if (data[0] === 0x80) {
          return format1(data, ctx, function (v) {
            if (v.length < 2) return [U.field('Data', v, null, err('Format 1 needs the AIP (2 bytes)'))];
            const ch = [element(ctx, '82', sub(v, 0, 2))];
            if (v.length > 2) ch.push(element(ctx, '94', sub(v, 2)));
            else ch.push(U.field('AFL check', null, 'Missing', warn('Kernel 4 terminates the transaction without an AFL')));
            return ch;
          }) || [U.field('Response data', data, null, err('Malformed Format 1 response'))];
        }
        const out = describe(ctx, data);
        if (data[0] !== 0x77) {
          out.push(U.field('Template check', null, 'Not template 77 or 80', warn('GPO response must be Format 1 or Format 2 (Book C-4 4.3.6)')));
          return out;
        }
        const m = mandatory(tlvNodes(data), ['82', '94'], 'Kernel 4 terminates the transaction without AIP and AFL (Book C-4 Table 14-1)');
        if (m) out.push(m);
        return out;
      },
      statusWords: { '6985': 'Conditions of use not satisfied' },
    },
    {
      ins: 0xAE, cla: 'proprietary', name: 'GENERATE AC', source: src('11'), match: matchK4,
      decode: function (cmd, ctx) {
        const types = { 0x00: 'AAC', 0x40: 'TC', 0x80: 'ARQC', 0xC0: 'RFU' };
        const p1 = U.bitmapField('P1', [cmd.p1], [[
          { mask: 0xC0, text: 'Reference control parameter', values: types },
          { mask: 0x20, rfu: true },
          { mask: 0x10, text: 'CDA signature requested' },
          { mask: 0x0F, rfu: true },
        ]]);
        p1.value = types[cmd.p1 & 0xC0] + ' requested' + (cmd.p1 & 0x10 ? ', CDA signature requested' : '');
        if ((cmd.p1 & 0xC0) === 0xC0) p1.severity = 'warn';
        const f = [p1, zeroP(cmd, 'p2')];
        const d = cmd.data || new Uint8Array(0);
        const st = traceState(ctx && ctx.history);
        const second = st.genAc > 0;
        const dol = second ? st.cdol2 : st.cdol1;
        const kids = d.length && dol ? dolSplit(dol, d, ctx) : undefined;
        f.push(U.field('Data', d, (second ? 'CDOL2' : 'CDOL1') + ' related data, ' + d.length + ' bytes', {
          note: 'Values of the data objects in ' + (second ? 'CDOL2 (8D)' : 'CDOL1 (8C)') + ' without tags and lengths' + (kids ? '; split with the DOL from the trace' : ''),
          children: kids,
        }));
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) {
        if (!data || !data.length) return null;
        if (data[0] === 0x80) {
          return format1(data, ctx, function (v) {
            if (v.length < 11) return [U.field('Data', v, null, err('Format 1 needs CID (1) + ATC (2) + AC (8)'))];
            const ch = [element(ctx, '9F27', sub(v, 0, 1)), element(ctx, '9F36', sub(v, 1, 3)), element(ctx, '9F26', sub(v, 3, 11))];
            if (v.length > 11) ch.push(element(ctx, '9F10', sub(v, 11)));
            return ch;
          }) || [U.field('Response data', data, null, err('Malformed Format 1 response'))];
        }
        const out = describe(ctx, data);
        if (data[0] !== 0x77) {
          out.push(U.field('Template check', null, 'Not template 77 or 80', warn('GENERATE AC response must be Format 1 or Format 2 (Book C-4 11.2)')));
          return out;
        }
        const nodes = tlvNodes(data);
        const cda = cmd && (cmd.p1 & 0x10);
        const m = mandatory(nodes, cda ? ['9F27', '9F36', '9F4B'] : ['9F27', '9F36', '9F26'], 'GENERATE AC response without a mandatory data object');
        if (m) out.push(m);
        return out;
      },
      statusWords: {
        '6984': 'Mobile CVM required but not yet entered: Try Again so the cardholder completes the CVM on the device; a second 6984 after the restart ends the transaction (Book C-4 11.2.3)',
        '6985': 'Conditions of use not satisfied',
      },
    },
  ];

  // ---------------------------------------------------------------- stand-alone decoders

  // Annex A length rules for the tagged fields of a decoded tree (kernel 4 view).
  function checkLengths(fields) {
    (fields || []).forEach(function (f) {
      if (f.tag && has(DICTIONARY, f.tag) && f.hex != null && !has(KERNEL_TAGS, f.tag) && !has(TAGS, f.tag)) {
        const d = DICTIONARY[f.tag];
        const n = f.hex.length / 2;
        const prim = !/^(70|77|61|6F|A5|BF0C)$/.test(f.tag);
        if (prim && d.length != null && !lenOk(d.length, n)) {
          f.severity = f.severity === 'error' ? 'error' : 'warn';
          f.note = (f.note ? f.note + ' ' : '') + 'Kernel 4: length ' + n + ', expected ' + lenText(d.length) + ' (' + d.source + ').';
        }
      }
      if (f.children) checkLengths(f.children);
    });
    return fields;
  }

  const DECODERS = {
    'c4-data': {
      name: 'EMV Kernel 4 (C-4, American Express) data',
      decode: function (bytes, ctx) {
        const kids = ctx && ctx.describeTlv ? checkLengths(ctx.describeTlv(bytes, undefined, { kernel: KERNEL })) : [];
        const f = U.field('EMV Kernel 4 (C-4) data', bytes, null, { children: kids, note: 'BER-TLV decoded with the Kernel 4 meanings and the Annex A length rules (Book C-4)' });
        if (kids.some(function (c) { return c.severity === 'error'; })) f.severity = 'warn';
        return f;
      },
    },
    'c4-tvr': {
      name: 'EMV Kernel 4 (C-4) TVR / TAC / IAC',
      decode: function (bytes) {
        const f = U.bitmapField('Terminal Verification Results (Kernel 4)', bytes, TVR_SPEC, { note: 'Kernel 4 TVR layout, also used by the Terminal and Issuer Action Codes (Book C-4 Table 10-1)' });
        if (bytes.length !== 5) { f.severity = 'warn'; f.note += '. Length ' + bytes.length + ', expected 5.'; }
        return f;
      },
    },
  };

  return {
    id: 'emvc4',
    name: SRC,
    tags: TAGS,
    kernelTags: { '4': KERNEL_TAGS },
    dictionary: DICTIONARY,
    detectKernel: detectKernel,
    commands: COMMANDS,
    statusWords: {},
    decoders: DECODERS,
    helpers: { AIP_SPEC: AIP_SPEC, TVR_SPEC: TVR_SPEC, ECRC_SPEC: ECRC_SPEC, CIPC_SPEC: CIPC_SPEC, traceState: traceState },
  };
});
