/*
 * EMV Contactless Kernel 5 (JCB, EMV Contactless Book C-5 v2.12) domain module for the APDU / card
 * data decoder.
 *
 * - tags:        data objects that only Book C-5 defines among the EMV books (9F52, 9F60, DF73).
 * - kernelTags:  Kernel 5 meanings of tags that are coded differently elsewhere (AIP 82, TVR 95, IACs,
 *                Cardholder Verification Status 9F50, CVM Results 9F34, Device Information 9F6E,
 *                Terminal Interchange Profile 9F53, Offline Balance 9F5F, Partner Discretionary Data 9F7C,
 *                Transit Agent ID DF72). The core uses them when the kernel in effect is 5 and otherwise
 *                adds an "In Kernel 5: ..." note to the generic meaning.
 * - dictionary:  every tagged data element of Annex B (Table B-1) with format, length rule and where it
 *                is found; the 'c5-data' decoder checks lengths against it.
 * - decoders:    Kernel 5 configuration data without a tag (Combination Options, static Terminal
 *                Interchange Profile) and 'c5-data'.
 * - detectKernel: Kernel 5 evidence only (a PDOL asking for the Terminal Compatibility Indicator 9F52 or
 *                the 3-byte Terminal Interchange Profile 9F53). The core handles 9F2A and the AID RID.
 * - commands:    GET PROCESSING OPTIONS and GENERATE AC as Kernel 5 uses them (EMV / Legacy Mode,
 *                chapter 4); match() only applies them in Kernel 5.
 * Section / table references are to Book C-5 v2.12. Descriptions are paraphrased, not quoted.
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

  const SRC = 'EMV Contactless Book C-5';
  const KERNEL = '5';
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
  // Multi-bit fields whose value is not listed are RFU: flag them.
  function rfuValues(r) {
    if ((r.bits || []).some(function (row) { return !row.rfu && /: (RFU|RFU \/ unknown)/.test(row.text || ''); })) worst(addNote(r, 'RFU value in a coded field.'), 'warn');
    return r;
  }
  function range(from, to, text) { const o = {}; for (let i = from; i <= to; i++) o[i] = text; return o; }

  function generic(tag, b, ctx) {
    const d = Emv && Emv.tags && Emv.tags[tag];
    if (!d || typeof d.decode !== 'function') return null;
    try { return Object.assign({}, d.decode(b, ctx) || {}); } catch (e) { return null; }
  }

  // ---------------------------------------------------------------- bit layouts

  // Application Interchange Profile in Kernel 5 (A.1, Table A-1)
  const AIP_SPEC = [
    [
      { mask: 0x80, rfu: true },
      { mask: 0x40, text: 'SDA supported' },
      { mask: 0x20, text: 'DDA supported' },
      { mask: 0x10, text: 'Cardholder verification is supported' },
      { mask: 0x08, text: 'Terminal risk management is to be performed' },
      { mask: 0x04, text: 'Issuer authentication is supported' },
      { mask: 0x02, rfu: true },
      { mask: 0x01, text: 'CDA supported' },
    ],
    [
      { mask: 0x80, text: 'EMV Mode has been selected' },
      { mask: 0x7F, rfu: true },
    ],
  ];

  // Cardholder Verification Status (9F50, A.2, Table A-2)
  const CVS_SPEC = [[
    { mask: 0x80, rfu: true },
    { mask: 0x70, text: 'CVM', values: Object.assign({ 0x00: 'No CVM required', 0x10: 'Signature (paper) to be performed', 0x20: 'Online enciphered PIN to be performed', 0x30: 'CDCVM successfully performed' }, { 0x40: 'RFU', 0x50: 'RFU', 0x60: 'RFU', 0x70: 'RFU' }) },
    { mask: 0x0F, text: 'CDCVM selected', values: Object.assign(range(2, 15, 'RFU'), { 0: 'No CDCVM performed', 1: 'Confirmation code entered on the mobile device' }) },
  ]];

  // Combination Options (configuration, A.3, Table A-3)
  const COMBO_SPEC = [
    [
      { mask: 0x80, rfu: true },
      { mask: 0x40, text: 'Status Check supported' },
      { mask: 0x20, text: 'Offline data authentication supported' },
      { mask: 0x10, text: 'Exception file check required' },
      { mask: 0x08, text: 'Random transaction selection supported' },
      { mask: 0x04, text: 'Fixed to 0' },
      { mask: 0x02, text: 'EMV Mode supported (fixed to 1)' },
      { mask: 0x01, text: 'Legacy Mode supported' },
    ],
    [{ mask: 0xFF, rfu: true }],
  ];

  // Device Information (9F6E, A.5, Table A-6)
  const DEVICE_TYPES = Object.assign(range(9, 31, 'RFU'), {
    0: 'Card', 1: 'Smart phone', 2: 'Key fob', 3: 'Watch', 4: 'Mobile tag', 5: 'Wristband', 6: 'Mobile phone case or sleeve', 7: 'Glasses', 8: 'Tablet',
  });
  const SE_TYPES = Object.assign(range(7, 31, 'RFU'), { 0: 'RFU', 1: 'IC chip', 2: 'SIM', 3: 'Embedded SIM', 4: 'MicroSD', 5: 'IC tag', 6: 'Cloud SE (HCE)' });
  const DEVICE_SPEC = [
    [
      { mask: 0xE0, text: 'Device factor version', values: { 0x00: 'RFU', 0x20: '001', 0x40: 'RFU', 0x60: 'RFU', 0x80: 'RFU', 0xA0: 'RFU', 0xC0: 'RFU', 0xE0: 'RFU' } },
      { mask: 0x1F, text: 'Device factor type', values: DEVICE_TYPES },
    ],
    [
      { mask: 0xE0, rfu: true },
      { mask: 0x1F, text: 'SE type', values: SE_TYPES },
    ],
    [{ mask: 0xFF, rfu: true }],
    [{ mask: 0xFF, rfu: true }],
  ];

  // Issuer Update Parameter (9F60, A.6, Table A-7)
  const IUP_SPEC = [[
    { mask: 0xFC, rfu: true },
    { mask: 0x03, text: 'Issuer Update', values: {
      0: 'Not expected, the card can be removed',
      1: 'Expected, keep the card in the field during authorisation (present and hold)',
      2: 'Expected, present the card again after authorisation if needed (two presentments)',
      3: 'RFU',
    } },
  ]];

  // Terminal Compatibility Indicator (9F52, A.8, Table A-9)
  const TCI_SPEC = [[
    { mask: 0xFC, rfu: true },
    { mask: 0x02, text: 'EMV Mode supported (fixed to 1)' },
    { mask: 0x01, text: 'Fixed to 0' },
  ]];

  // Terminal Interchange Profile (9F53 dynamic / static configuration, A.9, Table A-10)
  const TIP_SPEC = [
    [
      { mask: 0x80, text: 'CVM required by reader' },
      { mask: 0x40, text: 'Signature supported' },
      { mask: 0x20, text: 'Online PIN supported' },
      { mask: 0x10, text: 'CDCVM supported' },
      { mask: 0x08, rfu: true },
      { mask: 0x04, text: 'Reader is a transit reader' },
      { mask: 0x02, text: 'EMV contact chip supported' },
      { mask: 0x01, text: 'Contact chip offline PIN supported' },
    ],
    [
      { mask: 0x80, text: 'Issuer Update supported' },
      { mask: 0x7F, rfu: true },
    ],
    [{ mask: 0xFF, rfu: true }],
  ];

  // Terminal Verification Results in Kernel 5 (A.10, Table A-11); also the IAC / TAC layout.
  const TVR_SPEC = [
    [
      { mask: 0x80, text: 'Offline data authentication was not performed' },
      { mask: 0x40, text: 'SDA failed (not applicable in Kernel 5)' },
      { mask: 0x20, text: 'ICC data missing' },
      { mask: 0x10, text: 'Card appears on terminal exception file' },
      { mask: 0x08, text: 'DDA failed (not applicable in Kernel 5)' },
      { mask: 0x04, text: 'CDA failed' },
      { mask: 0x03, rfu: true },
    ],
    [
      { mask: 0x80, text: 'ICC and terminal have different application versions (not applicable in Kernel 5)' },
      { mask: 0x40, text: 'Expired application' },
      { mask: 0x20, text: 'Application not yet effective' },
      { mask: 0x10, text: 'Requested service not allowed for card product' },
      { mask: 0x08, text: 'New card (not applicable in Kernel 5)' },
      { mask: 0x07, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Cardholder verification was not successful' },
      { mask: 0x40, text: 'Unrecognised CVM' },
      { mask: 0x20, text: 'PIN Try Limit exceeded (not applicable in Kernel 5)' },
      { mask: 0x10, text: 'PIN entry required and PIN pad not present or not working' },
      { mask: 0x08, text: 'PIN entry required, PIN pad present, but PIN was not entered' },
      { mask: 0x04, text: 'Online PIN entered' },
      { mask: 0x03, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Transaction exceeds floor limit' },
      { mask: 0x40, text: 'Lower consecutive offline limit exceeded (not applicable in Kernel 5)' },
      { mask: 0x20, text: 'Upper consecutive offline limit exceeded (not applicable in Kernel 5)' },
      { mask: 0x10, text: 'Transaction selected randomly for online processing' },
      { mask: 0x08, text: 'Merchant forced transaction online' },
      { mask: 0x07, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Default TDOL used (not applicable in Kernel 5)' },
      { mask: 0x40, text: 'Issuer authentication failed' },
      { mask: 0x20, text: 'Script processing failed before final GENERATE AC' },
      { mask: 0x10, text: 'Script processing failed after final GENERATE AC' },
      { mask: 0x08, rfu: true },
      { mask: 0x04, text: 'CA public key missing' },
      { mask: 0x03, rfu: true },
    ],
  ];
  // Bits the Kernel 5 TVR never sets (marked not applicable in Table A-11), per byte.
  const TVR_NA = [0x48, 0x88, 0x20, 0x60, 0x80];

  // ---------------------------------------------------------------- enumerations

  // CVM Results in Kernel 5 (A.4, Table A-4-1)
  const CVMR_PERFORMED = {
    0x3F: 'No CVM performed', 0x1F: 'No CVM required', 0x1E: 'Signature', 0x02: 'Online PIN',
    0x01: 'Plaintext PIN verification performed by ICC, or confirmation code entered on the mobile device',
  };
  const CVMR_CONDITION = { 0x00: 'Always' };
  const CVMR_RESULT = { 0x00: 'Unknown', 0x02: 'Successful' };
  // Outcome CVM implied by the CVM Results (Table A-5-2)
  const CVMR_OUTCOME = { '1F0002': 'No CVM', '1E0000': 'Obtain Signature', '020000': 'Online PIN', '010002': 'Confirmation Code Verified', '3F0000': 'N/A' };

  const TXN_TYPES = { '00': 'Purchase', '01': 'Cash advance', '09': 'Purchase with cashback', '20': 'Refund' };

  // ---------------------------------------------------------------- decoders

  function bitsDec(spec, note) { return function (b) { return rfuValues(bm(b, spec, note ? { note: note } : undefined)); }; }

  function decAip(b) {
    const r = bm(b, AIP_SPEC, { note: 'AIP layout of Kernel 5 (Book C-5 A.1)' });
    if (b.length === 2) r.value += b[1] & 0x80 ? '' : '; Legacy Mode card (AIP byte 2 = 00)';
    return r;
  }

  function decTvr(b) {
    const r = bm(b, TVR_SPEC, { note: 'TVR layout of Kernel 5 (Book C-5 A.10)' });
    for (let i = 0; i < b.length && i < 5; i++) {
      if (b[i] & TVR_NA[i]) { worst(addNote(r, 'A bit that is not applicable in Kernel 5 is set (always 0 there).'), 'warn'); break; }
    }
    return r;
  }
  function decActionCode(what) {
    return function (b) { return addNote(bm(b, TVR_SPEC), 'Kernel 5 TVR layout (Book C-5 A.10); a set bit ' + what + ' for that TVR condition.'); };
  }

  function decCvs(b) {
    const r = rfuValues(bm(b, CVS_SPEC, { note: 'Book C-5 A.2' }));
    if (b.length === 1 && (b[0] & 0x0F) && (b[0] & 0x70) !== 0x30) worst(addNote(r, 'A CDCVM method is given but the CVM is not CDCVM.'), 'warn');
    return r;
  }

  function enumField(name, byte, table, sec) {
    const ok = has(table, byte);
    return U.field(name, [byte], hx(byte) + ': ' + (ok ? table[byte] : 'RFU'), ok ? undefined : warn('RFU value (' + sec + ')'));
  }
  function decCvmResults(b) {
    if (b.length !== 3) return err('CVM Results must be 3 bytes');
    const ch = [
      enumField('CVM Performed', b[0], CVMR_PERFORMED, 'Table A-4-1'),
      enumField('CVM Condition', b[1], CVMR_CONDITION, 'Table A-4-1'),
      enumField('CVM Result', b[2], CVMR_RESULT, 'Table A-4-1'),
    ];
    const key = U.hex(b);
    const r = { value: ch.map(function (c) { return c.value.slice(4); }).join('; '), children: ch, note: 'Kernel 5 coding (Book C-5 A.4)' };
    if (has(CVMR_OUTCOME, key)) addNote(r, 'Set by the Kernel for Outcome CVM ' + CVMR_OUTCOME[key] + ' (Table A-5-2).');
    if (ch.some(function (c) { return c.severity; })) r.severity = 'warn';
    return r;
  }

  function decDevice(b) { return rfuValues(bm(b, DEVICE_SPEC, { note: 'Book C-5 A.5' })); }

  function decTip(isStatic) {
    return function (b) {
      const r = rfuValues(bm(b, TIP_SPEC, { note: 'Book C-5 A.9' }));
      if (isStatic && b.length && (b[0] & 0x80)) addNote(r, 'Byte 1 b8 is not applicable to the static profile; the Kernel sets it in the dynamic 9F53.');
      return r;
    };
  }

  function decTci(b) {
    const r = bm(b, TCI_SPEC, { note: 'Book C-5 A.8; the Kernel sends 02' });
    if (b.length === 1 && b[0] === 0x00) addNote(r, '00 is the reset value (3.2.1.4); the Kernel sets 02 before the GPO.');
    else if (b.length === 1 && b[0] !== 0x02) worst(addNote(r, 'Expected 02 (b2 fixed to 1, b1 fixed to 0).'), 'warn');
    return r;
  }

  function decCombo(b) {
    const r = bm(b, COMBO_SPEC, { note: 'Book C-5 A.3' });
    if (b.length && ((b[0] & 0x04) || !(b[0] & 0x02))) worst(addNote(r, 'Byte 1 b3 is fixed to 0 and b2 (EMV Mode supported) to 1.'), 'warn');
    return r;
  }

  function decPdd(b) {
    const d = U.bcd(b);
    if (!d.length) return { value: 'empty' };
    const type = d[0];
    const T = { 0: 'Not used', 1: 'Japanese issuer', 2: 'Non-Japanese issuer' };
    const ch = [U.field('PDD Type Indicator', null, type + ': ' + (has(T, type) ? T[type] : 'RFU'), has(T, type) ? undefined : warn('RFU type'))];
    if (d.length > 1) ch.push(U.field('Category Code', null, d[1], type === '1' ? { note: "Issuer's category code" } : (d[1] !== '0' ? warn('Must be 0 unless the type is 1') : undefined)));
    if (d.length > 2) {
      const cc = d.slice(2, 6);
      let v = cc;
      if (type === '2' && typeof EH.countryText === 'function') v = EH.countryText(cc);
      ch.push(U.field(type === '2' ? 'Country Code' : 'Company Code', null, v, type === '0' && cc !== '0000' ? warn('Must be 0000 when the type is 0') : { note: type === '1' ? "Issuer's company code" : type === '2' ? 'Issuer country code (ISO 3166)' : undefined }));
    }
    if (d.length > 6) {
      const idd = d.slice(6);
      ch.push(U.field('Issuer Discretionary Field', null, idd, type === '0' && /[^0]/.test(idd) ? warn('Must be all 0 when the type is 0') : { note: 'Issuer proprietary data' }));
    }
    const r = { value: ch.slice(0, 3).map(function (c) { return c.name + ' ' + c.value; }).join('; '), children: ch, note: 'Nibble coded (Book C-5 A.7)' };
    if (ch.some(function (c) { return c.severity; })) r.severity = 'warn';
    return r;
  }

  function decAmount(b) {
    const d = U.bcd(b);
    if (!/^\d+$/.test(d)) return err('Must be n12 (BCD digits)', { value: d });
    const n = String(parseInt(d, 10)).padStart(3, '0');
    return { value: n.slice(0, -2) + '.' + n.slice(-2), note: 'n12; shown with 2 decimals (the exponent depends on the currency)' };
  }
  function decBin(note) { return function (b) { return { value: b.length + ' bytes', note: note }; }; }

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

  // Tag definition: name, format, Book C-5 section, length rule, decoder.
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

  // Data objects defined only by Book C-5 among the EMV books.
  const TAGS = {
    '9F52': T('Terminal Compatibility Indicator', 'b', 'A.8', 1, decTci, { template: 'PDOL data (GPO)' }),
    '9F60': T('Issuer Update Parameter', 'b', 'A.6', 1, bitsDec(IUP_SPEC, 'Book C-5 A.6'), { template: '77 (GENERATE AC)' }),
    'DF73': T('Transit Related Data', 'b', 'Table B-1', 50, decBin('Transit agent proprietary data, requested in CDOL1'), { template: 'CDOL1 data' }),
  };

  // Kernel 5 meanings of tags used differently by other kernels or by EMV Books 1-4.
  const KERNEL_TAGS = {
    '82': T('Application Interchange Profile', 'b', 'A.1', 2, decAip, { template: '77 / 80 (GPO)' }),
    '95': T('Terminal Verification Results', 'b', 'A.10', 5, decTvr, { template: 'Terminal' }),
    '9F0D': T('Issuer Action Code - Default', 'b', 'A.10', 5, decActionCode('declines when the reader cannot go online'), { template: '70' }),
    '9F0E': T('Issuer Action Code - Denial', 'b', 'A.10', 5, decActionCode('declines offline'), { template: '70' }),
    '9F0F': T('Issuer Action Code - Online', 'b', 'A.10', 5, decActionCode('sends the transaction online'), { template: '70' }),
    '9F34': T('Cardholder Verification Method (CVM) Results', 'b', 'A.4', 3, decCvmResults, { template: 'Terminal' }),
    '9F50': T('Cardholder Verification Status', 'b', 'A.2', 1, decCvs, { template: '77 (GENERATE AC)' }),
    '9F52': TAGS['9F52'],
    '9F53': T('Terminal Interchange Profile (dynamic)', 'b', 'A.9', 3, decTip(false), { template: 'PDOL / CDOL1 data' }),
    '9F5F': T('Offline Balance', 'n', 'Table B-1', 6, decAmount, { template: '77 (GENERATE AC)' }),
    '9F60': TAGS['9F60'],
    '9F6E': T('Device Information', 'an', 'A.5', 4, decDevice, { template: '70 / 77' }),
    '9F7C': T('Partner Discretionary Data', 'b', 'A.7', { max: 32 }, decPdd, { template: '70 / 77' }),
    'DF72': T('Transit Agent ID', 'b', 'Table B-1', 16, decBin('Identifies the transit agent within its region and location; requested in CDOL1'), { template: 'CDOL1 data' }),
    'DF73': TAGS['DF73'],
  };

  // Annex B (Table B-1): every tagged data element, with format, length rule and where it is found.
  // [tag, name, format, length rule, where]
  const DICT = [
    ['9F01', 'Acquirer Identifier', 'n 6-11', 6, 'Configuration (POS)'],
    ['9F02', 'Amount, Authorised (Numeric)', 'n 12', 6, 'CDOL1 data'],
    ['9F03', 'Amount, Other (Numeric)', 'n 12', 6, 'CDOL1 data'],
    ['9F26', 'Application Cryptogram', 'b', 8, '77 / 80 (GENERATE AC)'],
    ['9F42', 'Application Currency Code', 'n 3', 2, '70'],
    ['4F', 'Application Dedicated File (ADF) Name', 'b', { min: 5, max: 16 }, '61 (PPSE)'],
    ['5F25', 'Application Effective Date', 'n 6', 3, '70'],
    ['5F24', 'Application Expiration Date', 'n 6 (YYMMDD)', 3, '70 (mandatory)'],
    ['94', 'Application File Locator', 'var', { max: 252 }, '77 / 80 (GPO, mandatory)'],
    ['82', 'Application Interchange Profile', 'b', 2, '77 / 80 (GPO, mandatory)'],
    ['50', 'Application Label', 'ans', { min: 1, max: 16 }, 'A5 / 61 (SELECT, mandatory)'],
    ['9F12', 'Application Preferred Name', 'ans', { min: 1, max: 16 }, 'A5 (SELECT)'],
    ['5A', 'Application Primary Account Number (PAN)', 'cn up to 19', { max: 10 }, '70 (mandatory)'],
    ['5F34', 'Application PAN Sequence Number', 'n 2', 1, '70'],
    ['87', 'Application Priority Indicator', 'b', 1, 'A5 / 61 (SELECT)'],
    ['9F0A', 'Application Selection Registered Proprietary Data', 'b', null, '61 (PPSE) / BF0C'],
    ['9F36', 'Application Transaction Counter', 'b', 2, '77 / 80 (GENERATE AC)'],
    ['9F07', 'Application Usage Control', 'b', 2, '70'],
    ['9F08', 'Application Version Number', 'b', 2, '70'],
    ['8A', 'Authorisation Response Code', 'an 2', 2, 'Issuer response (only after an Online Request restart)'],
    ['8C', 'CDOL1', 'b', { max: 252 }, '70 (mandatory)'],
    ['8D', 'CDOL2', 'b', { max: 252 }, '70'],
    ['5F20', 'Cardholder Name', 'ans', { min: 2, max: 26 }, '70'],
    ['8E', 'CVM List', 'b', { max: 252 }, '70'],
    ['9F50', 'Cardholder Verification Status', 'b', 1, '77 (GENERATE AC)'],
    ['8F', 'Certification Authority Public Key Index', 'b', 1, '70 (EMV Mode)'],
    ['9F27', 'Cryptogram Information Data', 'b', 1, '77 / 80 (GENERATE AC)'],
    ['9F34', 'CVM Results', 'b', 3, 'Kernel'],
    ['84', 'Dedicated File (DF) Name', 'b', { min: 5, max: 16 }, '6F (SELECT)'],
    ['9F6E', 'Device Information', 'an', 4, '70 / 77'],
    ['BF0C', 'FCI Issuer Discretionary Data', 'var', { max: 222 }, 'A5 (SELECT)'],
    ['A5', 'FCI Proprietary Template', 'var', null, '6F (SELECT)'],
    ['6F', 'FCI Template', 'var', { max: 252 }, 'SELECT response'],
    ['42', 'Issuer Identification Number (IIN)', 'n 6', 3, 'BF0C / 70'],
    ['9F0C', 'Issuer Identification Number Extended (IINE)', 'n 6 or 8', [3, 4], 'BF0C / 70'],
    ['9F46', 'ICC Public Key Certificate', 'b', null, '70 (length NI)'],
    ['9F47', 'ICC Public Key Exponent', 'b', { min: 1, max: 3 }, '70'],
    ['9F48', 'ICC Public Key Remainder', 'b', null, '70'],
    ['9F0D', 'Issuer Action Code - Default', 'b', 5, '70'],
    ['9F0E', 'Issuer Action Code - Denial', 'b', 5, '70'],
    ['9F0F', 'Issuer Action Code - Online', 'b', 5, '70'],
    ['9F10', 'Issuer Application Data', 'b', { max: 32 }, '77 / 80 (GENERATE AC; 8 bytes in Legacy Mode)'],
    ['91', 'Issuer Authentication Data', 'b', { min: 8, max: 16 }, 'Issuer response (only after an Online Request restart)'],
    ['9F11', 'Issuer Code Table Index', 'n 2', 1, 'A5 (SELECT)'],
    ['5F28', 'Issuer Country Code', 'n 3', 2, '70'],
    ['90', 'Issuer Public Key Certificate', 'b', null, '70 (length NCA)'],
    ['9F32', 'Issuer Public Key Exponent', 'b', { min: 1, max: 3 }, '70'],
    ['92', 'Issuer Public Key Remainder', 'b', null, '70'],
    ['86', 'Issuer Script Command', 'b', null, '71 / 72'],
    ['9F18', 'Issuer Script Identifier', 'b', 4, '71 / 72'],
    ['71', 'Issuer Script Template 1', 'b', { max: 128 }, 'Issuer response'],
    ['72', 'Issuer Script Template 2', 'b', { max: 128 }, 'Issuer response'],
    ['9F60', 'Issuer Update Parameter', 'b', 1, '77 (GENERATE AC)'],
    ['5F2D', 'Language Preference', 'an 2', { min: 2, max: 8 }, 'A5 (SELECT)'],
    ['9F25', 'Last 4 Digits of PAN', 'n 4', 2, '70'],
    ['9F15', 'Merchant Category Code', 'n 4', 2, 'Configuration (POS)'],
    ['9F4E', 'Merchant Name and Location', 'ans', null, 'Configuration (POS)'],
    ['9F5F', 'Offline Balance', 'n 12', 6, '77 (GENERATE AC)'],
    ['9F7C', 'Partner Discretionary Data', 'b', { max: 32 }, '70 / 77'],
    ['9F24', 'Payment Account Reference', 'an', 29, '70'],
    ['9F38', 'Processing Options Data Object List (PDOL)', 'b', null, 'A5 (SELECT, mandatory)'],
    ['70', 'READ RECORD Response Message Template', 'var', { max: 252 }, 'READ RECORD'],
    ['80', 'Response Message Template Format 1', 'var', null, 'GPO / GENERATE AC (Legacy Mode)'],
    ['77', 'Response Message Template Format 2', 'var', null, 'GPO / GENERATE AC (EMV Mode)'],
    ['9F4B', 'Signed Dynamic Application Data', 'b', null, '77 (GENERATE AC with CDA)'],
    ['9F4A', 'Static Data Authentication Tag List', 'b', null, '70'],
    ['9F52', 'Terminal Compatibility Indicator', 'b', 1, 'PDOL data (GPO)'],
    ['9F1A', 'Terminal Country Code', 'n 3', 2, 'CDOL1 data'],
    ['9F53', 'Terminal Interchange Profile (dynamic)', 'b', 3, 'PDOL / CDOL1 data'],
    ['9F35', 'Terminal Type', 'n 2', 1, 'Configuration (POS)'],
    ['95', 'Terminal Verification Results', 'b', 5, 'Kernel'],
    ['9F19', 'Token Requestor ID', 'n 11', 6, '70'],
    ['9F1F', 'Track 1 Discretionary Data', 'ans', null, '70'],
    ['57', 'Track 2 Equivalent Data', 'b', { max: 19 }, '70 (mandatory)'],
    ['5F2A', 'Transaction Currency Code', 'n 3', 2, 'CDOL1 data'],
    ['5F36', 'Transaction Currency Exponent', 'n 1', 1, 'Configuration (POS)'],
    ['9A', 'Transaction Date', 'n 6', 3, 'CDOL1 data'],
    ['9F21', 'Transaction Time', 'n 6 (HHMMSS)', 3, 'POS'],
    ['9C', 'Transaction Type', 'n 2', 1, 'CDOL1 data; 00 purchase, 01 cash advance, 09 purchase with cashback, 20 refund'],
    ['DF72', 'Transit Agent ID', 'b', 16, 'CDOL1 data'],
    ['DF73', 'Transit Related Data', 'b', 50, 'CDOL1 data'],
    ['9F37', 'Unpredictable Number', 'b', 4, 'CDOL1 data'],
  ];
  const DICTIONARY = {};
  DICT.forEach(function (e) {
    DICTIONARY[e[0]] = { tag: e[0], name: e[1], format: e[2], length: e[3], where: e[4], source: src('Annex B Table B-1') };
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
      if (p >= b.length) break;
      out.push({ tag: U.hex(sub(b, s, p)), len: b[p++] });
    }
    return out;
  }
  const NODES = typeof WeakMap === 'function' ? new WeakMap() : null;
  function entryNodes(h) {
    const c = NODES ? NODES.get(h) : null;
    if (c && c.r === h.response) return c.n;
    const n = tlvNodes(respData(h.response));
    if (NODES) NODES.set(h, { r: h.response, n: n });
    return n;
  }

  // Only Kernel 5 asks the reader for the Terminal Compatibility Indicator (9F52) or a 3-byte Terminal
  // Interchange Profile (9F53) in a PDOL (3.2.1.8).
  function pdolIsK5(pdolHex) {
    if (!pdolHex) return false;
    return dolItems(pdolHex).some(function (i) { return (i.tag === '9F52' && i.len === 1) || (i.tag === '9F53' && i.len === 3); });
  }

  // PDOL / CDOLs / GENERATE AC count / Transaction Mode since the last application SELECT.
  function traceState(history) {
    const st = { pdol: null, cdol1: null, cdol2: null, genAc: 0, k5: false, mode: null };
    (history || []).forEach(function (h) {
      if (!h || typeof h !== 'object') return;
      const nodes = entryNodes(h);
      if (h.ins === 0xA4 && h.p1 === 0x04) {
        if (h.data && U.hex(h.data) === PPSE) return;
        st.pdol = find(nodes, '9F38');
        st.cdol1 = null; st.cdol2 = null; st.genAc = 0; st.mode = null;
        st.k5 = pdolIsK5(st.pdol);
        return;
      }
      if (h.ins === 0xA8 && nodes.length) {
        if (nodes[0].tag === '80') st.mode = 'Legacy';
        else {
          const aip = hexToBytesSafe(find(nodes, '82'));
          st.mode = aip && aip.length === 2 ? (aip[1] & 0x80 ? 'EMV' : 'Legacy') : null;
        }
      }
      if (h.ins === 0xAE) st.genAc++;
      const c1 = find(nodes, '8C');
      const c2 = find(nodes, '8D');
      if (c1) st.cdol1 = c1;
      if (c2) st.cdol2 = c2;
    });
    return st;
  }

  function detectKernel(info) {
    const i = info || {};
    const data = typeof i.data === 'string' ? hexToBytesSafe(i.data) : i.data;
    if (data && data.length) {
      const p = find(tlvNodes(data), '9F38');
      if (p) return pdolIsK5(p) ? KERNEL : null;
    }
    return traceState(i.history).k5 ? KERNEL : null;
  }

  // ---------------------------------------------------------------- commands (chapter 4)

  function isK5(ctx) { return !!(ctx && ctx.kernel === KERNEL); }
  function matchK5(cmd, ctx) { return isK5(ctx) ? 3 : false; }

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
  function format1(data, split) {
    const nodes = tlvNodes(data);
    if (nodes.length !== 1 || nodes[0].tag !== '80') return null;
    const v = hexToBytesSafe(nodes[0].value) || new Uint8Array(0);
    return [U.field('Response Message Template Format 1', v, 'Legacy Mode', { tag: '80', children: split(v) })];
  }
  function check(name, value, note) { return U.field(name, null, value, warn(note)); }

  const SW_FORMAT = { '6985': 'Conditions of use not satisfied', '6A80': 'Command incorrectly formatted' };

  const COMMANDS = [
    {
      ins: 0xA8, cla: 'proprietary', name: 'GET PROCESSING OPTIONS', source: src('4.3'), match: matchK5,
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
        let note = 'Values of the PDOL data objects without tags and lengths' + (kids ? '; split with the PDOL from the SELECT response' : '');
        if (st.pdol) {
          note += dolItems(st.pdol).some(function (i) { return i.tag === '9F52'; })
            ? '. The PDOL asks for the Terminal Compatibility Indicator: EMV Mode card (3.2.1.8)'
            : '. The PDOL does not ask for 9F52: Legacy card, Legacy Mode if the Combination Options allow it (3.2.1.8, 3.2.1.9)';
        }
        f.push(U.field('Data', d, null, {
          children: [U.field('Command Template', v, v.length ? v.length + ' bytes of PDOL related data' : 'empty (no PDOL)', { tag: '83', children: kids, note: note })],
        }));
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) {
        if (!data || !data.length) return null;
        if (data[0] === 0x80) {
          return format1(data, function (v) {
            if (v.length < 2) return [U.field('Data', v, null, err('Format 1 needs the AIP (2 bytes)'))];
            const ch = [element(ctx, '82', sub(v, 0, 2))];
            if (v.length > 2) ch.push(element(ctx, '94', sub(v, 2)));
            else ch.push(check('AFL check', 'Missing', 'AIP and AFL are mandatory (Table 4-7)'));
            if (v[1] & 0x80) ch.push(check('Mode check', 'EMV Mode in Format 1', 'EMV Mode responses use Format 2 (77); Format 1 is Legacy Mode (4.3)'));
            return ch;
          }) || [U.field('Response data', data, null, err('Malformed Format 1 response'))];
        }
        const out = describe(ctx, data);
        if (data[0] !== 0x77) {
          out.push(check('Template check', 'Not template 77 or 80', 'GPO response must be Format 1 (Legacy Mode) or Format 2 (EMV Mode) (4.3)'));
          return out;
        }
        const nodes = tlvNodes(data);
        const m = mandatory(nodes, ['82', '94'], 'AIP and AFL are mandatory (Table 4-7)');
        if (m) out.push(m);
        const aip = hexToBytesSafe(find(nodes, '82'));
        if (aip && aip.length === 2 && !(aip[1] & 0x80)) out.push(check('Mode check', 'Legacy Mode in Format 2', 'Legacy Mode responses use Format 1 (80) (4.3)'));
        return out;
      },
      statusWords: Object.assign({ '6F00': 'Unexpected error' }, SW_FORMAT),
    },
    {
      ins: 0xAE, cla: 'proprietary', name: 'GENERATE AC', source: src('4.1, 4.2'), match: matchK5,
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
          note: (second ? 'Second GENERATE AC (Issuer Update, EMV Mode, 4.2): CDOL2 (8D)' : 'First GENERATE AC (4.1): CDOL1 (8C)') + ' values without tags and lengths' + (kids ? '; split with the DOL from the trace' : ''),
          children: kids,
        }));
        if (second && st.mode === 'Legacy') f.push(check('Mode check', 'Second GENERATE AC in Legacy Mode', 'Only EMV Mode transactions use a second GENERATE AC (4.2)'));
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) {
        if (!data || !data.length) return null;
        const st = traceState(ctx && ctx.history);
        const second = st.genAc > 0;
        if (data[0] === 0x80) {
          return format1(data, function (v) {
            if (v.length < 11) return [U.field('Data', v, null, err('Format 1 needs CID (1) + ATC (2) + AC (8) + IAD (8) (Table 4-2)'))];
            const ch = [element(ctx, '9F27', sub(v, 0, 1)), element(ctx, '9F36', sub(v, 1, 3)), element(ctx, '9F26', sub(v, 3, 11))];
            if (v.length > 11) ch.push(element(ctx, '9F10', sub(v, 11)));
            if (v.length !== 19) ch.push(check('Length check', v.length + ' bytes', 'Legacy Mode response is CID, ATC, AC and an 8-byte IAD: 19 bytes (Table 4-2)'));
            if (second) ch.push(check('Mode check', 'Format 1 in the second GENERATE AC', 'The second GENERATE AC response is Format 2 (4.2)'));
            return ch;
          }) || [U.field('Response data', data, null, err('Malformed Format 1 response'))];
        }
        const out = describe(ctx, data);
        if (data[0] !== 0x77) {
          out.push(check('Template check', 'Not template 77 or 80', 'GENERATE AC response must be Format 1 (Legacy Mode) or Format 2 (EMV Mode) (4.1)'));
          return out;
        }
        const nodes = tlvNodes(data);
        const cid = hexToBytesSafe(find(nodes, '9F27'));
        let list = ['9F27', '9F36'];
        let what = 'Table 4-6';
        if (!second && cid && cid.length === 1) {
          const t = cid[0] & 0xC0;
          const cda = cmd && (cmd.p1 & 0x10);
          if (t === 0x40 || (t === 0x80 && cda)) { list = list.concat(['9F4B', '9F50', '9F10']); what = 'Table 4-3'; }
          else if (t === 0x80) { list = list.concat(['9F26', '9F50', '9F10']); what = 'Table 4-4'; }
          else { list = list.concat(['9F26']); what = 'Table 4-5'; }
        } else list = list.concat(['9F26']);
        const m = mandatory(nodes, list, 'GENERATE AC response without a mandatory data object (' + what + ')');
        if (m) out.push(m);
        return out;
      },
      statusWords: Object.assign({
        '6984': 'The card prefers the contact chip interface for this transaction (4.1)',
        '6986': 'CDCVM required, e.g. the confirmation code is to be entered on the mobile device (4.1)',
      }, SW_FORMAT),
    },
  ];

  // ---------------------------------------------------------------- stand-alone decoders

  function checkLengths(fields) {
    (fields || []).forEach(function (f) {
      if (f.tag && has(DICTIONARY, f.tag) && f.hex != null && !has(KERNEL_TAGS, f.tag) && !has(TAGS, f.tag)) {
        const d = DICTIONARY[f.tag];
        const n = f.hex.length / 2;
        const prim = !/^(70|77|61|6F|A5|BF0C|71|72)$/.test(f.tag);
        if (prim && d.length != null && !lenOk(d.length, n)) {
          f.severity = f.severity === 'error' ? 'error' : 'warn';
          f.note = (f.note ? f.note + ' ' : '') + 'Kernel 5: length ' + n + ', expected ' + lenText(d.length) + ' (' + d.source + ').';
        }
        if (f.tag === '9C' && n === 1 && !has(TXN_TYPES, f.hex)) {
          f.severity = f.severity || 'warn';
          f.note = (f.note ? f.note + ' ' : '') + 'Kernel 5 uses only 00, 01, 09 and 20 (Table B-1).';
        }
      }
      if (f.children) checkLengths(f.children);
    });
    return fields;
  }

  function standalone(name, len, decode) {
    return {
      name: name,
      decode: function (bytes) {
        const r = decode(bytes);
        const f = Object.assign(U.field(name, bytes), r);
        if (bytes.length !== len) { f.severity = f.severity === 'error' ? 'error' : 'warn'; f.note = (f.note ? f.note + '. ' : '') + 'Length ' + bytes.length + ', expected ' + len + '.'; }
        return f;
      },
    };
  }

  const DECODERS = {
    'c5-data': {
      name: 'EMV Kernel 5 (C-5, JCB) data',
      decode: function (bytes, ctx) {
        const kids = ctx && ctx.describeTlv ? checkLengths(ctx.describeTlv(bytes, undefined, { kernel: KERNEL })) : [];
        const f = U.field('EMV Kernel 5 (C-5) data', bytes, null, { children: kids, note: 'BER-TLV decoded with the Kernel 5 meanings and the Annex B length rules (Book C-5)' });
        if (kids.some(function (c) { return c.severity === 'error'; })) f.severity = 'warn';
        return f;
      },
    },
    'c5-combination-options': standalone('Kernel 5 Combination Options', 2, decCombo),
    'c5-tip-static': standalone('Kernel 5 Terminal Interchange Profile (static)', 3, decTip(true)),
  };

  return {
    id: 'emvc5',
    name: SRC,
    tags: TAGS,
    kernelTags: { '5': KERNEL_TAGS },
    dictionary: DICTIONARY,
    detectKernel: detectKernel,
    commands: COMMANDS,
    statusWords: {},
    decoders: DECODERS,
    helpers: { AIP_SPEC: AIP_SPEC, TVR_SPEC: TVR_SPEC, TIP_SPEC: TIP_SPEC, COMBO_SPEC: COMBO_SPEC, traceState: traceState },
  };
});
