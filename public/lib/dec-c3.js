/*
 * EMV Contactless Kernel 3 (EMV Contactless Book C-3 v2.12, Visa qVSDC) domain module for the APDU / card data decoder.
 *
 * - kernelTags:  the data elements Kernel 3 codes in its own way (Annex A Table A-1): TTQ 9F66, CTQ 9F6C,
 *                Card Authentication Related Data 9F69, Form Factor Indicator 9F6E, Customer Exclusive Data
 *                9F7C, Available Offline Spending Amount 9F5D, Application Program ID 9F5A, Issuer Script
 *                Results 9F5B, AIP 82, TVR 95, CID 9F27, AUC 9F07, ARC 8A, IAD 9F10 (byte 5 = cryptogram
 *                type returned in GPO), IDS Directory D2. Other kernels use several of these tags differently,
 *                so they only apply when the kernel in effect is 3 (otherwise the core adds an
 *                "In Kernel 3: ..." note).
 * - tags:        BF60 IDS Record Update Template (only Kernel 3 uses it); contextTags for its DFx0-DFx4 content.
 * - detectKernel: EXTENDED GET PROCESSING OPTIONS (80 E0) and the IDS Record Update Template; the core
 *                finds the kernel from the PPSE Kernel Identifier or the AID.
 * - commands:    GET PROCESSING OPTIONS (Kernel 3 responses, status words 6984 / 6985 / 6986) and
 *                EXTENDED GET PROCESSING OPTIONS (Annex D); match() keyed on the kernel in effect.
 * Section references ("A.2", "D.4") are to Book C-3 v2.12. See docs/DECODER-CONTRACT.md for the interface.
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

  const SRC = 'EMV Contactless Book C-3';
  const KERNEL = '3';
  const EH = (Emv && Emv.helpers) || {};

  function has(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
  function hx(b) { return U.hexByte(b); }
  function sub(b, a, e) { return b.subarray(a, e); }
  function err(note, extra) { return Object.assign({ severity: 'error', note: note }, extra || {}); }
  function warn(note, extra) { return Object.assign({ severity: 'warn', note: note }, extra || {}); }
  function src(sec) { return SRC + ' ' + sec; }
  function worst(ch) {
    if (ch.some(function (c) { return c.severity === 'error'; })) return 'error';
    if (ch.some(function (c) { return c.severity === 'warn'; })) return 'warn';
    return undefined;
  }
  function addNote(f, n) { f.note = f.note ? f.note + ' ' + n : n; return f; }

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
  // A bit that Kernel 3 does not use: shown, but neither listed in the value nor flagged as RFU.
  function unused(mask, emvName) { return { mask: mask, text: 'Not used by Kernel 3' + (emvName ? ' (EMV: ' + emvName + ')' : '') }; }
  function bmUnused(bytes, spec, extra) {
    const f = bm(bytes, spec, extra);
    const parts = [];
    f.bits.forEach(function (r) {
      if (r.rfu || !r.mask || /^Not used by Kernel 3/.test(r.text)) return;
      const single = (r.mask & (r.mask - 1)) === 0;
      if (single ? r.set : r.text && /: /.test(r.text)) parts.push(r.text);
    });
    f.value = parts.length ? parts.join('; ') : 'no bits set';
    return f;
  }

  const AC_TYPE = { 0x00: 'AAC', 0x01: 'TC', 0x02: 'ARQC', 0x03: 'RFU' };

  // ---------------------------------------------------------------- bit layouts (Annex A, Table A-1)

  // Terminal Transaction Qualifiers
  const TTQ_SPEC = [
    [
      { mask: 0x80, text: 'Mag-stripe mode supported' },
      { mask: 0x40, rfu: true },
      { mask: 0x20, text: 'EMV mode supported' },
      { mask: 0x10, text: 'EMV contact chip supported' },
      { mask: 0x08, text: 'Offline-only reader' },
      { mask: 0x04, text: 'Online PIN supported' },
      { mask: 0x02, text: 'Signature supported' },
      { mask: 0x01, text: 'Offline Data Authentication for Online Authorizations supported' },
    ],
    [
      { mask: 0x80, text: 'Online cryptogram required' },
      { mask: 0x40, text: 'CVM required' },
      { mask: 0x20, text: '(Contact chip) Offline PIN supported' },
      { mask: 0x1F, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Issuer Update Processing supported' },
      { mask: 0x40, text: 'Consumer Device CVM supported' },
      { mask: 0x3F, rfu: true },
    ],
    [{ mask: 0xFF, rfu: true }],
  ];

  // Card Transaction Qualifiers
  const CTQ_SPEC = [
    [
      { mask: 0x80, text: 'Online PIN required' },
      { mask: 0x40, text: 'Signature required' },
      { mask: 0x20, text: 'Go online if Offline Data Authentication fails and reader is online capable' },
      { mask: 0x10, text: 'Switch interface if Offline Data Authentication fails and reader supports contact chip' },
      { mask: 0x08, text: 'Go online if application expired' },
      { mask: 0x04, text: 'Switch interface for cash transactions' },
      { mask: 0x02, text: 'Switch interface for cashback transactions' },
      { mask: 0x01, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Consumer Device CVM performed' },
      { mask: 0x40, text: 'Card supports Issuer Update Processing at the POS' },
      { mask: 0x3F, rfu: true },
    ],
  ];

  // Application Interchange Profile in Kernel 3
  const AIP_SPEC = [
    [
      { mask: 0xC0, rfu: true },
      { mask: 0x20, text: 'DDA supported for EMV mode (fDDA)' },
      unused(0x10, 'cardholder verification is supported'),
      unused(0x08, 'terminal risk management is to be performed'),
      unused(0x04, 'issuer authentication is supported'),
      unused(0x02),
      unused(0x01, 'CDA supported'),
    ],
    [
      { mask: 0x80, text: 'Mag-stripe mode is supported' },
      { mask: 0x40, text: 'Mobile phone' },
      { mask: 0x20, text: 'Contactless transaction' },
      { mask: 0x1F, rfu: true },
    ],
  ];

  // Cryptogram Information Data in Kernel 3
  const CID_SPEC = [[
    { mask: 0xC0, text: 'Cryptogram type', values: { 0x00: 'AAC', 0x40: 'TC', 0x80: 'ARQC', 0xC0: 'RFU' } },
    { mask: 0x30, rfu: true },
    unused(0x0F, 'payment system / advice / reason'),
  ]];

  // Application Usage Control in Kernel 3
  const AUC_SPEC = [
    [
      { mask: 0x80, text: 'Valid for domestic cash transactions' },
      { mask: 0x40, text: 'Valid for international cash transactions' },
      unused(0x3C, 'goods and services bits'),
      { mask: 0x02, text: 'Valid at ATMs' },
      { mask: 0x01, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Domestic cashback allowed' },
      { mask: 0x40, text: 'International cashback allowed' },
      { mask: 0x3F, rfu: true },
    ],
  ];

  // Form Factor Indicator byte 4 (Kernel 3); bytes 1-3 are outside Book C-3 (Visa layout, informative)
  const FFI_TECH = { 0x00: 'Proximity contactless interface using ISO 14443 (including NFC)' };
  const FFI_FORM = { 0x00: 'Standard card', 0x01: 'Mini card', 0x02: 'Non-card form factor', 0x03: 'Consumer mobile phone', 0x04: 'Wrist-worn device' };
  const FFI_BYTE1 = [
    { mask: 0xE0, text: 'Version number', values: (function () { const o = {}; for (let v = 0; v < 8; v++) o[v << 5] = String(v); return o; })() },
    { mask: 0x1F, text: 'Form factor', values: FFI_FORM },
  ];
  const FFI_BYTE2 = [
    { mask: 0x80, text: 'Passcode capable' }, { mask: 0x40, text: 'Signature panel' }, { mask: 0x20, text: 'Hologram' },
    { mask: 0x10, text: 'CVV2' }, { mask: 0x08, text: 'Two-way messaging' }, { mask: 0x04, text: 'Cloud based payment credentials' },
    { mask: 0x02, text: 'Biometric cardholder verification capability' }, { mask: 0x01, rfu: true },
  ];
  const FFI_BYTE4 = [{ mask: 0xF0, rfu: true }, { mask: 0x0F, text: 'Payment Transaction Technology', values: FFI_TECH }];

  // IDS Directory Entry byte 11 / IDS Record Type (Annex F)
  const IDS_TYPE = { 0x00: 'Inactive', 0x01: 'Short Term', 0x02: 'Long Term', 0x03: 'Secured' };

  // ---------------------------------------------------------------- decoders

  function decTtq(b) {
    const f = bm(b, TTQ_SPEC, { note: 'Book C-3 Annex A (TTQ); byte 2 b8-b7 are reset per transaction' });
    const notes = [];
    if (b.length > 0 && (b[0] & 0x80)) notes.push('Mag-stripe mode supported must be 0 for readers of this specification.');
    if (b.length > 2 && !(b[2] & 0x40)) notes.push('Byte 3 b7 (Consumer Device CVM supported) is to be set to 1 by the acquirer-merchant.');
    if (notes.length) { f.severity = 'warn'; addNote(f, notes.join(' ')); }
    return f;
  }
  function decCtq(b) { return bm(b, CTQ_SPEC, { note: 'Book C-3 Annex A (CTQ)' }); }
  function decAip(b) {
    const f = bmUnused(b, AIP_SPEC, { note: 'AIP as read by Kernel 3 (Book C-3 Annex A); bits not used by Kernel 3 are ignored by the kernel' });
    if (b.length > 1 && (b[1] & 0x80)) { f.severity = 'warn'; addNote(f, 'Mag-stripe mode is supported must be 0 for cards of this specification.'); }
    return f;
  }
  function decCid(b) {
    const f = bmUnused(b, CID_SPEC, { note: 'Book C-3 Annex A (CID); b4-b1 are not used by Kernel 3' });
    if (b.length && (b[0] & 0xC0) === 0xC0) f.severity = 'warn';
    return f;
  }
  function decAuc(b) { return bmUnused(b, AUC_SPEC, { note: 'Book C-3 Annex A (AUC); Valid at ATMs: the application supports contact chip ATM transactions' }); }
  function decTvr(b) {
    const r = typeof EH.decTvr === 'function' ? EH.decTvr(b) : { value: U.hex(b) };
    const zero = !Array.prototype.some.call(b, function (x) { return x !== 0; });
    r.note = 'Kernel 3 does not use the TVR: all bytes are sent online as 00 (Book C-3 Annex A)';
    if (!zero) { r.severity = 'warn'; r.value = (r.value ? r.value + ' ' : '') + '(expected 0000000000 in Kernel 3)'; }
    return r;
  }
  function decIad(b, ctx) {
    const r = typeof EH.decIad === 'function' ? EH.decIad(b, ctx) : { value: b.length + ' bytes' };
    if (b.length < 5) {
      r.severity = r.severity === 'error' ? 'error' : 'warn';
      r.note = 'Kernel 3 reads the cryptogram type from IAD byte 5 b6-b5; the IAD is shorter (Book C-3 Annex A)' + (r.note ? '. ' + r.note : '');
      return r;
    }
    const t = AC_TYPE[(b[4] >> 4) & 0x03];
    r.value = (r.value ? r.value + '; ' : '') + 'GPO cryptogram (byte 5 b6-b5): ' + t;
    r.note = (r.note ? r.note + '. ' : '') + 'Book C-3 Annex A: byte 5 b6-b5 give the cryptogram type returned in GPO (used when the card returns no CID); the other bytes are payment system specific';
    if (t === 'RFU') r.severity = 'warn';
    return r;
  }
  function decAmount(b) {
    const d = U.bcd(b);
    if (!/^\d+$/.test(d)) return err('Amount must be n12 (BCD digits)', { value: d });
    const n = String(parseInt(d, 10)).padStart(3, '0');
    return { value: n.slice(0, -2) + '.' + n.slice(-2), note: 'n12; shown with 2 decimals (the exponent is that of the currency)' };
  }
  function decAosa(b) { return Object.assign(decAmount(b), { note: 'Available Offline Spending Amount: remaining amount the card allows offline, for the receipt or display (Book C-3 4.3)' }); }
  function decProgramId(b) { return { value: U.hex(b), note: 'Payment system proprietary; returned in BF0C of the SELECT response' }; }
  function decCed(b) { return { value: b.length + ' bytes', note: 'One or more proprietary issuer data elements for the issuer' }; }

  // Card Authentication Related Data: fDDA Version Number || Unpredictable Number (Card) || CTQ
  function decCard(b) {
    if (b.length < 7) return err('Card Authentication Related Data holds fDDA version (1), card unpredictable number (4) and CTQ (2)');
    const ctq = Object.assign(U.field('Card Transaction Qualifiers', sub(b, 5, 7), null, { tag: '9F6C' }), decCtq(sub(b, 5, 7)));
    const ch = [
      U.field('fDDA Version Number', sub(b, 0, 1), hx(b[0]), b[0] === 0x01 ? undefined : warn('Kernel 3 uses fDDA version 01')),
      U.field('Unpredictable Number (Card)', sub(b, 1, 5), null, { note: 'Generated during GPO and signed for fDDA' }),
      ctq,
    ];
    if (b.length > 7) ch.push(U.field('Additional data', sub(b, 7)));
    return { value: 'fDDA version ' + hx(b[0]) + '; CTQ ' + (ctq.value || ''), children: ch, severity: worst(ch) };
  }

  function decFfi(b) {
    if (b.length !== 4) return err('Form Factor Indicator must be 4 bytes');
    const b4 = U.bitmapField('Byte 4: Payment Transaction Technology', sub(b, 3, 4), [FFI_BYTE4], { note: 'Book C-3 Annex A' });
    const b1 = U.bitmapField('Byte 1', sub(b, 0, 1), [FFI_BYTE1], { note: 'Outside Book C-3 (Visa definition, informative)' });
    const b2 = U.bitmapField('Byte 2: feature indicators', sub(b, 1, 2), [FFI_BYTE2], { note: 'Outside Book C-3 (Visa definition, informative)' });
    const b3 = U.field('Byte 3', sub(b, 2, 3), null, { note: 'Outside Book C-3' });
    b1.value = b1.bits.map(function (r) { return r.text; }).join('; ');
    const tech = b[3] & 0x0F;
    b4.value = 'Payment Transaction Technology: ' + (has(FFI_TECH, tech) ? FFI_TECH[tech] : 'RFU');
    if (!has(FFI_TECH, tech)) b4.severity = 'warn';
    const ch = [b1, b2, b3, b4];
    return { value: b4.value + '; ' + b1.value, children: ch, severity: worst([b4]), note: 'Bytes 1-3 are outside the scope of Kernel 3' };
  }

  // Issuer Script Results (Kernel 3: byte 1 alone or 5-byte entries)
  function decScriptResults(b) {
    if (b.length !== 1 && (b.length === 0 || b.length % 5)) return err('Issuer Script Results: byte 1 alone, or 5 bytes per Issuer Script Template');
    const RES = { 0: 'Issuer Script not performed', 1: 'Issuer Script processing failed', 2: 'Issuer Script processing successful' };
    const ch = [];
    for (let i = 0; i < b.length; i += 5) {
      const r = b[i] >> 4;
      const s = b[i] & 0x0F;
      const seq = s === 0 ? 'sequence not specified' : s === 15 ? 'command 15 or above' : 'command ' + s;
      const kids = [U.field('Result', [b[i]], (has(RES, r) ? RES[r] : 'RFU') + ', ' + seq, has(RES, r) ? undefined : warn('RFU result'))];
      if (i + 5 <= b.length) kids.push(U.field('Issuer Script Identifier', sub(b, i + 1, i + 5), U.hex(sub(b, i + 1, i + 5)) === '00000000' ? 'not available (zero filled)' : null));
      ch.push(U.field('Script ' + (i / 5 + 1), sub(b, i, Math.min(b.length, i + 5)), kids[0].value, { children: kids, severity: worst(kids) }));
    }
    return { value: ch.map(function (c) { return c.value; }).join('; '), children: ch, severity: worst(ch), note: b.length === 1 ? 'Only byte 1 sent (allowed in Kernel 3)' : undefined };
  }

  // Authorisation Response Code with the reader generated codes of Kernel 3
  function decArc(b) {
    const s = U.ascii(b);
    const R = { 'Y1': 'Offline approved', 'Z1': 'Offline declined', 'Y3': 'Unable to go online (offline approved)', 'Z3': 'Unable to go online (offline declined)' };
    let v;
    if (has(R, s)) v = s + ': ' + R[s] + ' (reader generated)';
    else if (s === '00' || s === '10' || s === '11') v = s + ': issuer approval';
    else if (s === '01' || s === '02') v = s + ': issuer referral';
    else v = s + ': issuer decline';
    return { value: v, note: 'Book C-3 Annex A; issuer codes per ISO 8583:1987' };
  }

  // IDS Directory (D2): 16-byte header, then 13-byte entries (Annex F, informative example implementation)
  function decIdsDirectory(b) {
    if (b.length < 16 || (b.length - 16) % 13) return warn('IDS Directory: expected a 16-byte header and 13-byte entries (Book C-3 Annex F example implementation)', { value: b.length + ' bytes' });
    const h = sub(b, 0, 16);
    const fmt = h[0] >> 4;
    const pan = U.cn(sub(h, 1, 11));
    const header = U.field('IDS Directory Header', h, 'Format ' + fmt + ', ' + ((h[15] >> 3) ? 'SFI ' + (h[15] >> 3) : 'no SFI') + ', ' + h[14] + ' record(s)', {
      children: [
        U.field('Format Identifier / Long Term IDS Record Available', sub(h, 0, 1), 'Format ID ' + fmt + (h[0] & 0x01 ? ', long term IDS record available' : ''), fmt === 1 ? undefined : warn('Format ID 1 is the defined value')),
        U.field('Application PAN', sub(h, 1, 11), pan),
        U.field('Application PAN Sequence Number', sub(h, 11, 12), U.bcd(sub(h, 11, 12))),
        U.field('Application Expiration Date (YYMM)', sub(h, 12, 14), U.bcd(sub(h, 12, 14))),
        U.field('Total Number of IDS Records', sub(h, 14, 15), String(h[14])),
        U.field('SFI of IDS Record AEF', sub(h, 15, 16), 'SFI ' + (h[15] >> 3), h[15] & 0x07 ? warn('b3-b1 are RFU') : undefined),
      ],
    });
    const ch = [header];
    for (let p = 16; p < b.length; p += 13) {
      const e = sub(b, p, p + 13);
      const type = IDS_TYPE[e[10] & 0x03];
      ch.push(U.field('IDS Directory Entry ' + ((p - 16) / 13 + 1), e, 'record ' + e[0] + ', ' + type + (e[10] & 0x80 ? ', locked' : ', unlocked'), {
        children: [
          U.field('IDS Record Number', sub(e, 0, 1), String(e[0])),
          U.field('IDS Operator ID', sub(e, 1, 5)),
          U.field('IDS Operator Proprietary Data', sub(e, 5, 10)),
          U.field('Lock status / IDS Record Type', sub(e, 10, 11), (e[10] & 0x80 ? 'Locked' : 'Unlocked') + ', ' + type, e[10] & 0x7C ? warn('b7-b3 are RFU') : undefined),
          U.field('IDS Record Transaction Counter', sub(e, 11, 13), String(U.uint(sub(e, 11, 13)))),
        ],
      }));
    }
    return { value: (ch.length - 1) + ' entr' + (ch.length === 2 ? 'y' : 'ies'), children: ch, severity: worst(ch), note: 'Layout of the example IDS implementation (Book C-3 Annex F, informative)' };
  }
  function decIdsAttributes(b) {
    if (b.length !== 14 && b.length !== 17 && b.length !== 22 && b.length !== 25) {
      return warn('IDS Record Attributes: record number (1), operator ID (4), type (1), [expiry date (3)], existing lock data (8), new lock data (8)', { value: b.length + ' bytes' });
    }
    const type = b[5] & 0x03;
    const hasDate = type === 1 || type === 2;
    const ch = [U.field('IDS Record Number', sub(b, 0, 1), String(b[0])), U.field('IDS Operator ID', sub(b, 1, 5)),
      U.field('IDS Record Type', sub(b, 5, 6), IDS_TYPE[type], b[5] & 0xFC ? warn('b8-b3 are RFU') : undefined)];
    let p = 6;
    if (hasDate && b.length >= p + 3 + 16) { ch.push(U.field('IDS Record Expiry Date (YYMMDD)', sub(b, p, p + 3), U.bcdDate(sub(b, p, p + 3)))); p += 3; }
    if (b.length >= p + 16) {
      ch.push(U.field('Existing IDS Record Lock Data', sub(b, p, p + 8), U.hex(sub(b, p, p + 8)) === '0000000000000000' ? 'none' : null));
      ch.push(U.field('New IDS Record Lock Data', sub(b, p + 8, p + 16), U.hex(sub(b, p + 8, p + 16)) === '0000000000000000' ? 'no new lock' : null));
    }
    return { value: 'record ' + b[0] + ', ' + IDS_TYPE[type], children: ch, severity: worst(ch) };
  }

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
  function T(name, format, sec, len, decode, extra) {
    const d = { name: name, format: format, source: src(sec), length: len };
    const fn = decode;
    if (fn || len != null) {
      d.decode = function (b, ctx) {
        if (!lenOk(len, b.length)) {
          let r = fn ? fn(b, ctx) : null;
          r = Object.assign({}, r || {});
          if (r.severity !== 'error') r.severity = 'warn';
          r.note = 'Length ' + b.length + ', expected ' + lenText(len) + ' (' + src(sec) + ')' + (r.note ? '. ' + r.note : '');
          return r;
        }
        return fn ? fn(b, ctx) : null;
      };
    }
    if (extra) Object.assign(d, extra);
    return d;
  }

  // Only Kernel 3 uses these tags among the EMV books.
  const TAGS = {
    'BF60': T('Integrated Data Storage Record Update Template', 'b', 'Annex F.2', null, null, { constructed: true }),
  };
  // Content of the IDS Record Update Template: DFx0..DFx4, x = 0..F (one set per IDS Record updated)
  const BF60_TAGS = {};
  for (let x = 0; x < 16; x++) {
    const t = 'DF' + x.toString(16).toUpperCase();
    BF60_TAGS[t + '0'] = T('IDS Record Attributes (set ' + x.toString(16).toUpperCase() + ')', 'b', 'Annex F.2', null, decIdsAttributes);
    BF60_TAGS[t + '1'] = T('IDS Record Offset (set ' + x.toString(16).toUpperCase() + ')', 'b', 'Annex F.2', 1, function (b) { return { value: 'byte ' + U.uint(b) + ' of the IDS Operator Data' }; });
    BF60_TAGS[t + '2'] = T('New IDS Record Data (set ' + x.toString(16).toUpperCase() + ')', 'b', 'Annex F.2', null, function (b) { return { value: b.length + ' bytes' }; });
    BF60_TAGS[t + '3'] = T('IDS Operator Data Length (set ' + x.toString(16).toUpperCase() + ')', 'b', 'Annex F.2', 1, function (b) { return { value: U.uint(b) + ' bytes' }; });
    BF60_TAGS[t + '4'] = T('IDS Operator Proprietary Data (set ' + x.toString(16).toUpperCase() + ')', 'b', 'Annex F.2', 5);
  }

  // Kernel 3 meanings (Annex A Table A-1).
  const KERNEL_TAGS = {
    '82': T('Application Interchange Profile', 'b', 'Annex A', 2, decAip),
    '8A': T('Authorisation Response Code', 'an', 'Annex A', 2, decArc),
    '95': T('Terminal Verification Results', 'b', 'Annex A', 5, decTvr),
    '9F07': T('Application Usage Control', 'b', 'Annex A', 2, decAuc),
    '9F10': T('Issuer Application Data', 'b', 'Annex A', { max: 32 }, decIad),
    '9F27': T('Cryptogram Information Data', 'b', 'Annex A', 1, decCid),
    '9F5A': T('Application Program Identifier (Program ID)', 'b', 'Annex A', { min: 1, max: 16 }, decProgramId, { template: 'BF0C' }),
    '9F5B': T('Issuer Script Results', 'b', 'Annex A', null, decScriptResults),
    '9F5D': T('Available Offline Spending Amount (AOSA)', 'n', 'Annex A', 6, decAosa),
    '9F66': T('Terminal Transaction Qualifiers (TTQ)', 'b', 'Annex A', 4, decTtq),
    '9F69': T('Card Authentication Related Data', 'b', 'Annex A', { min: 5, max: 16 }, decCard),
    '9F6C': T('Card Transaction Qualifiers (CTQ)', 'b', 'Annex A', 2, decCtq),
    '9F6E': T('Form Factor Indicator (FFI)', 'b', 'Annex A', 4, decFfi),
    '9F7C': T('Customer Exclusive Data (CED)', 'b', 'Annex A', { max: 32 }, decCed),
    'D2': T('Integrated Data Storage Directory (IDSD)', 'b', 'Annex A, F.1.1', null, decIdsDirectory),
    'BF60': TAGS.BF60,
  };

  // ---------------------------------------------------------------- kernel detection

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
  function isEgpo(cmd) {
    return !!cmd && cmd.cla === 0x80 && cmd.ins === 0xE0 && cmd.p1 === 0 && cmd.p2 === 0 && !!cmd.data && cmd.data.length > 1 && cmd.data[0] === 0x83;
  }
  function detectKernel(info) {
    const i = info || {};
    if (isEgpo(i.command)) return KERNEL;
    if (i.data) {
      let found = false;
      walk(tlvNodes(i.data), function (n) { if (n.tag === 'BF60') { found = true; return false; } return true; });
      if (found) return KERNEL;
    }
    const h = Array.isArray(i.history) ? i.history : [];
    for (let k = h.length - 1; k >= 0; k--) if (h[k] && typeof h[k] === 'object' && isEgpo(h[k])) return KERNEL;
    return null;
  }

  // ---------------------------------------------------------------- commands (Annex D)

  function isK3(ctx) { return !!ctx && ctx.kernel === KERNEL; }
  function otherKernel(ctx) { return !!(ctx && ctx.kernel && ctx.kernel !== KERNEL); }
  function zeroP(cmd, which) {
    const v = cmd[which];
    const name = which === 'p1' ? 'P1' : 'P2';
    return U.field(name, [v], v === 0 ? '00' : null, v === 0 ? undefined : warn('Kernel 3 sends ' + name + ' = 00'));
  }
  function findInHistory(ctx, tag) {
    const h = ctx && ctx.history;
    if (!h) return null;
    for (let i = h.length - 1; i >= 0; i--) {
      const r = h[i] && h[i].response;
      if (!r || r.length < 3) continue;
      let hit = null;
      walk(tlvNodes(r.subarray(0, r.length - 2)), function (n) { if (n.tag === tag) { hit = n.value; return false; } return true; });
      if (hit != null) { try { return Codec.hexToBytes(hit); } catch (e) { return null; } }
    }
    return null;
  }
  function readTag(bytes, pos) {
    if (pos >= bytes.length) return null;
    const start = pos;
    if ((bytes[pos++] & 0x1f) === 0x1f) {
      let x;
      do {
        if (pos >= bytes.length) return null;
        x = bytes[pos++];
      } while (x & 0x80);
    }
    return { tag: U.hex(sub(bytes, start, pos)), next: pos };
  }
  function pdolSplit(pdol, v, ctx) {
    const ch = [];
    let p = 0;
    let q = 0;
    let ttq = false;
    while (q < pdol.length) {
      const t = readTag(pdol, q);
      if (!t || t.next >= pdol.length) break;
      const n = pdol[t.next];
      q = t.next + 1;
      if (t.tag === '9F66') ttq = true;
      if (p + n > v.length) { ch.push(U.field('Missing ' + t.tag, null, null, err('Data shorter than the PDOL'))); return { children: ch, ttq: ttq }; }
      ch.push(ctx && ctx.describeElement ? ctx.describeElement(t.tag, sub(v, p, p + n)) : U.field(t.tag, sub(v, p, p + n), null, { tag: t.tag }));
      p += n;
    }
    if (p < v.length) ch.push(U.field('Extra data', sub(v, p), null, warn('Data longer than the PDOL')));
    return { children: ch, ttq: ttq };
  }
  function pdolField(v, ctx) {
    const pdol = findInHistory(ctx, '9F38');
    const s = pdol && v.length ? pdolSplit(pdol, v, ctx) : null;
    const f = U.field('Command Template', v, v.length ? v.length + ' bytes of PDOL related data' : 'empty (no PDOL)', {
      tag: '83', children: s ? s.children : undefined,
      note: 'Values of the PDOL data objects (TTQ 9F66 among them), without tags and lengths' + (s ? '; split with the PDOL from the SELECT response' : ''),
    });
    if (pdol && s && !s.ttq) Object.assign(f, warn('The PDOL has no TTQ (9F66): Entry Point does not hand such a card to Kernel 3 (Book C-3 5.2.2)'), { note: f.note + '. The PDOL has no TTQ (9F66): Entry Point does not hand such a card to Kernel 3.' });
    return f;
  }
  function gpoResponse(data, ctx, what) {
    if (!data || !data.length) return null;
    const out = ctx && ctx.describeTlv ? ctx.describeTlv(data) : [];
    if (data[0] !== 0x77) {
      out.push(U.field('Template check', null, 'Not template 77', warn(what + ': Kernel 3 supports Format 2 (77) responses (Book C-3 5.2.1.2)')));
      return out;
    }
    const present = {};
    let cid = null;
    let iad = null;
    walk(tlvNodes(data), function (n) {
      present[n.tag] = true;
      if (n.tag === '9F27') cid = n.value;
      if (n.tag === '9F10') iad = n.value;
      return true;
    });
    const miss = ['82', '9F36', '9F26', '9F10', '57'].filter(function (t) { return !present[t]; });
    if (miss.length) out.push(U.field('Card data check', null, 'Not in this response: ' + miss.join(', '), { severity: 'info', note: 'AIP, ATC, Application Cryptogram, IAD and Track 2 Equivalent Data are mandatory; the card may also return them in records (Book C-3 5.4.2)' }));
    let type = null;
    let how = '';
    if (cid && cid.length >= 2) { type = AC_TYPE[parseInt(cid.slice(0, 2), 16) >> 6]; how = 'from CID (9F27)'; }
    else if (iad && iad.length >= 10) { type = AC_TYPE[(parseInt(iad.slice(8, 10), 16) >> 4) & 0x03]; how = 'from IAD byte 5 b6-b5 (no CID, Book C-3 5.4.3.1)'; }
    if (type) out.push(U.field('Card transaction disposition', null, type + ' ' + how, { note: type === 'AAC' ? 'Offline decline' : type === 'ARQC' ? 'Online authorisation' : type === 'TC' ? 'Offline approval' : 'Cryptogram type cannot be determined: decline', severity: type === 'RFU' ? 'warn' : undefined }));
    return out;
  }
  const GPO_SW = {
    '6984': 'Kernel 3: Try Another Interface (insert or swipe card)',
    '6985': 'Kernel 3: Select Next (Entry Point removes this combination)',
    '6986': 'Kernel 3: Try Again (see phone for instructions)',
  };

  const COMMANDS = [
    {
      ins: 0xA8, cla: 'proprietary', name: 'GET PROCESSING OPTIONS', source: src('5.2.1, D.1'),
      match: function (cmd, ctx) { return isK3(ctx) ? 3 : otherKernel(ctx) ? false : 0; },
      decode: function (cmd, ctx) {
        const f = [zeroP(cmd, 'p1'), zeroP(cmd, 'p2')];
        const d = cmd.data || new Uint8Array(0);
        let nodes = null;
        try { nodes = Codec.decodeTlv(d); } catch (e) { nodes = null; }
        if (!nodes || nodes.length !== 1 || nodes[0].tag !== '83') {
          f.push(U.field('Data', d, null, err('The GPO data is Command Template 83 with the PDOL related data (Book C-3 5.2.2.1)')));
          return f;
        }
        f.push(pdolField(Codec.hexToBytes(nodes[0].value), ctx));
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) { return gpoResponse(data, ctx, 'GET PROCESSING OPTIONS response'); },
      statusWords: GPO_SW,
    },
    {
      ins: 0xE0, cla: 'proprietary', name: 'EXTENDED GET PROCESSING OPTIONS', source: src('D.4'),
      match: function (cmd, ctx) {
        if (otherKernel(ctx)) return false;
        if (isK3(ctx)) return 3;
        return isEgpo(cmd) ? 2 : false;
      },
      decode: function (cmd, ctx) {
        const f = [zeroP(cmd, 'p1'), zeroP(cmd, 'p2')];
        const d = cmd.data || new Uint8Array(0);
        let nodes = null;
        try { nodes = Codec.decodeTlv(d); } catch (e) { nodes = null; }
        if (!nodes || !nodes.length || nodes[0].tag !== '83') {
          f.push(U.field('Data', d, null, err('EGPO data: Command Template 83 (PDOL related data) followed by the IDS Record Update Template BF60 (Book C-3 D.4.2)')));
          return f;
        }
        const v = Codec.hexToBytes(nodes[0].value);
        const ch = [pdolField(v, ctx)];
        // the 83 TLV: tag (1) + length field (1, or 1 + n for 81 / 82) + value
        const lb = d[1];
        const used = 2 + (lb & 0x80 ? (lb & 0x7F) : 0) + v.length;
        const rest = sub(d, Math.min(used, d.length));
        if (rest.length) {
          const kids = ctx && ctx.describeTlv ? ctx.describeTlv(rest) : [];
          const ok = rest[0] === 0xBF && rest[1] === 0x60;
          ch.push(U.field('IDS Record Update Template', rest, null, Object.assign({ children: kids }, ok ? {} : warn('Expected the IDS Record Update Template (BF60)'))));
        } else {
          ch.push(U.field('IDS Record Update Template', null, 'missing', warn('EGPO carries an IDS Record Update Template (BF60) after the PDOL related data')));
        }
        f.push(U.field('Data', d, null, { children: ch }));
        if (cmd.cla !== 0x80) f.push(U.field('CLA check', [cmd.cla], null, warn('EGPO is sent with CLA 80')));
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) { return gpoResponse(data, ctx, 'EGPO response'); },
      statusWords: GPO_SW,
    },
  ];

  // ---------------------------------------------------------------- stand-alone decoders

  const DECODERS = {
    'c3-data': {
      name: 'EMV Kernel 3 (C-3) data',
      decode: function (bytes, ctx) {
        const kids = ctx && ctx.describeTlv ? ctx.describeTlv(bytes, undefined, { kernel: KERNEL }) : [];
        const f = U.field('EMV Kernel 3 (C-3) data', bytes, null, { children: kids, note: 'BER-TLV decoded with the Kernel 3 meanings (Book C-3 Annex A)' });
        if (kids.some(function (c) { return c.severity === 'error'; })) f.severity = 'warn';
        return f;
      },
    },
  };

  return {
    id: 'emvc3',
    name: SRC,
    tags: TAGS,
    contextTags: { 'BF60': BF60_TAGS },
    kernelTags: { '3': KERNEL_TAGS },
    detectKernel: detectKernel,
    commands: COMMANDS,
    statusWords: {},
    decoders: DECODERS,
    helpers: { TTQ_SPEC: TTQ_SPEC, CTQ_SPEC: CTQ_SPEC, AIP_SPEC: AIP_SPEC, CID_SPEC: CID_SPEC },
  };
});
