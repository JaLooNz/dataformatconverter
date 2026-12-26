/*
 * EMV Contactless Kernel 2 (EMV Contactless Book C-2 v2.12, Mastercard) domain module for the APDU / card data decoder.
 *
 * - tags:        data objects that only Kernel 2 defines (DF81xx, DF83xx, FF81xx, DF4B and the
 *                Kernel 2 data storage objects 9F5E, 9F5F, 9F6F, 9F7D, 9F71-9F79).
 * - kernelTags:  tags with another meaning in EMV or in other kernels, coded as Kernel 2 codes them
 *                (AIP 82, TVR 95, Terminal Capabilities 9F33, Terminal Risk Management Data 9F1D,
 *                Application Capabilities Information 9F5D, Third Party Data 9F6E, DSDOL 9F5B, ...),
 *                plus every Kernel 2 only object, so a Kernel 2 context always uses this module.
 *                Tags of earlier Kernel 2 versions (mag-stripe mode, torn transactions, Mobile Support
 *                Indicator) are kept under kernelTags['2'] and say that they are not in v2.12.
 * - detectKernel: Kernel 2 only data objects in a TLV string or response (DF81xx, DF83xx, FF81xx,
 *                DF4B) and PUT DATA of an Unprotected Data Envelope; the core finds the kernel from the
 *                PPSE Kernel Identifier or the AID.
 * - commands:    the Kernel 2 C-APDUs (Book C-2 chapter 5); match() keyed on the kernel in effect.
 * Section references ("A.1.97") are to Book C-2 v2.12. See docs/DECODER-CONTRACT.md for the interface.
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

  const SRC = 'EMV Contactless Book C-2';
  const KERNEL = '2';
  const EH = (Emv && Emv.helpers) || {};
  const LEGACY = 'Kernel 2 before v2.12; not in Book C-2 v2.12';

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

  // Bitmap result without name/hex (the core adds those). The value lists the set single bits and
  // the meaning of every multi-bit field.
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
  function nib(map) { const o = {}; Object.keys(map).forEach(function (k) { o[parseInt(k, 10) << 4] = map[k]; }); return o; }
  function enumText(t, v) { return hx(v) + ': ' + (has(t, v) ? t[v] : 'RFU'); }
  function enumField(name, t, v, note) {
    return U.field(name, [v], enumText(t, v), has(t, v) ? (note ? { note: note } : undefined) : warn('RFU value' + (note ? '; ' + note : '')));
  }

  // ---------------------------------------------------------------- enumerations

  // Message Identifier (A.1.164)
  const MESSAGES = {
    0x03: 'APPROVED', 0x07: 'DECLINED', 0x17: 'CARD READ OK', 0x1A: 'APPROVED – SIGN', 0x1B: 'AUTHORISING – PLEASE WAIT',
    0x1C: 'ERROR – OTHER CARD', 0x1D: 'INSERT CARD', 0x1E: 'CLEAR DISPLAY', 0x20: 'SEE PHONE', 0x21: 'TRY AGAIN', 0xFF: 'N/A',
  };
  // Status (A.1.164)
  const UI_STATUS = {
    0x00: 'NOT READY', 0x01: 'IDLE', 0x02: 'READY TO READ', 0x03: 'PROCESSING', 0x04: 'CARD READ SUCCESSFULLY',
    0x05: 'PROCESSING ERROR', 0xFF: 'N/A',
  };
  // Error Indication L1 / L2 / L3 (A.1.61)
  const L1 = { 0x00: 'OK', 0x01: 'TIME OUT ERROR', 0x02: 'TRANSMISSION ERROR', 0x03: 'PROTOCOL ERROR' };
  const L2 = {
    0x00: 'OK', 0x01: 'CARD DATA MISSING', 0x02: 'CAM FAILED', 0x03: 'STATUS BYTES', 0x04: 'PARSING ERROR',
    0x05: 'MAX LIMIT EXCEEDED', 0x06: 'CARD DATA ERROR', 0x07: 'MAGSTRIPE NOT SUPPORTED', 0x08: 'NO PPSE',
    0x09: 'PPSE FAULT', 0x0A: 'EMPTY CANDIDATE LIST', 0x0B: 'IDS READ ERROR', 0x0C: 'IDS WRITE ERROR',
    0x0D: 'IDS DATA ERROR', 0x0E: 'IDS NO MATCHING AC', 0x0F: 'TERMINAL DATA ERROR',
  };
  const L3 = { 0x00: 'OK', 0x01: 'TIME OUT', 0x02: 'STOP', 0x03: 'AMOUNT NOT PRESENT' };
  // SDS Scheme Indicator (A.1.9 byte 3)
  const SDS_SCHEME = {
    0x00: 'Undefined SDS configuration', 0x01: 'All 10 tags 32 bytes', 0x02: 'All 10 tags 48 bytes', 0x03: 'All 10 tags 64 bytes',
    0x04: 'All 10 tags 96 bytes', 0x05: 'All 10 tags 128 bytes', 0x06: 'All 10 tags 160 bytes', 0x07: 'All 10 tags 192 bytes',
    0x08: 'All SDS tags 32 bytes except 9F78 which is 64 bytes',
  };
  const AC_TYPE = { 0x00: 'AAC', 0x40: 'TC', 0x80: 'ARQC', 0xC0: 'RFU' };
  // Mag-stripe CVM Capability (earlier Kernel 2 versions)
  const MS_CVM = nib({ 0: 'NO CVM', 1: 'OBTAIN SIGNATURE', 2: 'ONLINE PIN', 15: 'N/A' });

  // ---------------------------------------------------------------- bit layouts

  // Application Interchange Profile in Kernel 2 (A.1.16)
  const AIP_SPEC = [
    [
      { mask: 0xE0, rfu: true },
      { mask: 0x10, text: 'Cardholder verification is supported' },
      { mask: 0x08, text: 'Terminal risk management is to be performed' },
      { mask: 0x04, text: 'Issuer Authentication is supported' },
      { mask: 0x02, text: 'CDCVM is supported' },
      { mask: 0x01, text: 'CDA supported' },
    ],
    [
      { mask: 0x80, text: 'EMV mode is supported' },
      { mask: 0x7E, rfu: true },
      { mask: 0x01, text: 'Relay resistance protocol is supported' },
    ],
  ];

  // Terminal Verification Results in Kernel 2 (A.1.145); also TAC / IAC
  const TVR_SPEC = [
    [
      { mask: 0x80, text: 'Offline data authentication was not performed' },
      { mask: 0x40, rfu: true },
      { mask: 0x20, text: 'ICC data missing' },
      { mask: 0x10, text: 'Card appears on terminal exception file' },
      { mask: 0x08, rfu: true },
      { mask: 0x04, text: 'CDA failed' },
      { mask: 0x03, rfu: true },
    ],
    [
      { mask: 0x80, text: 'ICC and terminal have different application versions' },
      { mask: 0x40, text: 'Expired application' },
      { mask: 0x20, text: 'Application not yet effective' },
      { mask: 0x10, text: 'Requested service not allowed for card product' },
      { mask: 0x0F, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Cardholder verification was not successful' },
      { mask: 0x40, text: 'Unrecognised CVM' },
      { mask: 0x38, rfu: true },
      { mask: 0x04, text: 'Online PIN entered' },
      { mask: 0x03, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Transaction exceeds floor limit' },
      { mask: 0x70, rfu: true },
      { mask: 0x08, text: 'Merchant forced transaction online' },
      { mask: 0x07, rfu: true },
    ],
    [
      { mask: 0xF0, rfu: true },
      { mask: 0x08, text: 'Relay resistance threshold exceeded' },
      { mask: 0x04, text: 'Relay resistance time limits exceeded' },
      { mask: 0x03, text: 'Relay resistance performed', values: { 0x00: 'Relay resistance protocol not supported (not used by this version)', 0x01: 'RRP NOT PERFORMED', 0x02: 'RRP PERFORMED', 0x03: 'RFU' } },
    ],
  ];

  // Card Data Input Capability (A.1.27) = Terminal Capabilities byte 1 (A.1.137)
  const CDIC_BYTE = [
    { mask: 0x80, text: 'Manual key entry' },
    { mask: 0x40, text: 'Magnetic stripe' },
    { mask: 0x20, text: 'IC with contacts' },
    { mask: 0x1F, rfu: true },
  ];
  // CVM Capability – (No) CVM Required (A.1.31 / A.1.32) = Terminal Capabilities byte 2
  const CVMCAP_BYTE = [
    { mask: 0x80, text: 'Plaintext PIN for ICC verification' },
    { mask: 0x40, text: 'Enciphered PIN for online verification' },
    { mask: 0x20, text: 'Signature' },
    { mask: 0x10, text: 'Enciphered PIN for offline verification' },
    { mask: 0x08, text: 'No CVM required' },
    { mask: 0x07, rfu: true },
  ];
  // Security Capability (A.1.124) = Terminal Capabilities byte 3
  const SECCAP_BYTE = [
    { mask: 0xC0, rfu: true },
    { mask: 0x20, text: 'Card capture' },
    { mask: 0x10, rfu: true },
    { mask: 0x08, text: 'CDA' },
    { mask: 0x07, rfu: true },
  ];

  // Terminal Risk Management Data in Kernel 2 (A.1.143)
  const TRMD_SPEC = [
    [
      { mask: 0x80, text: 'Restart supported' },
      { mask: 0x40, text: 'Enciphered PIN verified online (contactless)' },
      { mask: 0x20, text: 'Signature (contactless)' },
      { mask: 0x10, text: 'Enciphered PIN verification performed by ICC (contactless)' },
      { mask: 0x08, text: 'No CVM required (contactless)' },
      { mask: 0x04, text: 'CDCVM (contactless)' },
      { mask: 0x02, text: 'Plaintext PIN verification performed by ICC (contactless)' },
      { mask: 0x01, text: 'Present and Hold supported' },
    ],
    [
      { mask: 0x80, text: 'CVM limit exceeded' },
      { mask: 0x40, text: 'Enciphered PIN verified online (contact)' },
      { mask: 0x20, text: 'Signature (contact)' },
      { mask: 0x10, text: 'Enciphered PIN verification performed by ICC (contact)' },
      { mask: 0x08, text: 'No CVM required (contact)' },
      { mask: 0x04, text: 'CDCVM (contact)' },
      { mask: 0x02, text: 'Plaintext PIN verification performed by ICC (contact)' },
      { mask: 0x01, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Mag-stripe mode contactless transactions not supported' },
      { mask: 0x40, text: 'EMV mode contactless transactions not supported' },
      { mask: 0x20, text: 'CDCVM without CDA supported' },
      { mask: 0x1F, rfu: true },
    ],
    [
      { mask: 0x80, text: 'CDCVM bypass requested' },
      { mask: 0x40, text: 'SCA exempt' },
      { mask: 0x20, text: 'Deferred authorisation' },
      { mask: 0x10, text: 'Transit gate' },
      { mask: 0x0F, rfu: true },
    ],
    [{ mask: 0xFF, rfu: true }],
    [{ mask: 0xFF, rfu: true }],
    [{ mask: 0xFF, rfu: true }],
    [{ mask: 0xFF, rfu: true }],
  ];

  // Kernel Configuration (A.1.81)
  const KCONF_SPEC = [[
    { mask: 0xC0, rfu: true },
    { mask: 0x20, text: 'CDCVM supported' },
    { mask: 0x10, text: 'Relay resistance protocol supported' },
    { mask: 0x08, text: 'Reserved for payment system' },
    { mask: 0x04, text: 'Read all records even when no CDA' },
    { mask: 0x03, rfu: true },
  ]];

  // Application Capabilities Information (A.1.9)
  const ACI_SPEC = [
    [
      { mask: 0xF0, text: 'ACI version number', values: { 0x00: 'VERSION 0' } },
      { mask: 0x0F, text: 'Data storage version number', values: { 0x00: 'DATA STORAGE NOT SUPPORTED', 0x01: 'VERSION 1', 0x02: 'VERSION 2' } },
    ],
    [
      { mask: 0xF8, rfu: true },
      { mask: 0x04, text: 'Support for field off detection' },
      { mask: 0x02, rfu: true },
      { mask: 0x01, text: 'CDA indicator: CDA supported over TC, ARQC and AAC (0: CDA supported as in EMV)' },
    ],
    [{ mask: 0xFF, text: 'SDS scheme indicator', values: SDS_SCHEME }],
  ];

  function hundredMs(na) {
    const o = {};
    for (let v = 0; v < 256; v++) o[v] = v === 0xFF && na ? 'N/A' : (v * 100) + ' ms';
    return o;
  }
  // Outcome Parameter Set (A.1.97)
  const OPS_SPEC = [
    [
      { mask: 0xF0, text: 'Status', values: nib({ 1: 'APPROVED', 2: 'DECLINED', 3: 'ONLINE REQUEST', 4: 'END APPLICATION', 5: 'SELECT NEXT', 6: 'TRY ANOTHER INTERFACE', 7: 'TRY AGAIN', 15: 'N/A' }) },
      { mask: 0x0F, rfu: true },
    ],
    [
      { mask: 0xF0, text: 'Start', values: nib({ 0: 'A', 1: 'B', 2: 'C', 3: 'D', 15: 'N/A' }) },
      { mask: 0x0F, rfu: true },
    ],
    [
      { mask: 0xF0, text: 'Online Response Data', values: nib({ 15: 'N/A' }) },
      { mask: 0x0F, rfu: true },
    ],
    [
      { mask: 0xF0, text: 'CVM', values: nib({ 0: 'NO CVM', 1: 'OBTAIN SIGNATURE', 2: 'ONLINE PIN', 3: 'CONFIRMATION CODE VERIFIED', 15: 'N/A' }) },
      { mask: 0x0F, rfu: true },
    ],
    [
      { mask: 0x80, text: 'UI Request on Outcome Present' },
      { mask: 0x40, text: 'UI Request on Restart Present' },
      { mask: 0x20, text: 'Data Record Present' },
      { mask: 0x10, text: 'Discretionary Data Present' },
      { mask: 0x08, text: 'Receipt: YES' },
      { mask: 0x07, rfu: true },
    ],
    [
      { mask: 0xF0, text: 'Alternate Interface Preference', values: nib({ 15: 'N/A' }) },
      { mask: 0x0F, rfu: true },
    ],
    [{ mask: 0xFF, text: 'Field Off Request (hold time)', values: hundredMs(true) }],
    [{ mask: 0xFF, text: 'Removal Timeout', values: hundredMs(false) }],
  ];

  const ACTYPE_SPEC = [[{ mask: 0xC0, text: 'AC type', values: AC_TYPE }, { mask: 0x3F, rfu: true }]];
  const RCP_SPEC = [[
    { mask: 0xC0, text: 'AC type', values: AC_TYPE },
    { mask: 0x20, rfu: true },
    { mask: 0x10, text: 'CDA signature requested' },
    { mask: 0x0F, rfu: true },
  ]];
  const DS_ODS_INFO_SPEC = [[
    { mask: 0x80, text: 'Permanent slot type' },
    { mask: 0x40, text: 'Volatile slot type' },
    { mask: 0x20, text: 'Low volatility' },
    { mask: 0x10, rfu: true },
    { mask: 0x08, text: 'Decline payment transaction in case of data storage error' },
    { mask: 0x07, rfu: true },
  ]];
  const DS_ODS_READER_SPEC = [[
    { mask: 0x80, text: 'Usable for TC' },
    { mask: 0x40, text: 'Usable for ARQC' },
    { mask: 0x20, text: 'Usable for AAC' },
    { mask: 0x18, rfu: true },
    { mask: 0x04, text: 'Stop if no DS ODS Term' },
    { mask: 0x02, text: 'Stop if write failed' },
    { mask: 0x01, rfu: true },
  ]];
  const DS_SLOT_AVAIL_SPEC = [[{ mask: 0x80, text: 'Permanent slot type' }, { mask: 0x40, text: 'Volatile slot type' }, { mask: 0x3F, rfu: true }]];
  const DS_SLOT_MGMT_SPEC = [[
    { mask: 0x80, text: 'Permanent slot type' },
    { mask: 0x40, text: 'Volatile slot type' },
    { mask: 0x20, text: 'Low volatility' },
    { mask: 0x10, text: 'Locked slot' },
    { mask: 0x0E, rfu: true },
    { mask: 0x01, text: 'Deactivated slot' },
  ]];
  const DS_SUMMARY_STATUS_SPEC = [[{ mask: 0x80, text: 'Successful read' }, { mask: 0x40, text: 'Successful write' }, { mask: 0x3F, rfu: true }]];
  const IDS_STATUS_SPEC = [[{ mask: 0x80, text: 'Read' }, { mask: 0x40, text: 'Write' }, { mask: 0x3F, rfu: true }]];
  const COMPLETED_SPEC = [[{ mask: 0x80, text: 'Completed' }, { mask: 0x7F, rfu: true }]];
  // POS Cardholder Interaction Information (A.1.103)
  const PCII_BYTE2 = [
    { mask: 0xE0, rfu: true },
    { mask: 0x10, text: 'CDCVM successful' },
    { mask: 0x08, text: 'Context is conflicting' },
    { mask: 0x04, text: 'Offline change PIN required' },
    { mask: 0x02, text: 'ACK required' },
    { mask: 0x01, text: 'CDCVM required' },
  ];
  const PCII_BYTE3 = [{ mask: 0xFE, rfu: true }, { mask: 0x01, text: 'Wallet requires second tap' }];
  const PCII_SPEC = [[{ mask: 0xFF, text: 'Version number', values: (function () { const o = {}; for (let v = 0; v < 256; v++) o[v] = hx(v); return o; })() }], PCII_BYTE2, PCII_BYTE3];
  // Mobile Support Indicator (earlier Kernel 2 versions)
  const MSI_SPEC = [[{ mask: 0xFC, rfu: true }, { mask: 0x02, text: 'OD-CVM required' }, { mask: 0x01, text: 'Mobile supported' }]];
  const MS_CVM_SPEC = [[{ mask: 0xF0, text: 'CVM', values: MS_CVM }, { mask: 0x0F, rfu: true }]];

  // ---------------------------------------------------------------- decoders

  function bitsDec(spec, note) { return function (b) { return bm(b, spec, note ? { note: note } : undefined); }; }
  function decTvr(b) { return bm(b, TVR_SPEC, { note: 'TVR layout of Kernel 2 (Book C-2 A.1.145)' }); }
  function decActionCode(what) {
    return function (b) { return bm(b, TVR_SPEC, { note: 'TVR layout of Kernel 2 (Book C-2 A.1.145); a set bit ' + what + ' for that TVR condition' }); };
  }
  function decTermCap(b) { return bm(b, [CDIC_BYTE, CVMCAP_BYTE, SECCAP_BYTE], { note: 'Kernel 2 layout; byte 2 is filled from CVM Capability – (No) CVM Required depending on the amount (A.1.137)' }); }
  function decKconf(b) {
    const f = bm(b, KCONF_SPEC);
    if (b.length && (b[0] & 0xC0)) f.note = (f.note ? f.note + ' ' : '') + 'b8-b7 were the EMV-only / mag-stripe-only mode flags before v2.12.';
    return f;
  }
  function decAci(b) {
    const f = bm(b, ACI_SPEC, { note: 'Book C-2 A.1.9' });
    if (f.bits.some(function (r) { return /RFU \/ unknown/.test(r.text); })) f.severity = 'warn';
    return f;
  }
  function decOps(b) {
    const f = bm(b, OPS_SPEC);
    if (f.bits.some(function (r) { return /RFU \/ unknown/.test(r.text); })) f.severity = 'warn';
    return f;
  }
  function decPcii(b) {
    const f = bm(b, PCII_SPEC, { note: 'Byte 1 is the version number' });
    return f;
  }
  function decEnumBits(spec) {
    return function (b) {
      const f = bm(b, spec);
      if (f.bits.some(function (r) { return /RFU \/ unknown/.test(r.text) || /: RFU$/.test(r.text); })) f.severity = 'warn';
      return f;
    };
  }

  function units(mult, unit) { return function (b) { return { value: U.uint(b) * mult + ' ' + unit }; }; }
  const US100 = units(100, 'µs');
  const MS100 = units(100, 'ms');
  function decPercent(b) { return { value: U.uint(b) + ' %' }; }
  function decCount(b) { return { value: String(U.uint(b)) }; }
  function decAmount(b) {
    const d = U.bcd(b);
    if (!/^\d+$/.test(d)) return err('Amount must be n12 (BCD digits)', { value: d });
    const n = String(parseInt(d, 10)).padStart(3, '0');
    return { value: n.slice(0, -2) + '.' + n.slice(-2), note: 'n12; shown with 2 decimals (the exponent is Transaction Currency Exponent 5F36)' };
  }
  function decN6x100ms(b) {
    const d = U.bcd(b);
    if (!/^\d+$/.test(d)) return err('Must be n6 (BCD digits)', { value: d });
    return { value: parseInt(d, 10) * 100 + ' ms', note: 'n6, units of 100 ms' };
  }
  function decAscii(b) { return { value: U.ascii(b) }; }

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
  function tagName(ctx, tag) {
    try { const d = ctx && ctx.lookupTag ? ctx.lookupTag(tag) : null; if (d) return d.name; } catch (e) { /* ignore */ }
    return has(TAGS, tag) ? TAGS[tag].name : has(KTAGS, tag) ? KTAGS[tag].name : 'Unknown tag';
  }
  function decTagList(b, ctx) {
    const ch = [];
    let p = 0;
    let bad = null;
    while (p < b.length) {
      const t = readTag(b, p);
      if (!t) { bad = sub(b, p); break; }
      ch.push(U.field(tagName(ctx, t.tag), t.tag, null, { tag: t.tag }));
      p = t.next;
    }
    const out = { value: ch.map(function (c) { return c.tag; }).join(' ') || 'empty', children: ch };
    if (bad) { ch.push(U.field('Truncated tag', bad, null, err('Truncated tag'))); out.severity = 'error'; }
    return out;
  }
  function parseDol(b) {
    const items = [];
    let p = 0;
    while (p < b.length) {
      const t = readTag(b, p);
      if (!t || t.next >= b.length) return { items: items, error: true };
      items.push({ tag: t.tag, length: b[t.next] });
      p = t.next + 1;
    }
    return { items: items };
  }
  function decDol(b, ctx) {
    if (typeof EH.decDol === 'function') return EH.decDol(b, ctx);
    const r = parseDol(b);
    return { value: r.items.map(function (i) { return i.tag + ' (' + i.length + ')'; }).join(', ') };
  }
  function decTlvValue(b, ctx) {
    if (!b.length) return { value: 'empty' };
    try { Codec.decodeTlv(b); } catch (e) { return warn('Expected BER-TLV coded data', { value: b.length + ' bytes' }); }
    return { value: b.length + ' bytes, BER-TLV', children: ctx && ctx.describeTlv ? ctx.describeTlv(b) : [] };
  }

  // Error Indication (A.1.61)
  function decErrorIndication(b) {
    if (b.length !== 6) return err('Error Indication must be 6 bytes');
    const sw = U.hex(sub(b, 3, 5));
    const ch = [enumField('L1', L1, b[0]), enumField('L2', L2, b[1]), enumField('L3', L3, b[2]),
      U.field('SW12', sub(b, 3, 5), sw === '0000' ? 'none' : sw, { note: 'Status bytes of the last C-APDU when L2 is STATUS BYTES' }),
      enumField('Msg On Error', MESSAGES, b[5], 'Message Identifier (A.1.164)')];
    const t = function (f) { return f.value.slice(4); };
    return { value: 'L1 ' + t(ch[0]) + ', L2 ' + t(ch[1]) + ', L3 ' + t(ch[2]) + (sw !== '0000' ? ', SW ' + sw : '') + ', Msg ' + ch[4].value, children: ch, severity: worst(ch) };
  }

  // User Interface Request Data (A.1.164: 13 bytes; earlier versions: 22 bytes with value and currency)
  function decUird(b) {
    if (b.length !== 13 && b.length !== 22) return err('User Interface Request Data must be 13 bytes (Book C-2 v2.12 A.1.164; 22 bytes in earlier versions)');
    const hold = U.bcd(sub(b, 2, 5));
    const lang = sub(b, 5, 13);
    let end = lang.length;
    while (end > 0 && lang[end - 1] === 0) end--;
    const langs = U.ascii(sub(lang, 0, end)).match(/.{1,2}/g) || [];
    const ch = [
      enumField('Message Identifier', MESSAGES, b[0]),
      enumField('Status', UI_STATUS, b[1]),
      U.field('Hold Time', sub(b, 2, 5), /^\d{6}$/.test(hold) ? parseInt(hold, 10) * 100 + ' ms' : hold, /^\d{6}$/.test(hold) ? { note: 'n6, units of 100 ms' } : err('Hold Time must be n6')),
      U.field('Language Preference', lang, langs.length ? langs.join(', ') : 'none', { note: 'an, padded with 00' }),
    ];
    if (b.length === 22) {
      const vq = b[13] >> 4;
      const VQ = { 0: 'NONE', 1: 'AMOUNT', 2: 'BALANCE' };
      ch.push(U.field('Value Qualifier', [b[13]], has(VQ, vq) ? VQ[vq] : 'RFU', has(VQ, vq) ? undefined : warn('RFU value')));
      const v = U.bcd(sub(b, 14, 20));
      ch.push(U.field('Value', sub(b, 14, 20), /^\d+$/.test(v) ? decAmount(sub(b, 14, 20)).value : v, { note: 'n12' }));
      const cur = U.bcd(sub(b, 20, 22));
      ch.push(U.field('Currency Code', sub(b, 20, 22), typeof EH.currencyText === 'function' ? EH.currencyText(cur) : cur));
    }
    const out = { value: ch[0].value + '; ' + ch[1].value, children: ch, severity: worst(ch) };
    if (b.length === 22) out.note = '22-byte layout of ' + LEGACY + ' (adds Value Qualifier, Value, Currency Code)';
    return out;
  }

  // Third Party Data (A.1.147)
  function decThirdParty(b) {
    if (b.length < 5 || b.length > 32) return err('Third Party Data is 5 to 32 bytes');
    const cc = U.bcd(sub(b, 0, 2));
    const ch = [
      U.field('Country Code', sub(b, 0, 2), typeof EH.countryText === 'function' ? EH.countryText(cc) : cc, { note: 'ISO 3166-1 numeric' }),
      U.field('Unique Identifier', sub(b, 2, 4), U.hex(sub(b, 2, 4)), { note: 'Assigned by Mastercard' }),
    ];
    let p = 4;
    const hasDevice = !(b[2] & 0x80);
    if (hasDevice) {
      if (b.length < 7) ch.push(U.field('Device Type', sub(b, 4), null, err('Device Type (2 bytes, an) is present when b8 of the Unique Identifier is 0, followed by at least 1 byte of Proprietary Data')));
      else { ch.push(U.field('Device Type', sub(b, 4, 6), U.ascii(sub(b, 4, 6)), { note: 'an 2; present because b8 of the Unique Identifier is 0' })); p = 6; }
    }
    if (p < b.length && !(hasDevice && b.length < 7)) {
      const pd = sub(b, p);
      const max = hasDevice ? 26 : 28;
      ch.push(U.field('Proprietary Data', pd, pd.length + ' bytes', pd.length > max ? warn('At most ' + max + ' bytes here') : undefined));
    }
    return { value: 'Country ' + ch[0].value + ', ID ' + ch[1].value + (hasDevice && ch[2] && ch[2].name === 'Device Type' && ch[2].value ? ', device type ' + ch[2].value : ''), children: ch, severity: worst(ch) };
  }

  // DS ID (A.1.45): PAN || PSN, left padded with 0 to whole bytes and at least 8 bytes
  function decDsId(b) {
    const d = U.bcd(b);
    if (!/^\d+$/.test(d)) return err('DS ID must be BCD digits', { value: d });
    const digits = d.replace(/^0+(?=\d{3})/, '');
    return {
      value: d,
      children: [U.field('Application PAN (left zero padding removed)', null, digits.slice(0, -2)), U.field('Application PAN Sequence Number', null, digits.slice(-2))],
      note: 'Application PAN without F padding || PSN, left padded with zeroes (leading zeroes of the PAN cannot be told from padding)',
    };
  }
  function decDsvn(b) {
    if (!b.length) return { value: 'empty: integrated data storage not supported' };
    return { value: 'max version ' + hx(b[0]) + (b[0] === 0x02 ? ' (this version of data storage)' : '') + (b.length > 1 ? '; ' + (b.length - 1) + ' legacy support byte(s)' : '') };
  }
  function decKernelId(b) {
    if (b.length !== 1) return err('Kernel ID must be 1 byte');
    return { value: hx(b[0]) + (b[0] === 0x02 ? ' (Kernel 2)' : ' (kernel ' + b[0] + ')') };
  }
  function decFirstWrite(b) {
    if (!b.length) return { value: 'empty: send DEK and wait for DET' };
    return { value: b[0] === 0 ? '00: wait for DET (no DEK)' : hx(b[0]) + ': proceed without waiting' };
  }
  function decPdolRelated(b, ctx) {
    const r = decTlvValue(b, ctx);
    if (b.length && b[0] !== 0x83) return warn('PDOL Related Data is a Command Template (83)', r);
    return r;
  }
  // Phone Message Table (A.1.102): entries PCII Mask (3) || PCII Value (3) || Message Identifier || Status
  function pciiNames(mask, value) {
    const names = [];
    [[1, PCII_BYTE2], [2, PCII_BYTE3]].forEach(function (x) {
      x[1].forEach(function (e) {
        if (e.rfu || !(mask[x[0]] & e.mask)) return;
        names.push(e.text + ' = ' + (value[x[0]] & e.mask ? '1' : '0'));
      });
    });
    return names;
  }
  function decPhoneMessageTable(b) {
    if (!b.length || b.length % 8) return err('Phone Message Table is a list of 8-byte entries');
    const ch = [];
    for (let i = 0; i < b.length; i += 8) {
      const e = sub(b, i, i + 8);
      const mask = sub(e, 0, 3);
      const val = sub(e, 3, 6);
      const conds = pciiNames(mask, val);
      const any = U.hex(mask) === '000000';
      const kids = [
        U.field('PCII Mask', mask), U.field('PCII Value', val),
        enumField('Message Identifier', MESSAGES, e[6]), enumField('Status', UI_STATUS, e[7]),
      ];
      ch.push(U.field('Entry ' + (i / 8 + 1), e, (any ? 'default (any PCII)' : conds.join(', ') || 'mask ' + U.hex(mask)) + ' -> ' + kids[2].value + ' / ' + kids[3].value, { children: kids, severity: worst(kids) }));
    }
    const out = { value: ch.length + ' entr' + (ch.length === 1 ? 'y' : 'ies'), children: ch, severity: worst(ch) };
    const last = sub(b, b.length - 8, b.length - 2);
    if (U.hex(last) !== '000000000000') Object.assign(out, warn('The last entry must have PCII Mask and PCII Value 000000'));
    return out;
  }
  function decIad(b, ctx) {
    const r = typeof EH.decIad === 'function' ? EH.decIad(b, ctx) : { value: b.length + ' bytes' };
    r.note = (r.note ? r.note + '. ' : '') + 'In Kernel 2 the IAD is proprietary (Mastercard), up to 32 bytes (Book C-2 A.1.75)';
    return r;
  }
  function decTrack2(b, ctx) { return typeof EH.decTrack2 === 'function' ? EH.decTrack2(b, ctx) : { value: U.hex(b) }; }
  // Bitmap of positions in track discretionary data (earlier Kernel 2 mag-stripe mode)
  function decPositions(b) {
    const pos = [];
    for (let i = 0; i < b.length * 8; i++) if (b[b.length - 1 - (i >> 3)] & (1 << (i & 7))) pos.push(i + 1);
    return { value: pos.length + ' position(s)' + (pos.length ? ': bits ' + pos.join(', ') : ''), note: 'Bitmap of positions in the discretionary data, bit numbers counted from b1 of the last byte (' + LEGACY + ')' };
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

  // Tag definition: name, format, Book C-2 section, length rule, decoder, extra (template, constructed, legacy)
  function T(name, format, sec, len, decode, extra) {
    const legacy = extra && extra.legacy;
    const source = legacy ? SRC + ' (' + LEGACY + ')' : src(sec);
    const d = { name: name, format: format, source: source, length: len };
    let fn = decode;
    if (!fn && !(extra && extra.constructed)) {
      if (format === 'n') fn = function (b) { return { value: U.bcd(b) }; };
      else if (format === 'an' || format === 'ans') fn = decAscii;
    }
    if (fn || len != null) {
      d.decode = function (b, ctx) {
        if (!lenOk(len, b.length)) {
          let r = fn && !legacy ? fn(b, ctx) : null;
          r = Object.assign({}, r || {});
          if (r.severity !== 'error') r.severity = 'warn';
          r.note = 'Length ' + b.length + ', expected ' + lenText(len) + ' (' + source + ')' + (r.note ? '. ' + r.note : '');
          return r;
        }
        return fn ? fn(b, ctx) : null;
      };
    }
    if (extra) {
      Object.keys(extra).forEach(function (k) { if (k !== 'legacy') d[k] = extra[k]; });
      if (legacy) d.note = LEGACY;
    }
    return d;
  }
  const TPL = { constructed: true };
  const LEG = { legacy: true };

  // Data objects only Kernel 2 defines (A.2 Table A.1); also used under kernelTags['2'].
  const TAGS = {
    'DF4B': T('POS Cardholder Interaction Information', 'b', 'A.1.103', 3, decPcii, { template: '77' }),
    'DF8101': T('DS Summary 2', 'b', 'A.1.56', [8, 16]),
    'DF8102': T('DS Summary 3', 'b', 'A.1.57', [8, 16]),
    'DF8106': T('Data Needed', 'b', 'A.1.35', null, decTagList),
    'DF8107': T('CDOL1 Related Data', 'b', 'A.1.29', null, function (b) { return { value: b.length + ' bytes', note: 'GENERATE AC data field coded according to CDOL1' }; }),
    'DF8108': T('DS AC Type', 'b', 'A.1.42', 1, decEnumBits(ACTYPE_SPEC)),
    'DF8109': T('DS Input (Term)', 'b', 'A.1.47', 8),
    'DF810A': T('DS ODS Info For Reader', 'b', 'A.1.50', 1, bitsDec(DS_ODS_READER_SPEC)),
    'DF810B': T('DS Summary Status', 'b', 'A.1.58', 1, bitsDec(DS_SUMMARY_STATUS_SPEC)),
    'DF810C': T('Kernel ID', 'b', 'A.1.82', 1, decKernelId),
    'DF810D': T('DSVN Term', 'b', 'A.1.60', null, decDsvn),
    'DF810E': T('Post-Gen AC Put Data Status', 'b', 'A.1.104', 1, bitsDec(COMPLETED_SPEC)),
    'DF810F': T('Pre-Gen AC Put Data Status', 'b', 'A.1.105', 1, bitsDec(COMPLETED_SPEC)),
    'DF8110': T('Proceed To First Write Flag', 'b', 'A.1.106', { max: 1 }, decFirstWrite),
    'DF8111': T('PDOL Related Data', 'b', 'A.1.100', null, decPdolRelated),
    'DF8112': T('Tags To Read', 'b', 'A.1.128', null, decTagList),
    'DF8114': T('Reference Control Parameter', 'b', 'A.1.118', 1, decEnumBits(RCP_SPEC)),
    'DF8115': T('Error Indication', 'b', 'A.1.61', 6, decErrorIndication),
    'DF8116': T('User Interface Request Data', 'b', 'A.1.164', [13, 22], decUird),
    'DF8117': T('Card Data Input Capability', 'b', 'A.1.27', 1, bitsDec([CDIC_BYTE])),
    'DF8118': T('CVM Capability – CVM Required', 'b', 'A.1.31', 1, bitsDec([CVMCAP_BYTE])),
    'DF8119': T('CVM Capability – No CVM Required', 'b', 'A.1.32', 1, bitsDec([CVMCAP_BYTE])),
    'DF811B': T('Kernel Configuration', 'b', 'A.1.81', 1, decKconf),
    'DF811F': T('Security Capability', 'b', 'A.1.124', 1, bitsDec([SECCAP_BYTE])),
    'DF8120': T('Terminal Action Code – Default', 'b', 'A.1.134', 5, decActionCode('declines an offline-only terminal')),
    'DF8121': T('Terminal Action Code – Denial', 'b', 'A.1.135', 5, decActionCode('declines without going online')),
    'DF8122': T('Terminal Action Code – Online', 'b', 'A.1.136', 5, decActionCode('sends the transaction online')),
    'DF8123': T('Reader Contactless Floor Limit', 'n', 'A.1.112', 6, decAmount),
    'DF8124': T('Reader Contactless Transaction Limit (No CDCVM)', 'n', 'A.1.114', 6, decAmount),
    'DF8125': T('Reader Contactless Transaction Limit (CDCVM)', 'n', 'A.1.115', 6, decAmount),
    'DF8126': T('Reader CVM Required Limit', 'n', 'A.1.116', 6, decAmount),
    'DF8127': T('Time Out Value', 'b', 'A.1.148', 2, units(1, 'ms')),
    'DF8128': T('IDS Status', 'b', 'A.1.70', 1, bitsDec(IDS_STATUS_SPEC)),
    'DF8129': T('Outcome Parameter Set', 'b', 'A.1.97', 8, decOps),
    'DF812D': T('Message Hold Time', 'n', 'A.1.92', 3, decN6x100ms),
    'DF8130': T('Hold Time Value', 'b', 'A.1.65', 1, MS100),
    'DF8131': T('Phone Message Table', 'b', 'A.1.102', null, decPhoneMessageTable),
    'DF8132': T('Minimum Relay Resistance Grace Period', 'b', 'A.1.93', 2, US100),
    'DF8133': T('Maximum Relay Resistance Grace Period', 'b', 'A.1.85', 2, US100),
    'DF8134': T('Terminal Expected Transmission Time For Relay Resistance C-APDU', 'b', 'A.1.139', 2, US100),
    'DF8135': T('Terminal Expected Transmission Time For Relay Resistance R-APDU', 'b', 'A.1.140', 2, US100),
    'DF8136': T('Relay Resistance Accuracy Threshold', 'b', 'A.1.119', 2, US100),
    'DF8137': T('Relay Resistance Transmission Time Mismatch Threshold', 'b', 'A.1.120', 1, decPercent),
    'DF8301': T('Terminal Relay Resistance Entropy', 'b', 'A.1.142', 4),
    'DF8302': T('Device Relay Resistance Entropy', 'b', 'A.1.39', 4),
    'DF8303': T('Min Time For Processing Relay Resistance APDU', 'b', 'A.1.94', 2, US100),
    'DF8304': T('Max Time For Processing Relay Resistance APDU', 'b', 'A.1.86', 2, US100),
    'DF8305': T('Device Estimated Transmission Time For Relay Resistance R-APDU', 'b', 'A.1.38', 2, US100),
    'DF8306': T('Measured Relay Resistance Processing Time', 'b', 'A.1.87', 2, US100),
    'DF8307': T('RRP Counter', 'b', 'A.1.123', 1, decCount),
    'FF8102': T('Tags To Write Before Gen AC', 'b', 'A.1.131', null, null, TPL),
    'FF8103': T('Tags To Write After Gen AC', 'b', 'A.1.130', null, null, TPL),
    'FF8104': T('Data To Send', 'b', 'A.1.37', null, null, TPL),
    'FF8105': T('Data Record', 'b', 'A.1.36', null, null, TPL),
    'FF8106': T('Discretionary Data', 'b', 'A.1.41', null, null, TPL),
    '9F5E': T('DS ID', 'n', 'A.1.45', { min: 8, max: 11 }, decDsId, { template: 'BF0C' }),
    '9F5F': T('DS Slot Availability', 'b', 'A.1.53', 1, bitsDec(DS_SLOT_AVAIL_SPEC), { template: '77' }),
    '9F6F': T('DS Slot Management Control', 'b', 'A.1.54', 1, bitsDec(DS_SLOT_MGMT_SPEC), { template: '77' }),
    '9F7D': T('DS Summary 1', 'b', 'A.1.55', [8, 16], null, { template: '77' }),
    // earlier Kernel 2 versions (torn transactions, balance reading, mag-stripe mode)
    'DF8104': T('Balance Read Before Gen AC', 'n', null, 6, decAmount, LEG),
    'DF8105': T('Balance Read After Gen AC', 'n', null, 6, decAmount, LEG),
    'DF811C': T('Max Lifetime of Torn Transaction Log Record', 'b', null, 2, units(1, 's'), LEG),
    'DF811D': T('Max Number of Torn Transaction Log Records', 'b', null, 1, decCount, LEG),
    'DF811E': T('Mag-stripe CVM Capability – CVM Required', 'b', null, 1, decEnumBits(MS_CVM_SPEC), LEG),
    'DF812A': T('DD Card (Track1)', 'ans', null, { max: 56 }, decAscii, LEG),
    'DF812B': T('DD Card (Track2)', 'b', null, { max: 8 }, function (b) { return { value: U.bcd(b) }; }, LEG),
    'DF812C': T('Mag-stripe CVM Capability – No CVM Required', 'b', null, 1, decEnumBits(MS_CVM_SPEC), LEG),
    'FF8101': T('Torn Record', 'b', null, null, null, Object.assign({ constructed: true }, LEG)),
  };
  ['Protected', 'Unprotected'].forEach(function (kind, k) {
    for (let i = 1; i <= 5; i++) {
      const tag = '9F' + hx(0x6F + k * 5 + i);
      const sec = 'A.1.' + (k ? 158 + i : 106 + i);
      const note = k ? 'Read with GET DATA, written with PUT DATA (CLA 80) without secure messaging' : 'Read with GET DATA; updating needs secure messaging (outside Book C-2)';
      if (tag === '9F70') continue; // other meaning in Kernel 4: kernelTags only
      TAGS[tag] = T(kind + ' Data Envelope ' + i, 'b', sec, { max: 192 }, function (b) { return { value: b.length + ' bytes', note: note }; });
    }
  });

  // Same tag, Kernel 2 meaning (generic EMV / other kernels use these tags differently).
  const KTAGS = {
    '82': T('Application Interchange Profile', 'b', 'A.1.16', 2, bitsDec(AIP_SPEC, 'AIP layout of Kernel 2 (Book C-2 A.1.16)')),
    '95': T('Terminal Verification Results', 'b', 'A.1.145', 5, decTvr),
    '9F0D': T('Issuer Action Code – Default', 'b', 'A.1.72', 5, decActionCode('declines an offline-only terminal')),
    '9F0E': T('Issuer Action Code – Denial', 'b', 'A.1.73', 5, decActionCode('declines without going online')),
    '9F0F': T('Issuer Action Code – Online', 'b', 'A.1.74', 5, decActionCode('sends the transaction online')),
    '9F10': T('Issuer Application Data', 'b', 'A.1.75', { max: 32 }, decIad),
    '9F1D': T('Terminal Risk Management Data', 'b', 'A.1.143', 8, bitsDec(TRMD_SPEC, 'Kernel 2 layout; byte 1 b7, b6, b4, b3 and byte 2 b8 are set per transaction')),
    '9F33': T('Terminal Capabilities', 'b', 'A.1.137', 3, decTermCap),
    '9F53': T('Transaction Category Code', 'an', 'A.1.152', 1, decAscii),
    '9F54': T('DS ODS Card', 'b', 'A.1.48', { max: 160 }, null, { template: '77' }),
    '9F5B': T('DSDOL', 'b', 'A.1.44', { max: 250 }, decDol, { template: '70' }),
    '9F5C': T('DS Requested Operator ID', 'b', 'A.1.52', 8),
    '9F5D': T('Application Capabilities Information', 'b', 'A.1.9', 3, decAci, { template: 'BF0C' }),
    '9F6E': T('Third Party Data', 'b', 'A.1.147', { min: 5, max: 32 }, decThirdParty, { template: 'BF0C or 70' }),
    '9F70': T('Protected Data Envelope 1', 'b', 'A.1.107', { max: 192 }, function (b) { return { value: b.length + ' bytes', note: 'Read with GET DATA; updating needs secure messaging (outside Book C-2)' }; }),
    '9F7C': T('Merchant Custom Data', 'b', 'A.1.89', 20),
    '9F7F': T('DS Unpredictable Number', 'b', 'A.1.59', 4, null, { template: '77' }),
    'DF60': T('DS Input (Card)', 'b', 'A.1.46', 8),
    'DF61': T('DS Digest H', 'b', 'A.1.43', 8),
    'DF62': T('DS ODS Info', 'b', 'A.1.49', 1, bitsDec(DS_ODS_INFO_SPEC)),
    'DF63': T('DS ODS Term', 'b', 'A.1.51', { max: 160 }),
    // earlier Kernel 2 versions (mag-stripe mode, Mobile Support Indicator)
    '9F60': T('CVC3 (Track1)', 'b', null, 2, decCount, LEG),
    '9F61': T('CVC3 (Track2)', 'b', null, 2, decCount, LEG),
    '9F62': T('PCVC3 (Track1)', 'b', null, 6, decPositions, LEG),
    '9F63': T('PUNATC (Track1)', 'b', null, 6, decPositions, LEG),
    '9F64': T('NATC (Track1)', 'b', null, 1, decCount, LEG),
    '9F65': T('PCVC3 (Track2)', 'b', null, 2, decPositions, LEG),
    '9F66': T('PUNATC (Track2)', 'b', null, 2, decPositions, LEG),
    '9F67': T('NATC (Track2)', 'b', null, 1, decCount, LEG),
    '9F69': T('UDOL', 'b', null, null, decDol, LEG),
    '9F6A': T('Unpredictable Number (Numeric)', 'n', null, 4, null, LEG),
    '9F6B': T('Track 2 Data', 'b', null, { max: 19 }, decTrack2, LEG),
    '9F6C': T('Mag-stripe Application Version Number (Card)', 'b', null, 2, null, LEG),
    '9F6D': T('Mag-stripe Application Version Number (Reader)', 'b', null, 2, null, LEG),
    '9F7E': T('Mobile Support Indicator', 'b', null, 1, bitsDec(MSI_SPEC), LEG),
  };
  // A Kernel 2 context always resolves Kernel 2 objects here, whatever other modules define.
  const KERNEL_TAGS = Object.assign({}, TAGS, KTAGS);

  // ---------------------------------------------------------------- kernel detection

  // Data objects that only Kernel 2 uses among the EMV books (terminal / kernel side objects).
  function isC2Only(tag) { return /^(DF81|DF83|FF81)[0-9A-F]{2}$/.test(tag) || tag === 'DF4B'; }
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
  function hasC2Tags(nodes) {
    let found = false;
    walk(nodes, function (n) { if (isC2Only(n.tag)) { found = true; return false; } return true; });
    return found;
  }
  function isUdePutData(cmd) {
    return !!cmd && cmd.cla === 0x80 && cmd.ins === 0xDA && cmd.p1 === 0x9F && cmd.p2 >= 0x75 && cmd.p2 <= 0x79;
  }
  function detectKernel(info) {
    const i = info || {};
    if (i.data && hasC2Tags(tlvNodes(i.data))) return KERNEL;
    if (isUdePutData(i.command)) return KERNEL;
    const h = Array.isArray(i.history) ? i.history : [];
    for (let k = h.length - 1; k >= 0; k--) if (h[k] && typeof h[k] === 'object' && isUdePutData(h[k])) return KERNEL;
    return null;
  }

  // ---------------------------------------------------------------- commands (Book C-2 chapter 5)

  function isK2(ctx) { return !!ctx && ctx.kernel === KERNEL; }
  function otherKernel(ctx) { return !!(ctx && ctx.kernel && ctx.kernel !== KERNEL); }
  function matchK2(cmd, ctx) { return isK2(ctx) ? 3 : otherKernel(ctx) ? false : 0; }

  function zeroP(cmd, which) {
    const v = cmd[which];
    const name = which === 'p1' ? 'P1' : 'P2';
    return U.field(name, [v], v === 0 ? '00' : null, v === 0 ? undefined : warn('Kernel 2 requires ' + name + ' = 00'));
  }
  function leCheck(cmd, out) {
    if (cmd.le !== 256) out.push(U.field('Le check', null, cmd.le == null ? 'no Le' : 'Le = ' + cmd.le, warn('Kernel 2 sends Le = 00')));
  }
  function claCheck(cmd, out) {
    if (cmd.cla !== 0x80) out.push(U.field('CLA check', [cmd.cla], null, warn('Kernel 2 sends this command with CLA 80')));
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
  function describe(ctx, tag, v) {
    if (ctx && ctx.describeElement) return ctx.describeElement(tag, v);
    return U.field(has(KERNEL_TAGS, tag) ? KERNEL_TAGS[tag].name : tag, v, null, { tag: tag });
  }
  // DOL related data split; lastVariable: the last entry may be shorter (DSDOL, Book C-2 4.1.4)
  function splitDol(dol, data, ctx, lastVariable) {
    const r = parseDol(dol);
    const ch = [];
    let p = 0;
    r.items.forEach(function (it, idx) {
      if (p >= data.length && !(lastVariable && idx === r.items.length - 1)) { ch.push(U.field('Missing ' + it.tag, null, null, err('Data shorter than the DOL'))); p = Infinity; return; }
      if (p === Infinity) return;
      let n = it.length;
      if (p + n > data.length) {
        if (lastVariable && idx === r.items.length - 1) n = data.length - p;
        else { ch.push(U.field('Missing ' + it.tag, sub(data, p), null, err('Data shorter than the DOL'))); p = Infinity; return; }
      }
      ch.push(describe(ctx, it.tag, sub(data, p, p + n)));
      p += n;
    });
    const used = p === Infinity ? data.length : p;
    return { children: ch, used: used, need: r.items.reduce(function (a, it) { return a + it.length; }, 0) };
  }
  function mandatory(nodes, list, what) {
    const present = {};
    walk(nodes, function (n) { present[n.tag] = true; return true; });
    const miss = list.filter(function (t) { return Array.isArray(t) ? !t.some(function (x) { return present[x]; }) : !present[t]; });
    if (!miss.length) return null;
    return U.field('Mandatory data check', null, 'Missing: ' + miss.map(function (t) { return Array.isArray(t) ? t.join(' or ') : t; }).join(', '), warn(what));
  }
  function template77(data, ctx, list, what) {
    if (!data || !data.length || data[0] !== 0x77) return null; // format 1 (80): generic decoding
    const out = ctx && ctx.describeTlv ? ctx.describeTlv(data) : [];
    const m = mandatory(tlvNodes(data), list, what);
    if (m) out.push(m);
    return out;
  }
  function dataEnvelopeTag(cmd) {
    const t = hx(cmd.p1) + hx(cmd.p2);
    return /^9F7[0-9]$/.test(t) ? t : null;
  }

  const SW = { '6700': 'Wrong length', '6985': 'Conditions of use not satisfied', '6A86': 'Incorrect parameters P1-P2' };

  const COMMANDS = [
    {
      ins: 0xEA, cla: 'proprietary', name: 'EXCHANGE RELAY RESISTANCE DATA', source: src('5.2'), match: matchK2,
      decode: function (cmd) {
        const f = [zeroP(cmd, 'p1'), zeroP(cmd, 'p2')];
        const d = cmd.data || new Uint8Array(0);
        f.push(U.field('Terminal Relay Resistance Entropy', d, null, Object.assign({ tag: 'DF8301' }, d.length === 4 ? { note: 'Kernel challenge (Book C-2 A.1.142)' } : warn('Terminal Relay Resistance Entropy must be 4 bytes'))));
        claCheck(cmd, f);
        leCheck(cmd, f);
        return f;
      },
      decodeResponse: function (data) {
        if (!data || !data.length) return null;
        let nodes = null;
        try { nodes = Codec.decodeTlv(data); } catch (e) { nodes = null; }
        if (!nodes || nodes.length !== 1 || nodes[0].tag !== '80') return [U.field('Response data', data, null, err('Expected tag 80 with 10 bytes (Book C-2 Table 5.4)'))];
        const v = Codec.hexToBytes(nodes[0].value);
        if (v.length !== 10) return [U.field('Response Message Template Format 1', v, null, Object.assign({ tag: '80' }, err('Must be 10 bytes (Book C-2 Table 5.4)')))];
        const t = function (a) { return U.uint(sub(v, a, a + 2)) * 100 + ' µs'; };
        return [U.field('Response Message Template Format 1', v, 'Relay resistance data', {
          tag: '80',
          children: [
            U.field('Device Relay Resistance Entropy', sub(v, 0, 4), null, { tag: 'DF8302' }),
            U.field('Min Time For Processing Relay Resistance APDU', sub(v, 4, 6), t(4), { tag: 'DF8303' }),
            U.field('Max Time For Processing Relay Resistance APDU', sub(v, 6, 8), t(6), { tag: 'DF8304' }),
            U.field('Device Estimated Transmission Time For Relay Resistance R-APDU', sub(v, 8, 10), t(8), { tag: 'DF8305' }),
          ],
        })];
      },
      statusWords: SW,
    },
    {
      ins: 0xAE, cla: 'proprietary', name: 'GENERATE AC', source: src('5.3'), match: matchK2,
      decode: function (cmd, ctx) {
        const p1 = U.bitmapField('P1', [cmd.p1], RCP_SPEC, { note: 'Reference Control Parameter (Book C-2 Table 5.7)' });
        p1.value = AC_TYPE[cmd.p1 & 0xC0] + ' requested' + (cmd.p1 & 0x10 ? ', CDA requested' : ', CDA not requested');
        if ((cmd.p1 & 0xC0) === 0xC0) p1.severity = 'warn';
        const f = [p1, zeroP(cmd, 'p2')];
        const d = cmd.data || new Uint8Array(0);
        const cdol = findInHistory(ctx, '8C');
        const ch = [];
        let used = 0;
        if (cdol && d.length) {
          const s = splitDol(cdol, d, ctx, false);
          used = Math.min(s.need, d.length);
          ch.push(U.field('CDOL1 Related Data', sub(d, 0, used), used + ' bytes', { tag: 'DF8107', children: s.children, note: 'Split with the CDOL1 from the trace' }));
          if (used < d.length) {
            const rest = sub(d, used);
            const dsdol = findInHistory(ctx, '9F5B');
            const s2 = dsdol ? splitDol(dsdol, rest, ctx, true) : null;
            ch.push(U.field('DSDOL related data', rest, rest.length + ' bytes', s2 ? { children: s2.children, note: 'IDS write: split with the DSDOL from the trace (its last entry may be shorter, Book C-2 4.1.4)' } : { note: 'IDS write: data after CDOL1 Related Data, coded according to DSDOL (9F5B)' }));
          }
        }
        f.push(U.field('Data', d, ch.length ? null : 'CDOL1 Related Data' + ' (' + d.length + ' bytes)', ch.length ? { children: ch } : { note: 'CDOL1 Related Data, followed by DSDOL related data when IDS data is written (Book C-2 Table 5.6)' }));
        claCheck(cmd, f);
        leCheck(cmd, f);
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) {
        return template77(data, ctx, ['9F27', '9F36', ['9F26', '9F4B']], 'GENERATE AC response (Book C-2 Tables 5.9 / 5.10): CID, ATC and the Application Cryptogram (no CDA) or Signed Dynamic Application Data (CDA) are mandatory');
      },
      statusWords: SW,
    },
    {
      ins: 0xCA, cla: 'proprietary', name: 'GET DATA', source: src('5.4'),
      match: function (cmd, ctx) {
        if (otherKernel(ctx)) return false;
        const t = dataEnvelopeTag(cmd);
        if (!t) return false;
        return isK2(ctx) ? 4 : 2;
      },
      decode: function (cmd, ctx) {
        const t = dataEnvelopeTag(cmd);
        const f = [U.field('P1-P2 (tag)', hx(cmd.p1) + hx(cmd.p2), t + ' ' + tagName(ctx, t), { tag: t, note: 'Book C-2 Table 5.13: Protected (9F70-9F74) and Unprotected (9F75-9F79) Data Envelopes' })];
        if (cmd.data && cmd.data.length) f.push(U.field('Data', cmd.data, null, warn('GET DATA has no data field')));
        claCheck(cmd, f);
        leCheck(cmd, f);
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) {
        if (!data || !data.length) return null;
        const out = ctx && ctx.describeTlv ? ctx.describeTlv(data) : [];
        const t = dataEnvelopeTag(cmd);
        const nodes = tlvNodes(data);
        if (t && (nodes.length !== 1 || nodes[0].tag !== t)) out.push(U.field('Response check', null, 'Expected data object ' + t, warn('The response holds the requested data object with its tag and length (Book C-2 5.4.3)')));
        return out;
      },
      statusWords: { '6985': 'Conditions of use not satisfied', '6A81': 'Wrong parameter(s) P1 P2; function not supported', '6A88': 'Referenced data (data object) not found' },
    },
    {
      ins: 0xA8, cla: 'proprietary', name: 'GET PROCESSING OPTIONS', source: src('5.5'), match: matchK2,
      decode: function (cmd, ctx) {
        const f = [zeroP(cmd, 'p1'), zeroP(cmd, 'p2')];
        const d = cmd.data || new Uint8Array(0);
        let nodes = null;
        try { nodes = Codec.decodeTlv(d); } catch (e) { nodes = null; }
        if (!nodes || nodes.length !== 1 || nodes[0].tag !== '83') {
          f.push(U.field('Data', d, null, err('PDOL Related Data must be Command Template 83 (Book C-2 5.5.2)')));
          return f;
        }
        const v = Codec.hexToBytes(nodes[0].value);
        const pdol = findInHistory(ctx, '9F38');
        const s = pdol && v.length ? splitDol(pdol, v, ctx, false) : null;
        if (s && s.used < v.length) s.children.push(U.field('Extra data', sub(v, s.used), null, warn('Data longer than the PDOL')));
        f.push(U.field('PDOL Related Data', d, null, {
          tag: 'DF8111',
          children: [U.field('Command Template', v, v.length ? v.length + ' bytes of PDOL Values' : 'empty (no PDOL)', {
            tag: '83', children: s ? s.children : undefined,
            note: 'PDOL Values: the PDOL data object values without tags and lengths' + (s ? '; split with the PDOL from the SELECT response' : ''),
          })],
        }));
        claCheck(cmd, f);
        leCheck(cmd, f);
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) {
        return template77(data, ctx, ['82', '94'], 'GET PROCESSING OPTIONS response (Book C-2 Table 5.17): AIP and AFL are mandatory');
      },
      statusWords: SW,
    },
    {
      ins: 0xDA, cla: 'proprietary', name: 'PUT DATA', source: src('5.6'),
      match: function (cmd, ctx) {
        if (otherKernel(ctx)) return false;
        if (isK2(ctx)) return 3;
        return isUdePutData(cmd) ? 2 : false;
      },
      decode: function (cmd, ctx) {
        const t = (cmd.p1 ? hx(cmd.p1) : '') + hx(cmd.p2);
        const ok = /^9F7[5-9]$/.test(t);
        const f = [U.field('P1-P2 (tag)', hx(cmd.p1) + hx(cmd.p2), t + ' ' + tagName(ctx, t), Object.assign({ tag: t }, ok ? { note: 'Book C-2 Table 5.20: Unprotected Data Envelopes 9F75-9F79 (one-byte tags are preceded by 00)' } : warn('Kernel 2 writes Unprotected Data Envelopes 9F75-9F79 (Book C-2 Table 5.20)')))];
        const d = cmd.data || new Uint8Array(0);
        f.push(Object.assign(describe(ctx, t, d), { name: 'New data value' }));
        claCheck(cmd, f);
        if (cmd.le != null) f.push(U.field('Le check', null, 'Le = ' + cmd.le, warn('PUT DATA has no Le')));
        return f;
      },
      decodeResponse: function (data) {
        if (!data || !data.length) return null;
        return [U.field('Response data', data, null, warn('PUT DATA returns no data (Book C-2 5.6.3)'))];
      },
      statusWords: { '6700': 'Wrong length', '6A88': 'Referenced data (data object) not found' },
    },
  ];

  // ---------------------------------------------------------------- stand-alone decoders

  const DECODERS = {
    'c2-data': {
      name: 'EMV Kernel 2 (C-2) data',
      decode: function (bytes, ctx) {
        const kids = ctx && ctx.describeTlv ? ctx.describeTlv(bytes, undefined, { kernel: KERNEL }) : [];
        const f = U.field('EMV Kernel 2 (C-2) data', bytes, null, { children: kids, note: 'BER-TLV decoded with the Kernel 2 meanings (Book C-2 Annex A)' });
        if (kids.some(function (c) { return c.severity === 'error'; })) f.severity = 'warn';
        return f;
      },
    },
  };

  return {
    id: 'emvc2',
    name: SRC,
    tags: TAGS,
    kernelTags: { '2': KERNEL_TAGS },
    detectKernel: detectKernel,
    commands: COMMANDS,
    statusWords: {},
    decoders: DECODERS,
    helpers: {
      AIP_SPEC: AIP_SPEC, TVR_SPEC: TVR_SPEC, OPS_SPEC: OPS_SPEC, TRMD_SPEC: TRMD_SPEC, ACI_SPEC: ACI_SPEC,
      MESSAGES: MESSAGES, UI_STATUS: UI_STATUS, L1: L1, L2: L2, L3: L3, KERNEL_ONLY_TAGS: KTAGS,
    },
  };
});
