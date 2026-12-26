/*
 * EMV Contactless Kernel 6 (EMV Contactless Book C-6, Kernel 6 Specification v2.12; Discover D-PAS)
 * domain module for the APDU / card data decoder.
 *
 * - tags:        data objects that only Kernel 6 defines (Data Storage, Extended Logging, Card Feature
 *                Descriptor / Version, Card ID, Offline Balance, Program Identifier, ...).
 * - kernelTags:  tags that have another meaning in generic EMV or in other kernels and are coded
 *                differently in Kernel 6 (TTQ 9F66, Card Processing Requirements 9F71, Contactless CVR 9F53,
 *                CID 9F27, TVR 95, Form Factor Identifier 9F6E, Application Selection Flag DF62, VAT 2 DF72).
 * - detectKernel: Kernel 6 only evidence (DATA GPO / RESUME GPO commands, Kernel 6 only data objects in
 *                the responses of the selected application). PPSE Kernel Identifier and RID detection is
 *                done elsewhere (core / Kernel 8 module).
 * - commands:    the Kernel 6 C-APDUs (Book C-6 chapter 4); match() keys them on the kernel in effect.
 * Section references ("D.6", "4.4") are to Book C-6. Values are described in our own words.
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

  const SRC = 'EMV Contactless Book C-6';
  const KERNEL = '6';
  const EH = (Emv && Emv.helpers) || {};

  function has(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
  function hx(b) { return U.hexByte(b); }
  function sub(b, a, e) { return b.subarray(a, e); }
  function err(note, extra) { return Object.assign({ severity: 'error', note: note }, extra || {}); }
  function warn(note, extra) { return Object.assign({ severity: 'warn', note: note }, extra || {}); }
  function src(sec) { return SRC + ' ' + sec; }
  function worst(fields) {
    if (fields.some(function (c) { return c && c.severity === 'error'; })) return 'error';
    if (fields.some(function (c) { return c && c.severity === 'warn'; })) return 'warn';
    return undefined;
  }
  function hexToBytesSafe(h) { try { return Codec.hexToBytes(h || ''); } catch (e) { return null; } }

  // Bitmap result without name/hex (the core adds those); the value lists set single bits and the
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
  // values map for a multi-bit field holding a plain number: { (n << shift): prefix + n }
  function numbers(mask, fmt) {
    let shift = 0;
    while (!((mask >> shift) & 1)) shift++;
    const o = {};
    for (let n = 0; n <= (mask >> shift); n++) o[n << shift] = fmt ? fmt(n) : String(n);
    return o;
  }

  // ---------------------------------------------------------------- bit layouts

  // Terminal Transaction Qualifiers as used by Kernel 6 (D.37, Table 4-25)
  const TTQ_SPEC = [
    [
      { mask: 0x80, text: 'Mag stripe mode supported' },
      { mask: 0x40, rfu: true },
      { mask: 0x20, text: 'EMV mode supported' },
      { mask: 0x10, text: 'EMV contact chip supported' },
      { mask: 0x08, text: 'Offline-only contactless reader' },
      { mask: 0x04, text: 'Online PIN supported' },
      { mask: 0x02, text: 'Signature supported' },
      { mask: 0x01, text: 'Offline Data Authentication for online authorisations supported' },
    ],
    [
      { mask: 0x80, text: 'Online cryptogram required' },
      { mask: 0x40, text: 'CVM required' },
      { mask: 0x20, text: '(Contact chip) Offline PIN supported' },
      { mask: 0x10, rfu: true },
      { mask: 0x08, text: 'Fast mode supported' },
      { mask: 0x04, text: 'Transit terminal: different profile selected' },
      { mask: 0x03, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Issuer Update Processing supported' },
      { mask: 0x40, text: 'Consumer Device CVM supported' },
      { mask: 0x20, text: 'Consumer Device CVM for transit MCC supported' },
      { mask: 0x1F, rfu: true },
    ],
    [{ mask: 0xFF, rfu: true }],
  ];

  // Card Processing Requirements (D.6, Table 4-19)
  const CPR_SPEC = [
    [
      { mask: 0x80, text: 'Online PIN required' },
      { mask: 0x40, text: 'Signature required' },
      { mask: 0x20, text: 'PID limit reached: loyalty transaction approved' },
      { mask: 0x10, text: 'Consumer Device CVM performed' },
      { mask: 0x0F, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Switch to other interface if unable to process online' },
      { mask: 0x40, text: 'Process online if CDA failed' },
      { mask: 0x20, text: 'Decline / switch to other interface if CDA failed' },
      { mask: 0x10, text: 'Issuer Update Processing supported' },
      { mask: 0x08, text: 'Process online if card expired' },
      { mask: 0x04, text: 'Decline if card expired' },
      { mask: 0x02, text: 'CVM fallback to signature allowed' },
      { mask: 0x01, text: 'CVM fallback to No CVM allowed' },
    ],
  ];

  const AC_TYPE = { 0x00: 'AAC', 0x01: 'TC', 0x02: 'ARQC', 0x03: 'RFU' };

  // Contactless Card Verification Results (D.9, Table 4-21)
  const CVR_SPEC = [
    [
      { mask: 0x80, text: 'Online PIN required' },
      { mask: 0x40, text: 'Signature required' },
      { mask: 0x30, text: 'Card decision', values: { 0x00: 'AAC', 0x10: 'TC', 0x20: 'ARQC', 0x30: 'RFU' } },
      { mask: 0x08, text: 'PID limit reached: transaction approved by reader' },
      { mask: 0x07, text: 'Script counter (scripts processed in a previous transaction)', values: numbers(0x07) },
    ],
    [
      { mask: 0x80, text: 'Online cryptogram required' },
      { mask: 0x40, text: 'Transaction type requires online processing with online PIN' },
      { mask: 0x20, text: 'Transaction type requires offline processing without CVM' },
      { mask: 0x10, text: 'Domestic transaction (Contactless-ACO)' },
      { mask: 0x08, text: 'International transaction' },
      { mask: 0x04, text: 'PIN Try Limit exceeded (dual interface only)' },
      { mask: 0x02, text: 'Confirmation code verification performed' },
      { mask: 0x01, text: 'Confirmation code verification performed and failed' },
    ],
    [
      { mask: 0x80, text: 'CVM required' },
      { mask: 0x40, text: 'CDCVM local validation performed' },
      { mask: 0x20, text: 'Consecutive CVM transaction limit 1 exceeded (CVM-Cons 1)' },
      { mask: 0x10, text: 'Consecutive CVM transaction limit 2 exceeded (CVM-Cons 2)' },
      { mask: 0x08, text: 'Cumulative CVM transaction amount limit 1 exceeded (CVM-Cum 1)' },
      { mask: 0x04, text: 'Cumulative CVM transaction amount limit 2 exceeded (CVM-Cum 2)' },
      { mask: 0x02, text: 'CVM single transaction amount limit 1 exceeded (CVM-STA 1)' },
      { mask: 0x01, text: 'CVM single transaction amount limit 2 exceeded (CVM-STA 2)' },
    ],
    [
      { mask: 0x80, text: 'CDA failed in the previous contactless transaction' },
      { mask: 0x40, text: 'Last contactless transaction not completed' },
      { mask: 0x20, text: "'Go online next transaction' set by the contact or contactless application" },
      { mask: 0x10, text: 'Issuer authentication failed in a previous transaction' },
      { mask: 0x08, text: 'Script failed in a previous transaction' },
      { mask: 0x04, text: 'Invalid PDOL check' },
      { mask: 0x02, text: 'PDOL forced online (during GPO)' },
      { mask: 0x01, text: 'PDOL forced decline (during GPO)' },
    ],
    [
      { mask: 0x80, text: 'Consecutive contactless transaction limit exceeded (CL-Cons)' },
      { mask: 0x40, text: 'Cumulative contactless transaction limit exceeded (CL-Cum)' },
      { mask: 0x20, text: 'Single contactless transaction amount limit exceeded (CL-STA)' },
      { mask: 0x10, text: 'Lower consecutive offline transaction limit exceeded (LCOL)' },
      { mask: 0x08, text: 'Upper consecutive offline transaction limit exceeded (UCOL)' },
      { mask: 0x04, text: 'Lower cumulative offline transaction amount limit exceeded (LCOA)' },
      { mask: 0x02, text: 'Upper cumulative offline transaction amount limit exceeded (UCOA)' },
      { mask: 0x01, text: 'Single transaction amount limit exceeded (STA)' },
    ],
    [
      { mask: 0xF0, text: 'PDOL-Decline / PDOL-Online check ID (valid with byte 4 b2 or b1)', values: numbers(0xF0) },
      { mask: 0x0F, text: 'Transaction profile ID', values: numbers(0x0F) },
    ],
    [
      { mask: 0x80, text: 'TTQ: contact chip supported' },
      { mask: 0x40, text: 'TTQ: offline-only reader' },
      { mask: 0x20, text: 'TTQ: online PIN supported' },
      { mask: 0x10, text: 'TTQ: signature supported' },
      { mask: 0x08, text: 'TTQ: Issuer Update Processing supported' },
      { mask: 0x04, rfu: true },
      { mask: 0x02, text: 'Data Storage failed limit exceeded' },
      { mask: 0x01, text: 'Data Storage Directory retrieved' },
    ],
    [{ mask: 0xFF, text: 'Program ID used for the transaction', values: numbers(0xFF, function (n) { return n ? hx(n) : '00 (none)'; }) }],
  ];

  // Cryptogram Information Data in Kernel 6 (D.7, Table 4-20)
  const CID_SPEC = [[
    { mask: 0xC0, text: 'Cryptogram type', values: { 0x00: 'AAC', 0x40: 'TC', 0x80: 'ARQC', 0xC0: 'RFU' } },
    { mask: 0x30, text: 'Payment system-specific cryptogram', values: { 0x00: '00', 0x10: 'RFU (01)', 0x20: 'RFU (10)', 0x30: 'RFU (11)' } },
    { mask: 0x08, text: 'Advice required' },
    { mask: 0x07, text: 'Reason / advice', values: { 0: 'No information given', 1: 'RFU (001)', 2: 'RFU (010)', 3: 'RFU (011)', 4: 'RFU (100)', 5: 'RFU (101)', 6: 'RFU (110)', 7: 'RFU (111)' } },
  ]];

  // Terminal Verification Results in Kernel 6 (D.38, Table 4-26); * = contact compatibility only
  const TVR_SPEC = [
    [
      { mask: 0x80, text: 'Offline data authentication was not performed' },
      { mask: 0x40, text: 'SDA failed (contact compatibility)' },
      { mask: 0x20, text: 'ICC data missing' },
      { mask: 0x10, text: 'Card appears on terminal exception file' },
      { mask: 0x08, text: 'DDA failed (contact compatibility)' },
      { mask: 0x04, text: 'CDA failed' },
      { mask: 0x02, text: 'SDA selected (contact compatibility)' },
      { mask: 0x01, rfu: true },
    ],
    [
      { mask: 0x80, text: 'ICC and terminal have different application versions' },
      { mask: 0x40, text: 'Expired application' },
      { mask: 0x20, text: 'Application not yet effective' },
      { mask: 0x10, text: 'Requested service not allowed for card product' },
      { mask: 0x08, text: 'New card' },
      { mask: 0x07, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Cardholder verification was not successful' },
      { mask: 0x40, text: 'Unrecognised CVM' },
      { mask: 0x20, text: 'PIN Try Limit exceeded' },
      { mask: 0x10, text: 'PIN entry required and PIN pad not present or not working (contact compatibility)' },
      { mask: 0x08, text: 'PIN entry required, PIN pad present, but PIN was not entered' },
      { mask: 0x04, text: 'Online PIN entered' },
      { mask: 0x03, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Transaction exceeds floor limit' },
      { mask: 0x40, text: 'Lower consecutive offline limit exceeded (contact compatibility)' },
      { mask: 0x20, text: 'Upper consecutive offline limit exceeded (contact compatibility)' },
      { mask: 0x10, text: 'Transaction selected randomly for online processing' },
      { mask: 0x08, text: 'Merchant forced transaction online (contact compatibility)' },
      { mask: 0x07, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Default TDOL used (contact compatibility)' },
      { mask: 0x40, text: 'Issuer authentication failed' },
      { mask: 0x20, text: 'Script processing failed before final GENERATE AC (contact compatibility)' },
      { mask: 0x10, text: 'Script processing failed after final GENERATE AC (contact compatibility)' },
      { mask: 0x0F, rfu: true },
    ],
  ];

  // Card Feature Descriptor byte 1 (D.4, Table 4-18)
  const CFD_B1 = [
    { mask: 0xE0, rfu: true },
    { mask: 0x18, text: 'Reserved for transit use', values: { 0x00: '00', 0x08: '01', 0x10: '10', 0x18: '11' } },
    { mask: 0x04, text: 'Contactless Tearing Recovery supported' },
    { mask: 0x02, text: 'Extended Logging supported' },
    { mask: 0x01, text: 'Data Storage supported' },
  ];

  // Data Storage Write Results (D.16, Table 4-23): terminal internal, 1 byte
  const DSWR_SPEC = [[
    { mask: 0x80, text: 'All Data Stores successfully processed' },
    { mask: 0x60, rfu: true },
    { mask: 0x1F, text: 'Data Stores successfully processed', values: numbers(0x1F) },
  ]];

  // DATA GPO P1 (Table 4-6) and RESUME GPO P1 (Table 4-8): Data Storage write commit control
  const COMMIT_BITS = [
    { mask: 0x08, text: 'Commit update if completed loyalty program transaction' },
    { mask: 0x04, text: 'Commit update if TC' },
    { mask: 0x02, text: 'Commit update if ARQC' },
    { mask: 0x01, text: 'Commit update if AAC' },
  ];
  const DATA_GPO_P1 = [[{ mask: 0xF0, rfu: true }].concat(COMMIT_BITS)];
  const RESUME_GPO_P1 = [[{ mask: 0x80, text: 'Resume a transaction started with DATA GPO (0: started with GPO)' }, { mask: 0x70, rfu: true }].concat(COMMIT_BITS)];

  const CONTAINER_TYPE = { 0: 'Unallocated', 1: 'Issuer Container', 2: 'Transient Container', 3: 'Operator Container' };

  // ---------------------------------------------------------------- decoders

  function bitsDec(spec, note) { return function (b) { return bm(b, spec, note ? { note: note } : undefined); }; }

  function decAmount(b) {
    const d = U.bcd(b);
    if (!/^\d+$/.test(d)) return err('Amount must be n12 (BCD digits)', { value: d });
    const n = String(parseInt(d, 10)).padStart(3, '0');
    return { value: n.slice(0, -2) + '.' + n.slice(-2), note: 'n12; shown with 2 decimals (the exponent is Transaction Currency Exponent 5F36)' };
  }

  function decCid(b) {
    const f = bm(b, CID_SPEC, { note: 'CID layout of Kernel 6 (Book C-6 D.7): b6-b5 are 00 and b3-b1 carry no information' });
    const rfu = (b[0] & 0xC0) === 0xC0 || (b[0] & 0x37) !== 0;
    f.value = { 0x00: 'AAC', 0x40: 'TC', 0x80: 'ARQC', 0xC0: 'RFU' }[b[0] & 0xC0] + (b[0] & 0x08 ? ', advice required' : '');
    if (rfu) { f.severity = 'warn'; f.note += '. RFU value.'; }
    return f;
  }

  function decCvr(b) {
    const f = bm(b, CVR_SPEC, { note: 'Contactless CVR (Book C-6 D.9); sent to the issuer inside the Issuer Application Data' });
    f.value = 'Card decision ' + AC_TYPE[(b[0] >> 4) & 3] + '; ' + f.value.split('; ').filter(function (t) { return !/^Card decision/.test(t); }).join('; ');
    return f;
  }

  function printable(b) {
    return U.isPrintable(b) ? U.ascii(b) : null;
  }

  function decCardFeatureVersion(b) {
    return b[0] === 0x02 ? { value: '02 (the only defined version)' } : warn('Only 02 is defined; other values are RFU (Book C-6 D.5)', { value: hx(b[0]) + ': RFU' });
  }

  function decCardFeatureDescriptor(b) {
    if (b.length < 4) return err('Card Feature Descriptor needs at least 4 bytes (feature flags, SFI, container count, Card ID) (Book C-6 D.4)');
    const b1 = U.bitmapField('Byte 1: supported features', sub(b, 0, 1), [CFD_B1]);
    const sfi = b[1] >> 3;
    const ds = !!(b[0] & 0x01);
    const sfiOk = (sfi === 0 && !ds) || (sfi >= 21 && sfi <= 30);
    const sfiF = U.field('Byte 2: Data Storage SFI', [b[1]], sfi ? 'SFI ' + sfi : '0 (no Data Storage)',
      (b[1] & 0x07) ? warn('b3-b1 are RFU') : sfiOk ? undefined : warn('The Data Storage SFI is in the range 21 to 30 (00000 when Data Storage is not supported)'));
    const cnt = U.field('Byte 3: Data Containers personalised', [b[2]], String(b[2]), ds || b[2] === 0 ? undefined : warn('Set to 00 when Data Storage is not supported'));
    const id = sub(b, 3);
    const idF = U.field('Card ID', id, id.length + ' bytes', id.length >= 11 && id.length <= 64 ? { note: 'Must equal the Card ID (DF3E) in a signed record' } : warn('Card ID is 11 to 64 bytes (Book C-6 D.3)'));
    const ch = [b1, sfiF, cnt, idF];
    const feats = [];
    if (b[0] & 0x01) feats.push('Data Storage (SFI ' + sfi + ', ' + b[2] + ' containers)');
    if (b[0] & 0x02) feats.push('Extended Logging');
    if (b[0] & 0x04) feats.push('Tearing Recovery');
    const out = { value: feats.length ? feats.join(', ') : 'no optional features', children: ch };
    const s = worst(ch);
    if (s) out.severity = 'warn';
    return out;
  }

  function decCardId(b) {
    return { value: b.length + ' bytes', note: 'Globally unique card identifier; must match the Card ID inside the Card Feature Descriptor (DF3B)' };
  }

  function decExtLog(b) {
    const t = printable(b);
    return { value: t != null ? '"' + t + '"' : b.length + ' bytes', note: 'Merchant data appended to the GPO data and stored in the card transaction log' };
  }

  function entryField(e, i, un) {
    const rec = e[4];
    const type = e[5];
    const recF = U.field('Record number', [rec], String(rec), rec >= 1 && rec <= 24 ? undefined : warn('Record number is 1 to 24'));
    const typeF = U.field('Type', [type], CONTAINER_TYPE[type & 3], type & 0xFC ? warn('b8-b3 are RFU') : undefined);
    const ic = sub(e, 8, 10);
    let icNote = 'High three nibbles from DSD_UN, low nibble from P1 of the updating command (F = PUT DATA)';
    if (un) {
      const expect = ((un[0] << 8) | un[1]) & 0xFFF0;
      const got = ((ic[0] << 8) | ic[1]);
      if ((got & 0xFFF0) === expect) icNote += '; matches this DSD_UN';
      else icNote += '; high nibbles differ from this DSD_UN (container updated under an earlier directory read)';
      const low = got & 0x0F;
      icNote += low === 0x0F ? '; updated with PUT DATA' : '; commit flags ' + low.toString(2).padStart(4, '0');
    }
    const ch = [
      U.field('Container ID', sub(e, 0, 4)),
      recF,
      typeF,
      U.field('Write Counter', sub(e, 6, 8), String(U.uint(sub(e, 6, 8)))),
      U.field('Integrity Code', ic, null, { note: icNote }),
    ];
    const f = U.field('Directory Entry ' + i, e, U.hex(sub(e, 0, 4)) + ', record ' + rec + ', ' + CONTAINER_TYPE[type & 3], { children: ch });
    const s = worst(ch);
    if (s) f.severity = s;
    return f;
  }

  function decDsd(b) {
    if (b.length < 8) return err('Data Storage Directory starts with an 8-byte DSD_UN (Book C-6 D.11)');
    const un = sub(b, 0, 8);
    const ch = [U.field('DSD_UN', un, null, { note: 'Card unpredictable number for this directory read (Book C-6 D.13)' })];
    const rest = b.length - 8;
    const n = Math.floor(rest / 10);
    for (let i = 0; i < n; i++) ch.push(entryField(sub(b, 8 + i * 10, 18 + i * 10), i + 1, un));
    const out = { value: n ? n + ' Data Container' + (n === 1 ? '' : 's') : 'no Data Containers allocated', children: ch, note: 'The Kernel hashes the whole directory (SHA-1, DSD_Hash) for Offline Data Authentication' };
    if (rest % 10) {
      ch.push(U.field('Trailing bytes', sub(b, 8 + n * 10), null, err('Length must be 8 + 10 x n')));
      out.severity = 'error';
    } else if (n > 24) Object.assign(out, warn('At most 24 Directory Entries'));
    else if (worst(ch)) out.severity = 'warn';
    return out;
  }

  // Data Store (DF3F, D.18 / Figure 4-4): header (6 or 38 bytes) + operator data
  function decDataStore(b) {
    if (b.length < 6) return err('Data Store needs a 6-byte header: Container ID (4), record 00, type (Book C-6 D.18)');
    const type = b[5];
    const ch = [
      U.field('Container ID', sub(b, 0, 4)),
      U.field('Record', [b[4]], hx(b[4]), b[4] === 0 ? undefined : warn('Must be 00')),
      U.field('Type', [type], hx(type) + ': ' + (has(CONTAINER_TYPE, type) ? CONTAINER_TYPE[type] : 'RFU'), type === 2 || type === 3 ? undefined : warn('Must be 02 (Transient Container) or 03 (Operator Container)')),
    ];
    let p = 6;
    if (type === 3) {
      if (b.length < 38) {
        ch.push(U.field('Operator Container header', sub(b, 6), null, err('Operator Container updates carry a 16-byte Update Code Hash and a 16-byte Update Code Mask')));
        return { value: 'Operator Container update (truncated header)', children: ch, severity: 'error' };
      }
      ch.push(U.field('Update Code Hash', sub(b, 6, 22), null, { note: 'Proves knowledge of the container Update Code (Book C-6 Annex E.1)' }));
      ch.push(U.field('Update Code Mask', sub(b, 22, 38), null, { note: 'The card XORs it into the Update Code after the update (all zero: unchanged)' }));
      p = 38;
    }
    const data = sub(b, p);
    const t = printable(data);
    ch.push(U.field('Operator Data', data, data.length ? (t != null ? '"' + t + '"' : data.length + ' bytes') : 'empty', data.length <= 160 ? { note: 'New content of the Data Container' } : warn('Operator Data is at most 160 bytes')));
    const out = { value: (type === 3 ? 'Operator' : type === 2 ? 'Transient' : 'RFU type') + ' Container ' + U.hex(sub(b, 0, 4)) + ', ' + data.length + (data.length === 1 ? ' byte' : ' bytes') + ' of data', children: ch };
    const s = worst(ch);
    if (s) out.severity = 'warn';
    return out;
  }

  function decPid(b) {
    const hi = b[0] >> 4;
    const lo = b[0] & 0x0F;
    const HOW = {
      6: 'count each non-refund transaction with an amount at or above the PID minimum amount',
      7: 'accumulate the amount of each non-zero, non-refund transaction',
      5: 'both counting (6) and accumulating (7)',
    };
    if (!has(HOW, hi) || lo < 0x0A) return warn('Program Identifier must be 5x, 6x or 7x with x = A to F (Book C-6 D.29)', { value: hx(b[0]) });
    return { value: hx(b[0]) + ': loyalty program, ' + HOW[hi] };
  }

  function decDsWriteResults(b) {
    return bm(b, DSWR_SPEC, { note: 'Kernel 6 internal; count of Data Stores from BF10 written to the card (Book C-6 D.16)' });
  }

  function decTtq(b) { return bm(b, TTQ_SPEC, { note: 'TTQ layout of Kernel 6 (Book C-6 D.37)' }); }
  function decTvr(b) { return bm(b, TVR_SPEC, { note: 'TVR as used by Kernel 6 (Book C-6 D.38); bits marked contact compatibility are 0 or ignored by the issuer; byte 5 b4-b1 are reserved for the EMV Contactless Specifications' }); }
  function decHexOnly(note) { return function (b) { return { value: b.length + ' bytes', note: note }; }; }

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

  // Tag definition: name, format, Book C-6 section, length rule, decoder.
  function T(name, format, sec, len, decode, extra) {
    const d = { name: name, format: format, source: src(sec), length: len };
    const fn = decode || null;
    if (fn || len != null) {
      d.decode = function (b, ctx) {
        if (!lenOk(len, b.length)) {
          if (!b.length) return { severity: 'warn', note: 'Empty; expected ' + lenText(len) + ' bytes (' + src(sec) + ')' };
          let r = null;
          try { r = fn ? fn(b, ctx) : null; } catch (e) { r = null; }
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
  const TPL = { constructed: true };

  // Tags unique to Kernel 6 across EMV Books 1-4, A, B and C-2 to C-8.
  const TAGS = {
    'DF3A': T('Card Feature Version Number', 'b', 'D.5', 1, decCardFeatureVersion),
    'DF3B': T('Card Feature Descriptor', 'b', 'D.4', { min: 4, max: 67 }, decCardFeatureDescriptor),
    'DF3C': T('Extended Logging Data', 'b', 'D.20', { max: 32 }, decExtLog),
    'DF3D': T('Data Storage Directory', 'b', 'D.11', null, decDsd),
    'DF3E': T('Card ID', 'b', 'D.3', { min: 11, max: 64 }, decCardId),
    'DF3F': T('Data Store', 'b', 'D.18', { min: 6, max: 198 }, decDataStore),
    'BF10': T('Data Storage Update Template', 'b', 'D.17', null, null, TPL),
    'BF11': T('Write Data Storage Template', 'b', 'D.41', null, null, TPL),
    'D1': T('Offline Balance', 'n', 'D.25', 6, decAmount),
    'DF70': T('Program Identifier (PID)', 'b', 'D.29', 1, decPid),
    'DF71': T('Value Added Tax 1 (Kernel 6 terminal configuration)', 'b', 'Annex C', null, decHexOnly('Optional terminal configuration item; its coding is not given in Book C-6')),
  };

  // Same tag, Kernel 6 meaning (used when the kernel in effect is 6).
  const KERNEL_TAGS = {
    '9F66': T('Terminal Transaction Qualifiers (TTQ)', 'b', 'D.37', 4, decTtq),
    '9F71': T('Card Processing Requirements (CPR)', 'b', 'D.6', 2, bitsDec(CPR_SPEC, 'Byte 1: transient (this transaction); byte 2: permanent card settings (Book C-6 D.6)')),
    '9F53': T('Contactless Card Verification Results (CL CVR)', 'b', 'D.9', 8, decCvr),
    '9F27': T('Cryptogram Information Data', 'b', 'D.7', 1, decCid),
    '95': T('Terminal Verification Results', 'b', 'D.38', 5, decTvr),
    '9F6E': T('Form Factor Identifier (FFI)', 'b', 'D.24', 8, decHexOnly('Form factor of the payment device; value defined by Discover (proprietary)')),
    'DF62': T('Application Selection Flag (ASF)', 'b', 'D.1', 2, decHexOnly('Regional data in the FCI Issuer Discretionary Data for special selection processing')),
    'DF72': T('Value Added Tax 2 (Kernel 6 terminal configuration)', 'b', 'Annex C', null, decHexOnly('Optional terminal configuration item; its coding is not given in Book C-6')),
  };

  // ---------------------------------------------------------------- trace helpers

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
  function findNode(nodes, tag) {
    let r = null;
    walk(nodes, function (n) { if (n.tag === tag) { r = n; return false; } return true; });
    return r;
  }
  function respData(r) {
    if (!r || r.length < 2) return null;
    return r.subarray(0, r.length - 2);
  }
  function isSelect(c) { return c && c.ins === 0xA4 && c.p1 === 0x04; }
  // History entries since (and including) the last SELECT by name, oldest first.
  function sinceSelect(history) {
    const h = Array.isArray(history) ? history : [];
    let i = h.length - 1;
    for (; i >= 0; i--) if (h[i] && typeof h[i] === 'object' && isSelect(h[i])) break;
    return h.slice(Math.max(i, 0)).filter(function (x) { return x && typeof x === 'object'; });
  }
  // Latest value (bytes) of `tag` in the responses of the selected application.
  function fromHistory(history, tag) {
    const h = sinceSelect(history);
    for (let i = h.length - 1; i >= 0; i--) {
      const n = findNode(tlvNodes(respData(h[i].response)), tag);
      if (n) return hexToBytesSafe(n.value);
    }
    return null;
  }

  const C6_ONLY = { 'DF3A': 1, 'DF3B': 1, 'DF3D': 1, 'DF3E': 1, 'DF3F': 1, 'BF10': 1, 'BF11': 1 };
  function hasC6Tags(nodes) {
    let found = false;
    walk(nodes, function (n) { if (C6_ONLY[n.tag]) { found = true; return false; } return true; });
    return found;
  }
  function c6Command(c) { return c && (c.cla & 0x80) && (c.ins === 0xD0 || c.ins === 0xD1); }

  // detectKernel({ history, command, data }) -> '6' | null (Kernel 6 only evidence)
  function detectKernel(info) {
    const i = info || {};
    if (i.command && c6Command(i.command)) return KERNEL;
    if (i.command && isSelect(i.command)) return i.data && hasC6Tags(tlvNodes(i.data)) ? KERNEL : null;
    for (const h of sinceSelect(i.history)) {
      if (c6Command(h)) return KERNEL;
      if (hasC6Tags(tlvNodes(respData(h.response)))) return KERNEL;
    }
    if (i.data && hasC6Tags(tlvNodes(i.data))) return KERNEL;
    return null;
  }

  // ---------------------------------------------------------------- commands (Book C-6 chapter 4)

  function isK6(ctx) { return !!(ctx && ctx.kernel === KERNEL); }
  function otherKernel(ctx) { return !!(ctx && ctx.kernel && ctx.kernel !== KERNEL); }
  function onlyK6(score) { return function (cmd, ctx) { return isK6(ctx) ? score : false; }; }

  function zeroP(cmd, which) {
    const v = cmd[which];
    const name = which === 'p1' ? 'P1' : 'P2';
    return U.field(name, [v], v === 0 ? '00' : null, v === 0 ? undefined : warn('Kernel 6 requires ' + name + ' = 00'));
  }
  function leCheck(cmd, out) {
    if (cmd.le !== 256 && cmd.le !== null) out.push(U.field('Le check', null, 'Le = ' + cmd.le, warn('Kernel 6 sends Le = 00')));
  }
  function describe(ctx, bytes) { return ctx && ctx.describeTlv ? ctx.describeTlv(bytes) : []; }
  function element(ctx, tag, v) {
    if (ctx && ctx.describeElement) return ctx.describeElement(tag, v);
    const d = has(TAGS, tag) ? TAGS[tag] : KERNEL_TAGS[tag];
    return Object.assign(U.field(d ? d.name : tag, v, null, { tag: tag }), d && d.decode ? d.decode(v, ctx) : {});
  }

  // Command data of GPO / DATA GPO / RESUME GPO: 83 (PDOL values) [DF3C extended logging | BF10 updates]
  function gpoData(cmd, ctx, allowed) {
    const d = cmd.data || new Uint8Array(0);
    let nodes = null;
    try { nodes = Codec.decodeTlv(d); } catch (e) { nodes = null; }
    if (!nodes || !nodes.length || nodes[0].tag !== '83') return [U.field('Data', d, null, err('Command data must start with Command Template 83 (PDOL values)'))];
    const ch = [];
    const v = hexToBytesSafe(nodes[0].value) || new Uint8Array(0);
    const pdol = fromHistory(ctx && ctx.history, '9F38');
    let kids;
    if (pdol && v.length && typeof EH.splitDolData === 'function') {
      try { kids = EH.splitDolData(pdol, v, ctx); } catch (e) { kids = undefined; }
    }
    ch.push(U.field('Command Template', v, v.length ? v.length + ' bytes of PDOL values' : 'empty (no PDOL)', {
      tag: '83', children: kids, note: 'Values of the PDOL data objects without tags and lengths' + (kids ? '; split with the PDOL from the SELECT response' : ''),
    }));
    for (let k = 1; k < nodes.length; k++) {
      const n = nodes[k];
      const nv = hexToBytesSafe(n.value) || new Uint8Array(0);
      const f = n.constructed ? U.field(has(TAGS, n.tag) ? TAGS[n.tag].name : n.tag, nv, null, { tag: n.tag, children: describe(ctx, nv) }) : element(ctx, n.tag, nv);
      if (allowed.indexOf(n.tag) === -1) {
        f.severity = 'warn';
        f.note = (f.note ? f.note + '. ' : '') + 'Not expected here (allowed after 83: ' + (allowed.join(', ') || 'nothing') + ')';
      }
      ch.push(f);
    }
    if (d.length > 255) ch.push(U.field('Length check', null, d.length + ' bytes', warn('83 and BF10 together must not exceed 255 bytes')));
    return [U.field('Data', d, null, { children: ch })];
  }

  // GPO response check (Table 4-4): template 77, mandatory data objects.
  function gpoResponse(data, ctx, what) {
    if (!data || !data.length) return null;
    const out = describe(ctx, data);
    if (data[0] !== 0x77) {
      out.push(U.field('Template check', null, 'Not template 77', warn(what + ': Kernel 6 expects Response Message Template Format 2 (77) (Book C-6 4.3.2)')));
      return out;
    }
    const nodes = tlvNodes(data);
    const present = {};
    walk(nodes, function (n) { present[n.tag] = true; return true; });
    const miss = ['82', '9F36', '9F10', '9F27', '9F71'].filter(function (t) { return !present[t]; });
    if (!present['9F26'] && !present['94']) miss.push('9F26 (or 94 for an offline CDA response)');
    if (miss.length) out.push(U.field('Mandatory data check', null, 'Missing: ' + miss.join(', '), warn(what + ': the Kernel ends the transaction when mandatory data is missing (Book C-6 Table 4-4)')));
    if (present['94'] && (present['57'] || present['9F07'] || present['5F28'] || present['5F25'] || present['9F08'])) {
      out.push(U.field('Conditional data check', null, 'AFL with Track 2 / AUC / country / dates / version', warn('With an AFL these data objects come from the records, not the GPO response (Book C-6 Table 4-4)')));
    }
    return out;
  }

  const GPO_SW = {
    '6984': 'Card asks to use another interface (Try Another Interface)',
    '6986': 'Consumer device: passcode not entered and verified (restart the transaction)',
    '6987': 'Consumer device: biometric verification not performed (restart the transaction)',
  };

  function macSplit(d, name) {
    if (!d || d.length <= 8) return [U.field('Data', d, null, err('Expected ' + name + ' followed by an 8-byte MAC'))];
    return [U.field(name, sub(d, 0, d.length - 8), (d.length - 8) + ' bytes'), U.field('MAC', sub(d, d.length - 8), null, { note: 'Secure messaging MAC (8 bytes)' })];
  }
  function claCheck(cmd, cla, out) {
    if (cmd.cla !== cla) out.push(U.field('CLA check', [cmd.cla], null, warn('Kernel 6 sends this command with CLA ' + hx(cla))));
  }

  function dsSfi(ctx) {
    const cfd = fromHistory(ctx && ctx.history, 'DF3B');
    if (cfd && cfd.length >= 2 && (cfd[0] & 0x01)) return cfd[1] >> 3;
    return null;
  }
  function isDsRecord(cmd, ctx) {
    const sfi = cmd.p2 >> 3;
    const ds = dsSfi(ctx);
    return ds != null ? sfi === ds : sfi >= 21 && sfi <= 30;
  }

  const PUT_VARIANTS = { 'DF4A': 'PUT DATA – PSE Data', 'DF50': 'PUT DATA – Inter-Application', 'DF51': 'PUT DATA – Inter-Application', 'DF52': 'PUT DATA – Profile Data', 'DF53': 'PUT DATA – Profile Data', 'DF54': 'PUT DATA – Profile Data', 'DF55': 'PUT DATA – Profile Data' };

  const COMMANDS = [
    {
      ins: 0xA8, cla: 'proprietary', name: 'GET PROCESSING OPTIONS', source: src('4.3'), match: onlyK6(3),
      decode: function (cmd, ctx) {
        const f = [zeroP(cmd, 'p1'), zeroP(cmd, 'p2')].concat(gpoData(cmd, ctx, ['DF3C']));
        leCheck(cmd, f);
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) { return gpoResponse(data, ctx, 'GET PROCESSING OPTIONS response'); },
      statusWords: GPO_SW,
    },
    {
      ins: 0xD0, cla: 'proprietary', name: 'DATA GET PROCESSING OPTIONS', source: src('4.4'),
      match: function (cmd, ctx) { return isK6(ctx) ? 3 : otherKernel(ctx) ? false : 2; },
      decode: function (cmd, ctx) {
        const p1 = U.bitmapField('P1', [cmd.p1], DATA_GPO_P1, { note: 'Data Storage write commit control (Book C-6 Table 4-6)' });
        const f = [p1, zeroP(cmd, 'p2')].concat(gpoData(cmd, ctx, ['BF10']));
        leCheck(cmd, f);
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) { return gpoResponse(data, ctx, 'DATA GPO response'); },
      statusWords: GPO_SW,
    },
    {
      ins: 0xD1, cla: 'proprietary', name: 'RESUME GET PROCESSING OPTIONS', source: src('4.5'),
      match: function (cmd, ctx) { return isK6(ctx) ? 3 : otherKernel(ctx) ? false : 2; },
      decode: function (cmd, ctx) {
        const p1 = U.bitmapField('P1', [cmd.p1], RESUME_GPO_P1, { note: 'Book C-6 Table 4-8' });
        if (!(cmd.p1 & 0x80) && cmd.p1) { p1.severity = 'warn'; p1.note += '. Resuming a GPO uses P1 = 00.'; }
        const f = [p1, zeroP(cmd, 'p2')].concat(gpoData(cmd, ctx, cmd.p1 & 0x80 ? ['BF10'] : ['DF3C']));
        leCheck(cmd, f);
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) {
        const out = gpoResponse(data, ctx, 'RESUME GPO response');
        if (out) out.push(U.field('Note', null, null, { note: 'If the data matches the last transaction the card repeats its last GPO response; otherwise it processes a new transaction (Book C-6 4.5)' }));
        return out;
      },
      statusWords: GPO_SW,
    },
    {
      ins: 0xB2, cla: 'any', name: 'READ RECORD (Data Container)', source: src('4.6'),
      match: function (cmd, ctx) { return isK6(ctx) && (cmd.p2 & 7) === 4 && isDsRecord(cmd, ctx) ? 4 : false; },
      decode: function (cmd) {
        const sfi = cmd.p2 >> 3;
        const f = [U.field('P1', [cmd.p1], 'Record number ' + cmd.p1 + ' (Data Container)', cmd.p1 >= 1 && cmd.p1 <= 24 ? undefined : warn('Data Container records are 1 to 24')),
          U.field('P2', [cmd.p2], 'SFI ' + sfi + ' (Data Storage), P1 is a record number')];
        leCheck(cmd, f);
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) {
        if (!data || !data.length) return null;
        if (data[0] === 0x70) return describe(ctx, data);
        if (data.length < 2) return [U.field('Data Container record', data, null, err('Expected record number, length and content (SIMPLE-TLV, Book C-6 Table 4-9)'))];
        const len = data[1];
        const content = sub(data, 2, 2 + len);
        const t = printable(content);
        const ch = [
          U.field('Tag (record number)', [data[0]], String(data[0]), cmd && cmd.p1 !== data[0] ? warn('Differs from the record number in P1 (' + cmd.p1 + ')') : undefined),
          U.field('Length', [len], String(len), len <= 160 ? undefined : warn('Data Container content is at most 160 bytes')),
          U.field('Data Container content', content, content.length ? (t != null ? '"' + t + '"' : content.length + ' bytes') : 'empty'),
        ];
        if (data.length !== 2 + len) ch.push(U.field('Length check', data.length > 2 + len ? sub(data, 2 + len) : null, null, err('Record length does not match the data')));
        const f = U.field('Data Container record', data, 'record ' + data[0] + ', ' + content.length + ' bytes', { children: ch, note: 'SIMPLE-TLV (Book C-6 Table 4-9)' });
        const s = worst(ch);
        if (s) f.severity = s;
        return [f];
      },
      statusWords: { '6A83': 'Record not found (Data Container not allocated)' },
    },
    {
      ins: 0xCA, cla: 'proprietary', name: 'GET DATA', source: src('4.7'),
      match: function (cmd, ctx) {
        if (otherKernel(ctx)) return false;
        const tag = (cmd.p1 ? hx(cmd.p1) : '') + hx(cmd.p2);
        if (tag === 'DF3D') return isK6(ctx) ? 4 : 2;
        if (tag === 'D1') return isK6(ctx) ? 4 : 1;
        return false;
      },
      decode: function (cmd) {
        const tag = (cmd.p1 ? hx(cmd.p1) : '') + hx(cmd.p2);
        const f = [U.field('P1-P2 (tag)', hx(cmd.p1) + hx(cmd.p2), tag + ' ' + TAGS[tag].name, { tag: tag, note: tag === 'DF3D' ? 'Read Data Storage: the card builds the directory with a fresh DSD_UN (Book C-6 3.2)' : 'Remaining offline spending (UCOA - COA), if the card allows it (Book C-6 D.25)' })];
        leCheck(cmd, f);
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) { return data && data.length ? describe(ctx, data) : null; },
      statusWords: { '6A88': 'Referenced data not found' },
    },
    {
      ins: 0xDA, cla: 'proprietary', name: 'PUT DATA', source: src('4.8'),
      match: function (cmd, ctx) {
        if (otherKernel(ctx)) return false;
        const p = hx(cmd.p1) + hx(cmd.p2);
        if (isK6(ctx)) return 3;
        return p === 'DF3F' && cmd.cla === 0x80 ? 2 : 0;
      },
      decode: function (cmd, ctx) {
        const p = hx(cmd.p1) + hx(cmd.p2);
        const tag = (cmd.p1 ? hx(cmd.p1) : '') + hx(cmd.p2);
        const d = cmd.data || new Uint8Array(0);
        const f = [];
        if (p === 'DF3F') {
          f.push(U.field('P1-P2 (tag)', p, 'DF3F Data Store', { tag: 'DF3F', note: 'Write Data Storage: update a Transient or Operator Container (Book C-6 3.13)' }));
          // The data is the Data Store value; accept it also wrapped in its own DF3F tag and length.
          let v = d;
          if (d.length > 3 && d[0] === 0xDF && d[1] === 0x3F) {
            const nodes = tlvNodes(d);
            if (nodes.length === 1 && nodes[0].tag === 'DF3F') v = hexToBytesSafe(nodes[0].value) || d;
          }
          f.push(Object.assign(U.field('Data Store', v, null, { tag: 'DF3F', note: v === d ? undefined : 'Sent as a DF3F data object' }), decDataStore(v)));
          claCheck(cmd, 0x80, f);
          return f;
        }
        const variant = has(PUT_VARIANTS, p) ? PUT_VARIANTS[p] : null;
        let name = tag;
        try { const def = ctx && ctx.lookupTag ? ctx.lookupTag(tag) : null; if (def) name = tag + ' ' + def.name; } catch (e) { /* ignore */ }
        f.push(U.field('P1-P2 (tag)', p, variant ? name + ' (' + variant + ')' : name, { tag: tag }));
        if (cmd.cla === 0x80) f.push(U.field('CLA check', [cmd.cla], null, warn('With CLA 80 Kernel 6 only writes the Data Store (P1-P2 = DF3F); other objects need CLA 84 and a MAC')));
        f.push.apply(f, macSplit(d, variant && variant !== 'PUT DATA – PSE Data' ? 'Control information and new data' : 'New value'));
        return f;
      },
      statusWords: { '6985': 'Conditions of use not satisfied (e.g. Update Code Hash mismatch)', '6A84': 'Not enough memory' },
    },
    {
      ins: 0xDC, cla: 'proprietary', name: 'UPDATE RECORD', source: src('4.9'), match: onlyK6(3),
      decode: function (cmd) {
        const sfi = cmd.p2 >> 3;
        const f = [U.field('P1', [cmd.p1], 'Record number ' + cmd.p1),
          U.field('P2', [cmd.p2], 'SFI ' + sfi + ((cmd.p2 & 7) === 4 ? ', P1 is a record number' : ''), (cmd.p2 & 7) === 4 ? undefined : warn('Kernel 6 uses P2 = SFI << 3 | 4 (Book C-6 Table 4-12)'))];
        f.push.apply(f, macSplit(cmd.data, 'New record data'));
        claCheck(cmd, 0x84, f);
        return f;
      },
    },
    {
      ins: 0x1E, cla: 'proprietary', name: 'APPLICATION BLOCK', source: src('4.10'), match: onlyK6(3),
      decode: function (cmd) {
        const d = cmd.data || new Uint8Array(0);
        const f = [zeroP(cmd, 'p1'), zeroP(cmd, 'p2')];
        if (d.length === 8) f.push(U.field('MAC', d, null, { note: 'Blocks the selected application' }));
        else f.push.apply(f, macSplit(d, 'Target AID data (inter-application block)'));
        claCheck(cmd, 0x84, f);
        return f;
      },
    },
    {
      ins: 0x18, cla: 'proprietary', name: 'APPLICATION UNBLOCK', source: src('4.11'), match: onlyK6(3),
      decode: function (cmd) {
        const d = cmd.data || new Uint8Array(0);
        const f = [zeroP(cmd, 'p1'), zeroP(cmd, 'p2')];
        if (d.length === 8) f.push(U.field('MAC', d, null, { note: 'Unblocks the selected application' }));
        else f.push.apply(f, macSplit(d, 'Target AID data (inter-application unblock)'));
        claCheck(cmd, 0x84, f);
        return f;
      },
    },
  ];

  // ---------------------------------------------------------------- stand-alone decoders

  const DECODERS = {
    'c6-data': {
      name: 'EMV Kernel 6 (C-6) data',
      decode: function (bytes, ctx) {
        const kids = ctx && ctx.describeTlv ? ctx.describeTlv(bytes, undefined, { kernel: KERNEL }) : [];
        const f = U.field('EMV Kernel 6 (C-6) data', bytes, null, { children: kids, note: 'BER-TLV decoded with the Kernel 6 meanings (Book C-6 Annex D)' });
        if (kids.some(function (c) { return c.severity === 'error'; })) f.severity = 'warn';
        return f;
      },
    },
    'c6-ds-write-results': {
      name: 'EMV Kernel 6 Data Storage Write Results',
      decode: function (bytes) {
        const f = U.field('Data Storage Write Results', bytes, null, { note: src('D.16') });
        if (bytes.length !== 1) return Object.assign(f, err('Data Storage Write Results is 1 byte'));
        return Object.assign(f, decDsWriteResults(bytes));
      },
    },
  };

  return {
    id: 'emvc6',
    name: SRC,
    tags: TAGS,
    kernelTags: { '6': KERNEL_TAGS },
    detectKernel: detectKernel,
    commands: COMMANDS,
    statusWords: {},
    decoders: DECODERS,
    helpers: { TTQ_SPEC: TTQ_SPEC, CPR_SPEC: CPR_SPEC, CVR_SPEC: CVR_SPEC, TVR_SPEC: TVR_SPEC, decDataStore: decDataStore, decDsd: decDsd },
  };
});
