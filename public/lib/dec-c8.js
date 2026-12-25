/*
 * EMV Contactless Kernel 8 (EMV Contactless Book C-8 v1.2) domain module for the APDU / card data decoder.
 *
 * - tags:        data objects that only Kernel 8 defines (9F81xx, 9F82xx, BF81xx, 9F2B, 9F2C, 9E, DA).
 * - kernelTags:  tags that already have a meaning elsewhere but are coded differently in Kernel 8
 *                (AIP 82, TVR 95, Terminal Capabilities 9F33, Terminal Risk Management Data 9F1D, IAD 9F10).
 *                The core uses them when the kernel in effect is 8, and otherwise adds an
 *                "In Kernel 8: ..." note to the generic meaning.
 * - detectKernel: finds the kernel from a trace (PPSE Kernel Identifier 9F2A for the selected AID,
 *                Kernel 8 only data objects in responses, READ DATA / WRITE DATA commands) or a TLV string.
 * - commands:    the Kernel 8 C-APDUs (Book C-8 chapter 5); match() keeps them from taking over the same
 *                INS of other kernels unless the context says Kernel 8.
 * Section references ("A.1.14") are to Book C-8. See docs/DECODER-CONTRACT.md for the module interface.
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

  const SRC = 'EMV Contactless Book C-8';
  const KERNEL = '8';
  const EH = (Emv && Emv.helpers) || {};

  function has(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
  function hx(b) { return U.hexByte(b); }
  function sub(b, a, e) { return b.subarray(a, e); }
  function err(note, extra) { return Object.assign({ severity: 'error', note: note }, extra || {}); }
  function warn(note, extra) { return Object.assign({ severity: 'warn', note: note }, extra || {}); }
  function src(sec) { return SRC + ' ' + sec; }

  // Bitmap result without name/hex (the core adds those). The value lists the set single bits and
  // the meaning of every multi-bit field, so an all-enumeration byte (e.g. Outcome Parameter Set) reads well.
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

  // ---------------------------------------------------------------- enumerations

  // Message Identifier (A.1.92, Table A.20b)
  const MESSAGES = {
    0x03: 'APPROVED', 0x07: 'DECLINED', 0x17: 'CARD READ OK', 0x18: 'TRY ANOTHER INTERFACE', 0x1A: 'APPROVED – SIGN',
    0x1B: 'AUTHORISING – PLEASE WAIT', 0x1C: 'ERROR – OTHER CARD', 0x1D: 'INSERT CARD', 0x1E: 'CLEAR DISPLAY',
    0x20: 'SEE PHONE', 0x21: 'TRY AGAIN', 0xFF: 'N/A',
  };
  function msgText(b) { return hx(b) + ': ' + (has(MESSAGES, b) ? MESSAGES[b] : 'RFU'); }
  function msgField(name, b, extra) {
    return U.field(name, [b], msgText(b), has(MESSAGES, b) ? extra : Object.assign({ severity: 'warn', note: 'RFU Message Identifier (A.1.92)' }, extra || {}));
  }

  // Cardholder Verification Decision (A.1.25)
  const CVD = { 0x00: 'NO CVM', 0x01: 'SIGNATURE', 0x02: 'ONLINE PIN', 0x03: 'CDCVM', 0x0F: 'N/A', 0xFF: 'CV FAILED' };

  // Error Indication L1 / L2 / L3 (A.1.55, Tables A.14-A.16)
  const L1 = { 0x00: 'OK', 0x01: 'TIMEOUT ERROR', 0x02: 'TRANSMISSION ERROR', 0x03: 'PROTOCOL ERROR' };
  const L2 = {
    0x00: 'OK', 0x01: 'CARD DATA MISSING', 0x03: 'STATUS BYTES', 0x04: 'PARSING ERROR', 0x06: 'CARD DATA ERROR',
    0x0F: 'TERMINAL DATA ERROR', 0x10: 'DECRYPTION FAILED', 0x12: 'IAD MAC FAILED', 0x13: 'EDA MAC FAILED',
  };
  const L3 = { 0x00: 'OK', 0x01: 'TIMEOUT', 0x03: 'TRANSACTION DATA MISSING' };

  // User Interface Request Data status (A.1.143, Table A.34)
  const UI_STATUS = {
    0x00: 'NOT READY', 0x01: 'IDLE', 0x02: 'READY TO READ', 0x03: 'PROCESSING', 0x04: 'CARD READ SUCCESSFULLY',
    0x05: 'PROCESSING ERROR', 0xFF: 'N/A',
  };

  // ---------------------------------------------------------------- bit layouts

  // Terminal Verification Results in Kernel 8 (A.1.131); also Card TVR, TAC Denial / Online, Kernel Reserved TVR Mask
  const TVR_SPEC = [
    [
      { mask: 0x80, text: 'Local authentication was not performed' },
      { mask: 0x78, rfu: true },
      { mask: 0x04, text: 'Local authentication failed' },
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
      { mask: 0x78, rfu: true },
      { mask: 0x04, text: 'Online CVM captured' },
      { mask: 0x03, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Transaction exceeds floor limit' },
      { mask: 0x7F, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Kernel 8 processing and TVR format' },
      { mask: 0x40, text: 'AID mismatch between card and terminal' },
      { mask: 0x30, rfu: true },
      { mask: 0x08, text: 'Relay resistance threshold exceeded' },
      { mask: 0x04, text: 'Relay resistance time limits exceeded' },
      { mask: 0x03, text: 'Relay resistance performed', values: { 0x00: 'Relay resistance protocol not supported (not used by this version)', 0x01: 'RRP NOT PERFORMED', 0x02: 'RRP PERFORMED', 0x03: 'RFU' } },
    ],
  ];

  // Application Interchange Profile in Kernel 8 (A.1.14)
  const AIP_SPEC = [
    [
      { mask: 0xFE, rfu: true },
      { mask: 0x01, text: 'Local authentication supported' },
    ],
    [
      { mask: 0xF0, rfu: true },
      { mask: 0x08, text: 'Offline capable' },
      { mask: 0x06, text: 'Copy IAD MAC in IAD', values: { 0x00: 'Do not copy IAD MAC in IAD', 0x02: 'Copy using Default IAD MAC Offset', 0x04: 'Copy using IAD MAC Offset', 0x06: 'RFU' } },
      { mask: 0x01, text: 'Relay resistance protocol is supported' },
    ],
  ];

  // Card Data Input Capability (A.1.27) = Terminal Capabilities byte 1 (A.1.123)
  const CDIC_BYTE = [
    { mask: 0x80, text: 'Manual key entry' },
    { mask: 0x40, text: 'Magnetic stripe' },
    { mask: 0x20, text: 'IC with contacts' },
    { mask: 0x1F, rfu: true },
  ];
  // CVM Capability - CVM Required / No CVM Required (A.1.37 / A.1.38) = Terminal Capabilities byte 2
  const CVMCAP_BYTE = [
    { mask: 0x80, rfu: true },
    { mask: 0x40, text: 'Enciphered PIN for online verification' },
    { mask: 0x20, text: 'Signature' },
    { mask: 0x10, rfu: true },
    { mask: 0x08, text: 'No CVM required' },
    { mask: 0x04, text: 'CDCVM' },
    { mask: 0x03, rfu: true },
  ];
  // Security Capability (A.1.115) = Terminal Capabilities byte 3
  const SECCAP_BYTE = [
    { mask: 0xC0, rfu: true },
    { mask: 0x20, text: 'Card capture' },
    { mask: 0x10, text: 'Local authentication' },
    { mask: 0x0F, rfu: true },
  ];

  // Card Capabilities Information (A.1.26)
  const CCI_SPEC = [
    [
      { mask: 0x80, rfu: true },
      { mask: 0x40, text: 'Magnetic stripe' },
      { mask: 0x20, text: 'Contact interface' },
      { mask: 0x10, text: 'Contactless interface' },
      { mask: 0x0F, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Offline plaintext PIN' },
      { mask: 0x40, text: 'Enciphered PIN for online verification' },
      { mask: 0x20, text: 'Signature' },
      { mask: 0x10, text: 'Offline enciphered PIN' },
      { mask: 0x08, text: 'NO CVM' },
      { mask: 0x04, text: 'CDCVM' },
      { mask: 0x03, rfu: true },
    ],
  ];

  // Kernel Configuration (A.1.77)
  const KCONF_SPEC = [
    [
      { mask: 0xC0, rfu: true },
      { mask: 0x20, text: 'RSA certificates enabled' },
      { mask: 0x10, text: 'Relay resistance protocol enabled' },
      { mask: 0x08, text: 'Report local authentication failed in TVR' },
      { mask: 0x07, rfu: true },
    ],
    [{ mask: 0xFF, rfu: true }],
  ];

  // Terminal Risk Management Data in Kernel 8 (A.1.129)
  const TRMD_SPEC = [
    [
      { mask: 0x80, rfu: true },
      { mask: 0x40, text: 'Enciphered PIN verified online (contactless)' },
      { mask: 0x20, text: 'Signature (contactless)' },
      { mask: 0x10, rfu: true },
      { mask: 0x08, text: 'No CVM required (contactless)' },
      { mask: 0x04, text: 'CDCVM (contactless)' },
      { mask: 0x03, rfu: true },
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
    [{ mask: 0xFF, rfu: true }],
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
    [{ mask: 0xFF, text: 'Reserved for use by payment systems' }],
  ];

  function hundredMs(na) {
    const o = {};
    for (let v = 0; v < 256; v++) o[v] = v === 0xFF && na ? 'N/A' : (v * 100) + ' ms';
    return o;
  }
  const NIBBLE = function (map) { const o = {}; Object.keys(map).forEach(function (k) { o[parseInt(k, 10) << 4] = map[k]; }); return o; };

  // Outcome Parameter Set in Kernel 8 (A.1.98)
  const OPS_SPEC = [
    [
      { mask: 0xF0, text: 'Status', values: NIBBLE({ 1: 'APPROVED', 2: 'DECLINED', 3: 'ONLINE REQUEST', 4: 'END APPLICATION', 5: 'SELECT NEXT', 6: 'TRY ANOTHER INTERFACE', 7: 'TRY AGAIN', 15: 'N/A' }) },
      { mask: 0x0F, rfu: true },
    ],
    [
      { mask: 0xF0, text: 'Start', values: NIBBLE({ 0: 'A', 1: 'B', 2: 'C', 3: 'D', 15: 'N/A' }) },
      { mask: 0x0F, rfu: true },
    ],
    [
      { mask: 0xF0, text: 'Online Response Data', values: NIBBLE({ 15: 'N/A' }) },
      { mask: 0x0F, rfu: true },
    ],
    [
      { mask: 0xF0, text: 'CVM', values: NIBBLE({ 0: 'NO CVM', 1: 'OBTAIN SIGNATURE', 2: 'ONLINE PIN', 3: 'CONFIRMATION CODE VERIFIED', 15: 'N/A' }) },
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
      { mask: 0xF0, text: 'Alternate Interface Preference', values: NIBBLE({ 1: 'Contact Chip', 2: 'Mag stripe', 15: 'N/A' }) },
      { mask: 0x0F, rfu: true },
    ],
    [{ mask: 0xFF, text: 'Field Off Request (hold time)', values: hundredMs(true) }],
    [{ mask: 0xFF, text: 'Removal Timeout', values: hundredMs(false) }],
  ];

  // Restart Indicator byte 1 (A.1.113)
  const RESTART_SPEC = [
    [
      { mask: 0xF0, text: 'Restart Requested', values: NIBBLE({ 1: 'NO RESTART', 2: 'RESTART', 3: 'TRY ANOTHER INTERFACE' }) },
      { mask: 0x0F, text: 'Alternate Interface Preference', values: { 0x01: 'Contact Chip', 0x02: 'Mag stripe', 0x0F: 'N/A' } },
    ],
  ];

  const COMPLETED_SPEC = [[{ mask: 0x80, text: 'Completed' }, { mask: 0x7F, rfu: true }]];
  const KQ_BYTE2 = [[{ mask: 0x80, text: 'Local authentication enabled' }, { mask: 0x7F, rfu: true }]];
  const CQ_BYTE5 = [[{ mask: 0x80, text: 'Support for field off detection' }, { mask: 0x7F, rfu: true }]];

  // ---------------------------------------------------------------- decoders

  function bitsDec(spec, note) { return function (b) { return bm(b, spec, note ? { note: note } : undefined); }; }

  function decVersion(b) {
    const v = { 0x00: 'Not allowed', 0x01: 'Not allowed', 0x02: 'VERSION 2' };
    return U.field('Version', [b], hx(b) + ': ' + (has(v, b) ? v[b] : 'RFU'), b === 0x02 ? undefined : warn(b < 2 ? 'Version ' + hx(b) + ' is not allowed' : 'RFU version'));
  }

  function asiList(name, bytes) {
    const list = Array.prototype.filter.call(bytes, function (x) { return x !== 0xFF; }).map(hx);
    return U.field(name, bytes, list.length ? list.join(', ') : 'none', { note: 'Algorithm Suite Indicators; FF = unused (ASI values: EMV Book E 8.4)' });
  }

  function rfuBytes(name, bytes) {
    const set = Array.prototype.some.call(bytes, function (x) { return x !== 0; });
    return U.field(name, bytes, 'RFU', set ? warn('RFU bytes are not zero') : undefined);
  }

  // Kernel Qualifier (A.1.80)
  function decKernelQualifier(b) {
    if (b.length !== 8) return err('Kernel Qualifier must be 8 bytes');
    const b2 = U.bitmapField('Byte 2', sub(b, 1, 2), KQ_BYTE2);
    const ch = [decVersion(b[0]), b2, U.field('SC ASI', sub(b, 2, 3), hx(b[2]), { note: 'Secure channel ASI selected by the Kernel' }),
      asiList('C ASI List', sub(b, 3, 6)), rfuBytes('Bytes 7-8', sub(b, 6, 8))];
    const out = { children: ch, value: ch[0].value + '; ' + (b[1] & 0x80 ? 'local authentication enabled' : 'local authentication not enabled') + '; SC ASI ' + hx(b[2]) + '; C ASIs ' + ch[3].value };
    if (ch.some(function (c) { return c.severity; })) out.severity = 'warn';
    return out;
  }

  // Card Qualifier (A.1.29)
  function decCardQualifier(b) {
    if (b.length !== 7) return err('Card Qualifier must be 7 bytes');
    const b5 = U.bitmapField('Byte 5', sub(b, 4, 5), CQ_BYTE5);
    const ch = [decVersion(b[0]), asiList('Secure channel ASIs (preferred first)', sub(b, 1, 4)), b5, rfuBytes('Bytes 6-7', sub(b, 5, 7))];
    const out = { children: ch, value: ch[0].value + '; SC ASIs ' + ch[1].value + (b[4] & 0x80 ? '; field off detection supported' : '') };
    if (ch.some(function (c) { return c.severity; })) out.severity = 'warn';
    return out;
  }

  function decCvd(b) {
    if (b.length !== 1) return err('Cardholder Verification Decision must be 1 byte');
    return has(CVD, b[0]) ? { value: hx(b[0]) + ': ' + CVD[b[0]] } : { value: hx(b[0]) + ': RFU', severity: 'warn', note: 'RFU value' };
  }

  // Card Key Data (A.1.28) and Kernel Key Data (A.1.79): two halves of NFIELD bytes each.
  function decCardKeyData(b) {
    if (b.length !== 64 && b.length !== 132) return err('Card Key Data must be 64 or 132 bytes');
    const n = b.length / 2;
    return {
      value: (n === 32 ? 'NFIELD 32' : 'NFIELD 66') + ' (' + b.length + ' bytes)',
      children: [U.field('Blinded public key point, x-coordinate', sub(b, 0, n)), U.field('Encrypted blinding factor', sub(b, n))],
    };
  }
  function decKernelKeyData(b) {
    if (!b.length || b.length > 132 || b.length % 2) return err('Kernel Key Data is the (x, y) point of the ephemeral kernel public key: an even length up to 132 bytes');
    const n = b.length / 2;
    return { value: b.length + ' bytes', children: [U.field('Ephemeral kernel public key, x-coordinate', sub(b, 0, n)), U.field('Ephemeral kernel public key, y-coordinate', sub(b, n))] };
  }

  function decRestart(b) {
    if (b.length < 2 || b.length > 5) return err('Restart Indicator must be 2 to 5 bytes');
    const b1 = U.bitmapField('Byte 1', sub(b, 0, 1), RESTART_SPEC);
    const allowed = { 0x00: 'Kernel default messaging', 0x21: 'TRY AGAIN', 0x18: 'TRY ANOTHER INTERFACE', 0x20: 'SEE PHONE' };
    const m = U.field('Message Identifier', [b[1]], hx(b[1]) + ': ' + (has(allowed, b[1]) ? allowed[b[1]] : 'RFU'), has(allowed, b[1]) ? undefined : warn('Only 00, 21, 18 and 20 are allowed here'));
    const ch = [b1, m];
    if (b.length > 2) ch.push(rfuBytes('Bytes 3-' + b.length, sub(b, 2)));
    const rr = b1.bits.map(function (r) { return r.text; }).join('; ');
    b1.value = rr;
    const out = { value: rr + '; message ' + m.value, children: ch };
    if (ch.some(function (c) { return c.severity; })) out.severity = 'warn';
    return out;
  }

  function decErrorIndication(b) {
    if (b.length !== 6) return err('Error Indication must be 6 bytes');
    const lv = function (name, t, x) { return U.field(name, [x], hx(x) + ': ' + (has(t, x) ? t[x] : 'RFU'), has(t, x) ? undefined : warn('RFU value')); };
    const sw = U.hex(sub(b, 3, 5));
    const ch = [lv('L1', L1, b[0]), lv('L2', L2, b[1]), lv('L3', L3, b[2]), U.field('SW12', sub(b, 3, 5), sw === '0000' ? 'none' : sw, { note: 'Status bytes of the last C-APDU when L2 is STATUS BYTES' }), msgField('Msg On Error', b[5])];
    const out = { value: 'L1 ' + ch[0].value.slice(4) + ', L2 ' + ch[1].value.slice(4) + ', L3 ' + ch[2].value.slice(4) + (sw !== '0000' ? ', SW ' + sw : '') + ', Msg ' + ch[4].value, children: ch };
    if (ch.some(function (c) { return c.severity; })) out.severity = 'warn';
    return out;
  }

  function decUird(b) {
    if (b.length !== 13) return err('User Interface Request Data must be 13 bytes');
    const st = b[1];
    const hold = U.bcd(sub(b, 2, 5));
    const lang = sub(b, 5, 13);
    let end = lang.length;
    while (end > 0 && lang[end - 1] === 0) end--;
    const langs = U.ascii(sub(lang, 0, end)).match(/.{1,2}/g) || [];
    const ch = [
      msgField('Message Identifier', b[0]),
      U.field('Status', [st], hx(st) + ': ' + (has(UI_STATUS, st) ? UI_STATUS[st] : 'RFU'), has(UI_STATUS, st) ? undefined : warn('RFU status')),
      U.field('Hold Time', sub(b, 2, 5), /^\d{6}$/.test(hold) ? parseInt(hold, 10) * 100 + ' ms' : hold, /^\d{6}$/.test(hold) ? { note: 'n6, units of 100 ms' } : err('Hold Time must be n6')),
      U.field('Language Preference', lang, langs.length ? langs.join(', ') : 'none', { note: 'an, padded with 00' }),
    ];
    const out = { value: ch[0].value + '; ' + ch[1].value, children: ch };
    if (ch.some(function (c) { return c.severity === 'error'; })) out.severity = 'error';
    else if (ch.some(function (c) { return c.severity; })) out.severity = 'warn';
    return out;
  }

  function decMessageList(b) {
    const ch = Array.prototype.map.call(b, function (x, i) { return msgField('Message Identifier ' + (i + 1), x); });
    return { value: ch.map(function (c) { return c.value; }).join(', ') || 'empty', children: ch };
  }

  // Tag list (BER-TLV tags, no lengths); names come from every module via ctx.lookupTag.
  function readTag(bytes, pos) {
    if (pos >= bytes.length) return null;
    const start = pos;
    if ((bytes[pos++] & 0x1f) === 0x1f) {
      let b;
      do {
        if (pos >= bytes.length) return null;
        b = bytes[pos++];
      } while (b & 0x80);
    }
    return { tag: U.hex(sub(bytes, start, pos)), next: pos };
  }
  function tagName(ctx, tag) {
    try { const d = ctx && ctx.lookupTag ? ctx.lookupTag(tag) : null; if (d) return d.name; } catch (e) { /* ignore */ }
    return has(TAGS, tag) ? TAGS[tag].name : 'Unknown tag';
  }
  function tags(bytes) {
    const out = [];
    let p = 0;
    while (p < bytes.length) {
      const t = readTag(bytes, p);
      if (!t) return { tags: out, rest: sub(bytes, p) };
      out.push(t.tag);
      p = t.next;
    }
    return { tags: out, rest: null };
  }
  function decTagList(b, ctx) {
    const r = tags(b);
    const ch = r.tags.map(function (t) { return U.field(tagName(ctx, t), t, null, { tag: t }); });
    if (r.rest) ch.push(U.field('Truncated tag', r.rest, null, err('Truncated tag')));
    const out = { value: r.tags.join(' ') || 'empty', children: ch };
    if (r.rest) out.severity = 'error';
    return out;
  }
  function decTagMapping(b, ctx) {
    const r = tags(b);
    const ch = [];
    for (let i = 0; i + 1 < r.tags.length; i += 2) {
      ch.push(U.field(r.tags[i] + ' -> ' + r.tags[i + 1], null, tagName(ctx, r.tags[i]) + ' reported as ' + r.tags[i + 1]));
    }
    const out = { value: ch.length + ' mapping' + (ch.length === 1 ? '' : 's'), children: ch };
    if (r.tags.length % 2 || r.rest) Object.assign(out, err('Tag Mapping List must hold pairs of complete tags'));
    return out;
  }

  function decDol(b, ctx) {
    if (typeof EH.decDol === 'function') return EH.decDol(b, ctx);
    return { value: b.length + ' bytes' };
  }

  function units(mult, unit) {
    return function (b) { return { value: U.uint(b) * mult + ' ' + unit }; };
  }
  const US100 = units(100, 'µs');
  const MS100 = units(100, 'ms');

  function decAmount(b) {
    const d = U.bcd(b);
    if (!/^\d+$/.test(d)) return err('Amount must be n12 (BCD digits)', { value: d });
    const n = String(parseInt(d, 10)).padStart(3, '0');
    return { value: n.slice(0, -2) + '.' + n.slice(-2), note: 'n12; shown with 2 decimals (the exponent is Transaction Currency Exponent 5F36)' };
  }
  function decN6x100ms(b) {
    const d = U.bcd(b);
    if (!/^\d+$/.test(d)) return err('Must be n6 (BCD digits)', { value: d });
    return { value: parseInt(d, 10) * 100 + ' ms' };
  }
  function decOffset(b) { return { value: 'byte ' + U.uint(b) + ' of IAD (zero-based)' }; }
  function decPercent(b) { return { value: U.uint(b) + ' %' }; }
  function decTvr(b) { return bm(b, TVR_SPEC, { note: 'TVR layout of Kernel 8 (Book C-8 A.1.131)' }); }
  function decTermCap(b) { return bm(b, [CDIC_BYTE, CVMCAP_BYTE, SECCAP_BYTE], { note: 'Terminal Capabilities as used by Kernel 8; byte 2 is filled from CVM Capability - (No) CVM Required' }); }
  function decFirstWrite(b) {
    if (!b.length) return { value: 'empty: send DEK and wait for DET' };
    return { value: b[0] === 0 ? '00: wait for DET (no DEK)' : hx(b[0]) + ': proceed without waiting' };
  }
  function decEncrypted(b) { return { value: b.length + ' bytes (encrypted)', note: 'Record encrypted with the session key; decrypts to the content of a 70 template (Book C-8 5.6.3)' }; }
  function decEnvelope(b) { return { value: b.length + ' bytes', note: 'Proprietary issuer / payment system / third party data; read with READ DATA, updated with WRITE DATA' }; }
  function decIad8(b) {
    return { value: b.length + ' bytes (proprietary)', note: 'Issuer Application Data in Kernel 8: proprietary content; when the AIP asks for it, the Kernel copies the IAD MAC (9F8109) into it at the (Default) IAD MAC Offset' };
  }
  function decAad(b, ctx) {
    if (!b.length) return { value: 'empty' };
    let ch = null;
    try { Codec.decodeTlv(b); ch = ctx && ctx.describeTlv ? ctx.describeTlv(b) : null; } catch (e) { ch = null; }
    return ch ? { value: b.length + ' bytes, BER-TLV', children: ch } : warn('Expected BER-TLV coded data', { value: b.length + ' bytes' });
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

  // Tag definition: name, format, Book C-8 section, length rule, decoder.
  function T(name, format, sec, len, decode, extra) {
    const d = { name: name, format: format, source: src(sec), length: len };
    const fn = decode || (format === 'n' ? function (b) { return { value: U.bcd(b) }; } : null);
    if (fn || len != null) {
      d.decode = function (b, ctx) {
        let r = null;
        if (!lenOk(len, b.length)) {
          r = fn ? fn(b, ctx) : null;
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

  const TAGS = {
    '9E': T('Kernel Key Data', 'b', 'A.1.79', { max: 132 }, decKernelKeyData),
    '9F2B': T('Kernel Qualifier', 'b', 'A.1.80', 8, decKernelQualifier),
    '9F2C': T('Card Qualifier', 'b', 'A.1.29', 7, decCardQualifier),
    '9F8102': T('Cardholder Verification Decision', 'b', 'A.1.25', 1, decCvd),
    '9F8103': T('Card Key Data', 'b', 'A.1.28', [64, 132], decCardKeyData),
    '9F8104': T('Card TVR', 'b', 'A.1.30', 5, decTvr),
    '9F8105': T('Enhanced Data Authentication MAC', 'b', 'A.1.54', 8),
    '9F8106': T('Authenticated Application Data', 'b', 'A.1.24', { max: 128 }, decAad),
    '9F8107': T('IAD MAC Offset', 'b', 'A.1.63', 1, decOffset),
    '9F8108': T('Restart Indicator', 'b', 'A.1.113', { min: 2, max: 5 }, decRestart),
    '9F8109': T('Issuer Application Data MAC', 'b', 'A.1.70', 8),
    '9F810A': T('Extended SDA Tag List', 'b', 'A.1.56', null, decTagList),
    '9F810B': T('ICC ECC Public Key (for RSA Certificates)', 'b', 'A.1.64', 32),
    '9F810C': T('Relay Resistance Time Excess', 'b', 'A.1.110', 2, US100),
    '9F810D': T('Card Capabilities Information', 'b', 'A.1.26', 2, bitsDec(CCI_SPEC)),
    '9F8201': T('Data Needed', 'b', 'A.1.43', null, decTagList),
    '9F8202': T('Proceed To First Write Flag', 'b', 'A.1.103', { max: 1 }, decFirstWrite),
    '9F8203': T('Tags To Read', 'b', 'A.1.119', null, decTagList),
    '9F8204': T('Error Indication', 'b', 'A.1.55', 6, decErrorIndication),
    '9F8205': T('User Interface Request Data 1', 'b', 'A.1.143', 13, decUird),
    '9F8206': T('Card Data Input Capability', 'b', 'A.1.27', 1, bitsDec([CDIC_BYTE])),
    '9F8207': T('CVM Capability – CVM Required', 'b', 'A.1.37', 1, bitsDec([CVMCAP_BYTE])),
    '9F8208': T('CVM Capability – No CVM Required', 'b', 'A.1.38', 1, bitsDec([CVMCAP_BYTE])),
    '9F8209': T('Kernel Configuration', 'b', 'A.1.77', 2, bitsDec(KCONF_SPEC)),
    '9F820A': T('Security Capability', 'b', 'A.1.115', 1, bitsDec([SECCAP_BYTE])),
    '9F820B': T('Terminal Action Code – Denial', 'b', 'A.1.121', 5, bitsDec(TVR_SPEC, 'A set bit declines offline for that TVR condition (Kernel 8 TVR layout)')),
    '9F820C': T('Terminal Action Code – Online', 'b', 'A.1.122', 5, bitsDec(TVR_SPEC, 'A set bit sends the transaction online for that TVR condition (Kernel 8 TVR layout)')),
    '9F820D': T('Reader Contactless Floor Limit', 'n', 'A.1.104', 6, decAmount),
    '9F820E': T('Reader CVM Required Limit', 'n', 'A.1.105', 6, decAmount),
    '9F820F': T('Timeout Value', 'b', 'A.1.132', 2, units(1, 'ms')),
    '9F8210': T('Outcome Parameter Set', 'b', 'A.1.98', 8, bitsDec(OPS_SPEC)),
    '9F8211': T('Message Hold Time', 'n', 'A.1.91', 3, decN6x100ms),
    '9F8212': T('Hold Time Value', 'b', 'A.1.62', 1, MS100),
    '9F8213': T('Minimum Relay Resistance Grace Period', 'b', 'A.1.95', 2, US100),
    '9F8214': T('Maximum Relay Resistance Grace Period', 'b', 'A.1.85', 2, US100),
    '9F8215': T('Terminal Expected Transmission Time For Relay Resistance C-APDU', 'b', 'A.1.125', 2, US100),
    '9F8216': T('Terminal Expected Transmission Time For Relay Resistance R-APDU', 'b', 'A.1.126', 2, US100),
    '9F8217': T('Relay Resistance Accuracy Threshold', 'b', 'A.1.109', 2, US100),
    '9F8218': T('Relay Resistance Transmission Time Mismatch Threshold', 'b', 'A.1.111', 1, decPercent),
    '9F8219': T('User Interface Request Data 2', 'b', 'A.1.144', 13, decUird),
    '9F821A': T('Kernel Reserved TVR Mask', 'b', 'A.1.81', 5, bitsDec(TVR_SPEC, 'A set bit is a TVR bit the Card TVR may not change (Kernel 8 TVR layout)')),
    '9F821B': T('Write Data Status', 'b', 'A.1.145', 1, bitsDec(COMPLETED_SPEC)),
    '9F821C': T('Read Data Status', 'b', 'A.1.106', 1, bitsDec(COMPLETED_SPEC)),
    '9F821D': T('Message Identifiers On Restart', 'b', 'A.1.93', { max: 32 }, decMessageList),
    '9F821E': T('Default IAD MAC Offset', 'b', 'A.1.47', 1, decOffset),
    '9F821F': T('Discretionary Data Tag List', 'b', 'A.1.51', null, decTagList),
    '9F8220': T('Default CDOL1', 'b', 'A.1.46', { max: 250 }, decDol),
    '9F8221': T('Tag Mapping List', 'b', 'A.1.118', null, decTagMapping),
    'BF8101': T('Data To Send', 'b', 'A.1.45', null, null, TPL),
    'BF8102': T('Data Record', 'b', 'A.1.44', null, null, TPL),
    'BF8103': T('Discretionary Data', 'b', 'A.1.52', null, null, TPL),
    'BF8104': T('Data Envelopes To Write', 'b', 'A.1.41', null, null, TPL),
    'DA': T('Encrypted Record (Kernel 8 READ RECORD)', 'b', '5.6.3', null, decEncrypted),
  };
  for (let i = 1; i <= 10; i++) {
    TAGS['9F81' + hx(0x10 + i)] = T('Data Envelope ' + i, 'b', 'A.1.40', { max: 243 }, decEnvelope);
  }

  // Same tag, Kernel 8 meaning (used when the kernel in effect is 8).
  const KERNEL_TAGS = {
    '82': T('Application Interchange Profile', 'b', 'A.1.14', 2, bitsDec(AIP_SPEC, 'AIP layout of Kernel 8 (Book C-8 A.1.14)')),
    '95': T('Terminal Verification Results', 'b', 'A.1.131', 5, decTvr),
    '9F33': T('Terminal Capabilities', 'b', 'A.1.123', 3, decTermCap),
    '9F1D': T('Terminal Risk Management Data', 'b', 'A.1.129', 8, bitsDec(TRMD_SPEC, 'Kernel 8 layout; byte 1 b7, b6, b4, b3 and byte 2 b8 are set per transaction')),
    '9F10': T('Issuer Application Data', 'b', 'A.1.69', { max: 32 }, decIad8),
  };

  // ---------------------------------------------------------------- kernel detection

  const PPSE = '325041592E5359532E4444463031'; // 2PAY.SYS.DDF01
  const PSE = '315041592E5359532E4444463031'; // 1PAY.SYS.DDF01
  // Data objects that only Kernel 8 uses (9E and DA are left out: they have other uses elsewhere).
  const C8_ONLY = {};
  Object.keys(TAGS).forEach(function (t) { if (t !== '9E' && t !== 'DA') C8_ONLY[t] = true; });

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
  function hasC8Tags(nodes) {
    let found = false;
    walk(nodes, function (n) { if (C8_ONLY[n.tag]) { found = true; return false; } return true; });
    return found;
  }
  // Kernel Identifier (9F2A, EMV Book B) byte 1: b8-b7 kernel type, b6-b1 short kernel id.
  function kernelOfId(hexv) {
    if (!hexv) return null;
    const b = parseInt(hexv.slice(0, 2), 16);
    if (isNaN(b) || (b >> 6) !== 0) return null; // only international kernels have fixed numbers
    const k = b & 0x3F;
    return k ? String(k) : null;
  }
  // PPSE directory entries: [{ aid, kernel }]
  function dirEntries(nodes) {
    const out = [];
    walk(nodes, function (n) {
      if (n.tag === '61' && n.children) {
        const aid = n.children.filter(function (c) { return c.tag === '4F'; })[0];
        const kid = n.children.filter(function (c) { return c.tag === '9F2A'; })[0];
        if (aid) out.push({ aid: String(aid.value).toUpperCase(), kernel: kid ? kernelOfId(kid.value) : null });
      }
      return true;
    });
    return out;
  }
  function kernelForAid(entries, aid) {
    let best = null;
    for (const e of entries) {
      if (aid === e.aid || (aid.length > e.aid.length && aid.indexOf(e.aid) === 0) || (e.aid.length > aid.length && e.aid.indexOf(aid) === 0)) {
        if (!best || e.aid.length > best.aid.length) best = e;
      }
    }
    return best ? best.kernel : null;
  }
  function respData(r) {
    if (!r || r.length < 2) return null;
    return r.subarray(0, r.length - 2);
  }

  // Trace state after a command and its response: PPSE entries, selected kernel.
  function step(state, cmd, data) {
    const s = { entries: state.entries, kernel: state.kernel, pdol: state.pdol, cdol: state.cdol };
    const nodes = tlvNodes(data);
    if (cmd && cmd.ins === 0xA4 && cmd.p1 === 0x04 && cmd.data && cmd.data.length) {
      const aid = U.hex(cmd.data);
      if (aid === PPSE || aid === PSE) {
        s.entries = dirEntries(nodes);
        s.kernel = null;
      } else {
        s.kernel = kernelForAid(s.entries, aid);
        s.pdol = null;
        s.cdol = null;
      }
      walk(nodes, function (n) { if (n.tag === '9F38') s.pdol = n.value; return true; });
    }
    if (cmd && cmd.cla === 0x84 && (cmd.ins === 0x32 || cmd.ins === 0x34)) s.kernel = KERNEL;
    if (nodes.length) {
      if (hasC8Tags(nodes)) s.kernel = KERNEL;
      walk(nodes, function (n) { if (n.tag === '8C') s.cdol = n.value; return true; });
    }
    return s;
  }

  const STATE = typeof WeakMap === 'function' ? new WeakMap() : null;
  const EMPTY = { entries: [], kernel: null, pdol: null, cdol: null };
  function stateAfter(history) {
    if (!history || !history.length) return EMPTY;
    let i = history.length - 1;
    let st = EMPTY;
    // find the latest entry with a still valid cached state, then step forward
    for (; i >= 0; i--) {
      const c = STATE && history[i] && typeof history[i] === 'object' ? STATE.get(history[i]) : null;
      if (c && c.resp === history[i].response) { st = c.state; break; }
    }
    for (let j = i + 1; j < history.length; j++) {
      const h = history[j];
      if (!h || typeof h !== 'object') continue;
      st = step(st, h, respData(h.response));
      if (STATE) STATE.set(h, { resp: h.response, state: st });
    }
    return st;
  }

  // detectKernel({ history, command, data }) -> '8' | other kernel number | null
  function detectKernel(info) {
    const i = info || {};
    if (i.command) return step(stateAfter(i.history), i.command, i.data).kernel;
    const st = stateAfter(i.history);
    if (i.data) {
      const nodes = tlvNodes(i.data);
      if (hasC8Tags(nodes)) return KERNEL;
      const ids = {};
      walk(nodes, function (n) {
        if (n.tag === '9F2A' || n.tag === 'DF810C') { const k = n.tag === '9F2A' ? kernelOfId(n.value) : String(parseInt(n.value, 16) || '') || null; if (k) ids[k] = true; }
        return true;
      });
      const ks = Object.keys(ids);
      if (ks.length === 1) return ks[0];
    }
    return st.kernel;
  }

  // ---------------------------------------------------------------- commands (Book C-8 chapter 5)

  function isK8(ctx) { return ctx && ctx.kernel === KERNEL; }
  function otherKernel(ctx) { return !!(ctx && ctx.kernel && ctx.kernel !== KERNEL); }
  // Kernel 8 context: best; unknown: listed as an alternative ("Also: ..."); another kernel: not applicable.
  function matchK8(cmd, ctx) { return isK8(ctx) ? 3 : otherKernel(ctx) ? false : 0; }

  function zeroP(cmd, which) {
    const v = cmd[which];
    const name = which === 'p1' ? 'P1' : 'P2';
    return U.field(name, [v], v === 0 ? '00' : null, v === 0 ? undefined : warn('Kernel 8 requires ' + name + ' = 00'));
  }
  function moreCmdsP2(cmd) {
    const p2 = cmd.p2;
    const f = U.bitmapField('P2', [p2], [[{ mask: 0x80, text: 'More commands to follow' }, { mask: 0x7F, rfu: true }]],
      { note: 'Book C-8 Tables 5.7 / 5.21' });
    f.value = p2 & 0x80 ? 'More commands to follow' : 'No more commands to follow';
    return f;
  }
  function leCheck(cmd, out) {
    if (cmd.le !== 256 && cmd.le !== null) out.push(U.field('Le check', null, 'Le = ' + cmd.le, warn('Kernel 8 sends Le = 00')));
  }
  function hexToBytesSafe(h) { try { return Codec.hexToBytes(h || ''); } catch (e) { return null; } }

  function mandatory(nodes, list, what) {
    const present = {};
    walk(nodes, function (n) { present[n.tag] = true; return true; });
    const miss = list.filter(function (t) { return !present[t]; });
    if (!miss.length) return null;
    return U.field('Mandatory data check', null, 'Missing: ' + miss.join(', '), warn(what + ': the Kernel aborts when a mandatory data object is missing'));
  }

  function template77(data, ctx, list, what) {
    if (!data || !data.length) return null;
    const out = ctx && ctx.describeTlv ? ctx.describeTlv(data) : [];
    if (data[0] !== 0x77) {
      out.push(U.field('Template check', null, 'Not template 77', warn(what + ': Kernel 8 expects Response Message Template Format 2 (77)')));
      return out;
    }
    const m = mandatory(tlvNodes(data), list, what);
    if (m) out.push(m);
    return out;
  }

  function dolSplit(dolHex, v, ctx) {
    const dol = hexToBytesSafe(dolHex);
    if (!dol || typeof EH.splitDolData !== 'function') return undefined;
    try { return EH.splitDolData(dol, v, ctx); } catch (e) { return undefined; }
  }

  const SW_COMMON = { '6700': 'Wrong length', '6985': 'Conditions of use not satisfied', '6A86': 'Incorrect parameters P1-P2' };

  const COMMANDS = [
    {
      ins: 0xEA, cla: 'proprietary', name: 'EXCHANGE RELAY RESISTANCE DATA', source: src('5.2'), match: matchK8,
      decode: function (cmd) {
        const f = [zeroP(cmd, 'p1'), zeroP(cmd, 'p2')];
        const d = cmd.data || new Uint8Array(0);
        f.push(U.field('Data', d, d.length ? 'Terminal Relay Resistance Entropy' : 'missing', d.length === 4 ? { note: 'Terminal Relay Resistance Entropy: kernel challenge (Book C-8 A.1.128)' } : warn('Terminal Relay Resistance Entropy must be 4 bytes')));
        leCheck(cmd, f);
        return f;
      },
      decodeResponse: function (data) {
        if (!data || !data.length) return null;
        let nodes = null;
        try { nodes = Codec.decodeTlv(data); } catch (e) { nodes = null; }
        if (!nodes || nodes.length !== 1 || nodes[0].tag !== '80') return [U.field('Response data', data, null, err('Expected tag 80 with 10 bytes (Book C-8 Table 5.4)'))];
        const v = hexToBytesSafe(nodes[0].value);
        if (!v || v.length !== 10) return [U.field('Response Message Template Format 1', v, null, Object.assign({ tag: '80' }, err('Must be 10 bytes')))];
        const t = function (a) { return U.uint(sub(v, a, a + 2)) * 100 + ' µs'; };
        return [U.field('Response Message Template Format 1', v, 'Relay resistance data', {
          tag: '80',
          children: [
            U.field('Device Relay Resistance Entropy', sub(v, 0, 4), null, { note: 'Book C-8 A.1.49' }),
            U.field('Min Time For Processing Relay Resistance APDU', sub(v, 4, 6), t(4), { note: 'Book C-8 A.1.96' }),
            U.field('Max Time For Processing Relay Resistance APDU', sub(v, 6, 8), t(6), { note: 'Book C-8 A.1.86' }),
            U.field('Device Estimated Transmission Time For Relay Resistance R-APDU', sub(v, 8, 10), t(8), { note: 'Book C-8 A.1.48' }),
          ],
        })];
      },
      statusWords: SW_COMMON,
    },
    {
      ins: 0xAE, cla: 'proprietary', name: 'GENERATE AC', source: src('5.3'),
      // P2 b8 = "more commands" only exists in Kernel 8 (EMV requires P2 = 00).
      match: function (cmd, ctx) { return isK8(ctx) ? 3 : otherKernel(ctx) ? false : (cmd.p2 & 0x80) ? 2 : 0; },
      decode: function (cmd, ctx) {
        const p1 = U.bitmapField('P1', [cmd.p1], [[
          { mask: 0xC0, text: 'Reference Control Parameter: AC type', values: { 0x00: 'AAC', 0x40: 'TC', 0x80: 'ARQC', 0xC0: 'RFU' } },
          { mask: 0x3F, rfu: true },
        ]], { note: 'Book C-8 A.1.108' });
        p1.value = { 0x00: 'AAC', 0x40: 'TC', 0x80: 'ARQC', 0xC0: 'RFU' }[cmd.p1 & 0xC0] + ' requested';
        if ((cmd.p1 & 0xC0) === 0xC0) p1.severity = 'warn';
        const f = [p1, moreCmdsP2(cmd)];
        const d = cmd.data || new Uint8Array(0);
        const st = stateAfter(ctx && ctx.history);
        const kids = d.length && st.cdol ? dolSplit(st.cdol, d, ctx) : undefined;
        f.push(U.field('Data', d, 'CDOL1 Related Data, ' + d.length + ' bytes', { note: 'Values of the data objects in CDOL1 (8C) or Default CDOL1 (9F8220), without tags and lengths' + (kids ? '; split with the CDOL1 from the trace' : ''), children: kids }));
        leCheck(cmd, f);
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) {
        return template77(data, ctx, ['9F27', '9F36', '9F8102', '9F26', '9F10', '9F8105'], 'GENERATE AC response (Book C-8 Table 5.8)');
      },
      statusWords: SW_COMMON,
    },
    {
      ins: 0xA8, cla: 'proprietary', name: 'GET PROCESSING OPTIONS', source: src('5.4'), match: matchK8,
      decode: function (cmd, ctx) {
        const f = [zeroP(cmd, 'p1'), zeroP(cmd, 'p2')];
        const d = cmd.data || new Uint8Array(0);
        let nodes = null;
        try { nodes = Codec.decodeTlv(d); } catch (e) { nodes = null; }
        if (!nodes || nodes.length !== 1 || nodes[0].tag !== '83') {
          f.push(U.field('Data', d, null, err('PDOL Related Data must be Command Template 83')));
          return f;
        }
        const v = hexToBytesSafe(nodes[0].value) || new Uint8Array(0);
        const st = stateAfter(ctx && ctx.history);
        const kids = v.length && st.pdol ? dolSplit(st.pdol, v, ctx) : undefined;
        f.push(U.field('Data', d, null, {
          children: [U.field('Command Template', v, v.length ? v.length + ' bytes of PDOL Values' : 'empty (no PDOL)', {
            tag: '83', children: kids,
            note: 'PDOL Values: values of the PDOL data objects (e.g. Kernel Qualifier 9F2B, Kernel Key Data 9E) without tags and lengths' + (kids ? '; split with the PDOL from the SELECT response' : ''),
          })],
        }));
        leCheck(cmd, f);
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) {
        return template77(data, ctx, ['82', '94', '9F8103'], 'GET PROCESSING OPTIONS response (Book C-8 Table 5.11)');
      },
      statusWords: SW_COMMON,
    },
    {
      ins: 0x32, cla: 'proprietary', name: 'READ DATA', source: src('5.5'),
      match: function (cmd, ctx) {
        if (otherKernel(ctx)) return false;
        const d = cmd.data || [];
        return d.length === 3 && d[0] === 0x9F && d[1] === 0x81 && d[2] >= 0x11 && d[2] <= 0x1A ? 3 : 1;
      },
      decode: function (cmd) {
        const f = [zeroP(cmd, 'p1'), zeroP(cmd, 'p2')];
        const d = cmd.data || new Uint8Array(0);
        const tag = U.hex(d);
        const ok = d.length === 3 && has(TAGS, tag) && /^9F81(1[1-9A])$/.test(tag);
        f.push(U.field('Data', d, ok ? 'Tag ' + tag + ': ' + TAGS[tag].name : tag, ok ? { note: 'Tag of the Data Envelope to read' } : warn('Expected a Data Envelope tag 9F8111 to 9F811A')));
        if (cmd.cla !== 0x84) f.push(U.field('CLA check', [cmd.cla], null, warn('Kernel 8 sends READ DATA with CLA 84')));
        leCheck(cmd, f);
        return f;
      },
      decodeResponse: function (data) {
        if (!data || !data.length) return null;
        if (data.length <= 8) return [U.field('Response data', data, null, err('Expected the encrypted Data Envelope followed by an 8-byte MAC'))];
        return [
          U.field('Encrypted Data Envelope', sub(data, 0, data.length - 8), (data.length - 8) + ' bytes', { note: 'Encrypted TLV-coded Data Envelope (not TLV-coded as sent)' }),
          U.field('MAC', sub(data, data.length - 8), null, { note: 'MAC over the encrypted Data Envelope' }),
        ];
      },
      statusWords: { '6985': 'Conditions of use not satisfied', '6A86': 'Incorrect parameters P1-P2', '6A88': 'Referenced data (Data Envelope) not found' },
    },
    {
      ins: 0x34, cla: 'proprietary', name: 'WRITE DATA', source: src('5.7'),
      match: function (cmd, ctx) { return otherKernel(ctx) ? false : isK8(ctx) || cmd.cla === 0x84 ? 2 : 1; },
      decode: function (cmd) {
        const f = [zeroP(cmd, 'p1'), moreCmdsP2(cmd)];
        const d = cmd.data || new Uint8Array(0);
        f.push(U.field('Data', d, 'Encrypted Data Envelope, ' + d.length + ' bytes', d.length ? { note: 'Encrypted form of the TLV-coded Data Envelope' } : warn('No data')));
        if (cmd.cla !== 0x84) f.push(U.field('CLA check', [cmd.cla], null, warn('Kernel 8 sends WRITE DATA with CLA 84')));
        leCheck(cmd, f);
        return f;
      },
      decodeResponse: function (data) {
        if (!data || !data.length) return null;
        return [U.field('MAC', data, null, data.length === 8 ? { note: 'MAC over the plaintext TLV-coded Data Envelope' } : err('Expected an 8-byte MAC'))];
      },
      statusWords: { '6700': 'Wrong length', '6A86': 'Incorrect parameters P1-P2', '6A88': 'Referenced data (Data Envelope) not found' },
    },
    {
      ins: 0xB2, cla: 'any', name: 'READ RECORD', source: src('5.6'), match: matchK8,
      decode: function (cmd) {
        const sfi = cmd.p2 >> 3;
        const f = [U.field('P1', [cmd.p1], 'Record number ' + cmd.p1),
          U.field('P2', [cmd.p2], 'SFI ' + sfi + ((cmd.p2 & 7) === 4 ? ', P1 is a record number' : ''), (cmd.p2 & 7) === 4 ? undefined : warn('Kernel 8 uses P2 = SFI << 3 | 4'))];
        leCheck(cmd, f);
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) {
        if (!data || !data.length) return null;
        const out = ctx && ctx.describeTlv ? ctx.describeTlv(data) : [];
        if (data[0] !== 0x70 && data[0] !== 0xDA) out.push(U.field('Template check', null, 'Not 70 or DA', warn('Kernel 8 expects a 70 record template or a DA encrypted record')));
        return out;
      },
      statusWords: { '6985': 'Conditions of use not satisfied', '6A82': 'Wrong parameters P1 P2; file not found', '6A83': 'Wrong parameters P1 P2; record not found', '6A86': 'Incorrect parameters P1 P2' },
    },
  ];

  // ---------------------------------------------------------------- stand-alone decoders

  const DECODERS = {
    'c8-data': {
      name: 'EMV Kernel 8 (C-8) data',
      decode: function (bytes, ctx) {
        const kids = ctx && ctx.describeTlv ? ctx.describeTlv(bytes, undefined, { kernel: KERNEL }) : [];
        const f = U.field('EMV Kernel 8 (C-8) data', bytes, null, { children: kids, note: 'BER-TLV decoded with the Kernel 8 meanings (Book C-8 Annex A)' });
        if (kids.some(function (c) { return c.severity === 'error'; })) f.severity = 'warn';
        return f;
      },
    },
  };

  return {
    id: 'emvc8',
    name: SRC,
    tags: TAGS,
    kernelTags: { '8': KERNEL_TAGS },
    detectKernel: detectKernel,
    commands: COMMANDS,
    statusWords: {},
    decoders: DECODERS,
    helpers: { TVR_SPEC: TVR_SPEC, AIP_SPEC: AIP_SPEC, OPS_SPEC: OPS_SPEC, MESSAGES: MESSAGES, stateAfter: stateAfter },
  };
});
