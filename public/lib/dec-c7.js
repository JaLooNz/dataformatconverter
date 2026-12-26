/*
 * EMV Contactless Kernel 7 (EMV Contactless Book C-7, Kernel 7 Specification v2.11, June 2023; UnionPay)
 * domain module for the APDU / card data decoder.
 *
 * Kernel 7 defines few data objects of its own: Annex A lists them, most with the generic EMV meaning.
 * - kernelTags:  tags whose Kernel 7 coding differs from generic EMV / other kernels: TTQ 9F66, Card
 *                Transaction Qualifiers 9F6C, AIP 82, Card Authentication Related Data 9F69, Available
 *                Offline Spending Amount 9F5D, Partner Proprietary Data 9F7C, Product Identification
 *                Information 9F63 and the DF61 selection indicator. Kernel 7 has no tag of its own that is
 *                unique across the EMV books, so `tags` is empty and there is no detectKernel: the kernel
 *                comes from the PPSE Kernel Identifier or the AID (UnionPay RID A000000333).
 * - commands:    Kernel 7 views of GET PROCESSING OPTIONS (mandatory data per cryptogram type, AFL
 *                checks), GET DATA (Available Offline Spending Amount, Log Format, ATC) and READ RECORD
 *                of the transaction log (Annex D), keyed on the kernel in effect.
 * Section references ("4.1.4.5", "Table A-1") are to Book C-7. Values are described in our own words.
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

  const SRC = 'EMV Contactless Book C-7';
  const KERNEL = '7';
  const EH = (Emv && Emv.helpers) || {};

  function has(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
  function hx(b) { return U.hexByte(b); }
  function sub(b, a, e) { return b.subarray(a, e); }
  function err(note, extra) { return Object.assign({ severity: 'error', note: note }, extra || {}); }
  function warn(note, extra) { return Object.assign({ severity: 'warn', note: note }, extra || {}); }
  function src(sec) { return SRC + ' ' + sec; }
  function hexToBytesSafe(h) { try { return Codec.hexToBytes(h || ''); } catch (e) { return null; } }
  function worst(fields) {
    if (fields.some(function (c) { return c && c.severity === 'error'; })) return 'error';
    if (fields.some(function (c) { return c && c.severity === 'warn'; })) return 'warn';
    return undefined;
  }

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

  // ---------------------------------------------------------------- bit layouts

  // Terminal Transaction Qualifiers in Kernel 7 (3.2.2, Table 3-1)
  const TTQ_SPEC = [
    [
      { mask: 0x80, rfu: true },
      { mask: 0x40, text: 'Full transaction flow on the contactless interface supported' },
      { mask: 0x20, text: 'EMV mode supported' },
      { mask: 0x10, text: 'Full transaction flow on the contact interface supported' },
      { mask: 0x08, text: 'Offline-only terminal' },
      { mask: 0x04, text: 'Online PIN supported' },
      { mask: 0x02, text: 'Signature supported' },
      { mask: 0x01, text: 'Offline Data Authentication for online authorisation supported' },
    ],
    [
      { mask: 0x80, text: 'Online cryptogram requested' },
      { mask: 0x40, text: 'CVM requested' },
      { mask: 0x3F, rfu: true },
    ],
    [
      { mask: 0x80, rfu: true },
      { mask: 0x40, text: 'Consumer Device CVM supported' },
      { mask: 0x3F, rfu: true },
    ],
    [
      { mask: 0x80, text: 'fDDA version 01 supported' },
      { mask: 0x7F, rfu: true },
    ],
  ];

  // Card Transaction Qualifiers in Kernel 7 (Table A-1)
  const CTQ_SPEC = [
    [
      { mask: 0x80, text: 'Online PIN requested' },
      { mask: 0x40, text: 'Signature requested' },
      { mask: 0x20, text: 'Go online if Offline Data Authentication fails and the terminal is online capable' },
      { mask: 0x10, text: 'Terminate (switch interface) if Offline Data Authentication fails and the terminal supports the contact interface' },
      { mask: 0x08, text: 'Go online if the application is expired' },
      { mask: 0x07, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Consumer Device CVM performed (not used by cards compliant with Book C-7)' },
      { mask: 0x7F, rfu: true },
    ],
  ];

  // Application Interchange Profile in Kernel 7 (Table A-1, Table 4-8)
  const AIP_SPEC = [
    [
      { mask: 0x80, rfu: true },
      { mask: 0x40, text: 'SDA supported' },
      { mask: 0x20, text: 'DDA (fDDA) supported' },
      { mask: 0x10, text: 'Cardholder verification supported' },
      { mask: 0x08, text: 'Terminal risk management supported' },
      { mask: 0x04, text: 'Issuer authentication supported' },
      { mask: 0x02, rfu: true },
      { mask: 0x01, text: 'CDA supported' },
    ],
    [
      { mask: 0x80, text: 'Byte 2 b8 (listed in Book C-7 Table A-1 without a defined meaning)' },
      { mask: 0x7F, rfu: true },
    ],
  ];

  // DF61 byte 1 (3.2.2 step 1)
  const DF61_SPEC = [[
    { mask: 0x80, rfu: true },
    { mask: 0x40, text: 'EMV processing with Offline Data Authentication for online authorisation (special readers)' },
    { mask: 0x3F, rfu: true },
  ]];

  // ---------------------------------------------------------------- decoders

  function bitsDec(spec, note) { return function (b) { return bm(b, spec, note ? { note: note } : undefined); }; }

  function decAmount(b) {
    const d = U.bcd(b);
    if (!/^\d+$/.test(d)) return err('Amount must be n12 (BCD digits)', { value: d });
    const n = String(parseInt(d, 10)).padStart(3, '0');
    return { value: n.slice(0, -2) + '.' + n.slice(-2), note: 'n12; shown with 2 decimals (the exponent is Transaction Currency Exponent 5F36)' };
  }

  function decAosa(b) {
    const r = decAmount(b);
    r.note = (r.note ? r.note + '. ' : '') + 'Electronic cash / offline balance: returned in GPO or READ RECORD and readable with GET DATA when personalised so; the Kernel shows it as the Balance in the Outcome (Book C-7 4.5)';
    return r;
  }

  // Card Authentication Related Data (Table A-1, 4.3.2.4)
  function decCard(b) {
    if (b.length < 7) return err('Card Authentication Related Data needs at least version, card unpredictable number and CTQ (Book C-7 Table A-1)');
    const ver = U.field('fDDA version', [b[0]], hx(b[0]), b[0] === 0x01 ? { note: 'Version 01 is the only one Kernel 7 supports' } : warn('Kernel 7 supports only fDDA version 01: verification fails (Book C-7 Annex B)'));
    const ctq = U.bitmapField('Card Transaction Qualifiers', sub(b, 5, 7), CTQ_SPEC, { tag: '9F6C', note: 'Copy of the CTQ (zero when the card has no CTQ)' });
    const ch = [ver, U.field('Card Unpredictable Number', sub(b, 1, 5)), ctq];
    if (b.length >= 8) ch.push(U.field('Byte 8', [b[7]], hx(b[7]), b[7] ? warn('RFU (00)') : { note: 'RFU' }));
    if (b.length > 8) ch.push(U.field('Bytes 9-' + b.length, sub(b, 8), null, { note: 'Implementation specific (out of scope of Book C-7)' }));
    const out = { value: 'fDDA ' + hx(b[0]) + ', card UN ' + U.hex(sub(b, 1, 5)), children: ch, note: 'Hashed with 9F37, 9F02 and 5F2A for the fDDA signature (Book C-7 Table 4-9)' };
    const s = worst(ch);
    if (s) out.severity = s;
    return out;
  }

  // Partner Proprietary Data (Table A-1)
  function decPartner(b) {
    if (b.length < 6) return err('Partner Proprietary Data needs Data ID, length, 2 RFU bytes and a 2-byte partner identifier (Book C-7 Table A-1)');
    const ids = { 0x01: 'data equivalent to JIS II' };
    const data = sub(b, 6);
    const ch = [
      U.field('Data ID', [b[0]], hx(b[0]) + ': ' + (has(ids, b[0]) ? ids[b[0]] : 'assigned by UnionPay')),
      U.field('Data length', [b[1]], String(b[1]), b[1] === data.length || b[1] === b.length ? undefined : warn('Does not match the partner data (' + data.length + ' bytes)')),
      U.field('RFU', sub(b, 2, 4), null, b[2] || b[3] ? warn('RFU bytes are not zero') : undefined),
      U.field('Partner identifier', sub(b, 4, 6)),
      U.field('Partner proprietary data', data, data.length + ' bytes'),
    ];
    const out = { value: 'Data ID ' + hx(b[0]) + ', partner ' + U.hex(sub(b, 4, 6)), children: ch };
    const s = worst(ch);
    if (s) out.severity = 'warn';
    return out;
  }

  function decHexOnly(note) { return function (b) { return { value: b.length + ' bytes', note: note }; }; }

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

  const KERNEL_TAGS = {
    '9F66': T('Terminal Transaction Qualifiers (TTQ)', 'b', 'Table 3-1', 4, bitsDec(TTQ_SPEC, 'TTQ layout of Kernel 7 (Book C-7 Table 3-1); the Kernel resets some bits of its copy before GPO (3.2.2)')),
    '9F6C': T('Card Transaction Qualifiers (CTQ)', 'b', 'Table A-1', 2, bitsDec(CTQ_SPEC, 'CTQ layout of Kernel 7 (Book C-7 Table A-1)')),
    '82': T('Application Interchange Profile', 'b', 'Table A-1', 2, bitsDec(AIP_SPEC, 'AIP as used by Kernel 7 (Book C-7 Table A-1); byte 1 b6 selects fDDA')),
    '9F69': T('Card Authentication Related Data', 'b', 'Table A-1', { min: 8, max: 16 }, decCard),
    '9F5D': T('Available Offline Spending Amount', 'n', 'Table A-1', 6, decAosa),
    '9F7C': T('Partner Proprietary Data', 'b', 'Table A-1', { max: 32 }, decPartner),
    '9F63': T('Product Identification Information', 'b', '4.1.4.5', null, decHexOnly('Returned in GPO or READ RECORD when present on the card; coding not given in Book C-7')),
    'DF61': T('ODA for online authorisation indicator (SELECT response)', 'b', '3.2.2', { min: 1 }, bitsDec(DF61_SPEC, 'Name not given in Book C-7; byte 1 b7 decides the TTQ reset on special (e.g. transit) readers (3.2.2 step 1)')),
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
  function respData(r) { return r && r.length >= 2 ? r.subarray(0, r.length - 2) : null; }
  function isSelect(c) { return c && c.ins === 0xA4 && c.p1 === 0x04; }
  function sinceSelect(history) {
    const h = Array.isArray(history) ? history : [];
    let i = h.length - 1;
    for (; i >= 0; i--) if (h[i] && typeof h[i] === 'object' && isSelect(h[i])) break;
    return h.slice(Math.max(i, 0)).filter(function (x) { return x && typeof x === 'object'; });
  }
  function fromHistory(history, tag) {
    const h = sinceSelect(history);
    for (let i = h.length - 1; i >= 0; i--) {
      const n = findNode(tlvNodes(respData(h[i].response)), tag);
      if (n) return hexToBytesSafe(n.value);
    }
    return null;
  }

  // ---------------------------------------------------------------- commands

  function isK7(ctx) { return !!(ctx && ctx.kernel === KERNEL); }
  function describe(ctx, bytes) { return ctx && ctx.describeTlv ? ctx.describeTlv(bytes) : []; }
  function zeroP(cmd, which) {
    const v = cmd[which];
    const name = which === 'p1' ? 'P1' : 'P2';
    return U.field(name, [v], v === 0 ? '00' : 'RFU', v === 0 ? undefined : warn('Kernel 7 uses ' + name + ' = 00; other values are RFU (Book C-7 Table 4-2)'));
  }

  function aflCheck(afl) {
    const probs = [];
    if (!afl.length || afl.length % 4) probs.push('AFL length must be a non-zero multiple of 4');
    for (let i = 0; i + 4 <= afl.length; i += 4) {
      const sfi = afl[i] >> 3;
      const e = 'entry ' + (i / 4 + 1);
      if (sfi === 0 || sfi === 31) probs.push(e + ': SFI ' + sfi);
      if (afl[i + 1] === 0) probs.push(e + ': first record 0');
      if (afl[i + 2] < afl[i + 1]) probs.push(e + ': last record before first');
      else if (afl[i + 3] > afl[i + 2] - afl[i + 1] + 1) probs.push(e + ': more ODA records than records');
    }
    return probs;
  }

  // GPO response checks (4.1.4.5 to 4.1.4.7, Tables 4-3 to 4-5)
  function gpoResponse(data, ctx) {
    if (!data || !data.length) return null;
    const out = describe(ctx, data);
    if (data[0] !== 0x77) {
      out.push(U.field('Template check', null, 'Not template 77', warn('Kernel 7 expects Response Message Template Format 2 (77) (Book C-7 4.1.2)')));
      return out;
    }
    const nodes = tlvNodes(data);
    const present = {};
    walk(nodes, function (n) { present[n.tag] = true; return true; });
    const cidN = findNode(nodes, '9F27');
    const cid = cidN ? (hexToBytesSafe(cidN.value) || [])[0] : undefined;
    const type = cid == null ? null : { 0x00: 'AAC', 0x40: 'TC', 0x80: 'ARQC', 0xC0: 'RFU' }[cid & 0xC0];
    let need;
    let table;
    if (type === 'TC') { need = ['82', '94', '9F36', '9F26', '9F10', '9F27']; table = 'Table 4-4 (TC)'; }
    else if (type === 'ARQC' && present['94']) { need = ['82', '94', '9F36', '9F10', '9F26', '9F27']; table = 'Table 4-5 (ARQC with ODA)'; }
    else { need = ['82', '9F36', '57', '9F10', '9F26', '9F27']; table = type ? 'Table 4-3 (' + type + ' without ODA)' : 'Table 4-3'; }
    const miss = need.filter(function (t) { return !present[t]; });
    if (miss.length) out.push(U.field('Mandatory data check', null, 'Missing: ' + miss.join(', '), warn('Book C-7 ' + table + ': the Kernel ends with End Application')));
    if (present['94'] && type !== 'AAC') {
      const afl = hexToBytesSafe(findNode(nodes, '94').value) || new Uint8Array(0);
      const probs = aflCheck(afl);
      if (probs.length) out.push(U.field('AFL check', afl, probs.join('; '), warn('Book C-7 4.1.4.7: the Kernel ends with End Application')));
    }
    if (present['5F20'] && present['9F0B']) out.push(U.field('Cardholder name check', null, 'Both 5F20 and 9F0B returned', { note: 'The Kernel keeps both and continues (Book C-7 4.2.4.9)' }));
    return out;
  }

  const GET_DATA_K7 = { '9F5D': 'Available Offline Spending Amount (offline balance)', '9F4F': 'Log Format (transaction log retrieval, Annex D)', '9F36': 'Application Transaction Counter' };

  function logSfi(ctx) {
    const le = fromHistory(ctx && ctx.history, '9F4D');
    return le && le.length >= 1 ? { sfi: le[0], count: le[1] } : null;
  }

  const COMMANDS = [
    {
      ins: 0xA8, cla: 'proprietary', name: 'GET PROCESSING OPTIONS', source: src('4.1.2'),
      match: function (cmd, ctx) { return isK7(ctx) ? 3 : false; },
      decode: function (cmd, ctx) {
        const f = [zeroP(cmd, 'p1'), zeroP(cmd, 'p2')];
        const d = cmd.data || new Uint8Array(0);
        let nodes = null;
        try { nodes = Codec.decodeTlv(d); } catch (e) { nodes = null; }
        if (!nodes || nodes.length !== 1 || nodes[0].tag !== '83') {
          f.push(U.field('Data', d, null, err('PDOL related data must be Command Template 83')));
          return f;
        }
        const v = hexToBytesSafe(nodes[0].value) || new Uint8Array(0);
        const pdol = fromHistory(ctx && ctx.history, '9F38');
        let kids;
        if (pdol && v.length && typeof EH.splitDolData === 'function') {
          try { kids = EH.splitDolData(pdol, v, ctx); } catch (e) { kids = undefined; }
        }
        const ch = [U.field('Command Template', v, v.length ? v.length + ' bytes of PDOL values' : 'empty (no PDOL)', {
          tag: '83', children: kids, note: 'Values requested in the PDOL (TTQ 9F66, 9F37, 9F02, 5F2A, ...)' + (kids ? '; split with the PDOL from the SELECT response' : ''),
        })];
        if (pdol) {
          let hasTtq = false;
          for (let p = 0; p + 1 < pdol.length;) {
            const t = (pdol[p] & 0x1F) === 0x1F ? U.hex(sub(pdol, p, p + 2)) : hx(pdol[p]);
            if (t === '9F66') hasTtq = true;
            p += t.length / 2 + 1;
          }
          if (!hasTtq) ch.push(U.field('PDOL check', pdol, 'No 9F66 in the PDOL', warn('Without TTQ in the PDOL the Kernel returns to application selection (Book C-7 4.1.3)')));
        }
        f.push(U.field('Data', d, null, { children: ch }));
        if (cmd.le !== 256 && cmd.le !== null) f.push(U.field('Le check', null, 'Le = ' + cmd.le, warn('Kernel 7 sends Le = 00')));
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) { return gpoResponse(data, ctx); },
    },
    {
      ins: 0xCA, cla: 'proprietary', name: 'GET DATA', source: src('Table A-1 / Annex D'),
      match: function (cmd, ctx) { return isK7(ctx) && has(GET_DATA_K7, hx(cmd.p1) + hx(cmd.p2)) ? 4 : false; },
      decode: function (cmd) {
        const tag = hx(cmd.p1) + hx(cmd.p2);
        return [U.field('P1-P2 (tag)', tag, tag + ' ' + GET_DATA_K7[tag], { tag: tag })];
      },
      decodeResponse: function (data, sw, cmd, ctx) { return data && data.length ? describe(ctx, data) : null; },
      statusWords: { '6A88': 'Referenced data not found (not personalised or not readable)' },
    },
    {
      ins: 0xB2, cla: 'any', name: 'READ RECORD (transaction log)', source: src('Annex D'),
      match: function (cmd, ctx) {
        if (!isK7(ctx) || (cmd.p2 & 7) !== 4) return false;
        const l = logSfi(ctx);
        return l && (cmd.p2 >> 3) === l.sfi ? 4 : false;
      },
      decode: function (cmd, ctx) {
        const l = logSfi(ctx);
        const f = [U.field('P1', [cmd.p1], 'Log record ' + cmd.p1, l && l.count && cmd.p1 > l.count ? warn('Log Entry lists ' + l.count + ' records') : undefined),
          U.field('P2', [cmd.p2], 'SFI ' + (cmd.p2 >> 3) + ' (transaction log, from Log Entry 9F4D)', (cmd.p2 >> 3) >= 11 && (cmd.p2 >> 3) <= 30 ? undefined : warn('The transaction log SFI is 11 to 30'))];
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) {
        if (!data || !data.length) return null;
        if (data[0] === 0x70) {
          const out = describe(ctx, data);
          out.push(U.field('Template check', null, 'Template 70', warn('Transaction log records are not wrapped in template 70 (Book C-7 Annex D)')));
          return out;
        }
        const fmt = fromHistory(ctx && ctx.history, '9F4F');
        let kids;
        if (fmt && typeof EH.splitDolData === 'function') {
          try { kids = EH.splitDolData(fmt, data, ctx); } catch (e) { kids = undefined; }
        }
        return [U.field('Transaction log record', data, data.length + ' bytes', {
          children: kids,
          note: kids ? 'Split with the Log Format (9F4F) read with GET DATA' : 'Values in Log Format (9F4F) order; read the Log Format with GET DATA to split them',
        })];
      },
      statusWords: { '6A83': 'Record not found (no more log records)' },
    },
  ];

  const DECODERS = {
    'c7-data': {
      name: 'EMV Kernel 7 (C-7) data',
      decode: function (bytes, ctx) {
        const kids = ctx && ctx.describeTlv ? ctx.describeTlv(bytes, undefined, { kernel: KERNEL }) : [];
        const f = U.field('EMV Kernel 7 (C-7) data', bytes, null, { children: kids, note: 'BER-TLV decoded with the Kernel 7 meanings (Book C-7 Annex A)' });
        if (kids.some(function (c) { return c.severity === 'error'; })) f.severity = 'warn';
        return f;
      },
    },
  };

  return {
    id: 'emvc7',
    name: SRC,
    tags: {},
    kernelTags: { '7': KERNEL_TAGS },
    commands: COMMANDS,
    statusWords: {},
    decoders: DECODERS,
    helpers: { TTQ_SPEC: TTQ_SPEC, CTQ_SPEC: CTQ_SPEC, AIP_SPEC: AIP_SPEC, aflCheck: aflCheck },
  };
});
