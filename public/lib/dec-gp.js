/*
 * GlobalPlatform domain module for the APDU / card data decoder.
 *
 * References:
 *   GPC  = GlobalPlatform Card Specification v2.3.1 (GPC_SPE_034)
 *   SCP02 = GPC v2.2/2.3 Appendix E;  SCP03 = Amendment D;  SCP11 = Amendment F
 *   CPLC = GPC v2.3.1 Annex / Visa Open Platform layout (tag 9F7F, 42 bytes)
 *
 * Tag conflicts: many GP data objects reuse context-specific tag numbers that
 * mean something else in EMV or ISO 7816 (e.g. 9F70 = EMV Protected Data
 * Envelope 1, C5/CF/C4 are free for issuer use, 73 = ISO discretionary
 * template, 45 = ISO 7816-6 card issuer's data). Those are therefore only
 * defined under `contextTags` (parent E3, 66, 73, E0, EF, ...) or decoded by
 * the command-specific response decoders below. Only tags without a common
 * clashing meaning are in the top-level `tags` table: 9F7F, 66, E0, E3.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory(require('./codec.js'), require('./decode-util.js'));
  } else {
    (root.DecoderModules = root.DecoderModules || []).push(factory(root.Codec, root.DecodeUtil));
  }
})(typeof self !== 'undefined' ? self : this, function (Codec, U) {
  'use strict';

  const hex = U.hex;
  const hb = U.hexByte;
  const field = U.field;

  function err(name, bytes, note) {
    return field(name, bytes, null, { severity: 'error', note: note });
  }

  // BER length at pos; returns { len, next } or null.
  function berLen(bytes, pos) {
    if (pos >= bytes.length) return null;
    const b = bytes[pos];
    if (b < 0x80) return { len: b, next: pos + 1 };
    const n = b & 0x7f;
    if (n === 0 || n > 3 || pos + 1 + n > bytes.length) return null;
    let len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + bytes[pos + 1 + i];
    return { len: len, next: pos + 1 + n };
  }

  // ---------------------------------------------------------------- AIDs
  const KNOWN_AIDS = {
    A000000003000000: 'Issuer Security Domain (GP 2.1.1 / Open Platform default ISD AID)',
    A000000151000000: 'Issuer Security Domain (GP 2.2+ default ISD AID)',
    A0000001510000: 'Issuer Security Domain (GP RID based, 7-byte form used by some cards)',
    A0000000620001: 'Java Card package java.lang',
    A0000000620002: 'Java Card package java.io',
    A0000000620003: 'Java Card package java.rmi',
    A0000000620101: 'Java Card package javacard.framework',
    A000000062010101: 'Java Card package javacard.framework.service',
    A0000000620102: 'Java Card package javacard.security',
    A0000000620201: 'Java Card package javacardx.crypto',
  };
  const KNOWN_RIDS = {
    A000000151: 'GlobalPlatform',
    A000000003: 'Visa',
    A000000004: 'Mastercard',
    A000000062: 'Sun/Oracle (Java Card)',
    A000000025: 'American Express',
  };

  function aidInfo(bytes) {
    const h = hex(bytes);
    if (KNOWN_AIDS[h]) return KNOWN_AIDS[h];
    const rid = h.slice(0, 10);
    if (bytes.length >= 5 && KNOWN_RIDS[rid]) return 'RID ' + rid + ' (' + KNOWN_RIDS[rid] + ')';
    return null;
  }

  function aidDecode(bytes) {
    const out = {};
    if (bytes.length === 0) { out.value = '(empty)'; return out; }
    out.value = hex(bytes);
    const info = aidInfo(bytes);
    if (info) out.note = info;
    if (bytes.length < 5 || bytes.length > 16) {
      out.severity = 'warn';
      out.note = (out.note ? out.note + '. ' : '') + 'AID length should be 5..16 bytes';
    }
    return out;
  }

  // ---------------------------------------------------------------- Privileges (GPC 2.3.1 Table 11-7)
  const PRIV_SPEC = [
    [
      { mask: 0x80, text: 'Security Domain' },
      { mask: 0x40, text: 'DAP Verification' },
      { mask: 0x20, text: 'Delegated Management' },
      { mask: 0x10, text: 'Card Lock' },
      { mask: 0x08, text: 'Card Terminate' },
      { mask: 0x04, text: 'Card Reset (Default Selected in GP 2.1.1)' },
      { mask: 0x02, text: 'CVM Management' },
      { mask: 0x01, text: 'Mandated DAP Verification' },
    ],
    [
      { mask: 0x80, text: 'Trusted Path' },
      { mask: 0x40, text: 'Authorized Management' },
      { mask: 0x20, text: 'Token Verification' },
      { mask: 0x10, text: 'Global Delete' },
      { mask: 0x08, text: 'Global Lock' },
      { mask: 0x04, text: 'Global Registry' },
      { mask: 0x02, text: 'Final Application' },
      { mask: 0x01, text: 'Global Service' },
    ],
    [
      { mask: 0x80, text: 'Receipt Generation' },
      { mask: 0x40, text: 'Ciphered Load File Data Block' },
      { mask: 0x20, text: 'Contactless Activation' },
      { mask: 0x10, text: 'Contactless Self-Activation' },
      { mask: 0x0f, rfu: true },
    ],
  ];

  function privilegesField(name, bytes) {
    const f = U.bitmapField(name, bytes, PRIV_SPEC);
    const notes = [];
    if (bytes.length !== 1 && bytes.length !== 3) {
      f.severity = 'error';
      notes.push('Privileges must be 1 or 3 bytes (GPC 11.1.2)');
    }
    if (bytes.length >= 1) {
      const b = bytes[0];
      if (!(b & 0x80) && (b & 0x61)) notes.push('DAP Verification, Delegated Management and Mandated DAP Verification are only meaningful with the Security Domain privilege');
      if ((b & 0x01) && !(b & 0x40)) notes.push('Mandated DAP Verification implies DAP Verification');
    }
    if (bytes.length === 1) notes.push('1-byte form (byte 1 only)');
    if (notes.length) f.note = (f.note ? f.note + ' ' : '') + notes.join('. ');
    return f;
  }

  function privDecode(bytes) {
    const f = privilegesField('Privileges', bytes);
    const out = { value: f.value, bits: f.bits };
    if (f.note) out.note = f.note;
    if (f.severity) out.severity = f.severity;
    return out;
  }

  // ---------------------------------------------------------------- Life cycle states (GPC 5.1, 11.1.1)
  const CARD_LCS = { 0x01: 'OP_READY', 0x07: 'INITIALIZED', 0x0f: 'SECURED', 0x7f: 'CARD_LOCKED', 0xff: 'TERMINATED' };
  function cardLcs(b) { return CARD_LCS[b] || 'RFU / unknown card life cycle state'; }
  function appLcs(b) {
    if (b === 0x03) return 'INSTALLED';
    if (b === 0x07) return 'SELECTABLE';
    if (b & 0x80) return 'LOCKED (b8 set; lower bits keep the previous state ' + hb(b & 0x7f) + ')';
    if ((b & 0x07) === 0x07) return 'Application specific state (SELECTABLE + b4-b7 = ' + ((b >> 3) & 0x0f).toString(2).padStart(4, '0') + ')';
    return 'RFU / unknown application life cycle state';
  }
  function sdLcs(b) {
    if (b === 0x03) return 'INSTALLED';
    if (b === 0x07) return 'SELECTABLE';
    if (b === 0x0f) return 'PERSONALIZED';
    if ((b & 0x83) === 0x83) return 'LOCKED (previous state ' + hb(b & 0x7f) + ')';
    return 'RFU / unknown security domain life cycle state';
  }
  function elfLcs(b) { return b === 0x01 ? 'LOADED' : 'RFU / unknown executable load file life cycle state'; }

  // kind: 'card' | 'app' | 'sd' | 'elf' | 'appOrSd' | null
  function lcsDecode(bytes, kind) {
    if (bytes.length !== 1) return { value: hex(bytes), severity: 'warn', note: 'Life cycle state is 1 byte' };
    const b = bytes[0];
    switch (kind) {
      case 'card': return { value: cardLcs(b), note: 'Card life cycle state (ISD)' };
      case 'app': return { value: appLcs(b), note: 'Application life cycle state' };
      case 'sd': return { value: sdLcs(b), note: 'Security Domain life cycle state' };
      case 'elf': return { value: elfLcs(b), note: 'Executable Load File life cycle state' };
      case 'appOrSd': return { value: 'Application: ' + appLcs(b) + ' / Security Domain: ' + sdLcs(b) };
      default:
        return { value: 'Card: ' + cardLcs(b) + ' / Application: ' + appLcs(b) + ' / SD: ' + sdLcs(b) + ' / ELF: ' + elfLcs(b),
          note: 'Interpretation depends on the registry entry type (GET STATUS P1)' };
    }
  }
  function lcsKindFromP1(p1) {
    if (p1 === 0x80) return 'card';
    if (p1 === 0x40) return 'appOrSd';
    if (p1 === 0x20 || p1 === 0x10) return 'elf';
    return null;
  }

  // ---------------------------------------------------------------- Security level (GPC 10.6 / Table 10-1)
  const SEC_LEVEL_SPEC = [[
    { mask: 0x80, text: 'AUTHENTICATED' },
    { mask: 0x40, text: 'ANY_AUTHENTICATED' },
    { mask: 0x20, text: 'R-ENCRYPTION' },
    { mask: 0x10, text: 'R-MAC' },
    { mask: 0x0c, rfu: true },
    { mask: 0x02, text: 'C-DECRYPTION' },
    { mask: 0x01, text: 'C-MAC' },
  ]];
  const SEC_LEVEL_NAMES = {
    0x00: 'No secure messaging expected',
    0x01: 'C-MAC',
    0x03: 'C-DECRYPTION and C-MAC',
    0x11: 'C-MAC and R-MAC',
    0x13: 'C-DECRYPTION, C-MAC and R-MAC',
    0x33: 'C-DECRYPTION, R-ENCRYPTION, C-MAC and R-MAC',
  };
  function securityLevelField(name, b) {
    const f = U.bitmapField(name, [b], SEC_LEVEL_SPEC);
    if (SEC_LEVEL_NAMES[b] !== undefined) f.value = SEC_LEVEL_NAMES[b];
    else {
      f.severity = 'warn';
      f.note = (f.note ? f.note + ' ' : '') + 'Not one of the defined security levels 00/01/03/11/13/33.';
    }
    if ((b & 0x02) && !(b & 0x01)) { f.severity = 'warn'; f.note = (f.note ? f.note + ' ' : '') + 'C-DECRYPTION requires C-MAC.'; }
    if ((b & 0x20) && !(b & 0x10)) { f.severity = 'warn'; f.note = (f.note ? f.note + ' ' : '') + 'R-ENCRYPTION requires R-MAC.'; }
    return f;
  }

  // ---------------------------------------------------------------- SCP "i" parameter
  const SCP02_I_SPEC = [[
    { mask: 0x80, rfu: true },
    { mask: 0x40, text: 'Card challenge', values: { 0x00: 'well-known pseudo-random algorithm', 0x40: 'unspecified card challenge generation method' } },
    { mask: 0x20, text: 'R-MAC', values: { 0x00: 'not supported', 0x20: 'supported' } },
    { mask: 0x10, text: 'ICV encryption for C-MAC session', values: { 0x00: 'not supported', 0x10: 'supported' } },
    { mask: 0x08, text: 'ICV', values: { 0x00: 'set to zero', 0x08: 'set to MAC over AID' } },
    { mask: 0x04, text: 'Initiation mode', values: { 0x00: 'implicit', 0x04: 'explicit' } },
    { mask: 0x02, text: 'C-MAC', values: { 0x00: 'on modified APDU', 0x02: 'on unmodified APDU' } },
    { mask: 0x01, text: 'Keys', values: { 0x00: '1 Secure Channel base key', 0x01: '3 Secure Channel keys' } },
  ]];
  const SCP03_I_SPEC = [[
    { mask: 0x80, rfu: true },
    { mask: 0x60, text: 'Response protection', values: { 0x00: 'no R-MAC / R-ENCRYPTION support', 0x20: 'R-MAC supported', 0x40: 'RFU', 0x60: 'R-MAC and R-ENCRYPTION supported' } },
    { mask: 0x10, text: 'Card challenge', values: { 0x00: 'random', 0x10: 'pseudo-random' } },
    { mask: 0x0e, rfu: true },
    { mask: 0x01, text: 'Mode', values: { 0x00: 'S8 (8-byte challenges/cryptograms/MACs)', 0x01: 'S16 (16-byte challenges/cryptograms/MACs)' } },
  ]];
  const SCP01_I = { 0x05: 'Initiation mode explicit, C-MAC on modified APDU, ICV set to zero, no ICV encryption, 3 Secure Channel keys',
    0x15: 'Initiation mode explicit, C-MAC on modified APDU, ICV set to zero, ICV encryption for C-MAC session, 3 Secure Channel keys' };

  // Like U.bitmapField, but single-bit entries with `values` get their value label as text.
  function optionField(name, b, spec, extra) {
    const f = U.bitmapField(name, [b], spec, extra);
    const entries = spec[0];
    f.bits.forEach(function (r, i) {
      const e = entries[i];
      if (e && e.values && (e.mask & (e.mask - 1)) === 0) {
        const v = b & e.mask;
        r.text = e.text + ': ' + (Object.prototype.hasOwnProperty.call(e.values, v) ? e.values[v] : 'RFU');
        r.set = true;
      }
    });
    f.value = multiBitsSummary(f.bits);
    return f;
  }

  function multiBitsSummary(bits) {
    return bits.filter(function (r) { return !r.rfu && r.text; }).map(function (r) { return r.text; }).join('; ');
  }

  function scpIField(scp, i) {
    if (scp === 0x02) {
      return optionField('i parameter', i, SCP02_I_SPEC, { note: 'SCP02 options (GPC Appendix E.1.1)' });
    }
    if (scp === 0x03) {
      return optionField('i parameter', i, SCP03_I_SPEC, { note: 'SCP03 options (Amendment D 5.1)' });
    }
    if (scp === 0x01) return field('i parameter', [i], SCP01_I[i] || 'Unknown SCP01 option', { note: 'SCP01 (GP 2.1.1 Appendix D)' });
    return field('i parameter', [i], null, { note: 'Options for SCP ' + hb(scp) + ' not decoded' });
  }

  // ---------------------------------------------------------------- Key types (GPC 2.3.1 Table 11-16)
  const KEY_TYPES = {
    0x80: 'DES (mode implicitly known)',
    0x82: 'Triple DES in CBC mode (deprecated)',
    0x83: 'DES in ECB mode (deprecated)',
    0x84: 'DES in CBC mode (deprecated)',
    0x85: 'Pre-Shared Key for TLS',
    0x88: 'AES',
    0x90: 'HMAC-SHA1',
    0x91: 'HMAC-SHA1-160',
    0xa0: 'RSA public key - public exponent e (clear text)',
    0xa1: 'RSA public key - modulus N (clear text)',
    0xa2: 'RSA private key - modulus N',
    0xa3: 'RSA private key - private exponent d',
    0xa4: 'RSA private key - CRT P',
    0xa5: 'RSA private key - CRT Q',
    0xa6: 'RSA private key - CRT PQ (q^-1 mod p)',
    0xa7: 'RSA private key - CRT DP1 (d mod (p-1))',
    0xa8: 'RSA private key - CRT DQ1 (d mod (q-1))',
    0xb0: 'ECC public key',
    0xb1: 'ECC private key',
    0xb2: 'ECC field parameter P (field specification)',
    0xb3: 'ECC field parameter A (first coefficient)',
    0xb4: 'ECC field parameter B (second coefficient)',
    0xb5: 'ECC field parameter G (generator)',
    0xb6: 'ECC field parameter N (order of generator)',
    0xb7: 'ECC field parameter k (cofactor)',
    0xf0: 'ECC key parameters reference',
    0xff: 'Extended format',
  };
  function keyTypeName(t) { return KEY_TYPES[t] || (t < 0x80 ? 'RFU' : 'RFU / proprietary'); }

  // C0 Key Information Data (GPC 11.3.3.1): key id, KVN, then (type, length) pairs.
  function decodeKeyInfo(bytes) {
    const children = [];
    if (bytes.length < 4) return { severity: 'error', note: 'Key information data must be at least 4 bytes' };
    children.push(field('Key Identifier', [bytes[0]], String(bytes[0])));
    children.push(field('Key Version Number', [bytes[1]], String(bytes[1])));
    let p = 2;
    let n = 1;
    const summary = [];
    while (p < bytes.length) {
      const t = bytes[p];
      if (t === 0xff) {
        children.push(field('Extended key information', bytes.subarray(p), null,
          { note: 'Extended Key Information format (key type FF, GPC 2.3 11.3.3.1): key types, 2-byte key lengths and key usage / key access are not decoded here; shown raw' }));
        summary.push('extended format');
        break;
      }
      if (p + 1 >= bytes.length) { children.push(err('Truncated key component', bytes.subarray(p), 'Missing key length')); break; }
      const len = bytes[p + 1];
      children.push(field('Key component ' + n, bytes.subarray(p, p + 2), keyTypeName(t) + ', ' + len + ' bytes'));
      summary.push(keyTypeName(t).split(' (')[0] + ' ' + len * 8 + '-bit');
      p += 2;
      n++;
    }
    return { value: 'Key ' + bytes[0] + ' / KVN ' + bytes[1] + ': ' + summary.join(', '), children: children };
  }

  // ---------------------------------------------------------------- OIDs / Card Recognition Data (GPC Annex H)
  function oidString(bytes) {
    if (!bytes.length) return '';
    const arcs = [];
    let v = 0;
    let first = true;
    for (let i = 0; i < bytes.length; i++) {
      v = v * 128 + (bytes[i] & 0x7f);
      if (!(bytes[i] & 0x80)) {
        if (first) {
          if (v < 40) arcs.push(0, v); else if (v < 80) arcs.push(1, v - 40); else arcs.push(2, v - 80);
          first = false;
        } else arcs.push(v);
        v = 0;
      }
    }
    return arcs.join('.');
  }
  const GP_OID = '1.2.840.114283';
  function gpArcs(oid) {
    if (oid === GP_OID) return [];
    if (oid.indexOf(GP_OID + '.') !== 0) return null;
    return oid.slice(GP_OID.length + 1).split('.').map(Number);
  }

  function oidDecode(bytes, role) {
    const oid = oidString(bytes);
    const out = { value: oid };
    const arcs = gpArcs(oid);
    if (role === 'crd') {
      out.note = arcs && arcs.length === 1 && arcs[0] === 1 ? 'GlobalPlatform Card Recognition Data OID {globalPlatform 1}' : 'Expected 1.2.840.114283.1';
    } else if (role === 'version') {
      if (arcs && arcs[0] === 2 && arcs.length >= 2) out.note = 'Card Management Type and Version: GlobalPlatform ' + arcs.slice(1).join('.');
      else out.note = 'Card Management Type and Version (not a GP OID)';
    } else if (role === 'scheme') {
      out.note = arcs && arcs[0] === 3 ? 'Card Identification Scheme: GlobalPlatform {globalPlatform 3}' : 'Card Identification Scheme (proprietary)';
    } else if (role === 'scp') {
      if (arcs && arcs[0] === 4 && arcs.length >= 3) {
        const scp = arcs[1];
        const i = arcs[2];
        out.value = oid + ' (SCP' + String(scp).padStart(2, '0') + ', i=' + hb(i & 0xff) + ')';
        out.note = 'Secure Channel Protocol {globalPlatform 4 scp i}';
        if (i <= 0xff) out.children = [scpIField(scp, i)];
      } else out.note = 'Secure Channel Protocol OID (not GP format)';
    } else if (role === 'chip') {
      if (oid.indexOf('1.3.6.1.4.1.42.2.110.1') === 0) out.note = 'Sun/Oracle Java Card platform OID arc 1.3.6.1.4.1.42.2.110.1' +
        (oid.length > 22 ? ' (version arc ' + oid.slice(23) + ')' : '');
      else out.note = 'Card / chip details (proprietary)';
    } else if (role === 'config') {
      out.note = 'Card configuration details (proprietary)';
    } else if (arcs) out.note = 'GlobalPlatform OID';
    return out;
  }

  function oidDef(name, role) { return { name: name, format: 'b', source: 'GPC Annex H', decode: function (b) { return oidDecode(b, role); } }; }

  // ---------------------------------------------------------------- CPLC (9F7F)
  const IC_FABRICATORS = {
    '4790': 'NXP Semiconductors (formerly Philips)',
    '4090': 'Infineon Technologies',
    '4180': 'Atmel (now Microchip)',
    '3060': 'Renesas (formerly Hitachi)',
    '4250': 'Samsung',
  };
  const CPLC_LAYOUT = [
    ['IC Fabricator', 2, 'fab'],
    ['IC Type', 2],
    ['Operating System Identifier', 2],
    ['Operating System Release Date', 2, 'date'],
    ['Operating System Release Level', 2],
    ['IC Fabrication Date', 2, 'date'],
    ['IC Serial Number', 4],
    ['IC Batch Identifier', 2],
    ['IC Module Fabricator', 2],
    ['IC Module Packaging Date', 2, 'date'],
    ['ICC Manufacturer', 2],
    ['IC Embedding Date', 2, 'date'],
    ['IC Pre-Personalizer', 2],
    ['IC Pre-Personalization Equipment Date', 2, 'date'],
    ['IC Pre-Personalization Equipment Identifier', 4],
    ['IC Personalizer', 2],
    ['IC Personalization Date', 2, 'date'],
    ['IC Personalization Equipment Identifier', 4],
  ];
  function ydddDate(bytes) {
    const d = U.bcd(bytes);
    if (d === '0000') return 'not set';
    if (!/^\d{4}$/.test(d)) return d + ' (not BCD)';
    const day = parseInt(d.slice(1), 10);
    if (day < 1 || day > 366) return d + ' (day out of range)';
    return 'day ' + day + ' of a year ending in ' + d[0];
  }
  function decodeCplcValue(bytes) {
    const children = [];
    let p = 0;
    for (const [name, len, kind] of CPLC_LAYOUT) {
      if (p + len > bytes.length) { children.push(err(name, bytes.subarray(p), 'Missing (CPLC truncated)')); p = bytes.length; break; }
      const v = bytes.subarray(p, p + len);
      const h = hex(v);
      if (kind === 'fab') children.push(field(name, v, IC_FABRICATORS[h] || h, IC_FABRICATORS[h] ? null : { note: 'Unknown IC fabricator code' }));
      else if (kind === 'date') children.push(field(name, v, ydddDate(v), { note: 'YDDD: last digit of year + day of year (BCD)' }));
      else children.push(field(name, v, h));
      p += len;
    }
    const out = { value: (IC_FABRICATORS[hex(bytes.subarray(0, 2))] || 'IC fabricator ' + hex(bytes.subarray(0, 2))) + ', IC type ' + hex(bytes.subarray(2, 4)), children: children };
    if (bytes.length !== 42) {
      out.severity = bytes.length < 42 ? 'error' : 'warn';
      out.note = 'CPLC data is 42 bytes; got ' + bytes.length;
      if (bytes.length > 42) children.push(field('Extra bytes', bytes.subarray(42), null, { severity: 'warn' }));
    }
    return out;
  }

  // ---------------------------------------------------------------- Key Diversification Data (CF)
  function decodeKdd(bytes) {
    if (bytes.length !== 10) return { value: hex(bytes), severity: 'warn', note: 'Key diversification data is normally 10 bytes' };
    return {
      value: hex(bytes),
      note: 'Layout is card/issuer specific. VISA2 diversification uses bytes 1-2 and 5-8 (' + hex(bytes.subarray(0, 2)) + ' ' + hex(bytes.subarray(4, 8)) +
        '); EMV CPS diversification uses the rightmost 6 bytes (' + hex(bytes.subarray(4, 10)) + ', often IC serial number related).',
      children: [
        field('Bytes 1-2', bytes.subarray(0, 2)),
        field('Bytes 3-4', bytes.subarray(2, 4)),
        field('Bytes 5-8', bytes.subarray(4, 8)),
        field('Bytes 9-10', bytes.subarray(8, 10)),
      ],
    };
  }

  function uintDecode(b) { return { value: String(U.uint(b)) }; }
  function asciiOrHex(b) { return U.isPrintable(b) ? { value: U.ascii(b) } : { value: hex(b) }; }

  // Implicit selection parameter (GPC 11.1.7): b8 contactless, b7 contact, b6 RFU, b5-b1 logical channel.
  function implicitSelDecode(b) {
    if (b.length !== 1) return { value: hex(b) };
    const v = b[0];
    const ifs = [];
    if (v & 0x80) ifs.push('contactless');
    if (v & 0x40) ifs.push('contact');
    return { value: 'Logical channel ' + (v & 0x1f) + (ifs.length ? ', interface: ' + ifs.join(' + ') : ''),
      note: 'b8 contactless interface, b7 contact interface, b6 RFU, b5-b1 logical channel number (GPC 11.1.7)' };
  }

  // ---------------------------------------------------------------- Context tags
  const E3_TAGS = {
    '4F': { name: 'AID', format: 'b', source: 'GPC 11.4.3.1', decode: aidDecode },
    '9F70': {
      name: 'Life Cycle State', format: 'b', source: 'GPC 11.1.1',
      decode: function (b, ctx) {
        const c = ctx && ctx.command;
        return lcsDecode(b, c && c.ins === 0xf2 ? lcsKindFromP1(c.p1) : null);
      },
    },
    'C5': { name: 'Privileges', format: 'b', source: 'GPC 11.1.2', decode: privDecode },
    'C4': { name: 'Executable Load File AID', format: 'b', decode: aidDecode },
    'CE': { name: 'Executable Load File Version Number', format: 'b',
      decode: function (b) { return { value: b.length === 2 ? b[0] + '.' + b[1] : hex(b) }; } },
    '84': { name: 'Executable Module AID', format: 'b', decode: aidDecode },
    'CC': { name: 'Associated Security Domain AID', format: 'b', decode: aidDecode },
    'CF': { name: 'Implicit Selection Parameter', format: 'b', decode: implicitSelDecode },
  };

  const SYS_PARAM_TAGS = {
    'C6': { name: 'Non-volatile code space limit', format: 'b', decode: uintDecode },
    'C7': { name: 'Volatile memory quota / volatile data space limit', format: 'b', decode: uintDecode },
    'C8': { name: 'Non-volatile memory quota / non-volatile data space limit', format: 'b', decode: uintDecode },
    'CB': { name: 'Global Service Parameters', format: 'b' },
    'CD': { name: 'Load File Data Block Format ID', format: 'b' },
    'CF': { name: 'Implicit Selection Parameter', format: 'b', decode: implicitSelDecode },
    'D7': { name: 'Volatile Reserved Memory', format: 'b', decode: uintDecode },
    'D8': { name: 'Non-volatile Reserved Memory', format: 'b', decode: uintDecode },
    'DD': { name: 'Load File Data Block Parameters', format: 'b' },
  };

  const CRD_TAGS = {
    '06': oidDef('Card Recognition Data OID', 'crd'),
    '60': { name: 'Card Management Type and Version', format: 'b', source: 'GPC Annex H' },
    '63': { name: 'Card Identification Scheme', format: 'b', source: 'GPC Annex H' },
    '64': { name: 'Secure Channel Protocol of the ISD and its implementation options', format: 'b', source: 'GPC Annex H' },
    '65': { name: 'Card configuration details', format: 'b', source: 'GPC Annex H' },
    '66': { name: 'Card / chip details', format: 'b', source: 'GPC Annex H' },
    '67': { name: 'Issuer Security Domain Trust Point certificate information', format: 'b', source: 'GPC Annex H' },
    '68': { name: 'Issuer Security Domain certificate information', format: 'b', source: 'GPC Annex H' },
  };

  const contextTags = {
    'E3': E3_TAGS,
    'EF': SYS_PARAM_TAGS,
    'E0': { 'C0': { name: 'Key Information Data', format: 'b', source: 'GPC 11.3.3.1', decode: decodeKeyInfo } },
    // Outer 66 (Card Data) contains 73; the inner 66 (Card / chip details, inside 73) contains 06.
    '66': {
      '73': { name: 'Card Recognition Data', format: 'b', source: 'GPC Annex H' },
      '06': oidDef('Card / chip details OID', 'chip'),
    },
    '73': CRD_TAGS,
    '60': { '06': oidDef('Card Management Type and Version OID', 'version') },
    '63': { '06': oidDef('Card Identification Scheme OID', 'scheme') },
    '64': { '06': oidDef('Secure Channel Protocol OID', 'scp') },
    '65': { '06': oidDef('Card configuration details OID', 'config') },
    '67': { '06': oidDef('Trust Point certificate OID', null) },
    '68': { '06': oidDef('ISD certificate OID', null) },
    'E2': {
      '4F': { name: 'Security Domain AID', format: 'b', decode: aidDecode },
      'C3': { name: 'Load File Data Block Signature', format: 'b' },
    },
  };

  const tags = {
    '9F7F': { name: 'Card Production Life Cycle Data (CPLC)', format: 'b', source: 'GPC / Visa OP', decode: decodeCplcValue },
    // ISO 7816-4 also names 66 "card data" template; GP content (73) is defined in contextTags['66'].
    '66': { name: 'Card Data', format: 'b', source: 'GPC Annex H' },
    'E0': { name: 'Key Information Template', format: 'b', source: 'GPC 11.3.3.1' },
    'E3': { name: 'GlobalPlatform Registry Entry', format: 'b', source: 'GPC 11.4.3.1' },
  };

  // ---------------------------------------------------------------- Local TLV describer
  // Uses `table` for this level and contextTags[tag] for nested levels; falls back to ctx for unknown tags.
  function describeNodes(nodes, raw, table, parentTag, ctx) {
    const out = [];
    for (const n of nodes) {
      const vb = Codec.hexToBytes(n.value);
      const def = (table && table[n.tag]) || null;
      let f;
      if (def) {
        f = { name: def.name, tag: n.tag, hex: n.value };
        if (def.decode) {
          try { Object.assign(f, def.decode(vb, ctx) || {}); } catch (e) { f.severity = 'error'; f.note = 'Decode error: ' + e.message; }
        } else if (!n.constructed && vb.length) {
          f.value = n.value;
        }
        if (n.constructed && !f.children) f.children = describeNodes(n.children || [], null, contextTags[n.tag] || {}, n.tag, ctx);
      } else if (ctx && ctx.describeElement) {
        f = ctx.describeElement(n.tag, vb, parentTag || undefined);
      } else {
        f = { name: 'Unknown data element', tag: n.tag, hex: n.value };
        if (n.constructed) f.children = describeNodes(n.children || [], null, contextTags[n.tag] || {}, n.tag, ctx);
      }
      out.push(f);
    }
    return out;
  }

  function localTlv(bytes, table, parentTag, ctx) {
    if (!bytes || !bytes.length) return [];
    let nodes;
    try {
      nodes = Codec.decodeTlv(bytes, { skipPadding: false });
    } catch (e) {
      if (ctx && ctx.describeTlv) {
        const r = ctx.describeTlv(bytes, parentTag || undefined);
        return r;
      }
      return [err('Malformed TLV', bytes, e.message)];
    }
    return describeNodes(nodes, bytes, table, parentTag, ctx);
  }

  function tryGenericTlv(bytes, ctx) {
    if (ctx && ctx.describeTlv) return ctx.describeTlv(bytes);
    return localTlv(bytes, tags, null, ctx);
  }

  // ---------------------------------------------------------------- Common command helpers
  // When secure messaging is indicated in CLA, the last 8 bytes are the C-MAC.
  function splitMac(cmd) {
    const data = cmd.data || new Uint8Array(0);
    if (cmd.secureMessaging && data.length >= 8) {
      return {
        body: data.subarray(0, data.length - 8),
        macField: field('C-MAC', data.subarray(data.length - 8), null,
          { note: 'Secure messaging indicated in CLA: last 8 bytes taken as C-MAC. If C-DECRYPTION is active (security level 03/13/33) the remaining data is encrypted and the decode below is meaningless.' }),
      };
    }
    return { body: data, macField: null };
  }

  function dataField(name, bytes, children, extra) {
    const f = field(name, bytes, null, extra);
    if (children && children.length) f.children = children;
    return f;
  }

  function withMac(fields, mac) { if (mac) fields.push(mac); return fields; }

  function p1p2Raw(cmd, n1, n2) {
    return [field('P1', [cmd.p1], n1 || null), field('P2', [cmd.p2], n2 || null)];
  }

  // ---------------------------------------------------------------- DELETE (GPC 11.2)
  const DELETE_TAGS = {
    '4F': { name: 'Executable Load File or Application AID', format: 'b', decode: aidDecode },
    'D0': { name: 'Key Identifier', format: 'b', decode: uintDecode },
    'D2': { name: 'Key Version Number', format: 'b', decode: uintDecode },
    'B6': { name: 'Control Reference Template for Digital Signature (Token)', format: 'b' },
    '9E': { name: 'Delete Token', format: 'b' },
  };
  const DELETE_CRT_TAGS = {
    '42': { name: 'Identification Number of the SD with Token Verification privilege', format: 'b' },
    '45': { name: 'Image Number of the SD with Token Verification privilege', format: 'b' },
    '5F20': { name: 'Application Provider identifier', format: 'b' },
    '93': { name: 'Token identifier / number', format: 'b' },
  };

  function decodeDelete(cmd, ctx) {
    const m = splitMac(cmd);
    const out = [
      field('P1', [cmd.p1], cmd.p1 & 0x80 ? 'More DELETE commands follow' : 'Last (or only) command',
        (cmd.p1 & 0x7f) ? { severity: 'warn', note: 'b7-b1 are RFU' } : null),
      field('P2', [cmd.p2], (cmd.p2 & 0x80 ? 'Delete object and related object' : 'Delete object'),
        (cmd.p2 & 0x7f) ? { severity: 'warn', note: 'b7-b1 are RFU' } : null),
    ];
    const ch = localTlv(m.body, DELETE_TAGS, null, ctx);
    for (const c of ch) if (c.tag === 'B6' && c.children === undefined) c.children = [];
    // B6 children with delete-specific names
    for (const c of ch) {
      if (c.tag === 'B6') {
        try { c.children = describeNodes(Codec.decodeTlv(Codec.hexToBytes(c.hex)), null, DELETE_CRT_TAGS, 'B6', ctx); } catch (e) { /* keep */ }
      }
    }
    const hasKey = ch.some(function (c) { return c.tag === 'D0' || c.tag === 'D2'; });
    out.push(dataField('Command data', m.body, ch, { value: hasKey ? 'Delete key' : 'Delete card content' }));
    return withMac(out, m.macField);
  }

  // ---------------------------------------------------------------- GET DATA (GPC 11.3)
  const GET_DATA_OBJECTS = {
    '0066': { name: 'Card Data', tag: '66', decode: function (v, ctx) { return { children: localTlv(v, contextTags['66'], '66', ctx) }; } },
    '00E0': { name: 'Key Information Template', tag: 'E0', decode: function (v, ctx) { return { children: localTlv(v, contextTags['E0'], 'E0', ctx) }; } },
    '00CF': { name: 'Key Diversification Data', tag: 'CF', decode: decodeKdd },
    '9F7F': { name: 'Card Production Life Cycle Data (CPLC)', tag: '9F7F', decode: decodeCplcValue },
    '0042': { name: 'Issuer Identification Number (IIN)', tag: '42', decode: function (b) { return { value: hex(b) }; } },
    '0045': { name: 'Card Image Number (CIN)', tag: '45', decode: function (b) { return { value: hex(b) }; } },
    '00C1': { name: 'Sequence Counter of the default Key Version Number', tag: 'C1', decode: uintDecode },
    '00C2': { name: 'Confirmation Counter', tag: 'C2', decode: uintDecode },
    '0067': { name: 'Card Capability Information', tag: '67', decode: function (v, ctx) { return { children: tryGenericTlv(v, ctx) }; } },
    '5F50': { name: 'Security Domain Manager URL', tag: '5F50', decode: asciiOrHex },
    '2F00': { name: 'List of applications (EF.DIR content)', tag: null },
    'FF21': {
      name: 'Extended Card Resources Information (ETSI TS 102 226)', tag: 'FF21',
      decode: function (v, ctx) {
        return { children: localTlv(v, {
          '81': { name: 'Number of installed applications', decode: uintDecode },
          '82': { name: 'Free non-volatile memory', decode: uintDecode },
          '83': { name: 'Free volatile memory', decode: uintDecode },
        }, 'FF21', ctx) };
      },
    },
  };

  function decodeGetData(cmd, ctx) {
    const key = hb(cmd.p1) + hb(cmd.p2);
    const obj = GET_DATA_OBJECTS[key];
    let name = obj ? obj.name : null;
    if (!name && ctx && ctx.lookupTag) {
      const t = cmd.p1 === 0 ? hb(cmd.p2) : key;
      const d = ctx.lookupTag(t);
      if (d) name = d.name;
    }
    const out = [field('P1-P2', [cmd.p1, cmd.p2], name || 'Data object ' + key,
      { note: 'Tag of the requested data object' + (obj ? ' (GlobalPlatform)' : '') })];
    const m = splitMac(cmd);
    if (m.body.length) out.push(dataField('Command data', m.body, tryGenericTlv(m.body, ctx), { note: cmd.ins === 0xcb ? 'Tag list / search criteria (GET DATA odd INS)' : '' }));
    return withMac(out, m.macField);
  }

  function decodeGetDataResponse(data, sw, cmd, ctx) {
    if (!data || !data.length || !cmd) return null;
    const key = hb(cmd.p1) + hb(cmd.p2);
    const obj = GET_DATA_OBJECTS[key];
    if (!obj || !obj.decode) return null;
    if (obj.tag) {
      try {
        const nodes = Codec.decodeTlv(data, { skipPadding: false });
        if (nodes.length && nodes[0].tag === obj.tag) {
          return nodes.map(function (n) {
            const vb = Codec.hexToBytes(n.value);
            if (n.tag !== obj.tag) return ctx && ctx.describeElement ? ctx.describeElement(n.tag, vb) : field('Data element', vb, null, { tag: n.tag });
            const f = { name: obj.name, tag: n.tag, hex: n.value };
            Object.assign(f, obj.decode(vb, ctx) || {});
            return f;
          });
        }
      } catch (e) { /* fall through to raw */ }
    }
    const f = { name: obj.name, hex: hex(data), note: 'Response without the expected ' + (obj.tag || '') + ' tag; decoded as the raw value' };
    Object.assign(f, obj.decode(data, ctx) || {});
    return [f];
  }

  // ---------------------------------------------------------------- GET STATUS (GPC 11.4)
  const GET_STATUS_P1 = {
    0x80: 'Issuer Security Domain only',
    0x40: 'Applications, including Security Domains',
    0x20: 'Executable Load Files only',
    0x10: 'Executable Load Files and their Executable Modules',
  };
  const GET_STATUS_DATA_TAGS = {
    '4F': { name: 'AID (search qualifier)', format: 'b',
      decode: function (b) { return b.length ? aidDecode(b) : { value: '(empty)', note: 'Empty AID: all entries of the selected type' }; } },
    '5C': { name: 'Tag list', format: 'b',
      decode: function (b) {
        const ts = [];
        let p = 0;
        while (p < b.length) {
          let q = p + 1;
          if ((b[p] & 0x1f) === 0x1f) { while (q < b.length && (b[q] & 0x80)) q++; q++; }
          const t = hex(b.subarray(p, Math.min(q, b.length)));
          ts.push(t + (E3_TAGS[t] ? ' (' + E3_TAGS[t].name + ')' : ''));
          p = q;
        }
        return { value: ts.join(', ') };
      } },
  };

  function decodeGetStatus(cmd, ctx) {
    const m = splitMac(cmd);
    const p2bits = [];
    p2bits.push(cmd.p2 & 0x02 ? 'Response in TLV format (E3 entries)' : 'Response in deprecated format');
    p2bits.push(cmd.p2 & 0x01 ? 'Get next occurrence(s)' : 'Get first or all occurrence(s)');
    const out = [
      field('P1', [cmd.p1], GET_STATUS_P1[cmd.p1] || 'RFU', GET_STATUS_P1[cmd.p1] ? null : { severity: 'warn', note: 'P1 must be 80, 40, 20 or 10' }),
      field('P2', [cmd.p2], p2bits.join('; '), (cmd.p2 & 0xfc) ? { severity: 'warn', note: 'b8-b3 are RFU' } : null),
    ];
    out.push(dataField('Search criteria', m.body, localTlv(m.body, GET_STATUS_DATA_TAGS, null, ctx)));
    return withMac(out, m.macField);
  }

  function registryEntryFields(nodes, p1, ctx) {
    // Decide app vs SD from privileges b8 when P1 = 40.
    let kind = lcsKindFromP1(p1);
    if (kind === 'appOrSd') {
      const pr = nodes.find(function (n) { return n.tag === 'C5'; });
      if (pr && pr.value.length >= 2) kind = (parseInt(pr.value.slice(0, 2), 16) & 0x80) ? 'sd' : 'app';
    }
    return nodes.map(function (n) {
      if (n.tag === '9F70') {
        const f = { name: 'Life Cycle State', tag: n.tag, hex: n.value };
        return Object.assign(f, lcsDecode(Codec.hexToBytes(n.value), kind));
      }
      return describeNodes([n], null, E3_TAGS, 'E3', ctx)[0];
    });
  }

  function decodeGetStatusResponse(data, sw, cmd, ctx) {
    if (!data || !data.length) return null;
    const p1 = cmd ? cmd.p1 : null;
    const tlvFormat = cmd ? !!(cmd.p2 & 0x02) : data[0] === 0xe3;
    if (tlvFormat || data[0] === 0xe3) {
      let nodes;
      try { nodes = Codec.decodeTlv(data, { skipPadding: false }); } catch (e) {
        return [err('GET STATUS response', data, 'Malformed TLV: ' + e.message)];
      }
      let i = 0;
      return nodes.map(function (n) {
        if (n.tag !== 'E3') return ctx && ctx.describeElement ? ctx.describeElement(n.tag, Codec.hexToBytes(n.value)) : field('Data element', n.value, null, { tag: n.tag });
        i++;
        const children = registryEntryFields(n.children || [], p1, ctx);
        const aid = (n.children || []).find(function (c) { return c.tag === '4F'; });
        return { name: 'GlobalPlatform Registry Entry ' + i, tag: 'E3', hex: n.value, value: aid ? aid.value : undefined, children: children };
      });
    }
    // Deprecated format (GPC 11.4.3.2)
    const out = [];
    let p = 0;
    let i = 0;
    while (p < data.length) {
      i++;
      const start = p;
      const ch = [];
      const al = data[p++];
      if (p + al + 2 > data.length) { out.push(err('Entry ' + i, data.subarray(start), 'Truncated entry')); break; }
      const aid = data.subarray(p, p + al); p += al;
      ch.push(Object.assign(field('AID', aid), aidDecode(aid)));
      const lcsB = data.subarray(p, p + 1); p++;
      const privB = data.subarray(p, p + 1); p++;
      let kind = lcsKindFromP1(p1);
      if (kind === 'appOrSd') kind = privB[0] & 0x80 ? 'sd' : 'app';
      ch.push(Object.assign(field('Life Cycle State', lcsB), lcsDecode(lcsB, kind)));
      ch.push(privilegesField('Privileges', privB));
      if (p1 === 0x10) {
        if (p >= data.length) { ch.push(err('Number of Executable Modules', [], 'Missing')); out.push(dataField('Entry ' + i, data.subarray(start, p), ch)); break; }
        const nm = data[p++];
        ch.push(field('Number of Executable Modules', [nm], String(nm)));
        for (let k = 0; k < nm; k++) {
          if (p >= data.length || p + 1 + data[p] > data.length) { ch.push(err('Executable Module AID', data.subarray(p), 'Truncated')); p = data.length; break; }
          const ml = data[p++];
          const mod = data.subarray(p, p + ml); p += ml;
          ch.push(Object.assign(field('Executable Module AID ' + (k + 1), mod), aidDecode(mod)));
        }
      }
      out.push(dataField('Entry ' + i, data.subarray(start, p), ch, { value: hex(aid) }));
    }
    return out;
  }

  // ---------------------------------------------------------------- INSTALL (GPC 11.5)
  const INSTALL_P1_BITS = [
    [0x02, 'load'], [0x04, 'install'], [0x08, 'make selectable'],
    [0x10, 'extradition'], [0x20, 'personalization'], [0x40, 'registry update'],
  ];
  function installVariant(p1) {
    const parts = INSTALL_P1_BITS.filter(function (x) { return p1 & x[0]; }).map(function (x) { return x[1]; });
    if (!parts.length) return 'RFU';
    if (parts.length === 1) return 'for ' + parts[0];
    return 'for ' + parts.slice(0, -1).join(', ') + ' and ' + parts[parts.length - 1];
  }
  const INSTALL_P1_SPEC = [[
    { mask: 0x80, text: 'More INSTALL commands follow' },
    { mask: 0x40, text: 'For registry update' },
    { mask: 0x20, text: 'For personalization' },
    { mask: 0x10, text: 'For extradition' },
    { mask: 0x08, text: 'For make selectable' },
    { mask: 0x04, text: 'For install' },
    { mask: 0x02, text: 'For load' },
    { mask: 0x01, rfu: true },
  ]];

  const INSTALL_PARAM_TAGS = {
    'C9': { name: 'Application Specific Parameters', format: 'b' },
    'EF': { name: 'System Specific Parameters', format: 'b' },
    'EA': { name: 'UICC System Specific Parameters (ETSI TS 102 226)', format: 'b' },
    'CA': { name: 'SIM file access and toolkit application specific parameters (ETSI TS 102 226)', format: 'b' },
    'C6': SYS_PARAM_TAGS['C6'], 'C7': SYS_PARAM_TAGS['C7'], 'C8': SYS_PARAM_TAGS['C8'],
  };
  const LOAD_PARAM_TAGS = {
    'EF': { name: 'System Specific Parameters', format: 'b' },
  };

  const LAYOUTS = {
    load: [['Executable Load File AID', 'aid'], ['Security Domain AID', 'aid'], ['Load File Data Block Hash', 'hash'], ['Load Parameters', 'loadparams'], ['Load Token', 'token']],
    install: [['Executable Load File AID', 'aid'], ['Executable Module AID', 'aid'], ['Application AID', 'aid'], ['Privileges', 'priv'], ['Install Parameters', 'installparams'], ['Install Token', 'token']],
    makesel: [['(empty)', 'empty'], ['(empty)', 'empty'], ['Application AID', 'aid'], ['Privileges', 'priv'], ['Make Selectable Parameters', 'installparams'], ['Make Selectable Token', 'token']],
    extradition: [['Security Domain AID', 'aid'], ['(empty)', 'empty'], ['Application or Executable Load File AID', 'aid'], ['(empty)', 'empty'], ['Extradition Parameters', 'installparams'], ['Extradition Token', 'token']],
    registry: [['Security Domain AID', 'aid'], ['(empty)', 'empty'], ['Application AID', 'aid'], ['Privileges', 'priv'], ['Registry Update Parameters', 'installparams'], ['Registry Update Token', 'token']],
    perso: [['(empty)', 'empty'], ['(empty)', 'empty'], ['Application AID', 'aid'], ['(empty)', 'empty'], ['(empty)', 'empty'], ['(empty)', 'empty']],
  };

  function parseLvFields(body, layout, ctx) {
    const out = [];
    let p = 0;
    for (const [name, kind] of layout) {
      if (p >= body.length) {
        out.push(err(name, [], 'Missing length field (data too short)'));
        return out;
      }
      let lenInfo = { len: body[p], next: p + 1 };
      // Parameter / token / hash fields may use BER length encoding (81 xx / 82 xx xx) for long values.
      if ((kind === 'installparams' || kind === 'loadparams' || kind === 'token' || kind === 'hash') && (body[p] === 0x81 || body[p] === 0x82)) {
        const b = berLen(body, p);
        if (b && b.next + b.len <= body.length) lenInfo = b;
      }
      const lenBytes = body.subarray(p, lenInfo.next);
      const end = lenInfo.next + lenInfo.len;
      if (end > body.length) {
        out.push(err(name, body.subarray(p), 'Length ' + lenInfo.len + ' exceeds remaining data (' + (body.length - lenInfo.next) + ' bytes)'));
        return out;
      }
      const v = body.subarray(lenInfo.next, end);
      let f;
      const lenNote = 'Length ' + hex(lenBytes) + ' = ' + lenInfo.len;
      if (kind === 'empty') {
        f = field(name === '(empty)' ? 'Empty field' : name, lenBytes, lenInfo.len ? null : '00',
          lenInfo.len ? { severity: 'warn', note: 'Expected length 00 for this variant' } : { note: 'Length 00 (no value) for this variant' });
        if (lenInfo.len) f.children = [field('Value', v)];
      } else if (lenInfo.len === 0) {
        f = field(name, lenBytes, '(not present)', { note: lenNote });
      } else if (kind === 'aid') {
        f = Object.assign(field(name, v, null, { note: lenNote }), aidDecode(v));
        if (f.note !== lenNote) f.note = lenNote + '. ' + f.note;
      } else if (kind === 'priv') {
        f = privilegesField(name, v);
      } else if (kind === 'hash') {
        const alg = { 20: 'SHA-1', 32: 'SHA-256', 48: 'SHA-384', 64: 'SHA-512' }[v.length];
        f = field(name, v, null, { note: lenNote + (alg ? ' (' + alg + ' size)' : '') });
      } else if (kind === 'installparams') {
        f = dataField(name, v, localTlv(v, INSTALL_PARAM_TAGS, null, ctx), { note: lenNote });
      } else if (kind === 'loadparams') {
        f = dataField(name, v, localTlv(v, LOAD_PARAM_TAGS, null, ctx), { note: lenNote });
      } else if (kind === 'token') {
        f = field(name, v, null, { note: lenNote + '. Signature by the Token Verification SD / Card Issuer over P1, P2, Lc and the preceding data fields (GPC Annex C.4)' });
      } else {
        f = field(name, v, null, { note: lenNote });
      }
      out.push(f);
      p = end;
    }
    if (p < body.length) out.push(field('Unexpected trailing data', body.subarray(p), null, { severity: 'warn', note: 'Data after the last defined field' }));
    return out;
  }

  function decodeInstall(cmd, ctx) {
    const m = splitMac(cmd);
    const variant = installVariant(cmd.p1);
    const p1f = U.bitmapField('P1', [cmd.p1], INSTALL_P1_SPEC);
    p1f.value = variant + (cmd.p1 & 0x80 ? ' (more INSTALL commands follow)' : '');
    const p2Names = { 0x00: 'No information provided', 0x01: 'Beginning of the combined Load, Install and Make Selectable process', 0x02: 'End of the combined Load, Install and Make Selectable process' };
    const out = [
      field('Command', null, 'INSTALL [' + variant + ']'),
      p1f,
      field('P2', [cmd.p2], p2Names[cmd.p2] || 'RFU', p2Names[cmd.p2] === undefined ? { severity: 'warn' } : null),
    ];
    let layout = null;
    const p1 = cmd.p1;
    if (p1 & 0x02) layout = LAYOUTS.load;
    else if (p1 & 0x04) layout = LAYOUTS.install;
    else if (p1 & 0x08) layout = LAYOUTS.makesel;
    else if (p1 & 0x10) layout = LAYOUTS.extradition;
    else if (p1 & 0x40) layout = LAYOUTS.registry;
    else if (p1 & 0x20) layout = LAYOUTS.perso;
    if (layout) out.push(dataField('Command data', m.body, parseLvFields(m.body, layout, ctx), { value: 'INSTALL [' + variant + '] data' }));
    else if (m.body.length) out.push(field('Command data', m.body, null, { severity: 'warn', note: 'Unknown INSTALL variant' }));
    return withMac(out, m.macField);
  }

  function decodeInstallResponse(data, sw, cmd) {
    if (!data || !data.length) return null;
    // Response: one byte '00' or receipt data: length + receipt, length + confirmation data (GPC 11.5.3.1).
    if (data.length === 1 && data[0] === 0x00) return [field('Response data', data, 'No additional data (00)')];
    const out = [];
    const rl = data[0];
    if (1 + rl <= data.length) {
      out.push(field('Receipt', data.subarray(1, 1 + rl), null, { note: 'Length ' + rl }));
      if (1 + rl < data.length) out.push(dataField('Confirmation data', data.subarray(1 + rl)));
      return out;
    }
    return [field('Response data', data, null, { severity: 'warn', note: 'Unexpected format' })];
  }

  // ---------------------------------------------------------------- LOAD (GPC 11.6)
  const CAP_COMPONENTS = { 1: 'Header', 2: 'Directory', 3: 'Applet', 4: 'Import', 5: 'Constant Pool', 6: 'Class', 7: 'Method', 8: 'Static Field', 9: 'Reference Location', 10: 'Export', 11: 'Descriptor', 12: 'Debug' };

  function decodeLoad(cmd, ctx) {
    const m = splitMac(cmd);
    const out = [
      field('P1', [cmd.p1], cmd.p1 & 0x80 ? 'Last block' : 'More blocks', (cmd.p1 & 0x7f) ? { severity: 'warn', note: 'b7-b1 are RFU' } : null),
      field('P2', [cmd.p2], 'Block number ' + cmd.p2),
    ];
    const b = m.body;
    const ch = [];
    let p = 0;
    while (p < b.length) {
      const t = b[p];
      if (t === 0xe2 || t === 0xc4) {
        const l = berLen(b, p + 1);
        if (!l) { ch.push(err('Malformed length', b.subarray(p), 'Cannot read length')); break; }
        if (t === 0xe2) {
          const end = Math.min(l.next + l.len, b.length);
          const v = b.subarray(l.next, end);
          ch.push(dataField('DAP Block', b.subarray(p, end), localTlv(v, contextTags['E2'], 'E2', ctx), { tag: 'E2' }));
          p = end;
          continue;
        }
        const v = b.subarray(l.next);
        const f = field('Load File Data Block', v, null, { tag: 'C4', note: 'Total length ' + l.len + ' bytes' + (l.len > v.length ? '; continues in subsequent LOAD commands' : '') });
        if (v.length && CAP_COMPONENTS[v[0]]) f.note += '. Starts with CAP component tag ' + hb(v[0]) + ' (' + CAP_COMPONENTS[v[0]] + ' component)';
        if (l.len < v.length) { f.hex = hex(v.subarray(0, l.len)); ch.push(f); ch.push(field('Unexpected trailing data', v.subarray(l.len), null, { severity: 'warn' })); }
        else ch.push(f);
        p = b.length;
      } else {
        ch.push(field('Load File Data Block (continued)', b.subarray(p), null, { note: 'Continuation of the C4 value from a previous LOAD block' }));
        p = b.length;
      }
    }
    out.push(dataField('Command data', b, ch));
    return withMac(out, m.macField);
  }

  // ---------------------------------------------------------------- PUT KEY (GPC 11.8)
  function decodePutKey(cmd, ctx) {
    const m = splitMac(cmd);
    const kvn = cmd.p1 & 0x7f;
    const out = [
      field('P1', [cmd.p1], (cmd.p1 & 0x80 ? 'More PUT KEY commands follow; ' : 'Last (or only) command; ') +
        (kvn === 0 ? 'KVN 0: add new key(s)' : 'replace key(s) with Key Version Number ' + kvn)),
      field('P2', [cmd.p2], (cmd.p2 & 0x80 ? 'Multiple keys' : 'Single key') + ', Key Identifier ' + (cmd.p2 & 0x7f)),
    ];
    const b = m.body;
    const ch = [];
    if (!b.length) { out.push(err('Command data', b, 'PUT KEY requires data')); return withMac(out, m.macField); }
    ch.push(field('New Key Version Number', [b[0]], String(b[0])));
    let p = 1;
    let n = 0;
    while (p < b.length) {
      n++;
      const start = p;
      const kc = [];
      const kt = b[p++];
      if (kt === 0xff) {
        ch.push(field('Key ' + n + ' (extended format)', b.subarray(start), null, { note: 'Extended key format (key type FF, GPC 2.3 11.8.2.3): the remaining data (extended key type, key data, KCV, key usage / access) is not decoded here; shown raw' }));
        p = b.length;
        break;
      }
      kc.push(field('Key Type', [kt], keyTypeName(kt)));
      const l = berLen(b, p);
      if (!l || l.next + l.len > b.length) { kc.push(err('Key data', b.subarray(p), 'Length exceeds remaining data')); ch.push(dataField('Key ' + n, b.subarray(start), kc, { severity: 'error' })); p = b.length; break; }
      const kd = b.subarray(l.next, l.next + l.len);
      if (kt === 0x88 && kd.length >= 1 && kd[0] <= kd.length - 1 && kd[0] > 0) {
        kc.push(field('Key length', [kd[0]], kd[0] + ' bytes (' + kd[0] * 8 + '-bit AES)', { note: 'For AES the key data value starts with the actual key length' }));
        kc.push(field('Encrypted key', kd.subarray(1), null, { note: 'Encrypted with the session DEK / key encryption key' }));
      } else {
        kc.push(field('Key data', kd, null, { note: 'Length ' + l.len + (kt >= 0x80 && kt <= 0x88 ? '; encrypted with the DEK' : '') }));
      }
      p = l.next + l.len;
      if (p >= b.length) { kc.push(err('KCV length', [], 'Missing key check value length')); ch.push(dataField('Key ' + n, b.subarray(start), kc)); break; }
      const kcvLen = b[p++];
      if (p + kcvLen > b.length) { kc.push(err('Key check value', b.subarray(p), 'Truncated')); ch.push(dataField('Key ' + n, b.subarray(start), kc)); p = b.length; break; }
      kc.push(field('Key check value', b.subarray(p, p + kcvLen), kcvLen ? null : '(none)', { note: 'Length ' + kcvLen }));
      p += kcvLen;
      ch.push(dataField('Key ' + n, b.subarray(start, p), kc, { value: keyTypeName(kt).split(' (')[0] }));
    }
    out.push(dataField('Command data', b, ch, { value: n + ' key(s)' }));
    return withMac(out, m.macField);
  }

  function decodePutKeyResponse(data) {
    if (!data || !data.length) return null;
    const out = [field('Key Version Number', [data[0]], String(data[0]))];
    const rest = data.subarray(1);
    if (rest.length) out.push(field('Key check values', rest, null, { note: 'Concatenated KCVs of the keys (typically 3 bytes each)' }));
    return out;
  }

  // ---------------------------------------------------------------- SET STATUS (GPC 11.10)
  function decodeSetStatus(cmd, ctx) {
    const m = splitMac(cmd);
    const p1Names = { 0x80: 'Issuer Security Domain (card life cycle)', 0x40: 'Application or Supplementary Security Domain', 0x60: 'Security Domain and its associated Applications' };
    let lcs;
    if (cmd.p1 === 0x80) lcs = lcsDecode([cmd.p2], 'card');
    else if (cmd.p1 === 0x40) lcs = lcsDecode([cmd.p2], 'appOrSd');
    else if (cmd.p1 === 0x60) lcs = lcsDecode([cmd.p2], 'sd');
    else lcs = lcsDecode([cmd.p2], null);
    const out = [
      field('P1', [cmd.p1], p1Names[cmd.p1] || 'RFU', p1Names[cmd.p1] ? null : { severity: 'warn' }),
      field('P2', [cmd.p2], lcs.value, { note: 'Life cycle state to set' }),
    ];
    if (m.body.length) out.push(Object.assign(field('Target AID', m.body), aidDecode(m.body)));
    return withMac(out, m.macField);
  }

  // ---------------------------------------------------------------- STORE DATA (GPC 11.11)
  const STORE_DATA_P1_SPEC = [[
    { mask: 0x80, text: 'Block', values: { 0x00: 'more blocks follow', 0x80: 'last block' } },
    { mask: 0x60, text: 'Encryption', values: { 0x00: 'no general encryption information or non-encrypted data', 0x20: 'application dependent encryption', 0x40: 'RFU', 0x60: 'encrypted data' } },
    { mask: 0x18, text: 'Data structure', values: { 0x00: 'no general data structure information', 0x08: 'DGI format', 0x10: 'BER-TLV format', 0x18: 'RFU' } },
    { mask: 0x06, rfu: true },
    { mask: 0x01, text: 'Response data (GP 2.3; RFU before)', values: { 0x00: 'not expected', 0x01: 'expected' } },
  ]];

  function dgiNote(dgi) {
    const hi = dgi >> 8;
    const lo = dgi & 0xff;
    if (hi >= 0x01 && hi <= 0x1e && lo >= 0x01) return 'EMV CPS: record ' + lo + ' of SFI ' + hi;
    const known = {
      0x8000: 'EMV CPS: DES keys (encrypted)',
      0x9000: 'EMV CPS: key check values of DGI 8000 keys',
      0x8010: 'EMV CPS: offline PIN block (encrypted)',
      0x9010: 'EMV CPS: PIN try limit / PIN try counter',
      0x8201: 'EMV CPS: ICC RSA private key CRT q^-1 mod p (encrypted)',
      0x8202: 'EMV CPS: ICC RSA private key CRT d mod (q-1) (encrypted)',
      0x8203: 'EMV CPS: ICC RSA private key CRT d mod (p-1) (encrypted)',
      0x8204: 'EMV CPS: ICC RSA private key CRT prime q (encrypted)',
      0x8205: 'EMV CPS: ICC RSA private key CRT prime p (encrypted)',
    };
    if (known[dgi]) return known[dgi];
    if (hi & 0x80) return 'DGI 8xxx: by EMV CPS convention, encrypted data';
    return null;
  }

  function cleanTlv(bytes) {
    try {
      const nodes = Codec.decodeTlv(bytes, { skipPadding: false });
      return nodes.length > 0;
    } catch (e) { return false; }
  }

  function parseDgis(b, ctx) {
    const out = [];
    let p = 0;
    while (p < b.length) {
      const start = p;
      if (p + 3 > b.length) { out.push(err('Truncated DGI', b.subarray(p), 'Need 2-byte DGI and length')); break; }
      const dgi = (b[p] << 8) | b[p + 1];
      p += 2;
      let len;
      if (b[p] === 0xff) {
        if (p + 3 > b.length) { out.push(err('DGI ' + hex(b.subarray(start, start + 2)), b.subarray(start), 'Truncated 3-byte length')); break; }
        len = (b[p + 1] << 8) | b[p + 2];
        p += 3;
      } else len = b[p++];
      const avail = b.length - p;
      const v = b.subarray(p, p + Math.min(len, avail));
      const dh = hex(b.subarray(start, start + 2));
      const f = field('DGI ' + dh, v, null, { note: [dgiNote(dgi), 'Length ' + len].filter(Boolean).join('. ') });
      if (len > avail) { f.severity = 'warn'; f.note += '; only ' + avail + ' bytes in this block (continues in next STORE DATA)'; }
      if (!(dgi & 0x8000) && v.length && len <= avail && cleanTlv(v)) f.children = tryGenericTlv(v, ctx);
      out.push(f);
      p += Math.min(len, avail);
    }
    return out;
  }

  function decodeStoreData(cmd, ctx) {
    const m = splitMac(cmd);
    const p1f = optionField('P1', cmd.p1, STORE_DATA_P1_SPEC);
    const out = [p1f, field('P2', [cmd.p2], 'Block number ' + cmd.p2)];
    const structure = cmd.p1 & 0x18;
    const encrypted = (cmd.p1 & 0x60) === 0x60;
    let ch = [];
    if (structure === 0x08) ch = parseDgis(m.body, ctx);
    else if (structure === 0x10 && !encrypted) ch = tryGenericTlv(m.body, ctx);
    out.push(dataField('Command data', m.body, ch, encrypted && structure !== 0x08 ? { note: 'Encrypted data' } : null));
    return withMac(out, m.macField);
  }

  // ---------------------------------------------------------------- INITIALIZE UPDATE (GPC E.5.1 / Amd D 7.1)
  function decodeInitUpdate(cmd) {
    const d = cmd.data || new Uint8Array(0);
    const out = [
      field('P1', [cmd.p1], cmd.p1 === 0 ? 'Key Version Number 0: first available key set' : 'Key Version Number ' + cmd.p1),
      field('P2', [cmd.p2], 'Key Identifier ' + cmd.p2 + (cmd.p2 === 0 ? ' (default)' : '')),
    ];
    const f = field('Host challenge', d, null, { note: d.length + ' bytes' });
    if (d.length !== 8 && d.length !== 16) { f.severity = 'warn'; f.note = 'Host challenge should be 8 bytes (16 in SCP03 S16 mode)'; }
    out.push(f);
    return out;
  }

  function decodeInitUpdateResponse(data) {
    if (!data || !data.length) return null;
    const out = [];
    if (data.length < 12) return [err('INITIALIZE UPDATE response', data, 'Too short (expected 28, 29/32 or 45/48 bytes)')];
    const kdd = data.subarray(0, 10);
    out.push(Object.assign(field('Key diversification data', kdd), decodeKdd(kdd)));
    out.push(field('Key Version Number', [data[10]], String(data[10])));
    const scp = data[11];
    out.push(field('Secure Channel Protocol identifier', [scp], 'SCP' + String(scp).padStart(2, '0')));
    const rest = data.subarray(12);
    if (scp === 0x02 && data.length === 28) {
      out.push(field('Sequence counter', data.subarray(12, 14), String(U.uint(data.subarray(12, 14)))));
      out.push(field('Card challenge', data.subarray(14, 20)));
      out.push(field('Card cryptogram', data.subarray(20, 28)));
    } else if (scp === 0x01 && data.length === 28) {
      out.push(field('Card challenge', data.subarray(12, 20)));
      out.push(field('Card cryptogram', data.subarray(20, 28)));
    } else if (scp === 0x03 && [29, 32, 45, 48].indexOf(data.length) >= 0) {
      const i = data[12];
      out.push(scpIField(0x03, i));
      const n = data.length >= 45 ? 16 : 8;
      if (((i & 0x01) ? 16 : 8) !== n) out[out.length - 1].note += '. Response length does not match the S8/S16 mode bit';
      out.push(field('Card challenge', data.subarray(13, 13 + n)));
      out.push(field('Card cryptogram', data.subarray(13 + n, 13 + 2 * n)));
      if (data.length === 13 + 2 * n + 3) out.push(field('Sequence counter', data.subarray(13 + 2 * n), String(U.uint(data.subarray(13 + 2 * n))),
        { note: 'Present when the card challenge is pseudo-random' }));
    } else {
      out.push(field('Remaining data', rest, null, { severity: 'warn', note: 'Unexpected length ' + data.length + ' for SCP' + hb(scp) + ' (SCP01/02: 28, SCP03: 29/32, S16: 45/48)' }));
    }
    return out;
  }

  // ---------------------------------------------------------------- EXTERNAL AUTHENTICATE / SCP11 MUTUAL AUTHENTICATE (INS 82)
  const SCP11_TAGS = {
    'A6': { name: 'Control Reference Template (key agreement)', format: 'b' },
    '5F49': { name: 'Ephemeral public key (ECKA)', format: 'b' },
    '86': { name: 'Receipt', format: 'b' },
  };
  const SCP11_CRT_TAGS = {
    '90': { name: 'SCP identifier and parameters', format: 'b',
      decode: function (b) { return { value: b.length === 2 ? 'SCP' + hb(b[0]) + ', i=' + hb(b[1]) : hex(b) }; } },
    '95': { name: 'Key usage qualifier', format: 'b' },
    '80': { name: 'Key type', format: 'b', decode: function (b) { return { value: b.length === 1 ? keyTypeName(b[0]) : hex(b) }; } },
    '81': { name: 'Session key length', format: 'b', decode: function (b) { return { value: U.uint(b) + ' bytes' }; } },
    '84': { name: 'Host and card ID', format: 'b' },
  };
  function scp11Tlv(bytes, ctx) {
    let nodes;
    try { nodes = Codec.decodeTlv(bytes, { skipPadding: false }); } catch (e) { return [err('Malformed TLV', bytes, e.message)]; }
    return nodes.map(function (n) {
      const f = describeNodes([n], null, SCP11_TAGS, null, ctx)[0];
      if (n.tag === 'A6') f.children = describeNodes(n.children || [], null, SCP11_CRT_TAGS, 'A6', ctx);
      return f;
    });
  }

  function decodeExtAuth(cmd, ctx) {
    const d = cmd.data || new Uint8Array(0);
    if (!cmd.secureMessaging && d.length && d[0] === 0xa6) {
      return [
        field('Command', null, 'MUTUAL AUTHENTICATE (SCP11, Amendment F)'),
        field('P1', [cmd.p1], 'Key Version Number ' + cmd.p1),
        field('P2', [cmd.p2], 'Key Identifier ' + cmd.p2),
        dataField('Command data', d, scp11Tlv(d, ctx)),
      ];
    }
    const out = [
      securityLevelField('P1 (security level)', cmd.p1),
      field('P2', [cmd.p2], cmd.p2 === 0 ? 'Reference control parameter (00)' : 'RFU', cmd.p2 ? { severity: 'warn', note: 'P2 should be 00' } : null),
    ];
    if (!cmd.secureMessaging) out.push(field('Note', null, null, { severity: 'warn', note: 'EXTERNAL AUTHENTICATE is always sent with C-MAC (CLA 84)' }));
    if (d.length === 16 || d.length === 32) {
      const n = d.length / 2;
      out.push(field('Host cryptogram', d.subarray(0, n)));
      out.push(field('C-MAC', d.subarray(n)));
    } else out.push(field('Command data', d, null, { severity: 'warn', note: 'Expected host cryptogram (8) + C-MAC (8)' }));
    return out;
  }

  function decodeScp11Response(data, sw, cmd, ctx) {
    if (!data || !data.length) return null;
    if (data[0] === 0x5f) return scp11Tlv(data, ctx);
    return null;
  }

  function decodeIntAuth(cmd, ctx) {
    const d = cmd.data || new Uint8Array(0);
    return [
      field('Command', null, 'INTERNAL AUTHENTICATE (SCP11, Amendment F)'),
      field('P1', [cmd.p1], 'Key Version Number ' + cmd.p1),
      field('P2', [cmd.p2], 'Key Identifier ' + cmd.p2),
      dataField('Command data', d, scp11Tlv(d, ctx)),
    ];
  }

  function decodePso(cmd, ctx) {
    const m = splitMac(cmd);
    return withMac([
      field('P1', [cmd.p1], 'Key Version Number ' + cmd.p1),
      field('P2', [cmd.p2], 'Key Identifier ' + (cmd.p2 & 0x7f), { note: 'SCP11 certificate upload (Amendment F); b8 may flag further certificates of a chain' }),
      dataField('Certificate data', m.body, m.body.length ? tryGenericTlv(m.body, ctx) : []),
    ], m.macField);
  }

  // ---------------------------------------------------------------- R-MAC session (SCP02, GPC Appendix E)
  function decodeBeginRmac(cmd) {
    const m = splitMac(cmd);
    const out = [securityLevelField('P1 (R-MAC security level)', cmd.p1), field('P2', [cmd.p2], null, { note: 'Reference control parameter; coding not decoded here (see GPC Appendix E, BEGIN R-MAC SESSION)' })];
    if (m.body.length) out.push(field('Data', m.body, null, { note: 'Data included in the R-MAC computation' }));
    return withMac(out, m.macField);
  }
  function decodeEndRmac(cmd) {
    const m = splitMac(cmd);
    const out = p1p2Raw(cmd);
    out[1].note = 'Reference control parameter; coding not decoded here (see GPC Appendix E, END R-MAC SESSION)';
    if (m.body.length) out.push(field('Data', m.body));
    return withMac(out, m.macField);
  }
  function decodeEndRmacResponse(data) {
    if (!data || !data.length) return null;
    return [field('R-MAC', data, null, { note: 'R-MAC of the session' })];
  }

  // ---------------------------------------------------------------- Command matching (ranked by the core)
  // GET DATA (80 CA): applies to the GlobalPlatform data objects only; EMV objects go to the EMV
  // module and unknown tags to the generic ISO GET DATA.
  function matchGetData(cmd) {
    return Object.prototype.hasOwnProperty.call(GET_DATA_OBJECTS, hb(cmd.p1) + hb(cmd.p2)) ? 3 : false;
  }
  // Most recent previous command of the trace, skipping GET RESPONSE.
  function previousCommand(ctx) {
    const h = ctx && Array.isArray(ctx.history) ? ctx.history : [];
    for (let i = h.length - 1; i >= 0; i--) if (h[i] && h[i].ins !== 0xc0) return h[i];
    return null;
  }
  // EXTERNAL AUTHENTICATE (80/84 82): strongest right after INITIALIZE UPDATE; CLA 84 with
  // host cryptogram + C-MAC (16 bytes, SCP02 / SCP03 S8) is also typical.
  function matchExtAuth(cmd, ctx) {
    const prev = previousCommand(ctx);
    if (prev && prev.ins === 0x50 && (prev.cla & 0x80)) return 5;
    if ((cmd.cla & 0x0c) === 0x04 && cmd.data && cmd.data.length === 16) return 3;
    return true;
  }

  // ---------------------------------------------------------------- Commands
  const commands = [
    { ins: 0xe4, cla: 'proprietary', name: 'DELETE', source: 'GPC 11.2', decode: decodeDelete,
      statusWords: { '6200': 'Application has been logically deleted', '6581': 'Memory failure', '6A80': 'Incorrect values in command data', '6A82': 'Application not found', '6A88': 'Referenced data not found', '6985': 'Conditions of use not satisfied' } },
    { ins: 0xca, cla: 'proprietary', name: 'GET DATA', source: 'GPC 11.3', match: matchGetData, decode: decodeGetData, decodeResponse: decodeGetDataResponse,
      statusWords: { '6A88': 'Referenced data not found' } },
    { ins: 0xcb, cla: 'proprietary', name: 'GET DATA', source: 'GPC 11.3', decode: decodeGetData, decodeResponse: decodeGetDataResponse,
      statusWords: { '6A88': 'Referenced data not found' } },
    { ins: 0xf2, cla: 'proprietary', name: 'GET STATUS', source: 'GPC 11.4', decode: decodeGetStatus, decodeResponse: decodeGetStatusResponse,
      statusWords: { '6310': 'More data available (issue GET STATUS with P2 b1 = 1)', '6A88': 'Referenced data not found', '6A80': 'Incorrect values in command data', '6A81': 'Function not supported (e.g. TLV format not supported)' } },
    { ins: 0xe6, cla: 'proprietary', name: 'INSTALL', source: 'GPC 11.5', decode: decodeInstall, decodeResponse: decodeInstallResponse,
      statusWords: { '6581': 'Memory failure', '6A80': 'Incorrect parameters in data field', '6A84': 'Not enough memory space', '6A88': 'Referenced data not found', '6985': 'Conditions of use not satisfied' } },
    { ins: 0xe8, cla: 'proprietary', name: 'LOAD', source: 'GPC 11.6', decode: decodeLoad,
      statusWords: { '6581': 'Memory failure', '6A84': 'Not enough memory space', '6985': 'Conditions of use not satisfied' } },
    { ins: 0xd8, cla: 'proprietary', name: 'PUT KEY', source: 'GPC 11.8', decode: decodePutKey, decodeResponse: decodePutKeyResponse,
      statusWords: { '6581': 'Memory failure', '6A84': 'Not enough memory space', '6A88': 'Referenced data not found', '9484': 'Algorithm not supported', '9485': 'Invalid key check value' } },
    { ins: 0xf0, cla: 'proprietary', name: 'SET STATUS', source: 'GPC 11.10', decode: decodeSetStatus,
      statusWords: { '6A80': 'Incorrect values in command data', '6A88': 'Referenced data not found', '6985': 'Conditions of use not satisfied (transition not allowed)' } },
    { ins: 0xe2, cla: 'proprietary', name: 'STORE DATA', source: 'GPC 11.11', decode: decodeStoreData,
      statusWords: { '6A80': 'Incorrect values in command data', '6A84': 'Not enough memory space', '6A88': 'Referenced data not found' } },
    { ins: 0x50, cla: 'proprietary', name: 'INITIALIZE UPDATE', source: 'GPC E.5.1 / Amendment D 7.1', decode: decodeInitUpdate, decodeResponse: decodeInitUpdateResponse,
      statusWords: { '6A88': 'Referenced data not found (key set / Key Version Number not found)', '6985': 'Conditions of use not satisfied' } },
    { ins: 0x82, cla: 'proprietary', name: 'EXTERNAL AUTHENTICATE', source: 'GPC E.5.2 / Amendment D 7.2 (SCP11 MUTUAL AUTHENTICATE: Amendment F)', match: matchExtAuth, decode: decodeExtAuth, decodeResponse: decodeScp11Response,
      statusWords: { '6300': 'Authentication of host cryptogram failed', '6982': 'Security status not satisfied' } },
    { ins: 0x88, cla: 'proprietary', name: 'INTERNAL AUTHENTICATE (SCP11)', source: 'Amendment F', decode: decodeIntAuth, decodeResponse: decodeScp11Response },
    { ins: 0x2a, cla: 'proprietary', name: 'PERFORM SECURITY OPERATION (SCP11)', source: 'Amendment F', decode: decodePso },
    { ins: 0x7a, cla: 'proprietary', name: 'BEGIN R-MAC SESSION', source: 'GPC Appendix E', decode: decodeBeginRmac },
    { ins: 0x78, cla: 'proprietary', name: 'END R-MAC SESSION', source: 'GPC Appendix E', decode: decodeEndRmac, decodeResponse: decodeEndRmacResponse },
  ];

  // Only GP-specific values here, so ISO 7816-4 meanings in the core are not overridden.
  const statusWords = {
    '6310': 'More data available',
    '6999': 'Applet selection failed (Java Card)',
    '9484': 'Algorithm not supported',
    '9485': 'Invalid key check value',
  };

  // ---------------------------------------------------------------- Stand-alone decoders
  function stripTag(bytes, tagBytes) {
    if (bytes.length < tagBytes.length + 1) return null;
    for (let i = 0; i < tagBytes.length; i++) if (bytes[i] !== tagBytes[i]) return null;
    const l = berLen(bytes, tagBytes.length);
    if (!l || l.next + l.len !== bytes.length) return null;
    return bytes.subarray(l.next);
  }

  const decoders = {
    'gp-privileges': {
      name: 'GP Privileges (1 or 3 bytes)',
      decode: function (bytes) { return privilegesField('GlobalPlatform Privileges', bytes); },
    },
    'gp-cplc': {
      name: 'GP Card Production Life Cycle Data (CPLC)',
      decode: function (bytes) {
        const v = stripTag(bytes, [0x9f, 0x7f]);
        const f = { name: 'Card Production Life Cycle Data (CPLC)', hex: hex(v || bytes) };
        if (v) f.tag = '9F7F';
        return Object.assign(f, decodeCplcValue(v || bytes));
      },
      detect: function (bytes) {
        if (bytes.length === 45 && bytes[0] === 0x9f && bytes[1] === 0x7f && bytes[2] === 0x2a) return 0.7;
        if (bytes.length === 42) return 0.15;
        return 0;
      },
    },
    'gp-card-data': {
      name: 'GP Card Data / Card Recognition Data (66 / 73)',
      decode: function (bytes, ctx) {
        let children;
        if (bytes[0] === 0x66) children = localTlv(bytes, { '66': tags['66'] }, null, ctx);
        else if (bytes[0] === 0x73) children = localTlv(bytes, contextTags['66'], '66', ctx);
        else children = localTlv(bytes, CRD_TAGS, '73', ctx);
        return { name: 'GlobalPlatform Card Data', hex: hex(bytes), children: children };
      },
    },
  };

  return {
    id: 'gp',
    tags: tags,
    contextTags: contextTags,
    commands: commands,
    statusWords: statusWords,
    decoders: decoders,
    // Exposed for tests / other modules.
    _internal: { oidString: oidString, privilegesField: privilegesField, lcsDecode: lcsDecode, installVariant: installVariant, decodeCplcValue: decodeCplcValue },
  };
});
