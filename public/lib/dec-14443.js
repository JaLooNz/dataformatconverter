/*
 * ISO/IEC 14443 decoder module (id 'iso14443').
 *
 * Stand-alone decoders for contactless (proximity card) protocol data:
 *   ISO/IEC 14443-3 Type A: ATQA, SAK, UID, REQA / WUPA / HLTA / ANTICOLLISION / SELECT
 *   ISO/IEC 14443-3 Type B: REQB / WUPB / Slot-MARKER, ATQB, ATTRIB, HLTB
 *   ISO/IEC 14443-4: RATS, ATS, PPS, I/R/S blocks (the I-block INF is decoded as an APDU)
 *   CRC_A and CRC_B (ISO/IEC 14443-3 Annex A / B), also exported as module.crcA / module.crcB.
 *
 * See docs/DECODER-CONTRACT.md for the module shape and Field model.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory(require('./codec.js'), require('./decode-util.js'));
  } else {
    (root.DecoderModules = root.DecoderModules || []).push(factory(root.Codec, root.DecodeUtil));
  }
})(typeof self !== 'undefined' ? self : this, function (Codec, U) {
  'use strict';

  const S3 = 'ISO/IEC 14443-3';
  const S4 = 'ISO/IEC 14443-4';

  // ---------------------------------------------------------------- helpers

  function toU8(bytes) {
    if (bytes instanceof Uint8Array) return bytes;
    if (typeof bytes === 'string') return Codec.hexToBytes(bytes);
    return Uint8Array.from(bytes || []);
  }

  const hx = U.hexByte;

  function crc16(bytes, init) {
    let c = init;
    for (let i = 0; i < bytes.length; i++) {
      c ^= bytes[i];
      for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0x8408 : c >>> 1;
    }
    return c & 0xffff;
  }

  // CRC_A: initial value 6363, polynomial x^16 + x^12 + x^5 + 1 (reflected 8408), no final XOR.
  // Returns the two CRC bytes in transmission order (least significant byte first).
  function crcA(bytes) {
    const c = crc16(toU8(bytes), 0x6363);
    return Uint8Array.of(c & 0xff, c >>> 8);
  }

  // CRC_B: initial value FFFF, same polynomial, final ones' complement. LSB first.
  function crcB(bytes) {
    const c = ~crc16(toU8(bytes), 0xffff) & 0xffff;
    return Uint8Array.of(c & 0xff, c >>> 8);
  }

  // True if the last two bytes are a valid CRC over the rest.
  function hasCrc(bytes, fn) {
    if (bytes.length < 3) return false;
    const c = fn(bytes.subarray(0, bytes.length - 2));
    return c[0] === bytes[bytes.length - 2] && c[1] === bytes[bytes.length - 1];
  }

  function crcField(kind, bytes, fn) {
    const body = bytes.subarray(0, bytes.length - 2);
    const crc = bytes.subarray(bytes.length - 2);
    const exp = fn(body);
    const ok = exp[0] === crc[0] && exp[1] === crc[1];
    return U.field(kind, crc, ok ? 'valid' : 'invalid, expected ' + U.hex(exp),
      ok ? { note: 'Transmitted least significant byte first.' } : { severity: 'error' });
  }

  function bitCount(v) {
    let n = 0;
    while (v) { n += v & 1; v >>>= 1; }
    return n;
  }

  function errField(name, bytes, note) {
    return U.field(name, bytes, 'malformed', { severity: 'error', note: note });
  }

  // FSD / FSC (frame size) from FSDI / FSCI, ISO/IEC 14443-4 (values 9-C added in the 2016/2018 editions).
  const FS_TABLE = [16, 24, 32, 40, 48, 64, 96, 128, 256, 512, 1024, 2048, 4096];
  function frameSize(i) {
    if (i < FS_TABLE.length) {
      let s = FS_TABLE[i] + ' bytes';
      if (i > 8) s += ' (defined since ISO/IEC 14443-4:2016; earlier editions treat values > 8 as 256)';
      return s;
    }
    return 'RFU (' + i + ')';
  }

  // Elementary time unit 256 x 16 / fc, fc = 13.56 MHz, ~302.06 us
  const FWT_UNIT_US = (256 * 16) / 13.56;
  function fmtUs(us) {
    if (us >= 1000) return (us / 1000).toFixed(us >= 100000 ? 0 : 2).replace(/\.0+$|(\.\d*?)0+$/, '$1') + ' ms';
    return us.toFixed(1) + ' \u00b5s';
  }

  // AFI (ISO/IEC 14443-3 Table "AFI coding")
  const AFI_FAMILY = {
    0x0: 'all families', 0x1: 'Transport (mass transit, bus, airline, ...)', 0x2: 'Financial (IEP, banking, retail, ...)',
    0x3: 'Identification (access control, ...)', 0x4: 'Telecommunication (public telephony, GSM, ...)',
    0x5: 'Medical', 0x6: 'Multimedia (Internet services, ...)', 0x7: 'Gaming', 0x8: 'Data storage (portable files, ...)',
  };
  function afiText(afi) {
    const fam = afi >> 4;
    const sub = afi & 0x0f;
    if (afi === 0) return 'all families and sub-families';
    const famText = AFI_FAMILY[fam] || 'RFU family ' + hx(fam << 4).charAt(0);
    if (fam === 0) return 'proprietary sub-family ' + sub + ' only';
    return famText + (sub === 0 ? ', all sub-families' : ', sub-family ' + sub);
  }

  // ISO/IEC 7816-6 IC manufacturer codes (only the well established ones)
  const MANUFACTURERS = {
    0x01: 'Motorola', 0x02: 'STMicroelectronics', 0x03: 'Hitachi', 0x04: 'NXP Semiconductors (Philips)',
    0x05: 'Infineon Technologies', 0x06: 'Cylink', 0x07: 'Texas Instruments', 0x08: 'Fujitsu',
    0x09: 'Matsushita', 0x0A: 'NEC', 0x0B: 'Oki Electric', 0x0C: 'Toshiba', 0x0D: 'Mitsubishi Electric',
    0x0E: 'Samsung Electronics', 0x0F: 'Hynix', 0x10: 'LG Semiconductors', 0x16: 'EM Microelectronic-Marin',
  };

  // Bit rate capability byte, same layout in ATS TA(1) and ATQB Protocol Info byte 1.
  function bitRateSpec(dsText, drText) {
    return [[
      { mask: 0x80, text: 'Only the same bit rate in both directions is supported' },
      { mask: 0x40, text: dsText + ' 848 kbit/s (D=8)' },
      { mask: 0x20, text: dsText + ' 424 kbit/s (D=4)' },
      { mask: 0x10, text: dsText + ' 212 kbit/s (D=2)' },
      { mask: 0x08, rfu: true },
      { mask: 0x04, text: drText + ' 848 kbit/s (D=8)' },
      { mask: 0x02, text: drText + ' 424 kbit/s (D=4)' },
      { mask: 0x01, text: drText + ' 212 kbit/s (D=2)' },
    ]];
  }
  function bitRateField(name, b, dsText, drText, source) {
    const f = U.bitmapField(name, [b], bitRateSpec(dsText, drText), { note: source });
    if ((b & 0x77) === 0) f.value = '106 kbit/s only (both directions)' + (b & 0x80 ? '; same bit rate both directions' : '');
    if (b & 0x08) f.note = source + ' b4 is RFU and shall be 0 (a PCD shall ignore the byte if b4 is set).';
    return f;
  }

  const BR_CODE = ['106 kbit/s (D=1)', '212 kbit/s (D=2)', '424 kbit/s (D=4)', '848 kbit/s (D=8)'];

  // ---------------------------------------------------------------- ATQA

  // Score a (lsb, msb) interpretation: valid anticollision bits and clear RFU bits.
  function atqaScore(lsb, msb) {
    let s = 0;
    if (bitCount(lsb & 0x1f) === 1) s += 4;
    if ((lsb & 0x20) === 0) s += 1;
    if ((msb & 0xf0) === 0) s += 1;
    if ((lsb & 0xc0) !== 0xc0) s += 1;
    return s;
  }

  function atqaOrder(b) {
    // returns { lsbFirst, valid }
    const s1 = atqaScore(b[0], b[1]);
    const s2 = atqaScore(b[1], b[0]);
    const v1 = bitCount(b[0] & 0x1f) === 1;
    const v2 = bitCount(b[1] & 0x1f) === 1;
    if (s2 > s1) return { lsbFirst: false, valid: v2, tie: false };
    return { lsbFirst: true, valid: v1, tie: s1 === s2 };
  }

  const ATQA_HINTS = {
    0x0004: 'MIFARE Classic 1K / Mini / Plus (4-byte UID)',
    0x0002: 'MIFARE Classic 4K / Plus 4K (4-byte UID)',
    0x0044: 'MIFARE Ultralight / NTAG (Type 2 tag) / MIFARE Plus (7-byte UID)',
    0x0042: 'MIFARE Classic 4K / Plus 4K (7-byte UID)',
    0x0344: 'MIFARE DESFire (7-byte UID)',
  };

  function decodeAtqa(input) {
    const b = toU8(input);
    if (b.length !== 2) return errField('ATQA', b, 'ATQA is 2 bytes (' + S3 + ' 6.5.2).');
    const o = atqaOrder(b);
    const lsb = o.lsbFirst ? b[0] : b[1];
    const msb = o.lsbFirst ? b[1] : b[0];
    const val = (msb << 8) | lsb;
    const children = [];
    let orderNote = o.lsbFirst
      ? 'Read as transmitted (LSB first: ' + hx(lsb) + ' ' + hx(msb) + '), because byte 1 has exactly one bit set in b5-b1 (bit frame anticollision).'
      : 'Read as MSB first (printed value ' + hx(msb) + hx(lsb) + '), because byte 2 has exactly one bit set in b5-b1 (bit frame anticollision); over the air the LSB ' + hx(lsb) + ' is sent first.';
    if (o.tie) orderNote = 'Both byte orders look plausible; assumed transmission order (LSB first: ' + hx(lsb) + ' ' + hx(msb) + ').';
    if (!o.valid) orderNote = 'Neither byte has exactly one bit set in b5-b1; assumed transmission order (LSB first).';
    children.push(U.field('Byte order', null, o.lsbFirst ? 'LSB first (as transmitted)' : 'MSB first', { note: orderNote }));
    children.push(U.field('Value (b16..b1)', U.hex([msb, lsb]), hx(msb) + hx(lsb)));

    const uidSize = (lsb >> 6) & 3;
    const uidNames = ['single (4 bytes)', 'double (7 bytes)', 'triple (10 bytes)', 'RFU'];
    children.push(U.field('UID size (b8-b7)', null, uidNames[uidSize],
      uidSize === 3 ? { severity: 'warn', note: 'Value 11 is RFU.' } : undefined));
    const bf = lsb & 0x1f;
    let bfText;
    if (bitCount(bf) === 1) bfText = 'bit b' + (Math.log2(bf) + 1) + ' set (bit frame anticollision supported)';
    else bfText = bf === 0 ? 'no bit set' : 'more than one bit set';
    children.push(U.field('Bit frame anticollision (b5-b1)', null, bfText,
      bitCount(bf) === 1 ? undefined : { severity: 'error', note: 'Exactly one of b5-b1 shall be set (' + S3 + ' 6.5.2).' }));
    if (lsb & 0x20) children.push(U.field('b6', null, 'set', { severity: 'warn', note: 'RFU, shall be 0.' }));
    children.push(U.field('Proprietary coding (b12-b9)', null, hx(msb & 0x0f).charAt(1),
      { note: 'Proprietary; not defined by ISO/IEC 14443.' }));
    if (msb & 0xf0) children.push(U.field('RFU (b16-b13)', null, hx(msb & 0xf0).charAt(0), { severity: 'warn', note: 'RFU, shall be 0.' }));
    if (ATQA_HINTS[val]) {
      children.push(U.field('Product hint', null, 'commonly ' + ATQA_HINTS[val],
        { note: 'ATQA values are not unique to a product; confirm with SAK, ATS and GET VERSION.' }));
    }
    return U.field('ATQA', b, uidNames[uidSize] + ' UID', { note: S3 + ' 6.5.2', children: children });
  }

  function detectAtqa(input) {
    const b = toU8(input);
    if (b.length !== 2) return 0;
    const o = atqaOrder(b);
    if (!o.valid) return 0.05;
    const lsb = o.lsbFirst ? b[0] : b[1];
    const msb = o.lsbFirst ? b[1] : b[0];
    return (lsb & 0x20) || (msb & 0xf0) || (lsb & 0xc0) === 0xc0 ? 0.2 : 0.4;
  }

  // ---------------------------------------------------------------- SAK

  const SAK_HINTS = {
    0x00: 'MIFARE Ultralight / NTAG (NFC Forum Type 2 tag)',
    0x04: 'UID not complete (seen after cascade level 1/2 of a 7 or 10-byte UID)',
    0x08: 'MIFARE Classic 1K (or MIFARE Plus 2K in SL1)',
    0x09: 'MIFARE Mini',
    0x10: 'MIFARE Plus 2K in SL2',
    0x11: 'MIFARE Plus 4K in SL2',
    0x18: 'MIFARE Classic 4K (or MIFARE Plus 4K in SL1)',
    0x20: 'ISO/IEC 14443-4 card (e.g. MIFARE DESFire, MIFARE Plus SL3, JCOP / Java Card, payment cards)',
    0x28: 'SmartMX / JCOP with MIFARE Classic 1K emulation, ISO/IEC 14443-4',
    0x38: 'SmartMX / JCOP with MIFARE Classic 4K emulation, ISO/IEC 14443-4',
    0x60: 'ISO/IEC 14443-4 and NFC-DEP (e.g. phone in P2P / card emulation mode)',
    0x88: 'MIFARE Classic 1K (Infineon)',
  };

  function decodeSak(input) {
    const b = toU8(input);
    let sak;
    const children = [];
    if (b.length === 3 && hasCrc(b, crcA)) {
      sak = b[0];
      children.push(crcField('CRC_A', b, crcA));
    } else if (b.length !== 1) {
      return errField('SAK', b, 'SAK is 1 byte (+ optional CRC_A) (' + S3 + ' 6.5.3.4).');
    } else sak = b[0];
    const spec = [[
      { mask: 0x80, text: 'b8: proprietary / RFU' },
      { mask: 0x40, text: 'b7: NFC-DEP (ISO/IEC 18092) supported' },
      { mask: 0x20, text: 'b6: PICC compliant with ISO/IEC 14443-4' },
      { mask: 0x10, text: 'b5: proprietary / RFU' },
      { mask: 0x08, text: 'b4: proprietary / RFU' },
      { mask: 0x04, text: 'b3: cascade bit, UID not complete' },
      { mask: 0x02, text: 'b2: proprietary / RFU' },
      { mask: 0x01, text: 'b1: proprietary / RFU' },
    ]];
    const bm = U.bitmapField('SAK bits', [sak], spec);
    children.unshift(bm);
    let summary;
    if (sak & 0x04) {
      summary = 'UID not complete, continue with next cascade level';
      if (sak & 0x60) bm.note = 'With the cascade bit set the other bits are not meaningful.';
    } else {
      const parts = [];
      parts.push(sak & 0x20 ? 'ISO/IEC 14443-4 compliant' : 'not ISO/IEC 14443-4 compliant');
      if (sak & 0x40) parts.push('NFC-DEP supported');
      summary = 'UID complete, ' + parts.join(', ');
    }
    if (SAK_HINTS[sak] !== undefined) {
      children.push(U.field('Product hint', null, 'commonly ' + SAK_HINTS[sak],
        { note: 'Bits other than b3, b6, b7 are proprietary (NXP AN10833 uses them to identify MIFARE products).' }));
    }
    return U.field('SAK', b, summary, { note: S3 + ' 6.5.3.4; NFC Forum Digital Protocol 4.8.2', children: children });
  }

  function detectSak(input) {
    const b = toU8(input);
    if (b.length === 3 && hasCrc(b, crcA)) return 0.5;
    return b.length === 1 ? 0.2 : 0;
  }

  // ---------------------------------------------------------------- UID

  function decodeUid(input) {
    const b = toU8(input);
    if (b.length !== 4 && b.length !== 7 && b.length !== 10) {
      return errField('UID', b, 'A Type A UID is 4, 7 or 10 bytes (' + S3 + ' 6.5.4).');
    }
    const children = [];
    if (b.length === 4) {
      const u0 = b[0];
      let t;
      let extra;
      if (u0 === 0x08) t = 'random ID (RID), generated dynamically at each power-up';
      else if (u0 === 0x88) { t = 'invalid: 88 is the cascade tag (CT)'; extra = { severity: 'error' }; }
      else if ((u0 & 0x0f) === 0x0f) t = 'non-unique ID (NUID)';
      else if ((u0 & 0x0f) === 0x08) t = 'RFU';
      else t = 'fixed unique number (proprietary allocation)';
      children.push(U.field('UID0', [u0], t, Object.assign({ note: S3 + ' 6.5.4.1 (single size UID)' }, extra)));
      children.push(U.field('UID1-UID3', b.subarray(1), null));
      children.push(U.field('BCC', [b[0] ^ b[1] ^ b[2] ^ b[3]], null, { note: 'XOR of UID0-UID3, sent after the UID at cascade level 1.' }));
      return U.field('UID', b, 'single size (4 bytes)' + (u0 === 0x08 ? ', random' : ''), { children: children });
    }
    const m = MANUFACTURERS[b[0]];
    children.push(U.field('Manufacturer (UID0)', [b[0]], m || 'unknown / not in list',
      { note: 'IC manufacturer code per ISO/IEC 7816-6' + (b[0] === 0x88 ? '. 88 is the cascade tag and is not allowed as UID0.' : '.'),
        severity: b[0] === 0x88 ? 'error' : undefined }));
    children.push(U.field('Serial number', b.subarray(1), null));
    // Cascade level assembly
    const cl = [];
    if (b.length === 7) {
      cl.push([0x88, b[0], b[1], b[2]]);
      cl.push([b[3], b[4], b[5], b[6]]);
    } else {
      cl.push([0x88, b[0], b[1], b[2]]);
      cl.push([0x88, b[3], b[4], b[5]]);
      cl.push([b[6], b[7], b[8], b[9]]);
    }
    const sel = [0x93, 0x95, 0x97];
    cl.forEach(function (c, i) {
      const bcc = c[0] ^ c[1] ^ c[2] ^ c[3];
      children.push(U.field('Cascade level ' + (i + 1), U.hex(c) + hx(bcc),
        'UID CL' + (i + 1) + ' ' + U.hex(c) + ', BCC ' + hx(bcc),
        { note: 'SELECT: ' + hx(sel[i]) + ' 70 ' + U.hex(c) + hx(bcc) + ' + CRC_A' + (c[0] === 0x88 ? ' (88 = cascade tag)' : '') }));
    });
    return U.field('UID', b, (b.length === 7 ? 'double' : 'triple') + ' size (' + b.length + ' bytes)' + (m ? ', ' + m : ''),
      { note: S3 + ' 6.5.4', children: children });
  }

  function detectUid(input) {
    const b = toU8(input);
    if (b.length === 7 && MANUFACTURERS[b[0]]) return 0.25;
    if (b.length === 4 || b.length === 7 || b.length === 10) return 0.1;
    return 0;
  }

  // ---------------------------------------------------------------- RATS

  function decodeRats(input) {
    const b = toU8(input);
    if (b.length < 2 || b[0] !== 0xE0) return errField('RATS', b, 'RATS is E0 + parameter byte [+ CRC_A] (' + S4 + ' 5.1).');
    const children = [U.field('Start byte', [b[0]], 'RATS')];
    const p = b[1];
    const fsdi = p >> 4;
    const cid = p & 0x0f;
    children.push(U.field('Parameter', [p], 'FSDI ' + fsdi + ', CID ' + cid, {
      children: [
        U.field('FSDI (b8-b5)', null, fsdi + ' \u2192 FSD ' + frameSize(fsdi),
          fsdi > 12 ? { severity: 'warn', note: 'RFU value.' } : { note: 'Maximum frame size the PCD can receive.' }),
        U.field('CID (b4-b1)', null, String(cid),
          cid === 15 ? { severity: 'error', note: 'CID 15 is RFU.' } : { note: 'Logical number of the addressed PICC (0-14).' }),
      ],
    }));
    if (b.length === 4) children.push(crcField('CRC_A', b, crcA));
    else if (b.length !== 2) children.push(U.field('Extra bytes', b.subarray(2), null, { severity: 'error', note: 'Unexpected length.' }));
    return U.field('RATS', b, 'FSD ' + (FS_TABLE[fsdi] || 'RFU') + ', CID ' + cid, { note: S4 + ' 5.1', children: children });
  }

  function detectRats(input) {
    const b = toU8(input);
    if (b[0] !== 0xE0) return 0;
    if (b.length === 4) return hasCrc(b, crcA) ? 0.95 : 0.3;
    return b.length === 2 ? 0.9 : 0;
  }

  // ---------------------------------------------------------------- ATS

  function decodeHistorical(hist, ctx) {
    if (!hist.length) return U.field('Historical bytes', hist, 'none');
    const fallback = function (note) {
      return U.field('Historical bytes', hist, U.isPrintable(hist) ? '"' + U.ascii(hist) + '"' : 'ASCII: ' + U.ascii(hist),
        { note: note });
    };
    if ((hist[0] === 0x00 || hist[0] === 0x10 || hist[0] === 0x80) && ctx && typeof ctx.decodeAs === 'function') {
      try {
        const r = ctx.decodeAs('historical', hist);
        if (r && r.severity !== 'error') return Object.assign({}, r, { name: 'Historical bytes', hex: U.hex(hist) });
      } catch (e) { /* fall through */ }
    }
    if (hist[0] === 0x00 || hist[0] === 0x10 || hist[0] === 0x80) {
      return fallback('Category indicator ' + hx(hist[0]) + ': coded per ISO/IEC 7816-4 8.1.1 (no historical bytes decoder available).');
    }
    return fallback('Proprietary coding (not ISO/IEC 7816-4 category 00/10/80); e.g. NXP products use "C1 xx ..." product information.');
  }

  function decodeAts(input, ctx) {
    const b = toU8(input);
    if (!b.length) return errField('ATS', b, 'Empty.');
    const tl = b[0];
    const children = [];
    let sev;
    let end = b.length;
    children.push(U.field('TL', [tl], tl + ' bytes (including TL, excluding CRC_A)'));
    if (tl === 0) return errField('ATS', b, 'TL shall be at least 1.');
    if (b.length === tl + 2) {
      end = tl;
    } else if (b.length < tl) {
      sev = 'error';
      children[0].severity = 'error';
      children[0].note = 'TL says ' + tl + ' bytes but only ' + b.length + ' given (truncated).';
    } else if (b.length > tl) {
      end = tl;
    }
    const body = b.subarray(0, Math.min(end, b.length));
    let fsci = 2;
    let ta = null; let tb = null; let tc = null;
    let pos = 1;
    if (body.length > 1) {
      const t0 = body[1];
      pos = 2;
      fsci = t0 & 0x0f;
      const t0f = U.bitmapField('T0 (format byte)', [t0], [[
        { mask: 0x80, rfu: true },
        { mask: 0x40, text: 'TC(1) present' },
        { mask: 0x20, text: 'TB(1) present' },
        { mask: 0x10, text: 'TA(1) present' },
        { mask: 0x0f, text: 'FSCI', values: (function () { const v = {}; for (let i = 0; i < 16; i++) v[i] = i + ' \u2192 FSC ' + frameSize(i); return v; })() },
      ]]);
      if (t0 & 0x80) t0f.note = 'b8 shall be 0 (RFU).';
      t0f.value = (t0f.value === 'no bits set' ? 'no interface bytes' : t0f.value) + '; FSC ' + (FS_TABLE[fsci] || 'RFU') + ' bytes';
      children.push(t0f);
      if (t0 & 0x10) ta = pos < body.length ? body[pos++] : -1;
      if (t0 & 0x20) tb = pos < body.length ? body[pos++] : -1;
      if (t0 & 0x40) tc = pos < body.length ? body[pos++] : -1;
      if (ta !== null) {
        if (ta < 0) children.push(errField('TA(1)', null, 'Missing.'));
        else children.push(bitRateField('TA(1)', ta, 'DS: PICC\u2192PCD', 'DR: PCD\u2192PICC', S4 + ' 5.2.4.'));
      }
      if (tb !== null) {
        if (tb < 0) children.push(errField('TB(1)', null, 'Missing.'));
        else {
          const fwi = tb >> 4;
          const sfgi = tb & 0x0f;
          children.push(U.field('TB(1)', [tb], 'FWI ' + fwi + ', SFGI ' + sfgi, {
            note: S4 + ' 5.2.5',
            children: [
              U.field('FWI (b8-b5)', null, fwi === 15 ? 'RFU' : fwi + ' \u2192 FWT = 302.1 \u00b5s \u00d7 2^' + fwi + ' = ' + fmtUs(FWT_UNIT_US * Math.pow(2, fwi)),
                fwi === 15 ? { severity: 'warn', note: 'FWI 15 is RFU; a PCD shall treat it as 4.' } : { note: 'Frame waiting time FWT = (256 \u00d7 16 / fc) \u00d7 2^FWI.' }),
              U.field('SFGI (b4-b1)', null,
                sfgi === 0 ? '0 \u2192 no SFGT needed' : sfgi === 15 ? 'RFU' : sfgi + ' \u2192 SFGT = 302.1 \u00b5s \u00d7 2^' + sfgi + ' = ' + fmtUs(FWT_UNIT_US * Math.pow(2, sfgi)),
                sfgi === 15 ? { severity: 'warn', note: 'SFGI 15 is RFU; a PCD shall treat it as 0.' } : { note: 'Start-up frame guard time after the ATS.' }),
            ],
          }));
        }
      }
      if (tc !== null) {
        if (tc < 0) children.push(errField('TC(1)', null, 'Missing.'));
        else {
          children.push(U.bitmapField('TC(1)', [tc], [[
            { mask: 0xfc, rfu: true },
            { mask: 0x02, text: 'CID supported' },
            { mask: 0x01, text: 'NAD supported' },
          ]], { note: S4 + ' 5.2.6' }));
        }
      }
    }
    const hist = body.subarray(Math.min(pos, body.length));
    if (body.length > 1) children.push(decodeHistorical(hist, ctx));
    // Defaults for absent interface bytes
    const defaults = [];
    if (body.length <= 1) defaults.push('FSCI 2 (FSC 32 bytes)');
    if (ta === null) defaults.push('TA(1) 00: 106 kbit/s only');
    if (tb === null) defaults.push('TB(1) 40: FWI 4 (~4.8 ms), SFGI 0');
    if (tc === null) defaults.push('TC(1) 02: CID supported, NAD not supported');
    if (defaults.length) children.push(U.field('Defaults applied', null, defaults.join('; ')));

    if (b.length === tl + 2) {
      const cf = crcField('CRC_A', b, crcA);
      children.push(cf);
      if (cf.severity) {
        sev = 'error';
        cf.note = 'Either the CRC_A is wrong or TL is wrong: if these 2 bytes are historical bytes, TL should be ' + hx(b.length & 0xff) + '.';
        children[0].severity = 'warn';
        children[0].note = 'TL = ' + tl + ' but ' + b.length + ' bytes were given, and the 2 extra bytes are not a valid CRC_A.';
      }
    } else if (b.length > tl) {
      sev = 'error';
      const extra = b.subarray(tl);
      let note = 'TL says ' + tl + ' bytes but ' + b.length + ' were given';
      if (extra.length === 2) note += '; the 2 trailing bytes are not a valid CRC_A (expected ' + U.hex(crcA(b.subarray(0, tl))) + ')';
      note += '. If the TL byte is wrong the ATS should start with ' + hx(b.length & 0xff) + '.';
      children.push(U.field('Bytes beyond TL', extra, null, { severity: 'error', note: note }));
      children[0].severity = 'error';
      children[0].note = note;
    }
    return U.field('ATS', b, 'FSC ' + (FS_TABLE[fsci] || 'RFU') + ' bytes, ' + hist.length + ' historical byte' + (hist.length === 1 ? '' : 's'),
      { note: S4 + ' 5.2', severity: sev, children: children });
  }

  function detectAts(input) {
    const b = toU8(input);
    if (b.length < 1) return 0;
    const tl = b[0];
    if (tl === 0) return 0;
    if (b.length === tl + 2 && hasCrc(b, crcA)) return 0.9;
    if (b.length !== tl && b.length !== tl + 2) return 0;
    if (b.length > 1 && (b[1] & 0x80)) return 0.05;
    if (b.length === 1) return 0.1;
    // Interface bytes must fit within TL
    const t0 = b[1];
    const n = 2 + ((t0 >> 4) & 1) + ((t0 >> 5) & 1) + ((t0 >> 6) & 1);
    return n <= tl ? 0.6 : 0.1;
  }

  // ---------------------------------------------------------------- PPS

  function decodePps(input) {
    const b = toU8(input);
    if (!b.length || (b[0] & 0xf0) !== 0xD0) return errField('PPS', b, 'PPSS shall be D0 | CID (' + S4 + ' 5.3).');
    const children = [];
    let body = b;
    let crc = null;
    if (b.length >= 3 && hasCrc(b, crcA)) { body = b.subarray(0, b.length - 2); crc = crcField('CRC_A', b, crcA); }
    const cid = body[0] & 0x0f;
    children.push(U.field('PPSS', [body[0]], 'CID ' + cid, cid === 15 ? { severity: 'error', note: 'CID 15 is RFU.' } : undefined));
    let kind;
    let summary = 'CID ' + cid;
    if (body.length === 1) {
      kind = 'PPS response';
      summary = 'echoes PPSS, CID ' + cid;
    } else {
      kind = 'PPS request';
      const p0 = body[1];
      const f0 = U.field('PPS0', [p0], p0 & 0x10 ? 'PPS1 present' : 'PPS1 absent');
      if ((p0 & 0xef) !== 0x01) { f0.severity = 'error'; f0.note = 'b4-b1 shall be 0001 and b8-b6 000 (valid values 01 and 11).'; }
      children.push(f0);
      if (p0 & 0x10) {
        if (body.length < 3) children.push(errField('PPS1', null, 'Missing.'));
        else {
          const p1 = body[2];
          const dsi = (p1 >> 2) & 3;
          const dri = p1 & 3;
          summary += ', PICC\u2192PCD ' + BR_CODE[dsi].split(' (')[0] + ', PCD\u2192PICC ' + BR_CODE[dri].split(' (')[0];
          children.push(U.field('PPS1', [p1], 'DSI ' + dsi + ', DRI ' + dri, {
            severity: p1 & 0xf0 ? 'warn' : undefined,
            note: p1 & 0xf0 ? 'b8-b5 are RFU and shall be 0.' : undefined,
            children: [
              U.field('DSI (b4-b3)', null, 'PICC\u2192PCD ' + BR_CODE[dsi]),
              U.field('DRI (b2-b1)', null, 'PCD\u2192PICC ' + BR_CODE[dri]),
            ],
          }));
        }
      }
      const used = p0 & 0x10 ? 3 : 2;
      if (body.length > used) children.push(U.field('Extra bytes', body.subarray(used), null, { severity: 'error', note: 'Unexpected.' }));
    }
    if (crc) children.push(crc);
    return U.field(kind, b, summary, { note: S4 + ' 5.3, 5.4', children: children });
  }

  function detectPps(input) {
    const b = toU8(input);
    if (!b.length || (b[0] & 0xf0) !== 0xD0) return 0;
    if (b.length >= 3 && hasCrc(b, crcA) && (b.length === 3 || (b[1] & 0xef) === 0x01)) return 0.8;
    if ((b.length === 2 || b.length === 3) && (b[1] & 0xef) === 0x01) return 0.4;
    return 0;
  }

  // ---------------------------------------------------------------- ISO 14443-4 blocks

  function pcbType(p) {
    if ((p & 0xe2) === 0x02) return 'I';
    if ((p & 0xe6) === 0xa2) return 'R';
    if ((p & 0xc7) === 0xc2) return 'S';
    return null;
  }

  const SW1_LIKE = [0x90, 0x61, 0x62, 0x63, 0x64, 0x65, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f];

  function decodePcb(p) {
    const f = decodePcbBits(p);
    const t = pcbType(p);
    if (t === 'I') f.value = 'I-block, block number ' + (p & 1) + (p & 0x10 ? ', chaining' : '') + (p & 0x08 ? ', CID follows' : '') + (p & 0x04 ? ', NAD follows' : '');
    else if (t === 'R') f.value = (p & 0x10 ? 'R(NAK)' : 'R(ACK)') + ', block number ' + (p & 1) + (p & 0x08 ? ', CID follows' : '');
    else if (t === 'S') f.value = ({ 0x00: 'S(DESELECT)', 0x30: 'S(WTX)', 0x20: 'S(PARAMETERS)', 0x10: 'S-block RFU function' })[p & 0x30] + (p & 0x08 ? ', CID follows' : '');
    return f;
  }

  function decodePcbBits(p) {
    const t = pcbType(p);
    if (t === 'I') {
      return U.bitmapField('PCB', [p], [[
        { mask: 0xe0, text: 'Block type', values: { 0x00: 'I-block' } },
        { mask: 0x10, text: 'Chaining (more blocks follow)' },
        { mask: 0x08, text: 'CID following' },
        { mask: 0x04, text: 'NAD following' },
        { mask: 0x02, text: 'Shall be 1', values: { 0x02: '1' } },
        { mask: 0x01, text: 'Block number', values: { 0x00: '0', 0x01: '1' } },
      ]]);
    }
    if (t === 'R') {
      return U.bitmapField('PCB', [p], [[
        { mask: 0xe0, text: 'Block type', values: { 0xa0: 'R-block' } },
        { mask: 0x10, text: 'NAK (0 = ACK)' },
        { mask: 0x08, text: 'CID following' },
        { mask: 0x04, text: 'Shall be 0', values: { 0x00: '0' } },
        { mask: 0x02, text: 'Shall be 1', values: { 0x02: '1' } },
        { mask: 0x01, text: 'Block number', values: { 0x00: '0', 0x01: '1' } },
      ]]);
    }
    if (t === 'S') {
      return U.bitmapField('PCB', [p], [[
        { mask: 0xc0, text: 'Block type', values: { 0xc0: 'S-block' } },
        { mask: 0x30, text: 'Function', values: { 0x00: 'DESELECT', 0x30: 'WTX', 0x20: 'PARAMETERS (ISO/IEC 14443-4:2016+)', 0x10: 'RFU' } },
        { mask: 0x08, text: 'CID following' },
        { mask: 0x04, text: 'Shall be 0', values: { 0x00: '0' } },
        { mask: 0x02, text: 'Shall be 1', values: { 0x02: '1' } },
        { mask: 0x01, text: 'Shall be 0', values: { 0x00: '0' } },
      ]]);
    }
    return U.field('PCB', [p], 'not a valid I-, R- or S-block PCB', { severity: 'error' });
  }

  const POWER_LEVEL = [
    'PICC does not support power level indication (always 00 from the PCD)',
    'insufficient power for full functionality',
    'sufficient power for full functionality',
    'more than sufficient power for full functionality',
  ];

  function looksLikeResponse(inf) {
    return inf.length >= 2 && SW1_LIKE.indexOf(inf[inf.length - 2]) >= 0;
  }

  function decodeBlockWith(input, ctx, hint) {
    const b = toU8(input);
    ctx = ctx || {};
    if (!b.length) return errField('ISO 14443-4 block', b, 'Empty.');
    const p = b[0];
    const t = pcbType(p);
    const children = [decodePcb(p)];
    if (!t) return U.field('ISO 14443-4 block', b, 'unknown PCB ' + hx(p), { severity: 'error', note: S4 + ' 7.1.1', children: children });
    let end = b.length;
    let crc = null;
    if (hasCrc(b, crcA)) { end = b.length - 2; crc = crcField('CRC_A', b, crcA); }
    let pos = 1;
    let cid = null;
    if (p & 0x08) {
      if (pos >= end) children.push(errField('CID', null, 'Missing.'));
      else {
        const c = b[pos++];
        cid = c & 0x0f;
        children.push(U.field('CID', [c], 'CID ' + cid, {
          severity: c & 0x30 ? 'warn' : undefined,
          note: c & 0x30 ? 'b6-b5 are RFU.' : undefined,
          children: [
            U.field('Power level indication (b8-b7)', null, POWER_LEVEL[c >> 6]),
            U.field('CID (b4-b1)', null, String(cid), cid === 15 ? { severity: 'error', note: 'CID 15 is RFU.' } : undefined),
          ],
        }));
      }
    }
    if (t === 'I' && (p & 0x04)) {
      if (pos >= end) children.push(errField('NAD', null, 'Missing.'));
      else {
        const n = b[pos++];
        children.push(U.field('NAD', [n], 'DAD ' + ((n >> 4) & 7) + ', SAD ' + (n & 7), { note: 'Node address coded as in ISO/IEC 7816-3 (b8 and b4 shall be 0).' }));
      }
    }
    const inf = b.subarray(Math.min(pos, end), end);
    let name;
    let summary;
    let sev;
    const blockNo = p & 1;
    if (t === 'I') {
      name = 'I-block';
      summary = 'block ' + blockNo + (p & 0x10 ? ', chaining (more follows)' : '') + (cid !== null ? ', CID ' + cid : '');
      if (inf.length) {
        let isResp;
        let how;
        if (hint === 'command') { isResp = false; how = 'decoded as command (requested)'; }
        else if (hint === 'response') { isResp = true; how = 'decoded as response (requested)'; }
        else {
          isResp = looksLikeResponse(inf);
          how = 'guessed ' + (isResp ? 'response (ends with a status word)' : 'command') + '; use block-command / block-response to force';
        }
        let apdu = null;
        if (p & 0x10) {
          how = 'chained block: INF is only part of the APDU, shown raw';
        } else {
          try {
            if (isResp && typeof ctx.decodeResponse === 'function') apdu = ctx.decodeResponse(inf, ctx.command);
            else if (!isResp && typeof ctx.decodeCommand === 'function') apdu = ctx.decodeCommand(inf);
          } catch (e) {
            apdu = U.field('APDU', inf, 'decode failed', { severity: 'error', note: String(e && e.message || e) });
          }
        }
        // Explicit positions inside the embedded APDU are relative to the APDU: move them to the block.
        if (apdu && typeof U.shiftPos === 'function') U.shiftPos(apdu, Math.min(pos, end));
        const infF = U.field('INF', inf, (isResp ? 'response APDU' : 'command APDU') + (p & 0x10 ? ' (partial)' : ''), { note: how });
        if (apdu) infF.children = [apdu];
        children.push(infF);
      } else children.push(U.field('INF', inf, 'empty'));
    } else if (t === 'R') {
      const nak = !!(p & 0x10);
      name = nak ? 'R(NAK)' : 'R(ACK)';
      summary = 'block ' + blockNo + (cid !== null ? ', CID ' + cid : '');
      if (nak) children.push(U.field('Note', null, 'R(NAK) is only sent by the PCD (to request retransmission / presence check).'));
      if (inf.length) { sev = 'error'; children.push(U.field('Unexpected data', inf, null, { severity: 'error', note: 'R-blocks have no INF field (or CRC_A is invalid).' })); }
    } else {
      const fn = p & 0x30;
      if (fn === 0x00) {
        name = 'S(DESELECT)';
        summary = 'deselect' + (cid !== null ? ', CID ' + cid : '');
        if (inf.length) { sev = 'error'; children.push(U.field('Unexpected data', inf, null, { severity: 'error', note: 'S(DESELECT) has no INF field (or CRC_A is invalid).' })); }
      } else if (fn === 0x30) {
        name = 'S(WTX)';
        if (inf.length !== 1) {
          sev = 'error';
          children.push(U.field('INF', inf, null, { severity: 'error', note: 'S(WTX) INF is 1 byte (WTXM).' }));
          summary = 'malformed';
        } else {
          const w = inf[0];
          const wtxm = w & 0x3f;
          const ok = wtxm >= 1 && wtxm <= 59;
          summary = 'WTXM ' + wtxm + (cid !== null ? ', CID ' + cid : '');
          children.push(U.field('INF (WTXM byte)', inf, 'WTXM ' + wtxm, {
            children: [
              U.field('Power level indication (b8-b7)', null, POWER_LEVEL[w >> 6], { note: 'Only meaningful in a WTX request from the PICC; 00 in the PCD response.' }),
              U.field('WTXM (b6-b1)', null, ok ? wtxm + ' \u2192 FWT temporarily = FWT \u00d7 ' + wtxm : wtxm + ' (RFU)',
                ok ? { note: 'Temporary FWT = FWT \u00d7 WTXM, limited to FWTmax (~4949 ms).' } : { severity: 'error', note: 'WTXM shall be 1-59.' }),
            ],
          }));
        }
      } else if (fn === 0x20) {
        name = 'S(PARAMETERS)';
        summary = 'parameters' + (cid !== null ? ', CID ' + cid : '');
        children.push(U.field('INF', inf, null, { note: 'S(PARAMETERS) INF is a BER-TLV structure (ISO/IEC 14443-4:2016+ 9.x).',
          children: inf.length && typeof ctx.describeTlv === 'function' ? ctx.describeTlv(inf) : undefined }));
      } else {
        name = 'S-block (RFU)';
        summary = 'RFU function';
        sev = 'warn';
        if (inf.length) children.push(U.field('INF', inf, null));
      }
    }
    if (crc) { children.push(crc); }
    else children.push(U.field('CRC_A', null, 'not present', { note: 'The last two bytes are not a valid CRC_A, so the frame was taken to be given without CRC.' }));
    return U.field(name, b, summary, { note: S4 + ' 7.1', severity: sev, children: children });
  }

  function detectBlock(input) {
    const b = toU8(input);
    if (!b.length) return 0;
    const t = pcbType(b[0]);
    if (!t) return 0;
    if (hasCrc(b, crcA)) return 0.8;
    // Without CRC: R/S blocks have a known exact length.
    const cidLen = b[0] & 0x08 ? 1 : 0;
    if (t === 'R') return b.length === 1 + cidLen ? 0.35 : 0;
    if (t === 'S') {
      const fn = b[0] & 0x30;
      if (fn === 0x00) return b.length === 1 + cidLen ? 0.35 : 0;
      if (fn === 0x30) return b.length === 2 + cidLen ? 0.35 : 0;
      return 0.1;
    }
    return b.length >= 1 + cidLen + ((b[0] & 0x04) ? 1 : 0) + 4 || looksLikeResponse(b.subarray(1)) ? 0.3 : 0.1;
  }

  // ---------------------------------------------------------------- Type A frames

  const SEL_LEVEL = { 0x93: 1, 0x95: 2, 0x97: 3 };

  function decodeSelect(b) {
    const children = [];
    const lvl = SEL_LEVEL[b[0]];
    children.push(U.field('SEL', [b[0]], 'cascade level ' + lvl));
    if (b.length < 2) return U.field('ANTICOLLISION / SELECT', b, 'truncated', { severity: 'error', children: children });
    const nvb = b[1];
    const nBytes = nvb >> 4;
    const nBits = nvb & 0x0f;
    const nvbF = U.field('NVB', [nvb], nBytes + ' bytes + ' + nBits + ' bits valid (including SEL and NVB)',
      { note: 'b8-b5 byte count, b4-b1 bit count. 20 = start of anticollision, 70 = SELECT with full UID CLn + BCC.' });
    if (nBytes < 2 || nBytes > 7 || nBits > 7 || (nBytes === 7 && nBits)) { nvbF.severity = 'error'; nvbF.note = 'Invalid NVB.'; }
    children.push(nvbF);
    if (nvb === 0x70) {
      const rest = b.subarray(2);
      if (rest.length !== 5 && rest.length !== 7) {
        children.push(U.field('Data', rest, null, { severity: 'error', note: 'SELECT carries UID CLn (4 bytes) + BCC [+ CRC_A].' }));
        return U.field('SELECT', b, 'cascade level ' + lvl, { severity: 'error', note: S3 + ' 6.5.3', children: children });
      }
      const uid = rest.subarray(0, 4);
      const bcc = rest[4];
      const exp = uid[0] ^ uid[1] ^ uid[2] ^ uid[3];
      children.push(U.field('UID CL' + lvl, uid, uid[0] === 0x88 ? 'CT (88) + UID bytes ' + U.hex(uid.subarray(1)) : U.hex(uid),
        { note: uid[0] === 0x88 ? 'Cascade tag 88: the UID continues at cascade level ' + (lvl + 1) + '; SAK will have b3 set.' : 'Last part of the UID at this cascade level.' }));
      children.push(U.field('BCC', [bcc], bcc === exp ? 'valid' : 'invalid, expected ' + hx(exp),
        bcc === exp ? { note: 'XOR of the 4 UID CLn bytes.' } : { severity: 'error' }));
      let sev = bcc === exp ? undefined : 'error';
      if (rest.length === 7) {
        const c = crcField('CRC_A', b, crcA);
        if (c.severity) sev = 'error';
        children.push(c);
      }
      return U.field('SELECT', b, 'cascade level ' + lvl + ', UID CL' + lvl + ' ' + U.hex(uid), { severity: sev, note: S3 + ' 6.5.3', children: children });
    }
    const known = b.subarray(2);
    const expectLen = nBytes - 2 + (nBits ? 1 : 0);
    if (known.length) {
      children.push(U.field('UID CL' + lvl + ' (known part)', known,
        (nBytes - 2) + ' bytes' + (nBits ? ' + ' + nBits + ' bits (LSBs of the last byte)' : ''),
        known.length !== expectLen ? { severity: 'warn', note: 'NVB implies ' + expectLen + ' byte(s) after NVB.' } : undefined));
    }
    return U.field('ANTICOLLISION', b, 'cascade level ' + lvl + (nvb === 0x20 ? ', start (no UID bits known)' : ''),
      { note: S3 + ' 6.5.3; PICCs answer with the remaining UID CLn bits + BCC.', children: children });
  }

  function decode3a(input, ctx) {
    const b = toU8(input);
    if (!b.length) return errField('ISO 14443-3 Type A frame', b, 'Empty.');
    const c = b[0];
    if (b.length === 1 && c === 0x26) return U.field('REQA', b, 'request (idle PICCs only)', { note: S3 + ' 6.4.1; 7-bit short frame (26 = 010 0110).' });
    if (b.length === 1 && c === 0x52) return U.field('WUPA', b, 'wake-up (idle and halted PICCs)', { note: S3 + ' 6.4.2; 7-bit short frame (52 = 101 0010).' });
    if (c === 0x50 && (b.length === 2 || b.length === 4) && b[1] === 0x00) {
      const ch = [U.field('Command', [0x50, 0x00], 'HLTA')];
      let sev;
      if (b.length === 4) { const f = crcField('CRC_A', b, crcA); sev = f.severity; ch.push(f); }
      return U.field('HLTA', b, 'halt', { note: S3 + ' 6.4.3; standard frame with CRC_A (50 00 57 CD).', severity: sev, children: ch });
    }
    if (SEL_LEVEL[c]) return decodeSelect(b);
    if (c === 0xE0) return decodeRats(b);
    if ((c & 0xf0) === 0xD0) return decodePps(b);
    return U.field('ISO 14443-3 Type A frame', b, 'unknown', { severity: 'warn',
      note: 'Known frames: REQA 26, WUPA 52, HLTA 50 00, ANTICOLLISION/SELECT 93/95/97, RATS E0, PPS Dx.' });
  }

  function detect3a(input) {
    const b = toU8(input);
    if (!b.length) return 0;
    const c = b[0];
    if (b.length === 1 && (c === 0x26 || c === 0x52)) return 0.3;
    if (c === 0x50 && b[1] === 0x00) {
      if (b.length === 4) return hasCrc(b, crcA) ? 0.9 : 0.1;
      if (b.length === 2) return 0.5;
    }
    if (SEL_LEVEL[c] && b.length >= 2) {
      const nvb = b[1];
      if (nvb === 0x70 && (b.length === 7 || b.length === 9)) {
        const ok = (b[2] ^ b[3] ^ b[4] ^ b[5]) === b[6];
        if (!ok) return 0.2;
        if (b.length === 9) return hasCrc(b, crcA) ? 0.95 : 0.3;
        return 0.7;
      }
      if (nvb === 0x20 && b.length === 2) return 0.8;
      const nB = nvb >> 4;
      const nb = nvb & 0x0f;
      if (nB >= 2 && nB <= 6 && nb <= 7 && b.length === nB + (nb ? 1 : 0)) return 0.5;
    }
    return 0;
  }

  // ---------------------------------------------------------------- Type B frames

  function appDataField(d, adcCoded) {
    return U.field('Application data', d, adcCoded === false ? 'proprietary' : null, {
      note: 'Coded per ' + S3 + ' 7.9.4.2 only if ADC (Protocol Info byte 3 b3) is set; otherwise proprietary.',
      children: adcCoded === false ? undefined : [
        U.field('AFI', [d[0]], afiText(d[0])),
        U.field('CRC_B(AID)', d.subarray(1, 3), null, { note: 'CRC_B of the AID of an application matching the AFI.' }),
        U.field('Number of applications', [d[3]], hx(d[3])),
      ],
    });
  }

  function decodeAtqb(b) {
    const children = [U.field('Command code', [0x50], 'ATQB')];
    let body = b;
    let crc = null;
    if ((b.length === 14 || b.length === 15) && hasCrc(b, crcB)) { body = b.subarray(0, b.length - 2); crc = crcField('CRC_B', b, crcB); }
    else if (b.length === 14 || b.length === 15) { body = b.subarray(0, b.length - 2); crc = crcField('CRC_B', b, crcB); }
    if (body.length !== 12 && body.length !== 13) {
      return U.field('ATQB', b, 'malformed', { severity: 'error', note: 'ATQB is 50 + PUPI(4) + Application data(4) + Protocol info(3 or 4) [+ CRC_B].', children: children });
    }
    children.push(U.field('PUPI', body.subarray(1, 5), null, { note: 'Pseudo-Unique PICC Identifier.' }));
    const pi = body.subarray(9);
    const adcCoded = (pi[2] & 0x04) !== 0;
    children.push(appDataField(body.subarray(5, 9), adcCoded));
    const fsci = pi[1] >> 4;
    const pt = pi[1] & 0x0f;
    const fwi = pi[2] >> 4;
    const piChildren = [
      bitRateField('Bit rate capability', pi[0], 'PICC\u2192PCD', 'PCD\u2192PICC', S3 + ' 7.9.4.3.'),
      U.field('Max frame size (b8-b5 of byte 2)', null, 'FSCI ' + fsci + ' \u2192 FSC ' + frameSize(fsci)),
      U.bitmapField('Protocol type (b4-b1 of byte 2)', [pt], [[
        { mask: 0x08, text: 'b4 (RFU, shall be 0)' },
        { mask: 0x06, text: 'b3-b2 (minimum TR2 in recent editions, otherwise 00)', values: { 0: '00', 2: '01', 4: '10', 6: '11' } },
        { mask: 0x01, text: 'PICC compliant with ISO/IEC 14443-4' },
      ]]),
      U.field('FWI (b8-b5 of byte 3)', null, fwi === 15 ? 'RFU' : fwi + ' \u2192 FWT ' + fmtUs(FWT_UNIT_US * Math.pow(2, fwi)), fwi === 15 ? { severity: 'warn' } : undefined),
      U.bitmapField('ADC / FO (b4-b1 of byte 3)', [pi[2] & 0x0f], [[
        { mask: 0x08, text: 'ADC b4 (RFU)' },
        { mask: 0x04, text: 'ADC b3: application data coded per ISO/IEC 14443-3 (0 = proprietary)' },
        { mask: 0x02, text: 'FO: NAD supported' },
        { mask: 0x01, text: 'FO: CID supported' },
      ]]),
    ];
    if (pi.length === 4) {
      const sfgi = pi[3] >> 4;
      piChildren.push(U.field('Extended byte 4', [pi[3]], 'SFGI ' + sfgi + (sfgi && sfgi < 15 ? ' \u2192 SFGT ' + fmtUs(FWT_UNIT_US * Math.pow(2, sfgi)) : sfgi === 15 ? ' (RFU)' : ' (no SFGT)'),
        { note: 'Extended ATQB (only if requested in REQB/WUPB PARAM b5); b4-b1 RFU.' }));
    }
    children.push(U.field('Protocol info', pi, 'FSC ' + (FS_TABLE[fsci] || 'RFU') + ', ' + (pt & 1 ? 'ISO/IEC 14443-4 compliant' : 'not ISO/IEC 14443-4 compliant'),
      { note: S3 + ' 7.9.4.3', children: piChildren }));
    let sev;
    if (crc) { children.push(crc); sev = crc.severity; }
    return U.field('ATQB', b, 'PUPI ' + U.hex(body.subarray(1, 5)), { note: S3 + ' 7.9.4', severity: sev, children: children });
  }

  function decodeReqb(b) {
    const ch = [U.field('APf', [0x05], 'anticollision prefix')];
    if (b.length !== 3 && b.length !== 5) return U.field('REQB/WUPB', b, 'malformed', { severity: 'error', note: '05 AFI PARAM [+ CRC_B]', children: ch });
    ch.push(U.field('AFI', [b[1]], afiText(b[1])));
    const p = b[2];
    const n = p & 7;
    const wup = !!(p & 0x08);
    ch.push(U.bitmapField('PARAM', [p], [[
      { mask: 0xe0, rfu: true },
      { mask: 0x10, text: 'Extended ATQB supported' },
      { mask: 0x08, text: 'WUPB (0 = REQB)' },
      { mask: 0x07, text: 'N (number of slots)', values: { 0: '1', 1: '2', 2: '4', 3: '8', 4: '16' } },
    ]]));
    let sev;
    if (b.length === 5) { const c = crcField('CRC_B', b, crcB); sev = c.severity; ch.push(c); }
    return U.field(wup ? 'WUPB' : 'REQB', b, 'AFI ' + hx(b[1]) + ', ' + (n <= 4 ? (1 << n) + ' slot' + (n ? 's' : '') : 'RFU slots'),
      { note: S3 + ' 7.7', severity: sev, children: ch });
  }

  function decodeAttrib(b) {
    const ch = [U.field('Command', [0x1D], 'ATTRIB')];
    let body = b;
    let crc = null;
    if (b.length >= 11) { body = b.subarray(0, b.length - 2); crc = crcField('CRC_B', b, crcB); }
    if (body.length < 9) return U.field('ATTRIB', b, 'malformed', { severity: 'error', note: '1D + PUPI(4) + Param1-4 [+ INF] + CRC_B', children: ch });
    ch.push(U.field('Identifier (PUPI)', body.subarray(1, 5), null));
    const p1 = body[5]; const p2 = body[6]; const p3 = body[7]; const p4 = body[8];
    ch.push(U.bitmapField('Param 1', [p1], [[
      { mask: 0xc0, text: 'Minimum TR0', values: { 0x00: 'default', 0x40: 'code 01', 0x80: 'code 10', 0xc0: 'RFU' } },
      { mask: 0x30, text: 'Minimum TR1', values: { 0x00: 'default', 0x10: 'code 01', 0x20: 'code 10', 0x30: 'RFU' } },
      { mask: 0x08, text: 'EOF suppression (PICC may omit EOF)' },
      { mask: 0x04, text: 'SOF suppression (PICC may omit SOF)' },
      { mask: 0x03, rfu: true },
    ]]));
    const fsdi = p2 & 0x0f;
    ch.push(U.field('Param 2', [p2], 'FSD ' + (FS_TABLE[fsdi] || 'RFU'), {
      children: [
        U.field('PICC\u2192PCD bit rate (b8-b7)', null, BR_CODE[p2 >> 6]),
        U.field('PCD\u2192PICC bit rate (b6-b5)', null, BR_CODE[(p2 >> 4) & 3]),
        U.field('FSDI (b4-b1)', null, fsdi + ' \u2192 FSD ' + frameSize(fsdi)),
      ],
    }));
    ch.push(U.field('Param 3', [p3], 'protocol type ' + (p3 & 0x0f).toString(2).padStart(4, '0') + (p3 & 1 ? ' (ISO/IEC 14443-4)' : ''),
      { note: 'b4-b1 confirm the protocol type from the ATQB; b8-b5 RFU.', severity: p3 & 0xf0 ? 'warn' : undefined }));
    ch.push(U.field('Param 4', [p4], 'CID ' + (p4 & 0x0f), { note: 'b8-b5 RFU.', severity: p4 & 0xf0 ? 'warn' : undefined }));
    const inf = body.subarray(9);
    if (inf.length) ch.push(U.field('Higher layer INF', inf, null, { note: 'Optional higher layer command.' }));
    let sev;
    if (crc) { ch.push(crc); sev = crc.severity; }
    return U.field('ATTRIB', b, 'PUPI ' + U.hex(body.subarray(1, 5)) + ', CID ' + (p4 & 0x0f), { note: S3 + ' 7.10', severity: sev, children: ch });
  }

  function decode3b(input) {
    const b = toU8(input);
    if (!b.length) return errField('ISO 14443-3 Type B frame', b, 'Empty.');
    const c = b[0];
    if (c === 0x05) return decodeReqb(b);
    if ((c & 0x0f) === 0x05 && (b.length === 1 || b.length === 3)) {
      const ch = [U.field('APn', [c], 'slot ' + ((c >> 4) + 1))];
      if (b.length === 3) ch.push(crcField('CRC_B', b, crcB));
      return U.field('Slot-MARKER', b, 'slot ' + ((c >> 4) + 1), { note: S3 + ' 7.8', children: ch });
    }
    if (c === 0x1D) return decodeAttrib(b);
    if (c === 0x50 && b.length >= 12) return decodeAtqb(b);
    if (c === 0x50 && (b.length === 5 || b.length === 7)) {
      const ch = [U.field('Command', [0x50], 'HLTB'), U.field('Identifier (PUPI)', b.subarray(1, 5), null)];
      let sev;
      if (b.length === 7) { const f = crcField('CRC_B', b, crcB); sev = f.severity; ch.push(f); }
      return U.field('HLTB', b, 'halt PUPI ' + U.hex(b.subarray(1, 5)), { note: S3 + ' 7.11; answered with 00 + CRC_B.', severity: sev, children: ch });
    }
    return U.field('ISO 14443-3 Type B frame', b, 'unknown', { severity: 'warn',
      note: 'Known frames: REQB/WUPB 05, Slot-MARKER x5, ATQB 50 (12-15 bytes), ATTRIB 1D, HLTB 50 + PUPI.' });
  }

  function detect3b(input) {
    const b = toU8(input);
    if (!b.length) return 0;
    const c = b[0];
    const crcOk = hasCrc(b, crcB);
    if (c === 0x05) {
      if (b.length === 5) return crcOk ? 0.9 : 0.1;
      if (b.length === 3) return (b[2] & 0xe0) === 0 && (b[2] & 7) <= 4 ? 0.4 : 0.1;
    }
    if (c === 0x50) {
      if (b.length === 14 || b.length === 15) return crcOk ? 0.9 : 0.2;
      if (b.length === 12 || b.length === 13) return 0.3;
      if (b.length === 7) return crcOk ? 0.8 : 0.1;
      if (b.length === 5) return 0.2;
    }
    if (c === 0x1D) {
      if (b.length >= 11 && crcOk) return 0.85;
      if (b.length === 9) return 0.3;
    }
    if ((c & 0x0f) === 0x05 && c !== 0x05 && b.length === 3 && crcOk) return 0.7;
    return 0;
  }

  // ---------------------------------------------------------------- CRC decoders

  function crcDecoder(kind, fn) {
    return function (input) {
      const b = toU8(input);
      const c = fn(b);
      return U.field(kind, b, U.hex(c), { note: 'Computed over the given bytes; transmitted LSB first: ' + U.hex(b) + ' ' + U.hex(c) + '.' });
    };
  }

  // ---------------------------------------------------------------- module

  return {
    id: 'iso14443',
    crcA: crcA,
    crcB: crcB,
    tags: {},
    commands: [],
    statusWords: {},
    decoders: {
      atqa: { name: 'ATQA (ISO 14443-3 Type A)', decode: decodeAtqa, detect: detectAtqa },
      sak: { name: 'SAK (ISO 14443-3 Type A)', decode: decodeSak, detect: detectSak },
      uid: { name: 'UID (ISO 14443-3 Type A)', decode: decodeUid, detect: detectUid },
      rats: { name: 'RATS (ISO 14443-4)', decode: decodeRats, detect: detectRats },
      ats: { name: 'ATS (ISO 14443-4)', decode: decodeAts, detect: detectAts },
      pps: { name: 'PPS request / response (ISO 14443-4)', decode: decodePps, detect: detectPps },
      block: { name: 'ISO 14443-4 block (I/R/S)', decode: function (b, ctx) { return decodeBlockWith(b, ctx, null); }, detect: detectBlock },
      'block-command': { name: 'ISO 14443-4 block, INF = command APDU', decode: function (b, ctx) { return decodeBlockWith(b, ctx, 'command'); } },
      'block-response': { name: 'ISO 14443-4 block, INF = response APDU', decode: function (b, ctx) { return decodeBlockWith(b, ctx, 'response'); } },
      'iso14443-3a': { name: 'ISO 14443-3 Type A frame (REQA/WUPA/HLTA/SELECT)', decode: decode3a, detect: detect3a },
      'iso14443-3b': { name: 'ISO 14443-3 Type B frame (REQB/ATQB/ATTRIB/HLTB)', decode: decode3b, detect: detect3b },
      'crc-a': { name: 'CRC_A (ISO 14443-3 Type A)', decode: crcDecoder('CRC_A', crcA) },
      'crc-b': { name: 'CRC_B (ISO 14443-3 Type B)', decode: crcDecoder('CRC_B', crcB) },
    },
  };
});
