'use strict';
const test = require('node:test');
const assert = require('node:assert');
const Codec = require('../public/lib/codec.js');
const emv = require('../public/lib/dec-emv.js');
const M = require('../public/lib/dec-8583.js');
const Core = require('../public/lib/dec-core.js');
const FO = require('../public/lib/field-offsets.js');

const dec = Core.create([emv, M]);
const hex = (b) => Codec.bytesToHex(b).replace(/\s/g, '').toUpperCase();
const tlv = (t, v) => t + (v.length / 2).toString(16).padStart(2, '0').toUpperCase() + v;
const byName = (f, prefix) => (f.children || []).find((c) => c.name.indexOf(prefix) === 0);
const de = (f, n) => byName(f, 'DE ' + n + ':');

const DE55 = tlv('9F26', '1234567890ABCDEF') + tlv('9F27', '80') + tlv('9F10', '0110A00003220000000000000000000000FF') +
  tlv('9F37', '12345678') + tlv('95', '0000048000') + tlv('9A', '241225') + tlv('9C', '00') + tlv('5F2A', '0978') +
  tlv('82', '3900') + tlv('9F02', '000000001000') + tlv('9F36', '0001');

const AUTH = {
  mti: '0100',
  fields: {
    2: '4761739001010010', 3: '001000', 4: '000000001000', 7: '1225103000', 11: '123456', 12: '103000', 13: '1225',
    14: '2512', 22: '051', 23: '001', 25: '00', 32: '12345', 35: '4761739001010010=25122011143804400000', 37: '436510123456',
    41: 'TERM0001', 42: 'MERCHANT0000001', 43: 'ACME STORE               PARIS        FR', 49: '978', 52: '0123456789ABCDEF',
    55: DE55, 70: '301', 128: '1122334455667788',
  },
};

// Every positioned field's bytes must equal its hex (value bytes for TLV fields with valueOffset).
function checkOffsets(root, bytesHex) {
  FO.annotate(root, 0);
  let n = 0;
  FO.walk(root, (f) => {
    if (typeof f.offset !== 'number' || typeof f.hex !== 'string') return;
    const o = typeof f.valueOffset === 'number' ? f.valueOffset : f.offset;
    const l = typeof f.valueOffset === 'number' ? f.valueLength : f.length;
    assert.strictEqual(bytesHex.slice(o * 2, (o + l) * 2), f.hex.toUpperCase(), 'position of ' + f.name);
    n++;
  });
  return n;
}

function errors(root) {
  const out = [];
  FO.walk(root, (f) => { if (f.severity === 'error') out.push(f.name + ': ' + f.note); });
  return out;
}

test('module shape and registration', () => {
  assert.strictEqual(M.id, 'iso8583');
  const ids = dec.listDecoders().map((d) => d.module + ':' + d.id);
  assert.ok(ids.includes('iso8583:message'));
  assert.ok(ids.includes('iso8583:message-binary') && ids.includes('iso8583:message-ascii'));
  for (let i = 2; i <= 128; i++) if (i !== 65) assert.ok(M.FIELDS[i], 'format for DE ' + i);
  assert.match(M.NAMES[2], /Primary account number/);
});

for (const encoding of ['binary', 'ascii']) {
  for (const lengthHeader of ['none', 'binary2', 'ascii4']) {
    test('round trip: ' + encoding + ', length header ' + lengthHeader, () => {
      const b = M.encodeMessage(AUTH, { encoding, lengthHeader, tpdu: encoding === 'binary' ? '6000010000' : null });
      const f = dec.decodeAs('iso8583:message', b);
      assert.deepStrictEqual(errors(f), []);
      assert.ok(!f.severity, f.note);
      if (lengthHeader !== 'none') {
        const h = byName(f, 'Length header');
        assert.ok(h, 'length header detected');
        assert.strictEqual(h.value, (b.length - (lengthHeader === 'ascii4' ? 4 : 2)) + ' bytes');
      } else assert.ok(!byName(f, 'Length header'));
      if (encoding === 'binary') assert.ok(byName(f, 'TPDU'));
      assert.match(byName(f, 'MTI').value, /^0100: Authorization request/);
      assert.match(byName(f, 'Primary bitmap').value, /^DE 1, 2, 3, 4, 7/);
      assert.strictEqual(de(f, 1).value, 'DE 70, 128');
      assert.strictEqual(de(f, 2).value, '4761739001010010');
      assert.match(de(f, 2).note, /Luhn check digit OK/);
      assert.match(de(f, 3).value, /^001000/);
      assert.match(byName(de(f, 3), 'From account').value, /Savings/);
      assert.strictEqual(de(f, 4).value, '10.00 EUR');
      assert.strictEqual(de(f, 7).value, '12-25 10:30:00 UTC');
      assert.strictEqual(de(f, 11).value, '123456');
      assert.strictEqual(de(f, 14).value, '2025-12 (YYMM)');
      assert.match(byName(de(f, 22), 'PAN entry mode').value, /^05/);
      assert.strictEqual(de(f, 23).value, '001');
      assert.strictEqual(de(f, 32).value, '12345');
      assert.match(de(f, 35).value, /^4761739001010010 exp 2025-12 svc 201/);
      assert.strictEqual(de(f, 41).value, 'TERM0001');
      assert.strictEqual(byName(de(f, 43), 'City').value, 'PARIS');
      assert.match(de(f, 49).value, /978 EUR/);
      assert.strictEqual(de(f, 52).value.slice(0, 16), '0123456789ABCDEF');
      assert.match(de(f, 70).value, /Echo test/);
      assert.strictEqual(de(f, 128).value.slice(0, 16), '1122334455667788');
      const d55 = de(f, 55);
      assert.match(d55.value, /11 EMV data objects/);
      const tags = d55.children.filter((c) => c.tag).map((c) => c.tag);
      assert.deepStrictEqual(tags, ['9F26', '9F27', '9F10', '9F37', '95', '9A', '9C', '5F2A', '82', '9F02', '9F36']);
      assert.strictEqual(d55.children.find((c) => c.tag === '9F27').value, 'ARQC');
      const n = checkOffsets(f, hex(b));
      assert.ok(n > 40);
      if (encoding === 'binary') {
        // EMV children of DE 55 are located inside the message
        const ac = d55.children.find((c) => c.tag === '9F26');
        assert.strictEqual(hex(b).slice(ac.offset * 2, (ac.offset + ac.length) * 2), '9F2608' + '1234567890ABCDEF');
      }
      assert.ok(M.looksLike8583(b));
    });
  }
}

test('binary encoding details: BCD lengths and odd-length padding', () => {
  const b = M.encodeMessage({ mti: '0200', fields: { 2: '476173900101001', 3: '000000', 22: '051' } }, { encoding: 'binary' });
  // MTI 0200, bitmap 6000040000000000, DE2: LL=15, 8 bytes "4761739001010010" -> left padded 0 (default)
  assert.strictEqual(hex(b), '0200' + '6000040000000000' + '15' + '0476173900101001' + '000000' + '0051');
  const f = dec.decodeAs('iso8583:message-binary', b);
  assert.strictEqual(de(f, 2).value, '476173900101001');
  assert.match(de(f, 2).note, /left padded with 0/);
  const r = M.encodeMessage({ mti: '0200', fields: { 2: '476173900101001' } }, { encoding: 'binary', oddPad: 'right' });
  // right padding with F is not the default: variable numeric is left padded unless oddPad says otherwise
  const g = dec.decodeAs('iso8583:message', r);
  assert.strictEqual(de(g, 2).value, '476173900101001');
  const s = M.encodeMessage({ mti: '0200', fields: { 35: '4761739001010010=2512201' } }, { encoding: 'binary' });
  const t = dec.decodeAs('iso8583:message', s);
  assert.match(de(t, 35).value, /^4761739001010010 exp 2025-12 svc 201/);
  // LLLVAR length in binary is 2 BCD bytes
  const l = M.encodeMessage({ mti: '0100', fields: { 55: '9F270180' } }, { encoding: 'binary' });
  assert.strictEqual(hex(l).slice(20), '0004' + '9F270180');
});

test('ASCII encoding details: hex bitmap, ASCII lengths, DE 55 hex encoded, alpha currency', () => {
  const b = M.encodeMessage({ mti: '0200', fields: { 3: '000000', 4: '000000012345', 49: '840', 55: '9F270140' } }, { encoding: 'ascii' });
  assert.strictEqual(Buffer.from(b).toString('latin1'), '0200' + '3000000000008200' + '000000' + '000000012345' + '840' + '008' + '9F270140');
  const f = dec.decodeAs('iso8583:message', b);
  assert.ok(/ASCII/.test(f.value));
  assert.match(byName(f, 'Primary bitmap').note, /Hex encoded in ASCII/);
  assert.strictEqual(de(f, 4).value, '123.45 USD');
  const d55 = de(f, 55);
  assert.strictEqual(d55.children[0].value, '8 characters');
  assert.strictEqual(d55.children[0].offset, 41);
  assert.strictEqual(d55.children[1].tag, '9F27');
  assert.match(d55.note, /hex encoded in ASCII/);
  checkOffsets(f, hex(b));
  // alphabetic currency code in ASCII messages
  const a = M.encodeMessage({ mti: '0200', fields: { 4: '000000001000', 49: 'JPY' } }, { encoding: 'ascii' });
  const g = dec.decodeAs('iso8583:message', a);
  assert.match(de(g, 49).value, /^JPY/);
  assert.strictEqual(de(g, 4).value, '1000 JPY');
  assert.ok(!de(g, 49).severity);
  // ASCII MTI with a binary bitmap
  const mixed = Uint8Array.from([...Buffer.from('0800'), 0, 0x20, 0, 0, 0, 0, 0, 0, ...Buffer.from('123456')]);
  const h = dec.decodeAs('iso8583:message', mixed);
  assert.deepStrictEqual(errors(h), []);
  assert.strictEqual(de(h, 11).value, '123456');
  assert.match(byName(h, 'MTI').value, /Network management request/);
});

test('0110 response: response code, issuer authentication data, MAC', () => {
  const de55 = tlv('91', '1122334455667788' + '3030') + tlv('72', tlv('9F18', '11223344') + tlv('86', '84240000081122334455667788'));
  const b = M.encodeMessage({ mti: '0110', fields: { 2: '4761739001010010', 4: '000000001000', 11: '123456', 38: 'A1B2C3', 39: '05', 49: '978', 55: de55, 64: '0102030405060708' } });
  const f = dec.decodeAs('iso8583:message', b);
  assert.deepStrictEqual(errors(f), []);
  assert.match(byName(f, 'MTI').value, /Authorization request response/);
  assert.strictEqual(de(f, 39).value, '05: Do not honour');
  assert.strictEqual(de(f, 38).value, 'A1B2C3');
  const d55 = de(f, 55);
  assert.ok(d55.children.find((c) => c.tag === '91'));
  assert.ok(d55.children.find((c) => c.tag === '72').children.find((c) => c.tag === '86'));
  assert.match(de(f, 64).note, /authentication code/);
  checkOffsets(f, hex(b));
});

test('MTI meanings, 1993 tertiary bitmap, DE 54 and DE 90', () => {
  const r = dec.decodeAs('iso8583:message', M.encodeMessage({ mti: '0421', fields: { 11: '000001', 54: '1001840C000000000500', 90: '010012345612251430150000012345600000000000' } }));
  const mti = byName(r, 'MTI');
  assert.match(mti.value, /^0421: Reversal \/ chargeback advice \(acquirer repeat\)/);
  assert.deepStrictEqual(mti.children.map((c) => c.value[0]), ['0', '4', '2', '1']);
  assert.strictEqual(byName(de(r, 54), 'Amount 1').value, '5.00 USD');
  assert.strictEqual(byName(de(r, 90), 'Original STAN').value, '123456');
  checkOffsets(r, hex(M.encodeMessage({ mti: '0421', fields: { 11: '000001', 54: '1001840C000000000500', 90: '010012345612251430150000012345600000000000' } })));
  // 1993: DE 65 is the tertiary bitmap; a DE above 128 cannot be located
  const b = Codec.hexToBytes('1100' + '8000000000000000' + '8000000000000000' + '8000000000000000' + '0102');
  const f = dec.decodeAs('iso8583:message', b);
  assert.ok(de(f, 65));
  assert.strictEqual(de(f, 65).value, 'DE 129');
  assert.strictEqual(f.severity, 'error');
  assert.match(f.note, /DE 129/);
});

test('field offsets: hex slice at offset/length equals field hex', () => {
  const b = M.encodeMessage(AUTH, { encoding: 'binary', tpdu: '6000010000', lengthHeader: 'binary2' });
  const f = M.decodeMessage(b);
  const h = hex(b);
  // positions are set by the decoder itself (before any annotation)
  for (const c of f.children) {
    assert.strictEqual(typeof c.offset, 'number', c.name);
    assert.strictEqual(h.slice(c.offset * 2, (c.offset + c.length) * 2), c.hex, c.name);
  }
  // children of the top-level fields are contiguous and cover the whole message
  let pos = 0;
  for (const c of f.children) { assert.strictEqual(c.offset, pos, c.name); pos += c.length; }
  assert.strictEqual(pos, b.length);
  checkOffsets(f, h);
});

test('auto-detection', () => {
  const b = M.encodeMessage(AUTH, { encoding: 'binary' });
  const a = dec.decodeAuto(b);
  assert.strictEqual(a.detected, 'iso8583:message');
  const s = M.encodeMessage(AUTH, { encoding: 'ascii', lengthHeader: 'ascii4' });
  assert.strictEqual(dec.decodeAuto(s).detected, 'iso8583:message');
  // APDUs and TLV are not taken for ISO 8583
  for (const h of ['00A404000E325041592E5359532E444446303100', '6F0E840E325041592E5359532E4444463031', '9000', '0102030405060708090A0B0C']) {
    assert.strictEqual(M.looksLike8583(Codec.hexToBytes(h)), false, h);
  }
  assert.strictEqual(M.looksLike8583(new Uint8Array(0)), false);
  assert.strictEqual(M.looksLike8583('zz'), false);
});

test('forced length header and TPDU options', () => {
  const b = M.encodeMessage({ mti: '0800', fields: { 11: '000001', 70: '001' } }, { lengthHeader: 'binary2' });
  const f = M.decodeMessage(b, { lengthHeader: 'none' });
  assert.ok(f.severity, 'without the header the bytes do not parse cleanly');
  const g = M.decodeMessage(b, { lengthHeader: 'binary2', tpdu: false });
  assert.ok(!g.severity);
  // wrong header value: warning, still decodes
  const w = Uint8Array.from(b); w[1] += 1;
  const h = M.decodeMessage(w, { lengthHeader: 'binary2' });
  assert.strictEqual(byName(h, 'Length header').severity, 'warn');
  assert.strictEqual(de(h, 70).value, '001: Sign-on');
});

test('malformed and truncated input never throws', () => {
  const b = M.encodeMessage(AUTH, { encoding: 'binary' });
  for (let n = 0; n <= b.length; n++) {
    const f = dec.decodeAs('iso8583:message', b.subarray(0, n));
    assert.ok(f && typeof f === 'object');
    if (n < b.length) assert.ok(f.severity, 'truncated at ' + n);
    FO.annotate(f, 0);
  }
  const t = M.decodeMessage(b.subarray(0, 30));
  const last = t.children[t.children.length - 1];
  assert.strictEqual(last.severity, 'error');
  assert.match(t.note, /left|past the end/);
  // invalid BCD length indicator
  const bad = Codec.hexToBytes('0100' + '4000000000000000' + 'AA' + '1234');
  const f = M.decodeMessage(bad);
  assert.strictEqual(f.severity, 'error');
  assert.match(f.note, /not BCD/);
  // non-digit in a numeric field: warning
  const nd = Codec.hexToBytes('0200' + '2000000000000000' + 'A00000');
  assert.strictEqual(de(M.decodeMessage(nd), 3).severity, 'warn');
  // trailing bytes
  const tr = Uint8Array.from([...M.encodeMessage({ mti: '0800', fields: { 11: '000001' } }), 0xFF]);
  assert.strictEqual(byName(M.decodeMessage(tr), 'Trailing data').severity, 'warn');
  // random garbage
  let seed = 7;
  const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) & 0xFF;
  for (let i = 0; i < 300; i++) {
    const g = Uint8Array.from({ length: 1 + (i % 80) }, rnd);
    for (const opts of [{}, { encoding: 'ascii' }, { encoding: 'binary', tpdu: true, lengthHeader: 'ascii4' }]) {
      const f2 = M.decodeMessage(g, opts);
      assert.ok(f2.name);
      checkOffsets(f2, hex(g));
    }
    M.looksLike8583(g);
  }
});

test('LLLVAR claiming 999 bytes runs past the end: error, decoding stops', () => {
  const bin = Codec.hexToBytes('0100' + '0000000000000200' + '0999' + '9F2701');
  const f = dec.decodeAs('iso8583:message', bin);
  const d55 = de(f, 55);
  assert.strictEqual(d55.severity, 'error');
  assert.match(d55.note, /claims 999 bytes/);
  assert.strictEqual(d55.offset + d55.length, bin.length);
  assert.strictEqual(byName(d55, 'Length indicator').value, '999 bytes');
  assert.strictEqual(f.severity, 'error');
  const asc = Uint8Array.from(Buffer.from('0100' + '0000000000000200' + '999' + '9F2701'));
  const g = dec.decodeAs('iso8583:message', asc);
  assert.strictEqual(de(g, 55).severity, 'error');
  // a length above the maximum of the element is flagged even when the bytes are there
  const over = Uint8Array.from(Buffer.from('0200' + '4000000000000000' + '25' + '1234567890123456789012345'));
  const h = M.decodeMessage(over);
  assert.strictEqual(byName(de(h, 2), 'Length indicator').severity, 'error');
  checkOffsets(h, hex(over));
});

test('timing bound on large crafted input', () => {
  // Every field present, each LLLVAR at its 999 maximum, then 2 MB of trailing junk.
  const fields = {};
  for (let i = 2; i <= 128; i++) {
    if (i === 65) continue;
    const d = M.FIELDS[i];
    if (d[0] === 'b') fields[i] = 'AB'.repeat(d[2] ? 499 : d[1]); // ASCII doubles variable binary data
    else if (d[0] === 'xn') fields[i] = 'C' + '1'.repeat(d[1]);
    else if (d[0] === 'n' || d[0] === 'z') fields[i] = '1'.repeat(d[1]);
    else fields[i] = 'A'.repeat(d[1]);
  }
  for (const encoding of ['binary', 'ascii']) {
    const msg = M.encodeMessage({ mti: '0200', fields }, { encoding });
    const big = new Uint8Array(msg.length + 2 * 1024 * 1024);
    big.set(msg, 0);
    big.fill(0x39, msg.length);
    const t0 = Date.now();
    const f = dec.decodeAs('iso8583:message', big);
    M.looksLike8583(big);
    const ms = Date.now() - t0;
    assert.ok(ms < 3000, 'took ' + ms + ' ms');
    assert.ok(de(f, 127), encoding);
    assert.strictEqual(byName(f, 'Trailing data').length, 2 * 1024 * 1024);
  }
  // 2 MB of a repeated length indicator / bitmap pattern
  const junk = new Uint8Array(2 * 1024 * 1024).fill(0xFF);
  junk[0] = 0x01; junk[1] = 0x00;
  const t1 = Date.now();
  M.decodeMessage(junk);
  M.decodeMessage(junk, { encoding: 'ascii' });
  assert.ok(Date.now() - t1 < 3000);
});
