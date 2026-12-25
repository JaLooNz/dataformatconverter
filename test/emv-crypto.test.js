'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const C = require('../public/lib/emv-crypto.js');

const R = C.raw;
const h = (s) => R.hexToBytes(s);
const x = (b) => R.toHex(b);
const ascii = (s) => Buffer.from(s, 'latin1').toString('hex');

test('DES known answer (FIPS 81 / classic "Now is t" vector)', () => {
  const d = R.des(h('0123456789ABCDEF'));
  assert.equal(x(d.encrypt(h('4E6F772069732074'))), '3FA40E8A984D4815');
  assert.equal(x(d.decrypt(h('3FA40E8A984D4815'))), '4E6F772069732074');
  assert.equal(C.cipher({ alg: 'des', key: '01 23 45 67 89 AB CD EF', data: '4E6F7720 69732074' }).hex, '3FA40E8A984D4815');
});

test('TDES 2-key / 3-key ECB and CBC (cross-checked with OpenSSL-backed python cryptography)', () => {
  // KCV of the classic test key
  assert.equal(C.kcv({ key: '0123456789ABCDEFFEDCBA9876543210' }).hex, '08D7B4');
  const k3 = '0123456789ABCDEFFEDCBA987654321089ABCDEF01234567';
  const data = ascii('Now is the time for all ');
  const ct = C.cipher({ alg: 'tdes', mode: 'cbc', key: k3, iv: '1122334455667788', data });
  assert.equal(ct.cipher, 'TDES (3-key)');
  assert.equal(ct.hex, '7EF87164B1B70914AE97763D4442FF604E7C1789956B7563');
  const pt = C.cipher({ alg: 'tdes', mode: 'cbc', op: 'decrypt', key: k3, iv: '1122334455667788', data: ct.hex });
  assert.equal(pt.hex, data.toUpperCase());
  // 2-key TDES = 3-key with K3 = K1
  const a = C.cipher({ key: '0123456789ABCDEFFEDCBA9876543210', data: '0000000000000000' }).hex;
  const b = C.cipher({ key: '0123456789ABCDEFFEDCBA98765432100123456789ABCDEF', data: '0000000000000000' }).hex;
  assert.equal(a, b);
  assert.equal(a, '08D7B4FB629D0885');
});

test('AES FIPS 197 appendix C vectors (128, 192, 256), both directions', () => {
  const pt = '00112233445566778899AABBCCDDEEFF';
  const vec = [
    ['000102030405060708090A0B0C0D0E0F', '69C4E0D86A7B0430D8CDB78070B4C55A'],
    ['000102030405060708090A0B0C0D0E0F1011121314151617', 'DDA97CA4864CDFE06EAF70A0EC0D7191'],
    ['000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F', '8EA2B7CA516745BFEAFC49904B496089'],
  ];
  for (const [k, ct] of vec) {
    assert.equal(C.cipher({ alg: 'aes', key: k, data: pt }).hex, ct);
    assert.equal(C.cipher({ alg: 'aes', op: 'decrypt', key: k, data: ct }).hex, pt);
  }
  // FIPS 197 appendix B
  assert.equal(C.cipher({ alg: 'aes', key: '2B7E151628AED2A6ABF7158809CF4F3C', data: '3243F6A8885A308D313198A2E0370734' }).hex, '3925841D02DC09FBDC118597196A0B32');
});

test('AES-128 CBC (NIST SP 800-38A F.2.1) and method 2 padding round trip', () => {
  const key = '2B7E151628AED2A6ABF7158809CF4F3C', iv = '000102030405060708090A0B0C0D0E0F';
  const r = C.cipher({ alg: 'aes', mode: 'cbc', key, iv, data: '6BC1BEE22E409F96E93D7E117393172AAE2D8A571E03AC9C9EB76FAC45AF8E51' });
  assert.equal(r.hex, '7649ABAC8119B246CEE98E9B12E9197D5086CB9B507219EE95DB113A917678B2');
  const e = C.cipher({ alg: 'aes', mode: 'cbc', key, iv, padding: 'm2', data: '01 02 03' });
  assert.equal(e.input, '01020380000000000000000000000000');
  assert.equal(C.cipher({ alg: 'aes', mode: 'cbc', op: 'decrypt', key, iv, padding: 'm2', data: e.hex }).hex, '010203');
});

test('ISO 9797-1 padding methods 1 and 2', () => {
  assert.equal(x(R.pad(h('0102'), 'm1', 8)), '0102000000000000');
  assert.equal(x(R.pad(h('0102030405060708'), 'm1', 8)), '0102030405060708');
  assert.equal(x(R.pad(new Uint8Array(0), 'm1', 8)), '0000000000000000');
  assert.equal(x(R.pad(h('0102'), 'm2', 8)), '0102800000000000');
  assert.equal(x(R.pad(h('0102030405060708'), 'm2', 8)), '01020304050607088000000000000000');
});

test('NIST SP 800-38B CMAC: AES-128 examples', () => {
  const key = '2B7E151628AED2A6ABF7158809CF4F3C';
  const M = '6BC1BEE22E409F96E93D7E117393172AAE2D8A571E03AC9C9EB76FAC45AF8E5130C81C46A35CE411E5FBC1191A0A52EFF69F2445DF4F9B17AD2B417BE66C3710';
  const vec = [[0, 'BB1D6929E95937287FA37D129B756746'], [16, '070A16B46B4D4144F79BDD9DD04A287C'], [40, 'DFA66747DE9AE63030CA32611497C827'], [64, '51F0BEBF7E3B9D92FC49741779363CFE']];
  for (const [n, mac] of vec) assert.equal(C.mac({ alg: 'cmac', cipher: 'aes', key, data: M.slice(0, n * 2) }).hex, mac, 'Mlen ' + n);
  const r = C.mac({ alg: 'cmac', cipher: 'aes', key, data: '' });
  assert.equal(r.k1, 'FBEED618357133667C85E08F7236A8DE');
  assert.equal(r.k2, 'F7DDAC306AE266CCF90BC11EE46D513B');
});

test('NIST SP 800-38B CMAC: TDES (3-key and 2-key) examples', () => {
  const M = '6BC1BEE22E409F96E93D7E117393172AAE2D8A571E03AC9C9EB76FAC45AF8E51';
  const k3 = '8AA83BF8CBDA10620BC1BF19FBB6CD58BC313D4A371CA8B5';
  for (const [n, mac] of [[0, 'B7A688E122FFAF95'], [8, '8E8F293136283797'], [20, '743DDBE0CE2DC2ED'], [32, '33E6B1092400EAE5']]) {
    assert.equal(C.mac({ alg: 'cmac', cipher: 'tdes', key: k3, data: M.slice(0, n * 2) }).hex, mac, '3-key Mlen ' + n);
  }
  const k2 = '4CF15134A2850DD58A3D10BA80570D38';
  for (const [n, mac] of [[0, 'BD2EBF9A3BA00361'], [8, '4FF2AB813C53CE83'], [20, '62DD1B471902BD4E'], [32, '31B1E431DABC4EB8']]) {
    assert.equal(C.mac({ alg: 'cmac', cipher: 'tdes', key: k2, data: M.slice(0, n * 2) }).hex, mac, '2-key Mlen ' + n);
  }
});

test('ISO/IEC 9797-1 annex B MAC algorithm 1 and 3 (retail MAC) examples', () => {
  const key = '0123456789ABCDEFFEDCBA9876543210';
  const d1 = ascii('Now is the time for all ');
  assert.equal(C.mac({ alg: 'm1', cipher: 'tdes', key: '0123456789ABCDEF', data: d1, padding: 'm1' }).hex, '70A30640CC76DD8B');
  assert.equal(C.mac({ alg: 'm3', key, data: d1, padding: 'm1' }).hex, 'A1C72E74EA3FA9B6');
  const d2 = ascii('Now is the time for it');
  assert.equal(C.mac({ alg: 'm1', cipher: 'tdes', key: '0123456789ABCDEF', data: d2, padding: 'm1' }).hex, 'E45B3AD2B7CC0856');
  assert.equal(C.mac({ alg: 'm1', cipher: 'tdes', key: '0123456789ABCDEF', data: d2, padding: 'm2' }).hex, 'A924C72136149211');
  assert.equal(C.mac({ alg: 'm3', key, data: d2, padding: 'm1' }).hex, '2E2B1428CC78254F');
  assert.equal(C.mac({ alg: 'm3', key, data: d2, padding: 'm2' }).hex, '5A692CE64F404145');
  // truncation
  assert.equal(C.mac({ alg: 'm3', key, data: d2, padding: 'm2', length: 4 }).hex, '5A692CE6');
});

test('KCV variants, parity check / fix, XOR', () => {
  const aes = '2B7E151628AED2A6ABF7158809CF4F3C';
  assert.equal(C.kcv({ key: aes, alg: 'aes', method: 'encrypt' }).full, C.cipher({ alg: 'aes', key: aes, data: '00'.repeat(16) }).hex);
  assert.equal(C.kcv({ key: aes, alg: 'aes', method: 'cmac' }).full, C.mac({ alg: 'cmac', cipher: 'aes', key: aes, data: '00'.repeat(16) }).hex);
  assert.equal(C.kcv({ key: aes, alg: 'aes', method: 'cmac', length: 5 }).hex.length, 10);
  const p = C.parity({ key: '0123456789ABCDEF' });
  assert.equal(p.ok, true);
  const q = C.parity({ key: '0023456789ABCDEE' });
  assert.equal(q.ok, false);
  assert.deepEqual(q.badBytes, [0, 7]);
  assert.equal(q.fixed, '0123456789ABCDEF');
  assert.equal(C.xor({ a: '1111', b: '0123' }).hex, '1032');
  assert.match(C.xor({ a: '11', b: '0123' }).error, /different lengths/);
});

test('EMV ICC master key derivation option A (cross-checked with an independent python implementation)', () => {
  const r = C.deriveIccMk({ imk: '0123456789ABCDEFFEDCBA9876543210', pan: '5413330089600010', psn: '01' });
  assert.equal(r.method, 'Option A');
  assert.equal(r.y, '1333008960001001'); // rightmost 16 digits of PAN || PSN
  assert.equal(r.hex, '438F4A976EC80DB3F4D31C0DCB32A226');
  // self-consistency: ZL = TDES(IMK)[Y], ZR = TDES(IMK)[Y xor FF..]
  const tdes = R.des(h('0123456789ABCDEFFEDCBA9876543210'));
  assert.equal(r.zl, x(tdes.encrypt(h(r.y))));
  assert.equal(r.zr, x(tdes.encrypt(h(r.y).map((b) => b ^ 0xff))));
  assert.equal(C.parity({ key: r.hex }).ok, true);
  // short PAN: Y is left-padded with zeros; empty PSN means 00
  assert.equal(C.deriveIccMk({ imk: '0123456789ABCDEFFEDCBA9876543210', pan: '12345678901', psn: '' }).y, '0001234567890100');
  // no parity adjustment
  const raw = C.deriveIccMk({ imk: '0123456789ABCDEFFEDCBA9876543210', pan: '5413330089600010', psn: '01', parity: false });
  assert.equal(raw.hex, r.zl + r.zr);
});

test('EMV ICC master key derivation option B (PAN > 16 digits, SHA-1 decimalisation)', () => {
  const r = C.deriveIccMk({ imk: '0123456789ABCDEFFEDCBA9876543210', pan: '1234567890123456789', psn: '00' });
  assert.equal(r.method, 'Option B');
  // X = PAN || PSN, left-padded with one 0 to an even number of digits
  assert.equal(r.sha1, x(R.sha1(h('0123456789012345678900'))));
  assert.equal(r.y, '1091924506105297');
  assert.equal(r.hex, '2F9275316B4FCB2A52A1CB1610DCAEF1');
  // SHA-1 known answers
  assert.equal(x(R.sha1(new Uint8Array(0))), 'DA39A3EE5E6B4B0D3255BFEF95601890AFD80709');
  assert.equal(x(R.sha1(Buffer.from('abc'))), 'A9993E364706816ABA3E25717850C26C9CD0D89D');
  // forcing option A on a long PAN takes the rightmost 16 digits of PAN || PSN
  assert.equal(C.deriveIccMk({ imk: '0123456789ABCDEFFEDCBA9876543210', pan: '1234567890123456789', psn: '00', method: 'A' }).y, '6789012345678900');
});

test('session keys: EMV common session key and Mastercard SKD (cross-checked)', () => {
  const mk = '438F4A976EC80DB3F4D31C0DCB32A226';
  const s = C.deriveSessionKey({ mk, atc: '0001' });
  assert.equal(s.rLeft, '0001F00000000000');
  assert.equal(s.rRight, '00010F0000000000');
  assert.equal(s.hex, '5DF449864F547F51A7AE64BF31C226B5');
  const m = C.deriveSessionKey({ mk, atc: '0001', un: '12345678', method: 'mc' });
  assert.equal(m.rLeft, '0001F00012345678');
  assert.equal(m.rRight, '00010F0012345678');
  assert.equal(m.hex, 'DC9B04FE621F5BAE5E195470E3458F1A');
  assert.equal(C.deriveSessionKey({ mk, atc: '0001', method: 'none' }).hex, mk);
  assert.match(C.deriveSessionKey({ mk, atc: '01' }).error, /ATC must be 2 bytes/);
  assert.match(C.deriveSessionKey({ mk, atc: '0001', method: 'mc' }).error, /Unpredictable number/);
});

test('CDOL1 data builder, ARQC generate / verify, ARPC methods 1 and 2', () => {
  const tlv = '9F02 06 000000001000 9F03 06 000000000000 9F1A 02 0840 95 05 0080008000 5F2A 02 0840 9A 03 231225 9C 01 00 9F37 04 12345678 82 02 3900 9F36 02 0001 9F10 07 06010A03A00000';
  const b = C.buildCdol1({ tlv });
  assert.deepEqual(b.missing, []);
  assert.equal(b.hex, '00000000100000000000000008400080008000084023122500123456783900000106010A03A00000');
  // order follows the standard list, not the input order; nested templates are searched
  const b2 = C.buildCdol1({ tlv: '77 0E 9F36 02 0001 9F02 06 000000001000' });
  assert.equal(b2.hex, '0000000010000001');
  assert.ok(b2.missing.includes('95'));

  const sk = '5DF449864F547F51A7AE64BF31C226B5';
  const data = '000000001000000000000000084000800080000840231225000123456739000001';
  const ac = C.cryptogram({ sk, data });
  assert.equal(ac.hex, '6CD70E53ED173A3D'); // cross-checked with python cryptography
  assert.equal(ac.padded, data.toUpperCase() + '80000000000000');
  assert.equal(C.cryptogram({ sk, data, expected: ac.hex }).match, true);
  assert.equal(C.cryptogram({ sk, data, expected: '0000000000000000' }).match, false);
  // method 1 padding gives a different result and is the MAC of the zero-padded data
  const m1 = C.cryptogram({ sk, data, padding: 'm1' });
  assert.notEqual(m1.hex, ac.hex);
  assert.equal(m1.hex, C.mac({ alg: 'm3', key: sk, data, padding: 'm1' }).hex);
  // AES: CMAC, leftmost 8 bytes
  const aesSk = '2B7E151628AED2A6ABF7158809CF4F3C';
  assert.equal(C.cryptogram({ alg: 'aes', sk: aesSk, data: '6BC1BEE22E409F96E93D7E117393172A' }).hex, '070A16B46B4D4144');

  const a1 = C.arpc({ method: 1, sk, arqc: ac.hex, arc: '3030' });
  assert.equal(a1.input, '5CE70E53ED173A3D');
  assert.equal(a1.hex, 'CC25244C29D20B5D');
  assert.equal(a1.hex, C.cipher({ key: sk, data: a1.input }).hex);
  assert.equal(a1.response, 'CC25244C29D20B5D3030');
  const a2 = C.arpc({ method: 2, sk, arqc: ac.hex, csu: '00820000', pad: '' });
  assert.equal(a2.input, ac.hex + '00820000');
  assert.equal(a2.hex, C.mac({ alg: 'm3', key: sk, data: ac.hex + '00820000', padding: 'm2' }).hex.slice(0, 8));
  assert.equal(a2.response, a2.hex + '00820000');
  assert.match(C.arpc({ method: 1, sk, arqc: '00', arc: '3030' }).error, /ARQC must be 8 bytes/);
});

test('PIN block ISO 9564 format 0 (published example) and round trips for formats 0-4', () => {
  // Wikipedia / ISO 9564 example: PIN 1234, PAN 43219876543210987
  const f0 = C.pinBlock({ format: 0, pin: '1234', pan: '43219876543210987' });
  assert.equal(f0.pinField, '041234FFFFFFFFFF');
  assert.equal(f0.panField, '0000987654321098');
  assert.equal(f0.hex, '0412AC89ABCDEF67');
  // 16-digit PAN 4321987654321098: the 12 rightmost digits excluding the check digit (8) are 198765432109
  assert.equal(C.pinBlock({ format: 0, pin: '1234', pan: '4321987654321098' }).hex, '04122D789ABCDEF6');
  const p0 = C.parsePinBlock({ block: f0.hex, pan: '43219876543210987' });
  assert.equal(p0.pin, '1234');
  assert.equal(p0.format, 0);

  const f1 = C.pinBlock({ format: 1, pin: '1234', fill: '0123456789' });
  assert.equal(f1.hex, '1412340123456789');
  assert.equal(C.parsePinBlock({ block: f1.hex }).pin, '1234');
  const r1 = C.pinBlock({ format: 1, pin: '12345' });
  assert.match(r1.hex, /^15[0-9A-F]{14}$/);

  assert.equal(C.pinBlock({ format: 2, pin: '1234' }).hex, '241234FFFFFFFFFF');

  const f3 = C.pinBlock({ format: 3, pin: '1234', pan: '43219876543210987', fill: 'ABCDEFABCD' });
  assert.equal(f3.pinField, '341234ABCDEFABCD');
  assert.equal(f3.hex, R.toHex(R.xor(h('341234ABCDEFABCD'), h('0000987654321098'))));
  const p3 = C.parsePinBlock({ block: f3.hex, pan: '43219876543210987' });
  assert.equal(p3.pin, '1234');
  assert.equal(p3.format, 3);
  const r3 = C.pinBlock({ format: 3, pin: '1234', pan: '43219876543210987' });
  assert.match(r3.pinField, /^341234[A-F]{10}$/);
  assert.match(C.pinBlock({ format: 3, pin: '1234', pan: '43219876543210987', fill: '0123456789' }).error, /A-F/);

  // encrypted with a TDES PIN key
  const key = '0123456789ABCDEFFEDCBA9876543210';
  const e0 = C.pinBlock({ format: 0, pin: '1234', pan: '43219876543210987', key });
  assert.equal(e0.encrypted, C.cipher({ key, data: '0412AC89ABCDEF67' }).hex);
  assert.equal(C.parsePinBlock({ block: e0.encrypted, pan: '43219876543210987', key }).pin, '1234');

  // format 4 (AES) round trip; this is a self-consistency check only
  const ak = '2B7E151628AED2A6ABF7158809CF4F3C';
  const f4 = C.pinBlock({ format: 4, pin: '1234', pan: '432198765432109870', key: ak, fill: '0123456789ABCDEF' });
  assert.equal(f4.pinField, '441234AAAAAAAAAA0123456789ABCDEF');
  assert.equal(f4.panField, '64321987654321098700000000000000');
  assert.equal(C.parsePinBlock({ block: f4.encrypted, pan: '432198765432109870', key: ak, format: 4 }).pin, '1234');
  assert.match(C.parsePinBlock({ block: f4.encrypted, pan: '432198765432109871', key: ak, format: 4 }).error || '', /wrong PAN or key|expected/);

  // wrong PAN while parsing is reported, not thrown
  const bad = C.parsePinBlock({ block: f0.hex, pan: '5555555555554444' });
  assert.ok(bad.error || bad.pin !== '1234');
});

test('Visa CVV known answer (CVKA 0123456789ABCDEF, CVKB FEDCBA9876543210)', () => {
  const r = C.cvv({ cvka: '0123456789ABCDEF', cvkb: 'FEDCBA9876543210', pan: '4123456789012345', exp: '8701', svc: '101' });
  assert.equal(r.data, '41234567890123458701101000000000');
  assert.equal(r.hex, '561');
  assert.equal(C.cvv({ cvk: '0123456789ABCDEFFEDCBA9876543210', pan: '4123456789012345', exp: '8701', svc: '101' }).hex, '561');
});

test('bad input returns { error } and never throws', () => {
  const calls = [
    () => C.cipher({ key: 'zz', data: '00' }),
    () => C.cipher({ key: '0123', data: '00' }),
    () => C.cipher({ key: '0123456789ABCDEF', data: '001' }),
    () => C.cipher({ key: '0123456789ABCDEF', data: '0011' }),
    () => C.cipher({ alg: 'aes', mode: 'cbc', key: '00'.repeat(16), iv: '00', data: '00'.repeat(16) }),
    () => C.cipher({ alg: 'aes', op: 'decrypt', padding: 'm2', key: '00'.repeat(16), data: '00'.repeat(16) }),
    () => C.mac({ key: '0123456789ABCDEF', data: '00' }),
    () => C.mac({}),
    () => C.kcv({ key: '' }),
    () => C.deriveIccMk({ imk: '00', pan: '1234' }),
    () => C.deriveIccMk({ imk: '00'.repeat(16), pan: '12ab' }),
    () => C.buildCdol1({ tlv: '9F02 06 0000' }),
    () => C.cryptogram({ sk: '00'.repeat(16), data: '' }),
    () => C.arpc({ method: 2, sk: '00'.repeat(16), arqc: '00'.repeat(8), csu: '00' }),
    () => C.pinBlock({ format: 0, pin: '12', pan: '43219876543210987' }),
    () => C.pinBlock({ format: 9, pin: '1234' }),
    () => C.pinBlock({ format: 0, pin: '1234', pan: '' }),
    () => C.parsePinBlock({ block: '00' }),
    () => C.parsePinBlock({ block: 'FFFFFFFFFFFFFFFF' }),
    () => C.cvv({ cvka: '00', cvkb: '00', pan: '1', exp: '1', svc: '1' }),
    () => C.parseHex('xyz'),
  ];
  for (const f of calls) {
    let r;
    assert.doesNotThrow(() => { r = f(); });
    assert.equal(typeof r.error, 'string', String(f));
    assert.ok(r.error.length > 0);
  }
});
