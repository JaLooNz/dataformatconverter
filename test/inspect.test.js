'use strict';
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const I = require('../public/lib/inspect.js');

const ascii = (s) => new TextEncoder().encode(s);
const hex = (s) => Uint8Array.from(s.replace(/\s/g, '').match(/../g) || [], (x) => parseInt(x, 16));

test('checksum / CRC check values for "123456789"', () => {
  const c = I.checksums(ascii('123456789'));
  assert.strictEqual(c.xor8, '0x31');
  assert.strictEqual(c.sum8, '0xDD');
  assert.strictEqual(c.lrc8, '0x23'); // (0x100 - 0xDD) & 0xFF
  assert.strictEqual(c.crc8, '0xF4');
  assert.strictEqual(c['crc16-ccitt-false'], '0x29B1');
  assert.strictEqual(c['crc16-x25'], '0x906E');
  assert.strictEqual(c['crc16-kermit'], '0x2189');
  assert.strictEqual(c['crc16-modbus'], '0x4B37');
  assert.strictEqual(c['crc16-arc'], '0xBB3D');
  assert.match(c['crc-a'], /^0xBF05 /);
  assert.match(c['crc-b'], /^0x906E /);
  assert.strictEqual(c.crc32, '0xCBF43926');
  assert.strictEqual(c.crc32c, '0xE3069283');
  assert.strictEqual(c.adler32, '0x091E01DE');
});

test('CRC_A of an ISO 14443-4 I-block matches the appended bytes (LSB first)', () => {
  const r = I.createHasher('crc-a').update(hex('0200A4040007A000000003101000')).digest();
  assert.strictEqual(r.value, 0x3f56);
  assert.match(r.text, /sent LSB first: 56 3F/);
});

test('checksums of empty input', () => {
  const c = I.checksums(new Uint8Array(0));
  assert.strictEqual(c.crc32, '0x00000000');
  assert.strictEqual(c.adler32, '0x00000001');
  assert.strictEqual(c.md5, 'd41d8cd98f00b204e9800998ecf8427e');
  assert.strictEqual(c.sha1, 'da39a3ee5e6b4b0d3255bfef95601890afd80709');
  assert.strictEqual(c.sha256, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
});

test('hash test vectors for "abc"', () => {
  const c = I.checksums(ascii('abc'));
  assert.strictEqual(c.md5, '900150983cd24fb0d6963f7d28e17f72');
  assert.strictEqual(c.sha1, 'a9993e364706816aba3e25717850c26c9cd0d89d');
  assert.strictEqual(c.sha256, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.strictEqual(c.sha384, 'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7');
  assert.strictEqual(c.sha512, 'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f');
});

test('JS hashes match node:crypto for many lengths and chunkings', () => {
  for (let n = 0; n < 260; n += 7) {
    const d = crypto.randomBytes(n);
    for (const a of ['md5', 'sha1', 'sha256', 'sha384', 'sha512']) {
      const h = I.createHasher(a);
      for (let i = 0; i < d.length; i += 13) h.update(d.subarray(i, i + 13));
      assert.strictEqual(h.digest().text, crypto.createHash(a).update(d).digest('hex'), a + ' n=' + n);
    }
  }
  const big = crypto.randomBytes(300000);
  const h = I.createHasher('crc32');
  h.update(big.subarray(0, 1234)).update(big.subarray(1234));
  assert.strictEqual(h.digest().value, require('node:zlib').crc32(big));
  // Adler-32 over a long run of 0xFF exercises the modulo reductions.
  const ff = new Uint8Array(100000).fill(0xff);
  let a = 1, b = 0;
  for (const x of ff) { a = (a + x) % 65521; b = (b + a) % 65521; }
  assert.strictEqual(I.createHasher('adler32').update(ff).digest().value, ((b << 16) | a) >>> 0);
});

const SAMPLE = hex('6F1A840E315041592E5359532E4444463031A5088801025F2D02656E');

test('copy-as formatters', () => {
  const b = hex('6F1A84');
  assert.strictEqual(I.format(b, 'hex').text, '6F1A84');
  assert.strictEqual(I.format(b, 'hexSpaced').text, '6F 1A 84');
  assert.strictEqual(I.format(b, 'hexList').text, '0x6F, 0x1A, 0x84');
  assert.strictEqual(I.format(b, 'c').text, 'unsigned char data[3] = {\n    0x6F, 0x1A, 0x84\n};');
  assert.strictEqual(I.format(b, 'java').text, 'byte[] data = {\n    0x6F, 0x1A, (byte) 0x84\n};');
  assert.strictEqual(I.format(b, 'csharp').text, 'byte[] data = new byte[] {\n    0x6F, 0x1A, 0x84\n};');
  assert.strictEqual(I.format(hex('6F1A27 5C 0A 41'), 'python').text, "b'o\\x1a\\'\\\\\\nA'");
  assert.strictEqual(I.format(b, 'binary').text, '01101111 00011010 10000100');
  assert.strictEqual(I.format(new Uint8Array(0), 'c').text, 'unsigned char data[0] = { };');
});

test('C array wraps 16 values per line', () => {
  const t = I.format(SAMPLE, 'c').text.split('\n');
  assert.strictEqual(t[0], 'unsigned char data[28] = {');
  assert.strictEqual(t[1], '    0x6F, 0x1A, 0x84, 0x0E, 0x31, 0x50, 0x41, 0x59, 0x2E, 0x53, 0x59, 0x53, 0x2E, 0x44, 0x44, 0x46,');
  assert.strictEqual(t[2], '    0x30, 0x31, 0xA5, 0x08, 0x88, 0x01, 0x02, 0x5F, 0x2D, 0x02, 0x65, 0x6E');
  assert.strictEqual(t[3], '};');
});

test('Base64 / Base64url match Buffer', () => {
  for (let n = 0; n < 40; n++) {
    const d = crypto.randomBytes(n);
    assert.strictEqual(I.format(d, 'base64').text, d.toString('base64'));
    assert.strictEqual(I.format(d, 'base64url').text, d.toString('base64url'));
  }
});

test('UTF-8 text warns when invalid', () => {
  assert.deepStrictEqual(I.format(ascii('héllo'), 'utf8'), { text: 'héllo' });
  const r = I.format(hex('41FF42'), 'utf8');
  assert.strictEqual(r.text, 'A\uFFFDB');
  assert.match(r.warning, /Not valid UTF-8/);
});

test('classic hexdump', () => {
  assert.strictEqual(I.format(SAMPLE, 'hexdump').text,
    '00000000  6f 1a 84 0e 31 50 41 59  2e 53 59 53 2e 44 44 46  |o...1PAY.SYS.DDF|\n' +
    '00000010  30 31 a5 08 88 01 02 5f  2d 02 65 6e              |01....._-.en|\n' +
    '0000001c');
  assert.strictEqual(I.format(hex('41'), 'hexdump', { base: 0x20 }).text,
    '00000020  41                                                |A|\n00000021');
});

test('parseHex accepts common notations', () => {
  const want = [0x6f, 0x1a, 0x84];
  for (const s of ['6F1A84', '6f 1a 84', '6F:1A:84', '6F-1A-84', '0x6F, 0x1A, 0x84', '{ 0x6F, 0x1A, (byte) 0x84 };', '\\x6f\\x1a\\x84']) {
    assert.deepStrictEqual(Array.from(I.parseHex(s)), want, s);
  }
  assert.throws(() => I.parseHex('6F1'), /Odd/);
  assert.throws(() => I.parseHex('zz'), /Not hex/);
  assert.throws(() => I.parseHex('  '), /Nothing/);
  assert.throws(() => I.parseHex('0x123'), /too large/);
});

const row = (rows, id) => rows.find((r) => r.id === id);

test('inspector numbers, LE and BE', () => {
  const r = I.inspect(hex('3F800000 00000000 0000F03F'), 0);
  assert.strictEqual(row(r, 'float32').be, '1');
  assert.strictEqual(row(r, 'float32').le, '4.6006e-41');
  assert.strictEqual(row(r, 'uint8').value, '63');
  assert.strictEqual(row(r, 'int16').be, '16256');
  assert.strictEqual(row(r, 'uint32').be, '1065353216');
  assert.strictEqual(row(r, 'uint64').be, '4575657221408423936');
  const f = I.inspect(hex('000000000000F03F'), 0);
  assert.strictEqual(row(f, 'float64').le, '1');
  const n = I.inspect(hex('FF FE FD FC FB FA F9 F8'), 0);
  assert.strictEqual(row(n, 'int8').value, '-1');
  assert.strictEqual(row(n, 'int16').le, String(-(0x10000 - 0xfeff)));
  assert.strictEqual(row(n, 'uint64').le, String(0xf8f9fafbfcfdfeffn));
  assert.strictEqual(row(n, 'int64').be, String(BigInt.asIntN(64, 0xfffefdfcfbfaf9f8n)));
  assert.strictEqual(row(I.inspect(hex('CDCCCC3D'), 0), 'float32').le, '0.1');
});

test('inspector shows a dash past the end', () => {
  const r = I.inspect(hex('0102'), 1);
  assert.strictEqual(row(r, 'uint8').value, '2');
  assert.strictEqual(row(r, 'uint16').le, '—');
  assert.strictEqual(row(r, 'float64').be, '—');
  assert.strictEqual(row(r, 'guid').value, '—');
});

test('inspector text, BCD, dates and GUIDs', () => {
  const r = I.inspect(hex('42'), 0);
  assert.strictEqual(row(r, 'binary').value, '01000010');
  assert.strictEqual(row(r, 'octal').value, '0102');
  assert.strictEqual(row(r, 'bcd').value, '42');
  assert.strictEqual(row(r, 'utf8').value, '"B" U+0042');
  assert.strictEqual(row(I.inspect(hex('4A'), 0), 'bcd').value, 'not BCD');
  assert.strictEqual(row(I.inspect(hex('E282AC'), 0), 'utf8').value, '"€" U+20AC (3 bytes)');
  assert.strictEqual(row(I.inspect(hex('E282'), 0), 'utf8').value, 'truncated 3-byte sequence');
  assert.strictEqual(row(I.inspect(hex('ACFF'), 0), 'utf8').value, 'continuation byte');
  const u = I.inspect(hex('AC20'), 0);
  assert.strictEqual(row(u, 'utf16').le, '"€" U+20AC');
  assert.strictEqual(row(I.inspect(hex('D83DDE00'), 0), 'utf16').be, '"😀" U+1F600 (surrogate pair)');
  // 2024-01-01T00:00:00Z = 1704067200 = 0x65920080
  const t = I.inspect(hex('65920080'), 0);
  assert.strictEqual(row(t, 'unix32').be, '2024-01-01T00:00:00Z');
  assert.strictEqual(row(t, 'unix32').le, '2038-01-19T13:38:45Z');
  assert.match(row(I.inspect(hex('00000001'), 0), 'unix32').be, /not a plausible date \(1\)/);
  // DOS: 2020-06-15 13:45:30 -> date ((40<<9)|(6<<5)|15) = 0x50CF, time ((13<<11)|(45<<5)|15) = 0x6DAF
  assert.strictEqual(row(I.inspect(hex('AF6DCF50'), 0), 'dos').value, '2020-06-15 13:45:30');
  assert.strictEqual(row(I.inspect(hex('00000000'), 0), 'dos').value, 'invalid');
  const g = I.inspect(hex('00112233445566778899AABBCCDDEEFF'), 0);
  assert.strictEqual(row(g, 'guid').value, '00112233-4455-6677-8899-aabbccddeeff');
  assert.strictEqual(row(g, 'guidms').value, '33221100-5544-7766-8899-aabbccddeeff');
});

test('selection as number', () => {
  const b = hex('00 12 34 56 FF');
  let r = I.inspect(b, 1, { start: 1, end: 4 });
  assert.strictEqual(row(r, 'selu').be, '1193046 (0x123456)');
  assert.strictEqual(row(r, 'selu').le, '5649426 (0x563412)');
  assert.strictEqual(row(r, 'selbcd').value, '123456');
  r = I.inspect(b, 4, { start: 4, end: 5 });
  assert.strictEqual(row(r, 'sels').be, '-1');
  r = I.inspect(new Uint8Array(12), 0, { start: 0, end: 12 });
  assert.match(row(r, 'selu').value, /1 to 8 bytes/);
});
