'use strict';
// Base32 / Base64url / percent-encoding (public/lib/codec.js) and gzip / zlib / deflate,
// CBOR and MessagePack (public/lib/binenc.js, reached through Codec).
const test = require('node:test');
const assert = require('node:assert');
const zlib = require('node:zlib');
const C = require('../public/lib/codec.js');
const B = require('../public/lib/binenc.js');

const enc = (s) => new TextEncoder().encode(s);
const txt = (u8) => new TextDecoder().decode(u8);
const hex = (h) => new Uint8Array(Buffer.from(h.replace(/\s+/g, ''), 'hex'));
const toHex = (u8) => Buffer.from(u8).toString('hex');
const within = (ms, fn) => {
  const t = Date.now();
  fn();
  const d = Date.now() - t;
  assert.ok(d < ms, 'took ' + d + ' ms');
};

// ---------- RFC 4648 section 10 ----------
const RFC4648 = ['', 'f', 'fo', 'foo', 'foob', 'fooba', 'foobar'];
const B32 = ['', 'MY======', 'MZXQ====', 'MZXW6===', 'MZXW6YQ=', 'MZXW6YTB', 'MZXW6YTBOI======'];
const B32HEX = ['', 'CO======', 'CPNG====', 'CPNMU===', 'CPNMUOG=', 'CPNMUOJ1', 'CPNMUOJ1E8======'];
const B64 = ['', 'Zg==', 'Zm8=', 'Zm9v', 'Zm9vYg==', 'Zm9vYmE=', 'Zm9vYmFy'];

test('Base32: RFC 4648 test vectors, padded and unpadded, case-insensitive', () => {
  RFC4648.forEach((s, i) => {
    assert.strictEqual(C.bytesToBase32(enc(s)), B32[i], s);
    assert.strictEqual(C.bytesToBase32(enc(s), { pad: false }), B32[i].replace(/=+$/, ''), s);
    assert.strictEqual(txt(C.base32ToBytes(B32[i])), s);
    assert.strictEqual(txt(C.base32ToBytes(B32[i].replace(/=+$/, ''))), s, 'unpadded');
    assert.strictEqual(txt(C.base32ToBytes(B32[i].toLowerCase())), s, 'lower case');
    assert.strictEqual(txt(C.decodeInput(B32[i], 'base32').bytes), s);
    assert.strictEqual(C.encodeText(enc(s), 'base32', { pad: true }), B32[i]);
  });
  assert.strictEqual(txt(C.base32ToBytes('MZXW 6YTB\nOI======')), 'foobar', 'whitespace is ignored');
});

test('Base32hex: RFC 4648 test vectors', () => {
  RFC4648.forEach((s, i) => {
    assert.strictEqual(C.bytesToBase32(enc(s), { hex: true }), B32HEX[i], s);
    assert.strictEqual(txt(C.base32ToBytes(B32HEX[i], { hex: true })), s);
    assert.strictEqual(txt(C.base32ToBytes(B32HEX[i].toLowerCase().replace(/=+$/, ''), { hex: true })), s);
    assert.strictEqual(C.encodeText(enc(s), 'base32hex', { pad: true }), B32HEX[i]);
  });
});

test('Base32: errors name the problem and position', () => {
  assert.throws(() => C.base32ToBytes('MZXW1YTB'), /character "1" at position 5/);
  assert.throws(() => C.base32ToBytes('CPNMUOJW', { hex: true }), /Invalid Base32hex character "W" at position 8/);
  assert.throws(() => C.base32ToBytes('M'), /Invalid Base32 length/);
  assert.throws(() => C.base32ToBytes('MZX'), /Invalid Base32 length/);
  assert.throws(() => C.base32ToBytes('MZXW6Y'), /Invalid Base32 length/);
  assert.throws(() => C.base32ToBytes('MY==='), /padding/);
  assert.throws(() => C.base32ToBytes('MY======MY'), /after "=" padding at position 9/);
});

test('Base32 round trips every length', () => {
  for (let n = 0; n < 40; n++) {
    const b = Uint8Array.from({ length: n }, (_, i) => (i * 73 + n * 11) & 0xff);
    for (const opts of [{}, { hex: true }, { pad: false }, { hex: true, pad: false }]) {
      assert.deepStrictEqual(C.base32ToBytes(C.bytesToBase32(b, opts), opts), b);
    }
  }
});

test('Base64url: RFC 4648 section 5, unpadded output, padded or unpadded input', () => {
  RFC4648.forEach((s, i) => {
    assert.strictEqual(C.bytesToBase64Url(enc(s)), B64[i].replace(/=+$/, ''));
    assert.strictEqual(C.bytesToBase64Url(enc(s), true), B64[i]);
    assert.strictEqual(txt(C.base64UrlToBytes(B64[i])), s);
    assert.strictEqual(txt(C.base64UrlToBytes(B64[i].replace(/=+$/, ''))), s);
  });
  const b = hex('FBFF FE');
  assert.strictEqual(C.bytesToBase64Url(b), '-__-');
  assert.strictEqual(C.bytesToBase64Url(hex('FBFF')), '-_8');
  assert.strictEqual(C.encodeText(hex('FBFF'), 'base64url', { pad: true }), '-_8=');
  assert.deepStrictEqual(C.decodeInput('-_8', 'base64url').bytes, hex('FBFF'));
  assert.throws(() => C.base64UrlToBytes('+/8='), /"\+" at position 1 is not in the Base64url alphabet/);
  for (let n = 0; n < 30; n++) {
    const buf = Buffer.from(Array.from({ length: n }, (_, i) => (i * 37 + n) & 0xff));
    assert.strictEqual(C.bytesToBase64Url(buf), buf.toString('base64url'));
    assert.deepStrictEqual(Buffer.from(C.base64UrlToBytes(buf.toString('base64url'))), buf);
  }
  // the URL-safe flag of bytesToBase64 still works
  assert.strictEqual(C.bytesToBase64(hex('FBFF'), true), '-_8');
});

// ---------- RFC 3986 ----------
test('percent-encoding: RFC 3986 unreserved characters pass, everything else is %XX', () => {
  assert.strictEqual(C.percentEncode(enc('AZaz09-._~')), 'AZaz09-._~');
  assert.strictEqual(C.percentEncode(enc(":/?#[]@!$&'()*+,;=")), '%3A%2F%3F%23%5B%5D%40%21%24%26%27%28%29%2A%2B%2C%3B%3D');
  assert.strictEqual(C.percentEncode(enc('a b')), 'a%20b');
  assert.strictEqual(C.percentEncode(enc('a b'), { form: true }), 'a+b');
  assert.strictEqual(C.percentEncode(enc('é€')), '%C3%A9%E2%82%AC');
  assert.strictEqual(C.percentEncode(hex('00FF')), '%00%FF');
  assert.strictEqual(C.percentEncode(enc('%')), '%25');
  // matches encodeURIComponent except for its extra unescaped !'()*
  const s = 'hello wörld/?x=1&y=2#frag';
  assert.strictEqual(C.percentEncode(enc(s)), encodeURIComponent(s));
});

test('percent-decoding: escapes, UTF-8, form encoding and errors with positions', () => {
  assert.strictEqual(txt(C.percentDecode('a%20b')), 'a b');
  assert.strictEqual(txt(C.percentDecode('%c3%a9')), 'é', 'lower-case hex');
  assert.strictEqual(txt(C.percentDecode('caf%C3%A9 ok')), 'café ok');
  assert.strictEqual(txt(C.percentDecode('a+b')), 'a+b', "'+' is literal without form encoding");
  assert.strictEqual(txt(C.percentDecode('a+b%2B', { form: true })), 'a b+');
  assert.strictEqual(txt(C.percentDecode('%25%32')), '%2');
  assert.strictEqual(txt(C.percentDecode('€')), '€', 'non-ASCII characters are UTF-8 encoded');
  assert.deepStrictEqual(C.percentDecode('%00%ff'), hex('00FF'));
  assert.strictEqual(txt(C.decodeInput('a+b', 'percent', { form: true }).bytes), 'a b');
  assert.throws(() => C.percentDecode('abc%'), /Invalid percent-escape "%" at position 4/);
  assert.throws(() => C.percentDecode('%4'), /"%4" at position 1/);
  assert.throws(() => C.percentDecode('ok%zz'), /"%zz" at position 3/);
  try { C.percentDecode('xx%G0'); } catch (e) { assert.strictEqual(e.position, 3); }
  for (let n = 0; n < 300; n += 7) {
    const b = Uint8Array.from({ length: n }, (_, i) => (i * 31 + n) & 0xff);
    assert.deepStrictEqual(C.percentDecode(C.percentEncode(b)), b);
    assert.deepStrictEqual(C.percentDecode(C.percentEncode(b, { form: true }), { form: true }), b);
  }
});

// ---------- gzip / zlib / deflate ----------
const SAMPLE = Buffer.from('The quick brown fox jumps over the lazy dog. '.repeat(50));

test('gzip from node:zlib: decompressed with header info (FNAME, MTIME, CRC32)', () => {
  const g = zlib.gzipSync(SAMPLE);
  const r = C.decodeInput(g.toString('hex'), 'gzip');
  assert.deepStrictEqual(Buffer.from(r.bytes), SAMPLE);
  assert.match(r.info.join('\n'), /CRC32 [0-9A-F]{8} OK/);
  assert.match(r.info.join('\n'), /ISIZE 2,250 OK/);
  // Base64 input works too
  assert.deepStrictEqual(Buffer.from(C.decodeInput(g.toString('base64'), 'gzip').bytes), SAMPLE);
  // Hand-built header with FNAME, FCOMMENT, FHCRC, MTIME
  const body = zlib.deflateRawSync(SAMPLE);
  const head = Buffer.concat([Buffer.from([0x1f, 0x8b, 8, 8 | 16 | 2, 0x80, 0x00, 0x92, 0x65, 2, 3]), Buffer.from('notes.txt\0a comment\0', 'latin1')]);
  const hcrc = B.crc32(head) & 0xffff;
  const trailer = Buffer.alloc(8);
  trailer.writeUInt32LE(B.crc32(SAMPLE), 0);
  trailer.writeUInt32LE(SAMPLE.length, 4);
  const full = Buffer.concat([head, Buffer.from([hcrc & 0xff, hcrc >> 8]), body, trailer]);
  const r2 = C.decodeBytes(full, 'gzip');
  assert.deepStrictEqual(Buffer.from(r2.bytes), SAMPLE);
  const info = r2.info.join('\n');
  assert.match(info, /FNAME "notes\.txt"/);
  assert.match(info, /FCOMMENT "a comment"/);
  assert.match(info, /MTIME 2024-01-01T00:00:00Z/);
  assert.match(info, /OS Unix/);
  assert.match(info, /header CRC16 OK/);
  assert.match(info, /XFL 2/);
});

test('gzip: concatenated members, CRC / ISIZE mismatch, truncation, trailing garbage', () => {
  const two = Buffer.concat([zlib.gzipSync('abc'), zlib.gzipSync('def')]);
  const r = C.decodeBytes(two, 'gzip');
  assert.strictEqual(txt(r.bytes), 'abcdef');
  assert.strictEqual(r.info.filter((l) => /member/.test(l)).length, 2);
  const g = zlib.gzipSync(SAMPLE);
  const badCrc = Buffer.from(g); badCrc[g.length - 8] ^= 1;
  assert.throws(() => C.decodeBytes(badCrc, 'gzip'), /CRC32 mismatch.*corrupt/);
  const badSize = Buffer.from(g); badSize[g.length - 1] ^= 1;
  assert.throws(() => C.decodeBytes(badSize, 'gzip'), /ISIZE mismatch/);
  assert.throws(() => C.decodeBytes(g.subarray(0, g.length - 20), 'gzip'), /truncated/);
  assert.throws(() => C.decodeBytes(g.subarray(0, g.length - 3), 'gzip'), /truncated/);
  assert.throws(() => C.decodeBytes(g.subarray(0, 5), 'gzip'), /truncated header/);
  assert.throws(() => C.decodeBytes(hex('1F8C0800000000000003'), 'gzip'), /missing 1F 8B/);
  assert.throws(() => C.decodeBytes(Buffer.concat([g, Buffer.from('junk')]), 'gzip'), /4 trailing bytes/);
  assert.strictEqual(C.decodeBytes(Buffer.concat([g, Buffer.alloc(16)]), 'gzip').bytes.length, SAMPLE.length, 'zero padding is ignored');
  const badHdr = Buffer.from(g); badHdr[2] = 7;
  assert.throws(() => C.decodeBytes(badHdr, 'gzip'), /compression method 7/);
});

test('zlib from node:zlib: Adler-32 checked; raw deflate', () => {
  for (const level of [0, 1, 6, 9]) {
    const z = zlib.deflateSync(SAMPLE, { level });
    const r = C.decodeBytes(z, 'zlib');
    assert.deepStrictEqual(Buffer.from(r.bytes), SAMPLE, 'level ' + level);
    assert.match(r.info.join('\n'), /Adler-32 [0-9A-F]{8} OK/);
  }
  const z = zlib.deflateSync(SAMPLE);
  const bad = Buffer.from(z); bad[z.length - 1] ^= 0xff;
  assert.throws(() => C.decodeBytes(bad, 'zlib'), /Adler-32 mismatch/);
  assert.throws(() => C.decodeBytes(z.subarray(0, z.length - 2), 'zlib'), /truncated Adler-32/);
  assert.throws(() => C.decodeBytes(z.subarray(0, 10), 'zlib'), /truncated/);
  assert.throws(() => C.decodeBytes(hex('7802'), 'zlib'), /FCHECK/);
  assert.throws(() => C.decodeBytes(hex('78BB0000'), 'zlib'), /preset dictionary/);
  const raw = zlib.deflateRawSync(SAMPLE);
  assert.deepStrictEqual(Buffer.from(C.decodeBytes(raw, 'deflate').bytes), SAMPLE);
  assert.deepStrictEqual(Buffer.from(C.decodeInput(raw.toString('base64'), 'deflate').bytes), SAMPLE);
  assert.throws(() => C.decodeBytes(hex('FF'), 'deflate'), /invalid deflate data/);
  assert.throws(() => C.decodeInput('not hex at all!', 'gzip'), /must be hex, Base64 or binary/);
});

test('decompression bomb: output is capped with a clear error', () => {
  const bomb = zlib.gzipSync(Buffer.alloc(4 * 1024 * 1024));
  assert.throws(() => C.decodeBytes(bomb, 'gzip', { maxOutput: 1024 * 1024 }), /exceeds the 1 MiB limit \(possible decompression bomb\)/);
  assert.throws(() => C.decodeBytes(zlib.deflateSync(Buffer.alloc(4 << 20)), 'zlib', { maxOutput: 1 << 20 }), /exceeds the 1 MiB limit/);
  // default cap: 64 MiB
  assert.strictEqual(B.MAX_OUTPUT, 64 * 1024 * 1024);
  const big = zlib.gzipSync(Buffer.alloc(65 * 1024 * 1024), { level: 1 });
  within(10000, () => assert.throws(() => C.decodeBytes(big, 'gzip'), /exceeds the 64 MiB limit/));
  // the cap covers all members together
  const two = Buffer.concat([zlib.gzipSync(Buffer.alloc(700 * 1024)), zlib.gzipSync(Buffer.alloc(700 * 1024))]);
  assert.throws(() => C.decodeBytes(two, 'gzip', { maxOutput: 1024 * 1024 }), /exceeds/);
});

test('compression: CompressionStream output and the stored-block fallback decode with node:zlib', async () => {
  for (const data of [new Uint8Array(0), enc('hello'), SAMPLE, new Uint8Array(200000).fill(7)]) {
    const g = await C.compress(data, 'gzip');
    assert.match(g.method, /CompressionStream/);
    assert.deepStrictEqual(zlib.gunzipSync(g.bytes), Buffer.from(data));
    assert.deepStrictEqual(C.decodeBytes(g.bytes, 'gzip').bytes, Uint8Array.from(data));
    assert.deepStrictEqual(zlib.inflateSync((await C.compress(data, 'zlib')).bytes), Buffer.from(data));
    assert.deepStrictEqual(zlib.inflateRawSync((await C.compress(data, 'deflate')).bytes), Buffer.from(data));
    for (const fmt of ['gzip', 'zlib', 'deflate']) {
      const s = C.compressSync(data, fmt);
      assert.match(s.method, /stored/);
      assert.deepStrictEqual(C.decodeBytes(s.bytes, fmt).bytes, Uint8Array.from(data), fmt);
    }
    assert.deepStrictEqual(zlib.gunzipSync(C.compressSync(data, 'gzip').bytes), Buffer.from(data));
    assert.deepStrictEqual(zlib.inflateSync(C.compressSync(data, 'zlib').bytes), Buffer.from(data));
    // forced fallback when CompressionStream is missing
    const f = await B.compress(data, 'gzip', { CompressionStream: null });
    assert.match(f.method, /stored/);
    assert.deepStrictEqual(zlib.gunzipSync(f.bytes), Buffer.from(data));
  }
  assert.strictEqual(B.crc32(enc('123456789')), 0xcbf43926);
  assert.strictEqual(B.adler32(enc('Wikipedia')), 0x11e60398);
});

// ---------- CBOR (RFC 8949 Appendix A) ----------
// [diagnostic JSON view, hex]. Integers and floats that JSON can express are also encoded back.
const CBOR_A = [
  ['0', '00'], ['1', '01'], ['10', '0a'], ['23', '17'], ['24', '1818'], ['25', '1819'], ['100', '1864'],
  ['1000', '1903e8'], ['1000000', '1a000f4240'], ['1000000000000', '1b000000e8d4a51000'],
  ['18446744073709551615', '1bffffffffffffffff'], ['18446744073709551616', 'c249010000000000000000'],
  ['-18446744073709551616', '3bffffffffffffffff'], ['-18446744073709551617', 'c349010000000000000000'],
  ['-1', '20'], ['-10', '29'], ['-100', '3863'], ['-1000', '3903e7'],
  ['0.0', 'f90000'], ['-0.0', 'f98000'], ['1.0', 'f93c00'], ['1.1', 'fb3ff199999999999a'], ['1.5', 'f93e00'],
  ['65504.0', 'f97bff'], ['100000.0', 'fa47c35000'], ['3.4028234663852886e+38', 'fa7f7fffff'],
  ['1e+300', 'fb7e37e43c8800759c'], ['5.960464477539063e-8', 'f90001'], ['0.00006103515625', 'f90400'],
  ['-4.0', 'f9c400'], ['-4.1', 'fbc010666666666666'],
  ['false', 'f4'], ['true', 'f5'], ['null', 'f6'],
  ['""', '60'], ['"a"', '6161'], ['"IETF"', '6449455446'], ['"\\"\\\\"', '62225c'], ['"ü"', '62c3bc'], ['"水"', '63e6b0b4'],
  ['"𐅑"', '64f0908591'],
  ['[]', '80'], ['[1,2,3]', '83010203'], ['[1,[2,3],[4,5]]', '8301820203820405'],
  ['[' + Array.from({ length: 25 }, (_, i) => i + 1).join(',') + ']', '98190102030405060708090a0b0c0d0e0f101112131415161718181819'],
  ['{}', 'a0'], ['{"a":1,"b":[2,3]}', 'a26161016162820203'], ['["a",{"b":"c"}]', '826161a161626163'],
  ['{"a":"A","b":"B","c":"C","d":"D","e":"E"}', 'a56161614161626142616361436164614461656145'],
];
// Decode only (no JSON equivalent; the JSON view labels them).
const CBOR_DECODE_ONLY = [
  ['"Infinity"', 'f97c00'], ['"NaN"', 'f97e00'], ['"-Infinity"', 'f9fc00'],
  ['"Infinity"', 'fa7f800000'], ['"NaN"', 'fa7fc00000'], ['"-Infinity"', 'faff800000'],
  ['"Infinity"', 'fb7ff0000000000000'], ['"NaN"', 'fb7ff8000000000000'], ['"-Infinity"', 'fbfff0000000000000'],
  ['{"simple":"undefined"}', 'f7'], ['{"simple":16}', 'f0'], ['{"simple":255}', 'f8ff'],
  ['{"tag":0,"value":"2013-03-21T20:04:00Z"}', 'c074323031332d30332d32315432303a30343a30305a'],
  ['{"tag":1,"value":1363896240}', 'c11a514b67b0'], ['{"tag":1,"value":1363896240.5}', 'c1fb41d452d9ec200000'],
  ['{"tag":23,"value":"h\'01020304\'"}', 'd74401020304'], ['{"tag":24,"value":"h\'6449455446\'"}', 'd818456449455446'],
  ['{"tag":32,"value":"http://www.example.com"}', 'd82076687474703a2f2f7777772e6578616d706c652e636f6d'],
  ['"h\'\'"', '40'], ['"h\'01020304\'"', '4401020304'],
  ['{"1":2,"3":4}', 'a201020304'],
  ['"h\'0102030405\'"', '5f42010243030405ff'], ['"streaming"', '7f657374726561646d696e67ff'],
  ['[]', '9fff'], ['[1,[2,3],[4,5]]', '9f018202039f0405ffff'], ['[1,[2,3],[4,5]]', '9f01820203820405ff'],
  ['[1,[2,3],[4,5]]', '83018202039f0405ff'], ['[1,[2,3],[4,5]]', '83019f0203ff820405'],
  ['[' + Array.from({ length: 25 }, (_, i) => i + 1).join(',') + ']', '9f0102030405060708090a0b0c0d0e0f101112131415161718181819ff'],
  ['{"a":1,"b":[2,3]}', 'bf61610161629f0203ffff'], ['["a",{"b":"c"}]', '826161bf61626163ff'],
  ['{"Fun":true,"Amt":-2}', 'bf6346756ef563416d7421ff'],
];

const compact = (s) => C.minifyJson(s);

test('CBOR decode: RFC 8949 Appendix A examples', () => {
  for (const [view, h] of CBOR_A.concat(CBOR_DECODE_ONLY)) {
    const r = B.cborDecode(hex(h));
    assert.ok(r.ok, h + ': ' + r.error);
    assert.strictEqual(compact(r.text), view, h);
  }
});

test('CBOR encode from JSON: canonical Appendix A encodings (shortest floats, bignums)', () => {
  for (const [json, h] of CBOR_A) {
    assert.strictEqual(toHex(C.encodeStructured(json, 'cbor').bytes), h, json);
  }
  // pretty-printed JSON gives the same bytes; JSON view of the result round trips
  const r = C.encodeStructured('{\n  "n": 12345678901234567890123,\n  "f": 0.5\n}', 'cbor');
  assert.strictEqual(compact(B.cborDecode(r.bytes).text), '{"n":12345678901234567890123,"f":0.5}');
  assert.deepStrictEqual(C.encodeStructured('{"a":1,"a":2}', 'cbor').warnings, ['duplicate keys (the last value was used): "a"']);
  assert.strictEqual(toHex(C.encodeStructured('{"a":1,"a":2}', 'cbor').bytes), 'a1616102');
  assert.match(C.encodeStructured('1e400', 'cbor').warnings[0], /outside the double range/);
  assert.throws(() => C.encodeStructured('{bad', 'cbor'), /line 1/);
  // decodeInput gives the UTF-8 JSON view as bytes
  const d = C.decodeInput('A2 61 61 01 61 62 82 02 03', 'cbor');
  assert.strictEqual(compact(txt(d.bytes)), '{"a":1,"b":[2,3]}');
  assert.match(d.info[0], /CBOR: 9 bytes, 7 items/);
});

test('CBOR decode: malformed input reports errors and never throws', () => {
  const bad = {
    '': /empty input/, '18': /unexpected end/, '1c': /reserved additional information 28/, 'ff': /unexpected break/,
    '62c3': /declares 2 but only 1 bytes remain/, '9b ffffffffffffffff': /declares 18446744073709551615/,
    'a1 01': /unexpected end/, '5f 61 61 ff': /wrong type/, '9f 01': /unexpected end/, '0102': /1 trailing bytes/,
    '62 c3 28': /invalid UTF-8/, 'f8 10': /one-byte form/, '1f': /indefinite length is not allowed/, 'bf 01 ff': /key without a value/,
  };
  for (const [h, re] of Object.entries(bad)) {
    const r = B.cborDecode(hex(h));
    assert.strictEqual(r.ok, false, h);
    assert.match(r.error, re, h + ': ' + r.error);
    assert.match(r.error, /^CBOR: /);
  }
  assert.throws(() => C.decodeBytes(hex('ff'), 'cbor'), /CBOR: unexpected break/);
});

test('CBOR / MessagePack decoders are bounded on adversarial input', () => {
  within(1000, () => assert.match(B.cborDecode(new Uint8Array(100000).fill(0x81)).error, /nesting deeper than 256/));
  within(1000, () => assert.match(B.cborDecode(new Uint8Array(100000).fill(0x9f)).error, /nesting deeper/));
  within(1000, () => assert.match(B.msgpackDecode(new Uint8Array(100000).fill(0x91)).error, /nesting deeper/));
  within(1000, () => assert.ok(!B.cborDecode(hex('9a7fffffff')).ok));
  within(1000, () => assert.ok(!B.msgpackDecode(hex('ddffffffff')).ok));
  within(1000, () => assert.ok(!B.msgpackDecode(hex('dbffffffff61')).ok));
  // a long flat array is fine
  const arr = new Uint8Array(1 + 4 + 200000);
  arr.set([0x9a, 0x00, 0x03, 0x0d, 0x40]);
  within(2000, () => assert.ok(B.cborDecode(arr).ok));
  // random bytes never throw
  let x = 7;
  for (let n = 0; n < 2000; n++) {
    const b = new Uint8Array(1 + (n % 40));
    for (let i = 0; i < b.length; i++) { x = (x * 1103515245 + 12345) >>> 0; b[i] = x >>> 24; }
    assert.strictEqual(typeof B.cborDecode(b).ok, 'boolean');
    assert.strictEqual(typeof B.msgpackDecode(b).ok, 'boolean');
  }
});

// ---------- MessagePack ----------
const MSGPACK = [
  ['{"compact":true,"schema":0}', '82a7636f6d70616374c3a6736368656d6100'],
  ['0', '00'], ['127', '7f'], ['128', 'cc80'], ['255', 'ccff'], ['256', 'cd0100'], ['65535', 'cdffff'], ['65536', 'ce00010000'],
  ['4294967295', 'ceffffffff'], ['4294967296', 'cf0000000100000000'], ['18446744073709551615', 'cfffffffffffffffff'],
  ['-1', 'ff'], ['-32', 'e0'], ['-33', 'd0df'], ['-128', 'd080'], ['-129', 'd1ff7f'], ['-32768', 'd18000'],
  ['-32769', 'd2ffff7fff'], ['-2147483648', 'd280000000'], ['-2147483649', 'd3ffffffff7fffffff'], ['-9223372036854775808', 'd38000000000000000'],
  ['1.5', 'ca3fc00000'], ['1.1', 'cb3ff199999999999a'], ['-0.0', 'ca80000000'],
  ['null', 'c0'], ['false', 'c2'], ['true', 'c3'], ['""', 'a0'], ['"a"', 'a161'],
  ['"' + 'x'.repeat(31) + '"', 'bf' + '78'.repeat(31)], ['"' + 'x'.repeat(32) + '"', 'd920' + '78'.repeat(32)],
  ['"' + 'x'.repeat(256) + '"', 'da0100' + '78'.repeat(256)],
  ['[]', '90'], ['[1,[2,3]]', '920192 0203'.replace(' ', '')], ['{}', '80'],
  ['[' + Array(16).fill(0).join(',') + ']', 'dc0010' + '00'.repeat(16)],
];

test('MessagePack encode from JSON and decode back (hand-checked bytes)', () => {
  for (const [json, h] of MSGPACK) {
    assert.strictEqual(toHex(C.encodeStructured(json, 'msgpack').bytes), h, json);
    const r = B.msgpackDecode(hex(h));
    assert.ok(r.ok, h + ': ' + r.error);
    assert.strictEqual(compact(r.text), json, h);
  }
  assert.throws(() => C.encodeStructured('18446744073709551616', 'msgpack'), /does not fit in 64 bits/);
  assert.throws(() => C.encodeStructured('-9223372036854775809', 'msgpack'), /does not fit in 64 bits/);
});

test('MessagePack decode: bin, ext, timestamps, non-string keys, int64', () => {
  const view = (h) => { const r = B.msgpackDecode(hex(h)); assert.ok(r.ok, h + ': ' + r.error); return compact(r.text); };
  assert.strictEqual(view('c403010203'), '"h\'010203\'"');
  assert.strictEqual(view('c50001ff'), '"h\'FF\'"');
  assert.strictEqual(view('d40501'), '{"ext":5,"data":"01"}');
  assert.strictEqual(view('c70305aabbcc'), '{"ext":5,"data":"AABBCC"}');
  assert.strictEqual(view('d6ff00000000'), '{"ext":-1,"timestamp":"1970-01-01T00:00:00Z","seconds":0,"nanoseconds":0}');
  assert.strictEqual(view('d6ff5e0be100'), '{"ext":-1,"timestamp":"2020-01-01T00:00:00Z","seconds":1577836800,"nanoseconds":0}');
  // timestamp 64: nsec 500000000 << 34 | seconds 1577836800
  const t64 = ((500000000n << 34n) | 1577836800n).toString(16).padStart(16, '0');
  assert.strictEqual(view('d7ff' + t64), '{"ext":-1,"timestamp":"2020-01-01T00:00:00.5Z","seconds":1577836800,"nanoseconds":500000000}');
  // timestamp 96: nsec 1, seconds -1
  assert.strictEqual(view('c70cff00000001ffffffffffffffff'), '{"ext":-1,"timestamp":"1969-12-31T23:59:59.000000001Z","seconds":-1,"nanoseconds":1}');
  assert.strictEqual(view('d6ff0000000'.slice(0, 4) + '00000000'), view('d6ff00000000'));
  assert.strictEqual(view('81 01 02'), '{"1":2}');
  assert.strictEqual(view('81 c0 02'), '{"null":2}');
  assert.strictEqual(view('cf8000000000000000'), '9223372036854775808');
  assert.strictEqual(view('d3ffffffffffffffff'), '-1');
  assert.strictEqual(view('ca3f8ccccd'), '1.100000023841858');
  for (const [h, re] of [['c1', /never used/], ['', /empty/], ['92 01', /declares 2 entries/], ['a2 61', /declares 2 bytes|unexpected end/], ['82 01', /declares 2 entries|unexpected end/], ['0101', /trailing/], ['a2 c3 28', /invalid UTF-8/]]) {
    const r = B.msgpackDecode(hex(h));
    assert.strictEqual(r.ok, false, h);
    assert.match(r.error, re, h + ': ' + r.error);
  }
});

test('JSON round trips through CBOR and MessagePack keep numbers exactly', () => {
  const docs = [
    '{"id":12345678901234567890,"neg":-9007199254740993,"pi":3.141592653589793,"half":0.5,"s":"é€𐅑","n":null,"l":[true,false,[],{}]}',
    '[0,-1,1.0,1e-7,123.456,"",{"":""}]',
  ];
  for (const d of docs) {
    for (const fmt of ['cbor', 'msgpack']) {
      const b = C.encodeStructured(d, fmt).bytes;
      const view = txt(C.decodeBytes(b, fmt).bytes);
      assert.deepStrictEqual(C.encodeStructured(view, fmt).bytes, b, fmt + ' ' + d);
    }
  }
  assert.strictEqual(compact(B.cborDecode(C.encodeStructured('1e-7', 'cbor').bytes).text), '1e-7');
});

// ---------- Detection ----------
test('detection: new formats are sniffed conservatively', () => {
  const top = (s) => C.detectCandidates(s)[0];
  const has = (s, f) => C.detectCandidates(s).find((x) => x.format === f);
  assert.strictEqual(top('MZXW6YTBOI======').format, 'base32');
  assert.strictEqual(top('JBSWY3DPEHPK3PXP').format, 'base32');
  assert.ok(!has('HELLOWORLD', 'base32'), 'letters only, no padding');
  assert.ok(!has('ABCD2345', 'base32') || has('ABCD2345', 'base32').confidence < has('ABCD2345', 'hex').confidence, 'hex wins over hex-like Base32');
  assert.strictEqual(top('a%20b%2Fc').format, 'percent');
  assert.strictEqual(top('caf%C3%A9').format, 'percent');
  assert.ok(!has('100% sure', 'percent'), 'invalid escape and spaces');
  assert.ok(!has('"%41%42"', 'percent'));
  // Base64url is offered beside Base64 (which decodes it too), never above it
  const u = C.detectCandidates('-_8-_8-_8-_8');
  const b64 = u.find((x) => x.format === 'base64');
  const url = u.find((x) => x.format === 'base64url');
  assert.ok(b64 && url && url.confidence < b64.confidence);
  assert.ok(!has('SGVsbG8=', 'base64url'));
  // gzip / zlib inside hex and Base64: offered just below the hex / Base64 reading
  const g = zlib.gzipSync('hello world');
  const gc = C.detectCandidates(g.toString('hex'));
  assert.strictEqual(gc[0].format, 'hex');
  assert.strictEqual(gc[1].format, 'gzip');
  assert.strictEqual(C.detectCandidates(g.toString('base64'))[1].format, 'gzip');
  assert.ok(has(zlib.deflateSync('hello world').toString('hex'), 'zlib'));
  assert.ok(!has('78 9C', 'zlib'), 'too short');
  // CBOR / MessagePack: low confidence, whole buffer only
  const cb = has('A2 61 61 01 61 62 82 02 03', 'cbor');
  assert.ok(cb && cb.confidence <= 0.3);
  assert.ok(!has('A2 61 61 01 61 62 82 02 03 00', 'cbor'), 'trailing byte');
  const mp = has('82 A7 63 6F 6D 70 61 63 74 C3 A6 73 63 68 65 6D 61 00', 'msgpack');
  assert.ok(mp && mp.confidence <= 0.3);
  assert.strictEqual(C.detectFormat('82 A7 63 6F 6D 70 61 63 74 C3 A6 73 63 68 65 6D 61 00'), 'hex');
  // existing confident detections are unchanged
  assert.strictEqual(C.detectFormat('{"a":1}'), 'json');
  assert.strictEqual(C.detectFormat('SGVsbG8='), 'base64');
  assert.strictEqual(C.detectFormat('DE AD BE EF'), 'hex');
});

test('detection stays linear with the new sniffers', () => {
  const inputs = [
    'A'.repeat(2e6) + '2',
    'MZXW6YTB'.repeat(250000) + '=',
    '%41'.repeat(500000) + '%',
    '%'.repeat(1e6),
    '1F8B08' + '00'.repeat(120000),
    '9f'.repeat(30000),
    '81'.repeat(30000),
  ];
  for (const s of inputs) within(1000, () => C.detectCandidates(s));
});

test('malformed text encodings fail fast', () => {
  within(1000, () => assert.throws(() => C.base32ToBytes('A'.repeat(2e6) + '1')));
  within(1000, () => assert.throws(() => C.percentDecode('%41'.repeat(500000) + '%4')));
  within(1000, () => assert.throws(() => C.base64UrlToBytes('A'.repeat(2e6) + '+')));
  within(2000, () => assert.strictEqual(C.percentDecode('%41'.repeat(500000)).length, 500000));
});
