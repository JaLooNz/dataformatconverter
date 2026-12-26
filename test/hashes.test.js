'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const nodeCrypto = require('node:crypto');
const H = require('../public/lib/hashes.js');

const hex = (u8) => Buffer.from(u8).toString('hex');
const h = (s) => new Uint8Array(Buffer.from(s.replace(/\s+/g, ''), 'hex'));
const asc = (s) => new Uint8Array(Buffer.from(s, 'latin1'));

test('known answers for "abc" (FIPS 180-4 / FIPS 202 examples, GB/T 32905 A.1, RIPEMD-160 paper, RFC 1321)', () => {
  const abc = {
    md5: '900150983cd24fb0d6963f7d28e17f72',
    sha1: 'a9993e364706816aba3e25717850c26c9cd0d89d',
    sha224: '23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7',
    sha256: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    sha384: 'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7',
    sha512: 'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
    'sha512-224': '4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa',
    'sha512-256': '53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23',
    'sha3-224': 'e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf',
    'sha3-256': '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532',
    'sha3-384': 'ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25',
    'sha3-512': 'b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0',
    shake128: '5881092dd818bf5cf8a3ddb793fbcba7',
    shake256: '483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739',
    sm3: '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0',
    ripemd160: '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc',
  };
  for (const [id, want] of Object.entries(abc)) assert.equal(hex(H.digest(id, asc('abc'))), want, id);
  assert.deepEqual(Object.keys(abc).sort(), H.list().map((a) => a.id).sort());
});

test('empty input and multi-block examples', () => {
  assert.equal(hex(H.digest('md5', new Uint8Array(0))), 'd41d8cd98f00b204e9800998ecf8427e');
  assert.equal(hex(H.digest('sha256', new Uint8Array(0))), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(hex(H.digest('sha3-256', new Uint8Array(0))), 'a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a');
  assert.equal(hex(H.digest('ripemd160', new Uint8Array(0))), '9c1185a5c5e9fc54612808977ee8f548b2258d31');
  assert.equal(hex(H.digest('sha256', asc('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'))),
    '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
  // GB/T 32905-2016 example 2: "abcd" x 16
  assert.equal(hex(H.digest('sm3', asc('abcd'.repeat(16)))), 'debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732');
  // SHAKE output length
  assert.equal(hex(H.digest('shake128', new Uint8Array(0), { outLen: 32 })), '7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26');
  assert.equal(H.digest('shake256', asc('x'), { outLen: 500 }).length, 500);
  // one million "a" (FIPS 180 long message)
  assert.equal(hex(H.digest('sha1', new Uint8Array(1000000).fill(0x61))), '34aa973cd4c4daa4f61eeb2bdbad27316534016f');
});

test('streaming equals one-shot, across block boundaries', () => {
  const data = new Uint8Array(nodeCrypto.randomBytes(1000));
  for (const a of H.list()) {
    const s = H.create(a.id);
    for (let i = 0; i < data.length;) { const n = (i % 7) * 13 + 1; s.update(data.subarray(i, i + n)); i += n; }
    assert.equal(hex(s.digest()), hex(H.digest(a.id, data)), a.id);
  }
  const s = H.create('sha256');
  s.digest();
  assert.throws(() => s.digest(), /already/);
  assert.throws(() => H.digest('nope', new Uint8Array(1)), /Unknown hash/);
});

test('cross-check every algorithm against node:crypto (random lengths)', () => {
  const have = new Set(nodeCrypto.getHashes());
  for (const a of H.list()) {
    if (!have.has(a.id)) continue;
    for (const n of [0, 1, 55, 56, 63, 64, 65, 111, 112, 119, 127, 128, 129, 135, 136, 143, 144, 167, 168, 169, 337, 4097]) {
      const d = nodeCrypto.randomBytes(n);
      const outLen = a.xof ? 77 : undefined;
      const want = nodeCrypto.createHash(a.id, a.xof ? { outputLength: outLen } : undefined).update(d).digest('hex');
      assert.equal(hex(H.digest(a.id, new Uint8Array(d), { outLen })), want, a.id + ' len ' + n);
    }
  }
});

test('HMAC: RFC 2202 (MD5, SHA-1) and RFC 4231 (SHA-2)', () => {
  assert.equal(hex(H.hmac('md5', new Uint8Array(16).fill(0x0b), asc('Hi There'))), '9294727a3638bb1c13f48ef8158bfc9d');
  assert.equal(hex(H.hmac('md5', asc('Jefe'), asc('what do ya want for nothing?'))), '750c783e6ab0b503eaa86e310a5db738');
  assert.equal(hex(H.hmac('sha1', new Uint8Array(20).fill(0x0b), asc('Hi There'))), 'b617318655057264e28bc0b6fb378c8ef146be00');
  assert.equal(hex(H.hmac('sha1', new Uint8Array(80).fill(0xaa), asc('Test Using Larger Than Block-Size Key - Hash Key First'))),
    'aa4ae5e15272d00e95705637ce8a3b55ed402112');
  const k1 = new Uint8Array(20).fill(0x0b), d1 = asc('Hi There');
  assert.equal(hex(H.hmac('sha224', k1, d1)), '896fb1128abbdf196832107cd49df33f47b4b1169912ba4f53684b22');
  assert.equal(hex(H.hmac('sha256', k1, d1)), 'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7');
  assert.equal(hex(H.hmac('sha384', k1, d1)), 'afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6');
  assert.equal(hex(H.hmac('sha512', k1, d1)),
    '87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854');
  const k6 = new Uint8Array(131).fill(0xaa);
  assert.equal(hex(H.hmac('sha256', k6, asc('Test Using Larger Than Block-Size Key - Hash Key First'))),
    '60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54');
  assert.throws(() => H.hmac('shake128', k1, d1), /not defined/);
});

test('HMAC for every non-XOF hash matches node:crypto', () => {
  const have = new Set(nodeCrypto.getHashes());
  for (const a of H.list()) {
    if (a.xof || !have.has(a.id)) continue;
    for (const kl of [0, 5, a.blockLen, a.blockLen + 1, 200]) {
      const key = nodeCrypto.randomBytes(kl), data = nodeCrypto.randomBytes(100);
      assert.equal(hex(H.hmac(a.id, new Uint8Array(key), new Uint8Array(data))),
        nodeCrypto.createHmac(a.id, key).update(data).digest('hex'), a.id + ' key ' + kl);
    }
  }
});

test('HKDF RFC 5869 test cases 1 and 3, plus node:crypto cross-check', () => {
  const okm = H.hkdf('sha256', h('0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b'), h('000102030405060708090a0b0c'), h('f0f1f2f3f4f5f6f7f8f9'), 42);
  assert.equal(hex(okm), '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865');
  const okm3 = H.hkdf('sha256', h('0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b'), new Uint8Array(0), new Uint8Array(0), 42);
  assert.equal(hex(okm3), '8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8');
  const ikm = nodeCrypto.randomBytes(30), salt = nodeCrypto.randomBytes(10), info = nodeCrypto.randomBytes(7);
  assert.equal(hex(H.hkdf('sha512', new Uint8Array(ikm), new Uint8Array(salt), new Uint8Array(info), 100)),
    Buffer.from(nodeCrypto.hkdfSync('sha512', ikm, salt, info, 100)).toString('hex'));
  assert.throws(() => H.hkdf('sha1', ikm, salt, info, 255 * 20 + 1), /HKDF length/);
});

test('PBKDF2: RFC 6070 (SHA-1) and node:crypto cross-check', () => {
  assert.equal(hex(H.pbkdf2('sha1', asc('password'), asc('salt'), 1, 20)), '0c60c80f961f0e71f3a9b524af6012062fe037a6');
  assert.equal(hex(H.pbkdf2('sha1', asc('password'), asc('salt'), 4096, 20)), '4b007901b765489abead49d926f721d065a429c1');
  assert.equal(hex(H.pbkdf2('sha1', asc('passwordPASSWORDpassword'), asc('saltSALTsaltSALTsaltSALTsaltSALTsalt'), 4096, 25)),
    '3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038');
  for (const id of ['sha256', 'sha512', 'sm3', 'sha3-256']) {
    assert.equal(hex(H.pbkdf2(id, asc('pw'), asc('NaCl'), 50, 70)),
      nodeCrypto.pbkdf2Sync('pw', 'NaCl', 50, 70, id).toString('hex'), id);
  }
});

test('MGF1 matches the PKCS #1 definition built from node:crypto hashes', () => {
  const seed = nodeCrypto.randomBytes(20);
  for (const id of ['sha1', 'sha256', 'sha512']) {
    const parts = [];
    for (let i = 0; i < 6; i++) { const c = Buffer.alloc(4); c.writeUInt32BE(i); parts.push(nodeCrypto.createHash(id).update(seed).update(c).digest()); }
    const want = Buffer.concat(parts).subarray(0, 107).toString('hex');
    assert.equal(hex(H.mgf1(id, new Uint8Array(seed), 107)), want, id);
  }
  assert.equal(H.mgf1('sha1', new Uint8Array(1), 0).length, 0);
});

test('list() / info() shape and string inputs', () => {
  for (const a of H.list()) {
    assert.ok(a.id && a.name && a.outLen > 0 && a.blockLen > 0);
    assert.equal(H.digest(a.id, new Uint8Array(0)).length, a.outLen);
  }
  assert.equal(H.info('SHA-256').id, 'sha256');
  assert.equal(hex(H.digest('sha256', 'abc')), hex(H.digest('sha256', asc('abc'))));
});
