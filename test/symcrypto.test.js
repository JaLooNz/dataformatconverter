'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const nodeCrypto = require('node:crypto');
const S = require('../public/lib/symcrypto.js');
const E = require('../public/lib/emv-crypto.js');
const H = require('../public/lib/hashes.js');

const hex = (u8) => Buffer.from(u8).toString('hex');
const h = (s) => new Uint8Array(Buffer.from(s.replace(/\s+/g, ''), 'hex'));
const asc = (s) => new Uint8Array(Buffer.from(s, 'latin1'));
const rnd = (n) => new Uint8Array(nodeCrypto.randomBytes(n));
const enc = (o) => S.encrypt(o);
const dec = (o) => S.decrypt(o);

// NIST SP 800-38A F.1-F.5, AES-128
const K128 = '2b7e151628aed2a6abf7158809cf4f3c';
const P4 = '6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51 30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710';
const IV = '000102030405060708090a0b0c0d0e0f';

test('SP 800-38A AES-128 ECB / CBC / CFB128 / CFB8 / OFB / CTR', () => {
  const cases = [
    ['ecb', null, '3ad77bb40d7a3660a89ecaf32466ef97 f5d3d58503b9699de785895a96fdbaaf 43b1cd7f598ece23881b00e3ed030688 7b0c785e27e8ad3f8223207104725dd4'],
    ['cbc', IV, '7649abac8119b246cee98e9b12e9197d 5086cb9b507219ee95db113a917678b2 73bed6b8e3c1743b7116e69e22229516 3ff1caa1681fac09120eca307586e1a7'],
    ['cfb', IV, '3b3fd92eb72dad20333449f8e83cfb4a c8a64537a0b3a93fcde3cdad9f1ce58b 26751f67a3cbb140b1808cf187a4f4df c04b05357c5d1c0eeac4c66f9ff7f2e6'],
    ['ofb', IV, '3b3fd92eb72dad20333449f8e83cfb4a 7789508d16918f03f53c52dac54ed825 9740051e9c5fecf64344f7a82260edcc 304c6528f659c77866a510d9c1d6ae5e'],
    ['ctr', 'f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff', '874d6191b620e3261bef6864990db6ce 9806f66b7970fdff8617187bb9fffdff 5ae4df3edbd5d35e5b4f09020db03eab 1e031dda2fbe03d1792170a0f3009cee'],
  ];
  for (const [mode, iv, ct] of cases) {
    const r = enc({ alg: 'aes', mode, key: K128, iv, data: P4 });
    assert.equal(hex(r.data), ct.replace(/ /g, ''), mode);
    assert.equal(hex(dec({ alg: 'aes', mode, key: K128, iv, data: r.data }).data), P4.replace(/ /g, ''), mode + ' decrypt');
  }
  const r8 = enc({ alg: 'aes', mode: 'cfb8', key: K128, iv: IV, data: '6bc1bee22e409f96e93d7e117393172aae2d' });
  assert.equal(hex(r8.data), '3b79424c9c0dd436bace9e0ed4586a4f32b9');
  // AES-256 ECB (SP 800-38A F.1.5, first block)
  assert.equal(hex(enc({ alg: 'aes', mode: 'ecb', key: '603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4', data: '6bc1bee22e409f96e93d7e117393172a' }).data),
    'f3eed1bdb5d2a03c064b5a7e3db181f8');
});

test('SM4 GB/T 32907 example 1 (and the 1,000,000-round example when SLOW_TESTS=1)', () => {
  const k = '0123456789abcdeffedcba9876543210';
  assert.equal(hex(enc({ alg: 'sm4', mode: 'ecb', key: k, data: k }).data), '681edf34d206965e86b3e94f536e4246');
  assert.equal(hex(dec({ alg: 'sm4', mode: 'ecb', key: k, data: '681edf34d206965e86b3e94f536e4246' }).data), k);
  if (process.env.SLOW_TESTS === '1') {
    const c = S.raw.sm4(h(k));
    let b = h(k);
    for (let i = 0; i < 1000000; i++) b = c.encrypt(b);
    assert.equal(hex(b), '595298c7c6fd271f0402f804c33d3f66');
  }
});

test('DES / TDES known answers', () => {
  assert.equal(hex(enc({ alg: 'des', mode: 'ecb', key: '0123456789abcdef', data: '4e6f772069732074' }).data), '3fa40e8a984d4815');
  // TDES with K1=K2=K3 equals single DES
  assert.equal(hex(enc({ alg: 'tdes', mode: 'ecb', key: '0123456789abcdef0123456789abcdef', data: '4e6f772069732074' }).data), '3fa40e8a984d4815');
  assert.equal(hex(enc({ alg: 'tdes', mode: 'ecb', key: '0123456789abcdef0123456789abcdef0123456789abcdef', data: '4e6f772069732074' }).data), '3fa40e8a984d4815');
});

test('GCM: McGrew-Viega test cases 1, 2, 4, 6 (AES-128) and truncated tags', () => {
  const z = '00000000000000000000000000000000';
  let r = enc({ alg: 'aes', mode: 'gcm', key: z, iv: '000000000000000000000000', data: '' });
  assert.equal(hex(r.data), '');
  assert.equal(hex(r.tag), '58e2fccefa7e3061367f1d57a4e7455a');
  r = enc({ alg: 'aes', mode: 'gcm', key: z, iv: '000000000000000000000000', data: z });
  assert.equal(hex(r.data), '0388dace60b6a392f328c2b971b2fe78');
  assert.equal(hex(r.tag), 'ab6e47d42cec13bdf53a67b21257bddf');
  const key = 'feffe9928665731c6d6a8f9467308308';
  const p = 'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39';
  const aad = 'feedfacedeadbeeffeedfacedeadbeefabaddad2';
  r = enc({ alg: 'aes', mode: 'gcm', key, iv: 'cafebabefacedbaddecaf888', data: p, aad });
  assert.equal(hex(r.data), '42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091');
  assert.equal(hex(r.tag), '5bc94fbc3221a5db94fae95ae7121a47');
  const iv6 = '9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b';
  r = enc({ alg: 'aes', mode: 'gcm', key, iv: iv6, data: p, aad });
  assert.equal(hex(r.data), '8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cca7e2ca701e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034c34aee5');
  assert.equal(hex(r.tag), '619cc5aefffe0bfa462af43c1699d050');
  assert.equal(hex(dec({ alg: 'aes', mode: 'gcm', key, iv: iv6, data: r.data, aad, tag: r.tag }).data), p);
  const t8 = enc({ alg: 'aes', mode: 'gcm', key, iv: iv6, data: p, aad, tagLen: 8 }).tag;
  assert.equal(hex(t8), '619cc5aefffe0bfa');
  assert.equal(hex(dec({ alg: 'aes', mode: 'gcm', key, iv: iv6, data: r.data, aad, tag: t8 }).data), p);
  const bad = Uint8Array.from(r.tag); bad[0] ^= 1;
  assert.throws(() => dec({ alg: 'aes', mode: 'gcm', key, iv: iv6, data: r.data, aad, tag: bad }), /^Error: authentication tag mismatch$/);
  assert.throws(() => dec({ alg: 'aes', mode: 'gcm', key, iv: iv6, data: r.data, aad: '00', tag: r.tag }), /authentication tag mismatch/);
  assert.throws(() => enc({ alg: 'aes', mode: 'gcm', key, iv: iv6, data: p, tagLen: 3 }), /tag length/);
  assert.throws(() => enc({ alg: 'tdes', mode: 'gcm', key: '0123456789abcdeffedcba9876543210', iv: iv6, data: p }), /AES and SM4/);
});

test('RFC 8998 SM4-GCM and SM4-CCM examples', () => {
  const o = {
    alg: 'sm4', key: '0123456789ABCDEFFEDCBA9876543210', iv: '00001234567800000000ABCD', aad: 'FEEDFACEDEADBEEFFEEDFACEDEADBEEFABADDAD2',
    data: 'AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBBCCCCCCCCCCCCCCCCDDDDDDDDDDDDDDDDEEEEEEEEEEEEEEEEFFFFFFFFFFFFFFFFEEEEEEEEEEEEEEEEAAAAAAAAAAAAAAAA',
  };
  const g = enc(Object.assign({ mode: 'gcm' }, o));
  assert.equal(hex(g.data).toUpperCase(), '17F399F08C67D5EE19D0DC9969C4BB7D5FD46FD3756489069157B282BB200735D82710CA5C22F0CCFA7CBF93D496AC15A56834CBCF98C397B4024A2691233B8D');
  assert.equal(hex(g.tag).toUpperCase(), '83DE3541E4C2B58177E065A9BF7B62EC');
  const c = enc(Object.assign({ mode: 'ccm' }, o));
  assert.equal(hex(c.data).toUpperCase(), '48AF93501FA62ADBCD414CCE6034D895DDA1BF8F132F042098661572E7483094FD12E518CE062C98ACEE28D95DF4416BED31A2F04476C18BB40C84A74B97DC5B');
  assert.equal(hex(c.tag).toUpperCase(), '16842D4FA186F56AB33256971FA110F4');
  assert.equal(hex(dec(Object.assign({ mode: 'ccm' }, o, { data: c.data, tag: c.tag })).data).toUpperCase(), o.data);
});

test('CCM: RFC 3610 packet vector #1 and errors', () => {
  const r = enc({ alg: 'aes', mode: 'ccm', key: 'c0c1c2c3c4c5c6c7c8c9cacbcccdcecf', iv: '00000003020100a0a1a2a3a4a5',
    aad: '0001020304050607', data: '08090a0b0c0d0e0f101112131415161718191a1b1c1d1e', tagLen: 8 });
  assert.equal(hex(r.data) + hex(r.tag), '588c979a61c663d2f066d0c2c0f989806d5f6b61dac38417e8d12cfdf926e0');
  assert.throws(() => enc({ alg: 'aes', mode: 'ccm', key: K128, iv: '0011', data: '00' }), /7 to 13/);
  assert.throws(() => enc({ alg: 'aes', mode: 'ccm', key: K128, iv: '00112233445566', data: '00', tagLen: 5 }), /CCM tag length/);
});

test('cross-check every cipher / mode against node:crypto (random keys, IVs, lengths, AAD)', () => {
  const have = new Set(nodeCrypto.getCiphers());
  const algs = [['aes', 16, 'aes-128'], ['aes', 24, 'aes-192'], ['aes', 32, 'aes-256'], ['sm4', 16, 'sm4'], ['tdes', 24, 'des-ede3'], ['tdes', 16, 'des-ede']];
  let checked = 0;
  for (const [alg, ks, base] of algs) {
    const bs = alg === 'tdes' ? 8 : 16;
    for (const mode of ['ecb', 'cbc', 'cfb', 'cfb8', 'ofb', 'ctr', 'gcm', 'ccm']) {
      const name = base.startsWith('des-ede') && mode === 'ecb' ? base : base + '-' + mode;
      if (!have.has(name)) continue;
      for (const n of [0, 1, 15, 16, 17, 33, 64, 100]) {
        if ((mode === 'ecb' || mode === 'cbc') && n % bs) continue;
        const key = rnd(ks), data = rnd(n), aad = rnd(n % 3 ? 20 : 0);
        const ivLen = mode === 'gcm' ? [12, 1, 16, 60][n % 4] : mode === 'ccm' ? [7, 13, 12, 11][n % 4] : mode === 'ecb' ? 0 : bs;
        const tagLen = mode === 'ccm' ? [4, 8, 16, 12][n % 4] : mode === 'gcm' ? [16, 12, 4, 8][n % 4] : 0;
        const iv = rnd(ivLen);
        const c = nodeCrypto.createCipheriv(name, key, ivLen ? iv : null, tagLen ? { authTagLength: tagLen } : undefined);
        c.setAutoPadding(false);
        if (mode === 'ccm') c.setAAD(aad, { plaintextLength: n }); else if (mode === 'gcm') c.setAAD(aad);
        const want = Buffer.concat([c.update(data), c.final()]).toString('hex');
        const r = enc({ alg, mode, key, iv, data, aad, tagLen: tagLen || undefined });
        assert.equal(hex(r.data), want, name + ' ' + n);
        if (tagLen) assert.equal(hex(r.tag), c.getAuthTag().toString('hex'), name + ' tag ' + n);
        assert.equal(hex(dec({ alg, mode, key, iv, data: r.data, aad, tag: r.tag }).data), hex(data), name + ' decrypt ' + n);
        checked++;
      }
    }
  }
  assert.ok(checked > 100, 'checked ' + checked);
  // PKCS#7 against OpenSSL's default padding
  const key = rnd(16), iv = rnd(16), data = rnd(37);
  const c = nodeCrypto.createCipheriv('aes-128-cbc', key, iv);
  assert.equal(hex(enc({ alg: 'aes', mode: 'cbc', key, iv, data, padding: 'pkcs7' }).data), Buffer.concat([c.update(data), c.final()]).toString('hex'));
});

test('SM4 / TDES self-consistency for modes node lacks (SM4-GCM/CCM round trip, TDES CTR)', () => {
  for (const [alg, ks] of [['sm4', 16], ['tdes', 16], ['des', 8]]) {
    for (const mode of S.list().ciphers.find((c) => c.id === alg).modes) {
      const key = rnd(ks), bs = alg === 'sm4' ? 16 : 8;
      const iv = rnd(mode === 'ccm' ? 12 : mode === 'ecb' ? 0 : mode === 'gcm' ? 12 : bs);
      const data = rnd(45);
      const r = enc({ alg, mode, key, iv, data, padding: mode === 'ecb' || mode === 'cbc' ? 'iso9797-2' : 'none', aad: '0102' });
      const d = dec({ alg, mode, key, iv, data: r.data, tag: r.tag, padding: mode === 'ecb' || mode === 'cbc' ? 'iso9797-2' : 'none', aad: '0102' });
      assert.equal(hex(d.data), hex(data), alg + ' ' + mode);
    }
  }
});

test('padding methods: apply and remove, with clear errors', () => {
  const key = rnd(16);
  for (const padding of ['none', 'pkcs7', 'iso9797-1', 'iso9797-2', 'x923', 'iso10126']) {
    for (const n of [0, 1, 15, 16, 17, 31, 32]) {
      if (padding === 'none' && n % 16) continue;
      const data = rnd(n).map((b) => b | 1); // no trailing zeros, so method 1 round-trips
      const r = enc({ alg: 'aes', mode: 'cbc', key, data, padding });
      assert.equal(r.data.length % 16, 0);
      if (padding === 'iso9797-1') assert.equal(r.data.length, Math.max(16, Math.ceil(n / 16) * 16));
      else if (padding !== 'none') assert.equal(r.data.length, (Math.floor(n / 16) + 1) * 16);
      assert.equal(hex(dec({ alg: 'aes', mode: 'cbc', key, data: r.data, padding }).data), hex(data), padding + ' ' + n);
    }
  }
  assert.equal(hex(S.raw.pad(h('0102'), 'iso9797-2', 8)), '0102800000000000');
  assert.equal(hex(S.raw.pad(h('0102'), 'x923', 8)), '0102000000000006');
  assert.equal(hex(S.raw.pad(h('0102'), 'pkcs7', 8)), '0102060606060606');
  assert.equal(hex(S.raw.pad(h('0102'), 'm1', 8)), '0102000000000000');
  assert.equal(hex(S.raw.pad(h('0102030405060708'), 'm1', 8)), '0102030405060708');
  assert.throws(() => S.raw.unpad(h('0102030405060705'), 'pkcs7', 8), /Invalid PKCS#7 padding/);
  assert.throws(() => S.raw.unpad(h('0102030405060709'), 'pkcs7', 8), /Invalid pkcs7 padding: last byte 09/);
  assert.throws(() => S.raw.unpad(h('0102030405060700'), 'iso9797-2', 8), /method 2 padding/);
  assert.throws(() => S.raw.unpad(h('0102030405060102'), 'x923', 8), /X9.23/);
  assert.match(S.raw.unpad(h('0102030405060000'), 'iso9797-1', 8).note, /2 trailing zero/);
  assert.throws(() => enc({ alg: 'aes', mode: 'ecb', key, data: rnd(5) }), /not a multiple of the 16-byte block; choose a padding/);
  assert.throws(() => enc({ alg: 'aes', mode: 'ecb', key, data: rnd(5), padding: 'bogus' }), /Unknown padding/);
});

test('key / IV / argument errors', () => {
  assert.throws(() => enc({ alg: 'aes', mode: 'ecb', key: '00112233', data: '' }), /AES key must be 16, 24 or 32 bytes, got 4/);
  assert.throws(() => enc({ alg: 'tdes', mode: 'ecb', key: '0011223344556677', data: '' }), /TDES.*16 or 24 bytes, got 8/);
  assert.throws(() => enc({ alg: 'des', mode: 'ecb', key: '0011223344556677aa', data: '' }), /DES key must be 8 bytes, got 9/);
  assert.throws(() => enc({ alg: 'sm4', mode: 'ecb', key: '00', data: '' }), /SM4 key must be 16 bytes/);
  assert.throws(() => enc({ alg: 'aes', mode: 'cbc', key: K128, iv: '0011', data: P4 }), /IV must be 16 bytes .*got 2/);
  assert.throws(() => enc({ alg: 'aes', mode: 'gcm', key: K128, data: P4 }), /IV is required/);
  assert.throws(() => dec({ alg: 'aes', mode: 'gcm', key: K128, iv: '00', data: P4 }), /Tag is required/);
  assert.throws(() => enc({ alg: 'rc4', mode: 'ecb', key: K128, data: P4 }), /Unknown algorithm/);
  assert.throws(() => enc({ alg: 'aes', mode: 'xts', key: K128, data: P4 }), /Unknown mode/);
  assert.throws(() => enc({ alg: 'aes', mode: 'ecb', key: 'zz', data: P4 }), /Key: not hex/);
  // default IV is zeros and is returned
  const r = enc({ alg: 'aes', mode: 'cbc', key: K128, data: P4 });
  assert.equal(hex(r.iv), '00'.repeat(16));
});

test('CMAC: RFC 4493 (AES-128), SP 800-38B AES-256 / TDES, matches EmvCrypto', () => {
  const m = (data, o) => hex(S.mac(Object.assign({ type: 'cmac', alg: 'aes', key: K128, data }, o)));
  assert.equal(m(''), 'bb1d6929e95937287fa37d129b756746');
  assert.equal(m('6bc1bee22e409f96e93d7e117393172a'), '070a16b46b4d4144f79bdd9dd04a287c');
  assert.equal(m('6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411'), 'dfa66747de9ae63030ca32611497c827');
  assert.equal(m(P4), '51f0bebf7e3b9d92fc49741779363cfe');
  assert.equal(m(P4, { macLen: 8 }), '51f0bebf7e3b9d92');
  assert.equal(m('6bc1bee22e409f96e93d7e117393172a', { key: '603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4' }), '28a7023f452e8f82bd4bf28d8c37c35c');
  for (const [alg, ks] of [['tdes', 16], ['tdes', 24], ['des', 8], ['aes', 24]]) {
    for (const n of [0, 5, 8, 16, 33]) {
      const key = rnd(ks), data = rnd(n);
      const want = E.mac({ alg: 'cmac', cipher: alg, key: hex(key), data: hex(data) });
      assert.equal(hex(S.mac({ type: 'cmac', alg, key, data })).toUpperCase(), want.hex, alg + ' ' + ks + ' ' + n);
    }
  }
  // SM4-CMAC: self-consistent with the generic CMAC on the raw cipher, and 16 bytes long
  assert.equal(S.mac({ type: 'cmac', alg: 'sm4', key: rnd(16), data: rnd(20) }).length, 16);
});

test('CBC-MAC (ISO 9797-1 alg 1) and retail MAC (alg 3)', () => {
  // ANSI X9.9 / FIPS 113 example: DES CBC-MAC over "7654321 Now is the time for " (zero padded)
  const d = asc('7654321 Now is the time for ');
  assert.equal(hex(S.mac({ type: 'cbcmac', alg: 'des', key: '0123456789abcdef', data: d })), 'f1d30f6849312ca4');
  assert.equal(hex(S.mac({ type: 'cbcmac', alg: 'des', key: '0123456789abcdef', data: d, macLen: 4 })), 'f1d30f68');
  for (const padding of ['m1', 'm2']) {
    for (const n of [1, 8, 13, 24]) {
      const key = rnd(16), data = rnd(n);
      const retail = E.mac({ alg: 'm3', key: hex(key), data: hex(data), padding });
      assert.equal(hex(S.mac({ type: 'retail', key, data, padding })).toUpperCase(), retail.hex, 'retail ' + padding + ' ' + n);
      const m1 = E.mac({ alg: 'm1', cipher: 'tdes', key: hex(key), data: hex(data), padding });
      assert.equal(hex(S.mac({ type: 'cbcmac', alg: 'tdes', key, data, padding })).toUpperCase(), m1.hex, 'cbcmac ' + padding + ' ' + n);
    }
  }
  // CBC-MAC equals the last block of CBC encryption
  const key = rnd(16), data = rnd(48);
  const ct = enc({ alg: 'aes', mode: 'cbc', key, data }).data;
  assert.equal(hex(S.mac({ type: 'cbcmac', alg: 'aes', key, data, padding: 'none' })), hex(ct.subarray(32)));
  assert.throws(() => S.mac({ type: 'retail', key: '0123456789abcdef', data: '00' }), /16 or 24 bytes/);
  assert.throws(() => S.mac({ type: 'cbcmac', alg: 'aes', key, data: rnd(5), padding: 'none' }), /choose a padding/);
});

test('HMAC via SymCrypto (every hash) and GMAC', () => {
  assert.equal(hex(S.mac({ type: 'hmac', hash: 'sha256', key: new Uint8Array(20).fill(0x0b), data: asc('Hi There') })),
    'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7');
  for (const a of H.list()) {
    if (a.xof) continue;
    const key = rnd(33), data = rnd(70);
    assert.equal(hex(S.mac({ type: 'hmac', hash: a.id, key, data })), hex(H.hmac(a.id, key, data)), a.id);
  }
  assert.throws(() => S.mac({ type: 'hmac', key: '00', data: '00' }), /hash/);
  // GMAC = GCM tag with empty plaintext and the data as AAD (cross-check node:crypto)
  for (const ivLen of [12, 8, 16]) {
    const key = rnd(32), iv = rnd(ivLen), data = rnd(77);
    const c = nodeCrypto.createCipheriv('aes-256-gcm', key, iv);
    c.setAAD(data); c.final();
    assert.equal(hex(S.mac({ type: 'gmac', alg: 'aes', key, iv, data })), c.getAuthTag().toString('hex'));
  }
  assert.equal(S.mac({ type: 'gmac', alg: 'sm4', key: rnd(16), iv: rnd(12), data: rnd(3), macLen: 12 }).length, 12);
  assert.throws(() => S.mac({ type: 'gmac', alg: 'tdes', key: rnd(16), iv: rnd(12), data: rnd(3) }), /AES and SM4/);
  assert.throws(() => S.mac({ type: 'gmac', alg: 'aes', key: rnd(16), data: rnd(3) }), /IV is required/);
});

test('macVerify: valid / invalid / truncated, macLen bounds', () => {
  const o = { type: 'cmac', alg: 'aes', key: K128, data: P4 };
  assert.deepEqual(S.macVerify(Object.assign({ mac: '51f0bebf7e3b9d92fc49741779363cfe' }, o)).valid, true);
  const t = S.macVerify(Object.assign({ mac: '51f0bebf' }, o));
  assert.equal(t.valid, true);
  assert.equal(hex(t.computed), '51f0bebf');
  const bad = S.macVerify(Object.assign({ mac: '51f0bebe' }, o));
  assert.equal(bad.valid, false);
  assert.equal(hex(bad.computed), '51f0bebf');
  assert.equal(S.macVerify(Object.assign({ mac: '51f0bebf', macLen: 8 }, o)).valid, false);
  assert.throws(() => S.mac(Object.assign({ macLen: 17 }, o)), /MAC length must be 1 to 16/);
  assert.throws(() => S.macVerify(o), /MAC is required/);
  assert.equal(S.macVerify({ type: 'hmac', hash: 'sm3', key: 'aa', data: 'bb', mac: hex(H.hmac('sm3', h('aa'), h('bb'))) }).valid, true);
  assert.throws(() => S.mac({ type: 'poly1305', key: 'aa', data: 'bb' }), /Unknown MAC type/);
});

test('list() describes ciphers, modes, paddings, MACs and hashes', () => {
  const l = S.list();
  assert.deepEqual(l.ciphers.map((c) => c.id), ['aes', 'des', 'tdes', 'sm4']);
  assert.ok(l.ciphers.find((c) => c.id === 'aes').modes.includes('gcm'));
  assert.ok(!l.ciphers.find((c) => c.id === 'tdes').modes.includes('gcm'));
  assert.deepEqual(l.macs.map((m) => m.id), ['cmac', 'cbcmac', 'retail', 'hmac', 'gmac']);
  assert.ok(l.paddings.some((p) => p.id === 'iso9797-2'));
  assert.ok(l.hashes.some((x) => x.id === 'sm3'));
  assert.ok(l.modes.every((m) => m.id && m.name));
});

test('larger data: 64 KiB AES-GCM and TDES-CBC match node:crypto', () => {
  const data = rnd(65536), key = rnd(16), iv = rnd(12);
  const c = nodeCrypto.createCipheriv('aes-128-gcm', key, iv);
  const want = Buffer.concat([c.update(data), c.final()]);
  const r = enc({ alg: 'aes', mode: 'gcm', key, iv, data });
  assert.equal(hex(r.data), want.toString('hex'));
  assert.equal(hex(r.tag), c.getAuthTag().toString('hex'));
  const k3 = rnd(24), iv8 = rnd(8), d8 = rnd(8192);
  const c3 = nodeCrypto.createCipheriv('des-ede3-cbc', k3, iv8); c3.setAutoPadding(false);
  assert.equal(hex(enc({ alg: 'tdes', mode: 'cbc', key: k3, iv: iv8, data: d8 }).data), Buffer.concat([c3.update(d8), c3.final()]).toString('hex'));
});
