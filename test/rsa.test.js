'use strict';
// RSA (public/lib/rsa.js): keys, raw / PKCS#1 v1.5 / OAEP encryption, PKCS#1 v1.5 / PSS / ISO 9796-2
// signatures, cross-checked against node:crypto.
const test = require('node:test');
const assert = require('node:assert');
const path = require('path');
const crypto = require('node:crypto');

const R = require(path.join(__dirname, '..', 'public', 'lib', 'rsa.js'));
const C = crypto.constants;

const hex = (b) => Buffer.from(b).toString('hex').toUpperCase();
const u8 = (b) => new Uint8Array(b);
const enc = (s) => new TextEncoder().encode(s);

function nodeKey(bits) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: bits, publicExponent: 65537 });
  return {
    priv: privateKey, pub: publicKey,
    pkcs1: privateKey.export({ type: 'pkcs1', format: 'pem' }), pkcs8: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    spki: publicKey.export({ type: 'spki', format: 'pem' }), pkcs1pub: publicKey.export({ type: 'pkcs1', format: 'pem' }),
    jwk: privateKey.export({ format: 'jwk' }),
  };
}
const K1 = nodeKey(1024);
const K2 = nodeKey(2048);
const mine1 = R.parseKey(K1.pkcs1);
const mine2 = R.parseKey(K2.pkcs8);
const pub2 = R.parseKey(K2.spki);

test('key import: PEM PKCS#1 / PKCS#8 / SPKI / RSA PUBLIC KEY, DER hex and base64, JWK, JSON, fields, modulus', () => {
  const a = R.parseKey(K2.pkcs1), b = R.parseKey(K2.pkcs8);
  assert.strictEqual(a.n, b.n); assert.strictEqual(a.d, b.d); assert.strictEqual(a.qi, b.qi);
  assert.strictEqual(a.bits, 2048); assert.strictEqual(a.bytes, 256); assert.ok(a.isPrivate);
  assert.strictEqual(a.source, 'pkcs1'); assert.strictEqual(b.source, 'pkcs8');
  const p = R.parseKey(K2.spki), p1 = R.parseKey(K2.pkcs1pub);
  assert.strictEqual(p.n, a.n); assert.strictEqual(p.e, 65537n); assert.ok(!p.isPrivate); assert.strictEqual(p1.n, a.n);
  const der = K2.priv.export({ type: 'pkcs8', format: 'der' });
  assert.strictEqual(R.parseKey(der.toString('hex')).d, a.d);
  assert.strictEqual(R.parseKey(u8(der)).d, a.d);
  assert.strictEqual(R.parseKey(der.toString('base64')).d, a.d);
  assert.strictEqual(R.parseKey(K2.pub.export({ type: 'spki', format: 'der' }).toString('base64')).n, a.n);
  assert.strictEqual(R.parseKey(JSON.stringify(K2.jwk)).d, a.d);
  assert.strictEqual(R.parseKey(K2.jwk).dp, a.dp);
  const j = R.exportKey(a, 'json');
  assert.strictEqual(R.parseKey(j).d, a.d);
  const h = a.toHex();
  assert.strictEqual(R.parseKey('n: ' + h.n + '\ne: ' + h.e).n, a.n);
  const fromPq = R.parseKey({ p: h.p, q: h.q, e: '010001' });
  assert.strictEqual(fromPq.d % ((a.p - 1n) * (a.q - 1n) / R.raw.gcd(a.p - 1n, a.q - 1n)), a.d % ((a.p - 1n) * (a.q - 1n) / R.raw.gcd(a.p - 1n, a.q - 1n)));
  const m = R.parseKey(h.n);
  assert.strictEqual(m.n, a.n); assert.strictEqual(m.e, 65537n); assert.strictEqual(m.source, 'modulus');
  assert.strictEqual(R.parseKey(h.n, { e: '03' }).e, 3n);
  assert.ok(R.keyInfo(a).valid);
  assert.strictEqual(R.publicOf(a).isPrivate, false);
});

test('key export round trips, read back by node:crypto', () => {
  for (const [fmt, type] of [['pkcs1', 'pkcs1'], ['pkcs8', 'pkcs8']]) {
    const pem = R.exportKey(mine2, fmt, 'pem');
    assert.strictEqual(pem, fmt === 'pkcs1' ? K2.pkcs1 : K2.pkcs8);
    const der = R.exportKey(mine2, fmt, 'der');
    assert.deepStrictEqual(Buffer.from(der), K2.priv.export({ type, format: 'der' }));
    crypto.createPrivateKey({ key: Buffer.from(der), format: 'der', type });
  }
  assert.strictEqual(R.exportKey(mine2, 'spki'), K2.spki);
  assert.strictEqual(R.exportKey(mine2, 'pkcs1-public'), K2.pkcs1pub);
  assert.strictEqual(R.exportKey(mine2, 'spki', 'hex'), hex(K2.pub.export({ type: 'spki', format: 'der' })));
  const jwk = JSON.parse(R.exportKey(mine2, 'jwk'));
  assert.deepStrictEqual(jwk, Object.assign({ kty: 'RSA' }, K2.jwk));
  assert.throws(() => R.exportKey(pub2, 'pkcs8'), /private key/);
  // my generated key is accepted by node
  const g = R.generate(1024);
  const nk = crypto.createPrivateKey(R.exportKey(g, 'pkcs8'));
  const sig = crypto.sign('sha256', Buffer.from('x'), nk);
  assert.ok(R.verify(g, enc('x'), u8(sig), { scheme: 'pkcs1', hash: 'sha256' }).valid);
});

test('generate 512 / 1024 (sync and async), e = 3, key checks', async () => {
  for (const bits of [512, 1024]) {
    const k = R.generate(bits);
    assert.strictEqual(k.bits, bits);
    assert.strictEqual(k.n.toString(2).length, bits);
    assert.ok(R.keyInfo(k).valid);
    const c = R.encrypt(k, enc('hi'), { scheme: 'pkcs1' });
    assert.strictEqual(new TextDecoder().decode(R.decrypt(k, c, { scheme: 'pkcs1' })), 'hi');
  }
  const k3 = R.generate(768, 3);
  assert.strictEqual(k3.e, 3n); assert.ok(R.keyInfo(k3).valid);
  let calls = 0;
  const ka = await R.generateAsync(1024, 65537, { onProgress: () => calls++ });
  assert.strictEqual(ka.bits, 1024); assert.ok(R.keyInfo(ka).valid);
  assert.ok(calls >= 0);
  assert.throws(() => R.generate(256), /512 to 4096/);
  assert.throws(() => R.generate(1024, 4), /odd/);
  assert.ok(R.isProbablePrime(mine2.p)); assert.ok(!R.isProbablePrime(mine2.n));
});

test('raw RSA matches node RSA_NO_PADDING both ways; range checks', () => {
  const m = new Uint8Array(256); m[0] = 0x12; m[255] = 0x34;
  const c = R.encrypt(pub2, m, { scheme: 'raw' });
  assert.deepStrictEqual(Buffer.from(c), crypto.publicEncrypt({ key: K2.pub, padding: C.RSA_NO_PADDING }, Buffer.from(m)));
  assert.deepStrictEqual(R.decrypt(mine2, c, { scheme: 'raw' }), m);
  const s = R.sign(mine2, m, { scheme: 'raw' }).signature;
  assert.deepStrictEqual(Buffer.from(s), crypto.privateEncrypt({ key: K2.priv, padding: C.RSA_NO_PADDING }, Buffer.from(m)));
  assert.ok(R.verify(pub2, m, s, { scheme: 'raw' }).valid);
  assert.deepStrictEqual(R.primitives.verify(pub2, s), m);
  const big = new Uint8Array(256).fill(0xff);
  assert.throws(() => R.encrypt(pub2, big, { scheme: 'raw' }), /out of range/);
  assert.throws(() => R.decrypt(mine2, big, { scheme: 'raw' }), /out of range/);
  assert.throws(() => R.decrypt(pub2, c, { scheme: 'raw' }), /private key/);
});

test('PKCS#1 v1.5 encryption interop', () => {
  const msg = enc('PKCS#1 v1.5 message');
  const c = crypto.publicEncrypt({ key: K2.pub, padding: C.RSA_PKCS1_PADDING }, Buffer.from(msg));
  assert.deepStrictEqual(R.decrypt(mine2, u8(c), { scheme: 'pkcs1' }), msg);
  const c2 = R.encrypt(pub2, msg, { scheme: 'pkcs1' });
  assert.strictEqual(c2.length, 256);
  assert.deepStrictEqual(R.decrypt(mine2, c2, { scheme: 'pkcs1' }), msg);
  assert.throws(() => R.encrypt(pub2, new Uint8Array(246), { scheme: 'pkcs1' }), /too long/);
  const oaep = R.encrypt(pub2, msg, { scheme: 'oaep' });
  assert.throws(() => R.decrypt(mine2, oaep, { scheme: 'pkcs1' }), /padding is not valid/);
  assert.throws(() => R.decrypt(mine2, c2.slice(1), { scheme: 'pkcs1' }), /must be 256 bytes/);
});

test('OAEP interop (SHA-1, SHA-256, label) both directions', () => {
  const msg = enc('OAEP message');
  for (const hash of ['sha1', 'sha256']) {
    for (const label of [undefined, enc('my label')]) {
      const nopts = { key: K2.pub, padding: C.RSA_PKCS1_OAEP_PADDING, oaepHash: hash };
      if (label) nopts.oaepLabel = Buffer.from(label);
      const c = crypto.publicEncrypt(nopts, Buffer.from(msg));
      assert.deepStrictEqual(R.decrypt(mine2, u8(c), { scheme: 'oaep', hash, label }), msg);
      const c2 = R.encrypt(pub2, msg, { scheme: 'oaep', hash, label });
      const back = crypto.privateDecrypt(Object.assign({}, nopts, { key: K2.priv }), Buffer.from(c2));
      assert.deepStrictEqual(u8(back), msg);
    }
  }
  const c = R.encrypt(pub2, msg, { hash: 'sha256', mgf1Hash: 'sha1' });
  assert.deepStrictEqual(R.decrypt(mine2, c, { hash: 'sha256', mgf1Hash: 'sha1' }), msg);
  assert.throws(() => R.decrypt(mine2, c, { hash: 'sha256' }), /OAEP padding is not valid/);
  assert.throws(() => R.decrypt(mine2, c, { hash: 'sha256', mgf1Hash: 'sha1', label: '01' }), /OAEP/);
  // deterministic seed: known structure
  const seeded = R.encrypt(pub2, msg, { hash: 'sha1', seed: '00'.repeat(20) });
  assert.deepStrictEqual(seeded, R.encrypt(pub2, msg, { hash: 'sha1', seed: '00'.repeat(20) }));
  assert.throws(() => R.encrypt(mine1, new Uint8Array(63), { hash: 'sha256' }), /too long/);
  assert.throws(() => R.encrypt(mine1, msg, { scheme: 'foo' }), /Unknown encryption scheme/);
});

test('PKCS#1 v1.5 signatures interop for MD5 / SHA-1 / SHA-2 / SHA-3, prehashed, none, auto', () => {
  const msg = enc('sign me');
  for (const hash of ['md5', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512', 'sha512-256', 'sha3-256', 'sha3-512']) {
    const nodeHash = { 'sha512-256': 'sha512-256', 'sha3-256': 'sha3-256', 'sha3-512': 'sha3-512' }[hash] || hash;
    const ns = crypto.sign(nodeHash, Buffer.from(msg), K2.priv);
    const ms = R.sign(mine2, msg, { scheme: 'pkcs1', hash }).signature;
    assert.deepStrictEqual(Buffer.from(ms), ns, hash);
    assert.ok(R.verify(pub2, msg, u8(ns), { scheme: 'pkcs1', hash }).valid, hash);
    assert.ok(crypto.verify(nodeHash, Buffer.from(msg), K2.pub, Buffer.from(ms)), hash);
    const auto = R.verify(pub2, msg, ms, { hash: 'auto' });
    assert.ok(auto.valid); assert.strictEqual(auto.details.digestInfo.hash, hash);
  }
  const h = crypto.createHash('sha256').update(msg).digest();
  const pre = R.sign(mine2, u8(h), { hash: 'sha256', prehashed: true }).signature;
  assert.ok(crypto.verify('sha256', Buffer.from(msg), K2.pub, Buffer.from(pre)));
  assert.ok(R.verify(pub2, u8(h), pre, { hash: 'sha256', prehashed: true }).valid);
  // 'none': DigestInfo given by the caller (like node privateEncrypt with PKCS#1 padding)
  const raw = R.sign(mine2, enc('abc'), { hash: 'none' }).signature;
  assert.deepStrictEqual(Buffer.from(raw), crypto.privateEncrypt({ key: K2.priv, padding: C.RSA_PKCS1_PADDING }, Buffer.from('abc')));
  assert.ok(R.verify(pub2, enc('abc'), raw, { hash: 'none' }).valid);
  // wrong data / wrong hash
  const sig = R.sign(mine2, msg, { hash: 'sha256' }).signature;
  const bad = R.verify(pub2, enc('other'), sig, { hash: 'sha256' });
  assert.strictEqual(bad.valid, false); assert.match(bad.reason, /hash does not match/);
  const wrongHash = R.verify(pub2, msg, sig, { hash: 'sha1' });
  assert.strictEqual(wrongHash.valid, false); assert.match(wrongHash.reason, /uses sha256/);
  const tampered = Uint8Array.from(sig); tampered[5] ^= 1;
  assert.strictEqual(R.verify(pub2, msg, tampered, {}).valid, false);
  assert.throws(() => R.sign(pub2, msg, {}), /private key/);
  assert.throws(() => R.sign(mine2, enc('x'), { hash: 'sha256', prehashed: true }), /32 bytes/);
  assert.throws(() => R.sign(mine2, msg, { hash: 'nope' }), /Unknown hash/);
});

test('PSS interop (salt lengths, SHA-1 / SHA-256 / SHA-512, MGF1 hash), 1024 and 2048 bits', () => {
  const msg = enc('PSS message');
  for (const [key, mk, pk] of [[K1, mine1, R.publicOf(mine1)], [K2, mine2, pub2]]) {
    for (const hash of ['sha1', 'sha256', 'sha512']) {
      for (const [nSalt, mSalt] of [[C.RSA_PSS_SALTLEN_DIGEST, 'hash'], [C.RSA_PSS_SALTLEN_MAX_SIGN, 'max'], [0, 0], [10, 10]]) {
        if (mk.bits === 1024 && hash === 'sha512' && mSalt === 'hash') continue; // 64 + 64 + 2 > 128 bytes
        const ns = crypto.sign(hash, Buffer.from(msg), { key: key.priv, padding: C.RSA_PKCS1_PSS_PADDING, saltLength: nSalt });
        const v = R.verify(pk, msg, u8(ns), { scheme: 'pss', hash });
        assert.ok(v.valid, hash + ' ' + mSalt + ' ' + v.reason);
        const ms = R.sign(mk, msg, { scheme: 'pss', hash, saltLength: mSalt }).signature;
        assert.ok(crypto.verify(hash, Buffer.from(msg), { key: key.pub, padding: C.RSA_PKCS1_PSS_PADDING, saltLength: C.RSA_PSS_SALTLEN_AUTO }, Buffer.from(ms)), hash + ' ' + mSalt);
        assert.ok(R.verify(pk, msg, ms, { scheme: 'pss', hash, saltLength: mSalt }).valid);
      }
    }
  }
  const s = R.sign(mine2, msg, { scheme: 'pss', hash: 'sha256', mgf1Hash: 'sha1' });
  assert.ok(R.verify(pub2, msg, s.signature, { scheme: 'pss', hash: 'sha256', mgf1Hash: 'sha1' }).valid);
  assert.strictEqual(R.verify(pub2, msg, s.signature, { scheme: 'pss', hash: 'sha256' }).valid, false);
  const r = R.verify(pub2, msg, s.signature, { scheme: 'pss', hash: 'sha256', mgf1Hash: 'sha1', saltLength: 20 });
  assert.strictEqual(r.valid, false); assert.match(r.reason, /salt length is 32/);
  assert.strictEqual(R.verify(pub2, enc('x'), s.signature, { scheme: 'pss', hash: 'sha256', mgf1Hash: 'sha1' }).valid, false);
  // custom trailer
  const t = R.sign(mine2, msg, { scheme: 'pss', trailer: 'CC' });
  assert.ok(R.verify(pub2, msg, t.signature, { scheme: 'pss', trailer: 'CC' }).valid);
  assert.match(R.verify(pub2, msg, t.signature, { scheme: 'pss' }).reason, /trailer/);
  // fixed salt gives a deterministic signature
  const f1 = R.sign(mine2, msg, { scheme: 'pss', salt: '11'.repeat(32) }).hex;
  assert.strictEqual(f1, R.sign(mine2, msg, { scheme: 'pss', salt: '11'.repeat(32) }).hex);
});

test('ISO/IEC 9796-2 scheme 1: partial recovery (EMV style 6A .. BC)', () => {
  const k = mine1; // 128-byte modulus, SHA-1: capacity 128 - 20 - 2 = 106
  const msg = new Uint8Array(150).map((_, i) => i);
  const s = R.sign(k, msg, { scheme: 'iso9796-2', hash: 'sha1' });
  assert.strictEqual(s.recovery, 'partial'); assert.strictEqual(s.header, '6A'); assert.strictEqual(s.capacity, 106);
  assert.strictEqual(s.recoverable, hex(msg.slice(0, 106))); assert.deepStrictEqual(s.remainder, msg.slice(106));
  // the recovered representative has the known structure
  const x = R.primitives.verify(R.publicOf(k), s.signature);
  assert.strictEqual(x[0], 0x6a); assert.strictEqual(x[127], 0xbc);
  assert.strictEqual(hex(x.slice(1, 107)), hex(msg.slice(0, 106)));
  assert.strictEqual(hex(x.slice(107, 127)), hex(crypto.createHash('sha1').update(msg).digest()));
  const v = R.verify(R.publicOf(k), s.remainder, s.signature, { scheme: 'iso9796-2' });
  assert.ok(v.valid); assert.strictEqual(v.recoveredHex, hex(msg.slice(0, 106))); assert.strictEqual(v.details.recovery, 'partial');
  assert.ok(v.details.hashOk); assert.strictEqual(v.details.trailer, 'BC');
  const bad = R.verify(k, s.remainder.slice(1), s.signature, { scheme: 'iso9796-2' });
  assert.strictEqual(bad.valid, false); assert.match(bad.reason, /hash does not match/);
  assert.strictEqual(bad.details.recovered, hex(msg.slice(0, 106)));
  // emvRecover: basic header / trailer check
  const e = R.emvRecover(R.publicOf(k), s.signature);
  assert.ok(e.valid); assert.strictEqual(e.header, '6A'); assert.strictEqual(e.format, '00'); assert.strictEqual(e.trailer, 'BC');
  assert.strictEqual(e.hashResult, hex(crypto.createHash('sha1').update(msg).digest()));
  const wrong = R.emvRecover(R.publicOf(mine1), R.sign(mine1, enc('x'), { scheme: 'raw' }).signature);
  assert.strictEqual(wrong.valid, false); assert.match(wrong.reason, /expected 6A/);
  assert.throws(() => R.emvRecover(k, '00'), /must be 128 bytes/);
});

test('ISO/IEC 9796-2: EMV issuer certificate layout recovered with emvRecover', () => {
  // Build an EMV-style Issuer Public Key Certificate (format 02) with a 1024-bit "CA" key.
  const ca = mine1, nCa = ca.bytes;
  const issuer = R.generate(1024);
  const nI = R.raw.i2osp(issuer.n);
  const lead = nCa - 36;
  const fields = Buffer.concat([Buffer.from('02' + '476173FF' + '1249' + '000001' + '01' + '01' + '80' + '01', 'hex'),
    Buffer.from(nI.slice(0, lead))]);
  const remainder = Buffer.concat([Buffer.from(nI.slice(lead)), Buffer.from('03', 'hex')]);
  const s = R.sign(ca, Buffer.concat([fields, remainder]), { scheme: 'iso9796-2', hash: 'sha1' });
  assert.strictEqual(s.recovery, 'partial');
  const e = R.emvRecover(R.publicOf(ca), s.signature);
  assert.ok(e.valid); assert.strictEqual(e.format, '02'); assert.strictEqual(e.formatName, 'Issuer Public Key Certificate');
  const v = R.recover(R.publicOf(ca), s.signature, { remainder: u8(remainder) });
  assert.ok(v.valid); assert.strictEqual(v.recoveredHex, hex(fields));
});

test('ISO/IEC 9796-2: total recovery (4A, padded 4B BB .. BA), explicit trailer, SHA-256, prehashed', () => {
  const k = mine1;
  const full = new Uint8Array(106).fill(0x55);
  const a = R.sign(k, full, { scheme: 'iso9796-2' });
  assert.strictEqual(a.header, '4A'); assert.strictEqual(a.recovery, 'total'); assert.strictEqual(a.remainder.length, 0);
  const va = R.verify(k, '', a.signature, { scheme: 'iso9796-2' });
  assert.ok(va.valid); assert.deepStrictEqual(va.recovered, full);
  const short = enc('short message');
  const b = R.sign(k, short, { scheme: 'iso9796-2' });
  assert.strictEqual(b.header, '4B');
  assert.match(b.representative, /^4BBB+BA/);
  const vb = R.verify(k, new Uint8Array(0), b.signature, { scheme: 'iso9796-2' });
  assert.ok(vb.valid); assert.deepStrictEqual(vb.recovered, short); assert.strictEqual(vb.details.recovery, 'total');
  assert.match(R.verify(k, enc('extra'), b.signature, { scheme: 'iso9796-2' }).reason, /total recovery/);
  // explicit trailer 33 CC (SHA-1) and 34 CC (SHA-256), hash taken from the trailer
  const c = R.sign(k, new Uint8Array(200).fill(1), { scheme: 'iso9796-2', hash: 'sha256', trailer: 'explicit' });
  assert.strictEqual(c.trailer, '34CC'); assert.strictEqual(c.capacity, 128 - 32 - 3);
  const vc = R.verify(k, c.remainder, c.signature, { scheme: 'iso9796-2' });
  assert.ok(vc.valid); assert.strictEqual(vc.details.hash, 'sha256');
  assert.match(R.verify(k, c.remainder, c.signature, { scheme: 'iso9796-2', hash: 'sha1' }).reason, /trailer names sha256/);
  // implicit trailer with SHA-256 must be told the hash
  const d = R.sign(k, new Uint8Array(300).fill(2), { scheme: 'iso9796-2', hash: 'sha256' });
  assert.ok(R.verify(k, d.remainder, d.signature, { scheme: 'iso9796-2', hash: 'sha256' }).valid);
  assert.strictEqual(R.verify(k, d.remainder, d.signature, { scheme: 'iso9796-2' }).valid, false);
  // prehashed: caller gives the hash and the recoverable part
  const m1 = new Uint8Array(106).fill(7), m2 = enc('rest');
  const h = u8(crypto.createHash('sha1').update(Buffer.concat([m1, m2])).digest());
  const p = R.sign(k, h, { scheme: 'iso9796-2', prehashed: true, recoverable: m1 });
  assert.strictEqual(p.header, '6A');
  assert.ok(R.verify(k, m2, p.signature, { scheme: 'iso9796-2' }).valid);
  // not an ISO 9796-2 signature
  const notIso = R.verify(k, '', R.sign(k, enc('x'), { hash: 'sha1' }).signature, { scheme: 'iso9796-2' });
  assert.strictEqual(notIso.valid, false); assert.match(notIso.reason, /header bits/);
  // odd modulus size: representative one byte shorter
  const k1000 = R.generate(1004); // 126-byte modulus, 125-byte representative
  const o = R.sign(k1000, new Uint8Array(200).fill(3), { scheme: 'iso9796-2' });
  assert.strictEqual(o.capacity, 125 - 22);
  assert.ok(R.verify(k1000, o.remainder, o.signature, { scheme: 'iso9796-2' }).valid);
});

test('error cases', () => {
  assert.throws(() => R.parseKey(''), /No key/);
  assert.throws(() => R.parseKey('-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----'), /Unsupported PEM type/);
  const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  assert.throws(() => R.parseKey(ec.publicKey.export({ type: 'spki', format: 'pem' })), /not an RSA key/);
  const encPem = K1.priv.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-128-cbc', passphrase: 'x' });
  assert.throws(() => R.parseKey(encPem), /Encrypted/);
  assert.throws(() => R.parseKey('{"n": "zz"}'), /not hex/);
  assert.throws(() => R.parseKey('{"e": "03"}'), /modulus/);
  assert.throws(() => R.parseKey('{bad json}'), /JSON/);
  assert.throws(() => R.parseKey({ n: 'C5', p: '0B', q: '13' }), /p \* q/);
  assert.throws(() => R.parseKey('3003020100'), /Not an RSA key|modulus/i);
  assert.throws(() => R.verify(pub2, 'aa', 'bb', { scheme: 'pss' }), /must be 256 bytes/);
  assert.throws(() => R.sign(mine2, 'aa', { scheme: 'x' }), /Unknown signature scheme/);
  assert.throws(() => R.exportKey(mine2, 'pkcs7'), /Unknown key format/);
  assert.throws(() => R.encrypt(pub2, 'zz'), /not hex/);
  assert.ok(R.keyInfo(Object.assign({}, mine2.toHex(), { d: (mine2.d + 2n).toString(16) })).valid === false);
});

test('PKCS#1 v1.5 with RIPEMD-160 and SM3 DigestInfo (node cross-check where OpenSSL has the hash)', () => {
  const msg = enc('abc');
  for (const [hash, nodeName] of [['ripemd160', 'ripemd160'], ['sm3', 'sm3'], ['sha512-224', 'sha512-224'], ['sha3-224', 'sha3-224']]) {
    const s = R.sign(mine2, msg, { hash }).signature;
    assert.ok(R.verify(pub2, msg, s, { hash: 'auto' }).valid, hash);
    let ns;
    try { ns = crypto.sign(nodeName, Buffer.from(msg), K2.priv); } catch (e) { continue; }
    assert.deepStrictEqual(Buffer.from(s), ns, hash);
  }
});
