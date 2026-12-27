'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const E = require('../public/lib/ecc.js');

const hex = (b) => Buffer.from(b).toString('hex').toUpperCase();
const asciiHex = (s) => Buffer.from(s, 'utf8').toString('hex');
const ok = (r) => { assert.ok(!r.error, r.error); return r; };

// node:crypto names for the curves it knows
const NODE_CURVE = {
  'P-192': 'prime192v1', 'P-224': 'secp224r1', 'P-256': 'prime256v1', 'P-384': 'secp384r1', 'P-521': 'secp521r1',
  secp256k1: 'secp256k1', brainpoolP256r1: 'brainpoolP256r1', brainpoolP384r1: 'brainpoolP384r1', brainpoolP512r1: 'brainpoolP512r1', SM2: 'SM2',
};
const SIG_HASH = { 'P-192': 'sha256', 'P-224': 'sha224', 'P-256': 'sha256', 'P-384': 'sha384', 'P-521': 'sha512', secp256k1: 'sha256',
  brainpoolP256r1: 'sha256', brainpoolP384r1: 'sha384', brainpoolP512r1: 'sha512', SM2: 'sm3' };

test('curve parameters: G on the curve, n*G = infinity, OIDs match node:crypto SPKI', () => {
  const list = E.curves();
  assert.equal(list.length, 10);
  for (const cv of list) {
    const C = E.raw.getCurve(cv.name);
    assert.ok(C.onCurve(C.G), cv.name + ' G on curve');
    assert.equal(C.mulRaw(C.n, C.G), null, cv.name + ' n*G = O');
    assert.notEqual(C.mulRaw(C.n - 1n, C.G), null);
    // our SPKI for node's public key must be byte-identical to node's
    const kp = crypto.generateKeyPairSync('ec', { namedCurve: NODE_CURVE[cv.name] });
    const spki = kp.publicKey.export({ type: 'spki', format: 'der' });
    const k = ok(E.parseKey(hex(spki)));
    assert.equal(k.curve, cv.name);
    assert.equal(k.oid, cv.oid);
    assert.equal(ok(E.exportKey({ curve: cv.name, pub: k.pub, format: 'spki' })).der, hex(spki));
  }
  assert.equal(E.raw.getCurve('secp256r1').name, 'P-256');
  assert.equal(E.raw.getCurve('sm2p256v1').name, 'SM2');
  assert.equal(E.raw.getCurve('1.3.132.0.35').name, 'P-521');
});

test('key parsing / export round trips with node:crypto (SEC1, PKCS#8, SPKI, PEM and DER)', () => {
  for (const name of ['P-256', 'P-384', 'P-521', 'secp256k1', 'brainpoolP512r1', 'SM2']) {
    const kp = crypto.generateKeyPairSync('ec', { namedCurve: NODE_CURVE[name] });
    const sec1 = kp.privateKey.export({ type: 'sec1', format: 'pem' });
    const pkcs8 = kp.privateKey.export({ type: 'pkcs8', format: 'der' });
    const a = ok(E.parseKey(sec1)), b = ok(E.parseKey(hex(pkcs8))), c = ok(E.parseKey(pkcs8.toString('base64')));
    assert.equal(a.container, 'sec1');
    assert.equal(b.container, 'pkcs8');
    assert.equal(b.priv, a.priv);
    assert.equal(c.pub, a.pub);
    assert.ok(!a.warning);
    // node's DER == our DER
    assert.equal(ok(E.exportKey({ curve: name, priv: a.priv, format: 'sec1', encoding: 'pem' })).pem, sec1);
    assert.equal(ok(E.exportKey({ curve: name, priv: a.priv, format: 'pkcs8' })).der, hex(pkcs8));
    // node imports what we write
    const pem = E.exportKey({ curve: name, priv: a.priv, format: 'pkcs8' }).pem;
    assert.ok(crypto.createPrivateKey(pem).export({ type: 'pkcs8', format: 'der' }).equals(pkcs8));
    const cpub = E.exportKey({ curve: name, pub: a.pub, format: 'spki', compressed: true });
    const back = crypto.createPublicKey({ key: Buffer.from(cpub.der, 'hex'), format: 'der', type: 'spki' }).export({ type: 'spki', format: 'der' });
    assert.equal(ok(E.parseKey(hex(back))).pub, a.pub);
    // the private scalar agrees with node's ECDH view of the key
    const ecdh = crypto.createECDH(NODE_CURVE[name]); ecdh.setPrivateKey(Buffer.from(a.priv, 'hex'));
    assert.equal(ecdh.getPublicKey('hex').toUpperCase(), a.pub);
  }
  // raw inputs
  const pub = E.publicFromPrivate('P-256', '01');
  assert.equal(pub.pubX, '6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296');
  assert.equal(ok(E.parseKey('01', { curve: 'P-256' })).kind, 'private');
  assert.equal(ok(E.parseKey(pub.pub, { curve: 'P-256' })).kind, 'public');
  assert.equal(ok(E.parseKey(pub.pubCompressed, { curve: 'P-256' })).pub, pub.pub);
  const xo = ok(E.parseKey(pub.pubX, { curve: 'P-256', as: 'public' }));
  assert.equal(xo.container, 'raw-x-only');
  assert.equal(xo.yCandidates.length, 2);
  // errors
  assert.match(E.parseKey('-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----').error, /Encrypted/);
  assert.match(E.parseKey('00', { curve: 'P-256' }).error, /1\.\.n-1/);
  assert.match(E.parseKey('1234').error, /curve/);
});

test('explicit EC parameters are matched to the named curve', () => {
  // Build SPKI with explicit P-256 parameters by hand (same encoding OpenSSL uses with -param_enc explicit).
  const C = E.raw.getCurve('P-256');
  const { i2os, oidEncode } = E.raw;
  const tlv = (t, ...b) => { const c = Buffer.concat(b.map((x) => Buffer.from(x))); const l = c.length < 128 ? [c.length] : c.length < 256 ? [0x81, c.length] : [0x82, c.length >> 8, c.length & 255]; return Buffer.concat([Buffer.from([t, ...l]), c]); };
  const int = (v) => { let b = Buffer.from(i2os(v)); if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]); return tlv(2, b); };
  const params = tlv(0x30, int(1n), tlv(0x30, oidEncode('1.2.840.10045.1.1'), int(C.p)), tlv(0x30, tlv(4, i2os(C.a, 32)), tlv(4, i2os(C.b, 32))),
    tlv(4, E.raw.encodePoint(C, C.G, 'uncompressed')), int(C.n), int(1n));
  const P = C.mulG(12345n);
  const spki = tlv(0x30, tlv(0x30, oidEncode('1.2.840.10045.2.1'), params), tlv(3, [0], E.raw.encodePoint(C, P, 'uncompressed')));
  const k = ok(E.parseKey(spki.toString('hex')));
  assert.equal(k.curve, 'P-256');
  assert.equal(k.pubX, hex(i2os(P.x, 32)));
});

test('point compression / decompression on every curve (incl. Tonelli-Shanks for P-224)', () => {
  for (const cv of E.curves()) {
    for (let i = 0; i < 3; i++) {
      const k = ok(E.generate(cv.name));
      const d = ok(E.decodePoint(cv.name, k.pubCompressed));
      assert.equal(d.uncompressed, k.pub, cv.name);
      assert.equal(d.format, 'compressed');
      assert.ok(d.valid);
      assert.equal(ok(E.convertPoint(cv.name, k.pub, 'compressed')).hex, k.pubCompressed);
      assert.equal(ok(E.convertPoint(cv.name, k.pubCompressed, 'uncompressed')).hex, k.pub);
      assert.equal(ok(E.convertPoint(cv.name, k.pub, 'x-only')).hex, k.pubX);
      // x-only: both candidates reported; the chosen rule picks one of them
      const xo = ok(E.decodePoint(cv.name, k.pubX));
      assert.equal(xo.format, 'x-only');
      assert.ok(xo.yCandidates.includes(k.pubY));
      assert.equal(xo.yIsMin, true);
      const ev = ok(E.decodePoint(cv.name, k.pubX, { xOnly: 'even' }));
      assert.equal(ev.yParity, 'even');
      // node agrees on decompression
      const nodeU = crypto.ECDH.convertKey(Buffer.from(k.pubCompressed, 'hex'), NODE_CURVE[cv.name], 'hex', 'hex', 'uncompressed');
      assert.equal(nodeU.toUpperCase(), k.pub);
    }
  }
  const C = E.raw.getCurve('P-224');
  assert.equal(C.p % 4n, 1n);
  assert.equal(ok(E.encodePoint('P-224', { x: C.G.x, y: C.G.y }, 'compressed')).hex.slice(0, 2), C.G.y & 1n ? '03' : '02');
  // a value that is not on the curve
  assert.equal(E.validatePoint('P-256', '04' + '00'.repeat(63) + '01').valid, false);
  assert.match(E.decodePoint('P-256', '02' + 'FF'.repeat(32)).error, /below p|No point/);
  assert.equal(ok(E.validatePoint('P-256', E.publicFromPrivate('P-256', '05').pub)).valid, true);
});

test('modular square root branches', () => {
  const { modSqrt } = E.raw;
  for (const p of [10007n /* 3 mod 4 */, 10009n /* 1 mod 8 */, 10037n /* 5 mod 8 */]) {
    for (let x = 1n; x < 200n; x++) {
      const r = modSqrt(x, p);
      if (r !== null) assert.equal((r * r) % p, x % p);
    }
  }
});

test('ECDSA RFC 6979 deterministic vector (P-256, SHA-256, "sample")', () => {
  const d = 'C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721';
  const pub = ok(E.publicFromPrivate('P-256', d));
  assert.equal(pub.pubX, '60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6');
  assert.equal(pub.pubY, '7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299');
  const s = ok(E.sign({ curve: 'P-256', priv: d, msg: 'sample', text: true, hash: 'SHA-256', deterministic: true, showK: true }));
  assert.equal(s.k, 'A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60');
  assert.equal(s.r, 'EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716');
  assert.equal(s.s, 'F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8');
  assert.ok(ok(E.verify({ curve: 'P-256', pub: pub.pub, msg: 'sample', text: true, sig: s.raw })).valid);
  // verify returns the checked signature normalised: r, s, raw r || s and DER, whichever form came in
  for (const sig of [s.raw, s.der]) {
    const v = ok(E.verify({ curve: 'P-256', pub: pub.pub, msg: 'sample', text: true, sig }));
    assert.deepEqual([v.format, v.r, v.s, v.raw, v.der], [sig === s.raw ? 'raw' : 'der', s.r, s.s, s.raw, s.der]);
  }
  const bad = ok(E.verify({ curve: 'P-256', pub: pub.pub, msg: 'samplf', text: true, sig: s.der }));
  assert.equal(bad.valid, false);
  assert.equal(bad.raw, s.raw, 'also for an invalid signature');
  // low-S flips s to n - s and still verifies
  const lo = ok(E.sign({ curve: 'P-256', priv: d, msg: 'sample', text: true, deterministic: true, lowS: true }));
  const n = E.raw.getCurve('P-256').n;
  assert.equal(BigInt('0x' + lo.s), n - BigInt('0x' + s.s));
  assert.ok(E.verify({ curve: 'P-256', pub: pub.pub, msg: 'sample', text: true, sig: lo.der }).valid);
  assert.equal(E.verify({ curve: 'P-256', pub: pub.pub, msg: 'sample', text: true, sig: s.der, requireLowS: true }).valid, false);
  // prehashed equals hashing internally
  const ph = ok(E.sign({ curve: 'P-256', priv: d, msg: s.digest, prehashed: true, deterministic: true }));
  assert.equal(ph.raw, s.raw);
  assert.equal(E.verify({ curve: 'P-256', pub: pub.pub, msg: 'samplf', text: true, sig: s.raw }).valid, false);
});

test('ECDSA interop with node:crypto on NIST, secp256k1 and brainpool curves', () => {
  const msg = Buffer.from('EMV test message 0123456789');
  for (const name of ['P-192', 'P-224', 'P-256', 'P-384', 'P-521', 'secp256k1', 'brainpoolP256r1', 'brainpoolP384r1', 'brainpoolP512r1']) {
    const kp = crypto.generateKeyPairSync('ec', { namedCurve: NODE_CURVE[name] });
    const k = ok(E.parseKey(kp.privateKey.export({ type: 'pkcs8', format: 'pem' })));
    for (const hash of [SIG_HASH[name], 'sha1', 'sha3-256']) {
      // node signs, we verify (DER and P1363)
      const der = crypto.sign(hash, msg, kp.privateKey);
      const p1363 = crypto.sign(hash, msg, { key: kp.privateKey, dsaEncoding: 'ieee-p1363' });
      assert.ok(ok(E.verify({ curve: name, pub: k.pub, msg: msg.toString('hex'), sig: der.toString('hex'), hash })).valid, name + ' ' + hash);
      const v2 = ok(E.verify({ curve: name, pub: k.pubCompressed, msg: msg.toString('hex'), sig: p1363.toString('hex'), hash }));
      assert.ok(v2.valid);
      assert.equal(v2.format, 'raw');
      // we sign, node verifies
      const s = ok(E.sign({ curve: name, priv: k.priv, msg: msg.toString('hex'), hash, deterministic: hash === 'sha1' }));
      assert.ok(crypto.verify(hash, msg, kp.publicKey, Buffer.from(s.der, 'hex')), name + ' node verify ' + hash);
      assert.ok(crypto.verify(hash, msg, { key: kp.publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(s.raw, 'hex')));
    }
  }
});

test('ECDH matches node:crypto createECDH', () => {
  for (const name of ['P-224', 'P-256', 'P-384', 'P-521', 'secp256k1', 'brainpoolP256r1', 'brainpoolP384r1', 'brainpoolP512r1', 'SM2']) {
    const a = crypto.createECDH(NODE_CURVE[name]); a.generateKeys();
    const b = ok(E.generate(name));
    const ours = ok(E.ecdh(name, b.priv, a.getPublicKey('hex', 'compressed')));
    const theirs = a.computeSecret(Buffer.from(b.pub, 'hex')).toString('hex').toUpperCase();
    assert.equal(ours.shared, theirs, name);
  }
  assert.match(E.ecdh('P-256', '01', '04' + '11'.repeat(64)).error, /not on curve/);
});

test('timing: P-521 sign + verify is fast', () => {
  const k = E.generate('P-521');
  const t = Date.now();
  const s = E.sign({ curve: 'P-521', priv: k.priv, msg: '00', hash: 'sha512' });
  assert.ok(E.verify({ curve: 'P-521', pub: k.pub, msg: '00', hash: 'sha512', sig: s.der }).valid);
  assert.ok(Date.now() - t < 400, 'took ' + (Date.now() - t) + ' ms');
});

// EC-SDSA computed independently with node primitives: ECDH key derivation gives k*G, node hashes.
function sdsaReference(name, nodeHash, d, k, msg, xy) {
  const C = E.raw.getCurve(name);
  const L = C.fieldBytes;
  const e = crypto.createECDH(NODE_CURVE[name]);
  e.setPrivateKey(Buffer.from(k.toString(16).padStart(C.orderBytes * 2, '0'), 'hex'));
  const Q = e.getPublicKey(); // 04 || X || Y
  const pre = xy ? Q.subarray(1) : Q.subarray(1, 1 + L);
  const r = crypto.createHash(nodeHash).update(Buffer.concat([pre, msg])).digest();
  const rr = BigInt('0x' + r.toString('hex')) % C.n;
  const s = (k + rr * d) % C.n;
  return r.toString('hex').toUpperCase() + s.toString(16).padStart(L * 2, '0').toUpperCase();
}

test('EC-SDSA (EMV Book 2 A2.2): suites 10/11/12/13, reference computation and round trips', () => {
  const suites = E.emvSuites();
  assert.deepEqual(suites.map((s) => s.indicator), ['10', '11', '12', '13', '80']);
  const msg = Buffer.from('6A0212345678901234', 'hex');
  for (const [suite, name, h, nh] of [['10', 'P-256', 'sha256', 'sha256'], ['11', 'P-521', 'sha512', 'sha512'], ['12', 'P-256', 'sha3-256', 'sha3-256'], ['13', 'P-521', 'sha3-512', 'sha3-512']]) {
    const key = ok(E.generate(name, { emv: true }));
    assert.equal(key.yIsMin, true, 'EMV keys have the smaller y');
    const C = E.raw.getCurve(name);
    const d = BigInt('0x' + key.priv), k = E.raw.randomScalar(C.n);
    const sig = ok(E.sdsaSign({ suite, priv: key.priv, msg: msg.toString('hex'), k: k.toString(16) }));
    assert.equal(sig.curve, name);
    assert.equal(sig.hash, h);
    assert.equal(sig.sig, sdsaReference(name, nh, d, k, msg, false));
    assert.equal(sig.sig.length / 2, { '10': 64, '11': 130, '12': 64, '13': 130 }[suite]);
    // verify with full point and with x-only key (EMV certificates carry only x)
    assert.ok(ok(E.sdsaVerify({ suite, pub: key.pub, msg: msg.toString('hex'), sig: sig.sig })).valid);
    assert.ok(ok(E.sdsaVerify({ suite, pub: key.pubX, msg: msg.toString('hex'), sig: sig.sig })).valid);
    // random nonce round trip, and tampering
    const s2 = ok(E.sdsaSign({ curve: name, hash: h, priv: key.priv, msg: msg.toString('hex') }));
    assert.ok(E.sdsaVerify({ curve: name, hash: h, pub: key.pubX, msg: msg.toString('hex'), sig: s2.sig }).valid);
    const bad = s2.sig.slice(0, -2) + (s2.sig.slice(-2) === '00' ? '01' : '00');
    assert.equal(E.sdsaVerify({ curve: name, hash: h, pub: key.pub, msg: msg.toString('hex'), sig: bad }).valid, false);
    assert.equal(E.sdsaVerify({ curve: name, hash: h, pub: key.pub, msg: '00', sig: s2.sig }).valid, false);
    assert.match(E.sdsaVerify({ curve: name, hash: h, pub: key.pub, msg: '00', sig: s2.sig + '00' }).reason, /must be/);
  }
});

test('EC-SDSA ISO/IEC 14888-3 full (x||y) and optimised (x only) variants', () => {
  const name = 'brainpoolP256r1';
  const key = ok(E.generate(name));
  const C = E.raw.getCurve(name);
  const d = BigInt('0x' + key.priv), k = E.raw.randomScalar(C.n);
  const msg = Buffer.from('abc');
  const full = ok(E.sdsaSign({ curve: name, hash: 'sha256', variant: 'iso', priv: key.priv, msg: msg.toString('hex'), k: k.toString(16) }));
  assert.equal(full.sig, sdsaReference(name, 'sha256', d, k, msg, true));
  const opt = ok(E.sdsaSign({ curve: name, hash: 'sha256', variant: 'iso-opt', priv: key.priv, msg: msg.toString('hex'), k: k.toString(16) }));
  assert.equal(opt.sig, sdsaReference(name, 'sha256', d, k, msg, false));
  assert.ok(E.sdsaVerify({ curve: name, hash: 'sha256', variant: 'iso', pub: key.pub, msg: msg.toString('hex'), sig: full.sig }).valid);
  assert.equal(E.sdsaVerify({ curve: name, hash: 'sha256', variant: 'iso-opt', pub: key.pub, msg: msg.toString('hex'), sig: full.sig }).valid, false);
  assert.ok(E.sdsaVerify({ curve: name, hash: 'sha256', variant: 'iso-opt', pub: key.pub, msg: msg.toString('hex'), sig: opt.sig }).valid);
});

// Generated once with OpenSSL 3.0.13 (genpkey -algorithm SM2; pkeyutl -sign -rawin -digest sm3
// -pkeyopt distid:1234567812345678; pkeyutl -encrypt), message "message digest".
const OSSL_SM2_KEY = '30770201010420ec8b54e4751e8f7d6e6b032f0a4ecae0ff77439c8deabd636914462634fc247ba00a06082a811ccf5501822da14403420004eedb1de1147507e591f3dff0336a6022d663d67f4c242c3a12fc429559049551d38222f3ec1da16458f2e459df4dab002c34c65ddebb54aa7a1eeefc8a3ed832';
const OSSL_SM2_SIG = '3045022012cb93276e2d27c229cdf13d5f00d03682545a26c1953e29d5d18e9d8dd71438022100a6ecdf4338d503014e12dab3c9bcfd8149839dcf607dc8248777d6bbefafea3a';
const OSSL_SM2_SIG_EMPTY_ID = '3046022100de78ed0f58970fbf139b62b681bc9b7042221ff2a6b10a73174845b8ff4c1d41022100c91c0290a3ccec68baef5d0454d8475c2e3a3e5da524f140e498fc725e82de43';
const OSSL_SM2_CT = '30770220524640d9a0bfecc8de42ae94b14fd607ac7c570045b57944220421c66c5df754022100f3940e2bc59129675bc07b83ce771c083ba004f3e7eb52119fc3a3f76409619c042084dd4687a64825b21904d198969a9b8a1cdded7b986790d99eaca37ea85bdd6c040e9639cd56bd8721f28247416d3179';

test('SM2 signature: OpenSSL-generated vectors, ZA with user ID, raw and DER', () => {
  const key = ok(E.parseKey(OSSL_SM2_KEY));
  assert.equal(key.curve, 'SM2');
  const m = asciiHex('message digest');
  assert.ok(ok(E.sm2Verify({ pub: key.pub, msg: m, sig: OSSL_SM2_SIG })).valid);
  const vf = ok(E.sm2Verify({ pub: key.pub, msg: m, sig: OSSL_SM2_SIG }));
  assert.equal(vf.format, 'der');
  assert.equal(vf.der, OSSL_SM2_SIG.toUpperCase(), 'DER of the verified (r, s) is the OpenSSL signature');
  assert.equal(vf.raw, vf.r + vf.s);
  assert.ok(ok(E.sm2Verify({ pub: key.pub, msg: m, sig: vf.raw })).valid);
  assert.equal(E.sm2Verify({ pub: key.pub, msg: m, sig: OSSL_SM2_SIG_EMPTY_ID }).valid, false);
  assert.ok(E.sm2Verify({ pub: key.pub, msg: m, sig: OSSL_SM2_SIG_EMPTY_ID, id: '' }).valid);
  // ZA = SM3(ENTL || ID || a || b || Gx || Gy || Px || Py), computed independently with node's SM3
  const C = E.raw.getCurve('SM2');
  const b32 = (v) => Buffer.from(v.toString(16).padStart(64, '0'), 'hex');
  const za = crypto.createHash('sm3').update(Buffer.concat([Buffer.from([0, 128]), Buffer.from('1234567812345678'),
    b32(C.a), b32(C.b), b32(C.G.x), b32(C.G.y), Buffer.from(key.pub.slice(2), 'hex')])).digest('hex').toUpperCase();
  assert.equal(ok(E.sm2Za({ pub: key.pub })).za, za);
  // sign / verify round trips (raw and DER, custom ID, prehashed e)
  const s = ok(E.sm2Sign({ priv: key.priv, msg: m, id: 'ALICE123@YAHOO.COM' }));
  assert.ok(E.sm2Verify({ pub: key.pubCompressed, msg: m, sig: s.raw, id: 'ALICE123@YAHOO.COM' }).valid);
  assert.ok(E.sm2Verify({ pub: key.pub, msg: m, sig: s.der, id: 'ALICE123@YAHOO.COM' }).valid);
  assert.equal(E.sm2Verify({ pub: key.pub, msg: m, sig: s.der }).valid, false);
  assert.ok(E.sm2Verify({ pub: key.pub, msg: s.e, prehashed: true, sig: s.der }).valid);
  // reference computation of r, s for a fixed k
  const k = 0x1234567890ABCDEFn, d = BigInt('0x' + key.priv);
  const fx = ok(E.sm2Sign({ priv: key.priv, msg: m, k: k.toString(16) }));
  const e = BigInt('0x' + crypto.createHash('sm3').update(Buffer.concat([Buffer.from(za, 'hex'), Buffer.from('message digest')])).digest('hex'));
  const ec = crypto.createECDH('SM2'); ec.setPrivateKey(b32(k));
  const x1 = BigInt('0x' + ec.getPublicKey('hex').slice(2, 66));
  const r = (e + x1) % C.n;
  const sInv = E.raw.modInv(1n + d, C.n);
  const sv = ((sInv * ((k - r * d) % C.n)) % C.n + C.n) % C.n;
  assert.equal(fx.r, r.toString(16).toUpperCase().padStart(64, '0'));
  assert.equal(fx.s, sv.toString(16).toUpperCase().padStart(64, '0'));
});

test('SM2 encryption: OpenSSL ciphertext, C1C3C2 / C1C2C3, compressed C1', () => {
  const key = ok(E.parseKey(OSSL_SM2_KEY));
  const dec = ok(E.sm2Decrypt({ priv: key.priv, data: OSSL_SM2_CT }));
  assert.equal(dec.order, 'der');
  assert.equal(Buffer.from(dec.hex, 'hex').toString(), 'message digest');
  const m = asciiHex('The quick brown fox jumps over the lazy dog, twice: the quick brown fox jumps over the lazy dog.');
  for (const order of ['c1c3c2', 'c1c2c3', 'der']) {
    for (const compressed of [false, true]) {
      const ct = ok(E.sm2Encrypt({ pub: key.pub, msg: m, order, compressed }));
      const pt = ok(E.sm2Decrypt({ priv: key.priv, data: ct.hex, order }));
      assert.equal(pt.hex, m.toUpperCase());
      if (order !== 'der') assert.equal(ct.hex.length / 2, (compressed ? 33 : 65) + 32 + m.length / 2);
    }
  }
  // C1C3C2 and C1C2C3 hold the same parts for the same nonce
  const a = ok(E.sm2Encrypt({ pub: key.pub, msg: m, k: '0123456789', order: 'c1c3c2' }));
  const b = ok(E.sm2Encrypt({ pub: key.pub, msg: m, k: '0123456789', order: 'c1c2c3' }));
  assert.equal(a.hex, a.c1 + a.c3 + a.c2);
  assert.equal(b.hex, b.c1 + b.c2 + b.c3);
  assert.equal(a.c2, b.c2);
  // KDF reference with node's SM3
  const z = Buffer.from('00112233', 'hex');
  const ref = Buffer.concat([1, 2].map((ct) => crypto.createHash('sm3').update(Buffer.concat([z, Buffer.from([0, 0, 0, ct])])).digest())).subarray(0, 40);
  assert.equal(hex(E.raw.sm2Kdf(new Uint8Array(z), 40)), hex(ref));
  // wrong order / key is detected by C3
  assert.match(E.sm2Decrypt({ priv: key.priv, data: a.hex, order: 'c1c2c3' }).error, /C3 check failed/);
  assert.match(E.sm2Decrypt({ priv: '01', data: a.hex }).error, /C3 check failed/);
});

test('bad input gives { error } instead of throwing', () => {
  assert.match(E.generate('P-999').error, /Unknown curve/);
  assert.match(E.sign({ curve: 'P-256', priv: 'zz', msg: '' }).error, /not hex/);
  assert.match(E.verify({ curve: 'P-256', pub: '04', msg: '', sig: '00' }).error, /Point/);
  assert.match(E.sign({ curve: 'P-256', priv: '01', msg: '00', hash: 'nohash' }).error, /./);
});
