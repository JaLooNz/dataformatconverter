'use strict';
// Test helper: made-up EMV certificate chains (CA -> issuer -> ICC) and a matching made-up trace.
// Keys are generated here (Node crypto for RSA, EccCrypto for ECC); nothing comes from a real card or scheme.
const crypto = require('crypto');
const Rsa = require('../public/lib/rsa.js');
const Ecc = require('../public/lib/ecc.js');
const Hash = require('../public/lib/hashes.js');

const hex = (b) => Buffer.from(b).toString('hex').toUpperCase();
const bytes = (h) => new Uint8Array(Buffer.from(h.replace(/\s/g, ''), 'hex'));
const cat = (...p) => { const o = new Uint8Array(p.reduce((n, x) => n + x.length, 0)); let k = 0; for (const x of p) { o.set(x, k); k += x.length; } return o; };
const sha1 = (b) => Hash.digest('sha1', b);
const b64u = (s) => new Uint8Array(Buffer.from(s, 'base64url'));
function tlv(tag, value) {
  const v = typeof value === 'string' ? bytes(value) : value;
  const n = v.length;
  const l = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff];
  return cat(bytes(tag), Uint8Array.from(l), v);
}

const keyCache = {};
function rsaKey(bits, e, name) {
  const id = name + bits + ':' + e;
  if (keyCache[id]) return keyCache[id];
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: bits, publicExponent: e });
  const j = privateKey.export({ format: 'jwk' });
  const k = { n: b64u(j.n), e: b64u(j.e), d: b64u(j.d) };
  keyCache[id] = k;
  return k;
}
function rsaSign(key, x) {
  const R = Rsa.raw;
  return R.i2osp(R.modPow(R.os2ip(x), R.os2ip(key.d), R.os2ip(key.n)), key.n.length);
}
const bb = (n) => new Uint8Array(Math.max(0, n)).fill(0xbb);

// Issuer (format 02) or ICC (format 04) certificate signed by `signer` for public key `pk`.
function rsaCert(kind, signer, pk, ident, mmyy, extraHashData) {
  const N = signer.n.length;
  const fixed = kind === 'issuer' ? 36 : 42;
  const room = N - fixed;
  const lead = pk.n.length <= room ? cat(pk.n, bb(room - pk.n.length)) : pk.n.subarray(0, room);
  const rem = pk.n.length > room ? pk.n.subarray(room) : new Uint8Array(0);
  const data = cat(Uint8Array.of(kind === 'issuer' ? 0x02 : 0x04), ident, bytes(mmyy), bytes('000123'), Uint8Array.of(1, 1, pk.n.length, pk.e.length), lead);
  const h = sha1(cat(data, rem, pk.e, extraHashData || new Uint8Array(0)));
  const x = cat(Uint8Array.of(0x6a), data, h, Uint8Array.of(0xbc));
  return { cert: rsaSign(signer, x), remainder: rem, x };
}
function ssad(issuer, dac, staticData) {
  const N = issuer.n.length;
  const data = cat(Uint8Array.of(3, 1), bytes(dac), bb(N - 26));
  return rsaSign(issuer, cat(Uint8Array.of(0x6a), data, sha1(cat(data, staticData)), Uint8Array.of(0xbc)));
}
function sdad(icc, dd, termData) {
  const N = icc.n.length;
  const data = cat(Uint8Array.of(5, 1, dd.length), dd, bb(N - dd.length - 25));
  return rsaSign(icc, cat(Uint8Array.of(0x6a), data, sha1(cat(data, termData)), Uint8Array.of(0xbc)));
}

const PAN = '4761739001010010'; // test PAN pattern, not a real card
const PAN_CN = bytes(PAN + 'FFFF');
const CDOL1 = '9F02069F03069F1A0295055F2A029A039C019F3704';
const PDOL = '9F37049F02065F2A02';
const RID = 'A000000999'; // made-up RID
const AID = RID + '1010';

// Builds an RSA chain and a trace: SELECT, GPO, READ RECORD x3, INTERNAL AUTHENTICATE (DDA), GENERATE AC (CDA).
// opts: { issuerExpiry (MMYY), iccExpiry, tamperStatic (bool) }
function rsaTrace(opts) {
  const o = Object.assign({ issuerExpiry: '1230', iccExpiry: '1229', caIndex: '92' }, opts);
  const ca = rsaKey(1152, 3, 'ca');      // 144 bytes
  const issuer = rsaKey(1152, 3, 'iss'); // 144 bytes: 36 bytes remainder
  const icc = rsaKey(1024, 65537, 'icc');  // 128 bytes: 26 bytes remainder
  const aip = '3D00'; // made-up AIP with SDA, DDA, CDA bits
  // Record 1 (SFI 1, ODA): card data + DOLs; record 2 (SFI 1): issuer cert; record 3 (SFI 2): ICC cert, SSAD.
  const rec1Body = cat(tlv('5A', bytes(PAN)), tlv('5F24', '301231'), tlv('8C', CDOL1), tlv('8D', '8A029F3704'), tlv('9F49', '9F3704'),
    tlv('8F', o.caIndex), tlv('9F4A', '82'), o.fdda ? tlv('9F69', '01A1B2C3D40080') : new Uint8Array(0));
  const rec1 = tlv('70', rec1Body);
  const staticData = cat(rec1Body, bytes(aip));
  const ic = rsaCert('issuer', ca, issuer, bytes('476173FF'), o.issuerExpiry);
  const rec2 = tlv('70', cat(tlv('90', ic.cert), tlv('92', ic.remainder), tlv('9F32', issuer.e)));
  const cc = rsaCert('icc', issuer, icc, PAN_CN, o.iccExpiry, o.tamperStatic ? cat(staticData, Uint8Array.of(0)) : staticData);
  const sad = ssad(issuer, 'DAC1', staticData);
  const rec3 = tlv('70', cat(tlv('9F46', cc.cert), tlv('9F48', cc.remainder), tlv('9F47', icc.e), tlv('93', sad)));
  const pdolData = bytes('55667788' + '000000001000' + '0978'); // PDOL 9F37 04, 9F02 06, 5F2A 02
  // DDA
  const ddol = bytes('11223344');
  const ddaSig = sdad(icc, bytes('04A1B2C3D4'), ddol);
  // GPO and CDA
  const cdolData = bytes('000000001000' + '000000000000' + '0250' + '0000000000' + '0978' + '261226' + '00' + '99887766');
  const atc = tlv('9F36', '0012');
  const cid = tlv('9F27', '80');
  const iad = tlv('9F10', '0110A00003220000000000000000000000FF');
  const ac = bytes('1122334455667788');
  const respNoSig = cat(cid, atc, iad);
  const tdhc = sha1(cat(pdolData, cdolData, respNoSig));
  const dd = cat(Uint8Array.of(4), bytes('0A0B0C0D'), bytes('80'), ac, tdhc);
  const cdaSig = sdad(icc, dd, bytes('99887766'));
  const genAcResp = tlv('77', cat(cid, atc, tlv('9F4B', cdaSig), iad));
  const fci = tlv('6F', cat(tlv('84', AID), tlv('A5', cat(tlv('50', Buffer.from('TEST CARD')), tlv('9F38', PDOL)))));
  // fDDA (Kernel 3 style): a dynamic signature in the GPO response over UN, amount, currency and 9F69
  const fddaSig = o.fdda ? sdad(icc, bytes('04CAFEBABE'), cat(pdolData.subarray(0, 4), pdolData.subarray(4, 10), pdolData.subarray(10, 12), bytes('01A1B2C3D40080'))) : null;
  const gpoResp = tlv('77', cat(tlv('82', aip), tlv('94', '08010201' + '10010100'), fddaSig ? tlv('9F4B', fddaSig) : new Uint8Array(0)));
  const lines = [
    '> 00A4040007' + AID + '00', '< ' + hex(fci) + '9000',
    '> 80A80000' + hex(Uint8Array.of(pdolData.length + 2)) + '83' + hex(Uint8Array.of(pdolData.length)) + hex(pdolData) + '00', '< ' + hex(gpoResp) + '9000',
    '> 00B2010C00', '< ' + hex(rec1) + '9000',
    '> 00B2020C00', '< ' + hex(rec2) + '9000',
    '> 00B2011400', '< ' + hex(rec3) + '9000',
    '> 0088000004' + hex(ddol) + '00', '< ' + hex(tlv('80', ddaSig)) + '9000',
    '> 80AE9000' + hex(Uint8Array.of(cdolData.length)) + hex(cdolData) + '00', '< ' + hex(genAcResp) + '9000',
  ];
  const capk = { rid: RID, index: o.caIndex, type: 'rsa', modulus: hex(ca.n), exponent: hex(ca.e), label: 'Test CA (made up)' };
  return { trace: lines.join('\n'), capk, keys: { ca, issuer, icc }, records: { rec1, rec2, rec3 }, staticData, gpoResp, genAcResp, fci };
}

// ECC (XDA) chain and trace: SELECT, GPO, READ RECORD x2, GENERATE AC with an XDA signature.
function eccTrace(opts) {
  const o = Object.assign({ suite: '10', issuerExpiry: '20301231', iccExpiry: '20291231' }, opts);
  const s = Ecc.emvSuites().find((x) => x.indicator === o.suite);
  const curve = s.curve;
  const field = curve === 'P-521' ? 66 : 32;
  const ca = Ecc.generate(curve, { emv: true });
  const iss = Ecc.generate(curve, { emv: true });
  const icc = Ecc.generate(curve, { emv: true });
  const sign = (k, msg) => {
    if (s.curve === 'SM2') return bytes(Ecc.sm2Sign({ priv: k.priv, msg: hex(msg) }).raw);
    return bytes(Ecc.sdsaSign({ suite: o.suite, priv: k.priv, msg: hex(msg) }).sig);
  };
  const aip = '0080';
  const rec1Body = cat(tlv('5A', bytes(PAN)), tlv('5F24', '301231'), tlv('8C', CDOL1), tlv('8F', '21'));
  const rec1 = tlv('70', rec1Body);
  const pdolTlv = tlv('9F38', PDOL);
  const iccd = cat(rec1Body, tlv('82', aip), tlv('9F06', AID), pdolTlv);
  const issData = cat(bytes('1200'), bytes('476173FFFF'), bytes(o.suite), bytes(o.issuerExpiry), bytes('000777'), bytes(RID), bytes('21'), bytes(iss.pubX));
  const issCert = cat(issData, sign(ca, issData));
  const hashAlg = field === 66 ? '02' : '02';
  const iccData = cat(bytes('1400'), bytes(o.suite), bytes(o.iccExpiry), bytes('2359'), bytes('000000000777'), bytes('00'), bytes(hashAlg),
    Hash.digest('sha256', o.tamperIccd ? cat(iccd, Uint8Array.of(1)) : iccd), bytes(icc.pubX));
  const iccCert = cat(iccData, sign(iss, iccData));
  const rec2 = tlv('70', cat(tlv('90', issCert), tlv('9F46', iccCert)));
  const pdolData = bytes('55667788' + '000000001000' + '0978');
  const cdolData = bytes('000000001000' + '000000000000' + '0250' + '0000000000' + '0978' + '261226' + '00' + '99887766');
  const resp = cat(tlv('9F27', '80'), tlv('9F36', '0001'), tlv('9F26', '1122334455667788'));
  const xda = cat(Uint8Array.of(0x15), sign(icc, cat(Uint8Array.of(0x15), pdolData, cdolData, resp)));
  const genAcResp = tlv('77', cat(resp, tlv('9F4B', xda)));
  const fci = tlv('6F', cat(tlv('84', AID), tlv('A5', pdolTlv)));
  const gpoResp = tlv('77', cat(tlv('82', aip), tlv('94', '08010101' + '08020200')));
  const lines = [
    '> 00A4040007' + AID + '00', '< ' + hex(fci) + '9000',
    '> 80A80000' + hex(Uint8Array.of(pdolData.length + 2)) + '83' + hex(Uint8Array.of(pdolData.length)) + hex(pdolData) + '00', '< ' + hex(gpoResp) + '9000',
    '> 00B2010C00', '< ' + hex(rec1) + '9000',
    '> 00B2020C00', '< ' + hex(rec2) + '9000',
    '> 80AE8000' + hex(Uint8Array.of(cdolData.length)) + hex(cdolData) + '00', '< ' + hex(genAcResp) + '9000',
  ];
  const capk = { rid: RID, index: '21', type: 'ecc', suite: o.suite, pub: ca.pub, label: 'Test ECC CA (made up)' };
  return { trace: lines.join('\n'), capk, rec2 };
}

module.exports = { rsaTrace, eccTrace, rsaKey, hex, bytes, tlv, cat, sha1, RID, AID, PAN };
