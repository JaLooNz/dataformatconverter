'use strict';
// Tests for public/lib/dec-asn1.js (ASN.1 BER/DER parser + X.509 / PKCS describer).
// The vectors below were generated with OpenSSL 3.0 for these tests only (throwaway keys):
//   openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/C=US/O=Example Org/CN=example.com" \
//     -addext "subjectAltName=DNS:example.com,DNS:www.example.com,IP:192.0.2.1" \
//     -addext "keyUsage=critical,digitalSignature,keyEncipherment" -addext "extendedKeyUsage=serverAuth,clientAuth"
//   openssl ecparam -name prime256v1 -genkey | openssl pkcs8 -topk8 -nocrypt          (EC_PKCS8)
//   openssl req -x509 -new -key ec.p8 -days 825 -subj "/CN=EC Test CA/O=Example" \
//     -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign"
//   openssl req -new -key ec.p8 -subj "/CN=csr.example.org/O=Example" -addext "subjectAltName=DNS:csr.example.org"
//   openssl ca -gencrl (signed by EC_CERT), openssl genpkey -algorithm ed25519, openssl rsa -traditional,
//   openssl pkey -pubout, and the BER blob: openssl cms -data_create -stream -outform DER <<< "hello BER"
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const A = require('../public/lib/dec-asn1.js');

const b64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));
const fromHex = (h) => new Uint8Array(Buffer.from(h.replace(/\s+/g, ''), 'hex'));
const RSA_CERT = b64(
  'MIIDszCCApugAwIBAgIUeBI7hgra0UvtXsSW/eu8MWqS17owDQYJKoZIhvcNAQELBQAwOTELMAkG' +
  'A1UEBhMCVVMxFDASBgNVBAoMC0V4YW1wbGUgT3JnMRQwEgYDVQQDDAtleGFtcGxlLmNvbTAeFw0y' +
  'NjEyMjUxMDUxMjRaFw0zNjEyMjIxMDUxMjRaMDkxCzAJBgNVBAYTAlVTMRQwEgYDVQQKDAtFeGFt' +
  'cGxlIE9yZzEUMBIGA1UEAwwLZXhhbXBsZS5jb20wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK' +
  'AoIBAQDCakYmHNJcqwHfd4BDG3Q40cPuRkUygizApLjodW7u97X5ofAFloh9B+FP/itIpu+semh/' +
  'OoM8i/EDrsEkW0uiam2SvKPDMPuWZrpY2hrHTJOAw3ubEyN3cMCFDYjINheYeFkMdOKQ5bHPEmnM' +
  '4FLMKdQ2E8F6R+IOkdIz9tJi2HcGcy2jdBBshEI95s6ZsH7yMjgaOdm/FV8BmysLF0XkcM6zHAKA' +
  'hAV5Q1o7YjtIGMDuw/4IArQqZs/GJyp2YY709B5HFsrZgsh1+L8KPjCoo+E8ysqRy/zXPGeU/0ke' +
  'Jubi84kLJ8Rf3hDr0fUtb/bhHqcL2aaMX/A5pj9rIzpXAgMBAAGjgbIwga8wHQYDVR0OBBYEFLlP' +
  'iAA6BNESX9XOs7Iu6Uvqa6WkMB8GA1UdIwQYMBaAFLlPiAA6BNESX9XOs7Iu6Uvqa6WkMA8GA1Ud' +
  'EwEB/wQFMAMBAf8wLQYDVR0RBCYwJIILZXhhbXBsZS5jb22CD3d3dy5leGFtcGxlLmNvbYcEwAAC' +
  'ATAOBgNVHQ8BAf8EBAMCBaAwHQYDVR0lBBYwFAYIKwYBBQUHAwEGCCsGAQUFBwMCMA0GCSqGSIb3' +
  'DQEBCwUAA4IBAQAAliu9oFGEOnXnUpbn9fbtgpsompUWNAu27dkDc5yDZUwJkfhQqt/WVUdhy/x8' +
  '4fzK03ZObRtQva+85C1mIEreFGjdMzCX6HOr7Qq8Q06mSibEhcapJsfkWhfOk6JOk0EmLTaIWeBo' +
  '2bL/P9OWVEC+2mBACwl08oNNMUsH5vHhvHwdc+8L1FA+XD4eS+kR4ZGrHtuh/2z6HsW88xfeT43K' +
  'KVCICseLwEyW5cLYslvz5eYrI+pgSEKzn3gojDa/gRRHxzmgaqu3GqR65dzH9Gs9psLWi+LHEFF+' +
  'a+2C2y0nKw1MuUIS0FbrZQB8vIKtuuO28XkTK0x2Mn7pvJskIzk3'
);
const EC_CERT = b64(
  'MIIBtjCCAVygAwIBAgIUYsq2Fvs/oqGtw6cKwlIPnQswJ20wCgYIKoZIzj0EAwIwJzETMBEGA1UE' +
  'AwwKRUMgVGVzdCBDQTEQMA4GA1UECgwHRXhhbXBsZTAeFw0yNjEyMjUxMDUxMjRaFw0yOTAzMjkx' +
  'MDUxMjRaMCcxEzARBgNVBAMMCkVDIFRlc3QgQ0ExEDAOBgNVBAoMB0V4YW1wbGUwWTATBgcqhkjO' +
  'PQIBBggqhkjOPQMBBwNCAARlsbRblcl57gMz/3p/YygIv27zvozN0jQn8MLVfW024VTSuE/H5ZFB' +
  'v7xxCP0/SKXkqX2f43TDyxtP0jAAdWhto2YwZDAdBgNVHQ4EFgQUEcgMlO6Yu4bW3vTIY6AA2q1z' +
  'DwMwHwYDVR0jBBgwFoAUEcgMlO6Yu4bW3vTIY6AA2q1zDwMwEgYDVR0TAQH/BAgwBgEB/wIBADAO' +
  'BgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSAAwRQIgAZliYKQy1AJ2+7pw51kJR9ZmnWd99Drg' +
  'gyGj6LSKzA0CIQD6IvWvIagoxUrbEucmJz+F37N15fXEPbKRvEijKryHRg=='
);
const EC_CSR = b64(
  'MIIBFDCBuwIBADAsMRgwFgYDVQQDDA9jc3IuZXhhbXBsZS5vcmcxEDAOBgNVBAoMB0V4YW1wbGUw' +
  'WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARlsbRblcl57gMz/3p/YygIv27zvozN0jQn8MLVfW02' +
  '4VTSuE/H5ZFBv7xxCP0/SKXkqX2f43TDyxtP0jAAdWhtoC0wKwYJKoZIhvcNAQkOMR4wHDAaBgNV' +
  'HREEEzARgg9jc3IuZXhhbXBsZS5vcmcwCgYIKoZIzj0EAwIDSAAwRQIhAPwMrdd8oM2KsfhmQ/6/' +
  'G24oeBZOGbIzqlzWJHsMrXBgAiBNZ2/b2Fyb8O7GRtunE3UD+Jh4VxqSSOPC0536VpW7og=='
);
const EC_PKCS8 = b64(
  'MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgzPJZMS8ARlMUtEhDEAtJH+mNNUHx' +
  'OWwWm3SoaEPdSDihRANCAARlsbRblcl57gMz/3p/YygIv27zvozN0jQn8MLVfW024VTSuE/H5ZFB' +
  'v7xxCP0/SKXkqX2f43TDyxtP0jAAdWht'
);
const EC_CRL = b64(
  'MIG/MGYCAQEwCgYIKoZIzj0EAwIwJzETMBEGA1UEAwwKRUMgVGVzdCBDQTEQMA4GA1UECgwHRXhh' +
  'bXBsZRcNMjYxMjI1MTA1MTM1WhcNMjcwMTI0MTA1MTM1WqAOMAwwCgYDVR0UBAMCAQEwCgYIKoZI' +
  'zj0EAwIDSQAwRgIhAMbIa/Dd2wWP7BkrZxtTRgqpj4N3Zf1PeU/HiSFLWd1uAiEApxdyXrrnf3h1' +
  'F0Y4ZGYFH6JllyORhR10WDBa6acGU6w='
);
const ED25519_PKCS8 = b64(
  'MC4CAQAwBQYDK2VwBCIEIIg3+cJLl9/ZWZkCabVokq8puDqWtdiOxkcYXqeKFKUx'
);
const RSA_PKCS1 = b64(
  'MIIEowIBAAKCAQEAwmpGJhzSXKsB33eAQxt0ONHD7kZFMoIswKS46HVu7ve1+aHwBZaIfQfhT/4r' +
  'SKbvrHpofzqDPIvxA67BJFtLomptkryjwzD7lma6WNoax0yTgMN7mxMjd3DAhQ2IyDYXmHhZDHTi' +
  'kOWxzxJpzOBSzCnUNhPBekfiDpHSM/bSYth3BnMto3QQbIRCPebOmbB+8jI4GjnZvxVfAZsrCxdF' +
  '5HDOsxwCgIQFeUNaO2I7SBjA7sP+CAK0KmbPxicqdmGO9PQeRxbK2YLIdfi/Cj4wqKPhPMrKkcv8' +
  '1zxnlP9JHibm4vOJCyfEX94Q69H1LW/24R6nC9mmjF/wOaY/ayM6VwIDAQABAoIBAFwAuu2yWgKs' +
  'kphUDwiy5080RYpvCrQaUl9gFHk9iZ/g7ecSsWmTkUfKAOBAIe+hwG5ZBzaeVBjFCOt7Ob+gzKwx' +
  'vWThjIYEmirUtn7xyBZksLEQ0V/TsMcHPrQ4cXB92LC40ztH3ShA6uJZjmP8DHK9oMVul/LsLZhD' +
  'fbxFo85OWtfpHC3iFGoRPCFq/9WgqBRCMFNt0Zngis5OhvUJRSQazS++FmbOsv4po2tuLh0OtMqY' +
  'DXvV/Nd6+B1fG+Sk0Z+qWcpTuClagsO+k1FkAJbXqW+wFnGfGCdzcR9LhcmgGO43C59Hu/rPBQ7f' +
  'Fml1aTNC7p/SKDZTb64rEQ8n9QECgYEA5avZlT/NGJhwI3jriDIr+YFmgon4m3q4xWvYDpUJSbqP' +
  'dppxbukc/8TrxWm8cU8VJvgRQMJbqeEQ8QDMyZemhT9SdzQBsxlL+UMm8r4RAGC7ja481Lf1IPGw' +
  '4v5tCbKSjxrnnIc6yruE9uZ8ZfDHUWQOfU+lKy2U6gJ03u2fBZcCgYEA2LPDgpK3YBAfoAboaWoB' +
  'pJW9bKXY1Xj1CQ+iesdf3deib3fYRXcJTd+OfhxWDkq5qQq3XHMa8SXtBuaTLJ9D8TCrujgQ3M5X' +
  'CIfxlcDQ30yC6Uu/c8gQMgjPlBVvY5TNdVRSK21dF3f7IqfgnjSvwZjlSntvXjp+TvTBfM0DiUEC' +
  'gYEAwbK1xtIQP3YQ3VnWCv+FZuBjfCSwrzBJNPdHOMUpGC1nYTfQAyJHes6xqcULUOTJihwdMOi6' +
  'NgPDLf7mt/5WSnqlKjOKW2oyUP75kjAKVq8+frc8Ror/CdHMxSSfAVbBlD+0pqbGRsTv1ut8bt0q' +
  'vNIOBlFtk4TV2qZHutvdCfECgYAyvTyM6S94la3h+VwXupNx5wG4W8i+ixjMq1V+7AndVq0Y7nW8' +
  'JhgOnMavbpETvZllJDY0tlrblea+0+Qn8Y6l/aBn9NK18LZeL/538vK1JiQM3giQ4oowPPHlmXNA' +
  'XMoSq9CljHDcmuI5hhdI08tHSDZ/zxEPfiCu+g4H27T1QQKBgAahca/s6D8NnfBBsHS8XHi9mLHV' +
  '5NVzk5XVZ3dMMpzpO9nmFqFr/6sJpAY/gxKFKO3rocZF+h9Ud5mGsqsTQqxbUYrv/BVcwwspeOOF' +
  'Wuf9p7ttNElr2CZjMYG2sCCaJEFnY2LFyl6jXLzXOuxNyvypN5xRU4azUxRcU555PThq'
);
const EC_SPKI = b64(
  'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEZbG0W5XJee4DM/96f2MoCL9u876MzdI0J/DC1X1t' +
  'NuFU0rhPx+WRQb+8cQj9P0il5Kl9n+N0w8sbT9IwAHVobQ=='
);
const BER_INDEFINITE = fromHex('308006092a864886f70d010701a0802480040968656c6c6f20424552000000000000');

// ---- helpers
const NOW = new Date('2028-06-01T00:00:00Z'); // inside every vector's validity period
function lenBytes(n) {
  if (n < 0x80) return [n];
  const out = [];
  for (let v = n; v > 0; v = Math.floor(v / 256)) out.unshift(v & 0xff);
  return [0x80 | out.length, ...out];
}
function tlv(tag, ...parts) {
  const content = [].concat(...parts.map((p) => Array.from(p)));
  return new Uint8Array([...(Array.isArray(tag) ? tag : [tag]), ...lenBytes(content.length), ...content]);
}
function walk(fields, fn, parent) {
  for (const f of fields) {
    fn(f, parent);
    if (f.children) walk(f.children, fn, f);
  }
}
function find(fields, pred) {
  let hit = null;
  walk(fields, (f) => { if (!hit && pred(f)) hit = f; });
  return hit;
}
const byName = (fields, prefix) => find(fields, (f) => f.name === prefix || f.name.startsWith(prefix + ' ('));
// Every field has an absolute position inside the buffer and inside its parent.
function checkPositions(fields, total) {
  let n = 0;
  walk(fields, (f, p) => {
    n++;
    assert.ok(Number.isInteger(f.offset) && Number.isInteger(f.length), 'position on ' + f.name);
    assert.ok(f.offset >= 0 && f.offset + f.length <= total, 'inside buffer: ' + f.name);
    if (p) assert.ok(f.offset >= p.offset && f.offset + f.length <= p.offset + p.length, f.name + ' inside ' + p.name);
  });
  return n;
}

// ---- certificates
test('RSA certificate: structure, names, extensions, positions', () => {
  const r = A.describe(RSA_CERT, { now: NOW });
  assert.strictEqual(r.kind, 'certificate');
  assert.strictEqual(r.version, 3);
  assert.deepStrictEqual(r.key, { type: 'RSA', bits: 2048, text: 'RSA 2048' });
  assert.strictEqual(r.subject, 'CN=example.com, O=Example Org, C=US');
  assert.strictEqual(r.issuer, r.subject);
  assert.ok(r.selfIssued);
  assert.strictEqual(r.serial, '78:12:3B:86:0A:DA:D1:4B:ED:5E:C4:96:FD:EB:BC:31:6A:92:D7:BA');
  assert.strictEqual(r.notBefore.toISOString(), '2026-12-25T10:51:24.000Z');
  assert.strictEqual(r.notAfter.toISOString(), '2036-12-22T10:51:24.000Z');
  assert.match(r.summary, /^X\.509 v3 certificate, RSA 2048, CN=example\.com, .*expires 2036-12-22/);
  assert.deepStrictEqual(r.subjectAltNames, ['DNS:example.com', 'DNS:www.example.com', 'IP:192.0.2.1']);
  assert.deepStrictEqual(r.keyUsage, ['digitalSignature', 'keyEncipherment']);
  assert.deepStrictEqual(r.extKeyUsage, ['serverAuth', 'clientAuth']);
  assert.strictEqual(r.subjectKeyId, r.authorityKeyId);
  assert.strictEqual(r.signatureAlgorithm, 'sha256WithRSAEncryption');
  assert.strictEqual(r.stats.errors, 0);
  assert.strictEqual(r.stats.warnings, 0);
  assert.ok(checkPositions(r.fields, RSA_CERT.length) > 60);
  // labels
  const tbs = byName(r.fields, 'tbsCertificate');
  assert.strictEqual(tbs.offset, 4);
  const mod = byName(r.fields, 'modulus');
  assert.strictEqual(mod.value, '2048-bit modulus');
  assert.strictEqual(byName(r.fields, 'publicExponent').value, '65537 (0x010001)');
  assert.strictEqual(byName(r.fields, 'issuer').value, 'CN=example.com, O=Example Org, C=US');
  assert.match(byName(r.fields, 'validity').value, /2026-12-25 → 2036-12-22 \(valid/);
  const ku = byName(r.fields, 'KeyUsage');
  assert.ok(ku.bits.some((b) => b.set && b.text === 'digitalSignature'));
  assert.ok(ku.bits.every((b) => b.offset >= ku.offset && b.offset < ku.offset + ku.length));
  assert.match(byName(r.fields, 'keyUsage').value, /^critical, digitalSignature, keyEncipherment$/);
  // the field tree root covers the whole certificate
  assert.strictEqual(r.fields[0].offset, 0);
  assert.strictEqual(r.fields[0].length, RSA_CERT.length);
  // sanity of the embedded vector (fingerprint printed by openssl x509 -fingerprint -sha256)
  assert.strictEqual(crypto.createHash('sha256').update(RSA_CERT).digest('hex').toUpperCase().slice(0, 16), 'F220981A462EBF73');
});

test('validity is checked against "now"', () => {
  const late = A.describe(RSA_CERT, { now: new Date('2040-01-01T00:00:00Z') });
  assert.strictEqual(late.validity, 'expired');
  assert.match(late.summary, /expired 2036-12-22/);
  const na = byName(late.fields, 'notAfter');
  assert.strictEqual(na.severity, 'warn');
  assert.match(na.note, /Expired \d+ days ago/);
  assert.ok(late.issues.some((i) => i.severity === 'warn' && /Expired/.test(i.message)));
  const early = A.describe(RSA_CERT, { now: new Date('2020-01-01T00:00:00Z') });
  assert.strictEqual(early.validity, 'not yet valid');
  assert.strictEqual(byName(early.fields, 'notBefore').severity, 'warn');
  assert.match(early.summary, /not yet valid/);
});

test('EC P-256 CA certificate: basicConstraints, keyUsage, ECDSA signature', () => {
  const r = A.describe(EC_CERT, { now: NOW });
  assert.strictEqual(r.kind, 'certificate');
  assert.strictEqual(r.key.text, 'EC P-256');
  assert.strictEqual(r.key.bits, 256);
  assert.strictEqual(r.subjectCN, 'EC Test CA');
  assert.strictEqual(r.subject, 'O=Example, CN=EC Test CA');
  assert.ok(r.isCA);
  assert.deepStrictEqual(r.keyUsage, ['keyCertSign', 'cRLSign']);
  assert.strictEqual(byName(r.fields, 'BasicConstraints').value, 'CA:TRUE, pathlen:0');
  assert.match(byName(r.fields, 'subjectPublicKey').value, /EC point \(uncompressed, 65 bytes\)/);
  assert.ok(byName(r.fields, 'r') && byName(r.fields, 's'), 'ECDSA r and s');
  assert.strictEqual(r.signatureAlgorithm, 'ecdsa-with-SHA256');
  assert.match(r.summary, /EC P-256, CN=EC Test CA, CA, self-signed, expires 2029-03-29/);
  assert.strictEqual(r.stats.errors + r.stats.warnings, 0);
  checkPositions(r.fields, EC_CERT.length);
});

test('PKCS#10 CSR', () => {
  const r = A.describe(EC_CSR, { now: NOW });
  assert.strictEqual(r.kind, 'csr');
  assert.strictEqual(r.subjectCN, 'csr.example.org');
  assert.strictEqual(r.key.text, 'EC P-256');
  assert.deepStrictEqual(r.subjectAltNames, ['DNS:csr.example.org']);
  assert.ok(byName(r.fields, 'extensionRequest'));
  assert.match(r.summary, /^PKCS#10 CSR, EC P-256, CN=csr\.example\.org/);
  checkPositions(r.fields, EC_CSR.length);
});

test('CRL', () => {
  const r = A.describe(EC_CRL, { now: new Date('2027-01-01T00:00:00Z') });
  assert.strictEqual(r.kind, 'crl');
  assert.strictEqual(r.version, 2);
  assert.strictEqual(r.issuer, 'O=Example, CN=EC Test CA');
  assert.strictEqual(r.revoked, 0);
  assert.ok(byName(r.fields, 'thisUpdate') && byName(r.fields, 'nextUpdate'));
  const stale = A.describe(EC_CRL, { now: new Date('2031-01-01T00:00:00Z') });
  assert.strictEqual(byName(stale.fields, 'nextUpdate').severity, 'warn');
});

// ---- keys
test('PKCS#8 EC and Ed25519 private keys, PKCS#1 RSA, SPKI', () => {
  const ec = A.describe(EC_PKCS8);
  assert.strictEqual(ec.kind, 'pkcs8');
  assert.strictEqual(ec.key.text, 'EC P-256');
  const inner = byName(ec.fields, 'ECPrivateKey');
  assert.ok(inner, 'inner SEC1 key decoded from the OCTET STRING');
  assert.ok(byName(ec.fields, 'privateKeyAlgorithm'));
  checkPositions(ec.fields, EC_PKCS8.length);

  const ed = A.describe(ED25519_PKCS8);
  assert.strictEqual(ed.kind, 'pkcs8');
  assert.strictEqual(ed.key.type, 'Ed25519');
  assert.strictEqual(byName(ed.fields, 'CurvePrivateKey').value, '32 bytes');

  const rsa = A.describe(RSA_PKCS1);
  assert.strictEqual(rsa.kind, 'pkcs1-private');
  assert.strictEqual(rsa.key.bits, 2048);
  assert.ok(byName(rsa.fields, 'prime1') && byName(rsa.fields, 'coefficient'));

  const spki = A.describe(EC_SPKI);
  assert.strictEqual(spki.kind, 'spki');
  assert.strictEqual(spki.key.text, 'EC P-256');
  // the SPKI is byte-identical to the certificate request's subjectPKInfo
  const pk = byName(A.describe(EC_CSR).fields, 'subjectPKInfo');
  assert.deepStrictEqual(Array.from(EC_CSR.subarray(pk.offset, pk.offset + pk.length)), Array.from(EC_SPKI));
});

// ---- BER
test('BER indefinite lengths (CMS data, streamed)', () => {
  const r = A.describe(BER_INDEFINITE);
  assert.strictEqual(r.kind, 'pkcs7');
  assert.ok(r.stats.ber);
  assert.strictEqual(r.stats.errors, 0);
  assert.ok(r.issues.filter((i) => /Indefinite length/.test(i.message)).length === 3);
  assert.ok(r.issues.some((i) => /Constructed encoding of OCTET STRING/.test(i.message)));
  assert.match(r.summary, /BER/);
  const eocs = [];
  walk(r.fields, (f) => { if (f.name === 'End-of-contents') eocs.push(f.offset); });
  assert.deepStrictEqual(eocs, [28, 30, 32]);
  const txt = find(r.fields, (f) => f.value && f.value.startsWith('"hello BER"'));
  assert.strictEqual(txt.offset, 17);
  assert.strictEqual(r.fields[0].length, BER_INDEFINITE.length);
  checkPositions(r.fields, BER_INDEFINITE.length);
  assert.ok(A.looksLikeDer(BER_INDEFINITE));
});

// ---- primitive values and DER checks
test('primitive values', () => {
  const data = tlv(0x30,
    tlv(0x02, [0xff, 0x7f]), // -129
    tlv(0x02, [0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]), // 2^72 - 1
    tlv(0x01, [0xff]), tlv(0x05, []),
    tlv(0x06, [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]),
    tlv(0x06, [0x88, 0x37, 0x03]), // 2.999.3
    tlv(0x1e, [0x00, 0x48, 0x00, 0xe9]), // BMP "Hé"
    tlv(0x0c, Buffer.from('Grüße', 'utf8')),
    tlv(0x17, Buffer.from('491231235959Z')), tlv(0x18, Buffer.from('20240229120000.5Z')),
    tlv(0x03, [0x06, 0xa0, 0x40]), tlv(0x0a, [0x02]),
    tlv([0x9f, 0x64], Buffer.from('ctx100')), tlv(0x61, tlv(0x04, [1, 2])));
  const r = A.parse(data);
  const k = r.fields[0].children;
  assert.strictEqual(k[0].value, '-129 (0xFF7F)');
  assert.strictEqual(k[1].value, '4722366482869645213695');
  assert.strictEqual(k[2].value, 'TRUE');
  assert.strictEqual(k[3].name, 'NULL');
  assert.strictEqual(k[4].value, '1.2.840.113549.1.1.11 (sha256WithRSAEncryption)');
  assert.strictEqual(k[5].value, '2.999.3');
  assert.strictEqual(k[6].value, 'Hé');
  assert.strictEqual(k[7].value, 'Grüße');
  assert.strictEqual(k[8].value, '2049-12-31T23:59:59Z');
  assert.strictEqual(k[9].value, '2024-02-29T12:00:00.5Z');
  assert.strictEqual(k[10].value, '10 bits (6 unused): 1010000001');
  assert.strictEqual(k[11].name, 'ENUMERATED');
  assert.strictEqual(k[12].name, '[100]');
  assert.strictEqual(k[12].tag, '9F64');
  assert.strictEqual(k[12].value, 'ctx100');
  assert.strictEqual(k[13].name, '[APPLICATION 1]');
  assert.strictEqual(r.stats.errors + r.stats.warnings, 0, JSON.stringify(r.issues));
  checkPositions(r.fields, data.length);
});

test('DER strictness warnings', () => {
  const warnOf = (bytes) => A.parse(bytes).issues.filter((i) => i.severity === 'warn').map((i) => i.message).join(' | ');
  assert.match(warnOf(fromHex('3081030201 05')), /long form/);
  assert.match(warnOf(fromHex('300402020001')), /not minimally encoded/);
  assert.match(warnOf(fromHex('3003010101')), /TRUE must be encoded as FF/);
  assert.match(warnOf(fromHex('31060201020201 01')), /not in ascending order/);
  assert.doesNotMatch(warnOf(fromHex('3106020101020102')), /ascending/);
  assert.match(warnOf(fromHex('30820003 020105')), /long form|leading zero/);
  assert.match(warnOf(fromHex('3080 020105 0000')), /Indefinite length/);
  assert.match(warnOf(fromHex('170b34393132333132333539 5a')), /seconds missing|time zone/);
  assert.match(warnOf(fromHex('1f0100')), /long form/);
});

test('errors are reported and decoding continues', () => {
  const r = A.parse(fromHex('3009 0101 00 0c02c328 0500 0201 05'));
  const k = r.fields[0].children;
  assert.match(k[1].note, /Invalid UTF-8/);
  assert.strictEqual(k[1].severity, 'error');
  assert.strictEqual(k[2].name, 'NULL');
  assert.strictEqual(r.fields[1].value, '5'); // second top-level element still decoded
  const bad = A.parse(fromHex('0500 ff'));
  assert.strictEqual(bad.fields[1].severity, 'error');
  assert.match(bad.fields[1].note, /Truncated/);
});

// ---- malformed input
test('truncated certificates never throw and report an error', () => {
  for (let i = 1; i < RSA_CERT.length; i++) {
    const r = A.describe(RSA_CERT.subarray(0, i));
    assert.ok(r.stats.errors > 0, 'prefix ' + i);
    assert.ok(Array.isArray(r.fields));
  }
});

test('length overflow', () => {
  const r = A.parse(fromHex('3084ffffffff 0201'));
  assert.strictEqual(r.fields[0].severity, 'error');
  assert.match(r.fields[0].note, /Length 4294967295 exceeds/);
  assert.strictEqual(r.fields[0].length, 8);
  const huge = A.parse(fromHex('3089 010101010101010101'));
  assert.match(huge.issues[0].message, /too large/);
  assert.strictEqual(A.parse(fromHex('30ff')).fields[0].severity, 'error');
  assert.strictEqual(A.parse(fromHex('0480')).fields[0].severity, 'error'); // indefinite primitive
});

test('10k-deep nesting is cut at the depth limit, quickly', () => {
  const n = 10000;
  const indef = new Uint8Array(n * 4);
  for (let i = 0; i < n; i++) { indef[i * 2] = 0x30; indef[i * 2 + 1] = 0x80; }
  const def = new Uint8Array(n * 6);
  for (let i = 0; i < n; i++) {
    const L = (n - i - 1) * 6;
    def.set([0x30, 0x84, L >>> 24, (L >> 16) & 255, (L >> 8) & 255, L & 255], i * 6);
  }
  // OCTET STRING / SEQUENCE alternating (encapsulation attempts at every level), 300 deep
  let octets = [0x05, 0x00];
  for (let i = 0; i < 300; i++) octets = Array.from(tlv(i % 2 ? 0x30 : 0x04, octets));
  for (const buf of [indef, def, new Uint8Array(octets)]) {
    const t = process.hrtime.bigint();
    const r = A.describe(buf);
    const ms = Number(process.hrtime.bigint() - t) / 1e6;
    assert.ok(ms < 1000, 'took ' + ms + ' ms');
    assert.ok(r.stats.maxDepth <= 66, 'depth ' + r.stats.maxDepth);
  }
  const r = A.parse(indef);
  assert.ok(r.issues.some((i) => /Nesting deeper than 64/.test(i.message)));
  assert.ok(A.parse(def).issues.some((i) => /Nesting deeper than 64/.test(i.message)));
  assert.ok(A.parse(indef, { maxDepth: 8 }).stats.maxDepth <= 10);
});

test('element limit and linear time on large input', () => {
  const big = new Uint8Array(400000);
  for (let i = 0; i < big.length; i += 2) big[i] = 0x05;
  let t = Date.now();
  const r = A.parse(big, { maxNodes: 50000 });
  assert.ok(r.stats.limited);
  assert.ok(r.fields.length === 50001);
  assert.match(r.fields[50000].note, /Element limit/);
  const all = A.parse(big);
  assert.strictEqual(all.fields.length, 200000);
  assert.ok(Date.now() - t < 3000);
  // A large OCTET STRING nested in SEQUENCEs is parsed once per level, not re-scanned.
  const payload = new Uint8Array(300000).fill(0x41);
  let blob = tlv(0x04, tlv(0x30, tlv(0x04, payload)));
  t = Date.now();
  const res = A.describe(tlv(0x30, blob));
  assert.ok(Date.now() - t < 2000);
  assert.ok(res.fields[0].children[0].value.indexOf('encapsulates') >= 0);
});

test('random mutations never throw', () => {
  let seed = 42;
  const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
  const vectors = [RSA_CERT, EC_CERT, EC_CSR, EC_PKCS8, EC_CRL, BER_INDEFINITE];
  const t = Date.now();
  for (let k = 0; k < 1500; k++) {
    const v = vectors[k % vectors.length].slice();
    for (let j = 0; j < 1 + (k % 4); j++) v[Math.floor(rnd() * v.length)] = Math.floor(rnd() * 256);
    const r = A.describe(v);
    assert.ok(typeof r.summary === 'string');
    walk(r.fields, (f) => assert.ok(f.offset >= 0 && f.offset + f.length <= v.length));
  }
  for (let k = 0; k < 500; k++) {
    const v = new Uint8Array(1 + Math.floor(rnd() * 200));
    for (let i = 0; i < v.length; i++) v[i] = Math.floor(rnd() * 256);
    A.describe(v);
  }
  assert.ok(Date.now() - t < 10000);
});

// ---- PEM / text input / sniffing
test('pemToDer handles several blocks, headers and errors', () => {
  const pem = (label, bytes) => '-----BEGIN ' + label + '-----\n' + Buffer.from(bytes).toString('base64').replace(/(.{64})/g, '$1\n') + '\n-----END ' + label + '-----\n';
  const text = 'junk before\n' + pem('CERTIFICATE', RSA_CERT) + pem('CERTIFICATE', EC_CERT) + pem('PRIVATE KEY', EC_PKCS8);
  const blocks = A.pemToDer(text);
  assert.deepStrictEqual(blocks.map((b) => b.label), ['CERTIFICATE', 'CERTIFICATE', 'PRIVATE KEY']);
  assert.deepStrictEqual(Array.from(blocks[1].bytes), Array.from(EC_CERT));
  assert.ok(blocks.every((b) => !b.error));
  const crlf = A.pemToDer(pem('X509 CRL', EC_CRL).replace(/\n/g, '\r\n'));
  assert.deepStrictEqual(Array.from(crlf[0].bytes), Array.from(EC_CRL));
  const enc = A.pemToDer('-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----');
  assert.match(enc[0].error, /Encrypted PEM/);
  assert.match(A.pemToDer('-----BEGIN CERTIFICATE-----\nMIIB')[0].error, /Missing/);
  assert.match(A.pemToDer('-----BEGIN X-----\n!!!\n-----END X-----')[0].error, /Invalid Base64/);
  // many BEGIN lines without END: linear
  const t = Date.now();
  A.pemToDer('-----BEGIN A-----\n'.repeat(50000));
  assert.ok(Date.now() - t < 1000);
});

test('parseInput accepts PEM, hex and Base64', () => {
  assert.strictEqual(A.parseInput('30 03 02 01 05').format, 'hex');
  assert.deepStrictEqual(Array.from(A.parseInput('30:03:02:01:05').blocks[0].bytes), [0x30, 3, 2, 1, 5]);
  const b = A.parseInput(Buffer.from(EC_CERT).toString('base64'));
  assert.strictEqual(b.format, 'base64');
  assert.deepStrictEqual(Array.from(b.blocks[0].bytes), Array.from(EC_CERT));
  assert.strictEqual(A.parseInput('-----BEGIN CERTIFICATE-----\n' + Buffer.from(EC_CERT).toString('base64') + '\n-----END CERTIFICATE-----').format, 'pem');
  assert.ok(A.parseInput('not *valid* input').error);
  assert.strictEqual(A.parseInput('  ').blocks.length, 0);
});

test('looksLikeDer', () => {
  assert.ok(A.looksLikeDer(RSA_CERT));
  assert.ok(A.looksLikeDer(EC_PKCS8));
  assert.ok(!A.looksLikeDer(RSA_CERT.subarray(0, 100)));
  assert.ok(!A.looksLikeDer(new Uint8Array([...EC_CERT, 0])));
  assert.ok(!A.looksLikeDer(fromHex('0500')));
  assert.ok(!A.looksLikeDer(new Uint8Array(0)));
  assert.ok(!A.looksLikeDer(Buffer.from('hello world')));
});

test('OID names', () => {
  assert.strictEqual(A.oidName('2.5.29.19'), 'basicConstraints');
  assert.strictEqual(A.oidName('1.3.101.112'), 'Ed25519');
  assert.strictEqual(A.oidName('1.3.132.0.34'), 'secp384r1 (P-384)');
  assert.strictEqual(A.oidName('1.3.6.1.5.5.7.3.1'), 'serverAuth');
  assert.strictEqual(A.oidName('1.2.840.113549.1.9.14'), 'extensionRequest');
  assert.strictEqual(A.oidName('1.2.3.4.5.6.7'), '');
});
