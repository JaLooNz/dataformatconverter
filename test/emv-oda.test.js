'use strict';
// Offline data authentication with stored CA public keys (public/lib/emv-oda.js through dec-core / dec-emv).
// Every key and certificate is made up by test/emv-chain.js.
const test = require('node:test');
const assert = require('node:assert');
const C = require('./emv-chain.js');
const Decoder = require('../public/lib/dec-core.js');
const d = Decoder.create(['dec-emv', 'dec-c8', 'dec-c2', 'dec-c3', 'dec-c4', 'dec-c5', 'dec-c6', 'dec-c7', 'dec-gp'].map((m) => require('../public/lib/' + m + '.js')));

const NOW = new Date('2026-12-26T12:00:00Z');
const lookup = (...keys) => (rid, idx) => keys.find((k) => k.rid === rid && k.index === idx) || null;
const ODA = 'Offline data authentication (CA public keys)';
function summary(fields) { return fields.find((f) => f.name === ODA); }
function items(fields) { return summary(fields).children[0].children; }
function item(fields, re) { return items(fields).find((f) => re.test(f.name)); }
function all(fields) { const out = []; (function w(l) { for (const f of l || []) { out.push(f); w(f.children); } })(fields); return out; }
function checks(fields, tag) {
  // the "Verification with CA public keys" group under the first field with this tag
  const f = all(fields).find((x) => x.tag === tag && (x.children || []).some((c) => c.name === 'Verification with CA public keys'));
  return f && f.children.find((c) => c.name === 'Verification with CA public keys');
}
const kid = (g, name) => g.children.find((c) => c.name === name);

test('RSA chain: issuer and ICC certificates recovered, SDA, DDA and CDA verified', () => {
  const t = C.rsaTrace();
  const out = d.decodeTrace(t.trace, { capk: lookup(t.capk), now: NOW });
  const s = summary(out);
  assert.ok(s, 'summary root');
  assert.ok(!s.severity, JSON.stringify(items(out).map((f) => f.value)));
  assert.match(item(out, /^Issuer Public Key Certificate/).value, /^verified: recovered with CA key A000000999 \/ 92 \(1152 bits\); hash valid$/);
  assert.match(item(out, /^ICC Public Key Certificate/).value, /^verified: .*hash valid/);
  assert.match(item(out, /^Signed Static/).value, /^verified: hash valid/);
  assert.match(item(out, /^DDA signature/).value, /^verified: DDA: hash valid/);
  assert.match(item(out, /^CDA signature/).value, /^verified: CDA: hash valid; transaction data hash valid/);
  // fields on the certificate itself
  const g = checks(out, '90');
  assert.match(kid(g, 'Recovered data').value, /^Recovered with CA key A000000999 \/ 92 \(1152 bits\)$/);
  const rec = kid(g, 'Recovered data').children;
  assert.deepStrictEqual(rec.map((f) => f.name).slice(0, 3), ['Recovered Data Header', 'Certificate Format', 'Issuer Identifier']);
  assert.strictEqual(kid(g, 'Hash').value, 'valid');
  assert.match(kid(g, 'Certificate expiration').value, /^12\/2030 \(not expired/);
  assert.match(kid(g, 'Issuer Identifier vs PAN').value, /^matches/);
  assert.strictEqual(kid(g, 'Issuer public key modulus').hex, C.hex(t.keys.issuer.n));
  const icc = checks(out, '9F46');
  assert.strictEqual(kid(icc, 'ICC public key modulus').hex, C.hex(t.keys.icc.n));
  assert.match(kid(icc, 'Hash').note, /static data \(records from 2 AFL entries \+ AIP \(9F4A\)\)/);
  assert.strictEqual(kid(checks(out, '93'), 'Data Authentication Code').value, 'DAC1');
  const cda = checks(out, '9F4B');
  assert.ok(cda);
  const all9F4B = all(out).filter((f) => f.tag === '9F4B' && f.children && f.children.some((c) => c.name === 'Verification with CA public keys'));
  assert.strictEqual(all9F4B.length, 2); // DDA (format 1 response) and CDA
  const cdaG = all9F4B[1].children.find((c) => c.name === 'Verification with CA public keys');
  assert.match(kid(cdaG, 'CID vs 9F27').value, /^matches/);
  assert.strictEqual(kid(cdaG, 'Transaction Data Hash Code').value, 'valid');
  assert.match(kid(cdaG, 'Application Cryptogram').note, /symmetric MAC/);
});

test('tampered data: ICC hash invalid, DDA hash invalid, wrong CA key fails recovery', () => {
  const t = C.rsaTrace({ tamperStatic: true });
  const out = d.decodeTrace(t.trace, { capk: lookup(t.capk), now: NOW });
  assert.match(item(out, /^ICC Public Key Certificate/).value, /^not verified: .*hash invalid/);
  assert.strictEqual(kid(checks(out, '9F46'), 'Hash').value, 'invalid');
  assert.strictEqual(kid(checks(out, '9F46'), 'Hash').severity, 'error');
  assert.strictEqual(summary(out).severity, 'error');
  // DDOL data changed in the INTERNAL AUTHENTICATE command
  const t2 = C.rsaTrace();
  const out2 = d.decodeTrace(t2.trace.replace('008800000411223344', '008800000411223345'), { capk: lookup(t2.capk), now: NOW });
  assert.match(item(out2, /^DDA signature/).value, /^not verified: DDA: hash invalid/);
  // a different CA key under the same RID / index
  const other = C.rsaKey(1152, 3, 'other');
  const out3 = d.decodeTrace(t2.trace, { capk: lookup(Object.assign({}, t2.capk, { modulus: C.hex(other.n) })), now: NOW });
  assert.match(item(out3, /^Issuer Public Key Certificate/).value, /not verified: recovery failed/);
  assert.match(item(out3, /^ICC Public Key Certificate/).value, /not checked/);
  // response data changed after signing: transaction data hash code invalid
  const out4 = d.decodeTrace(t2.trace.replace('9F360200129F4B', '9F360200139F4B'), { capk: lookup(t2.capk), now: NOW });
  assert.match(item(out4, /^CDA signature/).value, /transaction data hash invalid/);
});

test('missing CA key: says which key is needed, layouts still decoded; no capk option: no change', () => {
  const t = C.rsaTrace();
  const out = d.decodeTrace(t.trace, { capk: () => null, now: NOW });
  const f = items(out)[0];
  assert.strictEqual(f.value, 'CA public key A000000999 / 92 not stored — add it under CA keys');
  assert.strictEqual(f.severity, 'warn');
  const g = checks(out, '90');
  assert.match(g.value, /CA key not stored/);
  // the layout description of the RSA certificate is still there
  const cert = all(out).find((x) => x.tag === '90');
  assert.ok(cert.children.some((c) => /^Recovered data layout/.test(c.name)));
  // without opts.capk nothing is added
  const plain = d.decodeTrace(t.trace, {});
  assert.ok(!summary(plain));
  assert.ok(!all(plain).some((x) => x.name === 'Verification with CA public keys'));
});

test('expired issuer certificate and expired stored CA key are flagged as text', () => {
  const t = C.rsaTrace({ issuerExpiry: '0126' });
  const out = d.decodeTrace(t.trace, { capk: lookup(Object.assign({ expired: true, expiry: '2025-01-01' }, t.capk)), now: NOW });
  const g = checks(out, '90');
  assert.match(kid(g, 'Certificate expiration').value, /^01\/2026 \(Expired\)$/);
  assert.strictEqual(kid(g, 'Certificate expiration').severity, 'error');
  assert.match(item(out, /^Issuer Public Key Certificate/).value, /Expired/);
  assert.match(items(out)[0].note, /^Expired: the stored key expiry date 2025-01-01 has passed/);
});

test('missing trace data: no GPO (static data / TDHC not available), TLV string only', () => {
  const t = C.rsaTrace();
  const lines = t.trace.split('\n');
  const noGpo = lines.filter((l, i) => i !== 2 && i !== 3).join('\n');
  const out = d.decodeTrace(noGpo, { capk: lookup(t.capk), now: NOW });
  assert.match(kid(checks(out, '9F46'), 'Hash').note, /^static data not available, hash not checked: no AFL/);
  assert.strictEqual(kid(checks(out, '9F46'), 'Hash').value, 'not checked');
  assert.match(item(out, /^Issuer Public Key Certificate/).value, /^verified/);
  const cdaG = all(out).filter((f) => f.tag === '9F4B' && f.children && f.children.some((c) => c.name === 'Verification with CA public keys')).pop().children.find((c) => c.name === 'Verification with CA public keys');
  assert.match(kid(cdaG, 'Transaction Data Hash Code').value, /not checked: no GET PROCESSING OPTIONS/);
  // TLV tab: the records and the AID in one TLV string
  const tlv = C.hex(C.cat(C.tlv('4F', C.AID), t.records.rec1, t.records.rec2, t.records.rec3));
  const f = d.describeTlv(tlv, undefined, { capk: lookup(t.capk), now: NOW });
  assert.match(item(f, /^Issuer Public Key Certificate/).value, /^verified/);
  assert.match(kid(checks(f, '9F46'), 'Hash').note, /static data not available.*TLV string/);
  assert.match(item(f, /^Signed Static/).value, /not checked/);
  // describeTlv without capk is unchanged
  assert.ok(!summary(d.describeTlv(tlv)));
});

test('GET RESPONSE chaining: the data of 61XX + GET RESPONSE counts for the original command', () => {
  const t = C.rsaTrace();
  const lines = t.trace.split('\n');
  // record 2 (issuer certificate) through 61XX / GET RESPONSE
  const resp = lines[7].slice(2);
  lines.splice(7, 1, '< 61' + (resp.length / 2 - 2).toString(16).toUpperCase().padStart(2, '0'), '> 00C0000000', '< ' + resp);
  const out = d.decodeTrace(lines.join('\n'), { capk: lookup(t.capk), now: NOW });
  assert.match(item(out, /^Issuer Public Key Certificate/).value, /^verified/);
  assert.match(item(out, /^CDA signature/).value, /^verified/);
});

for (const suite of ['10', '11', '80']) {
  test('ECC (XDA) chain, suite ' + suite + ': issuer and ICC certificates and the XDA signature', () => {
    const t = C.eccTrace({ suite });
    const out = d.decodeTrace(t.trace, { capk: lookup(t.capk), now: NOW });
    assert.ok(!summary(out).severity, JSON.stringify(items(out).map((f) => f.value)));
    assert.match(item(out, /^Issuer Public Key Certificate/).value, /^verified: signature valid with CA key A000000999 \/ 21/);
    assert.match(item(out, /^ICC Public Key Certificate/).value, /^verified: signature valid with the issuer key; ICCD hash valid/);
    assert.match(item(out, /^XDA signature/).value, /^verified: XDA signature valid/);
    const g = checks(out, '90');
    assert.match(kid(g, 'RID and CA key index in the certificate').value, /match/);
    assert.ok(kid(g, 'Issuer public key (recovered point)').hex.startsWith('04'));
  });
}

test('ECC: tampered ICCD, RSA key stored for an ECC certificate, Kernel 8 ICCD not checked', () => {
  const t = C.eccTrace({ tamperIccd: true });
  const out = d.decodeTrace(t.trace, { capk: lookup(t.capk), now: NOW });
  assert.match(item(out, /^ICC Public Key Certificate/).value, /ICCD hash invalid/);
  const rsa = C.rsaTrace().capk;
  const out2 = d.decodeTrace(t.trace, { capk: lookup(Object.assign({}, rsa, { index: '21' })), now: NOW });
  assert.match(kid(checks(out2, '90'), 'CA public key').value, /certificate is ECC but the stored key .* is RSA/);
  const out3 = d.decodeTrace(t.trace, { capk: lookup(t.capk), now: NOW, kernel: '8' });
  assert.match(kid(checks(out3, '9F46'), 'ICCD Hash').value, /not checked: Kernel 8/);
  assert.match(item(out3, /^Issuer Public Key Certificate/).value, /^verified/);
});

test('fDDA (Kernel 3 style): signature in the GPO response checked over UN, amount, currency and 9F69', () => {
  const t = C.rsaTrace({ fdda: true });
  const out = d.decodeTrace(t.trace, { capk: lookup(t.capk), now: NOW });
  assert.match(item(out, /^Signed Dynamic Application Data \(GET PROCESSING OPTIONS/).value, /^verified: fDDA: hash valid/);
  const bad = d.decodeTrace(t.trace.replace('83' + '0C55667788', '83' + '0C55667789'), { capk: lookup(t.capk), now: NOW });
  assert.match(item(bad, /^Signed Dynamic Application Data \(GET PROCESSING OPTIONS/).value, /^not verified: fDDA: hash invalid/);
});
