'use strict';
// EMV CA public key store (public/lib/capk-store.js): model, check sums, imports, storage adapter.
// All keys here are random made-up moduli / points; none is a real scheme key.
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const S = require('../public/lib/capk-store.js');
const Ecc = require('../public/lib/ecc.js');

const NOW = new Date('2026-12-26T12:00:00Z');
function mod(n) { const b = crypto.randomBytes(n); b[0] |= 0x80; b[n - 1] |= 1; return b.toString('hex').toUpperCase(); }
function sha(rid, idx, m, e) { return crypto.createHash('sha1').update(Buffer.from(rid + idx + m + e, 'hex')).digest('hex').toUpperCase(); }
function memStorage() {
  const m = new Map();
  const writes = [];
  return { writes, map: m, getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => { writes.push(k); m.set(k, String(v)); }, removeItem: (k) => { writes.push('-' + k); m.delete(k); } };
}
const M1 = mod(128), M2 = mod(144), M3 = mod(176), M4 = mod(248);

test('normalize and validate: aliases, exponent forms, check sum valid / mismatch, expiry', () => {
  const k = S.normalize({ RID: 'a0 00 00 09 99', 'RID Index': '92', Modulus: M1, Exponent: '3', SHA1: sha('A000000999', '92', M1, '03'), Expires: '31.12.2030', Issuer: 'Test scheme', 'Key Type': 'Test' });
  assert.deepStrictEqual([k.rid, k.index, k.exponent, k.expiry, k.kind, k.label], ['A000000999', '92', '03', '2030-12-31', 'test', 'Test scheme']);
  const v = S.validate(k, NOW);
  assert.ok(v.ok);
  assert.strictEqual(v.bits, 1024);
  assert.strictEqual(v.checksum.status, 'valid');
  assert.strictEqual(S.checksum(k), sha('A000000999', '92', M1, '03'));
  const bad = S.validate(Object.assign({}, k, { checksum: '00'.repeat(20) }), NOW);
  assert.strictEqual(bad.checksum.status, 'mismatch');
  assert.match(bad.warnings.join(), /does not match/);
  assert.strictEqual(S.validate(Object.assign({}, k, { checksum: '' })).checksum.status, 'none');
  assert.strictEqual(S.normalize({ rid: 'A000000999', index: '1', modulus: M1, exponent: '65537' }).exponent, '010001');
  assert.strictEqual(S.normalize({ rid: 'A0000009991010', index: '01', modulus: M1, exponent: '03' }).rid, 'A000000999');
  // errors
  assert.match(S.validate({ rid: 'A0', index: '92', modulus: M1, exponent: '03' }).errors.join(), /RID/);
  assert.match(S.validate({ rid: 'A000000999', index: '992', modulus: M1, exponent: '03' }).errors.join(), /Index/);
  assert.match(S.validate({ rid: 'A000000999', index: '92', modulus: 'XYZ', exponent: '03' }).errors.join(), /not hex/);
  assert.match(S.validate({ rid: 'A000000999', index: '92', modulus: M1, exponent: '03', expiry: '2030-13-45' }).errors.join(), /not a date/);
  assert.match(S.validate({ rid: 'A000000999', index: '92', modulus: M1, exponent: '05' }).warnings.join(), /exponents 3 and 65537/);
});

test('expiry formats and expired flag', () => {
  const cases = { '301231': '2030-12-31', '20301231': '2030-12-31', '2030-12-31': '2030-12-31', '31.12.2030': '2030-12-31', '31/12/2030': '2030-12-31',
    '12/30': '2030-12-31', '02/2028': '2028-02-29', 'N/A': '', '': '', 'none': '' };
  for (const [i, o] of Object.entries(cases)) assert.strictEqual(S.parseExpiry(i), o, i);
  assert.strictEqual(S.parseExpiry('31.02.2030'), null);
  assert.strictEqual(S.isExpired({ expiry: '2026-12-25' }, NOW), true);
  assert.strictEqual(S.isExpired({ expiry: '2026-12-26' }, NOW), false);
  assert.strictEqual(S.isExpired({ expiry: '' }, NOW), false);
});

test('ECC keys: x-only or full point, checksum over RID || index || suite || X || Y', () => {
  const k = Ecc.generate('P-256', { emv: true });
  const x = S.normalize({ rid: 'A000000999', index: '21', type: 'ecc', suite: '10', pub: k.pubX });
  const v = S.validate(x);
  assert.ok(v.ok, v.errors.join());
  assert.strictEqual(v.bits, 256);
  assert.strictEqual(S.fullPoint(x), k.pub);
  const cs = crypto.createHash('sha1').update(Buffer.from('A000000999' + '21' + '10' + k.pub.slice(2), 'hex')).digest('hex').toUpperCase();
  assert.strictEqual(S.validate(Object.assign({}, x, { checksum: cs })).checksum.status, 'valid');
  const cs256 = crypto.createHash('sha256').update(Buffer.from('A000000999' + '21' + '10' + k.pub.slice(2), 'hex')).digest('hex').toUpperCase();
  assert.strictEqual(S.validate(Object.assign({}, x, { checksum: cs256 })).checksum.status, 'valid');
  assert.match(S.validate(Object.assign({}, x, { pub: 'FF'.repeat(32) })).errors.join(), /not a point/);
  const p521 = Ecc.generate('P-521', { emv: true });
  assert.ok(S.validate({ rid: 'A000000999', index: '22', suite: '11', pub: p521.pubCompressed }).ok);
  const sm2 = Ecc.generate('SM2', { emv: true });
  assert.ok(S.validate({ rid: 'A000000999', index: '23', suite: '80', pub: sm2.pub }).ok);
});

// A made-up table in the column order of EFTlab's public CA key list, as copied from a browser.
const HEAD = ['Issuer', 'Exponent', 'RID Index', 'RID List', 'Modulus', 'Key length', 'SHA1', 'Key Type', 'Expires'];
function eftRows() {
  return [
    HEAD.join('\t'),
    ['Example Pay Co. Ltd', '03', '92', 'A000000999', M1, '1024', sha('A000000999', '92', M1, '03'), 'Test', '31.12.2030'].join('\t'),
    ['Example Pay Co. Ltd', '010001', '94', 'A000000999', M2, '1152', '', 'Live', 'N/A'].join('\t'),
    ['Other Scheme Inc', '03', '01', 'A000000998', M3, '1408', '00'.repeat(20), '', ''].join('\t'),
    '',
    HEAD.join('\t'),
    ['Other Scheme Inc', '03', '03', 'A000000998', M4, '1984', sha('A000000998', '03', M4, '03'), 'Live', '31.12.2020'].join('\t'),
    ['Wrong length', '03', '05', 'A000000998', M1, '1408', sha('A000000998', '05', M1, '03'), 'Test', ''].join('\t'),
    ['Malformed row without modulus', '03', '06', 'A000000998'].join('\t'),
    HEAD.join('\t'),
  ].join('\n');
}

test('EFTlab-style table (tab separated): headers, repeated headers, blanks, malformed rows, check sums, key types', () => {
  const r = S.parseImport(eftRows(), { now: NOW });
  assert.strictEqual(r.format, 'table');
  const ids = r.keys.map((k) => k.key.rid + '/' + k.key.index);
  assert.deepStrictEqual(ids, ['A000000999/92', 'A000000999/94', 'A000000998/01', 'A000000998/03', 'A000000998/05']);
  const by = (id) => r.keys.find((k) => k.key.rid + '/' + k.key.index === id);
  assert.strictEqual(by('A000000999/92').validation.checksum.status, 'valid');
  assert.strictEqual(by('A000000999/92').key.kind, 'test');
  assert.strictEqual(by('A000000999/92').key.label, 'Example Pay Co. Ltd');
  assert.strictEqual(by('A000000999/92').key.expiry, '2030-12-31');
  assert.strictEqual(by('A000000999/94').key.exponent, '010001');
  assert.strictEqual(by('A000000999/94').key.kind, 'live');
  assert.strictEqual(by('A000000999/94').validation.checksum.status, 'none');
  assert.strictEqual(by('A000000998/01').validation.checksum.status, 'mismatch');
  assert.strictEqual(by('A000000998/03').validation.expired, true);
  assert.match(by('A000000998/05').validation.warnings.join(), /Key length column says 1408 bits, the modulus is 1024 bits/);
  assert.ok(r.report.filter((x) => x.reason === 'Header row').length === 3);
  const skipped = r.report.filter((x) => x.status === 'skipped' && x.reason !== 'Header row');
  assert.strictEqual(skipped.length, 1);
  assert.match(skipped[0].reason, /Incomplete row/);
  assert.strictEqual(skipped[0].line, 9);
});

test('rows split over lines (newline inside a cell), markdown / pipe tables, CSV with quotes, no header', () => {
  const split = ['Example Pay', 'Co. Ltd\t03\t92\tA000000999', M1 + '\t1024\t' + sha('A000000999', '92', M1, '03') + '\tTest\t31.12.2030'].join('\n');
  const r1 = S.parseImport(split, { now: NOW });
  assert.strictEqual(r1.keys.length, 1);
  assert.strictEqual(r1.keys[0].key.index, '92');
  assert.strictEqual(r1.keys[0].key.label, 'Example Pay Co. Ltd');
  assert.strictEqual(r1.keys[0].validation.checksum.status, 'valid');
  const md = '| ' + HEAD.join(' | ') + ' |\n|---|---|---|---|---|---|---|---|---|\n| Test | 03 | 92 | A000000999 | ' + M1 + ' | 1024 | ' + sha('A000000999', '92', M1, '03') + ' | Test | 31.12.2030 |\n';
  const r2 = S.parseImport(md);
  assert.deepStrictEqual(r2.keys.map((k) => [k.key.index, k.validation.checksum.status]), [['92', 'valid']]);
  const csv = HEAD.join(',') + '\n"Example Pay, Ltd",03,92,A000000999,' + M1 + ',1024,,Live,31.12.2030\n';
  const r3 = S.parseImport(csv);
  assert.strictEqual(r3.keys[0].key.label, 'Example Pay, Ltd');
  assert.strictEqual(r3.keys[0].key.kind, 'live');
  // EFTlab order without a header row: exponent before index, both before the RID
  const r4 = S.parseImport(['Scheme X', '03', '05', 'A000000998', M2, '1152', sha('A000000998', '05', M2, '03'), 'Test', '01.06.2031'].join('\t'));
  assert.deepStrictEqual([r4.keys[0].key.index, r4.keys[0].key.exponent, r4.keys[0].validation.checksum.status], ['05', '03', 'valid']);
  // whitespace separated text
  const r5 = S.parseImport('Scheme X 03 05 A000000998 ' + M2 + ' 1152');
  assert.deepStrictEqual([r5.keys[0].key.index, r5.keys[0].key.label], ['05', 'Scheme X']);
});

test('line form "rid,index,modulus,exponent[,expiry][,checksum]" and duplicates inside one import', () => {
  const t = 'A000000999,92,' + M1 + ',03,301231,' + sha('A000000999', '92', M1, '03') + '\n# comment\nA000000999,93,' + M2 + ',010001\nA000000999,92,' + M1 + ',03\n';
  const r = S.parseImport(t, { now: NOW });
  assert.deepStrictEqual(r.keys.map((k) => k.key.index), ['93', '92']);
  assert.match(r.report.find((x) => x.status === 'skipped').reason, /Duplicate of line 1/);
  // index and exponent both 03: the one after the modulus is the exponent
  const r2 = S.parseImport('A000000999,03,' + M1 + ',03');
  assert.deepStrictEqual([r2.keys[0].key.index, r2.keys[0].key.exponent], ['03', '03']);
});

test('JSON (array and exported file), XML and terminal TLV imports', () => {
  const keys = [{ rid: 'A000000999', index: '92', modulus: M1, exponent: '03', label: 'Test CA' }, { RID: 'A000000999', CAPKI: '93', Modulus: M2, Exponent: '010001' }];
  const r = S.parseImport(JSON.stringify(keys));
  assert.strictEqual(r.format, 'json');
  assert.deepStrictEqual(r.keys.map((k) => k.key.index), ['92', '93']);
  const exported = S.exportJson(r.keys.map((k) => k.key));
  assert.match(exported, /"format": "dfc-capks"/);
  assert.deepStrictEqual(S.parseImport(exported).keys.map((k) => k.key), r.keys.map((k) => k.key));
  assert.match(S.parseImport('[{bad').report[0].reason, /Not valid JSON/);
  const xml = '<?xml version="1.0"?>\n<CAPKs>\n <capk><rid>A000000999</rid><Index>92</Index><MODULUS>' + M1 + '</MODULUS><Exponent>03</Exponent><Checksum>' + sha('A000000999', '92', M1, '03') + '</Checksum><ExpiryDate>20301231</ExpiryDate><Label>A &amp; B</Label></capk>\n <CAPK RID="A000000999" Index="94"><Modulus>' + M2 + '</Modulus><Exponent>010001</Exponent></CAPK>\n</CAPKs>';
  const rx = S.parseImport(xml);
  assert.strictEqual(rx.format, 'xml');
  assert.deepStrictEqual(rx.keys.map((k) => [k.key.index, k.validation.checksum.status, k.key.label || '']), [['92', 'valid', 'A & B'], ['94', 'none', '']]);
  const T = (t, v) => { const b = Buffer.from(v, 'hex'); const l = b.length < 128 ? [b.length] : b.length < 256 ? [0x81, b.length] : [0x82, b.length >> 8, b.length & 255]; return t + Buffer.from(l).toString('hex') + b.toString('hex'); };
  const one = (idx, m) => T('9F06', 'A000000999') + T('9F22', idx) + T('DF05', '20301231') + T('DF06', '01') + T('DF07', '01') + T('DF02', m) + T('DF04', '03') + T('DF03', sha('A000000999', idx, m, '03'));
  const rt = S.parseImport(one('92', M1) + '\n' + T('BF01', one('93', M2)).toUpperCase());
  assert.strictEqual(rt.format, 'tlv');
  assert.deepStrictEqual(rt.keys.map((k) => [k.key.index, k.key.expiry, k.validation.checksum.status]), [['92', '2030-12-31', 'valid'], ['93', '2030-12-31', 'valid']]);
  assert.match(S.parseImport('nothing useful here').report.pop().reason, /No keys found/);
});

test('store: memory fallback, persistence, events, duplicates, size cap, clear removes the key', () => {
  const mem = S.createStore({});
  assert.strictEqual(mem.persistent, false);
  mem.put({ rid: 'A000000999', index: '92', modulus: M1, exponent: '03' });
  assert.strictEqual(mem.count(), 1);

  const st = memStorage();
  const s = S.createStore({ storage: st });
  // reading never writes
  assert.strictEqual(s.count(), 0);
  assert.strictEqual(s.lookup('A000000999', '92'), null);
  assert.deepStrictEqual(st.writes, []);
  const events = [];
  s.onChange((w) => events.push(w));
  s.put({ rid: 'A000000999', index: '92', modulus: M1, exponent: '03', expiry: '2020-01-31', checksum: '00'.repeat(20) });
  assert.deepStrictEqual(st.writes, ['dfc.capks.v1']);
  assert.throws(() => s.put({ rid: 'A000000999', index: '92', modulus: M2, exponent: '03' }), /already stored/);
  const l = s.lookup('a000000999', '92', NOW);
  assert.strictEqual(l.bits, 1024);
  assert.strictEqual(l.expired, true);
  assert.strictEqual(l.checksumStatus, 'mismatch');
  // a second store on the same storage sees the key (persistence)
  assert.strictEqual(S.createStore({ storage: st }).count(), 1);
  // edit: change the index of a stored key
  s.put({ rid: 'A000000999', index: '95', modulus: M1, exponent: '03' }, { previous: { rid: 'A000000999', index: '92' } });
  assert.deepStrictEqual(s.list().map((k) => k.index), ['95']);
  const r = s.putMany([{ rid: 'A000000999', index: '95', modulus: M2, exponent: '03' }, { rid: 'A000000999', index: '96', modulus: M2, exponent: '03' }], { duplicates: 'skip' });
  assert.deepStrictEqual(r, { added: 1, replaced: 0, skipped: 1 });
  assert.strictEqual(s.get('A000000999', '95').modulus, M1);
  assert.deepStrictEqual(s.putMany([{ rid: 'A000000999', index: '95', modulus: M2, exponent: '03' }], { duplicates: 'replace' }), { added: 0, replaced: 1, skipped: 0 });
  assert.strictEqual(s.get('A000000999', '95').modulus, M2);
  assert.strictEqual(s.remove('A000000999', '96'), true);
  assert.strictEqual(s.remove('A000000999', '96'), false);
  s.clear();
  assert.strictEqual(st.getItem('dfc.capks.v1'), null);
  assert.deepStrictEqual(events, ['put', 'put', 'import', 'import', 'remove', 'clear']);
  // removing the last key removes the storage key too
  s.put({ rid: 'A000000999', index: '92', modulus: M1, exponent: '03' });
  s.remove('A000000999', '92');
  assert.strictEqual(st.getItem('dfc.capks.v1'), null);
  // size cap
  const small = S.createStore({ storage: memStorage(), maxBytes: 600 });
  small.put({ rid: 'A000000999', index: '01', modulus: M1, exponent: '03' });
  assert.throws(() => small.put({ rid: 'A000000999', index: '02', modulus: M4, exponent: '03' }), /Too many keys/);
  assert.strictEqual(small.count(), 1);
  // broken stored JSON: empty list and a message, no throw
  const broken = memStorage();
  broken.setItem('dfc.capks.v1', '{broken');
  const b = S.createStore({ storage: broken });
  assert.strictEqual(b.count(), 0);
  assert.match(b.loadError, /could not be read/);
  // a storage that throws falls back to memory
  const throwing = { getItem() { throw new Error('denied'); }, setItem() { throw new Error('denied'); }, removeItem() {} };
  const t = S.createStore({ storage: throwing });
  assert.strictEqual(t.count(), 0);
  t.put({ rid: 'A000000999', index: '92', modulus: M1, exponent: '03' });
  assert.strictEqual(t.count(), 1);
  assert.strictEqual(t.persistent, false);
});
