'use strict';
// AFL table in a trace: per-record fields linked to the READ RECORD exchanges (dec-emv.js linkTrace,
// dec-core.js exchange ids). All data below is made up.
const test = require('node:test');
const assert = require('node:assert');
const Decoder = require('../public/lib/dec-core.js');

const MODS = ['dec-emv', 'dec-c8', 'dec-c2', 'dec-c3', 'dec-c4', 'dec-c5', 'dec-c6', 'dec-c7', 'dec-gp', 'dec-14443', 'dec-8583']
  .map((m) => require('../public/lib/' + m + '.js'));
const d = Decoder.create(MODS);

// AFL: SFI 1 r1 (1 ODA), SFI 2 r1-3 (1 ODA), SFI 3 r1-2 (1 ODA), SFI 4 r1 (0 ODA) = 4 entries, 7 records, 3 for ODA.
const AFL = '08010101' + '10010301' + '18010201' + '20010100';
const REC = '70059F08020002 9000';
const TRACE = [
  '> 00A4040007A000000999101000',
  '< 6F108407A0000009991010A5055003414243 9000',
  '> 80A8000002830000',
  '< 7716820218009410' + AFL + ' 9000',
  '> 00B2010C00', '< ' + REC, // #3 SFI 1 record 1
  '> 00B2011400', '< ' + REC, // #4 SFI 2 record 1
  '> 00B2021400', '< ' + REC, // #5 SFI 2 record 2
  '> 00B2031400', '< ' + REC, // #6 SFI 2 record 3
  '> 00B2041400', '< 6A83', //   #7 SFI 2 record 4: not in the AFL, record not found
  '> 00B2012400', '< ' + REC, // #8 SFI 4 record 1 (before SFI 3: out of AFL order)
  '> 00B2011C00', '< ' + REC, // #9 SFI 3 record 1; SFI 3 record 2 is never read
].join('\n');

function walk(list, fn) { for (const f of list || []) { if (!f) continue; fn(f); walk(f.children, fn); } }
function byId(list, id) { let r = null; walk(list, (f) => { if (!r && f.id === id) r = f; }); return r; }
function find(list, pred) { let r = null; walk(list, (f) => { if (!r && pred(f)) r = f; }); return r; }
const kid = (f, name) => (f.children || []).find((c) => c.name === name);

test('trace: AFL summary, per-record exchange links, missing and extra records', () => {
  const out = d.decodeTrace(TRACE);
  // stable exchange ids
  assert.strictEqual(out[0].id, 'exchange-1');
  assert.strictEqual(out[1].id, 'exchange-1-response');
  const afl = find(out, (f) => f.tag === '94');
  assert.ok(afl, 'AFL field');
  assert.strictEqual(afl.id, 'afl-1');
  assert.strictEqual(afl.value, '4 entries, 7 records, 3 for ODA; 6 of 7 read, missing: SFI 3 record 2; read but not in the AFL: SFI 2 record 4 (6A83)');
  assert.strictEqual(afl.severity, 'warn');

  const e2 = kid(afl, 'AFL entry 2');
  const r1 = kid(e2, 'SFI 2 record 1');
  assert.strictEqual(r1.id, 'afl-1-e2-r1');
  assert.strictEqual(r1.value, 'used for offline data authentication: yes — read in exchange #4 (READ RECORD 00 B2 01 14, 9000 OK)');
  assert.deepStrictEqual(r1.link, { to: 'exchange-4', label: '→ exchange #4' });
  assert.ok(byId(out, r1.link.to).name.startsWith('Command 4: '));
  assert.match(kid(e2, 'SFI 2 record 2').value, /authentication: no — read in exchange #5/);

  const missing = kid(kid(afl, 'AFL entry 3'), 'SFI 3 record 2');
  assert.strictEqual(missing.value, 'used for offline data authentication: no — not read in this trace');
  assert.strictEqual(missing.severity, 'warn');
  assert.strictEqual(missing.link, undefined);

  const extra = kid(afl, 'Records read but not listed in the AFL');
  assert.strictEqual(extra.children.length, 1);
  assert.strictEqual(extra.children[0].name, 'SFI 2 record 4');
  assert.strictEqual(extra.children[0].id, 'afl-1-x-2-4');
  assert.match(extra.children[0].value, /^requested in exchange #7 \(READ RECORD 00 B2 04 14, 6A83 record not found\)$/);
  assert.strictEqual(extra.children[0].link.to, 'exchange-7');

  // every link points at an existing id
  walk(out, (f) => { if (f.link) assert.ok(byId(out, f.link.to), 'link target ' + f.link.to); });
});

test('trace: READ RECORD command and response get an AFL field with a link back', () => {
  const out = d.decodeTrace(TRACE);
  const c4 = byId(out, 'exchange-4');
  const a4 = kid(c4, 'AFL');
  assert.strictEqual(a4.value, 'entry 2 (SFI 2, records 1–3), record 1 is for offline data authentication');
  assert.match(a4.note, /Card answered 9000 OK/);
  assert.deepStrictEqual(a4.link, { to: 'afl-1-e2-r1', label: '→ AFL entry 2 record 1' });
  const r4 = kid(byId(out, 'exchange-4-response'), 'AFL');
  assert.deepStrictEqual(r4.link, a4.link);

  const a7 = kid(byId(out, 'exchange-7'), 'AFL');
  assert.strictEqual(a7.value, 'not listed in the AFL');
  assert.match(a7.note, /6A83 record not found/);
  assert.strictEqual(a7.link.to, 'afl-1-x-2-4');

  const a9 = kid(byId(out, 'exchange-9'), 'AFL');
  assert.match(a9.note, /Read out of AFL order/);
  const a8 = kid(byId(out, 'exchange-8'), 'AFL');
  assert.doesNotMatch(a8.note, /out of AFL order/);
});

test('trace: a failed read of a listed record, a re-read and a format 1 GPO', () => {
  const t = [
    '> 80A8000002830000', '< 800A1800' + '08010101' + '10020200 9000',
    '> 00B2010C00', '< 6A83',
    '> 00B2010C00', '< ' + REC,
    '> 00B2021400', '< ' + REC,
  ].join('\n');
  const out = d.decodeTrace(t);
  const afl = find(out, (f) => f.tag === '94');
  assert.strictEqual(afl.value, '2 entries, 2 records, 1 for ODA; 2 of 2 read');
  const r = kid(kid(afl, 'AFL entry 1'), 'SFI 1 record 1');
  assert.match(r.value, /read in exchange #3/);
  assert.match(r.note, /Also read in exchange #2 \(6A83\)/);
  const a2 = kid(byId(out, 'exchange-2'), 'AFL');
  assert.strictEqual(a2.severity, 'warn');
  assert.match(kid(byId(out, 'exchange-3'), 'AFL').note, /Read again \(first read in exchange #2\)/);
});

test('trace: kernel module that does not decode the AFL still gets a linked AFL decode', () => {
  // Kernel 3 (RID A000000003) expects template 77; format 1 gets the AFL decode added for the links.
  const t = [
    '> 00A4040007A000000003101000', '< 6F108407A0000000031010A5055003414243 9000',
    '> 80A8000002830000', '< 80061800' + '08010100 9000',
    '> 00B2010C00', '< ' + REC,
  ].join('\n');
  const out = d.decodeTrace(t);
  const afl = find(out, (f) => f.tag === '94');
  assert.ok(afl);
  assert.match(afl.value, /1 of 1 read$/);
  assert.strictEqual(kid(kid(afl, 'AFL entry 1'), 'SFI 1 record 1').link.to, 'exchange-3');
});

test('TLV (no trace): the AFL lists every record with its ODA use and no links', () => {
  const f = d.describeTlv(Buffer.from('9410' + AFL, 'hex'))[0];
  assert.strictEqual(f.value, '4 entries, 7 records, 3 for ODA');
  const e3 = kid(f, 'AFL entry 3');
  assert.deepStrictEqual(e3.children.slice(4).map((c) => c.name + ': ' + c.value), [
    'SFI 3 record 1: used for offline data authentication: yes',
    'SFI 3 record 2: used for offline data authentication: no',
  ]);
  walk([f], (x) => { assert.strictEqual(x.link, undefined); assert.strictEqual(x.id, undefined); });
});
