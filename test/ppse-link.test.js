'use strict';
// PPSE / PSE directory entries in a trace: per-entry fields linked to the SELECT by AID exchanges and
// back (dec-emv.js linkTrace / linkDirectories). All data below is made up.
const test = require('node:test');
const assert = require('node:assert');
const Decoder = require('../public/lib/dec-core.js');

const MODS = ['dec-emv', 'dec-c8', 'dec-c2', 'dec-c3', 'dec-c4', 'dec-c5', 'dec-c6', 'dec-c7', 'dec-gp', 'dec-14443', 'dec-8583']
  .map((m) => require('../public/lib/' + m + '.js'));
const d = Decoder.create(MODS);

function L(n) { const h = n.toString(16).toUpperCase(); return (h.length % 2 ? '0' : '') + h; }
function t(tag, v) { return tag + L(v.length / 2) + v; }
const a = (s) => Buffer.from(s).toString('hex').toUpperCase();

const E1 = t('61', t('4F', 'A0000000041010') + t('50', a('MASTERCARD')) + t('87', '01') + t('9F2A', '02'));
const E2 = t('61', t('4F', 'A0000000031010') + t('50', a('VISA')) + t('87', '02') + t('9F2A', '03'));
const E3 = t('61', t('4F', 'A0000000999090') + t('50', a('LOCAL')) + t('87', '83') + t('9F29', '01'));
const PPSE_FCI = t('6F', t('84', a('2PAY.SYS.DDF01')) + t('A5', t('BF0C', E1 + E2 + E3)));
const SEL_PPSE = '> 00A404000E' + a('2PAY.SYS.DDF01') + '00';
const TRACE = [
  SEL_PPSE, '< ' + PPSE_FCI + '9000', //                                                            #1
  '> 00A4040007A000000003101000', '< 6A82', //                                                         #2 entry 2, fails
  '> 00A4040007A000000004101000', '< ' + t('6F', t('84', 'A0000000041010') + t('A5', t('50', a('MASTERCARD')))) + '9000', // #3 entry 1
  '> 00A4040007A000000025010400', '< 6A82', //                                                         #4 not in the PPSE
  '> 00A4040008A00000009990900100', '< 6A82', //                                                       #5 entry 3 + Extended Selection
].join('\n');

function walk(list, fn) { for (const f of list || []) { if (!f) continue; fn(f); walk(f.children, fn); } }
function byId(list, id) { let r = null; walk(list, (f) => { if (!r && f.id === id) r = f; }); return r; }
const kid = (f, name) => (f.children || []).find((c) => c.name === name);
function allLinksResolve(out) { walk(out, (f) => { if (f.link) assert.ok(byId(out, f.link.to), 'link target ' + f.link.to); }); }

test('PPSE: directory summary and one row per entry with its SELECT exchange', () => {
  const out = d.decodeTrace(TRACE);
  const dir = byId(out, 'ppse-1');
  assert.ok(dir, 'PPSE directory field');
  assert.strictEqual(dir.tag, 'BF0C');
  assert.strictEqual(dir.value, '3 entries; selected: entry 1 (A0000000041010); SELECT failed: entry 2 (6A82), entry 3 (6A82); ' +
    'candidates by priority: entry 1 (priority 1), entry 2 (priority 2), entry 3 (priority 3, confirmation); selected but not listed: A0000000250104 (exchange #4)');

  const e1 = byId(out, 'ppse-1-e1');
  assert.strictEqual(e1.tag, '61');
  assert.strictEqual(e1.value, 'Entry 1: A0000000041010 (Mastercard Credit/Debit), "MASTERCARD", priority 1, Kernel 2 (Mastercard)');
  const s1 = kid(e1, 'Selection');
  assert.strictEqual(s1.value, 'selected in exchange #3 (SELECT 00 A4 04 00, 9000 OK)');
  assert.deepStrictEqual(s1.link, { to: 'exchange-3', label: '→ exchange #3' });

  const s2 = kid(byId(out, 'ppse-1-e2'), 'Selection');
  assert.strictEqual(s2.value, 'SELECT failed in exchange #2 (SELECT 00 A4 04 00, 6A82 file or application not found)');
  assert.strictEqual(s2.severity, 'warn');
  assert.strictEqual(s2.link.to, 'exchange-2');

  const e3 = byId(out, 'ppse-1-e3');
  assert.match(e3.value, /priority 3, cardholder confirmation required, extended selection 01$/);
  assert.match(kid(e3, 'Selection').value, /in exchange #5 .*, with Extended Selection$/);
  allLinksResolve(out);
});

test('PPSE: each SELECT by AID links to its directory entry (exact, Extended Selection, not listed)', () => {
  const out = d.decodeTrace(TRACE);
  const c3 = kid(byId(out, 'exchange-3'), 'Directory entry');
  assert.strictEqual(c3.value, 'entry 1 of the PPSE in exchange #1: A0000000041010 (Mastercard Credit/Debit), "MASTERCARD", priority 1, Kernel 2 (Mastercard)');
  assert.deepStrictEqual(c3.link, { to: 'ppse-1-e1', label: '→ PPSE entry 1' });
  assert.match(c3.note, /Card answered 9000 OK/);
  assert.deepStrictEqual(kid(byId(out, 'exchange-3-response'), 'Directory entry').link, c3.link);

  const c2 = kid(byId(out, 'exchange-2'), 'Directory entry');
  assert.strictEqual(c2.link.to, 'ppse-1-e2');
  assert.match(c2.note, /6A82/);

  const c4 = kid(byId(out, 'exchange-4'), 'Directory entry');
  assert.strictEqual(c4.value, 'not listed in the PPSE in exchange #1');
  assert.deepStrictEqual(c4.link, { to: 'ppse-1', label: '→ PPSE directory' });
  assert.match(c4.note, /terminal's own list/);

  const c5 = kid(byId(out, 'exchange-5'), 'Directory entry');
  assert.match(c5.value, /^entry 3 of the PPSE in exchange #1 \(ADF Name \+ Extended Selection 01\)/);
  assert.strictEqual(c5.link.to, 'ppse-1-e3');
});

test('PPSE: a second PPSE select starts a new directory; GET RESPONSE continuation; failed PPSE', () => {
  const ppse2 = t('6F', t('84', a('2PAY.SYS.DDF01')) + t('A5', t('BF0C', E2)));
  const tr = [
    SEL_PPSE, '< 6A82', //                                          #1 failed PPSE
    '> 00A4040007A000000004101000', '< 6A82', //                    #2 no directory
    SEL_PPSE, '< ' + PPSE_FCI + '9000', //                          #3 ppse-1
    '> 00A4040007A000000004101000', '< 61' + L(9), //               #4 entry 1 ...
    '> 00C0000009', '< ' + t('6F', t('84', 'A0000000041010')) + '9000', // #5 ... via GET RESPONSE
    SEL_PPSE, '< ' + ppse2 + '9000', //                             #6 ppse-2 (one entry)
    '> 00A4040007A000000003101000', '< ' + t('6F', t('84', 'A0000000031010')) + '9000', // #7 ppse-2 entry 1
  ].join('\n');
  const out = d.decodeTrace(tr);
  const c2 = kid(byId(out, 'exchange-2'), 'Directory entry');
  assert.strictEqual(c2.value, 'no directory: SELECT PPSE in exchange #1 failed (6A82 file or application not found)');
  assert.strictEqual(c2.link.to, 'exchange-1');
  assert.strictEqual(byId(out, 'ppse-1').id, 'ppse-1');
  assert.ok(byId(out, 'exchange-3-response').children.some(function f(x) { return x.id === 'ppse-1' || (x.children || []).some(f); }));
  const s1 = kid(byId(out, 'ppse-1-e1'), 'Selection');
  assert.strictEqual(s1.value, 'selected in exchange #4 (SELECT 00 A4 04 00, 9000 OK via GET RESPONSE in exchange #5)');
  assert.strictEqual(s1.link.to, 'exchange-4');
  assert.strictEqual(kid(byId(out, 'exchange-5-response'), 'Directory entry').link.to, 'ppse-1-e1');
  // entry 2 of the first PPSE is selected only after the second PPSE: not counted there
  assert.strictEqual(kid(byId(out, 'ppse-1-e2'), 'Selection').value, 'not selected in this trace');
  assert.strictEqual(byId(out, 'ppse-2').value, '1 entry; selected: entry 1 (A0000000031010)');
  assert.strictEqual(kid(byId(out, 'exchange-7'), 'Directory entry').link.to, 'ppse-2-e1');
  allLinksResolve(out);
});

// PSE (contact): SELECT 1PAY.SYS.DDF01 (61XX + GET RESPONSE), directory records in SFI 1, then
// partial-name selection with SELECT NEXT.
const PSE = t('6F', t('84', a('1PAY.SYS.DDF01')) + t('A5', t('88', '01') + t('5F2D', a('en'))));
const R1 = t('70', t('61', t('4F', 'A0000000041010') + t('50', a('MC CREDIT')) + t('87', '02')) + t('61', t('4F', 'A0000000043060') + t('50', a('MAESTRO')) + t('87', '01')));
const R2 = t('70', t('61', t('4F', 'A0000000031010') + t('50', a('VISA')) + t('9F12', a('VISA CREDIT'))));
const PSE_TRACE = [
  '> 00A404000E' + a('1PAY.SYS.DDF01') + '00', '< 61' + L(PSE.length / 2), // #1
  '> 00C00000' + L(PSE.length / 2), '< ' + PSE + '9000', //                  #2
  '> 00B2010C00', '< ' + R1 + '9000', //                                     #3 record 1: entries 1, 2
  '> 00B2020C00', '< ' + R2 + '9000', //                                     #4 record 2: entry 3
  '> 00B2030C00', '< 6A83', //                                               #5 end of the directory
  '> 00A4040005A00000000400', '< ' + t('6F', t('84', 'A0000000043060') + t('A5', t('50', a('MAESTRO')))) + '9000', // #6 partial: entry 2
  '> 00A4040205A00000000400', '< ' + t('6F', t('84', 'A0000000041010')) + '9000', // #7 SELECT NEXT: entry 1
  '> 00A4040205A00000000400', '< 6A82', //                                   #8 SELECT NEXT: no more
  '> 00A4040007A000000065101000', '< 6A82', //                               #9 terminal list, not in the PSE
  '> 00B2010C00', '< 70039F0800 9000', //                                    #10 application record, not the directory
].join('\n');

test('PSE: directory records, entries across records, partial name and SELECT NEXT', () => {
  const out = d.decodeTrace(PSE_TRACE);
  const dir = byId(out, 'pse-1');
  assert.strictEqual(dir.name, 'PSE directory');
  assert.ok(kid(byId(out, 'exchange-2-response'), 'PSE directory') === dir);
  assert.strictEqual(dir.value, '3 entries in 2 records of SFI 1; selected: entry 1 (A0000000041010), entry 2 (A0000000043060); not selected: 3; ' +
    'candidates by priority: entry 2 (priority 1), entry 1 (priority 2), entry 3 (no priority); selected but not listed: A0000000651010 (exchange #9)');
  assert.deepStrictEqual(dir.children.map((c) => c.link.to), ['pse-1-e1', 'pse-1-e2', 'pse-1-e3']);
  assert.match(dir.children[2].value, /preferred name "VISA CREDIT", no priority — record 2 in exchange #4$/);

  const rec1 = kid(byId(out, 'exchange-3'), 'PSE directory');
  assert.strictEqual(rec1.value, 'record 1 of the directory (SFI 1): 2 entries (entry 1, entry 2)');
  assert.strictEqual(rec1.link.to, 'pse-1');
  assert.match(kid(byId(out, 'exchange-5'), 'PSE directory').value, /record 3 .*6A83 record not found/);
  assert.strictEqual(kid(byId(out, 'exchange-10'), 'PSE directory'), undefined);

  const e2 = byId(out, 'pse-1-e2');
  assert.strictEqual(e2.value, 'Entry 2: A0000000043060 (Maestro), "MAESTRO", priority 1');
  assert.strictEqual(kid(e2, 'Selection').value, 'selected in exchange #6 (SELECT 00 A4 04 00, 9000 OK), by partial name A000000004');
  const c6 = kid(byId(out, 'exchange-6'), 'Directory entry');
  assert.match(c6.value, /^entry 2 of the PSE in exchange #1 \(partial name: the entry's AID A0000000043060 starts with the selected name\)/);
  assert.strictEqual(c6.link.to, 'pse-1-e2');
  const c7 = kid(byId(out, 'exchange-7'), 'Directory entry');
  assert.strictEqual(c7.link.to, 'pse-1-e1');
  assert.match(c7.note, /SELECT NEXT \(P2 = 02\)/);
  const c8 = kid(byId(out, 'exchange-8'), 'Directory entry');
  assert.strictEqual(c8.value, 'no further entry: the PSE entries starting with A000000004 were already returned (entry 2, entry 1)');
  const c9 = kid(byId(out, 'exchange-9'), 'Directory entry');
  assert.strictEqual(c9.value, 'not listed in the PSE in exchange #1');
  assert.match(c9.note, /terminal's list of AIDs/);
  assert.strictEqual(kid(byId(out, 'pse-1-e3'), 'Selection').value, 'not selected in this trace');
  allLinksResolve(out);
});

test('TLV (no trace): directory entries are decoded per entry, without ids or links', () => {
  const f = d.describeTlv(Buffer.from(PPSE_FCI, 'hex'))[0];
  const entries = [];
  walk([f], (x) => { assert.strictEqual(x.link, undefined); assert.strictEqual(x.id, undefined); if (x.tag === '61') entries.push(x.value); });
  assert.deepStrictEqual(entries, [
    'A0000000041010 (Mastercard Credit/Debit), "MASTERCARD", priority 1, Kernel 2 (Mastercard)',
    'A0000000031010 (Visa Credit/Debit), "VISA", priority 2, Kernel 3 (Visa)',
    'A0000000999090, "LOCAL", priority 3, cardholder confirmation required, extended selection 01',
  ]);
  const noAid = d.describeTlv(Buffer.from(t('61', t('50', a('X'))), 'hex'))[0];
  assert.strictEqual(noAid.severity, 'warn');
  assert.match(noAid.value, /^no ADF Name \(4F\)/);
});
