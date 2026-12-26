'use strict';
// EMV Contactless Kernel 2 (Book C-2 v2.12) module: data objects, bit layouts, kernel-aware tag meanings,
// kernel detection and the Kernel 2 commands. All values are invented.
const test = require('node:test');
const assert = require('node:assert');
const Decoder = require('../public/lib/dec-core.js');
const emv = require('../public/lib/dec-emv.js');
const c8 = require('../public/lib/dec-c8.js');
const c2 = require('../public/lib/dec-c2.js');
const gp = require('../public/lib/dec-gp.js');

// Browser order: emv, c8, then the kernel modules.
const D = Decoder.create([emv, c8, c2, gp]);
const K2 = { kernel: '2' };

function el(tag, hex, opts) { return D.describeElement(tag, hex, undefined, opts || K2); }
function bitTexts(f) { return f.bits.filter((r) => r.set && !r.rfu && (r.mask & (r.mask - 1)) === 0).map((r) => r.text); }
function walk(f, fn) { (Array.isArray(f) ? f : [f]).forEach((x) => { fn(x); if (x.children) walk(x.children, fn); }); }
function findTag(fields, tag) { let r = null; walk(fields, (x) => { if (!r && x.tag === tag) r = x; }); return r; }
function findName(fields, name) { let r = null; walk(fields, (x) => { if (!r && x.name === name) r = x; }); return r; }
function errors(fields) { const e = []; walk(fields, (x) => { if (x.severity === 'error') e.push(x.name + ': ' + x.note); }); return e; }
function insNote(f) { return f.children.find((c) => c.name === 'INS').note || ''; }

const C2_TRACE = [
  '> 00A404000E325041592E5359532E444446303100',
  '< 6F33840E325041592E5359532E4444463031A521BF0C1E611C4F07A0000000041010500A4D4153544552434152448701019F2A0102 9000',
  '> 00A4040007A000000004101000',
  '< 6F368407A0000000041010A52B500A4D4153544552434152448701019F38069F35019F5C08BF0C109F5D030101019F6E07082600013031AB 9000',
  '> 80A800000B830922010203040506070800',
  '< 771D82021981940808010100100103019F6F01009F5F01809F7F0411223344 9000',
  '> 00B2010C00',
  '< 70685A0854123456001234595F24032912315F25032301015F3401019F420209789F0702FF009F080200028C1E9F02069F03069F1A0295055F2A029A039C019F37049F35019F34039F7C148E0E000000000000000042031E031F039F5B0CDF6008DF6108DF6201DF63A0 9000',
  '> 80EA000004A1B2C3D400',
  '< 800A11223344001000300018 9000',
  '> 80CA9F7000',
  '< 9F70050102030405 9000',
  '> 80DA9F7505AABBCCDDEE',
  '< 9000',
  '> 80AE90004A000000001500000000000000082600000080010826261226005A6B7C8D221F030200000000000000000000000000000000000000000102030405060708112233445566778880CAFEBABE00',
  '< 77319F2701809F360200129F4B1000112233445566778899AABBCCDDEEFF9F10120110A00003220000000000000000000000FF 9000',
].join('\n');

test('module shape: id, Kernel 2 only tags, kernel tags, decoder listed', () => {
  assert.strictEqual(c2.id, 'emvc2');
  assert.ok(Object.keys(c2.tags).length >= 60);
  for (const t of Object.keys(c2.tags)) {
    assert.strictEqual(t, t.toUpperCase());
    assert.ok(/^(DF81|DF83|FF81)/.test(t) || ['DF4B', '9F5E', '9F5F', '9F6F', '9F7D'].includes(t) || /^9F7[1-9]$/.test(t), t);
  }
  for (const t of ['82', '95', '9F33', '9F1D', '9F10', '9F5B', '9F5D', '9F6E', '9F7C', '9F7F', 'DF62', 'DF8129']) assert.ok(c2.kernelTags['2'][t], t);
  assert.match(c2.tags.DF8129.source, /Book C-2 A\.1\.97/);
  assert.strictEqual(c2.tags['9F75'].name, 'Unprotected Data Envelope 1');
  assert.strictEqual(c2.kernelTags['2']['9F70'].name, 'Protected Data Envelope 1');
  assert.ok(!c2.tags['9F70']); // 9F70 has another meaning in Kernel 4
  const d = D.listDecoders().find((x) => x.id === 'c2-data');
  assert.ok(d);
  assert.strictEqual(d.name, 'EMV Kernel 2 (C-2) data');
});

test('Kernel 2 AIP (82): bit patterns and RFU bits', () => {
  assert.deepStrictEqual(bitTexts(el('82', '1981')), ['Cardholder verification is supported', 'Terminal risk management is to be performed', 'CDA supported', 'EMV mode is supported', 'Relay resistance protocol is supported']);
  assert.deepStrictEqual(bitTexts(el('82', '0680')), ['Issuer Authentication is supported', 'CDCVM is supported', 'EMV mode is supported']);
  assert.strictEqual(el('82', '4000').severity, 'warn'); // b7 (SDA in EMV) is RFU in Kernel 2
  assert.strictEqual(el('82', '0002').severity, 'warn');
  assert.match(el('82', '19').note, /expected 2/);
});

test('Kernel 2 TVR and action codes share the layout', () => {
  let f = el('95', '8400000802');
  assert.deepStrictEqual(bitTexts(f), ['Offline data authentication was not performed', 'CDA failed', 'Merchant forced transaction online']);
  assert.match(f.value, /Relay resistance performed: RRP PERFORMED/);
  f = el('95', '207084080D');
  assert.match(f.value, /ICC data missing.*Expired application.*Application not yet effective.*Requested service not allowed.*Cardholder verification was not successful.*Online PIN entered.*Relay resistance threshold exceeded.*time limits exceeded.*RRP NOT PERFORMED/);
  assert.strictEqual(el('95', '4000000000').severity, 'warn'); // SDA failed: RFU in Kernel 2
  assert.strictEqual(el('95', '0000200000').severity, 'warn'); // PIN not entered: RFU in Kernel 2
  assert.match(el('DF8121', '0400000000').value, /CDA failed/);
  assert.match(el('DF8121', '0400000000').note, /declines without going online/);
  assert.match(el('9F0F', '0000008000').value, /Transaction exceeds floor limit/);
  assert.match(el('DF8120', '00000000').note, /expected 5/);
});

test('Terminal Capabilities and its parts (DF8117, DF8118, DF8119, DF811F), Kernel Configuration', () => {
  assert.deepStrictEqual(bitTexts(el('9F33', 'E0F828')), ['Manual key entry', 'Magnetic stripe', 'IC with contacts',
    'Plaintext PIN for ICC verification', 'Enciphered PIN for online verification', 'Signature', 'Enciphered PIN for offline verification', 'No CVM required',
    'Card capture', 'CDA']);
  assert.strictEqual(el('9F33', '000010').severity, 'warn'); // byte 3 b5 is RFU (SDA/DDA in EMV)
  assert.deepStrictEqual(bitTexts(el('DF8117', '60')), ['Magnetic stripe', 'IC with contacts']);
  assert.deepStrictEqual(bitTexts(el('DF8118', '60')), ['Enciphered PIN for online verification', 'Signature']);
  assert.deepStrictEqual(bitTexts(el('DF8119', '08')), ['No CVM required']);
  assert.strictEqual(el('DF8119', '04').severity, 'warn');
  assert.deepStrictEqual(bitTexts(el('DF811F', '08')), ['CDA']);
  assert.deepStrictEqual(bitTexts(el('DF811B', '34')), ['CDCVM supported', 'Relay resistance protocol supported', 'Read all records even when no CDA']);
  const kc = el('DF811B', '80');
  assert.strictEqual(kc.severity, 'warn');
  assert.match(kc.note, /before v2\.12/);
});

test('Terminal Risk Management Data in Kernel 2', () => {
  const t = el('9F1D', 'FF00E0F000000000');
  assert.strictEqual(bitTexts(t).length, 15);
  assert.ok(bitTexts(t).includes('Present and Hold supported'));
  assert.ok(bitTexts(t).includes('CDCVM without CDA supported'));
  assert.ok(bitTexts(t).includes('Transit gate'));
  assert.deepStrictEqual(bitTexts(el('9F1D', '0080000000000000')), ['CVM limit exceeded']);
  assert.strictEqual(el('9F1D', '0001000000000000').severity, 'warn');
  assert.strictEqual(el('9F1D', '0000000000000001').severity, 'warn');
});

test('Outcome Parameter Set (DF8129)', () => {
  let f = el('DF8129', '1020F0F0B0F0FF00');
  assert.match(f.value, /^Status: APPROVED; Start: C; Online Response Data: N\/A; CVM: N\/A; UI Request on Outcome Present; Data Record Present; Discretionary Data Present; Alternate Interface Preference: N\/A; Field Off Request \(hold time\): N\/A; Removal Timeout: 0 ms$/);
  f = el('DF8129', '30F0F02068F00A14');
  assert.match(f.value, /Status: ONLINE REQUEST; Start: N\/A.*CVM: ONLINE PIN.*UI Request on Restart Present; Data Record Present; Receipt: YES.*hold time\): 1000 ms; Removal Timeout: 2000 ms/);
  f = el('DF8129', '7010F010D0F00D00');
  assert.match(f.value, /Status: TRY AGAIN; Start: B.*CVM: OBTAIN SIGNATURE.*UI Request on Outcome Present; UI Request on Restart Present; Discretionary Data Present.*1300 ms/);
  assert.strictEqual(el('DF8129', '80F0F0F000F0FF00').severity, 'warn'); // status 8: RFU
  assert.strictEqual(el('DF8129', '10F0F0F00010FF00').severity, 'warn'); // alternate interface 1: RFU in Kernel 2
  assert.match(el('DF8129', '10F0F0F0').note, /expected 8/);
});

test('Error Indication (DF8115) and User Interface Request Data (DF8116)', () => {
  let f = el('DF8115', '000300698521');
  assert.strictEqual(f.value, 'L1 OK, L2 STATUS BYTES, L3 OK, SW 6985, Msg 21: TRY AGAIN');
  f = el('DF8115', '010D02000017');
  assert.strictEqual(f.value, 'L1 TIME OUT ERROR, L2 IDS DATA ERROR, L3 STOP, Msg 17: CARD READ OK');
  assert.ok(!f.severity);
  f = el('DF8115', '000F030000FF');
  assert.match(f.value, /TERMINAL DATA ERROR, L3 AMOUNT NOT PRESENT, Msg FF: N\/A/);
  assert.strictEqual(el('DF8115', '001000000000').severity, 'warn'); // L2 10 RFU
  assert.strictEqual(el('DF8115', '0000').severity, 'error');
  f = el('DF8116', '20030000136465656E00000000');
  assert.strictEqual(f.value, '20: SEE PHONE; 03: PROCESSING');
  assert.strictEqual(f.children[2].value, '1300 ms');
  assert.strictEqual(f.children[3].value, 'de, en');
  f = el('DF8116', '1B03000000656E000000000000' + '10000000001234' + '0978');
  assert.strictEqual(f.children[4].value, 'AMOUNT');
  assert.strictEqual(f.children[5].value, '12.34');
  assert.match(f.children[6].value, /EUR/);
  assert.match(f.note, /before v2\.12/);
  assert.strictEqual(el('DF8116', '0904').severity, 'error');
  assert.strictEqual(el('DF8116', '09040000006465000000000000').severity, 'warn'); // 09 not a Kernel 2 message
});

test('Application Capabilities Information (9F5D) and Third Party Data (9F6E)', () => {
  let f = el('9F5D', '020508');
  assert.match(f.value, /ACI version number: VERSION 0; Data storage version number: VERSION 2; Support for field off detection; CDA indicator.*SDS scheme indicator: All SDS tags 32 bytes except 9F78/);
  assert.ok(!f.severity);
  assert.strictEqual(el('9F5D', '100000').severity, 'warn'); // ACI version 1: RFU
  assert.strictEqual(el('9F5D', '000009').severity, 'warn'); // SDS scheme 09: RFU
  f = el('9F6E', '08260001303031122334');
  assert.strictEqual(f.value, 'Country 826 United Kingdom, ID 0001, device type 00');
  assert.deepStrictEqual(f.children.map((c) => c.name), ['Country Code', 'Unique Identifier', 'Device Type', 'Proprietary Data']);
  f = el('9F6E', '0840800112');
  assert.deepStrictEqual(f.children.map((c) => c.name), ['Country Code', 'Unique Identifier', 'Proprietary Data']);
  assert.strictEqual(el('9F6E', '08400001').severity, 'error');
  assert.strictEqual(el('9F6E', '0840000130').severity, 'error'); // device type expected but truncated
});

test('data storage objects: DS ODS Info, slots, summary status, IDS status, AC types, PCII, put data status', () => {
  assert.deepStrictEqual(bitTexts(el('DF62', 'C8')), ['Permanent slot type', 'Volatile slot type', 'Decline payment transaction in case of data storage error']);
  assert.strictEqual(el('DF62', '10').severity, 'warn');
  assert.deepStrictEqual(bitTexts(el('DF810A', 'A6')), ['Usable for TC', 'Usable for AAC', 'Stop if no DS ODS Term', 'Stop if write failed']);
  assert.deepStrictEqual(bitTexts(el('9F5F', 'C0')), ['Permanent slot type', 'Volatile slot type']);
  assert.deepStrictEqual(bitTexts(el('9F6F', 'B1')), ['Permanent slot type', 'Low volatility', 'Locked slot', 'Deactivated slot']);
  assert.deepStrictEqual(bitTexts(el('DF810B', 'C0')), ['Successful read', 'Successful write']);
  assert.deepStrictEqual(bitTexts(el('DF8128', '40')), ['Write']);
  assert.match(el('DF8108', '40').value, /AC type: TC/);
  assert.strictEqual(el('DF8108', 'C0').severity, 'warn');
  assert.match(el('DF8114', '90').value, /AC type: ARQC; CDA signature requested/);
  assert.deepStrictEqual(bitTexts(el('DF810E', '80')), ['Completed']);
  assert.strictEqual(el('DF810F', '00').value, 'no bits set');
  const p = el('DF4B', '011301');
  assert.ok(bitTexts(p).includes('CDCVM successful'));
  assert.ok(bitTexts(p).includes('ACK required'));
  assert.ok(bitTexts(p).includes('CDCVM required'));
  assert.ok(bitTexts(p).includes('Wallet requires second tap'));
  assert.strictEqual(el('DF4B', '0180').severity, 'warn');
});

test('identifiers, lists, timers, limits and the Phone Message Table', () => {
  let f = el('9F5E', '0005412345600123459001');
  assert.strictEqual(f.children[1].value, '01');
  assert.match(f.children[0].value, /^54123456001234590$/);
  assert.strictEqual(el('9F5E', '5412').severity, 'warn');
  assert.strictEqual(el('DF810D', '02').value, 'max version 02 (this version of data storage)');
  assert.match(el('DF810D', '').value, /not supported/);
  assert.strictEqual(el('DF810C', '02').value, '02 (Kernel 2)');
  assert.strictEqual(el('DF8110', '').value, 'empty: send DEK and wait for DET');
  assert.strictEqual(el('DF8110', '00').value, '00: wait for DET (no DEK)');
  assert.strictEqual(el('DF8112', '9F5A5F28').value, '9F5A 5F28');
  assert.strictEqual(el('DF8106', '9F02').value, '9F02');
  assert.strictEqual(el('DF8106', '9F029F').severity, 'error'); // truncated tag
  assert.strictEqual(el('DF8124', '000000010000').value, '100.00');
  assert.strictEqual(el('DF8126', '0000000A0000').severity, 'error');
  assert.strictEqual(el('DF8127', '01F4').value, '500 ms');
  assert.strictEqual(el('DF812D', '000013').value, '1300 ms');
  assert.strictEqual(el('DF8130', '0D').value, '1300 ms');
  assert.strictEqual(el('DF8133', '0032').value, '5000 µs');
  assert.strictEqual(el('DF8137', '1E').value, '30 %');
  assert.strictEqual(el('DF8307', '02').value, '2');
  f = el('DF8131', '000100000100' + '2000' + '000000000000' + '1E00');
  assert.strictEqual(f.value, '2 entries');
  assert.match(f.children[0].value, /CDCVM required = 1 -> 20: SEE PHONE \/ 00: NOT READY/);
  assert.match(f.children[1].value, /default/);
  assert.ok(!f.severity);
  assert.strictEqual(el('DF8131', '0000010000012000').severity, 'warn'); // last entry must be the default
  assert.strictEqual(el('DF8131', '00000100').severity, 'error');
});

test('templates and TLV-coded values decode their content', () => {
  const r = D.describeTlv('FF810516DF8129081020F0F0B0F0FF00DF811506000300698521', undefined, K2);
  const rec = r[0];
  assert.strictEqual(rec.name, 'Data Record');
  assert.strictEqual(rec.children[0].name, 'Outcome Parameter Set');
  assert.match(rec.children[1].value, /SW 6985/);
  const p = el('DF8111', '83039F3501');
  assert.strictEqual(p.children[0].tag, '83');
  assert.strictEqual(el('DF8111', '9F3501').severity, 'warn');
  const tw = D.describeTlv('FF810308' + '9F7505AABBCCDDEE', undefined, K2);
  assert.strictEqual(tw[0].children[0].name, 'Unprotected Data Envelope 1');
});

test('kernel-specific meanings: Kernel 2 vs generic and other kernels', () => {
  // 9F5D: ACI in Kernel 2, AOSA in Kernel 3; 9F5B: DSDOL in Kernel 2, Issuer Script Results elsewhere
  assert.strictEqual(el('9F5D', '010101').name, 'Application Capabilities Information');
  assert.strictEqual(el('9F5B', 'DF6008DF6108DF6201DF63A0').name, 'DSDOL');
  assert.match(el('9F5B', 'DF6008DF6108DF6201DF63A0').value, /4 data object/);
  assert.notStrictEqual(el('9F5B', '2000000000', { kernel: '8' }).name, 'DSDOL');
  assert.strictEqual(el('9F7F', '11223344').name, 'DS Unpredictable Number');
  assert.strictEqual(el('9F7C', '00'.repeat(20)).name, 'Merchant Custom Data');
  assert.strictEqual(el('9F7C', '00'.repeat(19)).severity, 'warn');
  assert.strictEqual(el('9F53', '52').value, 'R');
  // In Kernel 2 the Kernel 2 module wins for its own objects, whatever the generic dictionary says
  assert.strictEqual(el('DF8116', '20030000136465656E00000000').source, 'EMV Contactless Book C-2 A.1.164');
  // Unknown kernel: the generic meaning, with an "In Kernel 2" note
  const g = D.describeElement('82', '1981');
  assert.match(g.note, /In Kernel 2: Application Interchange Profile = Cardholder verification is supported/);
  // legacy objects are marked
  const l = el('9F7E', '03');
  assert.deepStrictEqual(bitTexts(l), ['OD-CVM required', 'Mobile supported']);
  assert.match(l.source, /before v2\.12/);
  assert.match(el('9F64', '03').source, /not in Book C-2 v2\.12/);
  assert.match(el('9F62', '000000000E00').value, /3 position\(s\): bits 10, 11, 12/);
  assert.ok(!el('9F66', '36004000').value || !/position/.test(el('9F66', '36004000').value)); // wrong length: no position list
  assert.match(el('DF811E', '10').value, /CVM: OBTAIN SIGNATURE/);
});

test('kernel detection: Kernel 2 only objects and PUT DATA of an Unprotected Data Envelope', () => {
  assert.strictEqual(c2.detectKernel({ data: Buffer.from('DF81290810F0F0F000F0FF00', 'hex') }), '2');
  assert.strictEqual(c2.detectKernel({ data: Buffer.from('FF81050ADF8115060000000000FF', 'hex') }), '2');
  assert.strictEqual(c2.detectKernel({ data: Buffer.from('9F02060000000010009F1A020826', 'hex') }), null);
  const put = D.parseCommand('80DA9F7505AABBCCDDEE');
  assert.strictEqual(c2.detectKernel({ command: put, history: [] }), '2');
  assert.strictEqual(D.detectKernel({ data: Buffer.from('DF8129081020F0F0B0F0FF00', 'hex') }), '2');
  // Unknown kernel TLV with a Kernel 2 only object: Kernel 2 meanings apply
  const r = D.describeTlv('82021981DF810C0102');
  assert.strictEqual(r[0].note, 'AIP layout of Kernel 2 (Book C-2 A.1.16)');
});

test('commands: Kernel 2 definitions are used only in a Kernel 2 context', () => {
  const k2 = (hex) => D.decodeCommand(hex, { kernel: '2' });
  let f = k2('80EA000004A1B2C3D400');
  assert.match(insNote(f), /Book C-2 5\.2/);
  assert.strictEqual(findTag(f, 'DF8301').hex, 'A1B2C3D4');
  f = k2('80EA000003A1B2C300');
  assert.strictEqual(findTag(f, 'DF8301').severity, 'warn');
  f = D.decodeCommand('80EA000004A1B2C3D400', { kernel: '8' });
  assert.match(insNote(f), /Book C-8/);
  // GET DATA of a Data Envelope
  f = k2('80CA9F7300');
  assert.match(insNote(f), /Book C-2 5\.4/);
  assert.match(findName(f, 'P1-P2 (tag)').value, /Protected Data Envelope 4/);
  assert.ok(!/Book C-2/.test(insNote(k2('80CA9F3600')))); // ATC: generic EMV GET DATA
  assert.ok(!/Book C-2/.test(insNote(D.decodeCommand('80CA9F7300', { kernel: '3' }))));
  assert.match(insNote(D.decodeCommand('80CA9F7300')), /Book C-2/); // unknown kernel: data envelope tag
  // PUT DATA
  f = k2('80DA9F7605AABBCCDDEE');
  assert.match(insNote(f), /Book C-2 5\.6/);
  assert.strictEqual(findName(f, 'New data value').hex, 'AABBCCDDEE');
  f = k2('80DA9F7002AABB');
  assert.strictEqual(findName(f, 'P1-P2 (tag)').severity, 'warn');
  assert.match(insNote(D.decodeCommand('80DA9F7505AABBCCDDEE')), /Book C-2/);
  assert.ok(!/Book C-2/.test(insNote(D.decodeCommand('04DA9F7505AABBCCDDEE'))));
  // GENERATE AC: P1 coding
  f = k2('80AE9000020102' + '00');
  assert.strictEqual(findName(f, 'P1').value, 'ARQC requested, CDA requested');
  f = k2('80AE4001020102');
  assert.strictEqual(findName(f, 'P2').severity, 'warn');
  assert.ok(findName(f, 'Le check'));
  // GPO / GENERATE AC response checks
  const gpo = D.parseCommand('80A8000002830000', { kernel: '2' });
  let r = D.decodeResponse('7704820219809000', gpo, { kernel: '2' });
  assert.match(findName(r, 'Mandatory data check').value, /Missing: 94/);
  const gac = D.parseCommand('80AE8000020102', { kernel: '2' });
  r = D.decodeResponse('770B9F2701809F360200019F1001009000', gac, { kernel: '2' });
  assert.match(findName(r, 'Mandatory data check').value, /9F26 or 9F4B/);
});

test('made-up Kernel 2 trace decodes without errors, with CDOL1 / DSDOL split and kernel detection from the PPSE', () => {
  const out = D.decodeTrace(C2_TRACE);
  assert.deepStrictEqual(errors(out), []);
  const ins = out.filter((f) => /^Command/.test(f.name)).map(insNote);
  assert.match(ins[2], /Book C-2 5\.5/); // GPO
  assert.match(ins[4], /Book C-2 5\.2/); // ERRD
  assert.match(ins[5], /Book C-2 5\.4/); // GET DATA
  assert.match(ins[6], /Book C-2 5\.6/); // PUT DATA
  assert.match(ins[7], /Book C-2 5\.3/); // GENERATE AC
  const gac = out.filter((f) => /^Command/.test(f.name))[7];
  const cdol = findName(gac, 'CDOL1 Related Data');
  assert.strictEqual(cdol.children.length, 11);
  assert.strictEqual(findTag(cdol, '9F7C').name, 'Merchant Custom Data');
  const ds = findName(gac, 'DSDOL related data');
  assert.deepStrictEqual(ds.children.map((c) => c.tag), ['DF60', 'DF61', 'DF62', 'DF63']);
  assert.strictEqual(ds.children[3].hex, 'CAFEBABE'); // last DSDOL entry shorter than its DOL length
  assert.strictEqual(findTag(out, '9F5D').name, 'Application Capabilities Information');
  assert.strictEqual(findTag(out, '9F6E').name, 'Third Party Data');
  assert.strictEqual(findTag(out, '82').note, 'AIP layout of Kernel 2 (Book C-2 A.1.16)');
  assert.strictEqual(findTag(out, '9F7F').name, 'DS Unpredictable Number');
  assert.strictEqual(findTag(out, '9F5B').name, 'DSDOL');
  const rr = out.filter((f) => /^Response/.test(f.name))[4];
  assert.strictEqual(findTag(rr, 'DF8303').value, '1600 µs');
  assert.ok(!findName(out, 'Mandatory data check'));
});

test('stand-alone decoder c2-data uses the Kernel 2 meanings', () => {
  const f = D.decodeAs('c2-data', '9F5D030101019F6E0508400001AA');
  assert.strictEqual(f.children[0].name, 'Application Capabilities Information');
  assert.strictEqual(f.children[1].name, 'Third Party Data');
});
