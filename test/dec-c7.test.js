'use strict';
// EMV Contactless Kernel 7 (Book C-7) module: kernel-specific tag meanings and the Kernel 7 views of
// GPO, GET DATA and transaction log READ RECORD. All values are invented.
const test = require('node:test');
const assert = require('node:assert');
const Decoder = require('../public/lib/dec-core.js');
const emv = require('../public/lib/dec-emv.js');
const c8 = require('../public/lib/dec-c8.js');
const c6 = require('../public/lib/dec-c6.js');
const c7 = require('../public/lib/dec-c7.js');
const gp = require('../public/lib/dec-gp.js');
const iso14443 = require('../public/lib/dec-14443.js');

const D = Decoder.create([emv, c8, c6, c7, gp, iso14443]);

function el(tag, hex, opts) { return D.describeElement(tag, hex, undefined, opts); }
const K7 = { kernel: '7' };
function bitTexts(f) { return f.bits.filter((r) => r.set && !r.rfu).map((r) => r.text); }
function walk(f, fn) { (Array.isArray(f) ? f : [f]).forEach((x) => { fn(x); if (x.children) walk(x.children, fn); }); }
function findTag(fields, tag) { let r = null; walk(fields, (x) => { if (!r && x.tag === tag) r = x; }); return r; }
function findName(fields, re) { let r = null; walk(fields, (x) => { if (!r && re.test(x.name)) r = x; }); return r; }
function errors(fields) { const e = []; walk(fields, (x) => { if (x.severity === 'error') e.push(x.name + ': ' + x.note); }); return e; }
function warnings(fields) { const e = []; walk(fields, (x) => { if (x.severity === 'warn') e.push(x.name + ': ' + x.note); }); return e; }
function insNote(f) { return f.children.find((c) => c.name === 'INS').note || ''; }

// Made-up UnionPay contactless trace: PPSE (Kernel Identifier 07), SELECT with Log Entry and DF61,
// GPO (TC with AFL), READ RECORD with Card Authentication Related Data, GET DATA Log Format,
// READ RECORD of the transaction log, GET DATA Available Offline Spending Amount.
const C7_TRACE = [
  '> 00A404000E325041592E5359532E444446303100',
  '< 6F28840E325041592E5359532E4444463031A516BF0C1361114F08A0000003330101028701019F2A0107 9000',
  '> 00A4040008A00000033301010200',
  '< 6F418408A000000333010102A53550095550204352454449548701019F38189F66049F02069F03069F1A0295055F2A029A039C019F3704BF0C099F4D020B0ADF610140 9000',
  '> 80A8000023832126000080000000001000000000000000015600000000000156261224000A0B0C0D00',
  '< 774282027C009404080101019F360200059F2608A1A2A3A4A5A6A7A89F100F07010103A00000010A0100000000009F2701409F6C0228009F5D060000000090005F340100 9000',
  '> 00B2010C00',
  '< 701B5A0862123456789012325F24032912319F69080111223344280000 9000',
  '> 80CA9F4F00',
  '< 9F4F0D9A039F21039F02065F2A029C01 9000',
  '> 00B2015C00',
  '< 261224101500000000001000015600 9000',
  '> 80CA9F5D00',
  '< 9F5D06000000009000 9000',
].join('\n');

test('module shape: id, kernel tags, decoder listed', () => {
  assert.strictEqual(c7.id, 'emvc7');
  assert.deepStrictEqual(Object.keys(c7.tags), []);
  for (const t of ['9F66', '9F6C', '82', '9F69', '9F5D', '9F7C', '9F63', 'DF61']) assert.ok(c7.kernelTags['7'][t], t);
  assert.ok(D.listDecoders().some((x) => x.id === 'c7-data'));
});

test('Terminal Transaction Qualifiers in Kernel 7 (9F66)', () => {
  let f = el('9F66', '26000080', K7);
  assert.deepStrictEqual(bitTexts(f), ['EMV mode supported', 'Online PIN supported', 'Signature supported', 'fDDA version 01 supported']);
  f = el('9F66', '59C04000', K7);
  assert.deepStrictEqual(bitTexts(f), ['Full transaction flow on the contactless interface supported', 'Full transaction flow on the contact interface supported',
    'Offline-only terminal', 'Offline Data Authentication for online authorisation supported', 'Online cryptogram requested', 'CVM requested', 'Consumer Device CVM supported']);
  assert.ok(!f.severity);
  assert.strictEqual(el('9F66', '80000000', K7).severity, 'warn'); // byte 1 b8 RFU
  assert.strictEqual(el('9F66', '00200000', K7).severity, 'warn'); // byte 2 b6 RFU in Kernel 7 (offline PIN in Visa)
  assert.strictEqual(el('9F66', '00008000', K7).severity, 'warn'); // byte 3 b8 RFU in Kernel 7
  assert.strictEqual(el('9F66', '26000080', { kernel: '6' }).severity, 'warn'); // byte 4 is RFU in Kernel 6
  assert.match(el('9F66', '2600', K7).note, /Length 2, expected 4/);
});

test('Card Transaction Qualifiers (9F6C) and AIP (82) in Kernel 7', () => {
  let f = el('9F6C', 'F800', K7);
  assert.strictEqual(bitTexts(f).length, 5);
  assert.ok(!f.severity);
  f = el('9F6C', '0480', K7);
  assert.strictEqual(f.severity, 'warn'); // byte 1 b3 RFU in Kernel 7 (switch interface for cash in Visa)
  assert.ok(bitTexts(f).some((t) => /Consumer Device CVM performed/.test(t)));
  f = el('82', '7C00', K7);
  assert.deepStrictEqual(bitTexts(f), ['SDA supported', 'DDA (fDDA) supported', 'Cardholder verification supported', 'Terminal risk management supported', 'Issuer authentication supported']);
  assert.strictEqual(el('82', '0200', K7).severity, 'warn'); // byte 1 b2 RFU
  assert.strictEqual(el('82', '0001', K7).severity, 'warn');
});

test('Card Authentication Related Data (9F69), Available Offline Spending Amount (9F5D), Partner Proprietary Data (9F7C), DF61', () => {
  let f = el('9F69', '0111223344280000', K7);
  assert.strictEqual(f.value, 'fDDA 01, card UN 11223344');
  assert.match(f.children[2].value, /Go online if the application is expired/);
  assert.ok(!f.severity);
  f = el('9F69', '0011223344000000', K7);
  assert.strictEqual(f.severity, 'warn'); // fDDA version 00 not supported
  f = el('9F69', '01112233440000000102', K7);
  assert.ok(findName(f, /^Bytes 9-10$/));
  assert.strictEqual(el('9F69', '0111223344', K7).severity, 'error');
  assert.strictEqual(el('9F69', '01'.repeat(17), K7).severity, 'warn');
  // Kernel 2 meaning (UDOL) applies when the kernel is unknown, Kernel 7 noted
  assert.match(el('9F69', '0111223344280000').note, /In Kernel 7: Card Authentication Related Data/);

  f = el('9F5D', '000000012345', K7);
  assert.strictEqual(f.value, '123.45');
  assert.match(f.note, /Balance/);
  assert.strictEqual(el('9F5D', '0000000123', K7).severity, 'warn');
  assert.strictEqual(el('9F5D', '0000000123AB', K7).severity, 'error');

  f = el('9F7C', '0104000012344A495331', K7);
  assert.strictEqual(f.value, 'Data ID 01, partner 1234');
  assert.match(f.children[0].value, /JIS II/);
  assert.ok(!f.severity);
  assert.strictEqual(el('9F7C', '0109000012344A495331', K7).severity, 'warn'); // length byte mismatch
  assert.strictEqual(el('9F7C', '0104', K7).severity, 'error');
  assert.strictEqual(el('9F7C', '00'.repeat(33), K7).severity, 'warn');

  f = el('DF61', '40', K7);
  assert.match(f.value, /Offline Data Authentication for online authorisation/);
  assert.strictEqual(el('DF61', '80', K7).severity, 'warn');
  assert.strictEqual(el('9F63', '0102030405', K7).name, 'Product Identification Information');
  assert.ok(!/Product Identification/.test(el('9F63', '0102030405').name)); // Kernel 2 PUNATC otherwise
});

test('commands: Kernel 7 GPO, GET DATA and log READ RECORD only in Kernel 7', () => {
  assert.ok(!/emvc7/.test(insNote(D.decodeCommand(Buffer.from('80A80000028300', 'hex')))));
  let c = D.decodeCommand(Buffer.from('80A80000028300', 'hex'), K7);
  assert.match(insNote(c), /Book C-7 4\.1\.2.*\[emvc7\]/);
  c = D.decodeCommand(Buffer.from('80A80100028300', 'hex'), K7);
  assert.ok(warnings(c).some((w) => /RFU/.test(w)));
  c = D.decodeCommand(Buffer.from('80CA9F5D00', 'hex'), K7);
  assert.match(c.children.find((x) => x.name === 'P1-P2 (tag)').value, /offline balance/);
  assert.match(insNote(c), /emvc7/);
  assert.ok(!/emvc7/.test(insNote(D.decodeCommand(Buffer.from('80CA9F5D00', 'hex')))));
  assert.ok(!/emvc7/.test(insNote(D.decodeCommand(Buffer.from('80CA9F1700', 'hex'), K7))));
  // without a Log Entry in the trace, READ RECORD stays generic
  assert.ok(!/emvc7/.test(insNote(D.decodeCommand(Buffer.from('00B2015C00', 'hex'), K7))));
});

test('GPO response: mandatory data per cryptogram type and AFL checks', () => {
  const cmd = D.parseCommand(Buffer.from('80A80000028300', 'hex'), K7);
  // ARQC without AFL needs Track 2
  let r = D.decodeResponse(Buffer.from('7718820200009F360200019F2701809F2608A1A2A3A4A5A6A7A8' + '9000', 'hex'), cmd, K7);
  assert.match(findName(r, /Mandatory data check/).value, /Missing: 57, 9F10$/);
  assert.match(findName(r, /Mandatory data check/).note, /Table 4-3 \(ARQC without ODA\)/);
  // TC needs AFL
  r = D.decodeResponse(Buffer.from('7718820200009F360200019F2701409F2608A1A2A3A4A5A6A7A8' + '9000', 'hex'), cmd, K7);
  assert.match(findName(r, /Mandatory data check/).value, /Missing: 94, 9F10$/);
  // bad AFL: SFI 0, last record before first, too many ODA records
  r = D.decodeResponse(Buffer.from('772A82027C00940C000101010803020110010102' + '9F360200019F2701409F2608A1A2A3A4A5A6A7A89F100100' + '9000', 'hex'), cmd, K7);
  const afl = findName(r, /AFL check/);
  assert.ok(afl);
  assert.match(afl.value, /entry 1: SFI 0; entry 2: last record before first; entry 3: more ODA records than records/);
  // Format 1 is not used by Kernel 7
  r = D.decodeResponse(Buffer.from('80067C00080101019000', 'hex'), cmd, K7);
  assert.ok(findName(r, /Template check/));
});

test('decode-as "EMV Kernel 7 (C-7) data"', () => {
  const f = D.decodeAs('c7-data', Buffer.from('9F6C0280009F660426000080', 'hex'));
  assert.strictEqual(f.children[0].name, 'Card Transaction Qualifiers (CTQ)');
  assert.strictEqual(f.children[1].name, 'Terminal Transaction Qualifiers (TTQ)');
  assert.match(f.children[1].value, /fDDA version 01 supported/);
});

test('made-up UnionPay (Kernel 7) trace: command names, nested tags, no errors', () => {
  const out = D.decodeTrace(C7_TRACE);
  assert.deepStrictEqual(errors(out), []);
  assert.deepStrictEqual(warnings(out), []);
  const cmds = out.filter((f) => /^Command/.test(f.name));
  assert.strictEqual(cmds.length, 7);
  assert.strictEqual(cmds[2].value, 'GET PROCESSING OPTIONS');
  assert.strictEqual(cmds[5].value, 'READ RECORD (transaction log)');
  [2, 4, 5, 6].forEach((i) => assert.match(insNote(cmds[i]), /Book C-7 .*\[emvc7\]/, cmds[i].name));
  assert.match(findTag(out[3], 'DF61').value, /Offline Data Authentication for online authorisation/);
  assert.match(findTag(out[4], '9F66').value, /fDDA version 01 supported/);
  assert.match(findTag(out[5], '82').value, /DDA \(fDDA\) supported/);
  assert.match(findTag(out[5], '9F6C').value, /Go online if Offline Data Authentication fails/);
  assert.strictEqual(findTag(out[5], '9F5D').value, '90.00');
  assert.strictEqual(findTag(out[7], '9F69').value, 'fDDA 01, card UN 11223344');
  const log = findName(out[11], /^Transaction log record$/);
  assert.deepStrictEqual(log.children.map((c) => c.tag), ['9A', '9F21', '9F02', '5F2A', '9C']);
  assert.strictEqual(findTag(log, '9F02').value, '10.00');
  assert.strictEqual(findTag(out[13], '9F5D').value, '90.00');
});
