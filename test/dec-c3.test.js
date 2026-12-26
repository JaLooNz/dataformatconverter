'use strict';
// EMV Contactless Kernel 3 (Book C-3 v2.12) module: kernel-aware data elements, bit layouts, IDS objects,
// kernel detection and the Kernel 3 commands. All values are invented.
const test = require('node:test');
const assert = require('node:assert');
const Decoder = require('../public/lib/dec-core.js');
const emv = require('../public/lib/dec-emv.js');
const c8 = require('../public/lib/dec-c8.js');
const c2 = require('../public/lib/dec-c2.js');
const c3 = require('../public/lib/dec-c3.js');
const gp = require('../public/lib/dec-gp.js');

const D = Decoder.create([emv, c8, c2, c3, gp]);
const K3 = { kernel: '3' };

function el(tag, hex, opts) { return D.describeElement(tag, hex, undefined, opts || K3); }
function bitTexts(f) { return f.bits.filter((r) => r.set && !r.rfu && (r.mask & (r.mask - 1)) === 0 && !/^Not used/.test(r.text)).map((r) => r.text); }
function walk(f, fn) { (Array.isArray(f) ? f : [f]).forEach((x) => { fn(x); if (x.children) walk(x.children, fn); }); }
function findTag(fields, tag) { let r = null; walk(fields, (x) => { if (!r && x.tag === tag) r = x; }); return r; }
function findName(fields, name) { let r = null; walk(fields, (x) => { if (!r && x.name === name) r = x; }); return r; }
function errors(fields) { const e = []; walk(fields, (x) => { if (x.severity === 'error') e.push(x.name + ': ' + x.note); }); return e; }
function insNote(f) { return f.children.find((c) => c.name === 'INS').note || ''; }

const C3_TRACE = [
  '> 00A404000E325041592E5359532E444446303100',
  '< 6F34840E325041592E5359532E4444463031A522BF0C1F611D4F07A0000000031010500B56495341204352454449548701019F2A0103 9000',
  '> 00A4040007A000000003101000',
  '< 6F418407A0000000031010A536500B56495341204352454449548701019F38189F66049F02069F03069F1A0295055F2A029A039C019F3704BF0C089F5A053108260826 9000',
  '> 80A8000023832136004000000000001000000000000000082600000000000826261226001A2B3C4D00',
  '< 77568202204094041801010057134761739001010010D29122010000000000000F5F3401009F100706011203A000009F260811223344556677889F2701809F360200219F6C0200809F6E04207000009F5D06000000005000 9000',
  '> 00B2011C00',
  '< 70265F24032912319F690701A1B2C3D400809F4B1000112233445566778899AABBCCDDEEFF8F0192 9000',
].join('\n');

test('module shape: id, kernel tags, IDS template, decoder listed', () => {
  assert.strictEqual(c3.id, 'emvc3');
  for (const t of ['82', '8A', '95', '9F07', '9F10', '9F27', '9F5A', '9F5B', '9F5D', '9F66', '9F69', '9F6C', '9F6E', '9F7C', 'D2', 'BF60']) assert.ok(c3.kernelTags['3'][t], t);
  assert.deepStrictEqual(Object.keys(c3.tags), ['BF60']);
  assert.strictEqual(Object.keys(c3.contextTags.BF60).length, 80);
  assert.ok(c3.contextTags.BF60.DFA2);
  const d = D.listDecoders().find((x) => x.id === 'c3-data');
  assert.strictEqual(d.name, 'EMV Kernel 3 (C-3) data');
});

test('Terminal Transaction Qualifiers (9F66)', () => {
  let f = el('9F66', '36004000');
  assert.deepStrictEqual(bitTexts(f), ['EMV mode supported', 'EMV contact chip supported', 'Online PIN supported', 'Signature supported', 'Consumer Device CVM supported']);
  assert.ok(!f.severity);
  f = el('9F66', '29E0C000');
  assert.deepStrictEqual(bitTexts(f), ['EMV mode supported', 'Offline-only reader', 'Offline Data Authentication for Online Authorizations supported',
    'Online cryptogram required', 'CVM required', '(Contact chip) Offline PIN supported', 'Issuer Update Processing supported', 'Consumer Device CVM supported']);
  f = el('9F66', 'A0004000');
  assert.strictEqual(f.severity, 'warn');
  assert.match(f.note, /Mag-stripe mode supported must be 0/);
  f = el('9F66', '20000000');
  assert.strictEqual(f.severity, 'warn');
  assert.match(f.note, /Byte 3 b7/);
  assert.strictEqual(el('9F66', '20104000').severity, 'warn'); // byte 2 b5: RFU
  assert.strictEqual(el('9F66', '20004001').severity, 'warn'); // byte 4: RFU
  assert.match(el('9F66', '200040').note, /expected 4/);
});

test('Card Transaction Qualifiers (9F6C) and Card Authentication Related Data (9F69)', () => {
  assert.deepStrictEqual(bitTexts(el('9F6C', 'C0C0')), ['Online PIN required', 'Signature required', 'Consumer Device CVM performed', 'Card supports Issuer Update Processing at the POS']);
  assert.deepStrictEqual(bitTexts(el('9F6C', '3E00')), ['Go online if Offline Data Authentication fails and reader is online capable',
    'Switch interface if Offline Data Authentication fails and reader supports contact chip', 'Go online if application expired',
    'Switch interface for cash transactions', 'Switch interface for cashback transactions']);
  assert.strictEqual(el('9F6C', '0100').severity, 'warn'); // b1 RFU in Book C-3
  let f = el('9F69', '01A1B2C3D48000');
  assert.strictEqual(f.value, 'fDDA version 01; CTQ Online PIN required');
  assert.strictEqual(f.children[1].hex, 'A1B2C3D4');
  assert.strictEqual(f.children[2].tag, '9F6C');
  f = el('9F69', '02A1B2C3D40000AABB');
  assert.strictEqual(f.severity, 'warn');
  assert.strictEqual(f.children[3].name, 'Additional data');
  assert.strictEqual(el('9F69', '01A1B2C3D4').severity, 'error');
});

test('AIP, CID, AUC, TVR in Kernel 3', () => {
  let f = el('82', '2060');
  assert.deepStrictEqual(bitTexts(f), ['DDA supported for EMV mode (fDDA)', 'Mobile phone', 'Contactless transaction']);
  f = el('82', '3F00'); // bits not used by Kernel 3: not RFU, not listed
  assert.strictEqual(f.value, 'DDA supported for EMV mode (fDDA)');
  assert.ok(!f.severity);
  assert.strictEqual(el('82', '4000').severity, 'warn');
  assert.strictEqual(el('82', '0080').severity, 'warn');
  assert.match(el('82', '0080').note, /Mag-stripe/);
  assert.strictEqual(el('9F27', '80').value, 'Cryptogram type: ARQC');
  assert.strictEqual(el('9F27', '4F').value, 'Cryptogram type: TC');
  assert.strictEqual(el('9F27', '10').severity, 'warn');
  assert.strictEqual(el('9F27', 'C0').severity, 'warn');
  assert.deepStrictEqual(bitTexts(el('9F07', 'C2C0')), ['Valid for domestic cash transactions', 'Valid for international cash transactions', 'Valid at ATMs', 'Domestic cashback allowed', 'International cashback allowed']);
  assert.strictEqual(el('9F07', '0100').severity, 'warn');
  assert.ok(!el('95', '0000000000').severity);
  f = el('95', '0000008000');
  assert.strictEqual(f.severity, 'warn');
  assert.match(f.note, /Kernel 3 does not use the TVR/);
});

test('Issuer Application Data: byte 5 cryptogram type, Visa formats', () => {
  let f = el('9F10', '06011203A00000');
  assert.match(f.value, /Visa IAD format 0\/1\/3.*GPO cryptogram \(byte 5 b6-b5\): ARQC/);
  f = el('9F10', '06011203900000');
  assert.match(f.value, /GPO cryptogram \(byte 5 b6-b5\): TC/);
  f = el('9F10', '0601120380');
  assert.match(f.value, /AAC/);
  f = el('9F10', '06011203B00000');
  assert.strictEqual(f.severity, 'warn'); // 11 = RFU
  f = el('9F10', '0601');
  assert.strictEqual(f.severity, 'warn');
  assert.match(f.note, /byte 5/);
  f = el('9F10', '1F' + '22' + '01' + '00'.repeat(29));
  assert.match(f.value, /Visa IAD format 2/);
  assert.match(el('9F10', '00'.repeat(33)).note, /expected up to 32/);
});

test('Form Factor Indicator, AOSA, Program ID, CED, Issuer Script Results, ARC', () => {
  let f = el('9F6E', '23880000');
  assert.match(f.value, /^Payment Transaction Technology: Proximity contactless interface using ISO 14443 \(including NFC\); Version number: 1; Form factor: Consumer mobile phone$/);
  assert.match(f.children[0].note, /Outside Book C-3/);
  assert.deepStrictEqual(bitTexts(f.children[1]), ['Passcode capable', 'Two-way messaging']);
  assert.strictEqual(el('9F6E', '20000001').severity, 'warn'); // technology 1: RFU
  assert.strictEqual(el('9F6E', '20000010').severity, 'warn'); // byte 4 b5 RFU
  assert.strictEqual(el('9F6E', '082600011234').severity, 'error'); // not 4 bytes (Kernel 2 Third Party Data shape)
  assert.strictEqual(el('9F5D', '000000012345').value, '123.45');
  assert.strictEqual(el('9F5D', '0000000123').severity, 'warn');
  assert.strictEqual(el('9F5A', '3108260826').value, '3108260826');
  assert.match(el('9F7C', '0102').note, /proprietary issuer/);
  assert.strictEqual(el('9F7C', '00'.repeat(33)).severity, 'warn');
  f = el('9F5B', '2100000000' + '1F11223344');
  assert.strictEqual(f.value, 'Issuer Script processing successful, command 1; Issuer Script processing failed, command 15 or above');
  assert.strictEqual(f.children[0].children[1].value, 'not available (zero filled)');
  assert.strictEqual(el('9F5B', '20').value, 'Issuer Script processing successful, sequence not specified');
  assert.strictEqual(el('9F5B', '2000').severity, 'error');
  assert.strictEqual(el('9F5B', '30').severity, 'warn');
  assert.strictEqual(el('8A', '5931').value, 'Y1: Offline approved (reader generated)');
  assert.strictEqual(el('8A', '5A33').value, 'Z3: Unable to go online (offline declined) (reader generated)');
  assert.strictEqual(el('8A', '3030').value, '00: issuer approval');
  assert.strictEqual(el('8A', '3032').value, '02: issuer referral');
  assert.strictEqual(el('8A', '3035').value, '05: issuer decline');
});

test('Integrated Data Storage: IDS Directory (D2) and IDS Record Update Template (BF60)', () => {
  const hdr = '11' + '4761739001010010FFFF' + '01' + '2912' + '02' + '58';
  const e1 = '01' + 'A1A2A3A4' + '0102030405' + '81' + '0007';
  const e2 = '02' + '00000000' + '0000000000' + '00' + '0000';
  let f = el('D2', hdr + e1 + e2);
  assert.strictEqual(f.value, '2 entries');
  assert.match(f.children[0].value, /Format 1, SFI 11, 2 record\(s\)/);
  assert.match(f.children[0].children[0].value, /long term IDS record available/);
  assert.strictEqual(f.children[0].children[1].value, '4761739001010010');
  assert.strictEqual(f.children[1].value, 'record 1, Short Term, locked');
  assert.strictEqual(f.children[1].children[4].value, '7');
  assert.strictEqual(f.children[2].value, 'record 2, Inactive, unlocked');
  assert.strictEqual(el('D2', hdr + '01').severity, 'warn');
  // BF60 content: DFx0..DFx4
  const attrs = '03' + 'A1A2A3A4' + '02' + '271231' + '00'.repeat(8) + '11'.repeat(8);
  const bf = 'DF10' + '19' + attrs + 'DF11' + '01' + '04' + 'DF12' + '03' + 'AABBCC' + 'DF13' + '01' + '20' + 'DF14' + '05' + '0102030405';
  const r = D.describeTlv('BF60' + (bf.length / 2).toString(16).toUpperCase() + bf);
  const t = r[0];
  assert.strictEqual(t.name, 'Integrated Data Storage Record Update Template');
  assert.deepStrictEqual(t.children.map((c) => c.name), ['IDS Record Attributes (set 1)', 'IDS Record Offset (set 1)', 'New IDS Record Data (set 1)', 'IDS Operator Data Length (set 1)', 'IDS Operator Proprietary Data (set 1)']);
  assert.strictEqual(t.children[0].value, 'record 3, Long Term');
  assert.strictEqual(t.children[0].children[3].value, '2027-12-31');
  assert.strictEqual(t.children[1].value, 'byte 4 of the IDS Operator Data');
  assert.strictEqual(t.children[3].value, '32 bytes');
  assert.deepStrictEqual(errors(r), []);
});

test('kernel-specific meanings: Kernel 3 vs Kernel 2 vs unknown', () => {
  assert.strictEqual(el('9F5D', '000000005000').name, 'Available Offline Spending Amount (AOSA)');
  assert.strictEqual(el('9F5D', '010101', { kernel: '2' }).name, 'Application Capabilities Information');
  assert.strictEqual(el('9F6E', '20700000').name, 'Form Factor Indicator (FFI)');
  assert.strictEqual(el('9F6E', '0826000130300A', { kernel: '2' }).name, 'Third Party Data');
  assert.strictEqual(el('9F7C', '0102').name, 'Customer Exclusive Data (CED)');
  assert.strictEqual(el('9F7C', '00'.repeat(20), { kernel: '2' }).name, 'Merchant Custom Data');
  assert.strictEqual(el('9F5B', '20').name, 'Issuer Script Results');
  assert.strictEqual(el('9F5B', 'DF6008', { kernel: '2' }).name, 'DSDOL');
  // unknown kernel: generic definition, with the Kernel 3 alternative in a note
  const g = D.describeElement('9F6C', '8000');
  assert.match(g.note, /In Kernel 3: Card Transaction Qualifiers \(CTQ\) = Online PIN required/);
});

test('kernel detection: EXTENDED GET PROCESSING OPTIONS and BF60', () => {
  const egpo = D.parseCommand('80E00000' + '0A' + '8302AABB' + 'BF6003DF1300' + '00');
  assert.strictEqual(c3.detectKernel({ command: egpo, history: [] }), '3');
  assert.strictEqual(c3.detectKernel({ data: Buffer.from('BF6003DF1300', 'hex') }), '3');
  assert.strictEqual(c3.detectKernel({ data: Buffer.from('9F6602AABB', 'hex') }), null);
  assert.strictEqual(c3.detectKernel({ command: D.parseCommand('80E0000002AABB'), history: [] }), null);
});

test('commands: GPO and EGPO in Kernel 3', () => {
  let f = D.decodeCommand('80A80000028300' + '00', K3);
  assert.match(insNote(f), /Book C-3 5\.2\.1/);
  assert.strictEqual(findTag(f, '83').value, 'empty (no PDOL)');
  f = D.decodeCommand('80A800000412345678' + '00', K3);
  assert.ok(errors(f).some((e) => /Command Template 83/.test(e)));
  assert.ok(!/Book C-3/.test(insNote(D.decodeCommand('80A8000002830000', { kernel: '2' }))));
  // status words
  const gpo = D.parseCommand('80A8000002830000', K3);
  let r = D.decodeResponse('6986', gpo, K3);
  assert.match(JSON.stringify(r), /Try Again \(see phone/);
  r = D.decodeResponse('6984', gpo, K3);
  assert.match(JSON.stringify(r), /Try Another Interface/);
  // format 1 response: not supported by Kernel 3
  r = D.decodeResponse('800620401801010090 00'.replace(/ /g, ''), gpo, K3);
  assert.match(findName(r, 'Template check').note, /Format 2/);
  // disposition from IAD byte 5 when no CID
  r = D.decodeResponse('770E' + '9F100706011203A00000' + '82022000' + '9000', gpo, K3);
  assert.match(findName(r, 'Card transaction disposition').value, /^ARQC from IAD byte 5/);
  assert.match(findName(r, 'Card data check').value, /9F36, 9F26, 57/);
  // EGPO
  f = D.decodeCommand('80E00000' + '14' + '8302AABB' + 'BF600D' + 'DF0006' + '0101020304' + '00' + 'DF130100' + '00', K3);
  assert.match(insNote(f), /Book C-3 D\.4/);
  const tpl = findName(f, 'IDS Record Update Template');
  assert.ok(tpl);
  assert.strictEqual(tpl.children[0].tag, 'BF60');
  f = D.decodeCommand('80E000000483024142' + '00', K3);
  assert.strictEqual(findName(f, 'IDS Record Update Template').severity, 'warn');
  assert.match(insNote(D.decodeCommand('80E00000' + '0A' + '8302AABB' + 'BF6003DF1300' + '00')), /Book C-3 D\.4/); // unknown kernel, EGPO shape
  assert.ok(!/Book C-3/.test(insNote(D.decodeCommand('80E0000002AABB'))));
});

test('made-up Visa qVSDC trace decodes without errors with the Kernel 3 meanings', () => {
  const out = D.decodeTrace(C3_TRACE);
  assert.deepStrictEqual(errors(out), []);
  const cmds = out.filter((f) => /^Command/.test(f.name));
  assert.match(insNote(cmds[2]), /Book C-3/);
  const pd = findTag(cmds[2], '83');
  assert.strictEqual(pd.children[0].name, 'Terminal Transaction Qualifiers (TTQ)');
  assert.strictEqual(pd.children.length, 9);
  assert.strictEqual(findTag(out, '9F6E').name, 'Form Factor Indicator (FFI)');
  assert.strictEqual(findTag(out, '9F5D').value, '50.00');
  assert.match(findTag(out, '9F10').value, /GPO cryptogram \(byte 5 b6-b5\): ARQC/);
  assert.strictEqual(findName(out, 'Card transaction disposition').value, 'ARQC from CID (9F27)');
  assert.strictEqual(findTag(out, '9F69').children[2].value, 'Consumer Device CVM performed');
  assert.ok(!findName(out, 'Card data check'));
});

test('stand-alone decoder c3-data uses the Kernel 3 meanings', () => {
  const f = D.decodeAs('c3-data', '9F6604360040009F5D06000000001000');
  assert.strictEqual(f.children[0].name, 'Terminal Transaction Qualifiers (TTQ)');
  assert.strictEqual(f.children[1].value, '10.00');
});
