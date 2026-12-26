'use strict';
// EMV Contactless Kernel 5 (JCB, Book C-5) module: kernel-specific tag meanings, bit layouts, enumerations,
// configuration decoders, kernel detection and the Kernel 5 GPO / GENERATE AC. All values are invented.
const test = require('node:test');
const assert = require('node:assert');
const Decoder = require('../public/lib/dec-core.js');
const emv = require('../public/lib/dec-emv.js');
const c8 = require('../public/lib/dec-c8.js');
const c5 = require('../public/lib/dec-c5.js');
const gp = require('../public/lib/dec-gp.js');
const iso14443 = require('../public/lib/dec-14443.js');

const D = Decoder.create([emv, c8, c5, gp, iso14443]);
const D5 = Decoder.create([emv, c5]); // no Kernel 8 module: Kernel 5 detection from the PDOL only

function el(tag, hex, kernel) { return D.describeElement(tag, hex, undefined, { kernel: kernel === undefined ? '5' : kernel }); }
function bitTexts(f) { return f.bits.filter((r) => r.set && !r.rfu && (r.mask & (r.mask - 1)) === 0).map((r) => r.text); }
function walk(f, fn) { (Array.isArray(f) ? f : [f]).forEach((x) => { fn(x); if (x.children) walk(x.children, fn); }); }
function findTag(fields, tag) { let r = null; walk(fields, (x) => { if (!r && x.tag === tag) r = x; }); return r; }
function findName(fields, name) { let r = null; walk(fields, (x) => { if (!r && x.name === name) r = x; }); return r; }
function problems(fields) { const e = []; walk(fields, (x) => { if (x.severity === 'error' || x.severity === 'warn') e.push(x.name + ': ' + x.note); }); return e; }
function insNote(f) { return f.children.find((c) => c.name === 'INS').note || ''; }

// Invented Kernel 5 EMV Mode transaction: PPSE (Kernel Identifier 05), PDOL with 9F52 / 9F53, GPO
// Format 2, two records, first GENERATE AC (ARQC) with Cardholder Verification Status and Issuer Update.
const C5_TRACE = [
  '> 00A404000E325041592E5359532E444446303100',
  '< 6F32840E325041592E5359532E4444463031A520BF0C1D611B4F07A000000065101050095445535420434152448701019F2A0105 9000',
  '> 00A4040007A000000065101000',
  '< 6F278407A0000000651010A51C500854455354204A43428701019F380C9F52019F53039F35019F1A02 9000',
  '> 80A800000983070270800022039200',
  '< 770A82023980940410010200 9000',
  '> 00B2011400',
  '< 70545A0835401234567890165F24032712318C189F02069F03069F1A0295055F2A029A039C019F37049F53039F6E04210600009F7C0820039200000000009F0D0500000000009F0E0500000000009F0F050000000000 9000',
  '> 00B2021400',
  '< 702757133540123456789016D27122010000000000000F5F200F544553542F43415244484F4C444552 9000',
  '> 80AE80002000000000250000000000000003920000000000039226122500A1B2C3D470800000',
  '< 77289F2701809F360200019F260888776655443322119F5001319F10090F01020304050607089F600101 9000',
].join('\n');

// Invented Kernel 5 Legacy Mode transaction: no 9F52 in the PDOL, Format 1 responses.
const C5_LEGACY = [
  '> 00A404000E325041592E5359532E444446303100',
  '< 6F32840E325041592E5359532E4444463031A520BF0C1D611B4F07A000000065101050095445535420434152448701019F2A0105 9000',
  '> 00A4040007A000000065101000',
  '< 6F1B8407A0000000651010A510500854455354204A43429F38039F1A02 9000',
  '> 80A80000048302039200',
  '< 8006180008010100 9000',
  '> 00B2010C00',
  '< 701B5A0835401234567890165F24032712318C099F02069F37049F1A02 9000',
  '> 80AE80000C000000002500A1B2C3D4039200',
  '< 801380000211223344556677880102030405060708 9000',
].join('\n');

test('module shape: id, tags, kernel tags, dictionary, decoders', () => {
  assert.strictEqual(c5.id, 'emvc5');
  for (const t of ['82', '95', '9F0D', '9F34', '9F50', '9F52', '9F53', '9F5F', '9F60', '9F6E', '9F7C', 'DF72']) assert.ok(c5.kernelTags['5'][t], t);
  assert.deepStrictEqual(Object.keys(c5.tags).sort(), ['9F52', '9F60', 'DF73']);
  assert.ok(Object.keys(c5.dictionary).length >= 80);
  const ids = D.listDecoders().map((d) => d.id);
  for (const id of ['c5-data', 'c5-combination-options', 'c5-tip-static']) assert.ok(ids.includes(id), id);
});

test('AIP (82) in Kernel 5: EMV Mode / Legacy Mode', () => {
  let f = el('82', '3980');
  assert.deepStrictEqual(bitTexts(f), ['DDA supported', 'Cardholder verification is supported', 'Terminal risk management is to be performed', 'CDA supported', 'EMV Mode has been selected']);
  f = el('82', '5C00');
  assert.deepStrictEqual(bitTexts(f), ['SDA supported', 'Cardholder verification is supported', 'Terminal risk management is to be performed', 'Issuer authentication is supported']);
  assert.match(f.value, /Legacy Mode card/);
  assert.strictEqual(el('82', '3981').severity, 'warn'); // byte 2 RFU
  assert.strictEqual(el('82', 'B980').severity, 'warn'); // byte 1 b8 RFU
});

test('TVR (95) and IACs in Kernel 5', () => {
  let f = el('95', 'A400941874');
  assert.deepStrictEqual(bitTexts(f), ['Offline data authentication was not performed', 'ICC data missing', 'CDA failed',
    'Cardholder verification was not successful', 'PIN entry required and PIN pad not present or not working', 'Online PIN entered',
    'Transaction selected randomly for online processing', 'Merchant forced transaction online',
    'Issuer authentication failed', 'Script processing failed before final GENERATE AC', 'Script processing failed after final GENERATE AC', 'CA public key missing']);
  assert.ok(!f.severity);
  assert.strictEqual(el('95', '0000200000').severity, 'warn'); // PIN Try Limit exceeded is not applicable
  assert.match(el('95', '0000200000').note, /not applicable/);
  assert.strictEqual(el('95', '0000000080').severity, 'warn'); // Default TDOL used is not applicable
  assert.strictEqual(el('95', '0000000002').severity, 'warn'); // RFU
  assert.match(el('9F0E', '0000000004').value, /CA public key missing/);
  assert.match(el('9F0F', '0000000004').note, /sends the transaction online/);
  // generic layout without a kernel: byte 5 b3 is not "CA public key missing"
  const g = el('95', '0000000004', null);
  assert.ok(!/CA public key missing/.test(g.value || ''));
  assert.match(g.note, /In Kernel 5: Terminal Verification Results = CA public key missing/);
});

test('Cardholder Verification Status (9F50) and CVM Results (9F34)', () => {
  assert.strictEqual(el('9F50', '00').value, 'CVM: No CVM required; CDCVM selected: No CDCVM performed');
  assert.strictEqual(el('9F50', '10').value, 'CVM: Signature (paper) to be performed; CDCVM selected: No CDCVM performed');
  assert.match(el('9F50', '20').value, /Online enciphered PIN/);
  assert.strictEqual(el('9F50', '31').value, 'CVM: CDCVM successfully performed; CDCVM selected: Confirmation code entered on the mobile device');
  assert.strictEqual(el('9F50', '40').severity, 'warn'); // RFU CVM
  assert.strictEqual(el('9F50', '01').severity, 'warn'); // CDCVM method without CDCVM
  assert.strictEqual(el('9F50', '32').severity, 'warn'); // RFU CDCVM method
  assert.strictEqual(el('9F50', '80').severity, 'warn'); // RFU bit
  assert.strictEqual(el('9F50', '0000').severity, 'warn');
  let f = el('9F34', '1F0002');
  assert.strictEqual(f.value, 'No CVM required; Always; Successful');
  assert.match(f.note, /Outcome CVM No CVM/);
  assert.match(el('9F34', '010002').note, /Confirmation Code Verified/);
  assert.match(el('9F34', '1E0000').value, /^Signature; Always; Unknown/);
  assert.match(el('9F34', '3F0000').note, /N\/A/);
  assert.strictEqual(el('9F34', '420000').severity, 'warn');
  assert.strictEqual(el('9F34', '020001').severity, 'warn'); // result 01 (failed) is not used by Kernel 5
  // 9F50 is an offline balance elsewhere
  assert.ok(!/Cardholder Verification Status/.test(el('9F50', '31', null).name));
});

test('Device Information (9F6E), Issuer Update Parameter (9F60), Terminal Compatibility Indicator (9F52)', () => {
  assert.strictEqual(el('9F6E', '21060000').value, 'Device factor version: 001; Device factor type: Smart phone; SE type: Cloud SE (HCE)');
  assert.strictEqual(el('9F6E', '20010000').value, 'Device factor version: 001; Device factor type: Card; SE type: IC chip');
  assert.match(el('9F6E', '28030000').value, /Tablet; SE type: Embedded SIM/);
  assert.strictEqual(el('9F6E', '29010000').severity, 'warn'); // RFU device type
  assert.strictEqual(el('9F6E', '41010000').severity, 'warn'); // RFU version
  assert.strictEqual(el('9F6E', '21010001').severity, 'warn'); // bytes 3-4 RFU
  assert.strictEqual(el('9F6E', '210100').severity, 'warn');
  assert.match(el('9F60', '00').value, /Not expected/);
  assert.match(el('9F60', '01').value, /present and hold/);
  assert.match(el('9F60', '02').value, /two presentments/);
  assert.strictEqual(el('9F60', '03').severity, 'warn');
  assert.strictEqual(el('9F60', '04').severity, 'warn');
  assert.strictEqual(el('9F52', '02').value, 'EMV Mode supported (fixed to 1)');
  assert.match(el('9F52', '00').note, /reset value/);
  assert.strictEqual(el('9F52', '03').severity, 'warn');
  assert.strictEqual(el('9F52', '06').severity, 'warn');
  // unique tags: defined globally (wins once no earlier module defines the tag)
  const g = Decoder.create([c5, emv]);
  assert.match(g.describeElement('9F60', '02').value, /two presentments/);
  assert.match(g.describeElement('DF73', 'AB'.repeat(50)).value, /50 bytes/);
});

test('Terminal Interchange Profile (9F53 dynamic, static configuration) and Combination Options', () => {
  let f = el('9F53', 'F78000');
  assert.deepStrictEqual(bitTexts(f), ['CVM required by reader', 'Signature supported', 'Online PIN supported', 'CDCVM supported', 'Reader is a transit reader',
    'EMV contact chip supported', 'Contact chip offline PIN supported', 'Issuer Update supported']);
  assert.ok(!f.severity);
  assert.deepStrictEqual(bitTexts(el('9F53', '300000')), ['Online PIN supported', 'CDCVM supported']);
  assert.strictEqual(el('9F53', '080000').severity, 'warn');
  assert.strictEqual(el('9F53', '000001').severity, 'warn');
  assert.match(el('9F53', '708000', null).note, /In Kernel 5: Terminal Interchange Profile/);
  f = D.decodeAs('c5-tip-static', 'F00000');
  assert.match(f.note, /not applicable to the static profile/);
  assert.strictEqual(D.decodeAs('c5-tip-static', '7000').severity, 'warn');
  f = D.decodeAs('c5-combination-options', '7B00');
  assert.deepStrictEqual(bitTexts(f), ['Status Check supported', 'Offline data authentication supported', 'Exception file check required',
    'Random transaction selection supported', 'EMV Mode supported (fixed to 1)', 'Legacy Mode supported']);
  assert.ok(!f.severity);
  assert.strictEqual(D.decodeAs('c5-combination-options', '0100').severity, 'warn'); // EMV Mode bit fixed to 1
  assert.strictEqual(D.decodeAs('c5-combination-options', '0600').severity, 'warn'); // b3 fixed to 0
  assert.strictEqual(D.decodeAs('c5-combination-options', '0201').severity, 'warn'); // byte 2 RFU
});

test('Partner Discretionary Data (9F7C), Offline Balance (9F5F), transit data', () => {
  let f = el('9F7C', '1734560000ABCDEF');
  assert.strictEqual(f.children[0].value, '1: Japanese issuer');
  assert.strictEqual(f.children[1].value, '7');
  assert.strictEqual(f.children[2].name, 'Company Code');
  assert.strictEqual(f.children[2].value, '3456');
  f = el('9F7C', '20039200');
  assert.strictEqual(f.children[2].name, 'Country Code');
  assert.match(f.children[2].value, /392 Japan/);
  assert.ok(!f.severity);
  assert.strictEqual(el('9F7C', '2500').severity, 'warn'); // category must be 0 for type 2
  assert.strictEqual(el('9F7C', '00000000000001').severity, 'warn'); // all zero for type 0
  assert.strictEqual(el('9F7C', '50').severity, 'warn'); // RFU type
  assert.strictEqual(el('9F7C', '00'.repeat(33)).severity, 'warn');
  assert.strictEqual(el('9F5F', '000000012345').value, '123.45');
  assert.strictEqual(el('9F5F', '0000000123').severity, 'warn');
  assert.match(el('DF72', '00'.repeat(16)).value, /16 bytes/);
  assert.strictEqual(el('DF72', '0011').severity, 'warn');
});

test('c5-data decoder: Kernel 5 meanings, Annex B length rules, transaction types', () => {
  const f = D.decodeAs('c5-data', '82023980' + '9F500131' + '9C0103' + '9F5201' + '02' + '9F1A0103');
  assert.match(findTag(f.children, '82').value, /EMV Mode has been selected/);
  assert.match(findTag(f.children, '9F50').value, /CDCVM successfully performed/);
  assert.match(findTag(f.children, '9C').note, /only 00, 01, 09 and 20/);
  assert.match(findTag(f.children, '9F1A').note, /Kernel 5: length 1, expected 2/);
  assert.ok(!findTag(f.children, '9F52').severity);
});

test('kernel detection: PDOL asking for 9F52 / 9F53 (3 bytes)', () => {
  assert.strictEqual(c5.detectKernel({ data: '9F38039F5201' }), '5');
  assert.strictEqual(c5.detectKernel({ data: '9F38069F35019F5303' }), '5');
  assert.strictEqual(c5.detectKernel({ data: '9F38039F5301' }), null); // Kernel 2 Transaction Category Code
  assert.strictEqual(c5.detectKernel({ data: '82023980' }), null);
  const t = C5_TRACE.split('\n').slice(2).join('\n'); // no PPSE
  const r = D5.decodeTrace(t);
  assert.match(insNote(r[2]), /\[emvc5\]/);
  assert.match(findTag(r[3], '82').value, /EMV Mode has been selected/);
});

test('commands: Kernel 5 GPO / GENERATE AC mode and mandatory data checks', () => {
  assert.strictEqual(D.parseCommand('80A8000002830000').moduleId, 'emv');
  assert.strictEqual(D.parseCommand('80A8000002830000', { kernel: '5' }).moduleId, 'emvc5');
  assert.ok(!D.findCommands('80AE8000020000', { kernel: '4' }).some((x) => x.moduleId === 'emvc5'));
  const gpo = D.parseCommand('80A8000002830000', { kernel: '5' });
  let r = D.decodeResponse('8006398008010100' + '9000', gpo);
  assert.match(findName(r.children, 'Mode check').value, /EMV Mode in Format 1/);
  r = D.decodeResponse('770A82023900940408010100' + '9000', gpo);
  assert.match(findName(r.children, 'Mode check').value, /Legacy Mode in Format 2/);
  r = D.decodeResponse('6A80', gpo);
  assert.match(JSON.stringify(r), /incorrectly formatted/);
  const gac = D.parseCommand('80AE9000020000', { kernel: '5' }); // ARQC + CDA
  r = D.decodeResponse('77119F2701809F360200019F10050102030405' + '9000', gac);
  assert.match(findName(r.children, 'Mandatory data check').value, /9F4B, 9F50/);
  r = D.decodeResponse('6986', gac);
  assert.match(JSON.stringify(r), /CDCVM required/);
  r = D.decodeResponse('6984', gac);
  assert.match(JSON.stringify(r), /contact chip/);
  r = D.decodeResponse('800D80000111223344556677880102' + '9000', gac);
  assert.match(findName(r.children, 'Length check').note, /19 bytes/);
  const aac = D.parseCommand('80AE0000020000', { kernel: '5' });
  r = D.decodeResponse('77149F2701009F360200019F26081122334455667788' + '9000', aac);
  assert.ok(!findName(r.children, 'Mandatory data check'));
});

test('made-up Kernel 5 EMV Mode trace decodes without errors', () => {
  const r = D.decodeTrace(C5_TRACE);
  assert.strictEqual(r.length, 12);
  assert.deepStrictEqual(problems(r), []);
  assert.match(insNote(r[4]), /\[emvc5\]/);
  assert.match(insNote(r[10]), /\[emvc5\]/);
  const gpoData = findTag(r[4].children, '83');
  assert.match(gpoData.note, /EMV Mode card/);
  assert.match(findTag(gpoData.children, '9F53').value, /CDCVM supported/);
  assert.match(findTag(r[7], '9F6E').value, /Smart phone/);
  assert.match(findTag(r[7], '9F7C').value, /Non-Japanese issuer/);
  assert.strictEqual(findName(r[10].children, 'Data').children.length, 9); // split with CDOL1
  assert.match(findTag(r[11], '9F50').value, /Confirmation code/);
  assert.match(findTag(r[11], '9F60').value, /present and hold/);
});

test('made-up Kernel 5 Legacy Mode trace decodes without errors', () => {
  const r = D.decodeTrace(C5_LEGACY);
  assert.deepStrictEqual(problems(r), []);
  assert.match(findTag(r[4].children, '83').note, /Legacy card/);
  assert.match(findTag(r[5], '82').value, /Legacy Mode card/);
  const f1 = findTag(r[9], '80');
  assert.strictEqual(f1.value, 'Legacy Mode');
  assert.deepStrictEqual(f1.children.map((c) => c.tag), ['9F27', '9F36', '9F26', '9F10']);
});
