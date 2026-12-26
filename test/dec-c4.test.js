'use strict';
// EMV Contactless Kernel 4 (American Express, Book C-4) module: kernel-specific tag meanings, bit layouts,
// enumerations, kernel detection and the Kernel 4 GPO / GENERATE AC. All values are invented.
const test = require('node:test');
const assert = require('node:assert');
const Decoder = require('../public/lib/dec-core.js');
const emv = require('../public/lib/dec-emv.js');
const c8 = require('../public/lib/dec-c8.js');
const c4 = require('../public/lib/dec-c4.js');
const gp = require('../public/lib/dec-gp.js');
const iso14443 = require('../public/lib/dec-14443.js');

const D = Decoder.create([emv, c8, c4, gp, iso14443]);
const D4 = Decoder.create([emv, c4]); // no Kernel 8 module: Kernel 4 detection from the PDOL only

function el(tag, hex, kernel) { return D.describeElement(tag, hex, undefined, { kernel: kernel === undefined ? '4' : kernel }); }
function bitTexts(f) { return f.bits.filter((r) => r.set && !r.rfu && (r.mask & (r.mask - 1)) === 0).map((r) => r.text); }
function walk(f, fn) { (Array.isArray(f) ? f : [f]).forEach((x) => { fn(x); if (x.children) walk(x.children, fn); }); }
function findTag(fields, tag) { let r = null; walk(fields, (x) => { if (!r && x.tag === tag) r = x; }); return r; }
function findName(fields, name) { let r = null; walk(fields, (x) => { if (!r && x.name === name) r = x; }); return r; }
function problems(fields) { const e = []; walk(fields, (x) => { if (x.severity === 'error' || x.severity === 'warn') e.push(x.name + ': ' + x.note); }); return e; }
function insNote(f) { return f.children.find((c) => c.name === 'INS').note || ''; }

// Invented Kernel 4 contactless transaction: PPSE (Kernel Identifier 04), SELECT with a PDOL asking for
// 9F35 and 9F6E, GPO with Mobile CVM Results, one record, GENERATE AC (ARQC).
const C4_TRACE = [
  '> 00A404000E325041592E5359532E444446303100',
  '< 6F32840E325041592E5359532E4444463031A520BF0C1D611B4F07A000000025010950095445535420434152448701019F2A0104 9000',
  '> 00A4040007A000000025010900',
  '< 6F288407A0000000250109A51D50095445535420414D45588701019F380C9F35019F6E049F02069F3704 9000',
  '> 80A8000011830F229CE040030000000010001122334400',
  '< 7710820219C09404080101009F7103010302 9000',
  '> 00B2010C00',
  '< 70715A08374245455400126F5F24032712315F3401008C159F02069F03069F1A0295055F2A029A039C019F37049F70023C008E0C000000000000000001031F009F0D0500000000009F0E0500000000009F0F0500000000009F080200019F5A064D454D4230319F5B0A30303132333435363738 9000',
  '> 80AE80001D000000001000000000000000084000000000000840261225001122334400',
  '< 771F9F2701809F360200129F260811223344556677889F10080801320400112233 9000',
].join('\n');

test('module shape: id, tags, kernel tags, dictionary, decoders', () => {
  assert.strictEqual(c4.id, 'emvc4');
  for (const t of ['82', '95', '9F35', '9F6D', '9F6E', '9F70', '9F71', '8E', '9F34', '8A', '91', '9F50', '9F5A', '9F5B']) assert.ok(c4.kernelTags['4'][t], t);
  assert.deepStrictEqual(Object.keys(c4.tags).sort(), ['9F67', '9F6D']);
  assert.ok(Object.keys(c4.dictionary).length >= 75);
  for (const t of Object.keys(c4.dictionary)) assert.strictEqual(t, t.toUpperCase());
  const ids = D.listDecoders().map((d) => d.id);
  assert.ok(ids.includes('c4-data') && ids.includes('c4-tvr'));
});

test('AIP (82) in Kernel 4', () => {
  let f = el('82', '19C0');
  assert.deepStrictEqual(bitTexts(f), ['Cardholder verification supported', 'Terminal risk management is to be performed', 'CDA supported',
    'EMV and mag-stripe modes supported', 'Contactless Mobile supported']);
  assert.ok(!f.severity);
  f = el('82', '1DE0');
  assert.ok(bitTexts(f).includes('Issuer authentication supported'));
  assert.ok(bitTexts(f).includes('Host Card Emulation (HCE) supported'));
  f = el('82', '5980');
  assert.strictEqual(f.severity, 'warn'); // SDA is not used by Kernel 4
  assert.match(f.note, /only CDA/);
  assert.match(el('82', '1900').note, /mag-stripe mode only/);
  assert.strictEqual(el('82', '1981').severity, 'warn'); // RFU bit
  assert.match(el('82', '19').note, /expected 2/);
});

test('TVR (95) and IACs in Kernel 4: Mobile CVM Try Limit exceeded', () => {
  let f = el('95', '8200200800');
  assert.deepStrictEqual(bitTexts(f), ['Offline data authentication was not performed', 'SDA selected', 'Mobile CVM Try Limit exceeded', 'Merchant forced transaction online']);
  f = el('95', '0008001440');
  assert.deepStrictEqual(bitTexts(f), ['New card', 'Transaction selected randomly for online processing', 'Issuer authentication was unsuccessful']);
  assert.strictEqual(el('95', '0800000000').severity, 'warn'); // byte 1 b4 RFU
  assert.match(el('9F0E', '0000200000').value, /Mobile CVM Try Limit exceeded/);
  assert.match(el('9F0F', '0000000800').value, /Merchant forced/);
  // generic meaning without a kernel, Kernel 4 alternative in the note
  const g = el('95', '0000200000', null);
  assert.match(g.value, /PIN Try Limit exceeded/);
  assert.match(g.note, /In Kernel 4: Terminal Verification Results = Mobile CVM Try Limit exceeded/);
  assert.strictEqual(D.decodeAs('c4-tvr', '0000200000').value, 'Mobile CVM Try Limit exceeded');
  assert.strictEqual(D.decodeAs('c4-tvr', '00002000').severity, 'warn');
});

test('Contactless Reader Capabilities (9F6D) and Terminal Type - Modified (9F35)', () => {
  assert.strictEqual(el('9F6D', 'C8').value, 'Contactless Reader Capabilities: Contactless EMV, CVM required (C-4 version 2.2 or later)');
  assert.match(el('9F6D', 'C0').value, /CVM not required/);
  assert.ok(!el('9F6D', 'C0').severity);
  assert.strictEqual(el('9F6D', '88').severity, 'warn'); // not available for use
  assert.match(el('9F6D', '80').note, /Deprecated/);
  assert.strictEqual(el('9F6D', 'C1').severity, 'warn'); // b3-b1 must be zero
  // only Book C-4 defines 9F6D: a global definition (wins once no earlier module defines the tag)
  assert.match(Decoder.create([c4, emv]).describeElement('9F6D', 'C8').value, /CVM required/);
  let f = el('9F35', 'EA');
  assert.strictEqual(f.value, 'Contactless Reader Capabilities: Contactless EMV, CVM required (C-4 version 2.2 or later); Operational control: Merchant; Environment: Attended, offline with online capability');
  f = el('9F35', 'F4');
  assert.match(f.value, /Cardholder; Environment: Unattended, online only/);
  f = el('9F35', '22');
  assert.match(f.value, /^22: Merchant/);
  assert.match(f.note, /unmodified Terminal Type/);
  assert.strictEqual(el('9F35', 'C8').severity, 'warn'); // no valid Terminal Type digits
});

test('Enhanced Contactless Reader Capabilities (9F6E)', () => {
  let f = el('9F6E', '9CE04003');
  assert.deepStrictEqual(bitTexts(f), ['Contact mode supported', 'Contactless EMV partial online mode supported', 'Contactless Mobile supported', 'Try Another Interface after a decline',
    'Mobile CVM supported', 'Online PIN supported', 'Signature supported', 'CVM required']);
  assert.match(f.value, /C-4 kernel version: 2\.7 or later/);
  f = el('9F6E', '18800061');
  assert.deepStrictEqual(bitTexts(f), ['Contactless EMV partial online mode supported', 'Contactless Mobile supported', 'Mobile CVM supported',
    'Delayed authorisation terminal', 'Transit terminal']);
  assert.match(f.value, /version: 2\.2 - 2\.3/);
  assert.match(el('9F6E', '18008002').value, /Reader is unable to go online.*2\.4 - 2\.6/);
  assert.strictEqual(el('9F6E', '58000003').severity, 'warn'); // mag-stripe mode bit
  assert.match(el('9F6E', '98000003').note, /Try Another Interface/);
  assert.match(el('9F6E', '18000004').value, /version: RFU/);
  assert.strictEqual(el('9F6E', '180000').severity, 'warn');
  assert.match(el('9F6E', '180000').note, /expected 4/);
  // Visa / Kernel 2 meaning without a kernel; Kernel 4 alternative noted
  assert.match(el('9F6E', '9CE04003', null).note, /In Kernel 4: Enhanced Contactless Reader Capabilities/);
});

test('Card Interface and Payment Capabilities (9F70) and Mobile CVM Results (9F71)', () => {
  assert.deepStrictEqual(bitTexts(el('9F70', 'C4A0')), ['Keyed data entry supported (embossed or printed PAN)', 'Physical magnetic stripe supported', 'Mag-stripe mode not supported',
    'Delayed authorisation usage information present', 'Valid at international terminals performing contactless delayed authorisation']);
  assert.deepStrictEqual(bitTexts(el('9F70', '3840')), ['Contact EMV interface supported', 'Contactless EMV interface supported', 'Mobile interface supported',
    'Valid at domestic terminals performing contactless delayed authorisation']);
  assert.strictEqual(el('9F70', '0101').severity, 'warn');
  let f = el('9F71', '010302');
  assert.strictEqual(f.value, 'Mobile CVM performed; Terminal required CVM; Mobile CVM successful');
  f = el('9F71', '3F0000');
  assert.strictEqual(f.value, 'No CVM performed; Mobile CVM not required; Unknown (Mobile CVM not performed)');
  f = el('9F71', '010303');
  assert.match(f.note, /Blocked/);
  assert.match(el('9F71', '010001').value, /Mobile CVM failed/);
  assert.strictEqual(el('9F71', '020000').severity, 'warn');
  assert.strictEqual(el('9F71', '0103').severity, 'error');
});

test('CVM List / CVM Results: code 01 is Mobile CVM; ARC and Issuer Authentication Data', () => {
  const l = el('8E', '00000000000000000103' + '1F00');
  assert.match(l.note, /Mobile CVM/);
  assert.match(l.children[2].value, /^Mobile CVM/);
  assert.ok(!/Mobile/.test(l.children[3].value));
  assert.match(el('8E', '0000000000000000' + '1F00', null).note || '', /In Kernel 4/);
  assert.match(el('9F34', '010002').value, /^Mobile CVM/);
  assert.ok(!/Mobile/.test(el('9F34', '1F0002').value));
  assert.strictEqual(el('8A', '3030').value, '"00": issuer approved');
  assert.strictEqual(el('8A', '3131').value, '"11": issuer approved');
  assert.match(el('8A', '3132').value, /try another interface/);
  assert.match(el('8A', '3133').value, /request online PIN/);
  assert.match(el('8A', '3035').value, /declined/);
  let f = el('91', '11223344556677883132');
  assert.strictEqual(f.children[0].name, 'ARPC');
  assert.match(f.children[1].value, /"12"/);
  assert.strictEqual(el('91', '112233').severity, 'error');
});

test('membership, dual currency, form factor, specification version', () => {
  assert.strictEqual(el('9F5A', '4D454D423031').value, '"MEMB01"');
  assert.strictEqual(el('9F5A', '313233343536373839').severity, 'warn'); // up to 8
  assert.strictEqual(el('9F5B', '30303132').value, '"0012"');
  assert.match(el('9F50', '0840').value, /840 USD/);
  assert.strictEqual(el('9F67', '000102').value, '000102');
  assert.strictEqual(el('9F67', '0001').severity, 'warn');
  assert.strictEqual(el('9F77', '322E3132').value, '"2.12"');
  // generic meaning of 9F50 outside Kernel 4
  assert.ok(!/Dual Currency/.test(el('9F50', '000000001000', null).name));
});

test('c4-data decoder: Kernel 4 meanings and Annex A length rules', () => {
  const f = D.decodeAs('c4-data', '82021980' + '9F7103010302' + '5F2006' + '4142434445' + '46' + '5F2401' + '27');
  assert.match(findTag(f.children, '82').value, /EMV and mag-stripe modes supported/);
  assert.match(findTag(f.children, '9F71').value, /Mobile CVM performed/);
  assert.match(findTag(f.children, '5F24').note, /Kernel 4: length 1, expected 3/);
  assert.ok(!findTag(f.children, '5F20').severity);
});

test('kernel detection: PDOL asking for 9F6E, PPSE Kernel Identifier, explicit choice', () => {
  assert.strictEqual(c4.detectKernel({ data: '9F38069F35019F6E04' }), '4');
  assert.strictEqual(c4.detectKernel({ data: '9F38039F6D01' }), '4');
  assert.strictEqual(c4.detectKernel({ data: '9F38039F6604' }), null); // Visa TTQ
  assert.strictEqual(c4.detectKernel({ data: '82021980' }), null);
  // SELECT response PDOL in a trace, without the PPSE (no Kernel 8 module for the 9F2A detection)
  const t = C4_TRACE.split('\n').slice(2).join('\n');
  const r = D4.decodeTrace(t);
  assert.match(findTag(r[3], '82').value, /EMV and mag-stripe modes supported/);
  assert.match(insNote(r[2]), /\[emvc4\]/);
});

test('commands: Kernel 4 GPO / GENERATE AC only in Kernel 4', () => {
  assert.strictEqual(D.parseCommand('80A8000002830000').moduleId, 'emv');
  assert.strictEqual(D.parseCommand('80A8000002830000', { kernel: '4' }).moduleId, 'emvc4');
  assert.strictEqual(D.parseCommand('80AE8000020000', { kernel: '4' }).moduleId, 'emvc4');
  assert.ok(!D.findCommands('80AE8000020000', { kernel: '2' }).some((x) => x.moduleId === 'emvc4'));
  assert.ok(!/emvc4/.test(insNote(D.decodeCommand('80AE8000020000'))));
  const g = D.decodeCommand('80AED000020000', { kernel: '4' });
  assert.strictEqual(g.children.find((x) => x.name === 'P1').severity, 'warn');
  const gpo = D.parseCommand('80A8000002830000', { kernel: '4' });
  let r = D.decodeResponse('8006198008010100' + '9000', gpo);
  assert.match(findTag(r.children, '82').value, /EMV and mag-stripe/);
  r = D.decodeResponse('770482021980' + '9000', gpo);
  assert.match(findName(r.children, 'Mandatory data check').value, /94/);
  const gac = D.parseCommand('80AE8000020000', { kernel: '4' });
  r = D.decodeResponse('800B' + '80' + '0001' + '1122334455667788' + '6984', gac);
  assert.match(JSON.stringify(r), /Mobile CVM required/);
  r = D.decodeResponse('770A9F2701809F36020001' + '9000', gac);
  assert.match(findName(r.children, 'Mandatory data check').value, /9F26/);
});

test('made-up Kernel 4 contactless trace decodes without errors', () => {
  const r = D.decodeTrace(C4_TRACE);
  assert.strictEqual(r.length, 10);
  assert.deepStrictEqual(problems(r), []);
  assert.match(insNote(r[4]), /\[emvc4\]/);
  assert.match(insNote(r[8]), /\[emvc4\]/);
  const gpoData = findTag(r[4].children, '83');
  assert.match(gpoData.note, /unmodified Terminal Type/);
  assert.match(findTag(gpoData.children, '9F6E').value, /Mobile CVM supported/);
  assert.match(findTag(r[5], '9F71').value, /Mobile CVM successful/);
  assert.match(findTag(r[7], '9F70').value, /Mobile interface supported/);
  assert.match(findTag(r[7], '9F5A').value, /MEMB01/);
  assert.match(findTag(r[7], '8E').children[2].value, /^Mobile CVM/);
  assert.strictEqual(findName(r[8].children, 'Data').children.length, 8); // split with CDOL1
  assert.strictEqual(findTag(r[8].children, '95').value, 'no bits set');
});
