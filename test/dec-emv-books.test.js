'use strict';
// EMV 4.4 Books 1-4 data elements (dictionary, length/format checks, bitmaps, enumerations,
// certificates, biometrics) and the core kernel selection (generic vs kernel modules, PPSE
// Kernel Identifier, RID heuristic). All values are invented.
const test = require('node:test');
const assert = require('node:assert');
const Decoder = require('../public/lib/dec-core.js');
const emv = require('../public/lib/dec-emv.js');
const c8 = require('../public/lib/dec-c8.js');

const D = Decoder.create([emv, c8]);
function el(tag, hex, opts) { return D.describeElement(tag, hex, undefined, opts); }
function bitTexts(f) { return f.bits.filter((r) => r.set && !r.rfu).map((r) => r.text); }
function walk(f, fn) { (Array.isArray(f) ? f : [f]).forEach((x) => { fn(x); if (x.children) walk(x.children, fn); }); }
function findTag(fields, tag) { let r = null; walk(fields, (x) => { if (!r && x.tag === tag) r = x; }); return r; }
// BER-TLV with a computed length (values here stay below 128 bytes).
function tlv(tag, ...values) { const v = values.join(''); return tag + (v.length / 2).toString(16).padStart(2, '0').toUpperCase() + v; }
function findName(fields, re) { let r = null; walk(fields, (x) => { if (!r && re.test(x.name || '')) r = x; }); return r; }

// ---------------------------------------------------------------- dictionary

test('Book 3 Annex A tags are all named (biometric, certificates, Book 1 directory tags)', () => {
  const tags = ['42', '4F', '50', '57', '5A', '5F20', '5F24', '5F25', '5F28', '5F2A', '5F2D', '5F30', '5F34', '5F36', '5F50', '5F53',
    '5F54', '5F55', '5F56', '5F57', '61', '6F', '70', '71', '72', '73', '77', '7F60', '80', '81', '82', '83', '84', '86', '87', '88', '89',
    '8A', '8C', '8D', '8E', '8F', '90', '91', '92', '93', '94', '95', '97', '98', '99', '9A', '9B', '9C', '9D', '9F01', '9F02', '9F03',
    '9F04', '9F05', '9F06', '9F07', '9F08', '9F09', '9F0A', '9F0B', '9F0C', '9F0D', '9F0E', '9F0F', '9F10', '9F11', '9F12', '9F13',
    '9F14', '9F15', '9F16', '9F17', '9F18', '9F19', '9F1A', '9F1B', '9F1C', '9F1D', '9F1E', '9F1F', '9F20', '9F21', '9F22', '9F23',
    '9F24', '9F25', '9F26', '9F27', '9F2D', '9F2E', '9F2F', '9F30', '9F31', '9F32', '9F33', '9F34', '9F35', '9F36', '9F37', '9F38',
    '9F39', '9F3A', '9F3B', '9F3C', '9F3D', '9F40', '9F41', '9F42', '9F43', '9F44', '9F45', '9F46', '9F47', '9F48', '9F49', '9F4A',
    '9F4B', '9F4C', '9F4D', '9F4E', '9F4F', 'A5', 'BF0C', 'BF4A', 'BF4B', 'BF4C', 'BF4D', 'BF4E'];
  const missing = tags.filter((t) => !emv.tags[t]);
  assert.deepStrictEqual(missing, []);
  assert.match(emv.tags['9F2D'].name, /ODE \(ECC\)/);
  assert.strictEqual(emv.tags['9F4A'].format, 'b');
});

test('length and format checks from Annex A1 give warnings, not errors', () => {
  assert.strictEqual(el('9F1A', '0840').severity, undefined);
  const f = el('9F1A', '0A40');
  assert.strictEqual(f.severity, 'warn');
  assert.match(f.note, /format n: every nibble must be a decimal digit/);
  const l = el('9F37', '112233');
  assert.strictEqual(l.severity, 'warn');
  assert.match(l.note, /length 3 byte\(s\); EMV Book 3 Annex A gives 4/);
  assert.strictEqual(el('9F37', '11223344').severity, undefined);
  assert.doesNotMatch(el('5A', '5413330089601010FF').note || '', /format cn/);
  assert.match(el('5A', '54133300896010F1').note, /format cn/);
  assert.match(el('9F16', '4D45524348414E54').note, /15/); // ans 15
  assert.match(el('5F54', '4241484B4552').note, /8 or 11/);
  assert.strictEqual(el('5F54', '4241484B45525858').severity, undefined);
  assert.match(el('9F32', '05').note, /only the exponents 3 and 2\^16 \+ 1/);
  assert.strictEqual(el('9F47', '010001').value, '65537 (2^16 + 1)');
  assert.strictEqual(el('9F2E', '03').value, '3');
});

test('DOL entries note a length that differs from the element length (Book 3 5.4)', () => {
  const d = el('8C', '9F02049F3704');
  assert.match(d.children[0].note, /element is 6 byte\(s\); the terminal truncates or pads it to 4/);
  assert.strictEqual(d.children[1].note, undefined);
  const t = el('97', '9F3704');
  assert.strictEqual(t.value, '1 data object(s), 4 bytes of related data');
});

// ---------------------------------------------------------------- bitmaps

test('AIP: EMV 4.4 XDA bit and contactless-reserved bits', () => {
  assert.deepStrictEqual(bitTexts(el('82', '8000', { kernel: 'generic' })), ['XDA supported']);
  const f = el('82', '0041', { kernel: 'generic' });
  assert.ok(bitTexts(f).some((t) => /^Reserved for the EMV contactless specifications \(b7\)/.test(t)));
  assert.ok(bitTexts(f).some((t) => /^Relay resistance protocol/.test(t)));
});

test('TVR: XDA, biometric and ECC bits (Book 3 Table 46)', () => {
  const f = el('95', '0103070702', { kernel: 'generic' });
  assert.deepStrictEqual(bitTexts(f), ['XDA selected', 'Biometric performed and successful', 'Biometric template format not supported',
    'Online CVM captured', 'Biometric required but biometric capture device not working',
    'Biometric required, capture device present, but biometric subtype entry was bypassed',
    'Biometric Try Limit exceeded', 'A selected biometric type not supported', 'XDA signature verification failed',
    'ECC key recovery failed (Kernel 2: with b1, relay resistance performed)']);
  const iac = el('9F0E', '0000000004');
  assert.ok(bitTexts(iac)[0].startsWith('CA ECC key missing'));
  assert.match(iac.note, /Same bit layout as TVR/);
});

test('Terminal Capabilities and Additional Terminal Capabilities (Book 4 Annex A2/A3)', () => {
  assert.deepStrictEqual(bitTexts(el('9F33', '000704')), ['Online biometric', 'Offline biometric',
    'Enciphered PIN for offline verification (ECC ODE)', 'XDA']);
  assert.deepStrictEqual(bitTexts(el('9F40', '0080008000')), ['Cash deposit', 'Print or electronic, attendant']);
  assert.match(el('9F33', '0000').note, /3 bytes/);
});

test('Biometric Terminal Capabilities 9F30 (Book 4 Annex A7)', () => {
  assert.deepStrictEqual(bitTexts(el('9F30', '881000')), ['Facial biometric for offline verification',
    'Voice biometric for offline verification', 'Palm biometric for online verification']);
  assert.strictEqual(el('9F30', '0000').severity, 'error');
});

test('CVM List and CVM Results: biometric CVM codes (Book 3 Table 43)', () => {
  const l = el('8E', '000000000000000046070802');
  assert.match(l.children[2].value, /^Facial biometric verified offline \(by ICC\), If transaction is in the application currency and is over X value \(apply succeeding/);
  assert.match(l.children[3].value, /^Finger biometric verified offline \(by ICC\), If not unattended cash and not manual cash and not purchase with cashback/);
  assert.match(el('8E', '0000000000000000').note, /at least one CV Rule/);
  assert.strictEqual(el('8E', '0000000000000000').severity, 'warn');
  assert.strictEqual(el('9F34', '0D0002').value, 'Iris biometric verified online, Always, result: Successful');
  assert.match(el('9F34', '120000').value, /^RFU/);
});

test('CID, Transaction Status Information', () => {
  assert.strictEqual(el('9F27', '41').value, 'TC, reason: Service not allowed');
  assert.deepStrictEqual(bitTexts(el('9B', '0400')), ['Script processing was performed']);
});

// ---------------------------------------------------------------- enumerations

test('enumerations: Account Type, Terminal Type, Transaction Type, MCC, Issuer Code Table, priority', () => {
  assert.strictEqual(el('5F57', '30').value, '30: Credit');
  assert.strictEqual(el('5F57', '40').severity, 'warn');
  assert.match(el('9F35', '14').note, /ATM when Additional Terminal Capabilities/);
  assert.strictEqual(el('9F35', '31').severity, 'warn');
  assert.strictEqual(el('9C', '20').value, '20: Returns (refund)');
  assert.strictEqual(el('9F15', '5411').value, '5411: Grocery stores, supermarkets');
  assert.strictEqual(el('9F15', '3101').value, '3101 (Airlines range)');
  assert.strictEqual(el('9F11', '0A').severity, 'error');
  assert.strictEqual(el('9F11', '10').value, '10: ISO/IEC 8859-10');
  assert.strictEqual(el('87', '02').value, 'Priority 2');
  assert.strictEqual(el('8A', '5933').value, 'Y3: Unable to go online, offline approved');
  assert.match(el('9F4D', '0105').note, /SFI must be 11-30/);
  assert.strictEqual(el('9F4D', '0B14').value, 'SFI 11, 20 record(s)');
  assert.match(el('9F4A', '82').value, /^82$/);
  assert.strictEqual(el('9F4A', '9F37').severity, 'warn');
});

test('AFL split into SFI / records / ODA count', () => {
  const a = el('94', '10010301');
  assert.strictEqual(a.children[0].value, 'SFI 2, records 1-3, 1 record(s) for offline data authentication');
  assert.strictEqual(a.children[0].children[0].value, '2 (READ RECORD P2 = 14)');
  assert.strictEqual(el('94', '10020102').children[0].severity, 'error');
});

// ---------------------------------------------------------------- Book 2 certificates and signatures

test('RSA certificates: length gives the modulus size, layout described (Book 2 Tables 6 / 14 / 7 / 17)', () => {
  const cert = el('90', '6A'.padEnd(256, '5'));
  assert.strictEqual(cert.value, '128 bytes (RSA, 1024-bit signer modulus)');
  assert.ok(findName(cert.children, /Recovered data layout/));
  assert.ok(findName(cert.children, /^Issuer Identifier$/));
  const icc = el('9F46', 'AB'.repeat(176));
  assert.match(icc.value, /^176 bytes/);
  assert.ok(findName(icc.children, /^Application PAN$/));
  assert.ok(findName(el('93', 'CD'.repeat(144)).children, /^Data Authentication Code$/));
  assert.ok(findName(el('9F4B', 'EF'.repeat(128)).children, /^ICC Dynamic Data$/));
  assert.strictEqual(el('9F46', 'AB'.repeat(250)).severity, 'warn');
});

test('ECC issuer certificate (Book 2 Table 35) is decoded field by field', () => {
  const hex = '12' + '00' + '5413339FFF' + '10' + '20301231' + '000042' + 'A000000004' + 'F1' + '11'.repeat(32) + '22'.repeat(64);
  const f = el('90', hex);
  assert.strictEqual(f.value, 'ECC issuer certificate, EC-SDSA, SHA-256, P-256');
  assert.strictEqual(findName(f.children, /^Issuer Identifier$/).value, '5413339');
  assert.strictEqual(findName(f.children, /Expiration Date/).value, '2030-12-31');
  assert.match(findName(f.children, /^RID$/).value, /^Mastercard/);
  assert.strictEqual(findName(f.children, /Signature$/).value, '64 bytes');
});

test('ECC ICC certificate for ODE (9F2D, Book 2 Table 36) and XDA signature (9F4B, Table 38)', () => {
  const hex = '14' + '00' + '00' + '20291130' + '2359' + '000000000001' + '00' + '02' + '33'.repeat(32) + '44'.repeat(32) + '55'.repeat(64);
  const f = el('9F2D', hex);
  assert.strictEqual(f.value, 'ECC ICC certificate, P-256, DH, EtM with AES');
  assert.strictEqual(findName(f.children, /Expiration Time/).value, '23:59 UTC');
  assert.strictEqual(findName(f.children, /ICCD Hash Algorithm/).value, 'SHA-256');
  const s = el('9F4B', '15' + '66'.repeat(64));
  assert.strictEqual(s.value, 'XDA signature (64 bytes)');
  assert.strictEqual(el('9F45', 'DA7A').value, 'DA7A');
  assert.strictEqual(el('9F4C', '01').severity, 'error');
  assert.strictEqual(el('98', '00'.repeat(19)).severity, 'error');
  assert.strictEqual(el('8F', '92').value, '92 (146)');
});

// ---------------------------------------------------------------- biometrics (Book 3 Annex C7/C8)

test('Card BIT Group Template with a BIT: local tags named, type and subtype decoded', () => {
  const bht = tlv('A1', tlv('80', '0101'), tlv('90', '112233'), tlv('81', '08'), tlv('82', '29'), tlv('86', 'ABCD'), tlv('87', '0101'), tlv('88', '00F1'));
  const fields = D.describeTlv(tlv('9F31', tlv('BF4A', tlv('02', '01'), tlv('7F60', bht))));
  const g = findTag(fields, 'BF4A');
  assert.strictEqual(g.value, '1 BIT(s)');
  assert.strictEqual(g.severity, undefined);
  const b = findTag(fields, '7F60');
  assert.strictEqual(b.name, 'Biometric Information Template (BIT)');
  assert.strictEqual(findName(b.children, /^Patron Header Version$/).value, '0101 (default)');
  assert.strictEqual(findName(b.children, /^Biometric Type$/).value, 'Finger (fingerprint or finger vein)');
  assert.strictEqual(findName(b.children, /^Biometric Subtype$/).value, 'Right index finger');
  // tag 90 inside the BHT is the Biometric Solution ID, not the Issuer Public Key Certificate
  assert.ok(findName(b.children, /^Biometric Solution ID$/));
  assert.strictEqual(findName(b.children, /Issuer Public Key/), null);
});

test('Biometric try counters, preferred attempts and verification data templates', () => {
  const tc = D.describeTlv('BF4C08DF500103DF530102');
  assert.strictEqual(findName(tc, /^Facial Try Counter$/).value, '3');
  assert.strictEqual(findName(tc, /^Palm Try Counter$/).value, '2');
  assert.strictEqual(findName(D.describeTlv('BF4D04DF520101'), /^Iris Preferred Attempts$/).value, '1');
  const v = D.describeTlv(tlv('BF4E', tlv('81', '02'), tlv('90', 'AA55'), tlv('DF52', '11223344556677')));
  assert.strictEqual(findName(v, /^Biometric Type$/).value, 'Facial');
  assert.strictEqual(findName(v, /^MAC of Enciphered Biometric Data$/).severity, 'warn');
  assert.strictEqual(D.decodeCommand('0020008B03BF4E00').children.find((c) => c.name === 'P2').value, 'Enciphered biometric (ECC, EMV Book 2 13)');
  assert.strictEqual(D.decodeCommand('0020008A0411223344').children.find((c) => c.name === 'P2').value, 'Enciphered PIN (ECC, EMV Book 2 13)');
});

// ---------------------------------------------------------------- kernel selection

// A stub kernel module for Kernel 3, to check that any kernel module can override tags.
const stub3 = {
  id: 'stub3', name: 'Stub Kernel 3',
  kernelTags: { '3': { '9F6E': { name: 'Stub K3 Form Factor', format: 'b', decode: () => ({ value: 'stub-k3' }) },
    '95': { name: 'Stub K3 TVR', format: 'b', decode: () => ({ value: 'stub-tvr' }) } } },
  tags: {}, commands: [], decoders: {},
};
const DK = Decoder.create([emv, c8, stub3]);

test('kernels(): lists the kernels whose modules are loaded', () => {
  assert.deepStrictEqual(DK.kernels().map((k) => k.id), ['3', '8']);
  assert.deepStrictEqual(Decoder.create([emv]).kernels(), []);
  const named = Decoder.create([{ id: 'k5', kernel: '5', tags: {} }]).kernels();
  assert.deepStrictEqual(named.map((k) => k.name), ['C-5']);
});

test('explicit kernel: stub kernel 3 overrides, Generic shows the plain EMV meaning without notes', () => {
  assert.strictEqual(DK.describeElement('95', '0000000000', undefined, { kernel: 'C-3' }).value, 'stub-tvr');
  const g = DK.describeElement('95', '0000008000', undefined, { kernel: 'generic' });
  assert.strictEqual(g.name, 'Terminal Verification Results');
  assert.doesNotMatch(g.note || '', /In Kernel/);
  const u = DK.describeTlv('95050000008000')[0];
  assert.match(u.note, /In Kernel 3: Stub K3 TVR = stub-tvr \(Stub Kernel 3\)/);
  assert.match(u.note, /In Kernel 8: /);
  // Generic through describeTlv, decodeAuto and decodeAs too
  assert.doesNotMatch(DK.describeTlv('95050000008000', undefined, { kernel: 'generic' })[0].note || '', /In Kernel/);
  const auto = DK.decodeAuto('95050000008000', { kernel: '3' });
  assert.strictEqual(findTag([auto], '95').value, 'stub-tvr');
  assert.strictEqual(findTag([DK.decodeAs('tlv', '95050000008000', { kernel: 'generic' })], '95').name, 'Terminal Verification Results');
});

test('core detector: PPSE Kernel Identifier of the selected AID, then the RID heuristic', () => {
  // PPSE lists an invented AID with 9F2A = 03; module detectors find nothing for it
  const DS = Decoder.create([emv, stub3]); // without the C-8 module, whose detector also reads 9F2A
  const h1 = [DS.parseCommand('00A404000E325041592E5359532E444446303100')];
  const ppse = tlv('6F', tlv('84', '325041592E5359532E4444463031'), tlv('A5', tlv('BF0C', tlv('61', tlv('4F', 'F0000000030001'), tlv('9F2A', '03')))));
  Object.defineProperty(h1[0], 'response', { value: Buffer.from(ppse + '9000', 'hex') });
  const sel = DS.parseCommand('00A4040007F000000003000100', { history: h1 });
  assert.deepStrictEqual(DS.detectKernelInfo({ history: h1, command: sel }), { kernel: '3', basis: 'ppse' });
  assert.deepStrictEqual(DK.detectKernelInfo({ history: h1, command: sel }), { kernel: '3', basis: 'module', by: 'emvc8' });
  // No PPSE entry: Visa RID gives Kernel 3, flagged as a heuristic
  const vis = DK.parseCommand('00A4040007A000000003101000');
  assert.deepStrictEqual(DK.detectKernelInfo({ command: vis }), { kernel: '3', basis: 'rid' });
  assert.deepStrictEqual(DK.detectKernelInfo({ command: DK.parseCommand('00A4040007A000000152301000') }), { kernel: '6', basis: 'rid' });
  // Contact PSE selected first: no RID guess
  const h2 = [DK.parseCommand('00A404000E315041592E5359532E444446303100')];
  assert.strictEqual(DK.detectKernel({ history: h2, command: DK.parseCommand('00A4040007A000000003101000', { history: h2 }) }), null);
  // TLV only: a single RID in 4F / 84
  assert.strictEqual(DK.detectKernelInfo({ data: '4F07A0000000041010' }).basis, 'rid');
  assert.strictEqual(DK.detectKernel({ data: '4F07A00000000410104F07A0000000031010' }), null);
  // the Kernel 8 module still wins when it recognises its own data
  assert.deepStrictEqual(DK.detectKernelInfo({ data: '9F2A0108' }), { kernel: '8', basis: 'module', by: 'emvc8' });
});

test('RID-detected kernel: the override applies with a heuristic note; trace with the kernel option', () => {
  const trace = ['> 00A4040007A000000003101000', '< 6F0B8407A0000000031010A500 9000',
    '> 80AE8000020000', '< 770F9F2701809F360200019505000000800090 00'].join('\n');
  const auto = DK.decodeTrace(trace);
  const tvr = findTag(auto, '95');
  assert.strictEqual(tvr.value, 'stub-tvr');
  assert.match(tvr.note, /assumed from the RID of the selected AID \(a heuristic/);
  const gen = DK.decodeTrace(trace, { kernel: 'generic' });
  assert.strictEqual(findTag(gen, '95').name, 'Terminal Verification Results');
  const k8 = DK.decodeTrace(trace, { kernel: '8' });
  assert.notStrictEqual(findTag(k8, '95').name, 'Stub K3 TVR');
});

test('C-8 module behaviour is unchanged by the core detector', () => {
  const f = el('82', '0109', { kernel: '8' });
  assert.ok(bitTexts(f).includes('Local authentication supported'));
  assert.ok(bitTexts(el('82', '0109')).includes('CDA supported'));
});
