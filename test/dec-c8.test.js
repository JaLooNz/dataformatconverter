'use strict';
// EMV Contactless Kernel 8 (Book C-8) module: data objects, bit layouts, kernel-aware tag meanings,
// kernel detection and the Kernel 8 commands. All values are invented.
const test = require('node:test');
const assert = require('node:assert');
const Decoder = require('../public/lib/dec-core.js');
const emv = require('../public/lib/dec-emv.js');
const c8 = require('../public/lib/dec-c8.js');
const gp = require('../public/lib/dec-gp.js');
const iso14443 = require('../public/lib/dec-14443.js');

const D = Decoder.create([emv, c8, gp, iso14443]);

function el(tag, hex, opts) { return D.describeElement(tag, hex, undefined, opts); }
function bitTexts(f) { return f.bits.filter((r) => r.set && !r.rfu).map((r) => r.text); }
function walk(f, fn) { (Array.isArray(f) ? f : [f]).forEach((x) => { fn(x); if (x.children) walk(x.children, fn); }); }
function findTag(fields, tag) { let r = null; walk(fields, (x) => { if (!r && x.tag === tag) r = x; }); return r; }
function errors(fields) { const e = []; walk(fields, (x) => { if (x.severity === 'error') e.push(x.name + ': ' + x.note); }); return e; }
function insNote(f) { return f.children.find((c) => c.name === 'INS').note || ''; }

const C8_TRACE = [
  '> 00A404000E325041592E5359532E444446303100',
  '< 6F31840E325041592E5359532E4444463031A51FBF0C1C611A4F07F000000008000150084B45524E454C20388701019F2A0108 9000',
  '> 00A4040007F000000008000100',
  '< 6F308407F0000000080001A52550084B45524E454C20388701019F38089F2B089E409F3704BF0C0A9F2C0702010203800000 9000',
  '> 80A800004E834C0280010102FF00000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F202122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F40A1B2C3D400',
  '< 776E82020109940808010100100101009F810340808182838485868788898A8B8C8D8E8F909192939495969798999A9B9C9D9E9FA0A1A2A3A4A5A6A7A8A9AAABACADAEAFB0B1B2B3B4B5B6B7B8B9BABBBCBDBEBF8C159F02069F03069F1A0295055F2A029A039C019F37049F36020001 9000',
  '> 80EA0000041122334400',
  '< 800A55667788001000300018 9000',
  '> 00B2010C00',
  '< 70145A0854133300896000105F24032712315F340101 9000',
  '> 00B2011400',
  '< DA100F1E2D3C4B5A69788796A5B4C3D2E1F0 9000',
  '> 84320000039F811100',
  '< 00112233445566778899AABBCCDDEEFF0102030405060708 9000',
  '> 80AE80801D00000000100000000000000002500000000080097826122500A1B2C3D400',
  '< 77439F2701809F360200019F810201029F81040500000000809F260811223344556677889F10120110A00000000000000000000000000000FF9F810508A1A2A3A4A5A6A7A8 9000',
  '> 8434000010FFEEDDCCBBAA9988776655443322110000',
  '< 1122334455667788 9000',
].join('\n');

test('module shape: id, tags, kernel tags, decoder listed', () => {
  assert.strictEqual(c8.id, 'emvc8');
  assert.ok(Object.keys(c8.tags).length >= 60);
  for (const t of ['82', '95', '9F33', '9F1D', '9F10']) assert.ok(c8.kernelTags['8'][t], t);
  for (const t of Object.keys(c8.tags)) assert.strictEqual(t, t.toUpperCase());
  const d = D.listDecoders().find((x) => x.id === 'c8-data');
  assert.ok(d);
  assert.strictEqual(d.name, 'EMV Kernel 8 (C-8) data');
  for (let i = 0x11; i <= 0x1A; i++) assert.match(c8.tags['9F81' + i.toString(16).toUpperCase()].name, /^Data Envelope \d+$/);
});

test('Kernel 8 AIP (82) bit patterns', () => {
  let f = el('82', '0109', { kernel: '8' });
  assert.deepStrictEqual(bitTexts(f).filter((t) => !/Copy IAD/.test(t)), ['Local authentication supported', 'Offline capable', 'Relay resistance protocol is supported']);
  assert.match(f.value, /Copy IAD MAC in IAD: Do not copy/);
  f = el('82', '0002', { kernel: '8' });
  assert.match(f.value, /Copy using Default IAD MAC Offset/);
  assert.ok(!/Local authentication/.test(f.value));
  f = el('82', '0004', { kernel: 'C-8' });
  assert.match(f.value, /Copy using IAD MAC Offset/);
  f = el('82', '4000', { kernel: '8' });
  assert.strictEqual(f.severity, 'warn'); // byte 1 b7 is RFU in Kernel 8 (SDA in EMV)
  assert.strictEqual(el('82', '010900', { kernel: '8' }).severity, 'warn');
});

test('Kernel 8 TVR (95), Card TVR, action codes and reserved mask share the layout', () => {
  let f = el('95', '8400800088', { kernel: '8' });
  assert.deepStrictEqual(bitTexts(f).filter((t) => !/: /.test(t)), [
    'Local authentication was not performed', 'Local authentication failed', 'Cardholder verification was not successful',
    'Kernel 8 processing and TVR format', 'Relay resistance threshold exceeded']);
  f = el('9F8104', '0000000082');
  assert.match(f.value, /Relay resistance performed: RRP PERFORMED/);
  f = el('9F8104', '00400000C1');
  assert.match(f.value, /Expired application.*AID mismatch.*RRP NOT PERFORMED/);
  assert.match(el('9F820B', '8400000040').value, /Local authentication was not performed; Local authentication failed; AID mismatch/);
  assert.match(el('9F821A', '84000080CF').value, /Transaction exceeds floor limit/);
  assert.ok(!el('9F821A', '84000080CF').severity);
  assert.strictEqual(el('9F821A', '4000000000').severity, 'warn'); // byte 1 b7 is RFU
  assert.strictEqual(el('9F8104', '00000000').severity, 'warn');
  assert.match(el('9F8104', '00000000').note, /expected 5/);
});

test('Outcome Parameter Set (9F8210)', () => {
  let f = el('9F8210', '1020F0F0B0F0FF00');
  assert.match(f.value, /^Status: APPROVED; Start: C; Online Response Data: N\/A; CVM: N\/A; UI Request on Outcome Present; Data Record Present; Discretionary Data Present/);
  assert.match(f.value, /Field Off Request \(hold time\): N\/A; Removal Timeout: 0 ms/);
  f = el('9F8210', '30F0F020E810050A');
  assert.match(f.value, /Status: ONLINE REQUEST; Start: N\/A.*CVM: ONLINE PIN.*Receipt: YES.*Alternate Interface Preference: Contact Chip.*hold time\): 500 ms; Removal Timeout: 1000 ms/);
  f = el('9F8210', '80F0F0F000F0FF00');
  assert.match(f.value, /Status: RFU/);
  assert.strictEqual(el('9F8210', '10').severity, 'warn');
});

test('Card Capabilities Information, Card Data Input / CVM / Security Capability, Kernel Configuration', () => {
  assert.deepStrictEqual(bitTexts(el('9F810D', '2048')), ['Contact interface', 'Enciphered PIN for online verification', 'NO CVM']);
  assert.deepStrictEqual(bitTexts(el('9F810D', '10A4')), ['Contactless interface', 'Offline plaintext PIN', 'Signature', 'CDCVM']);
  assert.deepStrictEqual(bitTexts(el('9F8206', 'E0')), ['Manual key entry', 'Magnetic stripe', 'IC with contacts']);
  assert.deepStrictEqual(bitTexts(el('9F8207', '6C')), ['Enciphered PIN for online verification', 'Signature', 'No CVM required', 'CDCVM']);
  assert.deepStrictEqual(bitTexts(el('9F8208', '08')), ['No CVM required']);
  assert.strictEqual(el('9F8208', '80').severity, 'warn');
  assert.deepStrictEqual(bitTexts(el('9F820A', '30')), ['Card capture', 'Local authentication']);
  assert.deepStrictEqual(bitTexts(el('9F8209', '3800')), ['RSA certificates enabled', 'Relay resistance protocol enabled', 'Report local authentication failed in TVR']);
  assert.deepStrictEqual(bitTexts(el('9F8209', '1000')), ['Relay resistance protocol enabled']);
  assert.strictEqual(el('9F8209', '0001').severity, 'warn');
  assert.deepStrictEqual(bitTexts(el('9F821C', '80')), ['Completed']);
  assert.strictEqual(el('9F821B', '00').value, 'no bits set');
});

test('Terminal Capabilities and Terminal Risk Management Data in Kernel 8', () => {
  assert.deepStrictEqual(bitTexts(el('9F33', '204810', { kernel: '8' })), ['IC with contacts', 'Enciphered PIN for online verification', 'No CVM required', 'Local authentication']);
  const t = el('9F1D', '6C80009000000000', { kernel: '8' });
  assert.deepStrictEqual(bitTexts(t), ['Enciphered PIN verified online (contactless)', 'Signature (contactless)', 'No CVM required (contactless)', 'CDCVM (contactless)',
    'CVM limit exceeded', 'CDCVM bypass requested', 'Transit gate']);
  assert.deepStrictEqual(bitTexts(el('9F1D', '0042006000000000', { kernel: '8' })), ['Enciphered PIN verified online (contact)', 'Plaintext PIN verification performed by ICC (contact)', 'SCA exempt', 'Deferred authorisation']);
  assert.ok(!el('9F1D', '00000000000000AA', { kernel: '8' }).severity); // byte 8: payment system use, not RFU
  assert.strictEqual(el('9F1D', '0000010000000000', { kernel: '8' }).severity, 'warn');
});

test('enumerations: CVD, Error Indication, UIRD, Restart Indicator, message lists', () => {
  assert.strictEqual(el('9F8102', '03').value, '03: CDCVM');
  assert.strictEqual(el('9F8102', 'FF').value, 'FF: CV FAILED');
  assert.strictEqual(el('9F8102', '05').severity, 'warn');
  let f = el('9F8204', '000300698521');
  assert.strictEqual(f.value, 'L1 OK, L2 STATUS BYTES, L3 OK, SW 6985, Msg 21: TRY AGAIN');
  f = el('9F8204', '011300000000');
  assert.match(f.value, /L1 TIMEOUT ERROR, L2 EDA MAC FAILED/);
  assert.strictEqual(f.children[4].severity, 'warn'); // message 00 is RFU
  f = el('9F8205', '17040000136465656E00000000');
  assert.strictEqual(f.value, '17: CARD READ OK; 04: CARD READ SUCCESSFULLY');
  assert.strictEqual(f.children[2].value, '1300 ms');
  assert.strictEqual(f.children[3].value, 'de, en');
  assert.strictEqual(el('9F8219', '1E').severity, 'error');
  f = el('9F8108', '2120');
  assert.match(f.value, /Restart Requested: RESTART; Alternate Interface Preference: Contact Chip; message 20: SEE PHONE/);
  assert.strictEqual(el('9F8108', '1F17').severity, 'warn'); // 17 is not allowed in Restart Indicator
  assert.strictEqual(el('9F821D', '211820').value, '21: TRY AGAIN, 18: TRY ANOTHER INTERFACE, 20: SEE PHONE');
});

test('qualifiers, key data, lists and timers', () => {
  let f = el('9F2B', '0280010102FF0000');
  assert.strictEqual(f.value, '02: VERSION 2; local authentication enabled; SC ASI 01; C ASIs 01, 02');
  assert.strictEqual(el('9F2B', '0100000000000000').severity, 'warn');
  f = el('9F2C', '0201FFFF000000');
  assert.strictEqual(f.value, '02: VERSION 2; SC ASIs 01');
  f = el('9F8103', '11'.repeat(32) + '22'.repeat(32));
  assert.strictEqual(f.value, 'NFIELD 32 (64 bytes)');
  assert.strictEqual(f.children[1].hex, '22'.repeat(32));
  assert.strictEqual(el('9F8103', '11'.repeat(66) + '22'.repeat(66)).value, 'NFIELD 66 (132 bytes)');
  assert.ok(el('9F8103', '11'.repeat(10)).severity);
  assert.strictEqual(el('9E', 'AA'.repeat(64)).children.length, 2);
  f = el('9F8203', '5A9F8111');
  assert.strictEqual(f.value, '5A 9F8111');
  assert.strictEqual(f.children[1].name, 'Data Envelope 1');
  f = el('9F8221', '5A9F8111');
  assert.strictEqual(f.children[0].name, '5A -> 9F8111');
  assert.strictEqual(el('9F8221', '5A').severity, 'error');
  assert.strictEqual(el('9F8213', '0014').value, '2000 µs');
  assert.strictEqual(el('9F820F', '01F4').value, '500 ms');
  assert.strictEqual(el('9F8211', '000013').value, '1300 ms');
  assert.strictEqual(el('9F8212', '0D').value, '1300 ms');
  assert.strictEqual(el('9F8218', '32').value, '50 %');
  assert.strictEqual(el('9F820E', '000000005000').value, '50.00');
  assert.strictEqual(el('9F821E', '04').value, 'byte 4 of IAD (zero-based)');
  assert.strictEqual(el('9F8202', '').value, 'empty: send DEK and wait for DET');
  f = el('9F8106', '9F02060000000010005A021234');
  assert.strictEqual(f.children.length, 2);
  assert.strictEqual(el('9F8220', '9F02069F3704').value, '2 data object(s), 10 bytes of related data');
});

test('clash: same tag, generic meaning + "In Kernel 8" note when the kernel is unknown', () => {
  const [aip] = D.describeTlv('82021980');
  assert.match(aip.value, /CDA supported/); // EMV Book 3 layout
  assert.match(aip.note, /In Kernel 8: Application Interchange Profile = .*Book C-8 A\.1\.14/);
  const [tvr] = D.describeTlv('95050000000080');
  assert.match(tvr.value, /Default TDOL used|no bits set/);
  assert.match(tvr.note, /In Kernel 8: Terminal Verification Results = Kernel 8 processing and TVR format/);
});

test('clash: explicit kernel choice', () => {
  const k8 = D.describeTlv('82021980', undefined, { kernel: '8' })[0];
  assert.match(k8.value, /^Local authentication supported/);
  assert.strictEqual(k8.severity, 'warn'); // 1980 has RFU bits in Kernel 8
  assert.ok(!/In Kernel 8/.test(k8.note || ''));
  const k2 = D.describeTlv('82021980', undefined, { kernel: 'C-2' })[0];
  assert.match(k2.value, /CDA supported/);
  assert.ok(!/In Kernel 8/.test(k2.note || ''));
  // unique Kernel 8 tags decode as Kernel 8 whatever the kernel
  assert.match(D.describeTlv('9F81020102', undefined, { kernel: '2' })[0].value, /ONLINE PIN/);
  // 'auto' behaves as no choice
  assert.match(D.describeTlv('82021980', undefined, { kernel: 'auto' })[0].note, /In Kernel 8/);
});

test('clash: kernel detected from the data (Kernel 8 data objects, Kernel Identifier)', () => {
  // Data Record with AIP and TVR: the Kernel 8 only template makes the whole string Kernel 8
  const rec = D.describeTlv('BF81020B820201099505800000008A');
  assert.match(findTag(rec, '82').value, /Local authentication supported/);
  assert.match(findTag(rec, '95').value, /Kernel 8 processing and TVR format/);
  assert.strictEqual(D.detectKernel({ data: '9F2A0108' }), '8');
  assert.strictEqual(D.detectKernel({ data: '9F2A0102' }), '2');
  assert.strictEqual(D.detectKernel({ data: '82021980' }), null);
  // C-2 Kernel ID (DF810C) = 02 next to an AIP: Kernel 2 meaning, no Kernel 8 note
  const k2 = D.describeTlv('DF810C010282021980');
  assert.ok(!/In Kernel 8/.test(findTag(k2, '82').note || ''));
  assert.deepStrictEqual(errors(rec), []);
});

test('clash: kernel from the trace (PPSE Kernel Identifier for the selected AID)', () => {
  const entry = (kid) => '4F07F0000000080001' + '870101' + '9F2A01' + kid;
  const tl = (t, v) => t + (v.length / 2).toString(16).toUpperCase().padStart(2, '0') + v;
  const resp = (kid) => tl('6F', tl('84', '325041592E5359532E4444463031') + tl('A5', tl('BF0C', tl('61', entry(kid)))));
  const t = (kid) => [
    '> 00A404000E325041592E5359532E444446303100', '< ' + resp(kid) + ' 9000',
    '> 00A4040007F000000008000100', '< 6F098407F00000000800019000',
    '> 80A8000002830000', '< 770A82020109940408010100 9000',
  ].join('\n');
  const k8 = D.decodeTrace(t('08'));
  assert.match(findTag(k8[5], '82').value, /Local authentication supported/);
  assert.strictEqual(k8[4].value, 'GET PROCESSING OPTIONS');
  assert.match(insNote(k8[4]), /\[emvc8\]/);
  const k2 = D.decodeTrace(t('02'));
  assert.match(findTag(k2[5], '82').value, /CDA supported/);
  assert.ok(!/In Kernel 8/.test(findTag(k2[5], '82').note || ''));
  assert.ok(!/emvc8/.test(insNote(k2[4]))); // the Kernel 8 GPO does not apply in a Kernel 2 trace
  // explicit trace option wins over detection
  const forced = D.decodeTrace(t('02'), { kernel: '8' });
  assert.match(findTag(forced[5], '82').value, /Local authentication supported/);
});

test('commands: match() keeps Kernel 8 definitions out of other kernels', () => {
  // GENERATE AC: P2 b8 (more commands) only exists in Kernel 8
  let c = D.parseCommand('80AE8080050000001000' + '00');
  assert.strictEqual(c.moduleId, 'emvc8');
  c = D.parseCommand('80AE8000050000001000' + '00');
  assert.strictEqual(c.moduleId, 'emv');
  assert.match(insNote(D.decodeCommand('80AE8000050000001000' + '00')), /Also: .*GENERATE AC \[emvc8\]/);
  c = D.parseCommand('80AE8080050000001000' + '00', { kernel: '2' });
  assert.strictEqual(c.moduleId, 'emv');
  assert.ok(!D.findCommands('80AE8080050000001000', { kernel: '2' }).some((x) => x.moduleId === 'emvc8'));
  c = D.parseCommand('80AE8000050000001000' + '00', { kernel: '8' });
  assert.strictEqual(c.moduleId, 'emvc8');
  // READ DATA / WRITE DATA are Kernel 8 only
  assert.strictEqual(D.parseCommand('84320000039F811100').insName, 'READ DATA');
  assert.strictEqual(D.parseCommand('843400000411223344' + '00').insName, 'WRITE DATA');
  assert.strictEqual(D.parseCommand('84320000039F811100', { kernel: '3' }).moduleId !== 'emvc8', true);
  // ERRD in an unknown kernel stays the generic (C-2) definition, Kernel 8 listed as an alternative
  assert.strictEqual(D.parseCommand('80EA0000041122334400').moduleId, 'emv');
  assert.strictEqual(D.parseCommand('80EA0000041122334400', { kernel: '8' }).moduleId, 'emvc8');
});

test('commands: field checks', () => {
  const g = D.decodeCommand('80AEC0010500000010000A', { kernel: '8' });
  assert.strictEqual(g.children.find((x) => x.name === 'P1').severity, 'warn'); // AC type 11 RFU
  assert.strictEqual(g.children.find((x) => x.name === 'P2').severity, 'warn'); // RFU bit
  assert.ok(g.children.some((x) => x.name === 'Le check'));
  const rd = D.decodeCommand('84320000035A000000');
  assert.strictEqual(rd.children.find((x) => x.name === 'Data').severity, 'warn');
  const rr = D.decodeResponse('800A112233440001000200039000', D.parseCommand('80EA0000041122334400', { kernel: '8' }));
  assert.strictEqual(rr.children[0].children[0].children[1].value, '100 µs');
  const bad = D.decodeResponse('8004112233449000', D.parseCommand('80EA0000041122334400', { kernel: '8' }));
  assert.ok(errors(bad).length);
  // GPO response without Card Key Data: mandatory data warning
  const gpo = D.decodeResponse('770A820201099404080101009000', D.parseCommand('80A8000002830000', { kernel: '8' }));
  assert.strictEqual(findTag(gpo, '9F8103'), null);
  const chk = gpo.children[0].children.find((x) => x.name === 'Mandatory data check');
  assert.strictEqual(chk.value, 'Missing: 9F8103');
  assert.strictEqual(chk.severity, 'warn');
});

test('decode-as "EMV Kernel 8 (C-8) data"', () => {
  const f = D.decodeAs('c8-data', '82020109950500000000809F1D086C80009000000000');
  assert.strictEqual(f.name, 'EMV Kernel 8 (C-8) data');
  assert.match(findTag(f, '82').value, /Local authentication supported/);
  assert.match(findTag(f, '9F1D').value, /CVM limit exceeded/);
  assert.deepStrictEqual(errors(f), []);
});

test('made-up Kernel 8 trace: command names, nested tags, no errors', () => {
  const out = D.decodeTrace(C8_TRACE);
  assert.deepStrictEqual(errors(out), []);
  const names = out.filter((f) => /^Command/.test(f.name)).map((f) => f.value);
  assert.deepStrictEqual(names, ['SELECT', 'SELECT', 'GET PROCESSING OPTIONS', 'EXCHANGE RELAY RESISTANCE DATA', 'READ RECORD', 'READ RECORD',
    'READ DATA', 'GENERATE AC', 'WRITE DATA']);
  out.filter((f) => /^Command [3-9]/.test(f.name)).forEach((f) => assert.match(insNote(f), /Book C-8 .*\[emvc8\]/, f.name));
  // SELECT: Card Qualifier in BF0C
  assert.match(findTag(out[3], '9F2C').value, /VERSION 2/);
  // GPO command: PDOL values split with the PDOL from the SELECT response
  assert.match(findTag(out[4], '9F2B').value, /local authentication enabled/);
  assert.strictEqual(findTag(out[4], '9E').children.length, 2);
  // GPO response: Kernel 8 AIP, Card Key Data, CDOL1
  assert.match(findTag(out[5], '82').value, /Offline capable/);
  assert.strictEqual(findTag(out[5], '9F8103').value, 'NFIELD 32 (64 bytes)');
  // ERRD response timings
  assert.match(JSON.stringify(out[7]), /Max Time For Processing Relay Resistance APDU","hex":"0030","value":"4800 µs/);
  // encrypted record
  assert.match(findTag(out[11], 'DA').value, /encrypted/);
  // READ DATA response: encrypted envelope + MAC
  assert.deepStrictEqual(out[13].children[0].children.map((x) => x.name), ['Encrypted Data Envelope', 'MAC']);
  // GENERATE AC: CDOL1 split from the GPO response, Kernel 8 TVR inside it, response objects
  assert.match(findTag(out[14], '95').value, /Kernel 8 processing and TVR format/);
  assert.match(out[14].children.find((x) => x.name === 'P2').value, /More commands to follow/);
  assert.strictEqual(findTag(out[15], '9F8102').value, '02: ONLINE PIN');
  assert.match(findTag(out[15], '9F10').value, /proprietary/);
  assert.ok(!out[15].children[0].children.some((x) => x.name === 'Mandatory data check'));
  assert.strictEqual(out[17].children[0].children[0].name, 'MAC');
});

test('the generic contactless trace is not taken over by Kernel 8', () => {
  const out = D.decodeTrace([
    '> 80A8000002830000', '< 770A82021980940408010100 9000',
    '> 80AE80000500000010009000',
  ].join('\n'));
  assert.strictEqual(out[0].value, 'GET PROCESSING OPTIONS');
  assert.match(insNote(out[0]), /\[emv\]/);
  assert.match(findTag(out[1], '82').value, /CDA supported/);
});
