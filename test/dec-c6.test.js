'use strict';
// EMV Contactless Kernel 6 (Book C-6) module: data objects, bit layouts, kernel-aware tag meanings,
// kernel detection and the Kernel 6 commands. All values are invented.
const test = require('node:test');
const assert = require('node:assert');
const Decoder = require('../public/lib/dec-core.js');
const emv = require('../public/lib/dec-emv.js');
const c8 = require('../public/lib/dec-c8.js');
const c6 = require('../public/lib/dec-c6.js');
const gp = require('../public/lib/dec-gp.js');
const iso14443 = require('../public/lib/dec-14443.js');

const D = Decoder.create([emv, c8, c6, gp, iso14443]);

function el(tag, hex, opts) { return D.describeElement(tag, hex, undefined, opts); }
const K6 = { kernel: '6' };
function bitTexts(f) { return f.bits.filter((r) => r.set && !r.rfu && (r.mask & (r.mask - 1)) === 0).map((r) => r.text); }
function walk(f, fn) { (Array.isArray(f) ? f : [f]).forEach((x) => { fn(x); if (x.children) walk(x.children, fn); }); }
function findTag(fields, tag) { let r = null; walk(fields, (x) => { if (!r && x.tag === tag) r = x; }); return r; }
function findName(fields, re) { let r = null; walk(fields, (x) => { if (!r && re.test(x.name)) r = x; }); return r; }
function errors(fields) { const e = []; walk(fields, (x) => { if (x.severity === 'error') e.push(x.name + ': ' + x.note); }); return e; }
function warnings(fields) { const e = []; walk(fields, (x) => { if (x.severity === 'warn') e.push(x.name + ': ' + x.note); }); return e; }
function insNote(f) { return f.children.find((c) => c.name === 'INS').note || ''; }

// Made-up Discover contactless trace: PPSE (Kernel Identifier 06), SELECT with Card Feature
// Version / Descriptor, GET DATA Data Storage Directory, READ RECORD of a Data Container,
// GPO with Extended Logging Data, PUT DATA of a Data Store.
const C6_TRACE = [
  '> 00A404000E325041592E5359532E444446303100',
  '< 6F27840E325041592E5359532E4444463031A515BF0C1261104F07A00000015230108701019F2A0106 9000',
  '> 00A4040007A000000152301000',
  '< 6F3F8407A0000001523010A5345008444953434F5645528701019F380C9F66049F02069F37045F2A02BF0C15DF3A0102DF3B0E01A8020102030405060708090A0B 9000',
  '> 80CADF3D00',
  '< DF3D1C1122334455667788C0FFEE01010200031121C0FFEE0202030010112F 9000',
  '> 00B201AC00',
  '< 010548454C4C4F 9000',
  '> 80A8000019831036000000000000001500A1B2C3D40840DF3C044C4F473100',
  '< 774B820219809F360200079F260811223344556677889F100A011580200000000000009F2701809F7102009057136011123456789019D29122010000000000000F5F340101D106000000005000 9000',
  '> 80DADF3F14C0FFEE0100025452414E534954205A4F4E452032',
  '< 9000',
].join('\n');

test('module shape: id, tags, kernel tags, decoders listed', () => {
  assert.strictEqual(c6.id, 'emvc6');
  for (const t of ['DF3A', 'DF3B', 'DF3C', 'DF3D', 'DF3E', 'DF3F', 'BF10', 'BF11', 'D1', 'DF70']) assert.ok(c6.tags[t], t);
  for (const t of ['9F66', '9F71', '9F53', '9F27', '95', '9F6E', 'DF62', 'DF72']) assert.ok(c6.kernelTags['6'][t], t);
  for (const t of Object.keys(c6.tags).concat(Object.keys(c6.kernelTags['6']))) assert.strictEqual(t, t.toUpperCase());
  // no global tag clashes with another loaded module
  for (const t of Object.keys(c6.tags)) for (const m of [emv, c8, gp]) assert.ok(!(m.tags && m.tags[t]), t + ' also in ' + m.id);
  const ids = D.listDecoders().map((x) => x.id);
  assert.ok(ids.includes('c6-data'));
  assert.ok(ids.includes('c6-ds-write-results'));
});

test('Terminal Transaction Qualifiers in Kernel 6 (9F66)', () => {
  let f = el('9F66', '36000000', K6);
  assert.deepStrictEqual(bitTexts(f), ['EMV mode supported', 'EMV contact chip supported', 'Online PIN supported', 'Signature supported']);
  assert.ok(!f.severity);
  f = el('9F66', 'A1CCE000', K6);
  assert.deepStrictEqual(bitTexts(f), ['Mag stripe mode supported', 'EMV mode supported', 'Offline Data Authentication for online authorisations supported',
    'Online cryptogram required', 'CVM required', 'Fast mode supported', 'Transit terminal: different profile selected',
    'Issuer Update Processing supported', 'Consumer Device CVM supported', 'Consumer Device CVM for transit MCC supported']);
  assert.strictEqual(el('9F66', '40000000', K6).severity, 'warn'); // byte 1 b7 RFU
  assert.strictEqual(el('9F66', '00100000', K6).severity, 'warn'); // byte 2 b5 RFU
  f = el('9F66', '360000', K6);
  assert.strictEqual(f.severity, 'warn');
  assert.match(f.note, /Length 3, expected 4/);
});

test('Card Processing Requirements (9F71)', () => {
  let f = el('9F71', 'C000', K6);
  assert.deepStrictEqual(bitTexts(f), ['Online PIN required', 'Signature required']);
  f = el('9F71', '3081', K6);
  assert.deepStrictEqual(bitTexts(f), ['PID limit reached: loyalty transaction approved', 'Consumer Device CVM performed',
    'Switch to other interface if unable to process online', 'CVM fallback to No CVM allowed']);
  f = el('9F71', '007E', K6);
  assert.strictEqual(bitTexts(f).length, 6);
  assert.ok(!f.severity);
  assert.strictEqual(el('9F71', '0100', K6).severity, 'warn'); // byte 1 b1 RFU
  assert.strictEqual(el('9F71', '00', K6).severity, 'warn');
});

test('Contactless Card Verification Results (9F53)', () => {
  let f = el('9F53', '9300000000000000', K6);
  assert.match(f.value, /^Card decision TC; Online PIN required; Script counter .*: 3/);
  f = el('9F53', '2081A0064A5F8B6A', K6);
  assert.match(f.value, /^Card decision ARQC/);
  const t = bitTexts(f);
  for (const s of ['Online cryptogram required', 'Confirmation code verification performed and failed', 'CVM required',
    'Consecutive CVM transaction limit 1 exceeded (CVM-Cons 1)', 'Invalid PDOL check', 'PDOL forced online (during GPO)',
    'Upper cumulative offline transaction amount limit exceeded (UCOA)', 'TTQ: contact chip supported', 'Data Storage Directory retrieved']) assert.ok(t.includes(s), s);
  assert.match(f.value, /PDOL-Decline \/ PDOL-Online check ID .*: 5/);
  assert.match(f.value, /Transaction profile ID: 15/);
  assert.match(f.value, /Program ID used for the transaction: 6A/);
  assert.strictEqual(el('9F53', '0000000000000400', K6).severity, 'warn'); // byte 7 b3 RFU
  assert.strictEqual(el('9F53', '00000000000000', K6).severity, 'warn');
});

test('CID and TVR in Kernel 6', () => {
  assert.strictEqual(el('9F27', '80', K6).value, 'ARQC');
  assert.strictEqual(el('9F27', '48', K6).value, 'TC, advice required');
  assert.strictEqual(el('9F27', '41', K6).severity, 'warn'); // reason codes carry no information in Kernel 6
  assert.ok(!el('9F27', '41').severity); // generic EMV: reason code 1 (service not allowed)
  let f = el('95', '8408040040', K6);
  assert.deepStrictEqual(bitTexts(f), ['Offline data authentication was not performed', 'CDA failed', 'New card', 'Online PIN entered', 'Issuer authentication failed']);
  assert.match(f.note, /Book C-6 D\.38/);
  assert.strictEqual(el('95', '0000000001', K6).severity, 'warn'); // byte 5 b1 reserved for contactless
});

test('Card Feature Version / Descriptor, Card ID, Extended Logging, PID, Offline Balance', () => {
  assert.match(el('DF3A', '02').value, /^02/);
  assert.strictEqual(el('DF3A', '01').severity, 'warn');
  let f = el('DF3B', '07A803' + '00112233445566778899AA');
  assert.strictEqual(f.value, 'Data Storage (SFI 21, 3 containers), Extended Logging, Tearing Recovery');
  assert.ok(!f.severity);
  f = el('DF3B', '0200000102030405060708090A0B');
  assert.strictEqual(f.value, 'Extended Logging');
  f = el('DF3B', '0108000102030405060708090A0B'); // SFI 1 is outside 21-30
  assert.strictEqual(f.severity, 'warn');
  assert.strictEqual(el('DF3B', '01A802').severity, 'error');
  assert.strictEqual(el('DF3B', '01A80201').severity, 'warn'); // Card ID too short
  assert.ok(!el('DF3E', '0102030405060708090A0B').severity);
  assert.strictEqual(el('DF3E', '0102').severity, 'warn');
  assert.strictEqual(el('DF3C', '4C4F4731').value, '"LOG1"');
  assert.strictEqual(el('DF3C', '00'.repeat(33)).severity, 'warn');
  assert.match(el('DF70', '6B').value, /6B: loyalty program, count each/);
  assert.match(el('DF70', '5F').value, /both/);
  assert.strictEqual(el('DF70', '64').severity, 'warn');
  assert.strictEqual(el('DF70', '8A').severity, 'warn');
  assert.strictEqual(el('D1', '000000012345').value, '123.45');
  assert.strictEqual(el('D1', '0000000123').severity, 'warn');
  assert.strictEqual(el('D1', '00000001234A').severity, 'error');
});

test('Data Storage Directory (DF3D) and Data Store (DF3F)', () => {
  let f = el('DF3D', '1122334455667788' + 'C0FFEE01010200031121' + 'C0FFEE0202030010112F');
  assert.strictEqual(f.value, '2 Data Containers');
  const e1 = f.children[1];
  assert.strictEqual(e1.value, 'C0FFEE01, record 1, Transient Container');
  assert.match(e1.children[4].note, /matches this DSD_UN; commit flags 0001/);
  assert.match(f.children[2].children[4].note, /updated with PUT DATA/);
  assert.strictEqual(el('DF3D', '1122334455667788').value, 'no Data Containers allocated');
  assert.strictEqual(el('DF3D', '1122334455667788C0FFEE').severity, 'error');
  assert.strictEqual(el('DF3D', '1122').severity, 'error');
  f = el('DF3D', '1122334455667788' + 'C0FFEE01190400031121'); // record 25, type RFU bits
  assert.strictEqual(f.severity, 'warn');

  f = el('DF3F', 'C0FFEE010002' + '48454C4C4F');
  assert.strictEqual(f.value, 'Transient Container C0FFEE01, 5 bytes of data');
  assert.strictEqual(f.children[3].value, '"HELLO"');
  f = el('DF3F', 'C0FFEE020003' + 'AA'.repeat(16) + '00'.repeat(16) + '0102');
  assert.strictEqual(f.value, 'Operator Container C0FFEE02, 2 bytes of data');
  assert.deepStrictEqual(f.children.map((c) => c.name), ['Container ID', 'Record', 'Type', 'Update Code Hash', 'Update Code Mask', 'Operator Data']);
  assert.strictEqual(el('DF3F', 'C0FFEE020003AABB').severity, 'error');
  assert.strictEqual(el('DF3F', 'C0FFEE010101').severity, 'warn'); // record must be 00, type 01 not writable
  assert.strictEqual(el('DF3F', 'C0FF').severity, 'error');
  // template BF10 holds Data Stores
  const t = D.describeTlv('BF100BDF3F08C0FFEE0100024142');
  assert.strictEqual(t[0].name, 'Data Storage Update Template');
  assert.strictEqual(findTag(t, 'DF3F').value, 'Transient Container C0FFEE01, 2 bytes of data');
});

test('Data Storage Write Results decoder', () => {
  let f = D.decodeAs('c6-ds-write-results', new Uint8Array([0x83]));
  assert.match(f.value, /All Data Stores successfully processed; Data Stores successfully processed: 3/);
  f = D.decodeAs('c6-ds-write-results', new Uint8Array([0x40]));
  assert.strictEqual(f.severity, 'warn');
  assert.strictEqual(D.decodeAs('c6-ds-write-results', new Uint8Array([1, 2])).severity, 'error');
});

test('clash: generic meaning + "In Kernel 6" note when the kernel is unknown, Kernel 6 when chosen', () => {
  let f = el('9F71', '8000');
  assert.match(f.name, /Protected Data Envelope 2/);
  assert.match(f.note, /In Kernel 6: Card Processing Requirements \(CPR\) = Online PIN required/);
  f = el('9F53', '0000000000000000');
  assert.match(f.note, /In Kernel 6: Contactless Card Verification Results/);
  f = el('9F66', '36000000');
  assert.match(f.note, /In Kernel 6: Terminal Transaction Qualifiers/);
  f = el('9F66', '36000000', K6);
  assert.ok(!/In Kernel/.test(f.note || ''));
  assert.strictEqual(f.source, 'EMV Contactless Book C-6 D.37');
  assert.strictEqual(el('9F6E', '0102030405060708', K6).name, 'Form Factor Identifier (FFI)');
  assert.strictEqual(el('9F6E', '01020304', K6).severity, 'warn');
  assert.strictEqual(el('DF62', '0001', K6).name, 'Application Selection Flag (ASF)');
  // Kernel 8 meaning wins in Kernel 8
  assert.ok(!/Card Processing/.test(el('9F71', '8000', { kernel: '8' }).name));
});

test('kernel detection: Kernel 6 only data and commands', () => {
  assert.strictEqual(D.detectKernel({ data: Uint8Array.from(Buffer.from('DF3A0102', 'hex')) }), '6');
  assert.strictEqual(c6.detectKernel({ command: D.parseCommand(Buffer.from('80D000000483020000', 'hex')) }), '6');
  assert.strictEqual(c6.detectKernel({ data: Buffer.from('9F360200019F7102C000', 'hex') }), null); // 9F71 alone is not Kernel 6 evidence
  const sel = D.parseCommand(Buffer.from('00A4040007A000000152301000', 'hex'));
  Object.defineProperty(sel, 'response', { value: Uint8Array.from(Buffer.from('6F10A50EBF0C0BDF3A0102DF3B0401A802009000', 'hex')), enumerable: false });
  const gpo = D.parseCommand(Buffer.from('80A80000028300', 'hex'));
  assert.strictEqual(c6.detectKernel({ history: [sel], command: gpo }), '6');
  const sel2 = D.parseCommand(Buffer.from('00A4040007A000000003101000', 'hex'));
  assert.strictEqual(c6.detectKernel({ history: [sel, sel2], command: gpo }), null); // evidence was for the previous application
});

test('commands: match() keys on Kernel 6', () => {
  const dgpo = Buffer.from('80D00700138302AABBBF100CDF3F09C0FFEE01000248495A00', 'hex');
  let c = D.decodeCommand(dgpo);
  assert.strictEqual(c.value, 'DATA GET PROCESSING OPTIONS');
  const p1 = c.children.find((x) => x.name === 'P1');
  assert.strictEqual(p1.value, 'Commit update if TC; Commit update if ARQC; Commit update if AAC');
  assert.strictEqual(findTag(c, 'DF3F').value, 'Transient Container C0FFEE01, 3 bytes of data');
  assert.deepStrictEqual(errors(c), []);
  // DATA GPO with Extended Logging instead of BF10 is flagged
  c = D.decodeCommand(Buffer.from('80D000000883020000DF3C014100', 'hex'), { kernel: '6' });
  assert.ok(warnings(c).some((w) => /Not expected here/.test(w)));
  c = D.decodeCommand(Buffer.from('80D18F00138302AABBBF100CDF3F09C0FFEE01000248495A00', 'hex'));
  assert.strictEqual(c.value, 'RESUME GET PROCESSING OPTIONS');
  assert.match(c.children.find((x) => x.name === 'P1').value, /Resume a transaction started with DATA GPO/);
  assert.ok(!/RESUME/.test(D.decodeCommand(Buffer.from('80D10000028300', 'hex'), { kernel: '8' }).value));
  // GPO: Kernel 6 only with the kernel in effect
  assert.ok(!/emvc6/.test(insNote(D.decodeCommand(Buffer.from('80A80000028300', 'hex')))));
  c = D.decodeCommand(Buffer.from('80A80000028300', 'hex'), { kernel: '6' });
  assert.match(insNote(c), /Book C-6 4\.3/);
  // GET DATA of the Data Storage Directory / Offline Balance
  assert.match(insNote(D.decodeCommand(Buffer.from('80CADF3D00', 'hex'))), /emvc6/);
  assert.match(insNote(D.decodeCommand(Buffer.from('80CA00D100', 'hex'), { kernel: '6' })), /emvc6/);
  assert.ok(!/emvc6/.test(insNote(D.decodeCommand(Buffer.from('80CA9F3600', 'hex'), { kernel: '6' }))));
  // PUT DATA: Data Store with CLA 80, issuer variants with CLA 84 + MAC
  c = D.decodeCommand(Buffer.from('80DADF3F08C0FFEE0100024142', 'hex'));
  assert.match(insNote(c), /emvc6/);
  assert.strictEqual(findName(c, /^Data Store$/).value, 'Transient Container C0FFEE01, 2 bytes of data');
  c = D.decodeCommand(Buffer.from('84DADF520C01020304A1A2A3A4A5A6A7A8', 'hex'), { kernel: '6' });
  assert.match(c.children.find((x) => x.name === 'P1-P2 (tag)').value, /Profile Data/);
  assert.ok(c.children.find((x) => x.name === 'MAC'));
  c = D.decodeCommand(Buffer.from('80DA9F5304AABBCCDD', 'hex'), { kernel: '6' });
  assert.ok(warnings(c).some((w) => /only writes the Data Store/.test(w)));
  // script commands
  c = D.decodeCommand(Buffer.from('84DC011C0C7001AAA1A2A3A4A5A6A7A8', 'hex'), { kernel: '6' });
  assert.match(insNote(c), /Book C-6 4\.9/);
  assert.strictEqual(c.children.find((x) => x.name === 'MAC').hex, 'A1A2A3A4A5A6A7A8');
  c = D.decodeCommand(Buffer.from('841E000008A1A2A3A4A5A6A7A8', 'hex'), { kernel: '6' });
  assert.strictEqual(c.value, 'APPLICATION BLOCK');
  assert.match(insNote(c), /Book C-6 4\.10/);
  c = D.decodeCommand(Buffer.from('8418000010A0000001523010FFA1A2A3A4A5A6A7A8', 'hex'), { kernel: '6' });
  assert.ok(c.children.find((x) => /Target AID data/.test(x.name)));
});

test('GPO response checks', () => {
  const gpo = Buffer.from('80A80000028300', 'hex');
  const cmd = D.parseCommand(gpo, { kernel: '6' });
  let r = D.decodeResponse(Buffer.from('770A820219809F360200079000', 'hex'), cmd, { kernel: '6' });
  const m = findName(r, /Mandatory data check/);
  assert.ok(m);
  assert.match(m.value, /9F10, 9F27, 9F71, 9F26/);
  r = D.decodeResponse(Buffer.from('80061980080101009000', 'hex'), cmd, { kernel: '6' });
  assert.ok(findName(r, /Template check/));
  r = D.decodeResponse(Buffer.from('7713820219809F360200079F270180940408010100' + '9000', 'hex'), cmd, { kernel: '6' });
  assert.match(findName(r, /Mandatory data check/).value, /9F10, 9F71$/); // AFL present: 9F26 not required (offline CDA)
  r = D.decodeResponse(Buffer.from('6984', 'hex'), cmd, { kernel: '6' });
  assert.match(JSON.stringify(r), /another interface/);
});

test('decode-as "EMV Kernel 6 (C-6) data"', () => {
  const f = D.decodeAs('c6-data', Buffer.from('9F710280009F6604B6000000', 'hex'));
  assert.strictEqual(f.children[0].name, 'Card Processing Requirements (CPR)');
  assert.strictEqual(f.children[1].name, 'Terminal Transaction Qualifiers (TTQ)');
  assert.match(f.children[1].value, /Mag stripe mode supported/);
});

test('made-up Discover (Kernel 6) trace: command names, nested tags, no errors', () => {
  const out = D.decodeTrace(C6_TRACE);
  assert.deepStrictEqual(errors(out), []);
  assert.deepStrictEqual(warnings(out), []);
  const names = out.filter((f) => /^Command/.test(f.name)).map((f) => f.value);
  assert.deepStrictEqual(names, ['SELECT', 'SELECT', 'GET DATA', 'READ RECORD (Data Container)', 'GET PROCESSING OPTIONS', 'PUT DATA']);
  out.filter((f) => /^Command [3-6]/.test(f.name)).forEach((f) => assert.match(insNote(f), /Book C-6 .*\[emvc6\]/, f.name));
  assert.strictEqual(findTag(out[3], 'DF3B').value, 'Data Storage (SFI 21, 2 containers)');
  assert.strictEqual(findTag(out[5], 'DF3D').value, '2 Data Containers');
  assert.strictEqual(findName(out[7], /^Data Container record$/).value, 'record 1, 5 bytes');
  assert.match(findTag(out[8], '9F66').value, /EMV mode supported; EMV contact chip supported/);
  assert.strictEqual(findTag(out[8], 'DF3C').value, '"LOG1"');
  assert.match(findTag(out[9], '9F71').value, /Switch to other interface if unable to process online; Issuer Update Processing supported/);
  assert.strictEqual(findTag(out[9], 'D1').value, '50.00');
  assert.strictEqual(findName(out[10], /^Data Store$/).value, 'Transient Container C0FFEE01, 14 bytes of data');
});
