'use strict';
const test = require('node:test');
const assert = require('node:assert');
const Decoder = require('../public/lib/dec-core.js');

const d = Decoder.create([]);

// Find a field by name (string prefix or RegExp) anywhere in the tree.
function find(f, pred) {
  const list = Array.isArray(f) ? f : [f];
  const test = typeof pred === 'function' ? pred
    : pred instanceof RegExp ? (x) => pred.test(x.name || '')
      : (x) => (x.name || '').startsWith(pred);
  for (const x of list) {
    if (!x) continue;
    if (test(x)) return x;
    const r = x.children && find(x.children, test);
    if (r) return r;
  }
  return null;
}
const byTag = (f, tag) => find(f, (x) => x.tag === tag);
const child = (f, name) => (f.children || []).find((c) => c.name === name);

test('parseCommand: ISO 7816-4 cases 1, 2S, 3S, 4S', () => {
  let c = d.parseCommand('00A40000');
  assert.strictEqual(c.case, '1');
  assert.strictEqual(c.le, null);
  c = d.parseCommand('00B0000010');
  assert.strictEqual(c.case, '2S');
  assert.strictEqual(c.le, 16);
  c = d.parseCommand('00C0000000');
  assert.strictEqual(c.le, 256);
  c = d.parseCommand('00A40000023F00');
  assert.strictEqual(c.case, '3S');
  assert.strictEqual(c.lc, 2);
  assert.deepStrictEqual(Array.from(c.data), [0x3f, 0x00]);
  c = d.parseCommand('00A404000E315041592E5359532E444446303100');
  assert.strictEqual(c.case, '4S');
  assert.strictEqual(c.lc, 14);
  assert.strictEqual(c.le, 256);
  assert.strictEqual(c.insName, 'SELECT');
  assert.strictEqual(c.moduleId, 'iso');
});

test('parseCommand: extended cases 2E, 3E, 4E', () => {
  let c = d.parseCommand('00B00000000000');
  assert.strictEqual(c.case, '2E');
  assert.strictEqual(c.le, 65536);
  c = d.parseCommand('00B000000001F4');
  assert.strictEqual(c.le, 500);
  c = d.parseCommand('00DA01010000030A0B0C');
  assert.strictEqual(c.case, '3E');
  assert.strictEqual(c.lc, 3);
  c = d.parseCommand('002A9E9A000003AABBCC0000');
  assert.strictEqual(c.case, '4E');
  assert.strictEqual(c.lc, 3);
  assert.strictEqual(c.le, 65536);
  c = d.parseCommand('002A9E9A000003AABBCC0100');
  assert.strictEqual(c.le, 256);
});

test('parseCommand: Lc mismatch gives an error but still decodes', () => {
  const c = d.parseCommand('00A4040005A000');
  assert.ok(c.error);
  const f = d.decodeCommand('00A4040005A000');
  assert.strictEqual(f.severity, 'error');
  assert.ok(find(f, 'Length error'));
  assert.strictEqual(f.value, 'SELECT');
  assert.ok(find(f, 'Data: DF name'));
  const short = d.decodeCommand('00A4');
  assert.strictEqual(short.severity, 'error');
});

test('CLA decoding', () => {
  const ch = (cla) => d.decodeCommand(cla + 'A4000000').children[0];
  assert.match(ch('00').value, /Interindustry.*No SM.*channel 0/);
  assert.match(ch('13').value, /command chaining.*channel 3/);
  assert.match(ch('0C').value, /header authenticated/);
  assert.match(ch('08').value, /not authenticated/);
  assert.match(ch('04').value, /Proprietary secure messaging/);
  assert.match(ch('40').value, /further.*channel 4/i);
  assert.match(ch('6F').value, /SM according.*channel 19/);
  assert.strictEqual(ch('20').severity, 'warn');
  assert.match(ch('84').value, /Proprietary.*Proprietary secure messaging/);
  assert.match(ch('E1').value, /Proprietary.*channel 5/);
  assert.strictEqual(ch('FF').severity, 'error');
  const c = d.parseCommand('0BA4000000');
  assert.strictEqual(c.logicalChannel, 3);
  assert.strictEqual(c.secureMessaging, true);
  assert.ok(Array.isArray(ch('00').bits));
});

test('INS checks: invalid 6X/9X and odd INS', () => {
  const f = d.decodeCommand('00600000');
  assert.strictEqual(find(f, 'INS').severity, 'error');
  const g = d.decodeCommand('00CB3FFF045C025F50');
  assert.match(find(g, 'INS').note, /Odd INS/);
  assert.ok(byTag(g, '5C'));
});

test('SELECT by AID 00A404000E315041592E5359532E444446303100', () => {
  const f = d.decodeCommand('00A404000E315041592E5359532E444446303100');
  assert.strictEqual(f.value, 'SELECT');
  const names = f.children.map((c) => c.name);
  assert.deepStrictEqual(names.slice(0, 5), ['CLA', 'INS', 'P1', 'P2', 'Lc']);
  assert.match(child(f, 'P1').value, /DF name/);
  assert.match(child(f, 'P2').value, /FCI.*First or only/);
  const data = find(f, 'Data: DF name');
  assert.strictEqual(data.hex, '315041592E5359532E4444463031');
  assert.match(data.value, /1PAY\.SYS\.DDF01/);
  assert.match(child(f, 'Le').value, /256/);
  assert.match(f.note, /Case 4S/);
});

test('SELECT variants: FID, path, FCP request', () => {
  let f = d.decodeCommand('00A40004023F0000');
  assert.match(find(f, 'Data: file identifier').value, /MF/);
  assert.match(child(f, 'P2').value, /FCP/);
  f = d.decodeCommand('00A40800047F106F3A');
  assert.match(find(f, 'Data: path').value, /3F00\/7F10\/6F3A/);
  f = d.decodeCommand('00A4000C');
  assert.match(child(f, 'P2').value, /No response data/);
});

test('READ RECORD 00B2010C00 (SFI 1, record 1)', () => {
  const f = d.decodeCommand('00B2010C00');
  assert.strictEqual(f.value, 'READ RECORD(S)');
  assert.match(child(f, 'P1').value, /Record number 1/);
  assert.match(child(f, 'P2').value, /SFI 1; Record number in P1/);
  const g = d.decodeCommand('00B2011400');
  assert.match(child(g, 'P2').value, /SFI 2/);
  const h = d.decodeCommand('00B2000500');
  assert.match(child(h, 'P2').value, /Currently selected EF; All records from P1/);
});

test('READ BINARY offset and SFI', () => {
  let f = d.decodeCommand('00B0811000');
  assert.match(child(f, 'P1').value, /SFI 1/);
  assert.match(child(f, 'P2').value, /Offset 16/);
  f = d.decodeCommand('00B0012000');
  assert.match(child(f, 'P1-P2').value, /Offset 288/);
});

test('GET RESPONSE, GET DATA, VERIFY, MANAGE CHANNEL, MSE, PSO', () => {
  let f = d.decodeCommand('00C000001C');
  assert.strictEqual(f.value, 'GET RESPONSE');
  assert.match(child(f, 'Le').value, /^28 bytes/);
  f = d.decodeCommand('00CA5F5000');
  assert.match(child(f, 'P1-P2').value, /5F50: Uniform resource locator/);
  f = d.decodeCommand('0020008000');
  assert.match(child(f, 'P2').value, /EMV: plaintext PIN/);
  f = d.decodeCommand('00200081');
  assert.match(find(f, 'Data').value, /retry counter/);
  assert.match(child(f, 'P2').value, /Specific reference data #1/);
  f = d.decodeCommand('002000800824123456FFFFFFFF');
  assert.match(find(f, 'Data: plaintext PIN block').value, /PIN length 4/);
  f = d.decodeCommand('0070000001');
  assert.match(child(f, 'P1').value, /Open/);
  const r = d.decodeResponse('029000', '0070000001');
  assert.strictEqual(find(r, 'Assigned logical channel').value, '2');
  f = d.decodeCommand('002241B606830101800191');
  assert.match(child(f, 'P1').value, /SET.*computation/);
  assert.match(child(f, 'P2').value, /DST/);
  assert.strictEqual(byTag(f, '83').name, 'Key reference (direct use)');
  f = d.decodeCommand('002A9E9A0420AABBCC00');
  assert.match(child(f, 'P1-P2').value, /COMPUTE DIGITAL SIGNATURE/);
  f = d.decodeCommand('002A80860400112233');
  assert.match(child(f, 'P1-P2').value, /DECIPHER/);
});

test('status words', () => {
  const sw = (h, c) => d.decodeResponse(h, c).children.at(-1);
  assert.match(sw('9000').value, /Normal processing/);
  assert.strictEqual(sw('9000').severity, 'info');
  assert.match(sw('6A82').value, /file or application not found/i);
  assert.strictEqual(sw('6A82').severity, 'error');
  assert.strictEqual(sw('611C').value, 'Normal processing: 28 bytes still available, use GET RESPONSE with Le=1C');
  assert.match(sw('63C2').value, /2 tries remaining/);
  assert.match(sw('63C2', '0020008000').value, /Verification failed: 2 tries remaining/);
  assert.match(sw('6C10').value, /16 data bytes available.*Le=10/);
  assert.match(sw('6210').value, /triggering by the card/);
  assert.match(sw('6283').value, /deactivated/);
  assert.match(sw('6984').value, /reference data not usable/);
  assert.match(sw('6E00').value, /class not supported/);
  assert.match(sw('9123').value, /proprietary/i);
  assert.strictEqual(sw('1234').severity, 'error');
  assert.match(d.decodeStatusWord('6D00').value, /instruction code not supported/);
});

test('describeTlv on FCI 6F1A...', () => {
  const fields = d.describeTlv('6F1A840E315041592E5359532E4444463031A5088801025F2D02656E');
  assert.strictEqual(fields.length, 1);
  const fci = fields[0];
  assert.strictEqual(fci.tag, '6F');
  assert.match(fci.name, /FCI/);
  assert.strictEqual(byTag(fci, '84').value, '"1PAY.SYS.DDF01"');
  assert.strictEqual(byTag(fci, 'A5').children.length, 2);
  assert.strictEqual(byTag(fci, '88').value, 'SFI 2');
  assert.strictEqual(byTag(fci, '5F2D').value, 'en');
  assert.ok(byTag(fci, '84').source);
});

test('describeTlv: malformed TLV returns partial results with an error field', () => {
  const fields = d.describeTlv('5F2D02656E6F05AABB');
  assert.strictEqual(fields[0].value, 'en');
  assert.ok(fields.some((f) => f.severity === 'error'));
  const nested = d.describeTlv('6F0884025F2D');
  assert.ok(find(nested, (f) => f.severity === 'error'));
  assert.doesNotThrow(() => d.describeTlv('ZZ'));
  assert.strictEqual(d.describeTlv('ZZ')[0].severity, 'error');
  const unk = d.describeTlv('DF7F0348656C');
  assert.match(unk[0].note, /private class, primitive/);
  assert.strictEqual(unk[0].value, '"Hel"');
});

test('FCP parsing (62 template)', () => {
  const resp = d.decodeResponse('62148202422183026F3A8A01058C03030000800200FF9000', '00A4000402 6F3A 00'.replace(/ /g, ''));
  const fcp = byTag(resp, '62');
  assert.ok(fcp);
  const fd = byTag(fcp, '82');
  assert.match(fd.value, /Working EF, linear structure, fixed size, no further information, shareable/);
  assert.ok(find(fd, 'Data coding byte'));
  assert.match(byTag(fcp, '83').value, /6F3A/);
  assert.strictEqual(byTag(fcp, '8A').value, 'Operational state (activated)');
  const sec = byTag(fcp, '8C');
  assert.match(sec.value, /2 security condition/);
  assert.strictEqual(byTag(fcp, '80').value, '255 bytes');
  const df = d.describeTlv('620B82023821830200018801 08'.replace(/ /g, ''));
  assert.match(byTag(df, '82').value, /^DF/);
  assert.strictEqual(byTag(df, '88').value, 'SFI 1');
  const rec = d.describeElement('82', [0x02, 0x21, 0x00, 0x1c, 0x0a], '62');
  assert.strictEqual(find(rec, 'Maximum record size').value, '28 bytes');
  assert.strictEqual(find(rec, 'Number of records').value, '10');
});

test('misc ISO data elements: OID, 7F66, 5F52, 47', () => {
  assert.match(d.describeElement('06', '2A864886F70D010101').value, /1\.2\.840\.113549\.1\.1\.1 \(rsaEncryption\)/);
  const ext = d.describeTlv('7F66080202080002020800');
  assert.strictEqual(find(ext, /command APDU/).value, '2048 bytes');
  assert.strictEqual(find(ext, /response APDU/).value, '2048 bytes');
  const caps = d.describeElement('47', '0000C0');
  assert.match(find(caps, /chaining/).value, /command chaining; extended Lc\/Le supported/);
  const hist = d.describeElement('5F52', '0031C173C0019000');
  assert.ok(find(hist, 'Card service data'));
  const pk = d.describeTlv('7F4906810300AABB820103');
  assert.match(byTag(pk, '81').name, /Modulus/);
});

test('ATR 3B8F8001804F0CA000000306030001000000006A', () => {
  const f = d.decodeAs('atr', '3B8F8001804F0CA000000306030001000000006A');
  assert.strictEqual(f.severity, undefined);
  assert.match(f.value, /direct convention; protocols T=0, T=1; 15 historical bytes/);
  assert.strictEqual(child(f, 'TS').value, 'Direct convention');
  assert.match(child(f, 'T0').value, /K = 15/);
  assert.match(child(f, 'TD1').value, /T=0/);
  assert.match(child(f, 'TD2').value, /T=1/);
  assert.strictEqual(child(f, 'TCK').value, 'Check byte correct');
  assert.match(find(f, 'Card name (NN)').value, /MIFARE Classic 1K/);
  assert.match(find(f, 'Standard (SS)').value, /14443 A, part 3/);
});

test('ATR interface bytes and errors', () => {
  const f = d.decodeAs('atr', '3B9F95801FC78031E073FE211B63E200A6830F9000BE');
  // ISO checks only: TA1 = 95 → Fi 512, Di 16
  assert.match(child(f, 'TA1').value, /Fi=512.*Di=16/);
  assert.match(child(f, 'TA3').value, /T=15.*class A \(5 V\), B \(3 V\), C \(1\.8 V\)/);
  const t1 = d.decodeAs('atr', '3BF81300008131FE454A434F5076323431B7');
  assert.match(child(t1, 'TA3').value, /IFSC = 254/);
  assert.match(child(t1, 'TB3').value, /BWI=4, CWI=5/);
  const bad = d.decodeAs('atr', '3B8F8001804F0CA000000306030001000000006B');
  assert.strictEqual(bad.severity, 'error');
  const trunc = d.decodeAs('atr', '3B8F80');
  assert.strictEqual(trunc.severity, 'error');
  const t0only = d.decodeAs('atr', '3B021450');
  assert.strictEqual(t0only.severity, undefined);
  assert.strictEqual(child(t0only, 'TCK'), undefined);
  const hist = d.decodeAs('historical', '80318065B0831100C883009000');
  assert.ok(find(hist, 'Card service data'));
});

test('trace pairing', () => {
  const trace = [
    '# PPSE selection',
    '12:00:01.123 > 00A404000E325041592E5359532E444446303100',
    '12:00:01.200 < 6A82',
    'C-APDU: 00 A4 04 00 0E 31 50 41 59 2E 53 59 53 2E 44 44 46 30 31 00',
    'R-APDU: 61 1C   // more data',
    'TX: 00C000001C',
    'RX: 6F1A840E315041592E5359532E4444463031A5088801025F2D02656E9000',
    'Command: 00B2010C00',
    'Response: 6A83',
    '-> 0084000008',
    '<- 0102030405060708 9000',
    '',
    '0020008000',
    '63C2',
  ].join('\n');
  const out = d.decodeTrace(trace);
  const names = out.map((f) => f.name);
  assert.strictEqual(out.length, 12);
  assert.strictEqual(names[0], 'Command 1: SELECT');
  assert.match(names[1], /^Response 1: 6A82/);
  assert.match(names[3], /^Response 2: 611C .*28 bytes/);
  assert.strictEqual(names[4], 'Command 3: GET RESPONSE');
  assert.match(out[5].note, /continuation of SELECT/);
  assert.ok(byTag(out[5], '6F'));
  assert.strictEqual(names[6], 'Command 4: READ RECORD(S)');
  assert.match(names[7], /Record not found/);
  assert.strictEqual(names[8], 'Command 5: GET CHALLENGE');
  assert.ok(find(out[9], 'Challenge'));
  assert.strictEqual(names[10], 'Command 6: VERIFY');
  assert.match(names[11], /2 tries remaining/);
});

test('decodeAuto choices', () => {
  assert.strictEqual(d.decodeAuto('00A404000E315041592E5359532E444446303100').detected, 'command');
  assert.strictEqual(d.decodeAuto('00B2010C00').detected, 'command');
  assert.strictEqual(d.decodeAuto('9000').detected, 'response');
  assert.strictEqual(d.decodeAuto('6A82').detected, 'response');
  assert.strictEqual(d.decodeAuto('6F1A840E315041592E5359532E4444463031A5088801025F2D02656E9000').detected, 'response');
  const tlv = d.decodeAuto('6F1A840E315041592E5359532E4444463031A5088801025F2D02656E');
  assert.strictEqual(tlv.detected, 'tlv');
  assert.match(tlv.note, /Auto-detected as BER-TLV/);
  const atr = d.decodeAuto('3B8F8001804F0CA000000306030001000000006A');
  assert.strictEqual(atr.detected, 'atr');
  assert.strictEqual(d.decodeAuto('FFFFFF').detected, 'raw');
  assert.match(d.decodeAuto('9000').note, /Alternatives/);
});

test('decodeAs / listDecoders', () => {
  const ids = d.listDecoders().map((x) => x.id);
  for (const id of ['command', 'response', 'tlv', 'atr', 'historical']) assert.ok(ids.includes(id), id);
  assert.strictEqual(d.decodeAs('tlv', '5F2D02656E').children[0].value, 'en');
  assert.strictEqual(d.decodeAs('nope', '00').severity, 'error');
  assert.strictEqual(d.decodeCommand('XYZ').severity, 'error');
});

test('fake domain module: tags, context tags, commands, status words, decoders', () => {
  const fake = {
    id: 'fake',
    tags: {
      '9F99': { name: 'Fake Counter', format: 'b', source: 'Fake spec', decode: (b) => ({ value: 'count=' + b[0] }) },
      '4F': { name: 'Fake AID', format: 'b', decode: (b, ctx) => (b[0] === 0xa0 ? { value: 'Fake Application' } : null) },
      '9F98': { name: 'Throws', decode: () => { throw new Error('boom'); } },
      '9F97': { name: 'Fake numeric', format: 'n' },
    },
    contextTags: { 'E3': { '9F70': { name: 'Fake Life Cycle', decode: () => ({ value: 'SELECTABLE' }) } } },
    commands: [
      { ins: 0xa8, cla: 'proprietary', name: 'FAKE GPO', source: 'Fake 1.2',
        decode: (cmd, ctx) => [ctx.U.field('P1-P2', [cmd.p1, cmd.p2], 'fake params'), ctx.U.field('Data', cmd.data, 'fake data'), ctx.U.field('Fake extra', null, 'x')],
        decodeResponse: (data, sw, cmd, ctx) => [ctx.U.field('Fake response', data, 'resp ' + sw + ' ' + ctx.command.insName)],
        statusWords: { '6985': 'Fake: conditions not satisfied for GPO' } },
      { ins: 0xa4, cla: 'iso', name: 'FAKE SELECT' },
      { ins: 0xca, cla: 'proprietary', name: 'FAKE GET DATA' },
    ],
    statusWords: { '6A82': 'Fake: application not on card', '9F00': 'Fake proprietary' },
    decoders: {
      fakebits: { name: 'Fake bitmap', decode: (b) => ({ name: 'Fake bitmap', hex: '', value: 'ok' + b.length }), detect: (b) => (b.length === 3 && b[0] === 0xee ? 0.99 : 0) },
    },
  };
  const fd = Decoder.create([fake]);
  assert.strictEqual(fd.describeElement('9F99', [5]).value, 'count=5');
  assert.strictEqual(fd.describeElement('9F99', [5]).source, 'Fake spec');
  assert.strictEqual(fd.describeElement('9F98', [5]).severity, 'error');
  assert.strictEqual(fd.describeElement('9F97', [0x12, 0x34]).value, '1234');
  assert.strictEqual(byTag(fd.describeTlv('E3049F700107'), '9F70').value, 'SELECTABLE');
  assert.strictEqual(byTag(fd.describeTlv('9F700107'), '9F70').name, 'Unknown data element');
  // proprietary command from the module
  const c = fd.decodeCommand('80A8000002830000');
  assert.strictEqual(c.value, 'FAKE GPO');
  assert.strictEqual(child(c, 'P1-P2').value, 'fake params');
  assert.strictEqual(child(c, 'Data').value, 'fake data');
  assert.ok(child(c, 'Fake extra'));
  assert.ok(!child(c, 'P1'));
  const r = fd.decodeResponse('77029F009000', '80A8000002830000');
  assert.strictEqual(find(r, 'Fake response').value, 'resp 9000 FAKE GPO');
  const sw = fd.decodeResponse('6985', '80A8000002830000').children.at(-1);
  assert.strictEqual(sw.value, 'Fake: conditions not satisfied for GPO');
  assert.match(sw.note, /conditions of use not satisfied/);
  // module-wide SW before ISO, both shown
  const sw2 = fd.decodeStatusWord('6A82');
  assert.strictEqual(sw2.value, 'Fake: application not on card');
  assert.match(sw2.note, /iso: Checking error: file or application not found/);
  assert.strictEqual(sw2.children.length, 2);
  // command preference: ISO built-in first for interindustry CLA, module first for proprietary CLA
  assert.strictEqual(fd.parseCommand('00A4040000').insName, 'SELECT');
  assert.strictEqual(fd.parseCommand('80CA9F3600').insName, 'FAKE GET DATA');
  assert.strictEqual(fd.parseCommand('00CA9F3600').insName, 'GET DATA');
  assert.strictEqual(fd.findCommands(0x00, 0xa4)[1].moduleId, 'fake');
  // SELECT AID naming via the module's 4F
  const sel = fd.decodeCommand('00A4040007A000000003101000');
  assert.strictEqual(find(sel, 'Data: DF name').value, 'Fake Application');
  // GET DATA P1P2 named via module tag
  assert.match(child(fd.decodeCommand('00CA9F9900'), 'P1-P2').value, /Fake Counter/);
  // decoders
  assert.ok(fd.listDecoders().some((x) => x.id === 'fakebits'));
  assert.strictEqual(fd.decodeAs('fakebits', 'EE0102').value, 'ok3');
  assert.strictEqual(fd.decodeAs('fake:fakebits', 'EE0102').value, 'ok3');
  assert.strictEqual(fd.decodeAuto('EE0102').detected, 'fake:fakebits');
});
