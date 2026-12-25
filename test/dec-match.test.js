'use strict';
// Command matching beyond INS + CLA class (match()), trace history, SEARCH RECORD,
// inverse-convention ATRs, IAD formats and explicit field positions.
const test = require('node:test');
const assert = require('node:assert');
const Codec = require('../public/lib/codec.js');
const U = require('../public/lib/decode-util.js');
const Decoder = require('../public/lib/dec-core.js');
const emv = require('../public/lib/dec-emv.js');
const gp = require('../public/lib/dec-gp.js');
const iso14443 = require('../public/lib/dec-14443.js');
const FO = require('../public/lib/field-offsets.js');

const D = Decoder.create([emv, gp, iso14443]);
const ins = (f) => f.children.find((c) => c.name === 'INS');

function chosen(hex, opts) {
  const c = D.parseCommand(hex, opts);
  const f = D.decodeCommand(hex, opts);
  assert.strictEqual(f.value, c.insName);
  return { moduleId: c.moduleId, name: c.insName, note: ins(f).note || '', field: f };
}

test('80 2A: 8E80 is Mastercard COMPUTE CRYPTOGRAPHIC CHECKSUM, anything else GP SCP11 PSO', () => {
  const a = chosen('802A8E800400000901');
  assert.strictEqual(a.moduleId, 'emv');
  assert.strictEqual(a.name, 'COMPUTE CRYPTOGRAPHIC CHECKSUM');
  assert.match(a.note, /Also: PERFORM SECURITY OPERATION \(SCP11\) \[gp\]/);
  const b = chosen('802A0102' + '04' + 'AABBCCDD');
  assert.strictEqual(b.moduleId, 'gp');
  assert.strictEqual(b.name, 'PERFORM SECURITY OPERATION (SCP11)');
  assert.doesNotMatch(b.note, /COMPUTE CRYPTOGRAPHIC CHECKSUM/);
});

test('80 CA GET DATA: GP objects -> gp, EMV objects -> emv, unknown -> generic', () => {
  for (const t of ['0066', '00E0', '00CF', '9F7F', '0042', '0045', '00C1', '00C2', '2F00', 'FF21']) {
    const r = chosen('80CA' + t + '00');
    assert.strictEqual(r.moduleId, 'gp', t);
    assert.strictEqual(r.name, 'GET DATA');
  }
  for (const t of ['9F36', '9F13', '9F17', '9F4F', '9F50', '9F51', '9F52', '9F53', '9F54', 'DF20', 'BF0C']) {
    assert.strictEqual(chosen('80CA' + t + '00').moduleId, 'emv', t);
  }
  for (const t of ['5F2D', '0001', '7F21']) {
    const r = chosen('80CA' + t + '00');
    assert.strictEqual(r.moduleId, 'iso', t);
    assert.strictEqual(r.name, 'GET DATA');
  }
  // Alternatives that matched are listed with their module.
  assert.match(chosen('80CA9F7F00').note, /Also: GET DATA \[iso\]/);
  // GP response decoding follows the choice (CPLC).
  const cplc = '9F7F2A' + '11'.repeat(42);
  const rsp = D.decodeResponse(cplc + '9000', '80CA9F7F00');
  const cp = rsp.children[0].children[0];
  assert.strictEqual(cp.tag, '9F7F');
  assert.ok(cp.children.some((c) => c.name === 'IC Fabricator'));
});

test('EXTERNAL AUTHENTICATE: GP for 84 + 16 bytes or after INITIALIZE UPDATE, EMV for CLA 00', () => {
  const gp84 = chosen('84820000' + '10' + '11'.repeat(16));
  assert.strictEqual(gp84.moduleId, 'gp');
  const gp80 = chosen('80820000' + '10' + '11'.repeat(16));
  assert.strictEqual(gp80.moduleId, 'gp');
  const e = chosen('0082000008' + '1122334455667788');
  assert.strictEqual(e.moduleId, 'emv');
  assert.strictEqual(e.name, 'EXTERNAL AUTHENTICATE');
  assert.ok(e.field.children.some((c) => c.name === 'Issuer Authentication Data'));
  assert.match(e.note, /Also: EXTERNAL AUTHENTICATE \[iso\]/);
  // ISO EXTERNAL AUTHENTICATE with a key reference stays generic.
  assert.strictEqual(chosen('008200810411223344').moduleId, 'iso');
});

test('history: GP EXTERNAL AUTHENTICATE ranks highest right after INITIALIZE UPDATE', () => {
  const ea = '80820000' + '10' + '11'.repeat(16);
  const plain = D.findCommands(ea);
  const after = D.findCommands(ea, { history: ['8050000008112233445566778800'] });
  assert.strictEqual(plain[0].moduleId, 'gp');
  assert.strictEqual(after[0].moduleId, 'gp');
  assert.ok(after[0].score > plain[0].score);
  // GET RESPONSE between the two is skipped.
  const viaGetResp = D.findCommands(ea, { history: ['8050000008112233445566778800', '00C000001C'] });
  assert.strictEqual(viaGetResp[0].score, after[0].score);
});

test('trace: INITIALIZE UPDATE + EXTERNAL AUTHENTICATE get ctx.history', () => {
  const seen = [];
  const probe = {
    id: 'probe',
    commands: [{ ins: 0x82, cla: 'proprietary', name: 'PROBE', match: (cmd, ctx) => { seen.push(ctx.history.map((h) => h.ins)); return false; } }],
  };
  const d2 = Decoder.create([emv, gp, probe]);
  const trace = [
    '> 80 50 00 00 08 11 22 33 44 55 66 77 88 00',
    '< 00 00 11 22 33 44 55 66 77 88 FF 02 00 01 AA BB CC DD EE FF 00 11 22 33 44 55 66 77 88 99 90 00',
    '> 84 82 03 00 10 01 02 03 04 05 06 07 08 A1 A2 A3 A4 A5 A6 A7 A8',
    '< 90 00',
  ].join('\n');
  const out = d2.decodeTrace(trace);
  assert.strictEqual(out.length, 4);
  assert.match(out[0].name, /INITIALIZE UPDATE/);
  assert.match(out[2].name, /Command 2: EXTERNAL AUTHENTICATE/);
  assert.match(ins(out[2]).note, /\[gp\]/);
  assert.ok(seen.length > 0);
  assert.ok(seen.every((h) => h.length === 1 && h[0] === 0x50), JSON.stringify(seen));
  // Same command without history: still GP (CLA 84 + 16 bytes).
  assert.strictEqual(D.parseCommand('84820300100102030405060708A1A2A3A4A5A6A7A8').moduleId, 'gp');
  // History is not serialised with the parsed command.
  const c = D.parseCommand('84820300100102030405060708A1A2A3A4A5A6A7A8', { history: ['8050000008112233445566778800'] });
  assert.strictEqual(c.history.length, 1);
  assert.ok(!Object.keys(c).includes('history'));
});

test('E2 / 24 / 1E: class decides between GP / EMV and ISO', () => {
  let r = chosen('80E28000' + '03' + '010203');
  assert.deepStrictEqual([r.moduleId, r.name], ['gp', 'STORE DATA']);
  r = chosen('00E20000' + '02' + '0102');
  assert.deepStrictEqual([r.moduleId, r.name], ['iso', 'APPEND RECORD']);
  r = chosen('84240000' + '08' + '1122334455667788');
  assert.deepStrictEqual([r.moduleId, r.name], ['emv', 'PIN CHANGE/UNBLOCK']);
  r = chosen('00240001' + '08' + '3132333435363738');
  assert.deepStrictEqual([r.moduleId, r.name], ['iso', 'CHANGE REFERENCE DATA']);
  for (const cla of ['8C', '84']) {
    r = chosen(cla + '1E0000' + '04' + 'AABBCCDD');
    assert.deepStrictEqual([r.moduleId, r.name], ['emv', 'APPLICATION BLOCK'], cla);
  }
});

test('match(): false excludes, numbers rank before CLA class and module order, errors are ignored', () => {
  const mk = (id, def) => ({ id, commands: [Object.assign({ ins: 0x5a, name: id.toUpperCase() }, def)] });
  const d2 = Decoder.create([
    mk('a', { cla: 'proprietary' }),
    mk('b', { cla: 'any', match: (cmd) => (cmd.p1 === 1 ? 4 : false) }),
    mk('c', { cla: 'proprietary', match: () => { throw new Error('boom'); } }),
  ]);
  assert.strictEqual(d2.parseCommand('805A0100').moduleId, 'b');
  assert.strictEqual(d2.parseCommand('805A0200').moduleId, 'a');
  const l = d2.findCommands('805A0200');
  assert.deepStrictEqual(l.map((x) => x.moduleId), ['a', 'c']);
  // Plain (cla, ins) still works and ignores match().
  assert.deepStrictEqual(d2.findCommands(0x80, 0x5a).map((x) => x.moduleId), ['a', 'c', 'b']);
});

test('SEARCH RECORD: P2 search type and data field', () => {
  let f = D.decodeCommand('00A2000C0441424344');
  assert.strictEqual(f.value, 'SEARCH RECORD');
  let p2 = f.children.find((c) => c.name === 'P2');
  assert.match(p2.value, /SFI 1; Simple search/);
  let data = f.children.find((c) => c.name === 'Data');
  assert.strictEqual(data.value, '"ABCD"');
  assert.strictEqual(data.offset, 5);
  assert.strictEqual(data.length, 4);

  f = D.decodeCommand('00A2010E06' + '0400' + '41424344');
  p2 = f.children.find((c) => c.name === 'P2');
  assert.match(p2.value, /Enhanced search/);
  data = f.children.find((c) => c.name === 'Data');
  assert.deepStrictEqual(data.children.map((c) => [c.name, c.offset, c.length]),
    [['Search indication', 5, 1], ['Search configuration', 6, 1], ['Search string', 7, 4]]);

  f = D.decodeCommand('00A20007024142');
  assert.match(f.children.find((c) => c.name === 'P2').value, /Proprietary search/);
  f = D.decodeCommand('00A20001024142');
  p2 = f.children.find((c) => c.name === 'P2');
  assert.strictEqual(p2.severity, 'warn');
  assert.match(p2.value, /RFU/);

  const r = D.decodeResponse('0103059000', '00A2000C0441424344');
  assert.strictEqual(r.children[0].children[0].value, 'Record numbers 1, 3, 5');
});

test('explicit positions win over hex search (repeated bytes) and survive in the UI annotator', () => {
  // Search string 00 00 equals the P1/P2 bytes; explicit offset keeps it on the data.
  const f = FO.annotate(D.decodeCommand('00A2000C020C0C'));
  const data = f.children.find((c) => c.name === 'Data');
  assert.strictEqual(data.offset, 5);
  // Embedded command (tag 52) drops positions relative to its own root.
  const el = D.describeElement('52', Codec.hexToBytes('00A2000C0441424344'));
  const walk = (x) => [x].concat(...(x.children || []).map(walk));
  assert.ok(walk(el).every((x) => x.offset === undefined));
  // shiftPos / stripPos helpers
  const t = { name: 'r', children: [{ name: 'a', offset: 1, length: 2 }] };
  U.shiftPos(t, 3);
  assert.strictEqual(t.children[0].offset, 4);
  U.stripPos(t);
  assert.strictEqual(t.children[0].offset, undefined);
});

// ---- inverse convention ATR

function inverseByte(b) {
  let r = 0;
  for (let i = 0; i < 8; i++) if (b & (1 << i)) r |= 0x80 >> i;
  return (~r) & 0xff;
}
const DIRECT = '3B8F8001804F0CA000000306030001000000006A';
const rest = Array.from(Codec.hexToBytes(DIRECT).subarray(1)).map(inverseByte);
const hexOf = (arr) => Codec.bytesToHex(Uint8Array.from(arr));

test('ATR: inverse convention built by converting a direct ATR (TS 3F + raw bytes)', () => {
  assert.strictEqual(inverseByte(0x3f), 0x03);
  const input = hexOf([0x3f].concat(rest));
  const f = D.decodeAs('atr', input);
  assert.strictEqual(f.hex, input);
  assert.match(f.value, /^inverse convention; protocols T=0, T=1; 15 historical bytes/);
  assert.match(f.note, /after converting each byte after TS/);
  assert.notStrictEqual(f.severity, 'error');
  assert.strictEqual(f.converted, '3F' + DIRECT.slice(2));
  const ts = f.children.find((c) => c.name === 'TS');
  assert.match(ts.note, /logic 1 is state L/);
  const tck = f.children.find((c) => c.name === 'TCK');
  assert.strictEqual(tck.value, 'Check byte correct');
  // Positions map to the input bytes even though the shown values are converted.
  FO.annotate(f);
  assert.strictEqual(tck.offset, 19);
  assert.strictEqual(f.children.find((c) => c.name === 'Historical bytes').offset, 4);
  assert.strictEqual(f.children.find((c) => c.name === 'TD2').offset, 3);
});

test('ATR: raw inverse convention stream (TS read as 03) is converted entirely', () => {
  const input = hexOf([0x03].concat(rest));
  const f = D.decodeAs('atr', input);
  assert.match(f.note, /TS = 03: raw inverse-convention bytes/);
  assert.match(f.value, /^inverse convention; protocols T=0, T=1/);
  assert.strictEqual(f.children.find((c) => c.name === 'TS').hex, '3F');
  assert.strictEqual(D.decodeAuto(input).detected, 'atr');
});

test('ATR: TS 3F with already converted bytes is decoded as given', () => {
  const f = D.decodeAs('atr', '3F021450');
  assert.match(f.note, /look already converted/);
  assert.strictEqual(f.converted, undefined);
  assert.match(f.value, /2 historical bytes/);
  // Direct ATRs are unchanged.
  const d = D.decodeAs('atr', DIRECT);
  assert.match(d.value, /^direct convention/);
  assert.doesNotMatch(d.note, /Inverse/);
});

// ---- IAD

test('IAD: Visa CVN names and EMV CCD Format A CVR', () => {
  let f = D.describeElement('9F10', Codec.hexToBytes('06010A03A00000'));
  assert.match(f.value, /CVN 10/);
  assert.match(f.children.find((c) => c.name === 'Cryptogram Version Number').value, /Triple DES/);
  f = D.describeElement('9F10', Codec.hexToBytes('06011203A00000'));
  assert.match(f.value, /CVN 18/);
  f = D.describeElement('9F10', Codec.hexToBytes('06011103A00000'));
  assert.match(f.value, /CVN 17/);

  const ccd = '0FA501' + 'A0' + '78' + '00' + '01' + '00' + '0000000000000000' + '0F' + '00'.repeat(15);
  f = D.describeElement('9F10', Codec.hexToBytes(ccd));
  assert.match(f.value, /CCD IAD Format A, Triple DES/);
  const cvr = f.children.find((c) => c.name === 'Card Verification Results (CVR)');
  assert.strictEqual(cvr.hex, 'A078000100');
  const texts = cvr.bits.filter((b) => b.set).map((b) => b.text).join(' | ');
  assert.match(texts, /Second GENERATE AC not requested/);
  assert.match(texts, /ARQC/);
  assert.match(texts, /Offline PIN verification performed/);
  assert.match(texts, /Unable to go online/);
});

test('IAD: Mastercard CVR extra bytes', () => {
  const iad = '0110' + 'A04000' + '18' + '10' + '80' + '0000' + '0000000000000000';
  const f = D.describeElement('9F10', Codec.hexToBytes(iad));
  const cvr = f.children.find((c) => c.name === 'Card Verification Results (CVR)');
  const set = cvr.bits.filter((b) => b.set && b.value).map((b) => b.text);
  assert.ok(set.some((t) => /Number of successfully processed issuer script/.test(t)), set.join('|'));
  assert.ok(set.includes('Issuer script processing failed'));
  assert.ok(set.some((t) => /PIN Try Counter/.test(t)));
  assert.ok(set.includes('Match found in additional check table'));
});

test('ISO 14443-4 I-block: positions of the embedded command are moved to the block', () => {
  const f = D.decodeAs('block-command', '02' + '00A2000C0441424344');
  const walk = (x) => [x].concat(...(x.children || []).map(walk));
  const data = walk(f).find((x) => x.name === 'Data' && x.hex === '41424344');
  assert.ok(data, 'embedded SEARCH RECORD data field');
  assert.strictEqual(data.offset, 6);
});
