'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const Codec = require('../public/lib/codec.js');
const U = require('../public/lib/decode-util.js');
const gp = require('../public/lib/dec-gp.js');

const H = (s) => Codec.hexToBytes(s);

// ---- Minimal stand-in for the core (dec-core.js) ----
function parseCommand(bytes) {
  const cla = bytes[0], ins = bytes[1], p1 = bytes[2], p2 = bytes[3];
  let lc = 0, data = new Uint8Array(0), le = null;
  if (bytes.length > 5) { lc = bytes[4]; data = bytes.subarray(5, 5 + lc); if (bytes.length > 5 + lc) le = bytes[5 + lc] || 256; }
  else if (bytes.length === 5) le = bytes[4] || 256;
  const sm = (cla & 0x40) ? !!(cla & 0x20) : !!(cla & 0x0c);
  return { bytes, cla, ins, p1, p2, lc, data, le, secureMessaging: sm, logicalChannel: cla & 0x03 };
}
function lookupTag(tag, parent) {
  if (parent && gp.contextTags[parent] && gp.contextTags[parent][tag]) return gp.contextTags[parent][tag];
  return gp.tags[tag] || null;
}
function makeCtx(command) {
  const ctx = { Codec, U, command, lookupTag };
  ctx.describeElement = function (tag, value, parent) {
    const def = lookupTag(tag, parent);
    const f = { name: def ? def.name : 'Unknown', tag, hex: U.hex(value) };
    if (def && def.decode) Object.assign(f, def.decode(value, ctx));
    else if ((parseInt(tag.slice(0, 2), 16) & 0x20) && !f.children) {
      try { f.children = ctx.describeTlv(value, tag); } catch (e) { /* ignore */ }
    }
    return f;
  };
  ctx.describeTlv = function (bytes, parent) {
    try {
      return Codec.decodeTlv(bytes).map((n) => ctx.describeElement(n.tag, H(n.value), parent));
    } catch (e) { return [{ name: 'Malformed', severity: 'error', note: e.message }]; }
  };
  return ctx;
}
function findCmd(ins) { return gp.commands.find((c) => c.ins === ins); }
function decCmd(hex) {
  const cmd = parseCommand(H(hex));
  const def = findCmd(cmd.ins);
  return { cmd, def, fields: def.decode(cmd, makeCtx()) };
}
function decResp(def, cmd, hex) {
  return def.decodeResponse(H(hex), 0x9000, cmd, makeCtx(cmd));
}
// depth-first search by name
function find(fields, pred) {
  for (const f of fields || []) {
    if (pred(f)) return f;
    const c = find(f.children, pred);
    if (c) return c;
  }
  return null;
}
const byName = (fields, name) => find(fields, (f) => f.name === name);

test('module shape', () => {
  assert.strictEqual(gp.id, 'gp');
  for (const c of gp.commands) {
    assert.strictEqual(c.cla, 'proprietary');
    assert.strictEqual(typeof c.decode, 'function');
  }
  assert.ok(gp.contextTags.E3['9F70']);
  assert.ok(!gp.tags['9F70'], '9F70 clashes with EMV, must be context-only');
});

test('INSTALL [for install and make selectable]', () => {
  const { fields } = decCmd('80E60C001A05A00000000106A0000000010106A00000000101010002C9000000');
  assert.strictEqual(fields[0].value, 'INSTALL [for install and make selectable]');
  assert.strictEqual(fields[1].value, 'for install and make selectable');
  const data = byName(fields, 'Command data');
  const names = data.children.map((c) => c.name);
  assert.deepStrictEqual(names, ['Executable Load File AID', 'Executable Module AID', 'Application AID', 'Privileges', 'Install Parameters', 'Install Token']);
  assert.strictEqual(data.children[0].value, 'A000000001');
  assert.strictEqual(data.children[2].value, 'A00000000101');
  assert.strictEqual(data.children[3].value, 'no bits set');
  assert.strictEqual(data.children[4].children[0].tag, 'C9');
  assert.strictEqual(data.children[4].children[0].name, 'Application Specific Parameters');
  assert.strictEqual(data.children[5].value, '(not present)');
  assert.ok(!find(fields, (f) => f.severity === 'error'));
});

test('INSTALL [for load] with system parameters', () => {
  // ELF AID, SD AID A000000151000000, no hash, load params EF 04 C6 02 1000, no token
  const body = '05A000000001' + '08A000000151000000' + '00' + '06EF04C6021000' + '00';
  const len = (body.length / 2).toString(16).padStart(2, '0');
  const { fields } = decCmd('80E60200' + len + body + '00');
  assert.strictEqual(fields[0].value, 'INSTALL [for load]');
  const sd = byName(fields, 'Security Domain AID');
  assert.match(sd.note, /Issuer Security Domain/);
  const c6 = find(fields, (f) => f.tag === 'C6');
  assert.strictEqual(c6.value, '4096');
});

test('INSTALL variant names', () => {
  assert.strictEqual(gp._internal.installVariant(0x0e), 'for load, install and make selectable');
  assert.strictEqual(gp._internal.installVariant(0x08), 'for make selectable');
  assert.strictEqual(gp._internal.installVariant(0x40), 'for registry update');
});

test('GET STATUS command and TLV response', () => {
  const { cmd, def, fields } = decCmd('80F28002024F0000');
  assert.strictEqual(fields[0].value, 'Issuer Security Domain only');
  assert.match(fields[1].value, /TLV format/);
  const aid = find(fields, (f) => f.tag === '4F');
  assert.strictEqual(aid.value, '(empty)');
  const resp = decResp(def, cmd, 'E3134F08A0000001510000009F70010FC5039EFE80');
  assert.strictEqual(resp.length, 1);
  assert.strictEqual(resp[0].value, 'A000000151000000');
  assert.strictEqual(byName(resp, 'Life Cycle State').value, 'SECURED');
  const priv = byName(resp, 'Privileges');
  for (const t of ['Security Domain', 'Card Lock', 'Card Terminate', 'CVM Management', 'Trusted Path', 'Authorized Management', 'Global Registry', 'Receipt Generation']) {
    assert.ok(priv.value.includes(t), t);
  }
  assert.ok(!priv.value.includes('DAP Verification'));
});

test('GET STATUS P1=40 app vs SD life cycle from privileges', () => {
  const cmd = parseCommand(H('80F24002024F0000'));
  const def = findCmd(0xf2);
  // app: LCS 07 priv 000000 ; SD: LCS 0F priv 800000
  const resp = decResp(def, cmd,
    'E3124F07A00000000310109F700107C503000000' +
    'E3134F08A0000000040000009F70010FC503800000');
  assert.strictEqual(resp.length, 2);
  assert.strictEqual(byName(resp[0].children, 'Life Cycle State').value, 'SELECTABLE');
  assert.strictEqual(byName(resp[1].children, 'Life Cycle State').value, 'PERSONALIZED');
});

test('GET STATUS deprecated format with modules (P1=10)', () => {
  const cmd = parseCommand(H('80F21000024F0000'));
  const def = findCmd(0xf2);
  const resp = decResp(def, cmd, '07A0000000620001' + '01' + '00' + '01' + '06A00000006201');
  assert.strictEqual(resp.length, 1);
  assert.strictEqual(byName(resp, 'Life Cycle State').value, 'LOADED');
  assert.match(byName(resp, 'AID').note, /java\.lang/);
  assert.strictEqual(byName(resp, 'Executable Module AID 1').hex, 'A00000006201');
});

test('INITIALIZE UPDATE command and SCP02 / SCP03 responses', () => {
  const { cmd, def, fields } = decCmd('80500000081122334455667788' + '00');
  assert.strictEqual(byName(fields, 'Host challenge').hex, '1122334455667788');
  const r2 = decResp(def, cmd, '00001234567890ABCDEF' + '20' + '02' + '000A' + '112233445566' + 'AABBCCDDEEFF0011');
  assert.strictEqual(byName(r2, 'Key diversification data').hex, '00001234567890ABCDEF');
  assert.strictEqual(byName(r2, 'Key Version Number').value, '32');
  assert.strictEqual(byName(r2, 'Secure Channel Protocol identifier').value, 'SCP02');
  assert.strictEqual(byName(r2, 'Sequence counter').value, '10');
  assert.strictEqual(byName(r2, 'Card challenge').hex, '112233445566');
  assert.strictEqual(byName(r2, 'Card cryptogram').hex, 'AABBCCDDEEFF0011');

  const r3 = decResp(def, cmd, '00001234567890ABCDEF' + '30' + '03' + '70' + '0102030405060708' + '1112131415161718');
  assert.strictEqual(byName(r3, 'Secure Channel Protocol identifier').value, 'SCP03');
  const i = byName(r3, 'i parameter');
  assert.match(i.value, /R-MAC and R-ENCRYPTION supported/);
  assert.match(i.value, /pseudo-random/);
  assert.match(i.value, /S8/);
  assert.strictEqual(byName(r3, 'Card challenge').hex, '0102030405060708');
  assert.strictEqual(byName(r3, 'Card cryptogram').hex, '1112131415161718');
  assert.strictEqual(byName(r3, 'Sequence counter'), null);

  const r3s = decResp(def, cmd, '00001234567890ABCDEF' + '30' + '03' + '70' + '0102030405060708' + '1112131415161718' + '00002A');
  assert.strictEqual(byName(r3s, 'Sequence counter').value, '42');
});

test('EXTERNAL AUTHENTICATE security level 33', () => {
  const { fields } = decCmd('8482330010' + '0102030405060708' + 'A1A2A3A4A5A6A7A8');
  assert.strictEqual(fields[0].value, 'C-DECRYPTION, R-ENCRYPTION, C-MAC and R-MAC');
  assert.strictEqual(byName(fields, 'Host cryptogram').hex, '0102030405060708');
  assert.strictEqual(byName(fields, 'C-MAC').hex, 'A1A2A3A4A5A6A7A8');
  assert.strictEqual(findCmd(0x82).statusWords['6300'], 'Authentication of host cryptogram failed');
});

test('PUT KEY with 3 AES keys', () => {
  const key = (n) => '88' + '11' + '10' + n.repeat(16) + '03' + n.repeat(3);
  const body = '30' + key('11') + key('22') + key('33');
  assert.strictEqual(body.length / 2, 70);
  const { fields } = decCmd('80D80081' + '46' + body + '00');
  assert.match(fields[0].value, /add new key/);
  assert.match(fields[1].value, /Multiple keys, Key Identifier 1/);
  const data = byName(fields, 'Command data');
  assert.strictEqual(data.value, '3 key(s)');
  assert.strictEqual(data.children[0].value, '48');
  const k2 = byName(fields, 'Key 2');
  assert.strictEqual(byName(k2.children, 'Key Type').value, 'AES');
  assert.match(byName(k2.children, 'Key length').value, /128-bit/);
  assert.strictEqual(byName(k2.children, 'Encrypted key').hex, '22'.repeat(16));
  assert.strictEqual(byName(k2.children, 'Key check value').hex, '222222');
  assert.ok(!find(fields, (f) => f.severity === 'error'));
});

test('STORE DATA with DGIs', () => {
  const body = '0101' + '0C' + '700A5A084761739001010010' + '8000' + '10' + 'AB'.repeat(16);
  const { fields } = decCmd('80E28800' + (body.length / 2).toString(16).toUpperCase() + body);
  assert.match(fields[0].value, /last block/);
  assert.match(fields[0].value, /DGI format/);
  const d1 = byName(fields, 'DGI 0101');
  assert.match(d1.note, /record 1 of SFI 1/);
  assert.ok(d1.children && d1.children[0].tag === '70');
  const d2 = byName(fields, 'DGI 8000');
  assert.match(d2.note, /DES keys/);
  assert.strictEqual(d2.hex, 'AB'.repeat(16));
});

test('CPLC decoder and detect', () => {
  const cplc = '4790' + '5167' + '4791' + '8155' + '3800' + '8155' + '01020304' + '0506' + '4812' + '8156' +
    '4812' + '8157' + '0000' + '0000' + '00000000' + '0000' + '0000' + '00000000';
  assert.strictEqual(cplc.length / 2, 42);
  const dec = gp.decoders['gp-cplc'];
  assert.strictEqual(dec.detect(H('9F7F2A' + cplc)), 0.7);
  assert.ok(dec.detect(H(cplc)) > 0 && dec.detect(H(cplc)) < 0.5);
  assert.strictEqual(dec.detect(H('0102')), 0);
  const f = dec.decode(H('9F7F2A' + cplc));
  assert.strictEqual(f.tag, '9F7F');
  assert.strictEqual(byName(f.children, 'IC Fabricator').value, 'NXP Semiconductors (formerly Philips)');
  assert.strictEqual(byName(f.children, 'Operating System Release Date').value, 'day 155 of a year ending in 8');
  assert.strictEqual(byName(f.children, 'IC Serial Number').value, '01020304');
  assert.strictEqual(byName(f.children, 'IC Personalization Date').value, 'not set');
  assert.strictEqual(f.children.length, 18);
  // GET DATA 9F7F response path
  const g = decCmd('80CA9F7F00');
  assert.match(g.fields[0].value, /CPLC/);
  const r = decResp(g.def, g.cmd, '9F7F2A' + cplc);
  assert.strictEqual(r[0].tag, '9F7F');
  assert.strictEqual(r[0].children.length, 18);
  // truncated CPLC never throws
  const t = dec.decode(H('4790'));
  assert.strictEqual(t.severity, 'error');
});

const CARD_DATA = '664C734A06072A864886FC6B01600C060A2A864886FC6B02020101630906072A864886FC6B03640B06092A864886FC6B040215' +
  '650B06092B8510864864020103660C060A2B060104012A026E0102';

test('Card Recognition Data (GET DATA 0066)', () => {
  assert.strictEqual(CARD_DATA.length / 2, 0x4C + 2);
  const g = decCmd('80CA006600');
  assert.strictEqual(g.fields[0].value, 'Card Data');
  const r = decResp(g.def, g.cmd, CARD_DATA);
  assert.strictEqual(r[0].tag, '66');
  const crd = r[0].children[0];
  assert.strictEqual(crd.tag, '73');
  assert.strictEqual(crd.name, 'Card Recognition Data');
  const oids = [];
  (function walk(fs) { for (const f of fs || []) { if (f.tag === '06') oids.push(f); walk(f.children); } })(crd.children);
  assert.strictEqual(oids.length, 6);
  assert.strictEqual(oids[0].value, '1.2.840.114283.1');
  assert.strictEqual(oids[1].value, '1.2.840.114283.2.2.1.1');
  assert.match(oids[1].note, /GlobalPlatform 2\.1\.1/);
  assert.strictEqual(oids[2].value, '1.2.840.114283.3');
  assert.match(oids[3].value, /SCP02, i=15/);
  const i = oids[3].children[0];
  assert.match(i.value, /3 Secure Channel keys/);
  assert.match(i.value, /explicit/);
  assert.match(i.value, /C-MAC: on modified APDU/);
  assert.strictEqual(oids[4].value, '1.3.656.840.100.2.1.3');
  assert.strictEqual(oids[5].value, '1.3.6.1.4.1.42.2.110.1.2');
  assert.match(oids[5].note, /Java Card/);
  // stand-alone decoder gives the same tree
  const sa = gp.decoders['gp-card-data'].decode(H(CARD_DATA), makeCtx());
  assert.strictEqual(sa.children[0].tag, '66');
  assert.strictEqual(sa.children[0].children[0].children.length, 6);
});

test('GP 2.3.1 version OID and SCP03 OID', () => {
  assert.strictEqual(gp._internal.oidString(H('2A864886FC6B02020301')), '1.2.840.114283.2.2.3.1');
  const def = gp.contextTags['64']['06'];
  const d = def.decode(H('2A864886FC6B040370'));
  assert.match(d.value, /SCP03, i=70/);
});

test('Key Information Template', () => {
  const g = decCmd('80CA00E000');
  const r = decResp(g.def, g.cmd, 'E012C00401018810C00402018810C00403018810');
  const entries = r[0].children;
  assert.strictEqual(entries.length, 3);
  assert.strictEqual(entries[0].value, 'Key 1 / KVN 1: AES 128-bit');
  assert.strictEqual(entries[2].value, 'Key 3 / KVN 1: AES 128-bit');
});

test('Privileges decoder', () => {
  const f = gp.decoders['gp-privileges'].decode(H('C0E000'));
  assert.ok(f.value.includes('Security Domain'));
  assert.ok(f.value.includes('DAP Verification'));
  assert.ok(f.value.includes('Trusted Path'));
  assert.ok(f.value.includes('Authorized Management'));
  assert.ok(f.value.includes('Token Verification'));
  assert.ok(!f.severity);
  const bad = gp.decoders['gp-privileges'].decode(H('000001'));
  assert.strictEqual(bad.severity, 'warn'); // RFU bit in byte 3
  const len2 = gp.decoders['gp-privileges'].decode(H('8000'));
  assert.strictEqual(len2.severity, 'error');
});

test('DELETE, SET STATUS, LOAD, GET DATA fallbacks', () => {
  const del = decCmd('80E400800A4F08A000000003000000');
  assert.strictEqual(del.fields[1].value, 'Delete object and related object');
  assert.strictEqual(find(del.fields, (f) => f.tag === '4F').value, 'A000000003000000');

  const delKey = decCmd('80E4000006D00101D20130');
  assert.strictEqual(byName(delKey.fields, 'Command data').value, 'Delete key');

  const ss = decCmd('80F0800F');
  assert.strictEqual(ss.fields[1].value, 'SECURED');
  const ss2 = decCmd('80F04083' + '07A0000000031010');
  assert.match(ss2.fields[1].value, /LOCKED/);

  const ld = decCmd('80E80000' + '0A' + 'C482100001000E0102');
  const lfdb = find(ld.fields, (f) => f.tag === 'C4');
  assert.match(lfdb.note, /continues/);
  assert.match(lfdb.note, /Header component/);

  // unknown GET DATA object (e.g. EMV ATC) is left to the generic decoder
  const g = decCmd('80CA9F3600');
  assert.strictEqual(g.def.decodeResponse(H('9F36020012'), 0x9000, g.cmd, makeCtx(g.cmd)), null);
});

test('C-MAC is split off when CLA indicates secure messaging', () => {
  const { fields } = decCmd('84F28002' + '0A' + '4F00' + '0102030405060708');
  assert.strictEqual(byName(fields, 'C-MAC').hex, '0102030405060708');
  assert.strictEqual(find(fields, (f) => f.tag === '4F').value, '(empty)');
});

test('malformed data never throws', () => {
  const samples = ['80E60C0003FF0102', '80D8018103FF', '80E28800050101FF00', '80F2400203E3FFFF', '80500000', '848200000101', '80E80000', '80E40000024F05'];
  for (const s of samples) {
    const cmd = parseCommand(H(s));
    const def = findCmd(cmd.ins);
    assert.doesNotThrow(() => def.decode(cmd, makeCtx()), s);
    if (def.decodeResponse) {
      for (const r of ['', '00', 'E3', 'FFFFFFFF', '0001020304050607080910111213']) {
        assert.doesNotThrow(() => def.decodeResponse(H(r), 0x9000, cmd, makeCtx(cmd)), s + ' / ' + r);
      }
    }
  }
});

test('integration with dec-core.js (skipped if missing)', { skip: !fs.existsSync(path.join(__dirname, '../public/lib/dec-core.js')) }, () => {
  const Decoder = require('../public/lib/dec-core.js');
  const d = Decoder.create([gp]);
  const f = d.decodeCommand(H('80E60C001A05A00000000106A0000000010106A00000000101010002C9000000'));
  const s = JSON.stringify(f);
  assert.ok(s.includes('INSTALL'));
  assert.ok(s.includes('for install and make selectable'));
  const cmd = d.parseCommand(H('80F28002024F0000'));
  const r = d.decodeResponse(H('E3134F08A0000001510000009F70010FC5039EFE809000'), cmd);
  assert.ok(JSON.stringify(r).includes('SECURED'));
});
