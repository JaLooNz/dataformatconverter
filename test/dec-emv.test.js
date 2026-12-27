'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const Codec = require('../public/lib/codec.js');
const U = require('../public/lib/decode-util.js');
const emv = require('../public/lib/dec-emv.js');

const H = Codec.hexToBytes;

// Minimal stand-in for the core's ctx
function makeCtx(command) {
  const ctx = {
    Codec, U, command,
    lookupTag(tag) { return emv.tags[tag] || null; },
    describeElement(tag, value) {
      const def = emv.tags[tag];
      const f = U.field(def ? def.name : 'Tag ' + tag, value, null, { tag });
      if (def && def.decode) Object.assign(f, def.decode(value, ctx));
      return f;
    },
    describeTlv(bytes) {
      const walk = (nodes) => nodes.map((n) => {
        const v = H(n.value);
        if (n.children) return U.field((emv.tags[n.tag] || {}).name || n.tag, v, null, { tag: n.tag, children: walk(n.children) });
        return ctx.describeElement(n.tag, v);
      });
      return walk(Codec.decodeTlv(bytes));
    },
  };
  return ctx;
}

function parseCmd(hex) {
  const b = H(hex);
  const cmd = { bytes: b, cla: b[0], ins: b[1], p1: b[2], p2: b[3], data: new Uint8Array(0), le: null };
  if (b.length > 5) { cmd.lc = b[4]; cmd.data = b.subarray(5, 5 + b[4]); if (b.length > 5 + b[4]) cmd.le = b[5 + b[4]] || 256; }
  else if (b.length === 5) cmd.le = b[4] || 256;
  return cmd;
}
function command(ins, cla) {
  const isProp = cla & 0x80;
  return emv.commands.find((c) => c.ins === ins && (c.cla === 'any' || (c.cla === 'proprietary') === !!isProp));
}
function setTexts(f) { return f.bits.filter((r) => r.set && !r.rfu).map((r) => r.text); }
function find(fields, name) {
  for (const f of fields) {
    if (f.name === name) return f;
    if (f.children) { const r = find(f.children, name); if (r) return r; }
  }
  return null;
}

test('module shape', () => {
  assert.strictEqual(emv.id, 'emv');
  for (const k of Object.keys(emv.tags)) assert.match(k, /^[0-9A-F]+$/);
  for (const c of emv.commands) assert.ok(['iso', 'proprietary', 'any'].includes(c.cla));
});

test('TVR bits', () => {
  const t = emv.tags['95'].decode(H('0000008000'));
  assert.deepStrictEqual(t.value, 'Transaction exceeds floor limit');
  const t2 = emv.tags['95'].decode(H('8000040000'));
  assert.ok(setTexts(t2).includes('Offline data authentication was not performed'));
  // EMV 4.4 Book 3 Table 46: byte 3 b3 is "Online CVM captured" (Kernel 2 keeps "Online PIN entered")
  assert.ok(setTexts(t2).includes('Online CVM captured'));
  // byte 5 b2 is ECC key recovery failed in EMV 4.4; Kernel 2 uses b2-b1 for relay resistance
  const t3 = emv.tags['95'].decode(H('0000000002'));
  assert.ok(setTexts(t3)[0].startsWith('ECC key recovery failed'));
  assert.strictEqual(emv.tags['95'].decode(H('00')).severity, 'error');
});

test('AIP 1980 and 5C00', () => {
  const a = emv.tags['82'].decode(H('1980'));
  const s = setTexts(a);
  assert.ok(s.includes('Cardholder verification is supported'));
  assert.ok(s.includes('Terminal risk management is to be performed'));
  assert.ok(s.includes('CDA supported'));
  assert.ok(s.some((x) => x.startsWith('Contactless: EMV mode is supported')));
  const b = setTexts(emv.tags['82'].decode(H('5C00')));
  assert.deepStrictEqual(b, ['SDA supported', 'Cardholder verification is supported', 'Terminal risk management is to be performed', 'Issuer authentication is supported']);
});

test('CVM List', () => {
  const c = emv.tags['8E'].decode(H('000000000000000042031E031F00'));
  assert.strictEqual(c.value, '3 CV rule(s)');
  assert.strictEqual(c.children[2].value, 'Enciphered PIN verified online, If terminal supports the CVM (apply succeeding rule if unsuccessful)');
  assert.strictEqual(c.children[3].value, 'Signature (paper), If terminal supports the CVM (fail cardholder verification if unsuccessful)');
  assert.strictEqual(c.children[4].value, 'No CVM required, Always (fail cardholder verification if unsuccessful)');
  const x = emv.tags['8E'].decode(H('000003E8000000004106'));
  assert.strictEqual(x.children[0].value, '1000');
  assert.match(x.children[2].value, /^Plaintext PIN verification performed by ICC, If transaction is in the application currency and is under X value/);
});

test('CVM Results, CID, TSI, AUC, terminal capabilities', () => {
  assert.strictEqual(emv.tags['9F34'].decode(H('1F0002')).value, 'No CVM required, Always, result: Successful');
  assert.strictEqual(emv.tags['9F34'].decode(H('3F0000')).value.split(',')[0], 'No CVM performed');
  assert.strictEqual(emv.tags['9F27'].decode(H('80')).value, 'ARQC');
  assert.strictEqual(emv.tags['9F27'].decode(H('0A')).value, 'AAC, advice required, reason: PIN Try Limit exceeded');
  assert.deepStrictEqual(setTexts(emv.tags['9B'].decode(H('E800'))), ['Offline data authentication was performed', 'Cardholder verification was performed', 'Card risk management was performed', 'Terminal risk management was performed']);
  assert.ok(setTexts(emv.tags['9F07'].decode(H('FF00'))).includes('Valid at ATMs'));
  const tc = setTexts(emv.tags['9F33'].decode(H('E0F8C8')));
  assert.deepStrictEqual(tc, ['Manual key entry', 'Magnetic stripe', 'IC with contacts', 'Plaintext PIN for ICC verification',
    'Enciphered PIN for online verification', 'Signature (paper)', 'Enciphered PIN for offline verification (RSA ODE)', 'No CVM required', 'SDA', 'DDA', 'CDA']);
  assert.ok(setTexts(emv.tags['9F40'].decode(H('6000F0A001'))).includes('Code table 1'));
  assert.strictEqual(emv.tags['9F35'].decode(H('22')).value, '22: Merchant operated, Attended, offline with online capability');
  assert.strictEqual(emv.tags['9C'].decode(H('09')).value, '09: Goods and services with cash disbursement (purchase with cashback)');
});

test('contactless qualifiers', () => {
  const ttq = setTexts(emv.tags['9F66'].decode(H('36004000')));
  assert.deepStrictEqual(ttq, ['EMV mode supported', 'EMV contact chip supported', 'Online PIN supported', 'Signature supported', 'Consumer Device CVM supported']);
  assert.deepStrictEqual(setTexts(emv.tags['9F6C'].decode(H('8000'))), ['Online PIN required']);
  assert.match(emv.tags['9F6E'].decode(H('20700000')).value, /^Standard card, version 1/);
  assert.strictEqual(emv.tags['9F2A'].decode(H('02')).value, 'Kernel 2 (Mastercard)');
  assert.match(emv.tags['9F5B'].decode(H('2000000001')).children[0].value, /^Script processing successful/);
});

test('misc single-byte elements', () => {
  assert.strictEqual(emv.tags['87'].decode(H('81')).value, 'Priority 1, cardholder confirmation required');
  assert.strictEqual(emv.tags['88'].decode(H('01')).value, 'SFI 1 (governed by EMV)');
  assert.strictEqual(emv.tags['8A'].decode(H('5A33')).value, 'Z3: Unable to go online, offline declined');
  assert.strictEqual(emv.tags['8A'].decode(H('3030')).value, '00: Approved');
  assert.strictEqual(emv.tags['9F11'].decode(H('01')).value, '01: ISO/IEC 8859-1');
  assert.strictEqual(emv.tags['9F39'].decode(H('07')).value, '07: Contactless chip (EMV mode)');
});

test('AFL', () => {
  const a = emv.tags['94'].decode(H('080101001001020118010200'));
  assert.strictEqual(a.children.length, 3);
  assert.strictEqual(a.children[0].value, 'SFI 1, records 1, 0 record(s) for offline data authentication');
  assert.strictEqual(a.children[1].value, 'SFI 2, records 1-2, 1 record(s) for offline data authentication');
  assert.strictEqual(a.children[2].value, 'SFI 3, records 1-2, 0 record(s) for offline data authentication');
  assert.strictEqual(emv.tags['94'].decode(H('08020100')).children[0].severity, 'error');
  assert.strictEqual(emv.tags['94'].decode(H('080101')).severity, 'error');
});

test('DOL', () => {
  const d = emv.tags['8C'].decode(H('9F02069F03069F1A0295055F2A029A039C019F3704'), makeCtx());
  assert.strictEqual(d.children.length, 8);
  assert.strictEqual(d.children[0].tag, '9F02');
  assert.strictEqual(d.children[0].name, 'Amount, Authorised (Numeric)');
  assert.strictEqual(d.children[0].value, 'length 6');
  assert.strictEqual(d.value, '8 data object(s), 29 bytes of related data');
  assert.strictEqual(emv.tags['9F38'].decode(H('9F66'), makeCtx()).severity, 'error');
});

test('Track 2 and Track 1', () => {
  const t = emv.tags['57'].decode(H('4761739001010010D22122011143804400000F'));
  assert.strictEqual(find(t.children, 'PAN').value, '4761739001010010');
  assert.strictEqual(find(t.children, 'PAN').note, 'Luhn check digit OK');
  assert.strictEqual(find(t.children, 'Expiration Date (YYMM)').value, '2212 (2022-12)');
  const sc = find(t.children, 'Service Code');
  assert.strictEqual(sc.value, '201');
  assert.strictEqual(sc.children[0].value, '2: International interchange OK, use IC (chip) where feasible');
  assert.strictEqual(sc.children[1].value, '0: Normal authorization');
  assert.strictEqual(sc.children[2].value, '1: No restrictions');
  assert.strictEqual(find(t.children, 'Discretionary Data').value, '1143804400000');
  const t1 = emv.tags['56'].decode(Codec.textToBytes('B5413330089010012^MC TEST CARD/^2512201000000000000'));
  assert.strictEqual(find(t1.children, 'Name').value, 'MC TEST CARD/');
  assert.strictEqual(find(t1.children, 'Service Code').value, '201');
});

test('PAN, dates, amounts, currency, country, language', () => {
  assert.strictEqual(emv.tags['5A'].decode(H('4761739001010010')).value, '4761739001010010');
  assert.strictEqual(emv.tags['5A'].decode(H('5413330089010012FF')).value, '5413330089010012');
  assert.strictEqual(emv.tags['5F24'].decode(H('251231')).value, '2025-12-31');
  assert.strictEqual(emv.tags['9A'].decode(H('261225')).value, '2026-12-25');
  assert.strictEqual(emv.tags['9F21'].decode(H('134501')).value, '13:45:01');
  assert.strictEqual(emv.tags['9F02'].decode(H('000000012345')).value, '123.45');
  assert.strictEqual(emv.tags['9F02'].decode(H('000000000005')).value, '0.05');
  assert.strictEqual(emv.tags['5F2A'].decode(H('0978')).value, '978 EUR (Euro)');
  assert.strictEqual(emv.tags['9F42'].decode(H('0840')).value, '840 USD (US dollar)');
  assert.strictEqual(emv.tags['5F28'].decode(H('0276')).value, '276 Germany');
  assert.strictEqual(emv.tags['9F1A'].decode(H('0826')).value, '826 United Kingdom');
  assert.ok(Object.keys(emv.helpers.CURRENCIES).length >= 40);
  assert.ok(Object.keys(emv.helpers.COUNTRIES).length >= 50);
  assert.strictEqual(emv.tags['5F2D'].decode(Codec.textToBytes('deen')).value, 'de (German), en (English)');
});

test('AIDs', () => {
  assert.strictEqual(emv.tags['4F'].decode(H('A0000000041010')).value, 'Mastercard Credit/Debit');
  assert.strictEqual(emv.tags['84'].decode(Codec.textToBytes('2PAY.SYS.DDF01')).value, 'PPSE - Proximity Payment System Environment (2PAY.SYS.DDF01)');
  assert.strictEqual(emv.tags['9F06'].decode(H('A000000333010102')).value, 'UnionPay Credit');
  assert.match(emv.tags['4F'].decode(H('A0000000031099')).value, /^Visa \(RID\)/);
});

test('Issuer Application Data', () => {
  const v = emv.tags['9F10'].decode(H('06011203A0B800'));
  assert.strictEqual(v.value, "Visa IAD format 0/1/3, CVN 18 ('12')");
  const cvr = find(v.children, 'Card Verification Results (CVR)');
  assert.ok(cvr.bits.some((r) => r.text === 'AC returned in first GENERATE AC: ARQC'));
  assert.ok(cvr.bits.some((r) => r.text === 'AC returned in second GENERATE AC: Second GENERATE AC not requested'));
  assert.ok(setTexts(cvr).includes('Exceeded velocity checking counters'));
  const m = emv.tags['9F10'].decode(H('0110A00003220000000000000000000000FF'));
  assert.strictEqual(m.value, "Mastercard M/Chip IAD, CVN '10'");
  assert.strictEqual(emv.tags['9F10'].decode(H('0102')).value, '2 bytes, payment system specific');
});

test('GPO command and format 1 response', () => {
  const cmd = parseCmd('80A8000002830000');
  const c = command(0xA8, 0x80);
  const f = c.decode(cmd, makeCtx());
  assert.strictEqual(find(f, 'Command Template').value, 'empty (no PDOL)');
  const r = c.decodeResponse(H('800E1980080101001001020118010200'), 0x9000, cmd, makeCtx(cmd));
  assert.strictEqual(r[0].tag, '80');
  assert.ok(setTexts(find(r, 'Application Interchange Profile')).includes('CDA supported'));
  assert.strictEqual(find(r, 'Application File Locator').children.length, 3);
  // generic tag 80 with command context
  const g = emv.tags['80'].decode(H('1980080101001001020118010200'), makeCtx(cmd));
  assert.strictEqual(g.children[1].children.length, 3);
  // without command
  assert.match(emv.tags['80'].decode(H('1980'), makeCtx()).value, /2 bytes/);
  // format 2
  const r2 = c.decodeResponse(H('770A82021980940408010100'), 0x9000, cmd, makeCtx(cmd));
  assert.strictEqual(find(r2, 'Application File Locator (AFL)').value, '1 entry, 1 record, 0 for ODA');
  assert.ok(c.statusWords['6985']);
});

test('GENERATE AC', () => {
  const cmd = parseCmd('80AE900004000000001D00');
  const c = command(0xAE, 0x80);
  const p1 = c.decode(cmd, makeCtx())[0];
  assert.strictEqual(p1.value, 'ARQC requested, CDA signature requested');
  const r = c.decodeResponse(H('8012800012' + '3456789ABCDEF012' + '06010A03A00000'), 0x9000, cmd, makeCtx(cmd));
  assert.strictEqual(find(r, 'Cryptogram Information Data').value, 'ARQC');
  assert.strictEqual(find(r, 'Application Transaction Counter').value, '18');
  assert.strictEqual(find(r, 'Application Cryptogram').hex, '3456789ABCDEF012');
  assert.strictEqual(find(r, 'Issuer Application Data').value, "Visa IAD format 0/1/3, CVN 10 ('0A')");
  assert.strictEqual(c.decodeResponse(H('80028000'), 0x9000, cmd, makeCtx(cmd))[0].children[0].severity, 'error');
});

test('VERIFY plaintext PIN block', () => {
  const c = command(0x20, 0x00);
  const f = c.decode(parseCmd('0020008008241234FFFFFFFFFF'), makeCtx());
  const pb = find(f, 'Plaintext PIN block');
  assert.strictEqual(find(pb.children, 'Control field').value, '2 (2: plaintext PIN block)');
  assert.strictEqual(find(pb.children, 'PIN length').value, '4');
  assert.strictEqual(find(pb.children, 'PIN').value, '1234');
  assert.strictEqual(find(pb.children, 'Filler').value, 'FFFFFFFFFF');
  assert.strictEqual(U.matchPattern(c.statusWords, '63C2'), 'Wrong PIN, X PIN tries remaining');
  const bad = emv.decoders['emv-pin-block'].decode(H('341234FFFFFFFFFF'));
  assert.strictEqual(find(bad.children, 'Control field').severity, 'error');
});

test('other commands', () => {
  const ctx = makeCtx();
  const gd = command(0xCA, 0x80).decode(parseCmd('80CA9F3600'), ctx);
  assert.strictEqual(gd[0].value, '9F36 Application Transaction Counter (ATC)');
  const pin = command(0x24, 0x84).decode(parseCmd('8424000110' + '00'.repeat(16)), ctx);
  assert.strictEqual(pin[1].value, 'Change PIN; data contains the current (old) PIN');
  const ab = command(0x1E, 0x84).decode(parseCmd('841E000004AABBCCDD'), ctx);
  assert.strictEqual(find(ab, 'MAC').hex, 'AABBCCDD');
  const ea = command(0x82, 0x00).decode(parseCmd('008200000A1122334455667788 3030'.replace(/ /g, '')), ctx);
  assert.strictEqual(find(ea, 'Authorisation Response Code').value, '00: Approved');
  const ccc = command(0x2A, 0x80);
  assert.strictEqual(ccc.decode(parseCmd('802A8E800400001234'), ctx)[0].value, '8E80');
  const rr = command(0xEA, 0x80);
  const rrr = rr.decodeResponse(H('800A0102030400640190000A'), 0x9000, { ins: 0xEA }, makeCtx({ ins: 0xEA }));
  assert.strictEqual(find(rrr, 'Max Time For Processing Relay Resistance APDU').value, '40000 us');
  const cccr = ccc.decodeResponse(H('770F9F6102CAFE9F360200019F6002BEEF'), 0x9000, null, ctx);
  assert.strictEqual(find(cccr, 'CVC3 (Track2)').hex, 'CAFE');
});

test('ISO 8583 bitmap', () => {
  const d = emv.decoders['iso8583-bitmap'];
  const f = d.decode(H('7234054128C28805'));
  assert.strictEqual(f.value, 'DE 2, 3, 4, 7, 11, 12, 14, 22, 24, 26, 32, 35, 37, 41, 42, 47, 49, 53, 62, 64');
  assert.strictEqual(f.children[0].value, 'Primary account number (PAN)');
  assert.strictEqual(find(f.children, 'DE 35').value, 'Track 2 data');
  assert.ok(!f.severity);
  const s = d.decode(H('F234054128C288050000000000000001'));
  assert.ok(s.value.endsWith('128'));
  assert.strictEqual(find(s.children, 'DE 1').value, 'Secondary bitmap');
  assert.strictEqual(d.decode(H('8000000000000000')).severity, 'warn');
  assert.strictEqual(d.decode(H('80')).severity, 'error');
  assert.ok(d.detect(H('7234054128C28805')) > 0 && d.detect(H('7234054128C28805')) < 0.5);
});

test('stand-alone decoders', () => {
  assert.strictEqual(emv.decoders.tvr.decode(H('0000008000')).value, 'Transaction exceeds floor limit');
  assert.strictEqual(emv.decoders['cvm-list'].decode(H('000000000000000042031E031F00')).children.length, 5);
  assert.strictEqual(emv.decoders.dol.decode(H('9F3704')).children[0].name, 'Unpredictable Number');
});

test('never throws on garbage', () => {
  const ctx = makeCtx({ ins: 0xAE });
  const samples = ['', '00', 'FF', '9F', '0102030405060708090A0B0C0D0E0F10111213', 'D0D0D0'];
  for (const k of Object.keys(emv.tags)) {
    const d = emv.tags[k];
    if (!d.decode) continue;
    for (const s of samples) assert.doesNotThrow(() => d.decode(H(s), ctx), 'tag ' + k + ' / ' + s);
  }
  for (const c of emv.commands) {
    for (const s of ['80' + c.ins.toString(16).padStart(2, '0') + '0000', '00' + c.ins.toString(16).padStart(2, '0') + '0000035A01FF']) {
      if (c.decode) assert.doesNotThrow(() => c.decode(parseCmd(s), ctx));
      if (c.decodeResponse) for (const r of samples.concat(['8001', '7703010203'])) assert.doesNotThrow(() => c.decodeResponse(H(r), 0x9000, parseCmd(s), ctx));
    }
  }
});

const corePath = path.join(__dirname, '..', 'public', 'lib', 'dec-core.js');
test('integration with dec-core', { skip: !fs.existsSync(corePath) && 'dec-core.js not present' }, () => {
  const Core = require(corePath);
  const d = Core.create([emv]);
  const resp = d.decodeResponse(H('800E19800801010010010201180102009000'), d.parseCommand(H('80A8000002830000')));
  const flat = JSON.stringify(resp);
  assert.ok(flat.includes('CDA supported'));
  const tlv = d.describeTlv(H('9505000000800082021980'));
  assert.ok(JSON.stringify(tlv).includes('Transaction exceeds floor limit'));
  const cmd = d.decodeCommand(H('80AE800004000000001D00'));
  assert.ok(JSON.stringify(cmd).includes('ARQC'));
  const bm = d.decodeAs('iso8583-bitmap', H('7234054128C28805'));
  assert.ok(JSON.stringify(bm).includes('Track 2 data'));
});

test('Track 2 with a long F run decodes quickly', () => {
  const U = require('../public/lib/decode-util.js');
  const t0 = Date.now();
  assert.strictEqual(U.cn(new Uint8Array(200000).fill(0xFF)), '');
  assert.strictEqual(U.trimTrailing('12FF', 'F'), '12');
  assert.ok(Date.now() - t0 < 500);
});
