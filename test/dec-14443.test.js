'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const C = require('../public/lib/codec.js');
const mod = require('../public/lib/dec-14443.js');

const H = (s) => C.hexToBytes(s);
const D = mod.decoders;

// Minimal stand-in for the core ctx.
const ctx = {
  decodeCommand: (b) => ({ name: 'Command APDU', hex: C.bytesToHex(b), value: 'stub-command' }),
  decodeResponse: (b) => ({ name: 'Response APDU', hex: C.bytesToHex(b), value: 'stub-response' }),
  decodeAs: () => { throw new Error('no historical decoder'); },
  describeTlv: () => [],
};

function find(f, name) {
  if (f.name === name) return f;
  for (const c of f.children || []) {
    const r = find(c, name);
    if (r) return r;
  }
  return null;
}

function hasError(f) {
  if (f.severity === 'error') return true;
  return (f.children || []).some(hasError);
}

test('module shape', () => {
  assert.strictEqual(mod.id, 'iso14443');
  for (const k of ['atqa', 'sak', 'uid', 'rats', 'ats', 'pps', 'block', 'block-command', 'block-response', 'iso14443-3a', 'iso14443-3b']) {
    assert.ok(D[k] && typeof D[k].decode === 'function', k);
  }
});

test('CRC_A and CRC_B known vectors', () => {
  assert.strictEqual(C.bytesToHex(mod.crcA(H('E080'))), '3173');
  assert.strictEqual(C.bytesToHex(mod.crcA(H('0000'))), 'A01E');
  assert.strictEqual(C.bytesToHex(mod.crcA(H('5000'))), '57CD'); // HLTA
  assert.strictEqual(C.bytesToHex(mod.crcA(H('C2'))), 'E0B4'); // S(DESELECT)
  assert.strictEqual(C.bytesToHex(mod.crcB(H('050000'))), '71FF'); // REQB
});

test('ATQA 04 00 / 00 04 (single UID, Classic 1K)', () => {
  for (const h of ['0400', '0004']) {
    const f = D.atqa.decode(H(h));
    assert.match(f.value, /single/);
    assert.strictEqual(find(f, 'Value (b16..b1)').value, '0004');
    assert.match(find(f, 'Bit frame anticollision (b5-b1)').value, /b3/);
    assert.match(find(f, 'Product hint').value, /^commonly MIFARE Classic 1K/);
    assert.ok(!hasError(f));
  }
  assert.match(find(D.atqa.decode(H('0400')), 'Byte order').value, /LSB first/);
  assert.match(find(D.atqa.decode(H('0004')), 'Byte order').value, /MSB first/);
  assert.strictEqual(D.atqa.detect(H('0400')), 0.4);
});

test('ATQA 44 00 / 00 44 (double UID)', () => {
  for (const h of ['4400', '0044']) {
    const f = D.atqa.decode(H(h));
    assert.match(f.value, /double/);
    assert.strictEqual(find(f, 'Value (b16..b1)').value, '0044');
    assert.match(find(f, 'Product hint').value, /Ultralight/);
  }
});

test('ATQA 0344 both orders (DESFire)', () => {
  for (const h of ['4403', '0344']) {
    const f = D.atqa.decode(H(h));
    assert.strictEqual(find(f, 'Value (b16..b1)').value, '0344');
    assert.strictEqual(find(f, 'Proprietary coding (b12-b9)').value, '3');
    assert.match(find(f, 'Product hint').value, /DESFire/);
    assert.ok(!hasError(f));
  }
});

test('ATQA invalid anticollision bits', () => {
  const f = D.atqa.decode(H('0000'));
  assert.strictEqual(find(f, 'Bit frame anticollision (b5-b1)').severity, 'error');
  assert.ok(D.atqa.detect(H('0000')) < 0.1);
  assert.strictEqual(D.atqa.decode(H('04')).severity, 'error');
});

test('SAK 08 / 20 / 28 / 04', () => {
  let f = D.sak.decode(H('08'));
  assert.match(f.value, /not ISO\/IEC 14443-4/);
  assert.match(find(f, 'Product hint').value, /Classic 1K/);
  f = D.sak.decode(H('20'));
  assert.match(f.value, /UID complete, ISO\/IEC 14443-4 compliant/);
  f = D.sak.decode(H('28'));
  assert.match(f.value, /ISO\/IEC 14443-4 compliant/);
  assert.match(find(f, 'Product hint').value, /Classic 1K emulation/);
  f = D.sak.decode(H('04'));
  assert.match(f.value, /UID not complete/);
  f = D.sak.decode(H('60'));
  assert.match(f.value, /NFC-DEP/);
  assert.strictEqual(D.sak.detect(H('20')), 0.2);
});

test('RATS E0 80 with and without CRC', () => {
  let f = D.rats.decode(H('E080'));
  assert.strictEqual(f.value, 'FSD 256, CID 0');
  f = D.rats.decode(H('E0803173'));
  assert.strictEqual(find(f, 'CRC_A').value, 'valid');
  assert.strictEqual(D.rats.detect(H('E080')), 0.9);
  assert.ok(D.rats.detect(H('E0803173')) > 0.9);
  f = D.rats.decode(H('E0803174'));
  assert.strictEqual(find(f, 'CRC_A').severity, 'error');
  f = D.rats.decode(H('E05F'));
  assert.match(find(f, 'FSDI (b8-b5)').value, /64 bytes/);
  assert.strictEqual(find(f, 'CID (b4-b1)').severity, 'error');
  f = D.rats.decode(H('E0A0'));
  assert.match(find(f, 'FSDI (b8-b5)').value, /1024 bytes/);
});

test('ATS DESFire EV1 06 75 77 81 02 80', () => {
  const f = D.ats.decode(H('067577810280'), ctx);
  assert.ok(!hasError(f));
  assert.match(f.value, /FSC 64 bytes, 1 historical byte/);
  assert.match(find(f, 'T0 (format byte)').value, /TA\(1\) present/);
  const ta = find(f, 'TA(1)');
  assert.match(ta.value, /848/);
  assert.ok(!/Only the same/.test(ta.value));
  const tb = find(f, 'TB(1)');
  assert.strictEqual(tb.value, 'FWI 8, SFGI 1');
  assert.match(find(tb, 'FWI (b8-b5)').value, /77\.33 ms/);
  assert.match(find(tb, 'SFGI (b4-b1)').value, /604\.1/);
  assert.strictEqual(find(f, 'TC(1)').value, 'CID supported');
  assert.strictEqual(find(f, 'Historical bytes').hex, '80');
  assert.strictEqual(D.ats.detect(H('067577810280')), 0.6);
  // with CRC_A
  const withCrc = H('067577810280' + C.bytesToHex(mod.crcA(H('067577810280'))));
  assert.strictEqual(find(D.ats.decode(withCrc, ctx), 'CRC_A').value, 'valid');
  assert.strictEqual(D.ats.detect(withCrc), 0.9);
});

test('ATS historical bytes are passed to decodeAs("historical")', () => {
  const c2 = Object.assign({}, ctx, { decodeAs: (n, b) => ({ name: 'x', value: 'hist:' + n + ':' + C.bytesToHex(b) }) });
  const f = D.ats.decode(H('067577810280'), c2);
  assert.strictEqual(find(f, 'Historical bytes').value, 'hist:historical:80');
  // proprietary historical bytes are not passed on
  const g = D.ats.decode(H('0A7877810002C1052F2F'), c2);
  assert.match(find(g, 'Historical bytes').note, /Proprietary/);
});

test('ATS 0D 78 80 70 02 80 31 80 66 B0 84 12 01 6E 01: TL does not match', () => {
  const f = D.ats.decode(H('0D7880700280318066B08412016E01'), ctx);
  assert.strictEqual(f.severity, 'error');
  assert.strictEqual(find(f, 'TA(1)').value, '106 kbit/s only (both directions); same bit rate both directions');
  assert.strictEqual(find(f, 'TB(1)').value, 'FWI 7, SFGI 0');
  assert.strictEqual(find(f, 'Historical bytes').hex, '80318066B0841201');
  const crc = find(f, 'CRC_A');
  assert.strictEqual(crc.severity, 'error');
  assert.match(crc.note, /TL should be 0F/);
  // corrected TL decodes cleanly with all 10 historical bytes
  const g = D.ats.decode(H('0F7880700280318066B08412016E01'), ctx);
  assert.ok(!hasError(g));
  assert.strictEqual(find(g, 'Historical bytes').hex, '80318066B08412016E01');
});

test('ATS with only TL uses defaults', () => {
  const f = D.ats.decode(H('01'), ctx);
  assert.match(find(f, 'Defaults applied').value, /FSC 32/);
});

test('PPS request and response', () => {
  let f = D.pps.decode(H('D01102'));
  assert.strictEqual(f.name, 'PPS request');
  assert.match(find(f, 'DRI (b2-b1)').value, /424/);
  assert.match(find(f, 'DSI (b4-b3)').value, /106/);
  const req = H('D01105' + C.bytesToHex(mod.crcA(H('D01105'))));
  f = D.pps.decode(req);
  assert.strictEqual(find(f, 'CRC_A').value, 'valid');
  assert.match(find(f, 'DSI (b4-b3)').value, /212/);
  assert.strictEqual(D.pps.detect(req), 0.8);
  const rsp = H('D0' + C.bytesToHex(mod.crcA(H('D0'))));
  f = D.pps.decode(rsp);
  assert.strictEqual(f.name, 'PPS response');
});

test('I-block with SELECT command and CRC_A', () => {
  const inf = '00A4040007A0000000031010' + '00';
  const frame = '02' + inf;
  const crc = C.bytesToHex(mod.crcA(H(frame)));
  assert.strictEqual(crc, '563F');
  const f = D.block.decode(H(frame + crc), ctx);
  assert.strictEqual(f.name, 'I-block');
  assert.strictEqual(find(f, 'PCB').value, 'I-block, block number 0');
  const infF = find(f, 'INF');
  assert.strictEqual(infF.hex, inf);
  assert.strictEqual(infF.children[0].value, 'stub-command');
  assert.strictEqual(find(f, 'CRC_A').value, 'valid');
  assert.strictEqual(D.block.detect(H(frame + crc)), 0.8);
  assert.strictEqual(D.block.detect(H(frame)), 0.3);
  // Without CRC
  const g = D.block.decode(H(frame), ctx);
  assert.strictEqual(find(g, 'INF').hex, inf);
  assert.strictEqual(find(g, 'CRC_A').value, 'not present');
});

test('I-block response guess and forced decoders', () => {
  const f = D.block.decode(H('036F108408A000000003101000A5049F38009000'), ctx);
  assert.strictEqual(find(f, 'INF').children[0].value, 'stub-response');
  const g = D['block-command'].decode(H('03009000'), ctx);
  assert.strictEqual(find(g, 'INF').children[0].value, 'stub-command');
  const h = D['block-response'].decode(H('0300B00000'), ctx);
  assert.strictEqual(find(h, 'INF').children[0].value, 'stub-response');
  // CID + NAD
  const k = D.block.decode(H('0E0112' + '9000'), ctx);
  assert.strictEqual(find(k, 'CID').value, 'CID 1');
  assert.strictEqual(find(k, 'NAD').value, 'DAD 1, SAD 2');
  // chaining: INF not decoded as APDU
  const ch = D.block.decode(H('1200A4040007A000'), ctx);
  assert.match(find(ch, 'PCB').value, /chaining/);
  assert.ok(!find(ch, 'INF').children);
  // no ctx at all must not throw
  assert.strictEqual(D.block.decode(H('029000')).name, 'I-block');
});

test('R-blocks A2 / A3 / B2', () => {
  let f = D.block.decode(H('A2'), ctx);
  assert.strictEqual(f.name, 'R(ACK)');
  assert.strictEqual(f.value, 'block 0');
  f = D.block.decode(H('A3'), ctx);
  assert.strictEqual(f.name, 'R(ACK)');
  assert.strictEqual(f.value, 'block 1');
  f = D.block.decode(H('B2'), ctx);
  assert.strictEqual(f.name, 'R(NAK)');
  assert.strictEqual(D.block.detect(H('A2')), 0.35);
  const a3c = H('A3' + C.bytesToHex(mod.crcA(H('A3'))));
  assert.strictEqual(find(D.block.decode(a3c, ctx), 'CRC_A').value, 'valid');
});

test('S(WTX) F2 01 and S(DESELECT) C2 E0 B4', () => {
  let f = D.block.decode(H('F201'), ctx);
  assert.strictEqual(f.name, 'S(WTX)');
  assert.strictEqual(f.value, 'WTXM 1');
  f = D.block.decode(H('F23B'), ctx);
  assert.ok(!hasError(f));
  f = D.block.decode(H('F23C'), ctx);
  assert.strictEqual(find(f, 'WTXM (b6-b1)').severity, 'error');
  f = D.block.decode(H('C2E0B4'), ctx);
  assert.strictEqual(f.name, 'S(DESELECT)');
  assert.strictEqual(find(f, 'CRC_A').value, 'valid');
  assert.ok(!hasError(f));
  assert.strictEqual(D.block.detect(H('C2E0B4')), 0.8);
  f = D.block.decode(H('CA01'), ctx);
  assert.strictEqual(f.value, 'deselect, CID 1');
  assert.strictEqual(D.block.decode(H('41'), ctx).severity, 'error');
});

test('Type A frames: REQA, WUPA, HLTA, ANTICOLLISION, SELECT', () => {
  const A = D['iso14443-3a'];
  assert.strictEqual(A.decode(H('26')).name, 'REQA');
  assert.strictEqual(A.decode(H('52')).name, 'WUPA');
  let f = A.decode(H('500057CD'));
  assert.strictEqual(f.name, 'HLTA');
  assert.strictEqual(find(f, 'CRC_A').value, 'valid');
  assert.strictEqual(A.detect(H('500057CD')), 0.9);
  f = A.decode(H('9320'));
  assert.strictEqual(f.name, 'ANTICOLLISION');
  assert.strictEqual(A.detect(H('9320')), 0.8);
  // SELECT CL1 with UID 01 02 03 04, BCC = 04
  const sel = '9370' + '01020304' + '04';
  const full = sel + C.bytesToHex(mod.crcA(H(sel)));
  f = A.decode(H(full));
  assert.strictEqual(f.name, 'SELECT');
  assert.strictEqual(find(f, 'BCC').value, 'valid');
  assert.strictEqual(find(f, 'CRC_A').value, 'valid');
  assert.ok(!hasError(f));
  assert.strictEqual(A.detect(H(full)), 0.95);
  // bad BCC
  f = A.decode(H('93700102030405'));
  assert.strictEqual(find(f, 'BCC').severity, 'error');
  // cascade tag at CL1 of a 7-byte UID 04 11 22 33 44 55 66
  f = A.decode(H('937088041122BF'));
  assert.match(find(f, 'UID CL1').value, /^CT \(88\)/);
  assert.strictEqual(find(f, 'BCC').value, 'valid');
  f = A.decode(H('95703344556644'));
  assert.strictEqual(find(f, 'SEL').value, 'cascade level 2');
});

test('UID decoder', () => {
  let f = D.uid.decode(H('04112233445566'));
  assert.match(f.value, /double size.*NXP/);
  assert.strictEqual(find(f, 'Cascade level 1').hex, '88041122BF');
  assert.strictEqual(find(f, 'Cascade level 2').hex, '3344556644');
  f = D.uid.decode(H('08A1B2C3'));
  assert.match(f.value, /random/);
  f = D.uid.decode(H('05112233445566778899'));
  assert.match(f.value, /triple.*Infineon/);
  assert.strictEqual(D.uid.decode(H('0102')).severity, 'error');
});

test('Type B: REQB / WUPB', () => {
  const B = D['iso14443-3b'];
  let f = B.decode(H('05000071FF'));
  assert.strictEqual(f.name, 'REQB');
  assert.strictEqual(f.value, 'AFI 00, 1 slot');
  assert.strictEqual(find(f, 'CRC_B').value, 'valid');
  assert.strictEqual(B.detect(H('05000071FF')), 0.9);
  f = B.decode(H('05000B'));
  assert.strictEqual(f.name, 'WUPB');
  assert.strictEqual(f.value, 'AFI 00, 8 slots');
  f = B.decode(H('052010'));
  assert.match(find(f, 'AFI').value, /Financial/);
  assert.match(find(f, 'PARAM').value, /Extended ATQB/);
});

test('Type B: ATQB, ATTRIB, HLTB', () => {
  const B = D['iso14443-3b'];
  // 50 PUPI 11223344, app data 00 00 00 00, protocol info: 00 (106 only), 81 (FSCI 8, ISO 14443-4), 71 (FWI 7, ADC 00, CID)
  const atqb = '50' + '11223344' + '00000000' + '008171';
  const full = atqb + C.bytesToHex(mod.crcB(H(atqb)));
  let f = B.decode(H(full));
  assert.strictEqual(f.name, 'ATQB');
  assert.strictEqual(find(f, 'PUPI').hex, '11223344');
  assert.match(find(f, 'Protocol info').value, /FSC 256, ISO\/IEC 14443-4 compliant/);
  assert.match(find(f, 'FWI (b8-b5 of byte 3)').value, /38\.66 ms/);
  assert.match(find(f, 'ADC / FO (b4-b1 of byte 3)').value, /CID supported/);
  assert.strictEqual(find(f, 'CRC_B').value, 'valid');
  assert.ok(!hasError(f));
  assert.strictEqual(B.detect(H(full)), 0.9);
  // extended ATQB (4 protocol info bytes)
  f = B.decode(H(atqb + '20'));
  assert.match(find(f, 'Extended byte 4').value, /SFGI 2/);

  const attrib = '1D' + '11223344' + '00' + '08' + '01' + '00';
  f = B.decode(H(attrib + C.bytesToHex(mod.crcB(H(attrib)))));
  assert.strictEqual(f.name, 'ATTRIB');
  assert.match(find(f, 'Param 2').value, /FSD 256/);
  assert.strictEqual(find(f, 'CRC_B').value, 'valid');

  const hltb = '5011223344';
  f = B.decode(H(hltb + C.bytesToHex(mod.crcB(H(hltb)))));
  assert.strictEqual(f.name, 'HLTB');
  assert.strictEqual(find(f, 'CRC_B').value, 'valid');
});

test('decoders never throw on junk', () => {
  const junk = ['', '00', 'FF', 'FFFF', 'E0', '50', '93', '1D', '05', '0D78', 'F2', '0A', 'D0FF', '0102030405060708090A0B0C0D0E0F'];
  for (const k in D) {
    for (const j of junk) {
      const f = D[k].decode(H(j), ctx);
      assert.ok(f && typeof f.name === 'string', k + ' ' + j);
      if (D[k].detect) {
        const c = D[k].detect(H(j));
        assert.ok(c >= 0 && c <= 1, k + ' detect ' + j);
      }
    }
  }
});

const corePath = path.join(__dirname, '..', 'public', 'lib', 'dec-core.js');
test('integration with dec-core (if present)', { skip: !fs.existsSync(corePath) && 'dec-core.js not present' }, () => {
  const Core = require(corePath);
  const d = Core.create([mod]);
  const f = d.decodeAs('block', H('0200A4040007A000000003101000563F'));
  assert.strictEqual(f.name, 'I-block');
  const inf = find(f, 'INF');
  assert.ok(inf.children && inf.children.length, 'INF decoded as APDU');
  const ats = d.decodeAs('ats', H('067577810280'));
  assert.strictEqual(ats.name, 'ATS');
});
