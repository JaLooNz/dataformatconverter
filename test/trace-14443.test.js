'use strict';
// ISO 14443 frame-capture CSV extraction. Every capture here is invented (test PAN 5413330089600010,
// made-up UIDs and timings); CRCs are computed by the builder below.
const test = require('node:test');
const assert = require('node:assert');
const T = require('../public/lib/trace-14443.js');

const hx = (a) => a.map((x) => x.toString(16).padStart(2, '0')).join('').toUpperCase();

// Builds a capture. t is kept in tenths of a microsecond to avoid float drift.
function builder(startUs) {
  let n = 0;
  let t = Math.round((startUs || 0) * 10);
  const rows = [];
  const fmt = (t10) => Math.floor(t10 / 10).toLocaleString('en-US') + '.' + (t10 % 10);
  const b = {
    times: [],
    // crc: 'A' (default for mod A), 'B', 'none' or 'bad'
    frame(dir, name, hex, opt) {
      opt = opt || {};
      const mod = opt.mod || 'A';
      let crc = opt.crc || (mod === 'B' ? 'B' : 'A');
      let bytes = hex;
      if (hex && crc !== 'none') {
        const c = (crc === 'B' ? T.crcB : T.crcA)(hex);
        if (crc === 'bad') c[0] ^= 0xff;
        bytes = hex + hx(c);
      }
      const gap = opt.gap != null ? opt.gap : 500;
      const dur = opt.dur != null ? opt.dur : 1000;
      t += gap;
      const s = t;
      t += dur;
      n++;
      b.times[n] = [s / 10, t / 10];
      rows.push(n + ';' + dir + ';' + name + ';' + bytes + ';' + mod + ';' + fmt(s) + ';' + fmt(t));
      return n;
    },
    reset() { n++; const s = t + 100; t += 50000; b.times[n] = [s / 10, t / 10]; rows.push(n + ';none;Reset;;none;' + fmt(s) + ';' + fmt(t)); return n; },
    raw(line) { rows.push(line); },
    text(bom) {
      return (bom ? '\uFEFF' : '') + '# Trace Case 2 Version: 1.0.0 invented test capture\n' +
        'number;direction (P,L,none);frame name;frame bytes;modulation type (A,B,F,V,none);starting time (\u00b5s);end time (\u00b5s)\n' +
        rows.join('\r\n') + '\n';
    },
  };
  return b;
}

const UID = '08A1B2C3';
const BCC = hx([0x08 ^ 0xa1 ^ 0xb2 ^ 0xc3]);
const PPSE = '00A404000E325041592E5359532E444446303100';
const PPSE_R = '6F1A840E325041592E5359532E4444463031A5088801029F3803010203' + '9000';
const AID = '00A4040007A000000004101000';
const AID_R = '6F108407A0000000041010A50550024D43' + '9000';
const GPO = '80A8000002830000';
const GPO_R = '7716820219809410080101001001010118010200' + '9000';
const RR = '00B2010C00';
const RR_1 = '70385A0854133300896000105F24032812315F25032401019F0702FF00';
const RR_2 = '8C0F9F02069F03069F1A0295055F2A029A039F3704' + '9000';

function activate(b) {
  b.frame('P', 'WUPA', '52', { crc: 'none' });
  b.frame('L', 'ATQA', '4400', { crc: 'none' });
  b.frame('P', 'ANTICOLLISION command', '9320', { crc: 'none' });
  b.frame('L', 'ANTICOLLISION response', UID + BCC, { crc: 'none' });
  b.frame('P', 'SELECT', '9370' + UID + BCC);
  b.frame('L', 'SAK', '20');
  b.frame('P', 'RATS', 'E080');
  b.frame('L', 'ATS', '0575778002');
}

function capture() {
  const b = builder(1234000);
  const f = {};
  // Polling with an anticollision that never leads to SELECT, plus noise.
  b.frame('P', 'REQA', '26', { crc: 'none' });
  b.frame('L', 'ATQA', '4400', { crc: 'none' });
  b.frame('P', 'ANTICOLLISION command', '9320', { crc: 'none' });
  b.frame('L', 'ANTICOLLISION response', UID + BCC, { crc: 'none' });
  b.frame('P', 'HLTA', '5000');
  b.frame('P', 'REQB', '050008', { mod: 'B' });
  b.frame('P', 'Slot-MARKER', '15', { mod: 'B' });
  f.noise1 = b.frame('P', '', '', { mod: 'B' });
  f.noise2 = b.frame('L', '', '4400', { crc: 'none' });
  f.wupa = b.frame('P', 'WUPA', '52', { crc: 'none' });
  b.frame('L', 'ATQA', '4400', { crc: 'none' });
  b.frame('P', 'HLTA', '5000');
  activate(b);
  // SELECT PPSE
  f.ppse = b.frame('P', 'I-block', '02' + PPSE);
  f.ppseR = b.frame('L', 'I-block', '02' + PPSE_R, { gap: 4321 });
  // SELECT AID with two WTX in the middle
  f.aid = b.frame('P', 'I-block', '03' + AID);
  f.wtx1 = b.frame('L', 'S(WTX-Request)', 'F201');
  b.frame('P', 'S(WTX-Response)', 'F201');
  b.frame('L', 'S(WTX-Request)', 'F201');
  b.frame('P', 'S(WTX-Response)', 'F201');
  f.aidR = b.frame('L', 'I-block', '03' + AID_R);
  // GPO, lost response: R(NAK), card R(ACK), reader retransmits the I-block
  f.gpo = b.frame('P', 'I-block', '02' + GPO);
  b.frame('P', 'R-block (NAK)', 'B2', { gap: 50000 });
  b.frame('L', 'R-block (ACK)', 'A3');
  f.gpo2 = b.frame('P', 'I-block', '02' + GPO);
  f.gpoR = b.frame('L', 'I-block', '02' + GPO_R, { gap: 777 });
  // READ RECORD, chained response
  f.rr = b.frame('P', 'I-block', '03' + RR);
  f.rr1 = b.frame('L', 'I-block', '13' + RR_1);
  b.frame('P', 'R-block (ACK)', 'A3');
  f.rr2 = b.frame('L', 'I-block', '02' + RR_2);
  f.reset = b.reset();
  // Second session: CRC error on a command
  activate(b);
  f.bad = b.frame('P', 'I-block', '02' + PPSE, { crc: 'bad' });
  f.badR = b.frame('L', 'I-block', '02' + '6A82');
  b.frame('P', 'HLTA', '5000');
  b.raw('garbage line without the layout');
  return { b: b, f: f, text: b.text(true) };
}

const apdus = (r) => r.entries.filter((e) => e.label === 'I-block APDU');

test('CRC_A / CRC_B reference values', () => {
  assert.strictEqual(hx(T.crcA('0000')), 'A01E');
  assert.strictEqual(hx(T.crcA([0x50, 0x00])), '57CD');
  assert.strictEqual(hx(T.crcB(new Uint8Array([0x05, 0x00, 0x08]))), '3973');
});

test('parseTime handles comma thousands', () => {
  assert.strictEqual(T.parseTime('295,770.6'), 295770.6);
  assert.strictEqual(T.parseTime('1,234,567.8'), 1234567.8);
  assert.strictEqual(T.parseTime('8364.2'), 8364.2);
  assert.strictEqual(T.parseTime(''), null);
});

test('isFrameTrace', () => {
  const { text } = capture();
  assert.ok(T.isFrameTrace(text));
  const noHeader = text.split('\n').slice(2).join('\n');
  assert.ok(T.isFrameTrace(noHeader));
  assert.ok(!T.isFrameTrace('pTxBuffer >> [ 00A4040000 ]\nppRxBuffer << [ 9000 ]'));
  assert.ok(!T.isFrameTrace('> 00A4040000\n< 9000'));
  assert.ok(!T.isFrameTrace(''));
  assert.ok(!T.isFrameTrace(null));
});

test('parseRows: BOM, comment, header, malformed lines', () => {
  const { text } = capture();
  const p = T.parseRows(text);
  assert.ok(p.header);
  assert.strictEqual(p.comments, 1);
  assert.strictEqual(p.skippedText, 1);
  assert.strictEqual(p.rows[0].number, 1);
  assert.strictEqual(p.rows[0].name, 'REQA');
  assert.strictEqual(p.rows[0].line, 3);
  assert.strictEqual(p.rows[0].tStartUs, 1234050);
});

test('APDU exchange: PPSE, AID with WTX, GPO with NAK retransmission, chained READ RECORD', () => {
  const { b, f, text } = capture();
  const r = T.extract(text);
  assert.strictEqual(r.error, null);
  const a = apdus(r);
  assert.deepStrictEqual(a.map((e) => e.dir + ':' + e.hex), [
    'C:' + PPSE, 'R:' + PPSE_R,
    'C:' + AID, 'R:' + AID_R,
    'C:' + GPO, 'R:' + GPO_R,
    'C:' + RR, 'R:' + RR_1 + RR_2,
    'C:' + PPSE, 'R:6A82',
  ]);
  // response time = response start - end of the command's last frame
  assert.strictEqual(a[1].responseTimeUs, 432.1);
  assert.strictEqual(a[1].tStartUs, b.times[f.ppseR][0]);
  assert.strictEqual(a[0].tEndUs, b.times[f.ppse][1]);
  assert.ok(a[0].tStartUs > 1000000);
  assert.ok(!('responseTimeUs' in a[0]));
  // WTX skipped and counted
  assert.match(a[3].note, /WTX \u00d72/);
  assert.strictEqual(a[3].frames.length, 5);
  assert.strictEqual(a[3].frames[0], f.wtx1);
  assert.strictEqual(r.stats.wtx, 2);
  // NAK retransmission: one command, response time measured from the retransmitted copy
  assert.deepStrictEqual(a[4].frames.slice(0, 1).concat(a[4].frames.slice(-1)), [f.gpo, f.gpo2]);
  assert.match(a[4].note, /retransmitted/);
  assert.strictEqual(a[5].responseTimeUs, 77.7);
  assert.strictEqual(r.stats.naks, 1);
  assert.strictEqual(r.stats.retransmissions, 1);
  // chained response joined
  assert.deepStrictEqual(a[7].frames, [f.rr1, f.rr1 + 1, f.rr2]);
  assert.match(a[7].note, /chained: 2 blocks joined/);
  assert.match(a[7].hex, /5A085413330089600010/);
  assert.strictEqual(a[7].tEndUs, b.times[f.rr2][1]);
  assert.strictEqual(r.stats.chained, 1);
  // CRC error kept with a note
  assert.match(a[8].note, /CRC error/);
  assert.strictEqual(a[8].hex, PPSE);
  assert.ok(r.stats.crcErrors >= 1);
  for (const e of a) assert.strictEqual(e.as, undefined);
});

test('channels, ATS / RATS / activation entries and their decoders', () => {
  const { text } = capture();
  const r = T.extract(text);
  const ch = r.channels;
  assert.deepStrictEqual(Object.keys(ch).sort(), ['ATS', 'Activation', 'I-block APDU', 'Noise', 'Polling', 'RATS']);
  assert.strictEqual(ch['I-block APDU'].kind, 'apdu');
  assert.strictEqual(ch['I-block APDU'].count, 10);
  assert.strictEqual(ch.ATS.kind, 'ats');
  assert.strictEqual(ch.RATS.kind, 'ats');
  assert.strictEqual(ch.Activation.kind, 'reader');
  assert.strictEqual(ch.Polling.kind, 'reader');
  assert.strictEqual(ch.Noise.kind, 'other');
  assert.strictEqual(ch.ATS.count, 2);
  assert.deepStrictEqual(T.defaultIncluded(ch), ['I-block APDU']);
  const ats = r.entries.find((e) => e.label === 'ATS');
  assert.strictEqual(ats.as, 'iso14443:ats');
  assert.strictEqual(ats.dir, 'R');
  assert.strictEqual(ats.hex.slice(0, 10), '0575778002');
  assert.strictEqual(ats.hex.length, 14); // CRC kept for the decoder to check
  assert.strictEqual(r.entries.find((e) => e.label === 'RATS').as, 'iso14443:rats');
  const act = r.entries.filter((e) => e.label === 'Activation');
  // 2 activations x (AC cmd, AC rsp, SELECT, SAK); the first anticollision had no SELECT -> polling
  assert.strictEqual(act.length, 8);
  assert.deepStrictEqual(act.slice(0, 4).map((e) => e.as), ['iso14443:iso14443-3a', null, 'iso14443:iso14443-3a', 'iso14443:sak']);
  assert.match(act[1].note, /BCC ok/);
  // Dec-14443 decoders accept the frames with their CRC.
  const D = require('../public/lib/dec-14443.js').decoders;
  assert.strictEqual(D.ats.decode(ats.hex).name, 'ATS');
  assert.strictEqual(D.sak.decode(act[3].hex).name, 'SAK');
});

test('polling bursts collapse into summary entries; noise counted', () => {
  const { f, text } = capture();
  const r = T.extract(text);
  const polls = r.entries.filter((e) => e.label === 'Polling');
  assert.strictEqual(polls.length, 3); // before each activation, trailing HLTA
  assert.strictEqual(polls[0].as, null);
  assert.strictEqual(polls[0].hex, '');
  assert.match(polls[0].note, /^REQA\/ATQA\/ANTICOLLISION command\/ANTICOLLISION response\/HLTA\/REQB\/Slot-MARKER\/WUPA \u00d712 /);
  assert.ok(polls[0].frames.indexOf(f.wupa) >= 0);
  assert.strictEqual(polls[1].note, 'WUPA/ATQA \u00d72 (WUPA 1, ATQA 1)');
  // A burst continues over field resets when nothing else happened.
  const b = builder(0);
  b.frame('P', 'WUPA', '52', { crc: 'none' });
  b.reset();
  b.frame('P', 'WUPA', '52', { crc: 'none' });
  b.frame('P', 'HLTA', '5000', { crc: 'bad' });
  const r2 = T.extract(b.text());
  assert.strictEqual(r2.entries.length, 1);
  assert.strictEqual(r2.entries[0].note, 'WUPA/HLTA \u00d73 (WUPA 2, HLTA 1; 1 field reset; 1 CRC error)');
  assert.deepStrictEqual(r2.sessions.map((s) => s.activated), [false, false]);
  const noise = r.entries.filter((e) => e.label === 'Noise');
  assert.deepStrictEqual(noise.map((e) => e.frames[0]), [f.noise1, f.noise2]);
  assert.strictEqual(r.stats.noise, 2);
  assert.strictEqual(r.skippedText, 1);
  // entries are in capture order
  for (let i = 1; i < r.entries.length; i++) assert.ok(r.entries[i].line > r.entries[i - 1].line || r.entries[i].label === 'Noise' || r.entries[i - 1].label === 'Noise');
});

test('sessions split at Reset', () => {
  const { f, text } = capture();
  const r = T.extract(text);
  assert.strictEqual(r.sessions.length, 2);
  assert.deepStrictEqual(r.sessions.map((s) => [s.index, s.apduCount, s.activated]), [[1, 8, true], [2, 2, true]]);
  assert.strictEqual(r.sessions[0].startLine, 3);
  assert.strictEqual(r.sessions[0].endLine, f.reset + 2);
  assert.strictEqual(r.sessions[1].startLine, f.reset + 3);
  assert.strictEqual(r.stats.resets, 1);
});

test('reader command chaining and type B CRC', () => {
  const b = builder(0);
  b.frame('P', 'ATTRIB', '1D' + '11223344' + '00080100', { mod: 'B' });
  b.frame('L', 'Answer to ATTRIB', '10', { mod: 'B' });
  b.frame('P', 'I-block', '12' + '00DA000004', { mod: 'B' });
  b.frame('L', 'R-block (ACK)', 'A2', { mod: 'B' });
  b.frame('P', 'I-block', '03' + 'CAFEBABE', { mod: 'B' });
  b.frame('L', 'I-block', '03' + '9000', { mod: 'B' });
  const r = T.extract(b.text());
  const a = apdus(r);
  assert.deepStrictEqual(a.map((e) => e.hex), ['00DA000004CAFEBABE', '9000']);
  assert.match(a[0].note, /chained/);
  assert.strictEqual(r.stats.crcErrors, 0);
  assert.strictEqual(r.channels.Activation.count, 2);
  assert.ok(r.sessions[0].activated);
});

test('CID / NAD stripped; card retransmission after NAK not duplicated', () => {
  const b = builder(0);
  b.frame('P', 'I-block', '0A01' + '00B2010C00'); // CID 1
  b.frame('L', 'I-block', '1A01' + '7003', { crc: 'bad' }); // chained, corrupted
  b.frame('P', 'R-block (NAK)', 'BA01');
  b.frame('L', 'I-block', '1A01' + '7002');
  b.frame('P', 'R-block (ACK)', 'AB01');
  b.frame('L', 'I-block', '0B01' + '01029000');
  b.frame('P', 'I-block', '0600' + '00C0000000'); // NAD
  b.frame('L', 'I-block', '0600' + '9000');
  const r = T.extract(b.text());
  const a = apdus(r);
  assert.deepStrictEqual(a.map((e) => e.hex), ['00B2010C00', '700201029000', '00C0000000', '9000']);
  assert.match(a[1].note, /retransmitted/);
  assert.doesNotMatch(a[1].note, /CRC error/);
});

test('never throws on junk; incomplete chain reported', () => {
  for (const junk of [undefined, null, '', ';;;;;;', '1;P;I-block;ZZ;A;1;2', '1;P;I-block;123;A;x;y', '\uFEFF', {}]) {
    const r = T.extract(junk);
    assert.ok(Array.isArray(r.entries));
  }
  const b = builder(0);
  b.frame('P', 'I-block', '02' + RR);
  b.frame('L', 'I-block', '12' + RR_1);
  const r = T.extract(b.text());
  const a = apdus(r);
  assert.strictEqual(a.length, 2);
  assert.match(a[1].error, /incomplete/);
  const odd = T.extract(builder(0).text() + '1;P;I-block;0200A;A;1.0;2.0\n');
  assert.strictEqual(odd.entries[0].label, 'Noise');
  assert.match(odd.entries[0].error, /Odd/);
});

test('50k rows in linear time', () => {
  const b = builder(0);
  let i = 0;
  while (i < 50000) {
    if (i % 1000 === 0) { b.reset(); i++; }
    for (let k = 0; k < 20; k++) { b.frame('P', 'WUPA', '52', { crc: 'none' }); b.frame('L', 'ATQA', '4400', { crc: 'none' }); b.frame('P', 'HLTA', '5000'); }
    activate(b);
    b.frame('P', 'I-block', '02' + PPSE);
    b.frame('L', 'I-block', '12' + PPSE_R);
    b.frame('P', 'R-block (ACK)', 'A2');
    b.frame('L', 'I-block', '03' + '9000');
    i += 72;
  }
  const text = b.text();
  const t0 = Date.now();
  const r = T.extract(text);
  const ms = Date.now() - t0;
  assert.ok(ms < 3000, 'took ' + ms + ' ms');
  assert.ok(r.stats.frames >= 50000);
  const a = apdus(r);
  assert.strictEqual(a.length % 2, 0);
  assert.strictEqual(a[1].hex, PPSE_R + '9000');
  assert.ok(r.entries.filter((e) => e.label === 'Polling').length < 1000);
  assert.ok(T.isFrameTrace(text));
});
