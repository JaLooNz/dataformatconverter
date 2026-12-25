'use strict';
// Reader / driver log extraction (public/lib/trace-log.js) and masked hex (public/lib/masked.js).
// All logs here are made up; values are public AIDs and test card numbers.
const test = require('node:test');
const assert = require('node:assert');
const T = require('../public/lib/trace-log.js');
const M = require('../public/lib/masked.js');
const Decoder = require('../public/lib/dec-core.js');

const d = Decoder.create(['dec-emv.js', 'dec-gp.js', 'dec-14443.js', 'dec-8583.js'].map((f) => require('../public/lib/' + f)));
const maskOpts = { unmask: M.unmask, mark: M.markFields, notice: M.notice };

const PPSE = '00A404000E325041592E5359532E444446303100';
const PPSE_FCI = '6F2F840E325041592E5359532E4444463031A51DBF0C1A61184F07A0000000041010500A4D6173746572436172648701019000';
const SEL = '00A4040007A000000004101000';
const FCI = '6F1F8407A0000000041010A514500A4D6173746572436172648701015F2D02656E9000';

const LOG = [
  '        Host >> [ 4026B20C ]', //  1
  '        Detect Card Start!!!', //  2
  '                RF >> [ 26 ]', //  3
  '                RF << [ 4400 ]', //  4
  'phpalI14443p4a_Rats', //  5
  '        bFsdi >> [ 08 ]', //  6
  'phpalI14443p4a_Rats (5 ms)', //  7
  '        pAts << [ 067577810280 ]', //  8
  '        status << [ 0000 ]', //  9
  'DATA APDU-CMD = [ ' + PPSE + ' ]', // 10
  'phpalI14443p4_Exchange', // 11
  '        wOption >> [ 0000 ]', // 12
  '        pTxBuffer >> [ ' + PPSE + ' ]', // 13
  'IsoHandling (Timeout) [43]', // 14
  'IsoHandling (F=14/A=14/T=14 [0000])', // 15
  'phpalI14443p4_Exchange (480 ms)', // 16
  '        status << [ 0102 ]', // 17
  'DATA APDU-CMD = [ ' + PPSE + ' ]', // 18
  'phpalI14443p4_Exchange', // 19
  '        pTxBuffer >> [ ' + PPSE + ' ]', // 20
  '                RF >> [ 0200A404000E325041592E5359532E444446303100 ]', // 21
  'phpalI14443p4_Exchange (14 ms)', // 22
  '        ppRxBuffer << [ ' + PPSE_FCI + ' ]', // 23
  '        status << [ 0000 ]', // 24
  'DATA APDU-RSP = [ ' + PPSE_FCI + ' ]', // 25
  'phpalI14443p4_SeRF << [ 8B0300 ]', // 26 garbled
  'DATA APDU-CMD = [ ' + SEL + ' ]', // 27
  '        pTxBuffer >> [ ' + SEL + ' ]', // 28
  'phpalI14443p4_Exchange (11 ms)', // 29
  '        ppRxBuffer << [ ' + FCI + ' ]', // 30
  'DATA APDU-RSP = [ ' + FCI + ' ]', // 31
  'DATA FINAL OUTCOME = [ 9F02060000000010009F360200019F270180 ]', // 32
  'VALUE Priority = [ 1 / 01\'h ]', // 33
  '                        EMV record data [ 5A0854133300896000105F24032512319F0702FF00 ]', // 34
  '                        +TLV [ 5A ]      [ 08 ][ 5413330089600010 ]', // 35
  ' = [ 6F069F19RF << [ 920100 ]', // 36 cut line
  '40 26 [FB] (480 ms)', // 37
].join('\n');

function find(list, pred) {
  for (const x of list) {
    if (!x) continue;
    if (pred(x)) return x;
    const r = x.children && find(x.children, pred);
    if (r) return r;
  }
  return null;
}
const named = (re) => (f) => re.test(f.name || '');

test('classify: card APDUs, ATS, reader frames, driver parameters, data, other', () => {
  for (const l of ['pTxBuffer', 'ppRxBuffer', 'TxBuffer', 'DATA APDU-CMD', 'DATA APDU-RSP', 'C-APDU', 'R-APDU']) assert.strictEqual(T.classify(l), 'apdu', l);
  assert.strictEqual(T.classify('pAts'), 'ats');
  for (const l of ['Host', 'RF']) assert.strictEqual(T.classify(l), 'reader', l);
  for (const l of ['status', 'bFsdi', 'wOption', 'pFwi', 'bCidEnable']) assert.strictEqual(T.classify(l), 'param', l);
  for (const l of ['DATA FINAL OUTCOME', 'DATA Message', 'VALUE Priority', 'VALUE [EP] Entry Point Start State', 'EMV record data', '+TLV', '>TLV', 'TLV Output']) {
    assert.strictEqual(T.classify(l), 'data', l);
  }
  assert.strictEqual(T.classify('AID'), 'other');
});

test('parseLine: separators, multi-word labels, label required without a separator', () => {
  assert.deepStrictEqual(pick(T.parseLine('  pTxBuffer >> [ 00A4 0400 ]')), { label: 'pTxBuffer', sep: '>>', hex: '00A40400' });
  assert.deepStrictEqual(pick(T.parseLine('DATA APDU-CMD = [ 00A4 ]')), { label: 'DATA APDU-CMD', sep: '=', hex: '00A4' });
  assert.deepStrictEqual(pick(T.parseLine('LABEL: [0A0B]')), { label: 'LABEL', sep: ':', hex: '0A0B' });
  assert.deepStrictEqual(pick(T.parseLine('VALUE Kernel ID (from card) = [ 4 / 04\'h ]')), { label: 'VALUE Kernel ID (from card)', sep: '=', hex: '04' });
  assert.deepStrictEqual(pick(T.parseLine('VALUE [EP] Error Code = [ 61449 / F009\'h ]')), { label: 'VALUE [EP] Error Code', sep: '=', hex: 'F009' });
  assert.deepStrictEqual(pick(T.parseLine('      EMV record data [ 9F0206000000001000 ] ')), { label: 'EMV record data', sep: '', hex: '9F0206000000001000' });
  assert.deepStrictEqual(pick(T.parseLine('DATA AID = [ A0000000XXXXXX ]')), { label: 'DATA AID', sep: '=', hex: 'A0000000XXXXXX' });
  // +TLV breakdown lines become tag + length + value
  assert.deepStrictEqual(pick(T.parseLine('   +TLV [ 9F02 ]    [ 06 ][ 000000001000 ] ')), { label: '+TLV', sep: '', hex: '9F0206000000001000' });
  assert.deepStrictEqual(pick(T.parseLine('   +TLV [ 9F7C ]    [ 00 ][  ] ')), { label: '+TLV', sep: '', hex: '9F7C00' });
  // skipped: no label, remarks, timings, non-hex, JSON
  for (const l of ['IsoHandling (F=14/A=14/T=14 [0000])', 'IsoHandling (Timeout) [43]', '40 26 [FB] (480 ms)', '[ 00 ][  ] ',
    '[EP] Start B - Protocol Activation', 'EMV event response [type = o] received at 637.5 ms', ' = <NULL>', '  "data": [ 12 ]', 'status << ess']) {
    assert.strictEqual(T.parseLine(l), null, l);
  }
});
function pick(e) { return e && { label: e.label, sep: e.sep, hex: e.hex }; }

test('parseLine: a cut or garbled line yields its last well-formed entry', () => {
  assert.deepStrictEqual(pick(T.parseLine(' = [ 6F069F19RF << [ 920100 ]')), { label: '6F069F19RF', sep: '<<', hex: '920100' });
  assert.deepStrictEqual(pick(T.parseLine('   +TLV [ 9F10 ]  DATA FINAL OUTCOME = [ 9F2701 80 ]')), { label: 'DATA FINAL OUTCOME', sep: '=', hex: '9F270180' });
});

test('extract: channels, kinds, skipped text, ATS, response time, garbled lines', () => {
  const r = T.extract(LOG);
  const ch = r.channels;
  assert.strictEqual(ch.RF.kind, 'reader');
  assert.strictEqual(ch.RF.count, 5); // 3, 4, 21, garbled 26 and cut 36
  assert.strictEqual(ch.Host.count, 1);
  assert.strictEqual(ch.pTxBuffer.count, 3);
  assert.strictEqual(ch['DATA APDU-CMD'].kind, 'apdu');
  assert.strictEqual(ch.status.kind, 'param');
  assert.strictEqual(ch['VALUE Priority'].kind, 'data');
  assert.strictEqual(ch['phpalI14443p4_SeRF'], undefined);
  assert.strictEqual(r.skippedText, 11);
  const ats = r.entries.find((e) => e.label === 'pAts');
  assert.strictEqual(ats.as, 'iso14443:ats');
  const cmd = r.entries.find((e) => e.label === 'DATA APDU-CMD');
  assert.strictEqual(cmd.dir, 'C');
  assert.strictEqual(r.entries.find((e) => e.label === 'DATA APDU-RSP').dir, 'R');
  assert.strictEqual(r.entries.find((e) => e.line === 23).responseTimeUs, 14000);
  assert.match(r.entries.find((e) => e.line === 26).note, /Garbled/);
  assert.strictEqual(r.entries.find((e) => e.line === 36).label, 'RF');
  assert.strictEqual(r.entries.find((e) => e.line === 33).hex, '01');
  assert.deepStrictEqual(T.defaultIncluded(ch).sort(), ['DATA APDU-CMD', 'DATA APDU-RSP', 'pTxBuffer', 'ppRxBuffer']);
});

test('isReaderLog: labelled logs yes; plain traces, JSON and text no', () => {
  assert.strictEqual(T.isReaderLog(LOG), true);
  assert.strictEqual(T.isReaderLog('> 00A4040000\n< 9000'), false);
  assert.strictEqual(T.isReaderLog('{"a": [ 12 ],\n "b": [ 34 ]}'), false);
  assert.strictEqual(T.isReaderLog('hello\nworld [ok]\n'), false);
});

test('card APDUs pair across noise; repeated lines merge; a timeout leaves "no response"', () => {
  const r = T.extract(LOG);
  const entries = T.cardEntries(r, T.defaultIncluded(r.channels));
  assert.strictEqual(entries.merged, 5);
  assert.deepStrictEqual(entries.map((e) => e.line), [10, 18, 23, 27, 30]);
  assert.match(entries[0].note, /Driver status 0102 at line 17/);
  assert.match(entries[0].note, /Also logged at line 13 \(pTxBuffer\)/);
  const out = d.decodeTrace(entries);
  assert.deepStrictEqual(out.map((f) => f.name.replace(/:.*/, '')), ['Command 1', 'Response 1', 'Command 2', 'Response 2', 'Command 3', 'Response 3']);
  assert.match(out[1].name, /no response/);
  assert.strictEqual(out[1].severity, 'warn');
  assert.match(out[0].note, /^Line 10 · DATA APDU-CMD\./);
  assert.match(out[3].note, /Card responded in 14 ms/);
  assert.match(out[3].name, /^Response 2: 9000/);
  assert.ok(find([out[3]], named(/File Control Information/)), 'response decoded in the context of SELECT');
  assert.strictEqual(out[5].traceEntry.line, 30);
});

test('included non-APDU channels decode on their own and do not break pairing', () => {
  const r = T.extract(LOG);
  const entries = T.cardEntries(r, T.defaultIncluded(r.channels).concat(['pAts', 'RF']));
  const out = d.decodeTrace(entries);
  const ats = out.find((f) => /^ATS/.test(f.name));
  assert.ok(ats, 'ATS decoded');
  assert.match(ats.note, /Line 8 · pAts/);
  // RF line 21 sits between command 2 and its response
  const i = out.findIndex((f) => /Line 21 · RF/.test(f.note || ''));
  assert.ok(i > 0);
  assert.match(out[i - 1].name, /^Command 2/);
  assert.match(out[i + 1].name, /^Response 2: 9000/);
  // entries with as: null (frame-capture summaries) are listed, not decoded
  const o2 = d.decodeTrace([{ line: 3, label: 'Polling', dir: null, as: null, note: '12 polling frames' }, { line: 9, label: 'I-block APDU', dir: 'C', hex: SEL }]);
  assert.strictEqual(o2[0].value, '12 polling frames');
  assert.match(o2[1].name, /^Command 1: SELECT/);
});

test('summary names decoded and skipped channels', () => {
  const r = T.extract(LOG);
  const inc = T.defaultIncluded(r.channels);
  const s = T.summary(r, inc, 'apdu', 6, { merged: 5 });
  assert.match(s, /^Reader log: decoded 6 card APDUs from DATA APDU-CMD, pTxBuffer, ppRxBuffer, DATA APDU-RSP; skipped \d+ lines \(/);
  assert.match(s, /RF ×5/);
  assert.match(s, /Host ×1/);
  assert.match(s, /driver parameters ×5/);
  assert.match(s, /text ×11/);
  assert.match(s, /5 repeated lines merged/);
  const g = T.groups(r.channels);
  assert.deepStrictEqual(g.map((x) => x.kind), ['apdu', 'ats', 'data', 'reader', 'param']);
});

test('masked TLV: exact mask', () => {
  const r = M.unmaskTlv('5A085413XXXXXXXX00105F24032512319F0702FF00');
  assert.strictEqual(r.hex, '5A0854130000000000105F24032512319F0702FF00');
  assert.deepStrictEqual(r.masks, [{ tag: '5A', offset: 2, length: 8, shown: 8, declared: 8, padded: 0 }]);
});

test('masked TLV: mask shorter than the length, resync on the next tag', () => {
  const r = M.unmaskTlv('8408XXXXXXXX5F2D02656E');
  assert.strictEqual(r.hex, '840800000000000000005F2D02656E');
  assert.deepStrictEqual(r.masks, [{ tag: '84', offset: 2, length: 8, shown: 4, declared: 8, padded: 4 }]);
  // padding goes where the masked run ends, the digits after it keep their place
  const p = M.unmaskTlv('5A085413XXXX00105F24032512319F0702FF00');
  assert.strictEqual(p.hex, '5A0854130000000000105F24032512319F0702FF00');
  assert.strictEqual(p.masks[0].padded, 2);
});

test('masked TLV: nested constructed tags keep consistent lengths', () => {
  // 6F declares the real length (16); the masked 84 shows 4 of 8 bytes
  const r = M.unmaskTlv('6F108408XXXXXXXXA5045F2D0165');
  assert.strictEqual(r.hex, '6F1084080000000000000000A5045F2D0165');
  assert.deepStrictEqual(r.masks, [{ tag: '84', offset: 4, length: 8, shown: 4, declared: 8, padded: 4 }]);
  const rec = M.unmaskTlv('702557135413XXXXXXXX0010D2512XXXXXXXXXXXXXXXXF5A085413XXXX00105F2403251231');
  assert.ok(T.tlvStart(Uint8Array.from(Buffer.from(rec.hex, 'hex'))) === 0, 'parses cleanly');
  assert.deepStrictEqual(rec.masks.map((m) => [m.tag, m.shown, m.declared]), [['57', 19, 19], ['5A', 6, 8]]);
});

test('masked command: Lc against a shorter masked run; masked response: TLV + SW', () => {
  const c = M.unmaskCommand('00A4040008XXXXXXXX00');
  assert.strictEqual(c.hex, '00A4040008' + '00'.repeat(8) + '00');
  assert.deepStrictEqual(c.masks, [{ name: 'Command data', offset: 5, length: 8, shown: 4, declared: 8, padded: 4 }]);
  const exact = M.unmaskCommand('00A4040007A0000000XXXXXX00');
  assert.strictEqual(exact.hex, '00A4040007A000000000000000');
  assert.strictEqual(exact.masks[0].padded, 0);
  const rsp = M.unmaskResponse('6F1F8407XXXXXXXXA514500A4D6173746572436172648701015F2D02656E9000');
  assert.strictEqual(rsp.hex, '6F1F840700000000000000A514500A4D6173746572436172648701015F2D02656E9000');
  assert.deepStrictEqual(rsp.masks, [{ tag: '84', offset: 4, length: 7, shown: 4, declared: 7, padded: 3 }]);
});

test('masking never throws and always returns even-length hex', () => {
  let seed = 7;
  const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
  const al = '0123456789ABCDEFXXXX';
  for (let i = 0; i < 2000; i++) {
    let s = '';
    const n = 2 * Math.floor(rnd() * 40);
    for (let k = 0; k < n; k++) s += al[Math.floor(rnd() * al.length)];
    for (const kind of ['tlv', 'command', 'response', 'auto', 'raw']) {
      const r = M.unmask(s, kind);
      assert.ok(/^[0-9A-F]*$/.test(r.hex) && r.hex.length % 2 === 0, kind + ' ' + s + ' -> ' + r.hex);
      assert.ok(Array.isArray(r.masks));
    }
  }
  assert.strictEqual(M.isMaskedHex('6F0A8408XXXXXXXX9000'), true);
  assert.strictEqual(M.isMaskedHex('6F0A84089000'), false);
  assert.strictEqual(M.isMaskedHex('SGVsbG8gd29ybGQ='), false);
});

test('decoded masked fields are marked, with a top-level notice', () => {
  const log = [
    '        pTxBuffer >> [ 00A4040007XXXXXXXX00 ]',
    '        ppRxBuffer << [ 6F1F8407XXXXXXXXA514500A4D6173746572436172648701015F2D02656E9000 ]',
    '        pTxBuffer >> [ 00B2010C00 ]',
    '        ppRxBuffer << [ 70145A085413XXXX00105F24032512319F0701019000 ]',
  ].join('\n');
  const r = T.extract(log);
  const out = d.decodeTrace(T.cardEntries(r), maskOpts);
  assert.strictEqual(out[0].name, 'Masked data');
  assert.strictEqual(out[0].severity, 'warn');
  assert.match(out[0].value, /^3 masked values, 3 shorter than declared/);
  const aid = find([out[1]], named(/DF name/));
  assert.match(aid.value, /^Masked: /);
  assert.strictEqual(aid.severity, 'warn');
  assert.match(aid.note, /Masked in the log \(X\); 4 of 7 bytes shown, padded for decoding/);
  const pan = find([out[4]], (f) => f.tag === '5A');
  assert.match(pan.value, /^Masked: 5413/);
  assert.match(pan.note, /6 of 8 bytes shown/);
  const exp = find([out[4]], (f) => f.tag === '5F24');
  assert.doesNotMatch(exp.value, /Masked/);
  // a plain "> / <" trace with X works the same way
  const t = d.decodeTrace('> 00A4040007XXXXXXXX00\n< 9000', maskOpts);
  assert.strictEqual(t[0].name, 'Masked data');
  assert.match(t[1].name, /^Command 1: SELECT/);
});

test('TLV tab items: data values and responses without SW, header skipping, errors continue', () => {
  const log = LOG + '\n' + [
    'DATA Message = [ 0102 9F0206000000001000 5F2A020978 ]',
    'DATA AID = [ A0000000041010 ]',
    'DATA Sending Outcome',
    ' = [ 9F2701809F360200XX ]',
  ].join('\n');
  const r = T.extract(log);
  const def = T.defaultIncluded(r.channels, 'tlv');
  assert.ok(!def.includes('+TLV') && def.includes('EMV record data') && def.includes('ppRxBuffer') && def.includes('DATA Message'));
  // scalars (VALUE Priority) and values that never parse as TLV (DATA AID) are left out by default
  assert.ok(!def.includes('VALUE Priority') && !def.includes('DATA AID'));
  assert.ok(!def.includes('pTxBuffer') && !def.includes('DATA APDU-CMD'), 'command-only channels hold no TLV');
  const inc = def.concat(['DATA AID']);
  const items = T.tlvItems(r, inc);
  const labels = items.map((i) => i.line + ' ' + i.label);
  assert.ok(labels.includes('23 ppRxBuffer') && !labels.includes('25 DATA APDU-RSP'), labels.join());
  assert.ok(!items.some((i) => i.label === 'pTxBuffer' || i.label === 'DATA APDU-CMD'));
  const ppse = items.find((i) => i.line === 23);
  assert.strictEqual(ppse.sw, '9000');
  assert.strictEqual(ppse.hex, PPSE_FCI.slice(0, -4));
  const fields = T.decodeTlvItems(items, d, M);
  assert.strictEqual(fields[0].name, 'Masked data');
  const byName = (n) => fields.find((f) => f.name === n);
  assert.ok(find([byName('Line 32 · DATA FINAL OUTCOME')], (f) => f.tag === '9F27'));
  const msg = byName('Line 38 · DATA Message');
  assert.match(msg.note, /Skipped a 2-byte header/);
  assert.strictEqual(msg.children[0].name, 'Header (skipped)');
  assert.ok(find([msg], (f) => f.tag === '5F2A'));
  const aid = byName('Line 39 · DATA AID');
  assert.strictEqual(aid.severity, 'warn');
  assert.match(aid.value, /Not BER-TLV/);
  const wrapped = byName('Line 41 · DATA Sending Outcome');
  assert.ok(find([wrapped], (f) => f.tag === '9F36' && /^Masked/.test(f.value)));
  assert.match(byName('Line 23 · ppRxBuffer').note, /status word 9000 removed/);
  assert.match(T.summary(r, inc, 'tlv', items.length), /^Reader log: decoded \d+ TLV values from /);
});

test('extraction is linear: 1 MB of garbage lines and one long bracket-heavy line', () => {
  const junk = [];
  let size = 0;
  const samples = ['IsoHandling (F=14/A=14/T=14 [0000])', '   [ [ [ [ = = >> << ]]', 'xx [ 0102 ', 'EMV state (Pre-process)',
    '40 26 [FB] (480 ms)', ' = [ 6F06AA', 'RF >> [ zz ]', '                                        '];
  for (let i = 0; size < 1 << 20; i++) { const l = samples[i % samples.length] + ' ' + i; junk.push(l); size += l.length + 1; }
  const t0 = Date.now();
  const r = T.extract(junk.join('\n'));
  const t1 = Date.now() - t0;
  assert.ok(r.skippedText > 10000);
  assert.ok(t1 < 3000, 'took ' + t1 + ' ms');
  const long = '[ '.repeat(200000) + 'a = [ 00 ]' + ' ['.repeat(200000) + ']'.repeat(1000);
  const t2 = Date.now();
  T.extract(long + '\n' + ' '.repeat(500000) + '[' + 'A'.repeat(500000));
  T.isReaderLog(long);
  assert.ok(Date.now() - t2 < 3000, 'long lines took ' + (Date.now() - t2) + ' ms');
});
