'use strict';
// EMV Contactless Book A (UI messages, TTQ) and Book B (Entry Point) data elements. Invented values.
const test = require('node:test');
const assert = require('node:assert');
const Decoder = require('../public/lib/dec-core.js');
const mods = [require('../public/lib/dec-emv.js'), require('../public/lib/dec-gp.js'), require('../public/lib/dec-14443.js'), require('../public/lib/dec-c8.js')];
const d = Decoder.create(mods);

function tlv(tag, hex) { const l = hex.length / 2; return tag + (l < 128 ? l.toString(16).padStart(2, '0') : '81' + l.toString(16).padStart(2, '0')) + hex; }
const B = (h) => Buffer.from(h, 'hex');
function find(fields, pred) {
  for (const f of fields) { if (pred(f)) return f; const c = f.children && find(f.children, pred); if (c) return c; }
  return null;
}
function errors(fields) { const out = []; (function w(fs) { for (const f of fs) { if (f.severity === 'error') out.push(f.name); if (f.children) w(f.children); } })(fields); return out; }

test('Kernel Identifier-Terminal (96)', () => {
  const [f] = d.describeTlv(B(tlv('96', '080000' + 'C0' + '00000000')));
  assert.strictEqual(f.tag, '96');
  assert.match(f.value, /Kernel 8/);
  const b4 = find([f], (x) => /Byte 4/.test(x.name));
  assert.ok(b4 && b4.bits.some((r) => /supported by the reader/.test(r.text) && r.set));
  assert.deepStrictEqual(errors([f]), []);
  const [bad] = d.describeTlv(B(tlv('96', '0800')));
  assert.strictEqual(bad.severity === 'error' || errors([bad]).length > 0, true);
});

test('Kernel Identifier (9F2A) is never 2 bytes', () => {
  assert.match(d.describeTlv(B(tlv('9F2A', '08')))[0].value, /Kernel 8/);
  assert.ok(errors(d.describeTlv(B(tlv('9F2A', '8100')))).length > 0);
});

test('POI Information (8B) and Terminal Categories (9F3E)', () => {
  const [p] = d.describeTlv(B(tlv('8B', '0001020001' + '000203112233')));
  assert.deepStrictEqual(errors([p]), []);
  assert.match(find([p], (x) => /Terminal Category/.test(x.name)).value, /Transit gate/);
  assert.match(find([p], (x) => /Transit Operator/.test(x.name)).value, /112233/);
  const [t] = d.describeTlv(B(tlv('9F3E', '00010002')));
  assert.strictEqual(t.value, 'Transit gate, Loyalty');
  assert.ok(errors(d.describeTlv(B(tlv('8B', '000102')))).length > 0, 'truncated entry is an error');
});

test('SDOL (9F3F) and SEND POI INFORMATION with the SDOL from the PPSE', () => {
  const [s] = d.describeTlv(B(tlv('9F3F', '9F02069F1A02')));
  assert.deepStrictEqual(errors([s]), []);
  const fci = tlv('6F', tlv('84', '325041592E5359532E4444463031') + tlv('A5', tlv('BF0C', tlv('9F3E', '0001') + tlv('9F3F', '9F02069F1A02') + tlv('61', tlv('4F', 'A0000000041010') + tlv('87', '01')))));
  const spiData = tlv('83', '000000001000' + '0702' + '0001020001');
  const spi = '801A0000' + (spiData.length / 2).toString(16).padStart(2, '0') + spiData + '00';
  const trace = '> 00A404000E325041592E5359532E444446303100\n< ' + fci + '9000\n> ' + spi + '\n< ' + fci + '9000';
  const out = d.decodeTrace(trace);
  assert.match(out[2].name, /SEND POI INFORMATION/);
  assert.deepStrictEqual(errors(out), []);
  assert.ok(find([out[2]], (x) => /SDOL related data/.test(x.name)));
  assert.match(find([out[2]], (x) => /Terminal Category/.test(x.name)).value, /Transit gate/);
});

test('User Interface Request Data (DF8116) uses the Book A messages', () => {
  const uird = '17' + '04' + '000010' + '656E000000000000' + '10' + '000000001000' + '0978';
  const [f] = d.describeTlv(B(tlv('DF8116', uird)));
  assert.deepStrictEqual(errors([f]), []);
  assert.match(f.value, /Card read OK/);
  assert.match(find([f], (x) => x.name === 'Hold Time').value, /1000 ms/);
  assert.strictEqual(find([f], (x) => x.name === 'Value Qualifier').value, 'Amount');
});
