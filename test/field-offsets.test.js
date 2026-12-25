'use strict';
const test = require('node:test');
const assert = require('node:assert');
const Codec = require('../public/lib/codec.js');
const FO = require('../public/lib/field-offsets.js');
const D = require('../public/lib/dec-core.js').create([
  require('../public/lib/dec-emv.js'),
  require('../public/lib/dec-gp.js'),
  require('../public/lib/dec-14443.js'),
]);

const h = Codec.hexToBytes;
const byName = (f, name) => {
  let found = null;
  FO.walk(f, (x) => { if (!found && x.name === name) found = x; });
  assert.ok(found, 'field ' + name);
  return found;
};
const byTag = (f, tag) => {
  let found = null;
  FO.walk(f, (x) => { if (!found && x.tag === tag) found = x; });
  assert.ok(found, 'tag ' + tag);
  return found;
};
const span = (f) => [f.offset, f.length];

test('command APDU fields get byte positions', () => {
  const f = FO.annotate(D.decodeCommand(h('00A404000E325041592E5359532E444446303100')));
  assert.deepStrictEqual(span(f), [0, 20]);
  assert.deepStrictEqual(span(byName(f, 'CLA')), [0, 1]);
  assert.deepStrictEqual(span(byName(f, 'INS')), [1, 1]);
  assert.deepStrictEqual(span(byName(f, 'P1')), [2, 1]);
  assert.deepStrictEqual(span(byName(f, 'P2')), [3, 1]);
  assert.deepStrictEqual(span(byName(f, 'Lc')), [4, 1]);
  const data = f.children.find((c) => /^Data/.test(c.name));
  assert.deepStrictEqual(span(data), [5, 14]);
  assert.deepStrictEqual(span(byName(f, 'Le')), [19, 1]);
  // Bitmap rows point at the field's byte.
  for (const r of byName(f, 'CLA').bits) assert.strictEqual(r.offset, 0);
  for (const r of byName(f, 'P2').bits) assert.strictEqual(r.offset, 3);
});

test('findDeepest returns the containment path', () => {
  const f = FO.annotate(D.decodeCommand(h('00A404000E325041592E5359532E444446303100')));
  const p = FO.findDeepest(f, 5);
  assert.strictEqual(p[0], f);
  assert.match(p[p.length - 1].name, /^Data/);
  assert.strictEqual(FO.findDeepest(f, 2).pop().name, 'P1');
  assert.deepStrictEqual(FO.findDeepest(f, 99), []);
});

test('TLV fields cover tag + length + value and expose the value span', () => {
  const hex = '6F1A840E315041592E5359532E4444463031A5088801025F2D02656E';
  const fields = FO.annotateList(D.describeTlv(h(hex)), hex, 0);
  const fci = fields[0];
  assert.deepStrictEqual(span(fci), [0, 28]);
  assert.strictEqual(fci.valueOffset, 2);
  assert.strictEqual(fci.valueLength, 26);
  const df = byTag(fci, '84');
  assert.deepStrictEqual(span(df), [2, 16]);
  assert.strictEqual(df.valueOffset, 4);
  assert.strictEqual(df.valueLength, 14);
  assert.deepStrictEqual(span(byTag(fci, 'A5')), [18, 10]);
  assert.deepStrictEqual(span(byTag(fci, '88')), [20, 3]);
  assert.deepStrictEqual(span(byTag(fci, '5F2D')), [23, 5]);
  assert.strictEqual(byTag(fci, '5F2D').valueOffset, 26);
  const path = FO.findDeepest(fields, 21).map((x) => x.tag);
  assert.deepStrictEqual(path, ['6F', 'A5', '88']);
});

test('TLV root (value-only hex) annotated inside a response', () => {
  const hex = '6F2F840E325041592E5359532E4444463031A51DBF0C1A61184F07A0000000031010500A564953412044454249548701019000';
  const f = FO.annotate(D.decodeResponse(h(hex)));
  assert.deepStrictEqual(span(f), [0, hex.length / 2]);
  const data = byName(f, 'Response data');
  assert.deepStrictEqual(span(data), [0, 49]);
  assert.deepStrictEqual(span(byName(f, 'SW1-SW2')), [49, 2]);
  assert.deepStrictEqual(span(byTag(f, '6F')), [0, 49]);
  assert.deepStrictEqual(span(byTag(f, '84')), [2, 16]);
  assert.deepStrictEqual(span(byTag(f, 'A5')), [18, 31]);
  assert.deepStrictEqual(span(byTag(f, 'BF0C')), [20, 29]);
  assert.deepStrictEqual(span(byTag(f, '4F')), [25, 9]);
  const prio = byTag(f, '87');
  assert.deepStrictEqual(span(prio), [46, 3]);
  for (const r of prio.bits) assert.strictEqual(r.offset, 48); // bits describe the value byte
});

test('trace: each command / response is its own root at offset 0', () => {
  const items = FO.annotate(D.decodeTrace(
    '> 80500000081122334455667788 00\n< 00001234567890ABCDEF 2002 0001 A1B2C3D4E5F6 0102030405060708 9000'));
  assert.strictEqual(items.length, 2);
  const [cmd, rsp] = items;
  assert.deepStrictEqual(span(cmd), [0, 14]);
  assert.deepStrictEqual(span(byName(cmd, 'Data')), [5, 8]);
  assert.deepStrictEqual(span(byName(cmd, 'Le')), [13, 1]);
  // Listed after Le but describes the data bytes: found from the parent's start.
  assert.deepStrictEqual(span(byName(cmd, 'Host challenge')), [5, 8]);
  assert.deepStrictEqual(span(rsp), [0, 30]);
  assert.deepStrictEqual(span(byName(rsp, 'Key Version Number')), [10, 1]);
  assert.deepStrictEqual(span(byName(rsp, 'Bytes 9-10')), [8, 2]);
  assert.deepStrictEqual(span(byName(rsp, 'Card cryptogram')), [20, 8]);
  assert.deepStrictEqual(span(byName(rsp, 'SW1-SW2')), [28, 2]);
});

test('empty TLV value and GET STATUS registry entries', () => {
  const [cmd, rsp] = FO.annotate(D.decodeTrace('> 80F24002024F0000\n< E3124F07A0000000620001 9F700107C5030000 00 9000'));
  assert.deepStrictEqual(span(byTag(cmd, '4F')), [5, 2]);
  assert.deepStrictEqual(span(byTag(rsp, 'E3')), [0, 20]);
  assert.deepStrictEqual(span(byTag(rsp, '9F70')), [11, 4]);
  const c5 = byTag(rsp, 'C5');
  assert.deepStrictEqual(span(c5), [15, 5]);
  assert.strictEqual(c5.bits[0].offset, 17);
});

test('ISO 14443 block and ATR nested structures', () => {
  const blk = FO.annotate(D.decodeAs('iso14443:block', h('0200A4040007A000000003101000563F')));
  assert.deepStrictEqual(span(byName(blk, 'PCB')), [0, 1]);
  assert.deepStrictEqual(span(byName(blk, 'P1')), [3, 1]);
  assert.deepStrictEqual(span(byName(blk, 'CRC_A')), [14, 2]);
  const atr = FO.annotate(D.decodeAs('atr', h('3B8F8001804F0CA000000306030001000000006A')));
  assert.deepStrictEqual(span(byName(atr, 'TCK')), [19, 1]);
  assert.deepStrictEqual(span(byTag(atr, '4F')), [5, 14]);
  assert.deepStrictEqual(span(byName(atr, 'RID')), [7, 5]);
});

test('keeps existing positions, skips derived values, spans hex-less containers', () => {
  const f = {
    name: 'root', hex: 'AABBCCDD',
    children: [
      { name: 'pre', hex: 'CC', offset: 100, length: 1 },
      { name: 'group', children: [{ name: 'a', hex: 'BB' }, { name: 'b', hex: 'CC' }] },
      { name: 'derived', hex: '1234' },
      { name: 'empty', hex: '' },
      { name: 'text only', value: 'x' },
    ],
  };
  FO.annotate(f, 10);
  assert.deepStrictEqual(span(f), [10, 4]);
  assert.deepStrictEqual(span(f.children[0]), [100, 1]);
  assert.deepStrictEqual(span(f.children[1].children[0]), [11, 1]);
  assert.deepStrictEqual(span(f.children[1].children[1]), [12, 1]);
  assert.deepStrictEqual(span(f.children[1]), [11, 2]);
  assert.strictEqual(f.children[2].offset, undefined);
  assert.strictEqual(f.children[3].offset, undefined);
  assert.strictEqual(f.children[4].offset, undefined);
  // Odd-aligned matches are ignored ("BC" appears at hex index 3).
  const g = FO.annotate({ name: 'r', hex: 'ABCD', children: [{ name: 'x', hex: 'BC' }] });
  assert.strictEqual(g.children[0].offset, undefined);
});

test('element decode: bitmap rows of a TVR', () => {
  const f = FO.annotate(D.describeElement('95', h('0000048000')));
  assert.deepStrictEqual(span(f), [0, 5]);
  assert.ok(f.bits.every((r) => r.offset === r.byte - 1));
});

test('walk visits in pre-order with paths', () => {
  const f = { name: 'a', children: [{ name: 'b', children: [{ name: 'c' }] }, { name: 'd' }] };
  const seen = [];
  FO.walk(f, (x, p) => { seen.push(p.map((y) => y.name).join('/')); });
  assert.deepStrictEqual(seen, ['a', 'a/b', 'a/b/c', 'a/d']);
});
