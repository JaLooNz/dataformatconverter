'use strict';
const test = require('node:test');
const assert = require('node:assert');
const C = require('../public/lib/codec.js');

test('hex round trip with separators', () => {
  const b = C.hexToBytes('0x48 65:6C-6C,6F');
  assert.strictEqual(C.bytesToText(b), 'Hello');
  assert.strictEqual(C.bytesToHex(b, ' '), '48 65 6C 6C 6F');
  assert.throws(() => C.hexToBytes('ABC'));
  assert.throws(() => C.hexToBytes('ZZ'));
});

test('binary round trip', () => {
  const b = C.binaryToBytes('01001000 01101001');
  assert.strictEqual(C.bytesToText(b), 'Hi');
  assert.strictEqual(C.bytesToBinary(b), '01001000 01101001');
  assert.throws(() => C.binaryToBytes('0101'));
});

test('base64 matches Node Buffer for many lengths', () => {
  for (let n = 0; n < 40; n++) {
    const buf = Buffer.from(Array.from({ length: n }, (_, i) => (i * 37 + n) & 0xff));
    const enc = C.bytesToBase64(buf);
    assert.strictEqual(enc, buf.toString('base64'));
    assert.deepStrictEqual(Buffer.from(C.base64ToBytes(enc)), buf);
    assert.strictEqual(C.bytesToBase64(buf, true), buf.toString('base64url'));
    assert.deepStrictEqual(Buffer.from(C.base64ToBytes(buf.toString('base64url'))), buf);
  }
});

test('json format and minify', () => {
  assert.strictEqual(C.minifyJson('{ "a" : [1, 2] }'), '{"a":[1,2]}');
  assert.strictEqual(C.formatJson('{"a":1}'), '{\n  "a": 1\n}');
  assert.throws(() => C.minifyJson('{bad'));
});

test('format detection', () => {
  assert.strictEqual(C.detectFormat('{"a":1}'), 'json');
  assert.strictEqual(C.detectFormat('01001000 01101001'), 'binary');
  assert.strictEqual(C.detectFormat('DE AD BE EF'), 'hex');
  assert.strictEqual(C.detectFormat('SGVsbG8='), 'base64');
  assert.strictEqual(C.detectFormat('hello world!'), 'text');
});

test('BER-TLV decode of an EMV FCI template', () => {
  const hex = '6F1A840E315041592E5359532E4444463031A5088801025F2D02656E';
  const nodes = C.decodeTlv(C.hexToBytes(hex));
  assert.strictEqual(nodes.length, 1);
  const fci = nodes[0];
  assert.strictEqual(fci.tag, '6F');
  assert.strictEqual(fci.constructed, true);
  assert.strictEqual(fci.children[0].tag, '84');
  assert.strictEqual(C.bytesToText(C.hexToBytes(fci.children[0].value)), '1PAY.SYS.DDF01');
  const a5 = fci.children[1];
  assert.strictEqual(a5.tag, 'A5');
  assert.strictEqual(a5.children[1].tag, '5F2D'); // multi-byte tag
  assert.strictEqual(a5.children[1].value, '656E');
  // Round trip
  assert.strictEqual(C.bytesToHex(C.encodeTlv(C.tlvToEncodable(nodes))), hex);
});

test('BER-TLV long lengths and indefinite length', () => {
  const value = 'AB'.repeat(300);
  const enc = C.encodeTlv([{ tag: '04', value }]);
  assert.strictEqual(C.bytesToHex(enc.subarray(0, 4)), '0482012C');
  assert.strictEqual(C.decodeTlv(enc)[0].length, 300);
  const indef = C.decodeTlv(C.hexToBytes('3080020101020102 0000'));
  assert.strictEqual(indef[0].indefinite, true);
  assert.strictEqual(indef[0].children.length, 2);
});

test('BER-TLV encode with text nodes and errors', () => {
  const enc = C.encodeTlv({ tag: '50', text: 'VISA' });
  assert.strictEqual(C.bytesToHex(enc), '500456495341');
  assert.throws(() => C.decodeTlv(C.hexToBytes('5005AABB')), /declares length 5/);
  assert.throws(() => C.encodeTlv([{ value: '00' }]), /tag/);
});
