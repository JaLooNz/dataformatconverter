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

test('detectCandidates: shape, ordering and the text fallback', () => {
  const c = C.detectCandidates('cafe');
  assert.ok(Array.isArray(c) && c.length >= 2);
  for (const x of c) {
    assert.ok(['json', 'binary', 'hex', 'base64', 'text'].includes(x.format));
    assert.ok(x.confidence >= 0 && x.confidence <= 1);
    assert.strictEqual(typeof x.reason, 'string');
  }
  for (let i = 1; i < c.length; i++) assert.ok(c[i - 1].confidence >= c[i].confidence);
  assert.ok(C.detectCandidates('}{!').some((x) => x.format === 'text'));
  assert.deepStrictEqual(C.detectCandidates('').map((x) => x.format), ['text']);
  assert.strictEqual(C.detectFormat('   '), 'text');
});

test('detectCandidates: ambiguous short input is reported as ambiguous', () => {
  const fmts = (s) => C.detectCandidates(s).map((x) => x.format);
  const ambiguous = (s) => {
    const c = C.detectCandidates(s);
    return c[0].confidence < 0.6 || (c.length > 1 && c[0].confidence - c[1].confidence < 0.2);
  };
  for (const s of ['cafe', 'face', 'beef', '1234', 'ABCD', 'true', 'Test', '123']) {
    assert.ok(ambiguous(s), s + ' should be ambiguous');
    assert.ok(fmts(s).includes('text'), s + ' should offer text');
  }
  // Letter-only a-f words: text first, hex still offered.
  for (const s of ['cafe', 'face', 'beef', 'ABCD']) {
    assert.strictEqual(C.detectFormat(s), 'text', s);
    assert.ok(fmts(s).includes('hex'), s);
  }
  assert.ok(fmts('1234').includes('hex') && fmts('1234').includes('base64') && fmts('1234').includes('json'));
  assert.ok(fmts('ABCD').includes('base64'));
  // Never junk Base64 for words, numbers or odd hex.
  for (const s of ['true', 'Test', '123', '0x0']) assert.notStrictEqual(C.detectFormat(s), 'base64', s);
  assert.ok(!fmts('123').includes('base64') && !fmts('0x0').includes('base64'));
  assert.ok(!fmts('0x0').includes('hex'), 'odd digit count is not hex');
  assert.strictEqual(C.detectFormat('0x0'), 'text');
  // JSON scalars count, but below objects/arrays.
  const jsonConf = (s) => C.detectCandidates(s).find((x) => x.format === 'json').confidence;
  assert.ok(jsonConf('true') < jsonConf('{"a":1}') && jsonConf('123') < jsonConf('[1]') && jsonConf('"x"') < jsonConf('[1]'));
  assert.ok(!fmts('Test').includes('json'));
});

test('detectCandidates: realistic inputs are confident', () => {
  const top = (s) => C.detectCandidates(s)[0];
  const confident = (s, fmt) => {
    const c = C.detectCandidates(s);
    assert.strictEqual(c[0].format, fmt, s);
    assert.ok(c[0].confidence >= (fmt === 'text' ? 0.6 : 0.8), s + ' confidence ' + c[0].confidence);
    if (c[1]) assert.ok(c[0].confidence - c[1].confidence >= 0.2, s + ' should not be ambiguous');
  };
  confident('00 A4 04 00 07 A0 00 00 00 03 10 10 00', 'hex');
  confident('6F1A840E315041592E5359532E4444463031A5088801025F2D02656E', 'hex');
  confident('0xCA 0xFE', 'hex');
  confident('de:ad:be:ef', 'hex');
  confident('iVBORw0KGgo=', 'base64');
  confident('SGVsbG8gV29ybGQ=', 'base64');
  confident('{ "name": "card", "aid": [160, 0, 0, 0, 3] }', 'json');
  confident('01001000 01101001 00100001', 'binary');
  confident('The quick brown fox jumps over the lazy dog.', 'text');
  assert.strictEqual(top('naïve café').format, 'text');
  assert.strictEqual(C.detectFormat('be a bad face'), 'text');
  assert.strictEqual(C.detectFormat('my_variable_1'), 'text');
  assert.strictEqual(C.detectFormat('read-only-file'), 'text');
  assert.ok(!C.detectCandidates('ab+_cd==').some((x) => x.format === 'base64'), 'mixed alphabets');
  assert.ok(!C.detectCandidates('ab=c').some((x) => x.format === 'base64'), 'data after padding');
});

test('detectCandidates is linear on large and adversarial input', () => {
  const inputs = [
    '0123456789abcdef'.repeat(131072),
    ' '.repeat(2e6) + 'x',
    'A'.repeat(1e6) + '='.repeat(1e6) + '!',
    '0x'.repeat(1e6),
    '01010101 '.repeat(230000),
  ];
  for (const s of inputs) {
    const t = Date.now();
    C.detectCandidates(s);
    assert.ok(Date.now() - t < 1000, 'took ' + (Date.now() - t) + ' ms');
  }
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

// ---------- TLV padding, parse errors, tag validation ----------

test('TLV: private tag FF01 is kept by default (FF is not padding)', () => {
  const nodes = C.decodeTlv(C.hexToBytes('FF01 02 0101'));
  assert.strictEqual(nodes.length, 1);
  assert.strictEqual(nodes[0].tag, 'FF01');
  assert.strictEqual(nodes[0].tagClass, 'private');
  assert.strictEqual(nodes[0].value, '0101');
  // Primitive private tag DF01 with explicit skipPadding: true
  const p = C.decodeTlv(C.hexToBytes('DF0101AA'), { skipPadding: true });
  assert.strictEqual(p[0].tag, 'DF01');
});

test('TLV: 00 padding before, between and after objects is skipped', () => {
  const nodes = C.decodeTlv(C.hexToBytes('00 00 5A0112 00 00 9F02020001 0000'));
  assert.deepStrictEqual(nodes.map((n) => n.tag), ['5A', '9F02']);
  assert.strictEqual(nodes[1].value, '0001');
  assert.strictEqual(nodes[1].offset, 7);
  // 00 padding inside a constructed value
  const c = C.decodeTlv(C.hexToBytes('70 05 00 5A0112 00'));
  assert.deepStrictEqual(c[0].children.map((n) => n.tag), ['5A']);
  // With skipPadding false / 'none', 00 is a tag
  assert.strictEqual(C.decodeTlv(C.hexToBytes('0000'), { skipPadding: false })[0].tag, '00');
  assert.strictEqual(C.decodeTlv(C.hexToBytes('0000'), { skipPadding: 'none' })[0].tag, '00');
  assert.throws(() => C.decodeTlv(C.hexToBytes('00'), { skipPadding: 'bogus' }), /skipPadding/);
});

test("TLV: FF fill is skipped only in 'FF'/'both' mode, real FF tags still decode", () => {
  const hex = '5A0112 FFFFFFFF';
  // Default: FF is read as a tag, and FFFFFFFF cannot be a complete tag
  assert.throws(() => C.decodeTlv(C.hexToBytes(hex)));
  for (const mode of ['both', 'FF', 'ff']) {
    const nodes = C.decodeTlv(C.hexToBytes(hex), { skipPadding: mode });
    assert.deepStrictEqual(nodes.map((n) => n.tag), ['5A'], mode);
  }
  // FF filler between objects in 'both' mode, mixed with 00 padding
  const mixed = C.decodeTlv(C.hexToBytes('FF FF 00 5A0112 FF 00 50 01 41 FFFF'), { skipPadding: 'both' });
  assert.deepStrictEqual(mixed.map((n) => n.tag), ['5A', '50']);
  // A valid FF-led TLV is still decoded as a tag in 'both' mode
  const real = C.decodeTlv(C.hexToBytes('FF01 02 0101 5A0112'), { skipPadding: 'both' });
  assert.deepStrictEqual(real.map((n) => n.tag), ['FF01', '5A']);
  // Indefinite length parsing is unaffected
  const indef = C.decodeTlv(C.hexToBytes('3080 020101 020102 0000'), { skipPadding: 'both' });
  assert.strictEqual(indef[0].indefinite, true);
  assert.strictEqual(indef[0].children.length, 2);
});

test('TLV: constructed tag with non-TLV value reports parseError instead of throwing', () => {
  let nodes;
  assert.doesNotThrow(() => { nodes = C.decodeTlv(C.hexToBytes('A0020102')); });
  assert.strictEqual(nodes.length, 1);
  assert.strictEqual(nodes[0].tag, 'A0');
  assert.strictEqual(nodes[0].constructed, true);
  assert.strictEqual(nodes[0].value, '0102');
  assert.strictEqual(nodes[0].children, undefined);
  assert.strictEqual(typeof nodes[0].parseError, 'string');
  assert.match(nodes[0].parseError, /A0/);
  // Siblings after the bad node still decode; nested bad node keeps the parent tree
  const tree = C.decodeTlv(C.hexToBytes('6F06 A0020102 5000 5A0112'));
  assert.strictEqual(tree[0].children[0].parseError !== undefined, true);
  assert.strictEqual(tree[0].children[1].tag, '50');
  assert.strictEqual(tree[1].tag, '5A');
  // Round trips through tlvToEncodable (raw value on constructed tag is allowed)
  assert.strictEqual(C.bytesToHex(C.encodeTlv(C.tlvToEncodable(tree))), '6F06A00201025000' + '5A0112');
  // strict mode throws
  assert.throws(() => C.decodeTlv(C.hexToBytes('A0020102'), { strict: true }));
});

test('TLV encode: validates tag structure and children', () => {
  assert.throws(() => C.encodeTlv({ tag: '9F' }), /11111/);
  assert.throws(() => C.encodeTlv({ tag: '9F0101' }), /b8=0/);
  assert.throws(() => C.encodeTlv({ tag: '9F81' }), /last byte \(81\) has b8=1/);
  assert.throws(() => C.encodeTlv({ tag: '8401', value: '00' }), /single-byte tag/);
  assert.throws(() => C.encodeTlv({ tag: '84', children: [{ tag: '50', value: '41' }] }), /84 is primitive/);
  assert.throws(() => C.encodeTlv({ tag: '6F', children: 'x' }), /must be an array/);
  assert.throws(() => C.encodeTlv({ tag: '50', value: 'XYZ' }), /Tag 50 value/);
  // Valid multi-byte tags and a constructed tag with a raw hex value
  assert.strictEqual(C.bytesToHex(C.encodeTlv({ tag: '9F8102', value: 'AA' })), '9F810201AA');
  assert.strictEqual(C.bytesToHex(C.encodeTlv({ tag: 'BF0C', children: [{ tag: '5F2D', value: '656E' }] })), 'BF0C055F2D02656E');
  assert.strictEqual(C.bytesToHex(C.encodeTlv({ tag: 'A5', value: '0102' })), 'A5020102');
});

// ---------- JSON: lossless format/minify ----------

test('JSON format/minify preserve big numbers, 1.0 and escapes exactly', () => {
  const src = '{"big":12345678901234567890,"f":1.0,"e":1E+400,"neg":-0.000,"s":"\\u00e9\\/\\n\\"x\\"","u":"é"}';
  const min = C.minifyJson(src);
  assert.strictEqual(min, src);
  const fmt = C.formatJson(src);
  assert.match(fmt, /"big": 12345678901234567890/);
  assert.match(fmt, /"f": 1\.0/);
  assert.match(fmt, /"e": 1E\+400/);
  assert.ok(fmt.includes('"s": "\\u00e9\\/\\n\\"x\\""'));
  assert.strictEqual(C.minifyJson(fmt), src);
  // Duplicate keys are not dropped
  assert.strictEqual(C.minifyJson('{ "a": 1, "a": 2 }'), '{"a":1,"a":2}');
});

test('JSON format: indent options and empty containers', () => {
  assert.strictEqual(C.formatJson('{"a":[],"b":{},"c":[1,{"d":null}]}'),
    '{\n  "a": [],\n  "b": {},\n  "c": [\n    1,\n    {\n      "d": null\n    }\n  ]\n}');
  assert.strictEqual(C.formatJson('[1,2]', 4), '[\n    1,\n    2\n]');
  assert.strictEqual(C.formatJson('[1,2]', '\t'), '[\n\t1,\n\t2\n]');
  assert.strictEqual(C.formatJson('{ }'), '{}');
  assert.strictEqual(C.formatJson(' [ ] '), '[]');
  assert.strictEqual(C.formatJson('[1,2]', 0), '[1,2]');
  assert.strictEqual(C.formatJson('"x"'), '"x"');
  assert.strictEqual(C.minifyJson(' true '), 'true');
  // Matches JSON.stringify output for ordinary data
  const plain = '{"name":"x","list":[1,2,{"k":[true,false,null]}],"o":{"p":"q"}}';
  assert.strictEqual(C.formatJson(plain), JSON.stringify(JSON.parse(plain), null, 2));
  assert.strictEqual(C.formatJson(plain, '\t'), JSON.stringify(JSON.parse(plain), null, '\t'));
});

test('JSON: invalid input throws with line and column', () => {
  const cases = [
    ['{"a":1,}', 1, 8, /Trailing comma/],
    ['[1,2,]', 1, 6, /Trailing comma/],
    ['{\n  "a": 1 // c\n}', 2, 10, /Comments/],
    ["{'a':1}", 1, 2, /Single-quoted/],
    ['[01]', 1, 2, /Leading zeros/],
    ['["a\tb"]', 1, 4, /control/],
    ['{"a":1} x', 1, 9, /after the end/],
    ['[1 2]', 1, 4, /Expected ","/],
    ['{"a" 1}', 1, 6, /Expected ":"/],
    ['[1.]', 1, 4, /decimal point/],
    ['[-]', 1, 3, /digit/],
    ['["\\x"]', 1, 3, /escape/],
    ['["abc', 1, 2, /Unterminated/],
    ['[NaN]', 1, 2, /Expected a value, found character "N"/],
    ['{"a":tru}', 1, 6, /Expected a value/], ['NaN', 1, 1, /Unexpected/],
    ['', 1, 1, /Empty/],
    ['\n\n  [', 3, 4, /end of input/],
    ['{a:1}', 1, 2, /property name/],
  ];
  for (const [src, line, column, re] of cases) {
    let err;
    try { C.formatJson(src); } catch (e) { err = e; }
    assert.ok(err, 'expected error for ' + JSON.stringify(src));
    assert.match(err.message, re, src);
    assert.strictEqual(err.line, line, src + ' line');
    assert.strictEqual(err.column, column, src + ' column');
    assert.match(err.message, new RegExp('line ' + line + ', column ' + column));
    assert.throws(() => C.minifyJson(src));
    const a = C.analyzeJson(src);
    assert.strictEqual(a.valid, false);
    assert.deepStrictEqual({ line: a.error.line, column: a.error.column }, { line, column });
  }
});

test('JSON: deep nesting does not overflow the stack', () => {
  const depth = 20000;
  const arr = '['.repeat(depth) + ']'.repeat(depth);
  assert.strictEqual(C.minifyJson(arr), arr);
  assert.strictEqual(C.analyzeJson(arr).valid, true);
  const obj = '{"a":'.repeat(depth) + '1' + '}'.repeat(depth);
  assert.strictEqual(C.minifyJson(obj), obj);
  const fmt = C.formatJson('['.repeat(1000) + '1' + ']'.repeat(1000), 1);
  assert.strictEqual(C.minifyJson(fmt), '['.repeat(1000) + '1' + ']'.repeat(1000));
  assert.throws(() => C.minifyJson('['.repeat(depth) + ']'.repeat(depth - 1)), /end of input/);
});

test('analyzeJson reports duplicate keys with paths and big numbers', () => {
  const src = '{\n  "a": {"b": 1, "b": 2},\n  "a": [ {"x y": 0, "x y": 1} ],\n' +
    '  "n": [9007199254740991, 9007199254740993, -12345678901234567890, 0.1, 1.0, 3.14159265358979323846, 1e400, 1.5e-7]\n}';
  const r = C.analyzeJson(src);
  assert.strictEqual(r.valid, true);
  assert.strictEqual(r.error, undefined);
  assert.deepStrictEqual(r.duplicateKeys, [
    { path: '$.a.b', key: 'b', line: 2, column: 17 },
    { path: '$.a', key: 'a', line: 3, column: 3 },
    { path: '$.a[0]["x y"]', key: 'x y', line: 3, column: 21 },
  ]);
  assert.deepStrictEqual(r.bigNumbers, [
    { path: '$.n[1]', text: '9007199254740993' },
    { path: '$.n[2]', text: '-12345678901234567890' },
    { path: '$.n[5]', text: '3.14159265358979323846' },
    { path: '$.n[6]', text: '1e400' },
  ]);
  // Escaped key equal to a plain key is a duplicate
  assert.strictEqual(C.analyzeJson('{"a":1,"\\u0061":2}').duplicateKeys[0].key, 'a');
  assert.deepStrictEqual(C.analyzeJson('[1]'), { valid: true, duplicateKeys: [], bigNumbers: [] });
  const bad = C.analyzeJson('{"a":1,"a":2,}');
  assert.strictEqual(bad.valid, false);
  assert.strictEqual(typeof bad.error.message, 'string');
  assert.strictEqual(bad.duplicateKeys.length, 1);
});

test('toBytes json returns the exact input text bytes after validating', () => {
  const src = '{\n  "id": 12345678901234567890,\n  "v": 1.0, "s": "\\u00e9"\n}\n';
  const b = C.toBytes(src, 'json');
  assert.strictEqual(C.bytesToText(b), src);
  assert.deepStrictEqual(Buffer.from(b), Buffer.from(src, 'utf8'));
  assert.strictEqual(C.bytesToText(C.toBytes('{"a":1}')), '{"a":1}');
  assert.throws(() => C.toBytes('{"a":1,}', 'json'), /Trailing comma/);
});

test('crafted inputs run in linear time (no regex backtracking)', () => {
  let t0 = Date.now();
  assert.throws(() => C.base64ToBytes('A' + '='.repeat(2000000) + '!'));
  assert.ok(Date.now() - t0 < 500, 'base64 padding took ' + (Date.now() - t0) + ' ms');
  t0 = Date.now();
  C.analyzeJson('[1.' + '0'.repeat(1000000) + '1]');
  assert.ok(Date.now() - t0 < 1000, 'JSON number took ' + (Date.now() - t0) + ' ms');
  assert.strictEqual(C.trimTrailing('ab===', '='), 'ab');
  assert.strictEqual(C.bytesToBase64(Uint8Array.from([1]), true), 'AQ');
});
