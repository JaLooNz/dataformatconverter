'use strict';
// Text encodings and line endings (public/lib/textenc.js).
const test = require('node:test');
const assert = require('node:assert');
const T = require('../public/lib/textenc.js');

const hex = (u8) => Buffer.from(u8).toString('hex').toUpperCase();
const bytes = (h) => new Uint8Array(Buffer.from(h.replace(/\s/g, ''), 'hex'));

const SAMPLE = 'Hello, World! 0123456789 {[(<>)]} @#$%&*';
const UNICODE_SAMPLE = 'Grüße € naïve — 日本語 😀 𝄞 \u0000\t\r\n end';

test('every encoding is listed with a label', () => {
  const ids = T.ENCODINGS.map((e) => e.id);
  assert.deepStrictEqual(ids, ['utf-8', 'utf-16le', 'utf-16be', 'utf-32le', 'utf-32be', 'us-ascii', 'iso-8859-1',
    'iso-8859-15', 'windows-1252', 'ibm437', 'ibm037', 'ibm1047']);
  for (const e of T.ENCODINGS) assert.ok(e.label);
  assert.throws(() => T.info('koi8-r'), /Unknown encoding/);
});

test('round trips: ASCII text in every encoding', () => {
  for (const { id } of T.ENCODINGS) {
    const enc = T.encode(SAMPLE, id, { unrepresentable: 'error' });
    const dec = T.decode(enc.bytes, id);
    assert.strictEqual(dec.text, SAMPLE, id);
    assert.strictEqual(dec.errorCount, 0, id);
  }
});

test('round trips: full Unicode text in the UTF encodings, with and without BOM', () => {
  for (const id of ['utf-8', 'utf-16le', 'utf-16be', 'utf-32le', 'utf-32be']) {
    for (const bom of [false, true]) {
      const enc = T.encode(UNICODE_SAMPLE, id, { bom });
      assert.strictEqual(T.bomOf(enc.bytes) === id, bom, id + ' bom ' + bom);
      const dec = T.decode(enc.bytes, id);
      assert.strictEqual(dec.text, UNICODE_SAMPLE, id);
      assert.strictEqual(dec.bom, bom);
      assert.strictEqual(dec.errorCount, 0);
    }
  }
  // UTF-8 matches Node's encoder
  assert.strictEqual(hex(T.encode(UNICODE_SAMPLE, 'utf-8').bytes), hex(Buffer.from(UNICODE_SAMPLE, 'utf8')));
  assert.strictEqual(hex(T.encode(UNICODE_SAMPLE, 'utf-16le').bytes), hex(Buffer.from(UNICODE_SAMPLE, 'utf16le')));
});

test('round trips: every byte of every single-byte encoding', () => {
  for (const id of ['iso-8859-1', 'iso-8859-15', 'windows-1252', 'ibm437', 'ibm037', 'ibm1047']) {
    const all = new Uint8Array(256).map((_, i) => i);
    const dec = T.decode(all, id);
    assert.strictEqual(dec.errorCount, 0, id);
    assert.strictEqual([...dec.text].length, 256, id);
    const enc = T.encode(dec.text, id, { unrepresentable: 'error' });
    assert.strictEqual(hex(enc.bytes), hex(all), id);
  }
  // US-ASCII: 0x00-0x7F round trip, 0x80+ is invalid
  const ascii = new Uint8Array(128).map((_, i) => i);
  assert.strictEqual(hex(T.encode(T.decode(ascii, 'us-ascii').text, 'us-ascii').bytes), hex(ascii));
  const bad = T.decode(bytes('41 80 FF 42'), 'us-ascii');
  assert.strictEqual(bad.text, 'A\uFFFD\uFFFDB');
  assert.deepStrictEqual(bad.errors.map((e) => e.offset), [1, 2]);
});

test('known single-byte values: EBCDIC, Windows-1252, Latin-9, CP437', () => {
  for (const id of ['ibm037', 'ibm1047']) {
    assert.strictEqual(hex(T.encode('A', id).bytes), 'C1', id);
    assert.strictEqual(hex(T.encode('a0 ', id).bytes), '81F040', id);
    assert.strictEqual(hex(T.encode('Z9', id).bytes), 'E9F9', id);
    assert.strictEqual(T.decode(bytes('C8 85 93 93 96'), id).text, 'Hello', id);
    assert.strictEqual(T.decode(bytes('25'), id).text, '\n', id);
    assert.strictEqual(T.decode(bytes('15'), id).text, '\u0085', id);
  }
  assert.strictEqual(hex(T.encode('[', 'ibm037').bytes), 'BA');
  assert.strictEqual(hex(T.encode('[', 'ibm1047').bytes), 'AD');
  assert.strictEqual(hex(T.encode(']^¬', 'ibm037').bytes), 'BBB05F');
  assert.strictEqual(hex(T.encode(']^¬', 'ibm1047').bytes), 'BD5FB0');
  assert.strictEqual(T.decode(bytes('80'), 'windows-1252').text, '€');
  assert.strictEqual(T.decode(bytes('80'), 'iso-8859-1').text, '\u0080');
  assert.strictEqual(T.decode(bytes('A4'), 'iso-8859-15').text, '€');
  assert.strictEqual(T.decode(bytes('A4'), 'iso-8859-1').text, '¤');
  assert.strictEqual(hex(T.encode('€“”', 'windows-1252').bytes), '809394');
  assert.strictEqual(T.decode(bytes('C9 CD BB B0 E1'), 'ibm437').text, '╔═╗░ß');
});

test('BOM detection and auto-detect', () => {
  const cases = [
    ['EF BB BF 41', 'utf-8'], ['FF FE 41 00', 'utf-16le'], ['FE FF 00 41', 'utf-16be'],
    ['FF FE 00 00 41 00 00 00', 'utf-32le'], ['00 00 FE FF 00 00 00 41', 'utf-32be'],
  ];
  for (const [h, id] of cases) {
    const d = T.detect(bytes(h));
    assert.strictEqual(d.encoding, id, h);
    assert.strictEqual(d.bom, true);
    assert.match(d.reason, /byte order mark/);
    const r = T.decode(bytes(h), id);
    assert.strictEqual(r.text, 'A');
    assert.strictEqual(r.bom, true);
    assert.strictEqual(T.decode(bytes(h), id, { stripBom: false }).text, '\uFEFFA');
  }
  assert.strictEqual(T.detect(Buffer.from('plain ascii')).encoding, 'utf-8');
  assert.match(T.detect(Buffer.from('plain ascii')).reason, /only ASCII/);
  assert.match(T.detect(Buffer.from('Grüße')).reason, /valid UTF-8 with 2 non-ASCII characters/);
  assert.strictEqual(T.detect(Buffer.from('Hello world', 'utf16le')).encoding, 'utf-16le');
  assert.strictEqual(T.detect(Buffer.from('Hello world', 'utf16le').swap16()).encoding, 'utf-16be');
  assert.strictEqual(T.detect(T.encode('Hi there', 'utf-32le').bytes).encoding, 'utf-32le');
  assert.strictEqual(T.detect(T.encode('Hi there', 'utf-32be').bytes).encoding, 'utf-32be');
  const cp = T.detect(bytes('47 72 FC DF 65 80'));
  assert.strictEqual(cp.encoding, 'windows-1252');
  assert.match(cp.reason, /offset 0x2/);
});

test('invalid UTF-8 is reported with byte offsets and decoded as U+FFFD', () => {
  const r = T.decode(bytes('41 C3 28 42 80 E2 82 43 F0 9F 98'), 'utf-8');
  assert.strictEqual(r.text, 'A\uFFFD(B\uFFFD\uFFFDC\uFFFD');
  assert.deepStrictEqual(r.errors.map((e) => [e.offset, e.length]), [[1, 1], [4, 1], [5, 2], [8, 3]]);
  assert.match(r.errors[3].message, /truncated/);
  // overlong, surrogate and above U+10FFFF forms are rejected
  for (const h of ['C0 AF', 'E0 80 AF', 'ED A0 80', 'F4 90 80 80', 'F5 80 80 80', 'FF']) {
    const x = T.decode(bytes(h), 'utf-8');
    assert.ok(x.errorCount > 0, h);
    assert.ok(/^\uFFFD+$/.test(x.text.replace(/[\x00-\x7f]/g, '')), h);
  }
  // our decoder matches the WHATWG / Node replacement behaviour
  const mixed = bytes('61 F1 80 80 E1 80 C2 62 80 63 80 BF 64 EF BB BF');
  assert.strictEqual(T.decode(mixed, 'utf-8', { stripBom: false }).text, Buffer.from(mixed).toString('utf8'));
});

test('surrogate pairs in UTF-16 / UTF-32; lone surrogates are rejected or reported', () => {
  const s = '😀'; // U+1F600
  assert.strictEqual(hex(T.encode(s, 'utf-16le').bytes), '3DD800DE');
  assert.strictEqual(hex(T.encode(s, 'utf-16be').bytes), 'D83DDE00');
  assert.strictEqual(hex(T.encode(s, 'utf-32le').bytes), '00F60100');
  assert.strictEqual(hex(T.encode(s, 'utf-32be').bytes), '0001F600');
  assert.strictEqual(hex(T.encode(s, 'utf-8').bytes), 'F09F9880');
  assert.strictEqual(T.decode(bytes('D8 3D DE 00'), 'utf-16be').text, s);
  assert.strictEqual(T.decode(bytes('00 01 F6 00'), 'utf-32be').text, s);
  for (const id of ['utf-8', 'utf-16le', 'utf-16be', 'utf-32le', 'utf-32be']) {
    assert.throws(() => T.encode('a\uD800b', id), (e) => e.name === 'EncodeError' && /lone surrogate/.test(e.message) && /U\+D800 at line 1, column 2/.test(e.message) && e.count === 1);
    assert.throws(() => T.encode('\uDC00', id), /lone surrogate/);
  }
  const lone = T.decode(bytes('3D D8 41 00 00 DC'), 'utf-16le');
  assert.strictEqual(lone.text, '\uFFFDA\uFFFD');
  assert.deepStrictEqual(lone.errors.map((e) => e.offset), [0, 4]);
  const odd = T.decode(bytes('41 00 42'), 'utf-16le');
  assert.strictEqual(odd.text, 'A\uFFFD');
  assert.deepStrictEqual(odd.errors.map((e) => e.offset), [2]);
  const u32 = T.decode(bytes('00 00 D8 00 00 11 00 00 00 00 00 41 00'), 'utf-32be');
  assert.strictEqual(u32.text, '\uFFFD\uFFFDA\uFFFD');
  assert.deepStrictEqual(u32.errors.map((e) => e.offset), [0, 4, 12]);
});

test('unrepresentable characters: replaced with ? or an error listing positions', () => {
  const r = T.encode('a€b\nc😀', 'iso-8859-1');
  assert.strictEqual(hex(r.bytes), '613F620A633F');
  assert.strictEqual(r.unrepresentableCount, 2);
  assert.deepStrictEqual(r.unrepresentable.map((p) => [p.index, p.line, p.column, p.char, p.codePoint]),
    [[1, 1, 2, '€', 0x20ac], [5, 2, 2, '😀', 0x1f600]]);
  assert.strictEqual(hex(T.encode('€', 'ibm037').bytes), '6F'); // EBCDIC '?'
  assert.strictEqual(hex(T.encode('é', 'us-ascii').bytes), '3F');
  assert.strictEqual(T.encode('€', 'iso-8859-15').unrepresentableCount, 0);
  assert.throws(() => T.encode('ok € and ✓', 'windows-1252', { unrepresentable: 'error' }), (e) =>
    e.name === 'EncodeError' && e.count === 1 && /"✓" U\+2713 at line 1, column 10/.test(e.message));
  assert.throws(() => T.encode('ab\ncd€', 'us-ascii', { unrepresentable: 'error' }), /line 2, column 3/);
  // single-byte encoders replace a lone surrogate like any unrepresentable character
  assert.strictEqual(hex(T.encode('\uD800', 'windows-1252').bytes), '3F');
});

test('line endings: counting', () => {
  assert.deepStrictEqual(T.lineEndings('a\r\nb\r\nc'), { crlf: 2, lf: 0, cr: 0, nel: 0, kind: 'CRLF', finalNewline: false, lines: 3 });
  assert.deepStrictEqual(T.lineEndings('a\nb\n'), { crlf: 0, lf: 2, cr: 0, nel: 0, kind: 'LF', finalNewline: true, lines: 2 });
  assert.deepStrictEqual(T.lineEndings('a\rb\r'), { crlf: 0, lf: 0, cr: 2, nel: 0, kind: 'CR', finalNewline: true, lines: 2 });
  const m = T.lineEndings('a\r\nb\nc\rd\n\re');
  assert.deepStrictEqual([m.crlf, m.lf, m.cr, m.kind, m.finalNewline, m.lines], [1, 2, 2, 'mixed', false, 6]);
  assert.deepStrictEqual(T.lineEndings('single'), { crlf: 0, lf: 0, cr: 0, nel: 0, kind: 'none', finalNewline: false, lines: 1 });
  assert.strictEqual(T.lineEndings('').lines, 0);
  assert.strictEqual(T.lineEndings('a\u0085b').kind, 'none');
  assert.strictEqual(T.lineEndings('a\u0085b\u0085', { nel: true }).kind, 'NEL');
  assert.strictEqual(T.lineEndings('a\u0085b\u0085', { nel: true }).nel, 2);
});

test('line endings: conversion', () => {
  const s = 'a\r\nb\nc\rd\n\re';
  assert.strictEqual(T.convertLineEndings(s, 'lf'), 'a\nb\nc\nd\n\ne');
  assert.strictEqual(T.convertLineEndings(s, 'crlf'), 'a\r\nb\r\nc\r\nd\r\n\r\ne');
  assert.strictEqual(T.convertLineEndings(s, 'cr'), 'a\rb\rc\rd\r\re');
  assert.strictEqual(T.convertLineEndings(s, 'keep'), s);
  assert.strictEqual(T.convertLineEndings('x\r\n\r\n', 'lf'), 'x\n\n');
  assert.strictEqual(T.convertLineEndings('a\u0085b', 'lf'), 'a\u0085b');
  assert.strictEqual(T.convertLineEndings('a\u0085b', 'lf', { nel: true }), 'a\nb');
  assert.throws(() => T.convertLineEndings('a', 'nl'), /Unknown line ending/);
});

test('convert: decode, line endings, BOM and re-encode in one step', () => {
  // UTF-8 with BOM and CRLF -> UTF-16LE with LF, BOM kept
  const src = bytes('EF BB BF 61 0D 0A C3 A9 0D 0A');
  const r = T.convert(src, { from: 'auto', to: 'utf-16le', eol: 'lf', bom: 'keep' });
  assert.strictEqual(r.detected.encoding, 'utf-8');
  assert.strictEqual(r.decoded.bom, true);
  assert.strictEqual(r.eolIn.crlf, 2);
  assert.strictEqual(r.eolOut.kind, 'LF');
  assert.strictEqual(hex(r.bytes), 'FFFE61000A00E9000A00');
  assert.strictEqual(r.text, 'a\né\n');
  assert.strictEqual(hex(T.convert(src, { from: 'utf-8', to: 'utf-8', bom: 'remove' }).bytes), '610D0AC3A90D0A');
  assert.strictEqual(hex(T.convert(bytes('61'), { from: 'utf-8', to: 'utf-8', bom: 'add' }).bytes), 'EFBBBF61');
  // a BOM is never added to a single-byte encoding
  assert.strictEqual(hex(T.convert(src, { from: 'utf-8', to: 'windows-1252', bom: 'add' }).bytes), '610D0AE90D0A');
  // EBCDIC NL -> ASCII LF
  const eb = T.convert(bytes('C1 15 C2 15'), { from: 'ibm037', to: 'us-ascii', eol: 'lf', nel: true });
  assert.strictEqual(hex(eb.bytes), '410A420A');
  const toEb = T.convert(Buffer.from('A\r\nB'), { from: 'utf-8', to: 'ibm1047', eol: 'lf' });
  assert.strictEqual(hex(toEb.bytes), 'C125C2');
  assert.throws(() => T.convert(Buffer.from('€'), { from: 'utf-8', to: 'iso-8859-1', unrepresentable: 'error' }), /cannot be represented in ISO-8859-1/);
  // text input path
  const t = T.convertText('x\ny', { to: 'utf-16be', eol: 'crlf' });
  assert.strictEqual(hex(t.bytes), '0078000D000A0079');
});

test('large inputs decode and encode without stack overflows', () => {
  const big = 'ab€😀\n'.repeat(50000);
  for (const id of ['utf-8', 'utf-16be', 'utf-32le']) {
    assert.strictEqual(T.decode(T.encode(big, id).bytes, id).text, big);
  }
  const lat = new Uint8Array(300000).fill(0xe9);
  assert.strictEqual(T.decode(lat, 'iso-8859-1').text.length, 300000);
});
