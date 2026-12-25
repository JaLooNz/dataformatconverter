'use strict';
// Structure tab: Kaitai Struct format detection and parsing (public/lib/kaitai/).
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');

const KDIR = path.join(__dirname, '..', 'public', 'lib', 'kaitai');
const SC = require(path.join(KDIR, 'structure-core.js'));
const KF = require(path.join(KDIR, 'registry.js'));
const Inflate = require(path.join(KDIR, 'inflate.js'));
const INDEX = require(path.join(KDIR, 'format-index.js'));

const PERMISSIVE = ['CC0-1.0', 'MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'BSD-3-Clause-Attribution', 'ISC', 'Unlicense', 'Zlib'];

// ---- helpers --------------------------------------------------------------
const u8 = (b) => new Uint8Array(b);
function be32(n) { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; }
function le32(n) { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; }
function le16(n) { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b; }
function be16(n) { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; }

// Find a field by a path of names, e.g. find(fields, 'ihdr', 'width').
function find(fields, ...names) {
  let list = fields;
  let f = null;
  for (const n of names) {
    f = (list || []).find((x) => x.name === n);
    if (!f) return null;
    list = f.children;
  }
  return f;
}
function walk(fields, fn) {
  for (const f of fields) { fn(f); if (f.children) walk(f.children, fn); }
}

function crc32(buf) { return zlib.crc32 ? zlib.crc32(buf) : require('zlib').crc32(buf); }

function png() {
  const chunk = (type, data) => Buffer.concat([be32(data.length), Buffer.from(type, 'latin1'), data, be32(crc32(Buffer.concat([Buffer.from(type, 'latin1'), data])))]);
  const ihdr = Buffer.concat([be32(3), be32(2), Buffer.from([8, 2, 0, 0, 0])]);
  const raw = Buffer.alloc(2 * (1 + 3 * 3));
  return Buffer.concat([
    Buffer.from('89504E470D0A1A0A', 'hex'),
    chunk('IHDR', ihdr),
    chunk('tEXt', Buffer.from('Comment\0hello', 'latin1')),
    chunk('IDAT', zlib.deflateSync(raw)),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

function gif() {
  return Buffer.concat([
    Buffer.from('GIF89a', 'latin1'),
    le16(1), le16(1), Buffer.from([0x80, 0, 0]), // LSD: global color table of 2 entries
    Buffer.from([0, 0, 0, 255, 255, 255]),
    Buffer.from([0x2c]), le16(0), le16(0), le16(1), le16(1), Buffer.from([0]), // image descriptor
    Buffer.from([2, 2, 0x4c, 0x01, 0]), // LZW min code size 2, one sub-block, terminator
    Buffer.from([0x3b]),
  ]);
}

function zip() {
  const name = Buffer.from('a.txt', 'latin1');
  const data = Buffer.from('hello zip', 'latin1');
  const crc = crc32(data);
  const local = Buffer.concat([
    Buffer.from('504B0304', 'hex'), le16(10), le16(0), le16(0), le16(0), le16(0x21),
    le32(crc), le32(data.length), le32(data.length), le16(name.length), le16(0), name, data,
  ]);
  const central = Buffer.concat([
    Buffer.from('504B0102', 'hex'), le16(20), le16(10), le16(0), le16(0), le16(0), le16(0x21),
    le32(crc), le32(data.length), le32(data.length), le16(name.length), le16(0), le16(0), le16(0), le16(0),
    le32(0), le32(0), name,
  ]);
  const eocd = Buffer.concat([
    Buffer.from('504B0506', 'hex'), le16(0), le16(0), le16(1), le16(1),
    le32(central.length), le32(local.length), le16(0),
  ]);
  return { bytes: Buffer.concat([local, central, eocd]), dataOffset: 30 + name.length, data };
}

function wav() {
  const fmt = Buffer.concat([le16(1), le16(1), le32(8000), le32(8000), le16(1), le16(8)]);
  const data = Buffer.from([128, 129, 130, 131]);
  const body = Buffer.concat([Buffer.from('WAVE'), Buffer.from('fmt '), le32(fmt.length), fmt, Buffer.from('data'), le32(data.length), data]);
  return Buffer.concat([Buffer.from('RIFF'), le32(body.length), body]);
}

function elf() {
  const h = Buffer.alloc(64);
  Buffer.from('7F454C46020101000000000000000000', 'hex').copy(h, 0);
  h.writeUInt16LE(2, 16); // ET_EXEC
  h.writeUInt16LE(0x3e, 18); // x86-64
  h.writeUInt32LE(1, 20);
  h.writeBigUInt64LE(0x401000n, 24); // entry
  h.writeBigUInt64LE(0n, 32); // phoff
  h.writeBigUInt64LE(0n, 40); // shoff
  h.writeUInt16LE(64, 52); h.writeUInt16LE(56, 54); h.writeUInt16LE(0, 56);
  h.writeUInt16LE(64, 58); h.writeUInt16LE(0, 60); h.writeUInt16LE(0, 62);
  return h;
}

function pcap() {
  const payload = Buffer.from('hello', 'latin1');
  const udp = Buffer.concat([be16(1234), be16(53), be16(8 + payload.length), be16(0), payload]);
  const ip = Buffer.concat([Buffer.from([0x45, 0]), be16(20 + udp.length), be16(1), be16(0), Buffer.from([64, 17]), be16(0), Buffer.from([10, 0, 0, 1, 10, 0, 0, 2])]);
  const eth = Buffer.concat([Buffer.alloc(6, 0x11), Buffer.alloc(6, 0x22), be16(0x0800)]);
  const pkt = Buffer.concat([eth, ip, udp]);
  const hdr = Buffer.concat([le32(0xa1b2c3d4), le16(2), le16(4), le32(0), le32(0), le32(65535), le32(1)]);
  return Buffer.concat([hdr, le32(1700000000), le32(0), le32(pkt.length), le32(pkt.length), pkt]);
}

function peFile() {
  const b = Buffer.alloc(0x200);
  b.write('MZ', 0, 'latin1');
  b.writeUInt32LE(0x80, 0x3c);
  b.write('PE\0\0', 0x80, 'latin1');
  b.writeUInt16LE(0x14c, 0x84); // i386
  return b;
}

// ---- detection -------------------------------------------------------------
test('detects formats by magic bytes', () => {
  const cases = [
    [png(), 'png'], [gif(), 'gif'], [zip().bytes, 'zip'], [zlib.gzipSync(Buffer.from('hi')), 'gzip'],
    [wav(), 'wav'], [elf(), 'elf'], [pcap(), 'pcap'], [peFile(), 'microsoft_pe'],
    [Buffer.from('SQLite format 3\0' + '\0'.repeat(84), 'latin1'), 'sqlite3'],
  ];
  for (const [bytes, id] of cases) {
    const d = SC.detect(u8(bytes));
    assert.ok(d.length, 'nothing detected for ' + id);
    assert.strictEqual(d[0].id, id, 'expected ' + id + ', got ' + JSON.stringify(d.slice(0, 3)));
    assert.ok(d[0].confidence > 0.5 && d[0].confidence <= 1);
    assert.ok(d[0].reason.length);
  }
});

test('detection: extension hint, MZ without PE, no match', () => {
  const d = SC.detect(u8(Buffer.alloc(64, 0x20)), { filename: 'table.dbf' });
  assert.strictEqual(d[0].id, 'dbf');
  assert.match(d[0].reason, /extension/);
  const mz = Buffer.alloc(128); mz.write('MZ', 0, 'latin1');
  assert.strictEqual(SC.detect(u8(mz))[0].id, 'dos_mz');
  assert.deepStrictEqual(SC.detect(u8(Buffer.from('just some text here'))), []);
  assert.deepStrictEqual(SC.detect(new Uint8Array(0)), []);
});

// ---- parsing ---------------------------------------------------------------
test('PNG: fields, offsets, enums, hex', () => {
  const bytes = png();
  const r = SC.parse('png', u8(bytes));
  assert.deepStrictEqual(r.errors, []);
  const magic = find(r.fields, 'magic');
  assert.strictEqual(magic.offset, 0);
  assert.strictEqual(magic.length, 8);
  assert.strictEqual(magic.hex, '89504E470D0A1A0A');
  const width = find(r.fields, 'ihdr', 'width');
  assert.strictEqual(width.offset, 16);
  assert.strictEqual(width.length, 4);
  assert.strictEqual(width.value, '3 (0x3)');
  assert.strictEqual(find(r.fields, 'ihdr', 'colorType').value, 'TRUECOLOR (2)');
  const chunks = find(r.fields, 'chunks');
  assert.strictEqual(chunks.children.length, 3);
  assert.strictEqual(chunks.children[0].offset, 33);
  const text = find(chunks.children[0].children, 'body', 'text');
  assert.strictEqual(text.value, '"hello"');
  // every positioned field lies inside the file
  walk(r.fields, (f) => { if (typeof f.offset === 'number') assert.ok(f.offset + f.length <= bytes.length, f.name); });
});

test('GIF, ZIP, gzip, WAV, ELF', () => {
  let r = SC.parse('gif', u8(gif()));
  assert.deepStrictEqual(r.errors, []);
  assert.strictEqual(find(r.fields, 'hdr', 'version').value, '"89a"');
  assert.strictEqual(find(r.fields, 'logicalScreenDescriptor', 'screenWidth').offset, 6);

  const z = zip();
  r = SC.parse('zip', u8(z.bytes));
  assert.deepStrictEqual(r.errors, []);
  const sections = find(r.fields, 'sections');
  assert.strictEqual(sections.children.length, 3);
  const body = find(sections.children[0].children, 'body', 'body');
  assert.strictEqual(body.offset, z.dataOffset);
  assert.strictEqual(body.length, z.data.length);
  assert.strictEqual(find(sections.children[0].children, 'body', 'header', 'fileName').value, '"a.txt"');

  r = SC.parse('gzip', u8(zlib.gzipSync(Buffer.from('hello gzip'))));
  assert.strictEqual(find(r.fields, 'compressionMethod').value, 'DEFLATE (8)');

  r = SC.parse('wav', u8(wav()));
  assert.deepStrictEqual(r.errors, []);
  let found = null;
  walk(r.fields, (f) => { if (f.name === 'nSamplesPerSec' && !found) found = f; });
  assert.ok(found, 'nSamplesPerSec field');
  assert.strictEqual(found.value, '8000 (0x1F40)');
  assert.strictEqual(found.offset, 24);

  r = SC.parse('elf', u8(elf()));
  assert.deepStrictEqual(r.errors, []);
  assert.strictEqual(find(r.fields, 'bits').value, 'B64 (2)');
  assert.strictEqual(find(r.fields, 'header', 'machine').value, 'X86_64 (62)');
  assert.strictEqual(find(r.fields, 'header', 'entryPoint').offset, 24);
});

test('pcap: nested Ethernet / IPv4 / UDP with absolute offsets', () => {
  const r = SC.parse('pcap', u8(pcap()));
  assert.deepStrictEqual(r.errors, []);
  const pkt = find(r.fields, 'packets').children[0];
  const udp = find(pkt.children, 'body', 'body', 'body', 'body');
  assert.ok(udp, 'udp datagram');
  const src = find(udp.children, 'srcPort');
  assert.strictEqual(src.value, '1234 (0x4D2)');
  assert.strictEqual(src.offset, 24 + 16 + 14 + 20);
  assert.strictEqual(find(udp.children, 'body').value, '5 bytes "hello"');
});

test('zlib-processed data (PNG zTXt) is decoded and marked as not in the file', () => {
  const chunkData = Buffer.concat([Buffer.from('Title\0\0', 'latin1'), zlib.deflateSync(Buffer.from('compressed text'))]);
  const crcIn = Buffer.concat([Buffer.from('zTXt'), chunkData]);
  const p = png();
  const ztxt = Buffer.concat([be32(chunkData.length), Buffer.from('zTXt'), chunkData, be32(crc32(crcIn))]);
  const bytes = Buffer.concat([p.subarray(0, 33), ztxt, p.subarray(33)]);
  const r = SC.parse('png', u8(bytes));
  assert.deepStrictEqual(r.errors, []);
  const chunk = find(r.fields, 'chunks').children[0];
  const text = find(chunk.children, 'body', 'text');
  assert.strictEqual(text.offset, 33 + 8 + 7);
  assert.match(text.note, /decoded data/);
  const value = find(text.children, 'value');
  assert.strictEqual(value.value, '"compressed text"');
  assert.strictEqual(value.offset, undefined, 'no file offset inside decoded data');
});

test('truncated file gives partial fields and an error with an offset', () => {
  const bytes = png().subarray(0, 40);
  const r = SC.parse('png', u8(bytes));
  assert.ok(r.errors.length >= 1);
  assert.match(r.errors[0].message, /error/i);
  assert.strictEqual(typeof r.errors[0].offset, 'number');
  assert.strictEqual(find(r.fields, 'ihdr', 'width').value, '3 (0x3)');
  let incomplete = 0;
  walk(r.fields, (f) => { if (f.severity === 'error') incomplete++; });
  assert.ok(incomplete >= 1, 'the field that ran out of data is marked');
  const auto = SC.autoParse(u8(bytes));
  assert.strictEqual(auto.id, 'png');
});

test('random and degenerate input never throws, for every format', () => {
  const inputs = [new Uint8Array(0), new Uint8Array(1), new Uint8Array(512), new Uint8Array(512).fill(0xff), u8(crypto.randomBytes(4096))];
  for (const f of KF.list()) {
    for (const inp of inputs) {
      const t = Date.now();
      const r = SC.parse(f.id, inp, { timeMs: 1500 });
      assert.ok(Array.isArray(r.fields) && Array.isArray(r.errors), f.id);
      assert.ok(Date.now() - t < 5000, f.id + ' took too long');
    }
  }
  const r = SC.autoParse(u8(crypto.randomBytes(2048)));
  assert.ok(Array.isArray(r.fields));
});

test('budgets: array cap and field limit', () => {
  // ICO directory with 3000 entries -> capped at maxArray
  const n = 3000;
  const bytes = Buffer.concat([Buffer.from('00000100', 'hex'), le16(n), Buffer.alloc(n * 16)]);
  const r = SC.parse('ico', u8(bytes), { maxArray: 100 });
  const arr = find(r.fields, 'images');
  assert.strictEqual(arr.value, n + ' items');
  assert.strictEqual(arr.children.length, 101);
  assert.match(arr.children[100].value, /2900 more/);
  assert.strictEqual(arr.children[99].offset, 6 + 99 * 16);
  const r2 = SC.parse('ico', u8(bytes), { maxFields: 50 });
  assert.ok(r2.errors.some((e) => /truncated/i.test(e.message)));
  // A tiny time budget stops a long parse instead of hanging.
  const big = Buffer.concat([Buffer.from('00000100', 'hex'), le16(65535), Buffer.alloc(65535 * 16)]);
  const t = Date.now();
  const r3 = SC.parse('ico', u8(big), { timeMs: 1 });
  assert.ok(Date.now() - t < 3000);
  assert.ok(Array.isArray(r3.fields));
});

test('unknown format id returns an error, not an exception', () => {
  const r = SC.parse('no_such_format', new Uint8Array(4));
  assert.strictEqual(r.fields.length, 0);
  assert.match(r.errors[0].message, /unknown format/);
});

test('inflate matches zlib and enforces the output limit', () => {
  for (const src of [Buffer.alloc(0), Buffer.from('abc'.repeat(5000)), crypto.randomBytes(70000)]) {
    for (const level of [0, 1, 9]) {
      assert.deepStrictEqual(Buffer.from(Inflate.inflate(u8(zlib.deflateSync(src, { level })))), src);
      assert.deepStrictEqual(Buffer.from(Inflate.inflateRaw(u8(zlib.deflateRawSync(src, { level })))), src);
    }
  }
  assert.throws(() => Inflate.inflate(u8(zlib.deflateSync(Buffer.alloc(100000))), { maxOutput: 1000 }), /exceeds/);
  assert.throws(() => Inflate.inflate(u8([0x78, 0x9c, 0xff, 0xff])), /inflate/);
});

// ---- licensing -------------------------------------------------------------
test('every vendored parser has a permissive license entry', () => {
  const files = fs.readdirSync(path.join(KDIR, 'formats')).filter((f) => f.endsWith('.js'));
  const licenses = fs.readFileSync(path.join(KDIR, 'LICENSES.md'), 'utf8');
  assert.ok(files.length >= 25);
  for (const f of files) {
    const entry = INDEX.files[f];
    assert.ok(entry, f + ' missing from format-index.js');
    assert.ok(PERMISSIVE.includes(entry.license), f + ': ' + entry.license);
    assert.match(entry.url, /^https:\/\/github\.com\/kaitai-io\/kaitai_struct_formats\/blob\//);
    const head = fs.readFileSync(path.join(KDIR, 'formats', f), 'utf8').slice(0, 2000);
    assert.ok(head.includes('SPDX-License-Identifier: ' + entry.license), f + ' header');
    assert.ok(licenses.includes('`formats/' + f + '` | ' + entry.license + ' |'), f + ' not in LICENSES.md');
  }
  for (const id of Object.keys(INDEX.files)) assert.ok(files.includes(id), id + ' listed but missing');
  for (const f of INDEX.formats) {
    assert.ok(PERMISSIVE.includes(f.license), f.id);
    for (const file of f.files) assert.ok(INDEX.files[file], f.id + ' needs ' + file);
  }
  assert.ok(fs.existsSync(path.join(KDIR, 'LICENSE-KaitaiStream.txt')));
  assert.match(fs.readFileSync(path.join(KDIR, 'LICENSE-KaitaiStream.txt'), 'utf8'), /Apache License/);
  // The GPL compiler must never be vendored.
  const all = fs.readdirSync(KDIR, { recursive: true }).map(String);
  assert.ok(!all.some((p) => /kaitai-struct-compiler/i.test(p)));
});

test('generated parsers use no eval / new Function', () => {
  for (const f of fs.readdirSync(path.join(KDIR, 'formats'))) {
    const src = fs.readFileSync(path.join(KDIR, 'formats', f), 'utf8');
    assert.ok(!/\beval\s*\(|new Function\s*\(/.test(src), f);
  }
});
