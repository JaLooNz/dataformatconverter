'use strict';
// Archives (public/lib/archive.js): ZIP, TAR, gzip and TAR.GZ reading and writing.
const test = require('node:test');
const assert = require('node:assert');
const path = require('path');
const zlib = require('node:zlib');

const A = require(path.join(__dirname, '..', 'public', 'lib', 'archive.js'));

const enc = (s) => new TextEncoder().encode(s);
const dec = (u8) => new TextDecoder().decode(u8);
const b64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));
const gunzipB64 = (s) => new Uint8Array(zlib.gunzipSync(Buffer.from(s, 'base64')));

// ---------- fixtures made by other tools (made-up content) ----------
// `echo stream | zip -q - -` (Info-ZIP 3.0): ZIP64 local extra, EOCD64 record and locator.
const INFOZIP_STREAM64 = 'UEsDBC0AAAAAAM55ml1isyYm//////////8BABQALQEAEAAHAAAAAAAAAAcAAAAAAAAAc3RyZWFtClBLAQIeAy0AAAAAAM55ml1isyYmBwAAAAcAAAABAAAAAAAAAAEAAACAEQAAAAAtUEsGBiwAAAAAAAAAHgMtAAAAAAAAAAAAAQAAAAAAAAABAAAAAAAAAC8AAAAAAAAAOgAAAAAAAABQSwYHAAAAAGkAAAAAAAAAAQAAAFBLBQYAAAAAAQABAC8AAAA6AAAAAAA=';
// Python zipfile writing to a non-seekable stream: data descriptors (flag bit 3), deflate + stored.
const PY_DESCRIPTORS = 'UEsDBBQACAAIAAU5plgAAAAAAAAAAAAAAAAGAAAAZGQudHh0S0ktTi7KLCjJL1JIGW5MAFBLBwiK9Jq1EAAAANwAAABQSwMEFAAIAAAABTmmWAAAAAAAAAAAAAAAAAUAAABzLnR4dHN0b3JlZFBLBwgL+UNWBgAAAAYAAABQSwECFAMUAAgACAAFOaZYivSatRAAAADcAAAABgAAAAAAAAAAAAAAgAEAAAAAZGQudHh0UEsBAhQDFAAIAAAABTmmWAv5Q1YGAAAABgAAAAUAAAAAAAAAAAAAAIABRAAAAHMudHh0UEsFBgAAAAACAAIAZwAAAH0AAAAAAA==';
// GNU tar --format=gnu: 'L' long name, 'K' long link target, a directory and a symlink (gzip -9, base64).
const GNU_LONG_TAR_GZ = 'H4sICLzaL2sCA2dudS1sb25nLnRhcgDtl00OgjAQRmftKeYCQCn92bqXOxCiiESEBEvU29tqYqJEExclBOZt2ky6m75v2jAKo3XaNmVaNUfwA7MoIR6r5XNlseav/bOutU4AUxiB/mzyDhEWSm1bn+2qrtiatrtlTX4qsjFqERBL6b+TWkv51X+3j4UUQmkbE/ZcwiVTgJL89044gfznPBnmP6P8n3X+76u6CC6VOQR54A4Erhyaq6FMnmP+//KfxWqY/xKQkf/eKZseXc/QdWpFPtD8n8b8VxpwQ/7T/Cf89t+b9e/+2xf9H/+/hMcCkI9xERfuP0EQy+UOoxliBwAYAAA=';
// GNU tar --format=pax: a pax 'x' header with a UTF-8 path and a fractional mtime.
const PAX_TAR_GZ = 'H4sICLzaL2sCA3BheC50YXIA09MPSKzwSE1MSS0q1j+8J+/wer2SihIGqgIDIDAzMQHTQIBOGxgYGTEYmpiamJiZA5WZMhgYGpmZGzIoVDDQAZQWlyQWAZ3CMDKBoYVCQWJJhi086rkYRsEIAjTK8qTlf0P0/G9gbG7OoGAwmv9pDgoSKxTAaWA034+CUTAKRsGIAgC2Tp4vAAwAAA==';

// ---------- a tiny ZIP builder with full control over every field (stored data) ----------
function le(n, size) {
  const b = Buffer.alloc(size);
  if (size === 8) b.writeBigUInt64LE(BigInt(n)); else b.writeUIntLE(n, 0, size);
  return b;
}
function rawZip(entries, opts) {
  const o = opts || {};
  const parts = [];
  const cds = [];
  let off = 0;
  for (const e of entries) {
    const data = Buffer.from(e.data || '');
    const name = Buffer.from(e.nameBytes || Buffer.from(e.name || 'x', 'utf8'));
    const crc = e.crc !== undefined ? e.crc : A.crc32(data);
    const flags = e.flags || 0;
    const method = e.method || 0;
    const desc = !!(flags & 8);
    const z64 = !!e.zip64;
    const extra = Buffer.concat([e.extra || Buffer.alloc(0), z64 ? Buffer.concat([le(1, 2), le(16, 2), le(data.length, 8), le(data.length, 8)]) : Buffer.alloc(0)]);
    const local = Buffer.concat([le(0x04034b50, 4), le(z64 ? 45 : 20, 2), le(flags, 2), le(method, 2), le(0x6000, 2), le(0x5821, 2),
      le(desc ? 0 : crc, 4), le(z64 ? 0xffffffff : (desc ? 0 : data.length), 4), le(z64 ? 0xffffffff : (desc ? 0 : data.length), 4),
      le(name.length, 2), le(extra.length, 2), name, extra, data,
      desc ? Buffer.concat([le(0x08074b50, 4), le(crc, 4), le(data.length, 4), le(data.length, 4)]) : Buffer.alloc(0)]);
    const cdExtra = Buffer.concat([e.extra || Buffer.alloc(0), z64 ? Buffer.concat([le(1, 2), le(24, 2), le(data.length, 8), le(data.length, 8), le(off, 8)]) : Buffer.alloc(0)]);
    cds.push(Buffer.concat([le(0x02014b50, 4), le(((e.host || 0) << 8) | 20, 2), le(20, 2), le(flags, 2), le(method, 2), le(0x6000, 2), le(0x5821, 2),
      le(crc, 4), le(z64 ? 0xffffffff : data.length, 4), le(z64 ? 0xffffffff : data.length, 4), le(name.length, 2), le(cdExtra.length, 2),
      le(0, 2), le(0, 2), le(0, 2), le(e.extAttr || 0, 4), le(z64 ? 0xffffffff : off, 4), name, cdExtra]));
    parts.push(local);
    off += local.length;
  }
  const cd = Buffer.concat(cds);
  const tail = [];
  if (o.zip64) {
    const rec = off + cd.length;
    tail.push(Buffer.concat([le(0x06064b50, 4), le(44, 8), le(45, 2), le(45, 2), le(0, 4), le(0, 4), le(entries.length, 8), le(entries.length, 8), le(cd.length, 8), le(off, 8)]));
    tail.push(Buffer.concat([le(0x07064b50, 4), le(0, 4), le(rec, 8), le(1, 4)]));
  }
  const comment = Buffer.from(o.comment || '');
  tail.push(Buffer.concat([le(0x06054b50, 4), le(0, 2), le(0, 2), le(o.zip64 ? 0xffff : entries.length, 2), le(o.zip64 ? 0xffff : entries.length, 2),
    le(o.zip64 ? 0xffffffff : cd.length, 4), le(o.zip64 ? 0xffffffff : off, 4), le(comment.length, 2), comment]));
  return new Uint8Array(Buffer.concat([...parts, cd, ...tail]));
}

// ---------- a tiny TAR header builder ----------
function tarHeader(name, size, type, extra) {
  const h = Buffer.alloc(512);
  h.write(name, 0, 100, 'utf8');
  h.write('0000644\0', 100);
  h.write('0000000\0', 108);
  h.write('0000000\0', 116);
  h.write(size.toString(8).padStart(11, '0') + '\0', 124);
  h.write('14537030061\0', 136);
  h.write(type, 156);
  if (!(extra && extra.v7)) h.write('ustar\u000000', 257, 'latin1');
  if (extra && extra.link) h.write(extra.link, 157, 100);
  if (extra && extra.base256) { h.fill(0, 124, 136); h[124] = 0x80; h.writeUIntBE(size, 130, 6); }
  h.fill(32, 148, 156);
  let sum = 0;
  for (const x of h) sum += x;
  h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 'latin1');
  return h;
}
const pad = (n) => Buffer.alloc((512 - (n % 512)) % 512);
const tarOf = (...blocks) => new Uint8Array(Buffer.concat([...blocks, Buffer.alloc(1024)]));

// ======================================================================
test('ZIP round trip: stored and deflate, folders, UTF-8 names, mtime and unix mode', async () => {
  const mtime = new Date(2024, 4, 6, 7, 8, 10);
  const files = [
    { name: 'a.txt', data: 'hello hello hello hello hello hello hello', mtime },
    { name: 'docs/', dir: true, mtime },
    { name: 'docs/ünïcødé ✓.bin', data: new Uint8Array([0, 1, 2, 3]), mtime },
    { name: 'empty.txt', data: '', mtime },
  ];
  for (const method of ['deflate', 'stored']) {
    const z = await A.create('zip', files, { method, comment: 'made in a test' });
    assert.strictEqual(A.detect(z), 'zip');
    const arc = A.open(z);
    assert.strictEqual(arc.format, 'zip');
    assert.strictEqual(arc.comment, 'made in a test');
    assert.deepStrictEqual(arc.warnings, []);
    assert.deepStrictEqual(arc.entries.map((e) => e.name), ['a.txt', 'docs/', 'docs/ünïcødé ✓.bin', 'empty.txt']);
    assert.deepStrictEqual(arc.entries.map((e) => e.dir), [false, true, false, false]);
    assert.strictEqual(arc.entries[0].method, method === 'deflate' ? 'deflate' : 'stored');
    assert.strictEqual(arc.entries[2].method, 'stored', 'deflate is not used when it is not smaller');
    assert.strictEqual(arc.entries[0].mode, 0o644);
    assert.strictEqual(arc.entries[1].mode, 0o755);
    assert.strictEqual(arc.entries[0].mtime.getTime(), mtime.getTime());
    assert.strictEqual(dec(A.extract(arc, 0)), files[0].data);
    assert.deepStrictEqual([...A.extract(arc, 2)], [0, 1, 2, 3]);
    assert.strictEqual(A.extract(arc, 3).length, 0);
    assert.strictEqual(dec(A.extract(z, 0)), files[0].data, 'extract also takes the raw bytes');
    assert.strictEqual(arc.totalSize, 45);
  }
});

test('ZIP writing falls back to stored entries without CompressionStream', async () => {
  const z = await A.create('zip', [{ name: 'a.txt', data: 'a'.repeat(1000) }], { CompressionStream: null });
  const arc = A.open(z);
  assert.strictEqual(arc.entries[0].method, 'stored');
  assert.strictEqual(dec(A.extract(arc, 0)), 'a'.repeat(1000));
});

test('ZIP: names are cleaned when writing (no absolute paths, .., backslashes)', async () => {
  const z = await A.create('zip', [{ name: '/abs/../x\\y.txt', data: '1' }, { name: '', data: '2' }]);
  assert.deepStrictEqual(A.open(z).entries.map((e) => e.name), ['abs/x/y.txt', 'file2']);
});

test('ZIP: CRC mismatch is reported on extract', () => {
  const z = rawZip([{ name: 'bad.txt', data: 'payload', crc: 0x12345678 }]);
  const arc = A.open(z);
  assert.strictEqual(arc.entries[0].crc32, 0x12345678);
  assert.throws(() => A.extract(arc, 0), /CRC32 mismatch \(stored 12345678, computed [0-9A-F]{8}\)/);
  // corrupting the bytes of a real archive is caught as well
  const good = rawZip([{ name: 'ok.txt', data: 'payload' }]);
  good[30 + 6] ^= 0xff;
  assert.throws(() => A.extract(good, 0), /CRC32 mismatch/);
});

test('ZIP64: crafted archive with EOCD64 record, locator and 0x0001 extra fields', () => {
  const z = rawZip([{ name: 'big.txt', data: 'zip64 data', zip64: true }, { name: 'b.txt', data: 'second', zip64: true }], { zip64: true });
  const arc = A.open(z);
  assert.strictEqual(arc.zip64, true);
  assert.deepStrictEqual(arc.entries.map((e) => [e.name, e.size, e.compressedSize]), [['big.txt', 10, 10], ['b.txt', 6, 6]]);
  assert.strictEqual(dec(A.extract(arc, 0)), 'zip64 data');
  assert.strictEqual(dec(A.extract(arc, 1)), 'second');
});

test('ZIP64 written by Info-ZIP from a pipe', () => {
  const arc = A.open(b64(INFOZIP_STREAM64));
  assert.strictEqual(arc.zip64, true);
  assert.strictEqual(arc.entries[0].name, '-');
  assert.strictEqual(dec(A.extract(arc, 0)), 'stream\n');
});

test('ZIP64 is written when there are more than 65,534 entries', async () => {
  const files = [];
  for (let i = 0; i < 65600; i++) files.push({ name: 'f' + i, data: '' });
  const z = await A.create('zip', files, { method: 'stored' });
  const arc = A.open(z);
  assert.strictEqual(arc.zip64, true);
  assert.strictEqual(arc.entries.length, 65600);
  assert.strictEqual(arc.entries[65599].name, 'f65599');
});

test('ZIP names: UTF-8 flag, CP437 otherwise, UTF-8 from Unix hosts, Info-ZIP Unicode path extra', () => {
  const cp = rawZip([{ nameBytes: Buffer.from([0x63, 0x61, 0x66, 0x82, 0x20, 0x94, 0xe1, 0x2e, 0x74, 0x78, 0x74]), data: '1' }]);
  assert.strictEqual(A.open(cp).entries[0].name, 'café öß.txt', 'CP437 (no flag, DOS host)');
  const utf = rawZip([{ name: 'café.txt', flags: 0x800, data: '1' }]);
  assert.strictEqual(A.open(utf).entries[0].name, 'café.txt', 'UTF-8 flag');
  const sameBytesDos = rawZip([{ name: 'café.txt', data: '1' }]);
  assert.strictEqual(A.open(sameBytesDos).entries[0].name, 'caf├⌐.txt', 'UTF-8 bytes without the flag from DOS are CP437');
  const unix = rawZip([{ name: 'café.txt', data: '1', host: 3 }]);
  assert.strictEqual(A.open(unix).entries[0].name, 'café.txt', 'valid UTF-8 from a Unix host');
  const raw = Buffer.from('caf\x82.txt', 'latin1');
  const up = Buffer.concat([Buffer.from([1]), le(A.crc32(raw), 4), Buffer.from('café-unicode.txt')]);
  const withUp = rawZip([{ nameBytes: raw, data: '1', extra: Buffer.concat([le(0x7075, 2), le(up.length, 2), up]) }]);
  assert.strictEqual(A.open(withUp).entries[0].name, 'café-unicode.txt', 'Unicode path extra field (0x7075)');
});

test('ZIP: data descriptors (sizes and CRC after the data)', () => {
  const arc = A.open(b64(PY_DESCRIPTORS));
  assert.deepStrictEqual(arc.entries.map((e) => [e.name, e.method, e.size]), [['dd.txt', 'deflate', 220], ['s.txt', 'stored', 6]]);
  assert.strictEqual(dec(A.extract(arc, 0)), 'descriptor '.repeat(20));
  assert.strictEqual(dec(A.extract(arc, 1)), 'stored');
  const mt = arc.entries[0].mtime;
  assert.deepStrictEqual([mt.getFullYear(), mt.getMonth() + 1, mt.getDate(), mt.getHours(), mt.getMinutes(), mt.getSeconds()], [2024, 5, 6, 7, 8, 10]);
  const own = A.open(rawZip([{ name: 'd.txt', data: 'with descriptor', flags: 8 }]));
  assert.strictEqual(dec(A.extract(own, 0)), 'with descriptor');
});

test('ZIP: encrypted, AES and unsupported methods are listed with an error', () => {
  const aes = Buffer.concat([le(0x9901, 2), le(7, 2), le(2, 2), Buffer.from('AE'), Buffer.from([3]), le(8, 2)]);
  const z = rawZip([
    { name: 'secret.txt', data: 'xxxx', flags: 1 },
    { name: 'aes.txt', data: 'xxxx', flags: 1, method: 99, extra: aes },
    { name: 'bz.txt', data: 'xxxx', method: 12 },
    { name: 'ok.txt', data: 'fine' },
  ]);
  const arc = A.open(z);
  const [enc1, enc2, bz, ok] = arc.entries;
  assert.strictEqual(enc1.encrypted, true);
  assert.match(enc1.error, /encrypted .*not supported/);
  assert.strictEqual(enc2.encrypted, true);
  assert.match(enc2.error, /AES/);
  assert.strictEqual(enc2.method, 'deflate (AES-256)');
  assert.match(bz.error, /compression method 12 \(bzip2\) is not supported/);
  assert.strictEqual(ok.error, null);
  assert.throws(() => A.extract(arc, 0), /encrypted/);
  assert.throws(() => A.extract(arc, 2), /bzip2/);
  assert.strictEqual(dec(A.extract(arc, 3)), 'fine');
});

test('ZIP: extended timestamp, unix modes, symlinks, archive comment, prefixed data', () => {
  const ts = Buffer.concat([le(0x5455, 2), le(5, 2), Buffer.from([1]), le(1700000000, 4)]);
  const z = rawZip([
    { name: 'link', data: 'target.txt', host: 3, extAttr: (0o120777 << 16) >>> 0 },
    { name: 'run.sh', data: '#!/bin/sh', host: 3, extAttr: (0o100755 << 16) >>> 0, extra: ts },
    { name: 'DOSDIR', data: '', extAttr: 0x10 },
  ], { comment: 'archive comment' });
  const withStub = new Uint8Array(100 + z.length);
  withStub.set(z, 100);
  const arc = A.open(withStub);
  assert.strictEqual(arc.comment, 'archive comment');
  assert.ok(arc.warnings.some((w) => /100 bytes of other data come before/.test(w)));
  assert.strictEqual(arc.entries[0].type, 'symlink');
  assert.strictEqual(arc.entries[0].linkName, 'target.txt');
  assert.strictEqual(arc.entries[1].mode, 0o755);
  assert.strictEqual(arc.entries[1].mtime.getTime(), 1700000000000);
  assert.strictEqual(arc.entries[2].dir, true);
  assert.strictEqual(dec(A.extract(arc, 1)), '#!/bin/sh');
});

test('ZIP: suspicious names and duplicates are warnings', () => {
  const arc = A.open(rawZip([{ name: '/etc/passwd' }, { name: '../../evil.sh' }, { name: 'dir\\file.txt' }, { name: 'C:/x' }, { name: 'a' }, { name: 'a' }]));
  const w = arc.warnings.join('\n');
  assert.match(w, /Entry 1 "\/etc\/passwd" has an absolute path/);
  assert.match(w, /Entry 2 "\.\.\/\.\.\/evil\.sh" contains "\.\." \(path traversal\)/);
  assert.match(w, /Entry 3 "dir\\file\.txt" contains backslashes/);
  assert.match(w, /Entry 4 "C:\/x" has an absolute path/);
  assert.match(w, /Entry 6 "a" has the same name as entry 5/);
});

test('ZIP: malformed archives throw clear errors', () => {
  assert.throws(() => A.open(new Uint8Array([0x50, 0x4b, 3, 4])), /too short/);
  const z = rawZip([{ name: 'a.txt', data: 'abc' }]);
  assert.throws(() => A.open(z.subarray(0, z.length - 10)), /end of central directory record not found/);
  const badCd = z.slice();
  badCd[badCd.length - 6] = 0xf0; // central directory offset far away
  assert.throws(() => A.open(badCd), /central directory/);
  const multi = z.slice();
  multi[multi.length - 18] = 1; // disk number
  assert.throws(() => A.open(multi), /multi-volume/);
  assert.throws(() => A.open(rawZip([{ name: 'a' }, { name: 'b' }]), { maxEntries: 1 }), /more than the limit of 1/);
  assert.throws(() => A.open(new Uint8Array(100)), /not a recognised archive/);
});

test('ZIP: decompression bombs and oversized entries are stopped', async () => {
  // deflate data that expands far beyond the size the central directory declares
  const big = new Uint8Array(zlib.deflateRawSync(Buffer.alloc(5 * 1024 * 1024)));
  const z = await A.create('zip', [{ name: 'zeros', data: new Uint8Array(1024) }]);
  const arc = A.open(z);
  // rebuild with the bomb as the compressed data and a declared size of 1 KiB
  const rz = rawZip([{ name: 'bomb', data: Buffer.from(big), method: 8, crc: 0 }]);
  const patched = A.open(rz);
  patched.entries[0].size = 1024; // what a lying header would say
  assert.throws(() => A.extract(patched, 0), /decompresses to more than its declared size/);
  assert.throws(() => A.extract(arc, 0, { maxOutput: 100 }), /larger than the 100 bytes limit/);
  assert.match(A.extractAll(arc, { maxOutput: 10 })[0].error, /larger than the 10 bytes limit/);
  const two = A.open(await A.create('zip', [{ name: 'a', data: new Uint8Array(60) }, { name: 'b', data: new Uint8Array(60) }]));
  assert.throws(() => A.extractAll(two, { maxOutput: 100 }), /add up to more than the 100 bytes limit/);
});

// ======================================================================
test('TAR round trip: ustar, pax for long and Unicode names, folders, modes, mtime', async () => {
  const mtime = new Date(1700000000000);
  const long = 'deep/'.repeat(25) + 'file.txt';
  const files = [
    { name: 'a.txt', data: 'plain', mtime },
    { name: 'dir/', dir: true, mtime },
    { name: long, data: 'long', mtime },
    { name: 'ünï.txt', data: 'utf', mtime },
    { name: 'exe', data: 'x', mtime, mode: 0o755 },
  ];
  const t = await A.create('tar', files);
  assert.strictEqual(t.length % 512, 0);
  assert.strictEqual(A.detect(t), 'tar');
  const arc = A.open(t);
  assert.deepStrictEqual(arc.warnings, []);
  assert.deepStrictEqual(arc.entries.map((e) => e.name), ['a.txt', 'dir/', long, 'ünï.txt', 'exe']);
  assert.deepStrictEqual(arc.entries.map((e) => e.type), ['file', 'dir', 'file', 'file', 'file']);
  assert.deepStrictEqual(arc.entries.map((e) => e.mode), [0o644, 0o755, 0o644, 0o644, 0o755]);
  assert.strictEqual(arc.entries[0].mtime.getTime(), 1700000000000);
  assert.strictEqual(dec(A.extract(arc, 2)), 'long');
  assert.strictEqual(dec(A.extract(arc, 3)), 'utf');
});

test('TAR: GNU long names and link targets (written by GNU tar)', () => {
  const arc = A.open(gunzipB64(GNU_LONG_TAR_GZ));
  const dir = 'long_directory_name_'.repeat(6) + '/';
  assert.deepStrictEqual(arc.entries.map((e) => [e.name, e.type]), [[dir, 'dir'], [dir + 'file-with-a-long-name.txt', 'file'], ['lnk', 'symlink']]);
  assert.strictEqual(arc.entries[2].linkName, dir + 'file-with-a-long-name.txt');
  assert.strictEqual(dec(A.extract(arc, 1)), 'gnu long name\n');
  assert.strictEqual(arc.entries[1].mtime.toISOString(), '2024-01-02T03:04:05.000Z');
});

test('TAR: pax headers (written by GNU tar --format=pax)', () => {
  const arc = A.open(gunzipB64(PAX_TAR_GZ));
  assert.strictEqual(arc.entries.length, 1);
  assert.strictEqual(arc.entries[0].name, 'ünï.txt');
  assert.strictEqual(dec(A.extract(arc, 0)), 'pax ünï\n');
});

test('TAR: pax size / path / linkpath, global headers, base-256 sizes, v7, hard links', () => {
  const rec = (k, v) => { const body = ' ' + k + '=' + v + '\n'; let n = Buffer.byteLength(body) + 2; if (String(n).length + Buffer.byteLength(body) !== n) n++; return n + body; };
  const pax = Buffer.from(rec('path', 'from-pax/' + 'p'.repeat(120)) + rec('mtime', '1700000000.5'));
  const gpax = Buffer.from(rec('linkpath', 'global-target'));
  const t = tarOf(
    tarHeader('PaxHeaders/x', pax.length, 'x'), pax, pad(pax.length),
    tarHeader('short', 3, '0'), Buffer.from('abc'), pad(3),
    tarHeader('b256', 5, '0', { base256: true }), Buffer.from('12345'), pad(5),
    tarHeader('v7dir/', 0, '\0', { v7: true }),
    tarHeader('hard', 0, '1', { link: 'b256' }),
    tarHeader('g', gpax.length, 'g'), gpax, pad(gpax.length),
    tarHeader('sym', 0, '2', { link: 'x' }),
    tarHeader('fifo', 0, '6'),
  );
  const arc = A.open(t);
  const e = arc.entries;
  assert.strictEqual(e[0].name, 'from-pax/' + 'p'.repeat(120));
  assert.strictEqual(e[0].mtime.getTime(), 1700000000500);
  assert.strictEqual(dec(A.extract(arc, 0)), 'abc');
  assert.strictEqual(e[1].size, 5);
  assert.strictEqual(dec(A.extract(arc, 1)), '12345');
  assert.strictEqual(e[2].dir, true);
  assert.strictEqual(e[3].type, 'hardlink');
  assert.strictEqual(dec(A.extract(arc, 3)), '12345', 'a hard link extracts its target');
  assert.strictEqual(e[4].type, 'symlink');
  assert.strictEqual(e[4].linkName, 'global-target', 'global pax linkpath applies');
  assert.strictEqual(e[5].type, 'fifo');
});

test('TAR: unsupported entry types are listed with an error', () => {
  const arc = A.open(tarOf(tarHeader('sparse', 4, 'S'), Buffer.from('abcd'), pad(4), tarHeader('ok', 1, '0'), Buffer.from('1'), pad(1)));
  assert.match(arc.entries[0].error, /GNU sparse file is not supported/);
  assert.throws(() => A.extract(arc, 0), /sparse/);
  assert.strictEqual(dec(A.extract(arc, 1)), '1');
});

test('TAR: checksum errors, truncation and missing end marker', () => {
  const good = tarOf(tarHeader('a', 3, '0'), Buffer.from('abc'), pad(3), tarHeader('b', 1, '0'), Buffer.from('b'), pad(1));
  const bad0 = good.slice();
  bad0[0] ^= 1;
  assert.throws(() => A.open(bad0, { format: 'tar' }), /header checksum mismatch at offset 0/);
  assert.strictEqual(A.detect(bad0), null);
  const bad1 = good.slice();
  bad1[1024] ^= 1;
  assert.throws(() => A.open(bad1), /header checksum mismatch at offset 1024/);
  const trunc = A.open(good.subarray(0, 512 + 2));
  assert.match(trunc.entries[0].error, /truncated/);
  assert.ok(trunc.warnings.some((w) => /truncated/.test(w)));
  const noEnd = A.open(good.subarray(0, 2048));
  assert.ok(noEnd.warnings.some((w) => /end-of-archive marker/.test(w)));
  assert.strictEqual(noEnd.entries.length, 2);
  const badOctal = Buffer.from(tarHeader('x', 1, '0'));
  badOctal.write('zz', 124);
  badOctal.fill(32, 148, 156);
  let s = 0;
  for (const x of badOctal) s += x;
  badOctal.write(s.toString(8).padStart(6, '0') + '\0 ', 148, 'latin1');
  assert.throws(() => A.open(tarOf(badOctal), { format: 'tar' }), /invalid size field/);
});

// ======================================================================
test('TAR.GZ: created, detected and listed; gzip wrapper made by gzip tools', async () => {
  const tgz = await A.create('tar.gz', [{ name: 'x/y.txt', data: 'inside a tgz' }]);
  assert.deepStrictEqual([...tgz.subarray(0, 3)], [0x1f, 0x8b, 8]);
  assert.strictEqual(A.sniff(tgz), 'gzip');
  assert.strictEqual(A.detect(tgz), 'tar.gz');
  const arc = A.open(tgz);
  assert.strictEqual(arc.format, 'tar.gz');
  assert.strictEqual(arc.entries[0].name, 'x/y.txt');
  assert.strictEqual(arc.entries[0].compressedSize, null);
  assert.strictEqual(arc.totalCompressed, tgz.length);
  assert.strictEqual(dec(A.extract(arc, 0)), 'inside a tgz');
  // gzip from Node (zlib) around a tar from this module
  const t = await A.create('tar', [{ name: 'n.txt', data: 'node' }]);
  const arc2 = A.open(new Uint8Array(zlib.gzipSync(t)));
  assert.strictEqual(arc2.format, 'tar.gz');
  assert.strictEqual(dec(A.extract(arc2, 0)), 'node');
});

test('gzip: one file, FNAME shown as the entry name, otherwise derived from the file name', async () => {
  const mtime = new Date(1700000000000);
  const gz = await A.create('gzip', [{ name: 'folder/report.csv', data: 'a,b\n1,2\n', mtime }]);
  assert.strictEqual(A.detect(gz), 'gzip');
  const arc = A.open(gz);
  assert.strictEqual(arc.entries.length, 1);
  assert.strictEqual(arc.entries[0].name, 'report.csv');
  assert.strictEqual(arc.entries[0].mtime.getTime(), 1700000000000);
  assert.strictEqual(arc.entries[0].crc32, A.crc32(enc('a,b\n1,2\n')));
  assert.strictEqual(dec(A.extract(arc, 0)), 'a,b\n1,2\n');
  assert.strictEqual(dec(zlib.gunzipSync(gz)), 'a,b\n1,2\n', 'zlib reads it');
  const noName = new Uint8Array(zlib.gzipSync(Buffer.from('zz')));
  assert.strictEqual(A.open(noName, { name: 'notes.txt.gz' }).entries[0].name, 'notes.txt');
  assert.strictEqual(A.open(noName).entries[0].name, 'data');
  await assert.rejects(A.create('gzip', [{ name: 'a', data: '1' }, { name: 'b', data: '2' }]), /exactly one file/);
  const stored = await A.create('gzip', [{ name: 'a', data: 'stored blocks' }], { CompressionStream: null });
  assert.strictEqual(dec(zlib.gunzipSync(stored)), 'stored blocks');
});

test('gzip: CRC errors and bombs', async () => {
  const gz = new Uint8Array(zlib.gzipSync(Buffer.from('hello')));
  const bad = gz.slice();
  bad[bad.length - 8] ^= 1;
  assert.throws(() => A.open(bad), /CRC32 mismatch/);
  const bomb = new Uint8Array(zlib.gzipSync(Buffer.alloc(2 * 1024 * 1024)));
  assert.throws(() => A.open(bomb, { maxOutput: 64 * 1024 }), /decompression bomb/);
  assert.strictEqual(A.open(bomb).entries[0].size, 2 * 1024 * 1024);
});

// ======================================================================
test('detect, nesting depth, unknown formats and 7z without lib/sevenzip.js', async () => {
  assert.strictEqual(A.detect(new Uint8Array(0)), null);
  assert.strictEqual(A.detect(enc('just some text that is long enough')), null);
  assert.strictEqual(A.sniff(new Uint8Array([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0, 4])), '7z');
  const z = await A.create('zip', [{ name: 'a', data: '1' }]);
  assert.throws(() => A.open(z, { depth: 9 }), /nested more than 8 levels/);
  assert.ok(A.open(z, { depth: 8 }));
  await assert.rejects(A.create('rar', []), /unknown archive format/);
  assert.throws(() => A.extract(A.open(z), 5), /no entry 5/);
});

test('malformed input never hangs: mutated archives open or throw an Error', async () => {
  const files = [{ name: 'a.txt', data: 'x'.repeat(300) }, { name: 'd/', dir: true }, { name: 'd/b.bin', data: new Uint8Array(700).fill(7) }];
  const seeds = [await A.create('zip', files), await A.create('tar', files), await A.create('tar.gz', files), await A.create('gzip', [files[0]])];
  let seed = 12345;
  const rnd = (n) => { seed = (seed * 1103515245 + 12345) >>> 0; return seed % n; };
  const t0 = Date.now();
  for (const s of seeds) {
    for (let k = 0; k < 150; k++) {
      const m = s.slice(0, rnd(4) === 0 ? rnd(s.length) + 1 : s.length);
      for (let j = 0, n = 1 + rnd(6); j < n && m.length; j++) m[rnd(m.length)] = rnd(256);
      try {
        const arc = A.open(m, { maxOutput: 1024 * 1024 });
        for (const e of arc.entries) { try { A.extract(arc, e.index); } catch (err) { assert.ok(err instanceof Error); } }
      } catch (err) {
        assert.ok(err instanceof Error, String(err));
        assert.ok(err.message.length > 5);
      }
    }
  }
  assert.ok(Date.now() - t0 < 20000, 'fuzzing finished in reasonable time');
});

test('7z through lib/sevenzip.js: create, detect, list and extract', { skip: !require('fs').existsSync(path.join(__dirname, '..', 'public', 'lib', 'sevenzip.js')) }, async () => {
  assert.ok(A.sevenZipCreateMethods().includes('copy'));
  for (const method of A.sevenZipCreateMethods()) {
    const s = await A.create('7z', [{ name: 'a.txt', data: 'seven '.repeat(40) }, { name: 'd/', dir: true }, { name: 'd/b.txt', data: 'b' }], { method });
    assert.strictEqual(A.detect(s), '7z');
    const arc = A.open(s);
    assert.strictEqual(arc.format, '7z');
    const byName = Object.fromEntries(arc.entries.map((e) => [e.name, e]));
    assert.ok(byName['d/'] && byName['d/'].dir);
    assert.strictEqual(dec(A.extract(arc, byName['a.txt'].index)), 'seven '.repeat(40));
    const all = A.extractAll(arc);
    assert.strictEqual(dec(all[byName['d/b.txt'].index].data), 'b');
  }
});
