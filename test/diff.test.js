'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const ByteDiff = require('../public/lib/diff.js');

const u8 = (...xs) => Uint8Array.from(xs.flat());
const kinds = (r) => r.ops.map((o) => o.kind);
const nonEq = (r) => r.ops.filter((o) => o.kind !== 'equal');

// Deterministic PRNG (mulberry32).
function rng(seed) {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
function randomBytes(n, r) {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = (r() * 256) | 0;
  return out;
}

// Ops must tile A and B, equal runs must really be equal, and applying them to A must give B.
function check(a, b, r) {
  assert.deepEqual(ByteDiff.apply(a, b, r.ops), b);
  let ai = 0;
  let bi = 0;
  for (const o of r.ops) {
    assert.equal(o.aStart, ai);
    assert.equal(o.bStart, bi);
    if (o.kind === 'equal' || o.kind === 'replace') assert.equal(o.aLen, o.bLen);
    if (o.kind === 'insert') assert.equal(o.aLen, 0);
    if (o.kind === 'delete') assert.equal(o.bLen, 0);
    if (o.kind === 'equal') {
      for (let i = 0; i < o.aLen; i++) assert.equal(a[o.aStart + i], b[o.bStart + i]);
    }
    assert.ok(o.aLen + o.bLen > 0, 'no empty ops');
    ai += o.aLen;
    bi += o.bLen;
  }
  assert.equal(ai, a.length);
  assert.equal(bi, b.length);
  const s = r.stats;
  assert.equal(s.equal + s.changed + s.deleted, a.length);
  assert.equal(s.equal + s.changed + s.inserted, b.length);
}

test('identical inputs', () => {
  const a = u8(1, 2, 3, 4);
  const r = ByteDiff.diff(a, a.slice());
  check(a, a, r);
  assert.equal(r.identical, true);
  assert.deepEqual(kinds(r), ['equal']);
  assert.equal(r.stats.firstDiff, null);
  assert.equal(r.stats.equal, 4);
  assert.equal(r.mode, 'aligned');
  assert.equal(r.fallback, '');
});

test('empty inputs', () => {
  const e = new Uint8Array(0);
  let r = ByteDiff.diff(e, e);
  assert.deepEqual(r.ops, []);
  assert.equal(r.identical, true);
  r = ByteDiff.diff(e, u8(1, 2));
  check(e, u8(1, 2), r);
  assert.deepEqual(r.ops, [{ kind: 'insert', aStart: 0, aLen: 0, bStart: 0, bLen: 2 }]);
  assert.deepEqual(r.stats.firstDiff, { a: 0, b: 0 });
  r = ByteDiff.diff(u8(1, 2, 3), e);
  check(u8(1, 2, 3), e, r);
  assert.deepEqual(r.ops, [{ kind: 'delete', aStart: 0, aLen: 3, bStart: 0, bLen: 0 }]);
  assert.equal(r.stats.deleted, 3);
  r = ByteDiff.diff(e, e, { mode: 'positional' });
  assert.deepEqual(r.ops, []);
});

test('single replace in the middle', () => {
  const a = u8(1, 2, 3, 4, 5);
  const b = u8(1, 2, 9, 4, 5);
  const r = ByteDiff.diff(a, b);
  check(a, b, r);
  assert.deepEqual(kinds(r), ['equal', 'replace', 'equal']);
  assert.deepEqual(nonEq(r)[0], { kind: 'replace', aStart: 2, aLen: 1, bStart: 2, bLen: 1 });
  assert.deepEqual(r.stats, { equal: 4, changed: 1, inserted: 0, deleted: 0, differences: 1, firstDiff: { a: 2, b: 2 } });
  assert.equal(r.editDistance, 2);
});

test('insert', () => {
  const a = u8(1, 2, 3, 4);
  const b = u8(1, 2, 0xaa, 0xbb, 3, 4);
  const r = ByteDiff.diff(a, b);
  check(a, b, r);
  assert.deepEqual(nonEq(r), [{ kind: 'insert', aStart: 2, aLen: 0, bStart: 2, bLen: 2 }]);
  assert.equal(r.stats.inserted, 2);
  assert.equal(r.stats.equal, 4);
});

test('delete', () => {
  const a = u8(1, 2, 3, 4, 5, 6);
  const b = u8(1, 2, 6);
  const r = ByteDiff.diff(a, b);
  check(a, b, r);
  assert.deepEqual(nonEq(r), [{ kind: 'delete', aStart: 2, aLen: 3, bStart: 2, bLen: 0 }]);
  assert.equal(r.stats.deleted, 3);
});

test('changes at the start and at the end', () => {
  let a = u8(9, 2, 3, 4);
  let b = u8(8, 2, 3, 4);
  let r = ByteDiff.diff(a, b);
  check(a, b, r);
  assert.deepEqual(kinds(r), ['replace', 'equal']);
  assert.deepEqual(r.stats.firstDiff, { a: 0, b: 0 });

  a = u8(1, 2, 3, 4);
  b = u8(1, 2, 3, 4, 5, 6);
  r = ByteDiff.diff(a, b);
  check(a, b, r);
  assert.deepEqual(kinds(r), ['equal', 'insert']);
  assert.deepEqual(r.stats.firstDiff, { a: 4, b: 4 });

  a = u8(0, 0, 1, 2, 3);
  b = u8(1, 2, 3);
  r = ByteDiff.diff(a, b);
  check(a, b, r);
  assert.deepEqual(kinds(r), ['delete', 'equal']);

  a = u8(1, 2, 3, 7);
  b = u8(1, 2, 3, 8, 9);
  r = ByteDiff.diff(a, b);
  check(a, b, r);
  assert.deepEqual(kinds(r), ['equal', 'replace', 'insert']);
});

test('replace plus insert of a longer run', () => {
  const a = u8(1, 2, 0x10, 0x11, 3, 4);
  const b = u8(1, 2, 0x20, 0x21, 0x22, 0x23, 3, 4);
  const r = ByteDiff.diff(a, b);
  check(a, b, r);
  assert.deepEqual(kinds(r), ['equal', 'replace', 'insert', 'equal']);
  assert.equal(r.stats.changed, 2);
  assert.equal(r.stats.inserted, 2);
});

test('positional mode compares at the same offsets', () => {
  const a = u8(1, 2, 3, 4, 5);
  const b = u8(0, 1, 2, 3, 4, 5);
  const al = ByteDiff.diff(a, b);
  assert.deepEqual(kinds(al), ['insert', 'equal']);
  const r = ByteDiff.diff(a, b, { mode: 'positional' });
  check(a, b, r);
  assert.equal(r.mode, 'positional');
  assert.deepEqual(r.ops, [
    { kind: 'replace', aStart: 0, aLen: 5, bStart: 0, bLen: 5 },
    { kind: 'insert', aStart: 5, aLen: 0, bStart: 5, bLen: 1 },
  ]);
  const p2 = ByteDiff.diff(u8(1, 2, 3, 4), u8(1, 9, 3), { mode: 'positional' });
  check(u8(1, 2, 3, 4), u8(1, 9, 3), p2);
  assert.deepEqual(kinds(p2), ['equal', 'replace', 'equal', 'delete']);
  assert.equal(p2.editDistance, null);
});

test('random mutations: applying the ops to A reproduces B, and the script is no longer than the mutations', () => {
  const r = rng(12345);
  for (let iter = 0; iter < 300; iter++) {
    const n = (r() * 200) | 0;
    const alphabet = iter % 3 === 0 ? 2 : iter % 3 === 1 ? 4 : 256; // small alphabets give many spurious matches
    const a = new Uint8Array(n);
    for (let i = 0; i < n; i++) a[i] = (r() * alphabet) | 0;
    const b = Array.from(a);
    const edits = (r() * 8) | 0;
    let cost = 0;
    for (let e = 0; e < edits; e++) {
      const at = (r() * (b.length + 1)) | 0;
      const len = 1 + ((r() * 5) | 0);
      const what = r();
      if (what < 0.33) { b.splice(at, len); cost += len; }
      else if (what < 0.66) { b.splice(at, 0, ...Array.from({ length: len }, () => (r() * alphabet) | 0)); cost += len; }
      else { for (let i = 0; i < len && at + i < b.length; i++) b[at + i] = (r() * alphabet) | 0; cost += 2 * len; }
    }
    const bb = Uint8Array.from(b);
    const res = ByteDiff.diff(a, bb);
    check(a, bb, res);
    assert.equal(res.mode, 'aligned');
    assert.ok(res.editDistance <= cost, 'edit distance ' + res.editDistance + ' <= ' + cost);
    const pos = ByteDiff.diff(a, bb, { mode: 'positional' });
    check(a, bb, pos);
  }
});

test('1 MB input with 10 scattered edits is fast', (t) => {
  const r = rng(7);
  const a = randomBytes(1 << 20, r);
  const b = Array.from(a);
  // edits from the end so earlier offsets stay valid
  const spots = Array.from({ length: 10 }, (_, i) => ((i + 1) * 95000 + ((r() * 1000) | 0)));
  spots.sort((x, y) => y - x);
  spots.forEach((at, i) => {
    if (i % 3 === 0) b.splice(at, 3);
    else if (i % 3 === 1) b.splice(at, 0, 1, 2, 3, 4);
    else { b[at] ^= 0xff; b[at + 1] ^= 0xff; }
  });
  const bb = Uint8Array.from(b);
  const t0 = performance.now();
  const res = ByteDiff.diff(a, bb);
  const ms = performance.now() - t0;
  check(a, bb, res);
  assert.equal(res.mode, 'aligned');
  assert.equal(res.stats.differences, 10);
  assert.equal(res.stats.deleted, 12);
  assert.equal(res.stats.inserted, 12);
  assert.equal(res.stats.changed, 6);
  assert.ok(ms < 1500, '1 MB diff took ' + ms.toFixed(1) + ' ms');
  t.diagnostic('1 MB / 10 edits: ' + ms.toFixed(1) + ' ms');
});

test('1 MB of zeros with scattered edits (long repetitive snakes) stays bounded', (t) => {
  const a = new Uint8Array(1 << 20);
  const b = Array.from(a);
  for (let i = 9; i >= 0; i--) b.splice(i * 100000 + 50, i % 2 ? 2 : 0, 7, 7);
  const bb = Uint8Array.from(b);
  const t0 = performance.now();
  const res = ByteDiff.diff(a, bb);
  const ms = performance.now() - t0;
  check(a, bb, res);
  assert.ok(ms < 3000, 'took ' + ms.toFixed(1) + ' ms');
  t.diagnostic('1 MB zeros / 10 edits: ' + ms.toFixed(1) + ' ms, mode ' + res.mode);
});

test('worst case: fully different 200 KB inputs fall back to positional within a time bound', (t) => {
  const r = rng(99);
  const a = randomBytes(200 * 1024, r);
  const b = randomBytes(200 * 1024, r);
  const t0 = performance.now();
  const res = ByteDiff.diff(a, b);
  const ms = performance.now() - t0;
  check(a, b, res);
  assert.equal(res.mode, 'positional');
  assert.match(res.fallback, /compared byte by byte/);
  assert.ok(ms < 1500, 'worst case took ' + ms.toFixed(1) + ' ms');
  t.diagnostic('200 KB fully different: ' + ms.toFixed(1) + ' ms');
  // different lengths too
  const c = randomBytes(150 * 1024, r);
  const res2 = ByteDiff.diff(a, c);
  check(a, c, res2);
  assert.equal(res2.mode, 'positional');
  assert.equal(res2.stats.deleted, 50 * 1024);
});

test('maxD option forces the fallback', () => {
  const a = u8(1, 2, 3, 4, 5, 6, 7, 8);
  const b = u8(1, 9, 3, 9, 5, 9, 7, 9);
  const res = ByteDiff.diff(a, b, { maxD: 3 });
  check(a, b, res);
  assert.equal(res.mode, 'positional');
  assert.ok(res.fallback);
  const ok = ByteDiff.diff(a, b, { maxD: 8 });
  assert.equal(ok.mode, 'aligned');
  check(a, b, ok);
});

test('accepts arrays and ArrayBuffers', () => {
  const r = ByteDiff.diff([1, 2, 3], new Uint8Array([1, 3]).buffer);
  assert.deepEqual(nonEq(r), [{ kind: 'delete', aStart: 1, aLen: 1, bStart: 1, bLen: 0 }]);
});
