'use strict';
// Recent inputs history core (public/history.js createHistory), with a fake Web Storage.
const test = require('node:test');
const assert = require('node:assert');
const path = require('path');

const H = require(path.join(__dirname, '..', 'public', 'history.js'));

function fakeStorage(opts) {
  const o = opts || {};
  const m = new Map();
  const s = {
    writes: 0,
    getItem(k) { if (o.throwOnGet) throw new Error('SecurityError'); return m.has(k) ? m.get(k) : null; },
    setItem(k, v) {
      if (o.quota !== undefined && String(v).length > o.quota) { const e = new Error('QuotaExceededError'); e.name = 'QuotaExceededError'; throw e; }
      s.writes++;
      m.set(k, String(v));
    },
    removeItem(k) { s.writes++; m.delete(k); },
    get length() { return m.size; },
    raw: m,
  };
  return s;
}
function make(storageOpts) {
  let t = 1700000000000;
  const storage = fakeStorage(storageOpts);
  const h = H.createHistory({ storage, now: () => (t += 1000) });
  return { h, storage };
}
const text = (data, tab, extra) => Object.assign({ tab: tab || 'convert', kind: 'text', data, opts: { format: 'hex' } }, extra || {});

test('off by default: nothing is stored and add() writes nothing', () => {
  const { h, storage } = make();
  assert.strictEqual(h.isEnabled(), false);
  assert.deepStrictEqual(h.add(text('00 11 22')), { ok: false, reason: 'disabled' });
  assert.deepStrictEqual(h.list(), []);
  assert.strictEqual(storage.writes, 0);
  assert.strictEqual(storage.length, 0);
});

test('enable, add, list newest first; disable removes the key; clear empties', () => {
  const { h, storage } = make();
  assert.strictEqual(h.enable(), true);
  assert.strictEqual(h.isEnabled(), true);
  assert.ok(h.add(text('first')).ok);
  const r = h.add(text('second line\n  with   spaces', 'apdu'));
  assert.ok(r.ok);
  const l = h.list();
  assert.deepStrictEqual(l.map((e) => e.data), ['second line\n  with   spaces', 'first']);
  assert.strictEqual(l[0].preview, 'second line with spaces');
  assert.strictEqual(l[0].tab, 'apdu');
  assert.strictEqual(l[0].size, 'second line\n  with   spaces'.length);
  assert.ok(typeof l[0].time === 'number' && l[0].time > l[1].time);
  assert.ok(h.clear());
  assert.deepStrictEqual(h.list(), []);
  assert.strictEqual(h.isEnabled(), true);
  h.add(text('x'));
  assert.ok(h.disable());
  assert.strictEqual(storage.raw.has(H.KEY), false);
  assert.strictEqual(h.isEnabled(), false);
  assert.deepStrictEqual(h.list(), []);
});

test('preview is cut to about 60 characters', () => {
  const { h } = make();
  h.enable();
  h.add(text('A'.repeat(500)));
  const e = h.list()[0];
  assert.ok(e.preview.length <= 60);
  assert.strictEqual(e.data.length, 500);
});

test('at most 20 entries, oldest dropped', () => {
  const { h } = make();
  h.enable();
  for (let i = 0; i < 25; i++) h.add(text('entry ' + i));
  const l = h.list();
  assert.strictEqual(l.length, H.MAX_ENTRIES);
  assert.strictEqual(l[0].data, 'entry 24');
  assert.strictEqual(l[19].data, 'entry 5');
});

test('per-entry cap: larger text and binary are skipped as too large', () => {
  const { h } = make();
  h.enable();
  const r = h.add(text('a'.repeat(H.ENTRY_MAX + 1)));
  assert.strictEqual(r.ok, false);
  assert.strictEqual(r.reason, 'too-large');
  assert.strictEqual(h.add({ tab: 'hexeditor', kind: 'binary', data: new Uint8Array(H.ENTRY_MAX + 1) }).reason, 'too-large');
  assert.ok(h.add(text('a'.repeat(H.ENTRY_MAX))).ok);
  assert.strictEqual(h.list().length, 1);
});

test('total budget: oldest entries are dropped to stay under ~2 MB', () => {
  const { h, storage } = make();
  h.enable();
  for (let i = 0; i < 12; i++) assert.ok(h.add(text(String(i % 10).repeat(H.ENTRY_MAX - 10))).ok);
  const l = h.list();
  assert.ok(l.length < 12 && l.length >= 6, 'kept ' + l.length);
  assert.ok(storage.raw.get(H.KEY).length <= H.BUDGET);
  assert.strictEqual(l[0].data[0], '1'); // the newest (i = 11)
});

test('binary buffers are stored as base64 and round-trip', () => {
  const { h } = make();
  h.enable();
  const b = new Uint8Array(1000).map((_, i) => (i * 37) & 255);
  assert.ok(h.add({ tab: 'hexeditor', kind: 'binary', data: b, label: 'File x.bin', opts: { name: 'x.bin' } }).ok);
  const e = h.list()[0];
  assert.strictEqual(e.kind, 'binary');
  assert.strictEqual(e.data, Buffer.from(b).toString('base64'));
  assert.deepStrictEqual(Array.from(H.entryBytes(e)), Array.from(b));
  assert.strictEqual(e.size, 1000);
  assert.match(e.preview, /^00 25 4A 6F/);
  for (const n of [0, 1, 2, 3, 4, 5]) {
    const u = new Uint8Array(n).map((_, i) => 250 - i);
    assert.strictEqual(H.toBase64(u), Buffer.from(u).toString('base64'));
    assert.deepStrictEqual(Array.from(H.fromBase64(H.toBase64(u))), Array.from(u));
  }
});

test('pairs (Compare) are stored with both sides', () => {
  const { h } = make();
  h.enable();
  assert.ok(h.add({ tab: 'compare', kind: 'pair', data: { a: '00 11', b: '00 22' }, opts: { fmtA: 'auto', fmtB: 'hex' } }).ok);
  const e = h.list()[0];
  assert.deepStrictEqual(e.data, { a: '00 11', b: '00 22' });
  assert.strictEqual(e.size, 10);
  assert.match(e.preview, /^A: 00 11 \| B: 00 22$/);
});

test('identical consecutive entries are deduplicated (time refreshed)', () => {
  const { h } = make();
  h.enable();
  h.add(text('same'));
  const t0 = h.list()[0].time;
  const r = h.add(text('same'));
  assert.ok(r.ok && r.deduped);
  assert.strictEqual(h.list().length, 1);
  assert.ok(h.list()[0].time > t0);
  h.add(text('same', 'convert', { opts: { format: 'base64' } })); // different options: new entry
  h.add(text('other'));
  h.add(text('same'));
  assert.deepStrictEqual(h.list().map((e) => e.data), ['same', 'other', 'same', 'same']);
});

test('empty and invalid inputs are not stored', () => {
  const { h } = make();
  h.enable();
  assert.strictEqual(h.add(text('   \n ')).reason, 'empty');
  assert.strictEqual(h.add({ tab: 'convert', kind: 'text', data: 42 }).reason, 'invalid');
  assert.strictEqual(h.add({ tab: 'convert', kind: 'weird', data: 'x' }).reason, 'invalid');
  assert.strictEqual(h.add({ tab: 'hexeditor', kind: 'binary', data: new Uint8Array(0) }).reason, 'empty');
  assert.deepStrictEqual(h.list(), []);
});

test('deny-list: EMV crypto, Crypto (and Download) are never stored, even when add() is called directly', () => {
  const { h, storage } = make();
  h.enable();
  const before = storage.writes;
  assert.ok(H.DENY_TABS.includes('emvcrypto'));
  assert.ok(H.DENY_TABS.includes('crypto'));
  assert.ok(H.DENY_TABS.includes('download'));
  assert.ok(!H.ALLOW_TABS.includes('crypto'));
  for (const tab of ['emvcrypto', 'crypto', 'download', 'EMVCRYPTO', 'unknown', '', undefined, null, 7]) {
    assert.deepStrictEqual(h.add({ tab, kind: 'text', data: '0123456789ABCDEFFEDCBA9876543210' }), { ok: false, reason: 'denied' }, String(tab));
  }
  assert.strictEqual(h.add({ tab: 'emvcrypto', kind: 'binary', data: new Uint8Array([1, 2, 3]) }).reason, 'denied');
  assert.strictEqual(storage.writes, before);
  assert.doesNotMatch(storage.raw.get(H.KEY), /0123456789ABCDEF/);
  // Also when disabled the deny-list answers first.
  h.disable();
  assert.strictEqual(h.add({ tab: 'emvcrypto', kind: 'text', data: 'k' }).reason, 'denied');
  assert.strictEqual(H.isDenied('emvcrypto'), true);
  assert.strictEqual(H.isDenied('crypto'), true);
  assert.strictEqual(h.add({ tab: 'crypto', kind: 'binary', data: new Uint8Array([1, 2, 3]) }).reason, 'denied');
  assert.strictEqual(H.isDenied('convert'), false);
});

test('entries for denied tabs planted in storage are ignored', () => {
  const { h, storage } = make();
  storage.setItem(H.KEY, JSON.stringify({ v: 1, entries: [
    { id: 'a', tab: 'emvcrypto', kind: 'text', data: 'secret key', time: 1, size: 10, preview: 'secret key', opts: {} },
    { id: 'b', tab: 'convert', kind: 'text', data: 'ok', time: 2, size: 2, preview: 'ok', opts: {} },
  ] }));
  assert.deepStrictEqual(h.list().map((e) => e.id), ['b']);
  assert.strictEqual(h.get('a'), null);
});

test('corrupt JSON in storage: still enabled, list empty, next add repairs it', () => {
  for (const bad of ['{not json', 'null', '[]', '{"entries":"x"}', '{"entries":[1,"x",null,{"tab":"convert"}]}']) {
    const { h, storage } = make();
    storage.setItem(H.KEY, bad);
    assert.strictEqual(h.isEnabled(), true, bad);
    assert.deepStrictEqual(h.list(), [], bad);
    assert.ok(h.add(text('fresh')).ok, bad);
    assert.deepStrictEqual(h.list().map((e) => e.data), ['fresh']);
    assert.doesNotThrow(() => JSON.parse(storage.raw.get(H.KEY)));
  }
});

test('quota exceeded: oldest dropped to make room; a too-big entry leaves history unchanged', () => {
  const { h, storage } = make({ quota: 3000 });
  h.enable();
  for (let i = 0; i < 10; i++) assert.ok(h.add(text(String(i).repeat(500))).ok, 'add ' + i);
  const l = h.list();
  assert.ok(l.length >= 3 && l.length < 10, 'kept ' + l.length);
  assert.strictEqual(l[0].data[0], '9');
  const before = storage.raw.get(H.KEY);
  const r = h.add(text('z'.repeat(5000)));
  assert.deepStrictEqual(r, { ok: false, reason: 'storage' });
  assert.strictEqual(storage.raw.get(H.KEY), before);
});

test('storage unavailable (null or throwing) is handled', () => {
  const none = H.createHistory({ storage: null });
  assert.strictEqual(none.available(), false);
  assert.strictEqual(none.enable(), false);
  assert.strictEqual(none.isEnabled(), false);
  assert.strictEqual(none.add(text('x')).reason, 'disabled');
  assert.deepStrictEqual(none.list(), []);
  const { h } = make({ throwOnGet: true });
  assert.strictEqual(h.available(), false);
  assert.strictEqual(h.isEnabled(), false);
  assert.strictEqual(h.add(text('x')).reason, 'disabled');
  const full = H.createHistory({ storage: fakeStorage({ quota: 0 }) });
  assert.strictEqual(full.enable(), false);
  assert.strictEqual(full.isEnabled(), false);
});

test('remove() deletes one entry; options are limited to short strings', () => {
  const { h } = make();
  h.enable();
  h.add(text('one'));
  h.add(text('two', 'json', { opts: { format: 'x', big: 'y'.repeat(1000), num: 5 } }));
  const [two, one] = h.list();
  assert.deepStrictEqual(two.opts, { format: 'x' });
  assert.ok(h.remove(two.id));
  assert.deepStrictEqual(h.list().map((e) => e.id), [one.id]);
});

test('relTime and fmtSize', () => {
  const now = 1e12;
  assert.strictEqual(H.relTime(now - 5000, now), 'just now');
  assert.strictEqual(H.relTime(now - 60000, now), '1 minute ago');
  assert.strictEqual(H.relTime(now - 3 * 3600e3, now), '3 hours ago');
  assert.strictEqual(H.relTime(now - 2 * 86400e3, now), '2 days ago');
  assert.strictEqual(H.fmtSize(1), '1 byte');
  assert.strictEqual(H.fmtSize(2048), '2.0 KB');
});
