'use strict';
// Precache manifest generator (tools/build-precache.js) used by the service worker.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { buildManifest, listFiles, serialize, readVersion } = require('../tools/build-precache.js');

const PUBLIC = path.join(__dirname, '..', 'public');

function tmpCopy() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dfc-precache-'));
  fs.cpSync(PUBLIC, dir, { recursive: true });
  return dir;
}

test('manifest output is stable and sorted', () => {
  const a = buildManifest(PUBLIC, { version: '26.12.25' });
  const b = buildManifest(PUBLIC, { version: '26.12.25' });
  assert.strictEqual(serialize(a), serialize(b));
  assert.strictEqual(a.version, '26.12.25');
  assert.match(a.build, /^[0-9a-f]{16}$/);
  const keys = Object.keys(a.files);
  assert.deepStrictEqual(keys, [...keys].sort());
  for (const h of Object.values(a.files)) assert.match(h, /^[0-9a-f]{64}$/);
  // The cached variant (used by server.js) gives the same result.
  const cache = new Map();
  assert.strictEqual(serialize(buildManifest(PUBLIC, { version: '26.12.25', cache })), serialize(a));
  assert.strictEqual(serialize(buildManifest(PUBLIC, { version: '26.12.25', cache })), serialize(a));
});

test('hashes are sha-256 of the file bytes; sw.js and the manifest are not listed', () => {
  const m = buildManifest(PUBLIC, {});
  assert.strictEqual(m.version, 'dev');
  assert.strictEqual(m.files['app.js'], crypto.createHash('sha256').update(fs.readFileSync(path.join(PUBLIC, 'app.js'))).digest('hex'));
  assert.ok(!('sw.js' in m.files));
  assert.ok(!('precache.json' in m.files));
  assert.ok(!Object.keys(m.files).some((f) => f.split('/').some((p) => p.startsWith('.'))));
});

test('every file the page and the Kaitai worker load is precached', () => {
  const files = new Set(listFiles(PUBLIC));
  const html = fs.readFileSync(path.join(PUBLIC, 'index.html'), 'utf8');
  const refs = [...html.matchAll(/<(?:script|link)\b[^>]*\b(?:src|href)="([^"#?]+)"/g)].map((m) => m[1]);
  assert.ok(refs.includes('app.js') && refs.includes('pwa.js') && refs.includes('manifest.webmanifest'));
  for (const r of refs) assert.ok(files.has(r), 'index.html references ' + r);
  // Worker and its importScripts (relative to the worker).
  const structure = fs.readFileSync(path.join(PUBLIC, 'structure.js'), 'utf8');
  const workerUrl = structure.match(/WORKER_URL = '([^']+)'/)[1];
  assert.ok(files.has(workerUrl), workerUrl);
  const worker = fs.readFileSync(path.join(PUBLIC, workerUrl), 'utf8');
  const imports = worker.match(/importScripts\(([^)]*)\)/)[1].match(/'[^']+'/g).map((s) => s.slice(1, -1));
  assert.ok(imports.length >= 5);
  for (const f of imports) assert.ok(files.has(path.posix.join(path.posix.dirname(workerUrl), f)), 'worker imports ' + f);
  // Parsers the worker loads on demand.
  const index = require('../public/lib/kaitai/format-index.js');
  for (const f of Object.keys(index.files)) assert.ok(files.has('lib/kaitai/formats/' + f), 'format ' + f);
  // Web app manifest icons.
  const wm = JSON.parse(fs.readFileSync(path.join(PUBLIC, 'manifest.webmanifest'), 'utf8'));
  for (const i of wm.icons) assert.ok(files.has(i.src), 'icon ' + i.src);
});

test('build changes when any file or the version changes', () => {
  const dir = tmpCopy();
  try {
    const cache = new Map();
    const before = buildManifest(dir, { version: '1', cache });
    assert.notStrictEqual(buildManifest(dir, { version: '2' }).build, before.build);
    fs.appendFileSync(path.join(dir, 'lib', 'kaitai', 'formats', 'Bmp.js'), '\n// changed\n');
    const after = buildManifest(dir, { version: '1', cache });
    assert.notStrictEqual(after.build, before.build);
    assert.notStrictEqual(after.files['lib/kaitai/formats/Bmp.js'], before.files['lib/kaitai/formats/Bmp.js']);
    assert.strictEqual(after.files['app.js'], before.files['app.js']);
    fs.writeFileSync(path.join(dir, 'new.js'), '1');
    assert.ok('new.js' in buildManifest(dir, { version: '1', cache }).files);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI writes the manifest and --check detects a stale one', () => {
  const { execFileSync } = require('child_process');
  const dir = tmpCopy();
  const cli = path.join(__dirname, '..', 'tools', 'build-precache.js');
  const run = (args) => {
    try { execFileSync(process.execPath, [cli, '--public', dir].concat(args), { stdio: 'pipe' }); return 0; } catch (e) { return e.status; }
  };
  try {
    fs.rmSync(path.join(dir, 'precache.json'), { force: true });
    assert.strictEqual(run(['--check', '--version', '26.12.25']), 1);
    assert.strictEqual(run(['--version', '26.12.25']), 0);
    assert.strictEqual(readVersion(dir), '26.12.25');
    assert.strictEqual(run(['--check', '--version', '26.12.25']), 0);
    fs.appendFileSync(path.join(dir, 'style.css'), '\n');
    assert.strictEqual(run(['--check', '--version', '26.12.25']), 1);
    assert.notStrictEqual(run(['--version', 'bad version!']), 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
