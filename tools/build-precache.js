#!/usr/bin/env node
'use strict';
/*
 * Precache manifest for the service worker (public/sw.js).
 *
 *   { "version": "26.12.25", "build": "<16 hex>", "files": { "app.js": "<sha-256 hex>", ... } }
 *
 * "files" lists every file under public/ (sorted, '/'-separated paths relative to public/),
 * except the service worker itself, the manifest and dotfiles. "build" is a hash of the
 * version and all file hashes, so it changes whenever any app file or the version changes.
 *
 * server.js computes this in memory from the files it actually serves (so it is never stale)
 * and stamps "build" into sw.js, which makes the browser install the new worker. Running this
 * script writes public/precache.json, used at image build to record the release version:
 *
 *   node tools/build-precache.js [--public DIR] [--version V] [--check]
 *
 * --version defaults to $APP_VERSION, then "dev". --check exits 1 when the file is missing or
 * stale instead of writing it.
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const MANIFEST_NAME = 'precache.json';
const EXCLUDE = new Set(['sw.js', MANIFEST_NAME]);

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

// Every precached file under dir, as sorted relative '/' paths.
function listFiles(dir) {
  const out = [];
  (function walk(sub) {
    for (const ent of fs.readdirSync(path.join(dir, sub), { withFileTypes: true })) {
      if (ent.name.startsWith('.')) continue;
      const rel = sub ? sub + '/' + ent.name : ent.name;
      if (ent.isDirectory()) walk(rel);
      else if (ent.isFile() && !EXCLUDE.has(rel)) out.push(rel);
    }
  })('');
  return out.sort();
}

/*
 * Build the manifest for dir. opts.cache (optional Map) is reused between calls: a file is
 * only re-hashed when its size or modification time changed.
 */
function buildManifest(dir, opts) {
  opts = opts || {};
  const version = String(opts.version || 'dev');
  const cache = opts.cache;
  const files = {};
  for (const rel of listFiles(dir)) {
    const abs = path.join(dir, rel);
    let hash;
    if (cache) {
      const st = fs.statSync(abs);
      const key = st.size + ':' + st.mtimeMs;
      const hit = cache.get(rel);
      if (hit && hit.key === key) hash = hit.hash;
      else {
        hash = sha256(fs.readFileSync(abs));
        cache.set(rel, { key, hash });
      }
    } else {
      hash = sha256(fs.readFileSync(abs));
    }
    files[rel] = hash;
  }
  const build = sha256(JSON.stringify({ version, files })).slice(0, 16);
  return { version, build, files };
}

function serialize(manifest) {
  return JSON.stringify(manifest, null, 2) + '\n';
}

// Version recorded in an existing manifest file, or undefined.
function readVersion(dir) {
  try {
    const v = JSON.parse(fs.readFileSync(path.join(dir, MANIFEST_NAME), 'utf8')).version;
    return typeof v === 'string' && v ? v : undefined;
  } catch (e) {
    return undefined;
  }
}

function main(argv) {
  let dir = path.join(__dirname, '..', 'public');
  let version = process.env.APP_VERSION || 'dev';
  let check = false;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--public') dir = path.resolve(argv[++i]);
    else if (argv[i] === '--version') version = argv[++i];
    else if (argv[i] === '--check') check = true;
    else throw new Error('unknown argument ' + argv[i]);
  }
  if (!/^[A-Za-z0-9._+-]{1,64}$/.test(version)) throw new Error('bad version ' + JSON.stringify(version));
  const text = serialize(buildManifest(dir, { version }));
  const file = path.join(dir, MANIFEST_NAME);
  if (check) {
    let cur = null;
    try { cur = fs.readFileSync(file, 'utf8'); } catch (e) { /* missing */ }
    if (cur !== text) {
      console.error(file + ' is missing or stale; run node tools/build-precache.js');
      return 1;
    }
    return 0;
  }
  fs.writeFileSync(file, text);
  const m = JSON.parse(text);
  console.log('Wrote ' + file + ': version ' + m.version + ', build ' + m.build + ', ' + Object.keys(m.files).length + ' files');
  return 0;
}

if (require.main === module) process.exitCode = main(process.argv.slice(2));

module.exports = { buildManifest, listFiles, serialize, readVersion, sha256, MANIFEST_NAME, EXCLUDE };
