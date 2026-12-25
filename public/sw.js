/*
 * Service worker: makes the app installable and usable offline.
 *
 * - install: fetch precache.json (bypassing the HTTP cache), download every listed file,
 *   check its SHA-256 against the manifest and store it in the cache "dfc-<build>".
 * - fetch: app files are served cache-first; /api/* and /healthz always go to the network
 *   and are never cached (nor is anything but same-origin GET).
 * - activate: delete caches of older builds.
 * - A new build waits until the page asks it to take over (message SKIP_WAITING, sent by
 *   the "Reload" button of the update banner in pwa.js).
 *
 * server.js replaces the build placeholder below with the build id of the files it serves,
 * so any change to an app file changes this script and the browser installs the new worker.
 */
'use strict';

const BUILD = '__PRECACHE_BUILD__';
const CACHE_PREFIX = 'dfc-';
const CACHE = CACHE_PREFIX + BUILD;
const SCOPE = new URL(self.registration.scope);
const MANIFEST = 'precache.json';
const PARALLEL = 8;

function hex(buf) {
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
}

async function precache() {
  const res = await fetch(new URL(MANIFEST, SCOPE), { cache: 'no-store' });
  if (!res.ok) throw new Error('precache manifest: HTTP ' + res.status);
  const manifestText = await res.text();
  const manifest = JSON.parse(manifestText);
  // The files changed between fetching sw.js and the manifest: fail, the browser retries later.
  if (!BUILD.startsWith('__') && manifest.build !== BUILD) throw new Error('precache manifest is for another build');
  const cache = await caches.open(CACHE);
  const queue = Object.keys(manifest.files);
  async function worker() {
    while (queue.length) {
      const rel = queue.shift();
      const url = new URL(rel, SCOPE);
      const r = await fetch(url, { cache: 'no-store' });
      if (!r.ok) throw new Error('precache ' + rel + ': HTTP ' + r.status);
      const digest = hex(await crypto.subtle.digest('SHA-256', await r.clone().arrayBuffer()));
      if (digest !== manifest.files[rel]) throw new Error('precache ' + rel + ': content changed during install');
      await cache.put(url, r);
    }
  }
  await Promise.all(Array.from({ length: PARALLEL }, worker));
  await cache.put(new URL(MANIFEST, SCOPE), new Response(manifestText, {
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  }));
}

self.addEventListener('install', (event) => {
  event.waitUntil(precache().catch(async (err) => {
    await caches.delete(CACHE);
    throw err;
  }));
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    for (const key of await caches.keys()) {
      if (key.startsWith(CACHE_PREFIX) && key !== CACHE) await caches.delete(key);
    }
    await self.clients.claim();
  })());
});

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'SKIP_WAITING') self.skipWaiting();
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== SCOPE.origin || !url.pathname.startsWith(SCOPE.pathname)) return;
  let rel = url.pathname.slice(SCOPE.pathname.length);
  // Server endpoints: network only, never cached.
  if (rel === 'healthz' || rel === 'api' || rel.startsWith('api/') || rel === 'sw.js') return;
  if (rel === '') rel = 'index.html';
  event.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const hit = await cache.match(new URL(rel, SCOPE));
    return hit || fetch(req);
  })());
});
