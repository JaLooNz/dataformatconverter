'use strict';
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
// Small body limit for the oversize tests (read by server.js at require time).
process.env.MAX_BODY_BYTES = '4096';
const { server, getMaxBodyBytes } = require('../server.js');

let base;
test.before(() => new Promise((r) => server.listen(0, '127.0.0.1', () => {
  base = 'http://127.0.0.1:' + server.address().port;
  r();
})));
test.after(() => new Promise((r) => server.close(r)));

test('serves index and static assets', async () => {
  const res = await fetch(base + '/');
  assert.strictEqual(res.status, 200);
  assert.match(res.headers.get('content-type'), /text\/html/);
  assert.match(await res.text(), /Data Format Converter/);
  assert.strictEqual((await fetch(base + '/lib/codec.js')).status, 200);
  assert.strictEqual((await fetch(base + '/../server.js')).status, 404);
  // Encoded traversal that URL parsing does not normalise
  const status = await new Promise((resolve, reject) => {
    require('http').get(base + '/..%2fserver.js', (r) => { r.resume(); resolve(r.statusCode); }).on('error', reject);
  });
  assert.strictEqual(status, 403);
});

test('healthz', async () => {
  const res = await fetch(base + '/healthz');
  assert.deepStrictEqual(await res.json(), { status: 'ok' });
});

test('download raw body as attachment', async () => {
  const res = await fetch(base + '/api/download?filename=out.bin', {
    method: 'POST', body: Buffer.from([0, 1, 2, 255]), headers: { 'Content-Type': 'application/octet-stream' },
  });
  assert.strictEqual(res.status, 200);
  assert.strictEqual(res.headers.get('content-type'), 'application/octet-stream');
  assert.match(res.headers.get('content-disposition'), /^attachment; filename="out.bin"/);
  assert.deepStrictEqual(Buffer.from(await res.arrayBuffer()), Buffer.from([0, 1, 2, 255]));
});

test('download form post inline with base64', async () => {
  const body = new URLSearchParams({ data: 'SGVsbG8=', encoding: 'base64', filename: 'hi "there".txt', disposition: 'inline' });
  const res = await fetch(base + '/api/download', { method: 'POST', body });
  assert.strictEqual(res.status, 200);
  assert.match(res.headers.get('content-disposition'), /^inline; filename="hi there.txt"; filename\*=UTF-8''hi%20there.txt$/);
  assert.strictEqual(await res.text(), 'Hello');
});

test('download json body with hex and unicode filename', async () => {
  const res = await fetch(base + '/api/download', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ data: 'CAFE', encoding: 'hex', filename: 'café.bin' }),
  });
  assert.strictEqual(res.status, 200);
  assert.match(res.headers.get('content-disposition'), /filename\*=UTF-8''caf%C3%A9\.bin/);
  assert.deepStrictEqual(Buffer.from(await res.arrayBuffer()), Buffer.from([0xca, 0xfe]));
});

test('download rejects bad input and wrong method', async () => {
  const bad = await fetch(base + '/api/download', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"data":"XYZ","encoding":"hex"}',
  });
  assert.strictEqual(bad.status, 400);
  assert.strictEqual((await fetch(base + '/api/download')).status, 405);
});

// Sends a request with http.request; resolves with { status, headers, body }
// as soon as a full response arrives, even if the upload is still in flight.
function rawRequest(path, opts, writeBody) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const req = http.request(base + path, opts, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        settled = true;
        resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') });
        req.destroy();
      });
    });
    req.on('error', (e) => { if (!settled) reject(e); });
    writeBody(req);
  });
}

test('body limit is configurable via env', () => {
  assert.strictEqual(getMaxBodyBytes(), 4096);
});

test('oversize streamed body gets 413 JSON', async () => {
  const chunk = Buffer.alloc(1024, 0x41);
  const res = await rawRequest('/api/download', {
    method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, // chunked, no Content-Length
  }, (req) => {
    let sent = 0;
    const pump = () => {
      while (sent < 64 && !req.destroyed) {
        sent++;
        if (!req.write(chunk)) return req.once('drain', pump);
      }
      if (!req.destroyed) req.end();
    };
    pump();
  });
  assert.strictEqual(res.status, 413);
  assert.match(res.headers['content-type'], /application\/json/);
  assert.strictEqual(res.headers.connection, 'close');
  assert.match(JSON.parse(res.body).error, /too large/);
});

test('declared Content-Length over the limit gets 413 JSON early', async () => {
  const res = await rawRequest('/api/download', {
    method: 'POST', headers: { 'Content-Type': 'application/octet-stream', 'Content-Length': String(10 * 1024 * 1024) },
  }, (req) => { req.write(Buffer.alloc(100)); });
  assert.strictEqual(res.status, 413);
  assert.strictEqual(res.headers.connection, 'close');
  assert.match(JSON.parse(res.body).error, /too large/);
});

test('server still serves requests after oversize rejections', async () => {
  const res = await fetch(base + '/healthz');
  assert.strictEqual(res.status, 200);
});

test('non-object JSON bodies give 400', async () => {
  for (const body of ['null', '[]', '"x"', '42']) {
    const res = await fetch(base + '/api/download', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body });
    assert.strictEqual(res.status, 400, body);
    assert.ok(JSON.parse(await res.text()).error, body);
  }
});

test('__proto__ keys do not change behaviour', async () => {
  const res = await fetch(base + '/api/download', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: '{"__proto__":{"filename":"evil.txt","disposition":"inline","data":"SGk=","encoding":"base64"},"data":"CAFE","encoding":"hex"}',
  });
  assert.strictEqual(res.status, 200);
  assert.match(res.headers.get('content-disposition'), /^attachment; filename="data.bin"/);
  assert.deepStrictEqual(Buffer.from(await res.arrayBuffer()), Buffer.from([0xca, 0xfe]));
  assert.strictEqual(({}).filename, undefined);

  const form = await fetch(base + '/api/download?__proto__=x', { method: 'POST', body: new URLSearchParams({ __proto__: 'y', data: 'SGk=' }) });
  assert.strictEqual(form.status, 200);
  assert.strictEqual(await form.text(), 'Hi');
});

test('malformed percent-encoding gives 400 without paths', async () => {
  const res = await new Promise((resolve, reject) => {
    http.get(base + '/%E0%A4%A', (r) => {
      let b = ''; r.on('data', (c) => { b += c; }); r.on('end', () => resolve({ status: r.statusCode, body: b }));
    }).on('error', reject);
  });
  assert.strictEqual(res.status, 400);
  assert.ok(!res.body.includes('/home'), res.body);
  assert.ok(!res.body.includes(__dirname), res.body);
  assert.match(JSON.parse(res.body).error, /percent-encoding/);
});


test('download rejects cross-site requests but allows same-origin and curl-like clients', async () => {
  const body = new URLSearchParams({ data: 'SGk=', filename: 'a.bin' });
  const cross = await fetch(base + '/api/download', { method: 'POST', body, headers: { 'Sec-Fetch-Site': 'cross-site' } });
  assert.strictEqual(cross.status, 403);
  const sameSite = await fetch(base + '/api/download', { method: 'POST', body, headers: { 'Sec-Fetch-Site': 'same-site' } });
  assert.strictEqual(sameSite.status, 403);
  const foreign = await fetch(base + '/api/download', { method: 'POST', body, headers: { Origin: 'http://evil.example' } });
  assert.strictEqual(foreign.status, 403);
  const nullOrigin = await fetch(base + '/api/download', { method: 'POST', body, headers: { Origin: 'null' } });
  assert.strictEqual(nullOrigin.status, 403);
  const same = await fetch(base + '/api/download', { method: 'POST', body, headers: { 'Sec-Fetch-Site': 'same-origin', Origin: 'null' } });
  assert.strictEqual(same.status, 200);
  assert.match(same.headers.get('content-security-policy'), /sandbox/);
  const plain = await fetch(base + '/api/download', { method: 'POST', body });
  assert.strictEqual(plain.status, 200);
});

test('crafted base64 padding does not block the server', async () => {
  const data = 'A' + '='.repeat(4000) + '!'; // under the 4096-byte test limit
  const t0 = Date.now();
  const res = await fetch(base + '/api/download', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ data }) });
  assert.strictEqual(res.status, 400);
  assert.ok(Date.now() - t0 < 1000, 'took ' + (Date.now() - t0) + ' ms');
});

test('bidi control characters are removed from filenames', async () => {
  const res = await fetch(base + '/api/download?filename=' + encodeURIComponent('invoice\u202Efdp.exe'), {
    method: 'POST', body: Buffer.from([1]), headers: { 'Content-Type': 'application/octet-stream' },
  });
  assert.match(res.headers.get('content-disposition'), /filename="invoicefdp.exe"/);
});

test('service worker, precache manifest and web app manifest are revalidated', async () => {
  const { currentPrecache, APP_VERSION } = require('../server.js');
  const sw = await fetch(base + '/sw.js');
  assert.strictEqual(sw.status, 200);
  assert.match(sw.headers.get('content-type'), /^text\/javascript/);
  assert.strictEqual(sw.headers.get('cache-control'), 'no-cache');
  assert.strictEqual(sw.headers.get('service-worker-allowed'), null);
  const swText = await sw.text();
  const build = currentPrecache().build;
  assert.ok(swText.includes("const BUILD = '" + build + "'"), 'build id stamped into sw.js');
  assert.ok(!swText.includes('__PRECACHE_BUILD__'));

  const pc = await fetch(base + '/precache.json');
  assert.strictEqual(pc.status, 200);
  assert.match(pc.headers.get('content-type'), /^application\/json/);
  assert.strictEqual(pc.headers.get('cache-control'), 'no-cache');
  const m = await pc.json();
  assert.strictEqual(m.build, build);
  assert.strictEqual(m.version, APP_VERSION);
  assert.ok(m.files['index.html'] && m.files['lib/kaitai/structure-worker.js']);
  assert.strictEqual((await fetch(base + '/precache.json', { method: 'HEAD' })).status, 200);

  const wm = await fetch(base + '/manifest.webmanifest');
  assert.strictEqual(wm.status, 200);
  assert.match(wm.headers.get('content-type'), /^application\/manifest\+json/);
  assert.strictEqual(wm.headers.get('cache-control'), 'no-cache');
  const manifest = await wm.json();
  assert.strictEqual(manifest.name, 'Data Format Converter');
  assert.strictEqual(manifest.display, 'standalone');

  const idx = await fetch(base + '/');
  assert.strictEqual(idx.headers.get('cache-control'), 'no-cache');
  const png = await fetch(base + '/icons/icon-192.png');
  assert.strictEqual(png.headers.get('content-type'), 'image/png');
  assert.deepStrictEqual([...new Uint8Array(await png.arrayBuffer()).slice(0, 4)], [0x89, 0x50, 0x4e, 0x47]);
});
