'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { server } = require('../server.js');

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
