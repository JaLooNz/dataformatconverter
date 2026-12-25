'use strict';
/*
 * Web Decoder server: serves the static frontend and a download endpoint.
 * No third-party dependencies; requires Node.js 18+.
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const { URL, URLSearchParams } = require('url');
const Codec = require('./public/lib/codec.js');
const Precache = require('./tools/build-precache.js');

const PORT = parseInt(process.env.PORT || '8080', 10);
const HOST = process.env.HOST || '0.0.0.0';
function envInt(name, def) {
  const v = parseInt(process.env[name] || '', 10);
  return Number.isFinite(v) && v >= 0 ? v : def;
}
let MAX_BODY = envInt('MAX_BODY_BYTES', 10 * 1024 * 1024);
const REQUEST_TIMEOUT_MS = envInt('REQUEST_TIMEOUT_MS', 30000);
const HEADERS_TIMEOUT_MS = envInt('HEADERS_TIMEOUT_MS', 15000);
// After an oversize request is rejected, keep draining (and discarding) the
// client's upload for at most this long so it can read the 413 before close.
const LINGER_MS = 2000;
// PUBLIC_DIR serves the frontend from another folder (used by the e2e update test).
const PUBLIC_DIR = process.env.PUBLIC_DIR ? path.resolve(process.env.PUBLIC_DIR) : path.join(__dirname, 'public');
// Release version (yy.mm.dd), shown in the page and part of the service worker's build id.
// APP_VERSION (set at image build) wins over a version recorded in public/precache.json.
const APP_VERSION = process.env.APP_VERSION || Precache.readVersion(PUBLIC_DIR) || 'dev';

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.png': 'image/png',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
};

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
  'Content-Security-Policy': "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
};

function send(res, status, body, headers) {
  res.writeHead(status, Object.assign({}, SECURITY_HEADERS, headers || {}));
  res.end(body);
}

function sendJson(res, status, obj) {
  send(res, status, JSON.stringify(obj), { 'Content-Type': 'application/json; charset=utf-8' });
}

function httpError(status, message) {
  return Object.assign(new Error(message), { status: status });
}

function tooLargeError() {
  return Object.assign(httpError(413, 'Request body too large (max ' + MAX_BODY + ' bytes)'), { closeConnection: true });
}

/*
 * Discard whatever is left of the request body without buffering it, and make
 * sure the connection closes after the response has been flushed. Node would
 * otherwise destroy the socket right after the response while the client is
 * still uploading, which can turn into a TCP reset that eats the response; so
 * half-close instead and keep draining for a bounded time.
 */
function discardRemainingBody(req) {
  const sock = req.socket;
  req.removeAllListeners('data');
  req.on('data', function () {});
  req.on('error', function () {});
  req.resume();
  if (!sock || sock.__lingerPatched) return;
  sock.__lingerPatched = true;
  sock.destroySoon = function () {
    if (sock.destroyed) return;
    sock.end();
    const timer = setTimeout(function () { sock.destroy(); }, LINGER_MS);
    timer.unref();
    sock.once('close', function () { clearTimeout(timer); });
    sock.once('end', function () { sock.destroy(); });
    sock.resume();
  };
}

function readBody(req) {
  return new Promise(function (resolve, reject) {
    const declared = req.headers['content-length'];
    if (declared !== undefined && Number(declared) > MAX_BODY) {
      discardRemainingBody(req);
      return reject(tooLargeError());
    }
    let chunks = [];
    let size = 0;
    let done = false;
    req.on('data', function (c) {
      if (done) return;
      size += c.length;
      if (size > MAX_BODY) {
        done = true;
        chunks = null;
        discardRemainingBody(req);
        reject(tooLargeError());
        return;
      }
      chunks.push(c);
    });
    req.on('end', function () { if (!done) { done = true; resolve(Buffer.concat(chunks)); } });
    req.on('error', function () { if (!done) { done = true; reject(httpError(400, 'Request body could not be read')); } });
  });
}

// Keep filenames safe for the Content-Disposition header.
function sanitizeFilename(name) {
  // Drop path separators, control characters, quotes and bidi/zero-width controls
  // (e.g. U+202E can disguise "gpj.exe" as "exe.jpg").
  let n = String(name || '').replace(/[\/\\]/g, '_')
    .replace(/[\x00-\x1f\x7f"\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g, '').trim();
  if (!n || n === '.' || n === '..') n = 'data.bin';
  return n.slice(0, 200);
}

function contentDisposition(disposition, filename) {
  const type = disposition === 'inline' ? 'inline' : 'attachment';
  const ascii = filename.replace(/[^\x20-\x7e]/g, '_').replace(/[%;\\]/g, '_');
  const encoded = encodeURIComponent(filename).replace(/['()*]/g, function (c) {
    return '%' + c.charCodeAt(0).toString(16).toUpperCase();
  });
  return type + '; filename="' + ascii + '"; filename*=UTF-8\'\'' + encoded;
}

function decodeData(data, encoding) {
  try {
    return decodeDataInner(data, encoding);
  } catch (e) {
    // Decoding failures are caused by the client's input.
    if (!e.status) e.status = 400;
    throw e;
  }
}

function decodeDataInner(data, encoding) {
  switch (String(encoding || 'base64').toLowerCase()) {
    case 'base64': return Buffer.from(Codec.base64ToBytes(data));
    case 'hex': return Buffer.from(Codec.hexToBytes(data));
    case 'binary': return Buffer.from(Codec.binaryToBytes(data));
    case 'text':
    case 'utf8':
    case 'utf-8': return Buffer.from(String(data), 'utf8');
    default: throw httpError(400, 'Unsupported encoding: ' + String(encoding).slice(0, 50));
  }
}

const PARAM_KEYS = ['data', 'encoding', 'filename', 'disposition'];

// Copy only known keys into a prototype-less object (no prototype pollution).
function pickParams(target, source) {
  const out = target || Object.create(null);
  const get = typeof source.get === 'function' && typeof source.has === 'function'
    ? function (k) { return source.has(k) ? source.get(k) : undefined; }
    : function (k) { return Object.prototype.hasOwnProperty.call(source, k) ? source[k] : undefined; };
  PARAM_KEYS.forEach(function (k) {
    const v = get(k);
    if (v !== undefined) out[k] = v;
  });
  return out;
}

/*
 * POST /api/download
 * Query params (or form/JSON fields): filename, disposition=inline|attachment, encoding
 * Body:
 *   - application/x-www-form-urlencoded: fields data, encoding, filename, disposition
 *   - application/json: { data, encoding, filename, disposition }
 *   - anything else: raw bytes are echoed back
 * Response: application/octet-stream with Content-Disposition.
 */
/*
 * Only the app's own page (or a non-browser client such as curl) may use the
 * download endpoint. Browsers send Sec-Fetch-Site and/or Origin with form posts;
 * anything other than same-origin is refused, so other websites cannot make the
 * browser fetch files from this app or tie up the server.
 */
function isCrossSite(req) {
  // Modern browsers always send Sec-Fetch-Site; trust it when present. (With
  // Referrer-Policy: no-referrer the page's own form posts carry Origin: null.)
  const site = req.headers['sec-fetch-site'];
  if (site) return site !== 'same-origin' && site !== 'none';
  // Older browsers: fall back to Origin.
  const origin = req.headers.origin;
  if (origin) {
    if (origin === 'null') return true;
    let host;
    try { host = new URL(origin).host; } catch (e) { return true; }
    if (host.toLowerCase() !== String(req.headers.host || '').toLowerCase()) return true;
  }
  return false;
}

async function handleDownload(req, res, url) {
  if (isCrossSite(req)) {
    req.resume();
    return send(res, 403, JSON.stringify({ error: 'Cross-site requests are not allowed' }), {
      'Content-Type': 'application/json; charset=utf-8',
      Connection: 'close',
    });
  }
  const raw = await readBody(req);
  const ctype = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  const params = pickParams(null, url.searchParams);
  let payload;

  if (ctype === 'application/x-www-form-urlencoded') {
    pickParams(params, new URLSearchParams(raw.toString('utf8')));
    payload = decodeData(params.data || '', params.encoding);
  } else if (ctype === 'application/json') {
    let body;
    try { body = JSON.parse(raw.toString('utf8') || '{}'); } catch (e) {
      throw httpError(400, 'Invalid JSON body');
    }
    if (body === null || typeof body !== 'object' || Array.isArray(body)) {
      throw httpError(400, 'JSON body must be an object');
    }
    const fields = pickParams(null, body);
    pickParams(params, fields);
    payload = decodeData(fields.data || '', fields.encoding);
  } else {
    payload = raw;
  }

  const filename = sanitizeFilename(params.filename);
  const disposition = params.disposition === 'inline' ? 'inline' : 'attachment';
  send(res, 200, payload, {
    'Content-Type': 'application/octet-stream',
    'Content-Length': String(payload.length),
    'Content-Disposition': contentDisposition(disposition, filename),
    'Cache-Control': 'no-store',
    // If a browser ever renders the file, keep it in an opaque sandbox.
    'Content-Security-Policy': "sandbox; default-src 'none'",
  });
}

/*
 * Service worker support. The precache manifest is computed from the files actually served
 * (re-hashing only files whose size or mtime changed), so it can never be stale. Its build id
 * is stamped into sw.js: any change to an app file changes sw.js, and the browser installs
 * the new worker, which precaches the new files.
 */
const precacheCache = new Map();
function currentPrecache() {
  return Precache.buildManifest(PUBLIC_DIR, { version: APP_VERSION, cache: precacheCache });
}
const SW_BUILD_PLACEHOLDER = '__PRECACHE_BUILD__';

function sendRevalidated(req, res, type, body) {
  const buf = Buffer.from(body);
  res.writeHead(200, Object.assign({}, SECURITY_HEADERS, {
    'Content-Type': type,
    'Content-Length': buf.length,
    'Cache-Control': 'no-cache',
  }));
  res.end(req.method === 'HEAD' ? undefined : buf);
}

function servePwa(req, res, rel) {
  const manifest = currentPrecache();
  if (rel === '/' + Precache.MANIFEST_NAME) {
    return sendRevalidated(req, res, MIME['.json'], Precache.serialize(manifest));
  }
  let src;
  try { src = fs.readFileSync(path.join(PUBLIC_DIR, 'sw.js'), 'utf8'); } catch (e) {
    return send(res, 404, 'Not found', { 'Content-Type': 'text/plain' });
  }
  return sendRevalidated(req, res, MIME['.js'], src.split(SW_BUILD_PLACEHOLDER).join(manifest.build));
}

function serveStatic(req, res, url) {
  let rel;
  try { rel = decodeURIComponent(url.pathname); } catch (e) {
    throw httpError(400, 'Malformed percent-encoding in URL');
  }
  if (rel === '/') rel = '/index.html';
  if (rel === '/sw.js' || rel === '/' + Precache.MANIFEST_NAME) return servePwa(req, res, rel);
  const file = path.normalize(path.join(PUBLIC_DIR, rel));
  if (!file.startsWith(PUBLIC_DIR + path.sep)) return send(res, 403, 'Forbidden');
  fs.stat(file, function (err, st) {
    if (err || !st.isFile()) return send(res, 404, 'Not found', { 'Content-Type': 'text/plain' });
    res.writeHead(200, Object.assign({}, SECURITY_HEADERS, {
      'Content-Type': MIME[path.extname(file)] || 'application/octet-stream',
      'Content-Length': st.size,
      'Cache-Control': 'no-cache',
    }));
    if (req.method === 'HEAD') return res.end();
    fs.createReadStream(file).pipe(res);
  });
}

const server = http.createServer(async function (req, res) {
  let url;
  try {
    url = new URL(req.url, 'http://localhost');
  } catch (e) {
    return send(res, 400, 'Bad request');
  }
  try {
    if (url.pathname === '/healthz') return sendJson(res, 200, { status: 'ok' });
    if (url.pathname === '/api/download') {
      if (req.method !== 'POST') return send(res, 405, 'Method not allowed', { Allow: 'POST' });
      return await handleDownload(req, res, url);
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, 'Method not allowed', { Allow: 'GET, HEAD' });
    return serveStatic(req, res, url);
  } catch (err) {
    if (res.headersSent) { res.destroy(); return; }
    if (err && err.status) {
      const headers = { 'Content-Type': 'application/json; charset=utf-8' };
      if (err.closeConnection) headers.Connection = 'close';
      return send(res, err.status, JSON.stringify({ error: err.message }), headers);
    }
    console.error('Unhandled error for', req.method, url.pathname, err);
    sendJson(res, 500, { error: 'Internal server error' });
  }
});
server.requestTimeout = REQUEST_TIMEOUT_MS;
server.headersTimeout = HEADERS_TIMEOUT_MS;

if (require.main === module) {
  server.listen(PORT, HOST, function () {
    console.log('Web Decoder listening on http://' + HOST + ':' + PORT);
  });
  const shutdown = function () { server.close(function () { process.exit(0); }); };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

function setMaxBodyBytes(n) { MAX_BODY = n; }
function getMaxBodyBytes() { return MAX_BODY; }

module.exports = { server, currentPrecache, APP_VERSION, sanitizeFilename, contentDisposition, setMaxBodyBytes, getMaxBodyBytes };
