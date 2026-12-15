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

const PORT = parseInt(process.env.PORT || '8080', 10);
const HOST = process.env.HOST || '0.0.0.0';
const MAX_BODY = parseInt(process.env.MAX_BODY_BYTES || String(10 * 1024 * 1024), 10);
const PUBLIC_DIR = path.join(__dirname, 'public');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.png': 'image/png',
};

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
  'Content-Security-Policy': "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'",
};

function send(res, status, body, headers) {
  res.writeHead(status, Object.assign({}, SECURITY_HEADERS, headers || {}));
  res.end(body);
}

function sendJson(res, status, obj) {
  send(res, status, JSON.stringify(obj), { 'Content-Type': 'application/json; charset=utf-8' });
}

function readBody(req) {
  return new Promise(function (resolve, reject) {
    const chunks = [];
    let size = 0;
    req.on('data', function (c) {
      size += c.length;
      if (size > MAX_BODY) {
        reject(Object.assign(new Error('Request body too large (max ' + MAX_BODY + ' bytes)'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', function () { resolve(Buffer.concat(chunks)); });
    req.on('error', reject);
  });
}

// Keep filenames safe for the Content-Disposition header.
function sanitizeFilename(name) {
  let n = String(name || '').replace(/[\/\\]/g, '_').replace(/[\x00-\x1f\x7f"]/g, '').trim();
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
  switch ((encoding || 'base64').toLowerCase()) {
    case 'base64': return Buffer.from(Codec.base64ToBytes(data));
    case 'hex': return Buffer.from(Codec.hexToBytes(data));
    case 'binary': return Buffer.from(Codec.binaryToBytes(data));
    case 'text':
    case 'utf8':
    case 'utf-8': return Buffer.from(String(data), 'utf8');
    default: throw Object.assign(new Error('Unsupported encoding: ' + encoding), { status: 400 });
  }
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
async function handleDownload(req, res, url) {
  const raw = await readBody(req);
  const ctype = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  const params = Object.fromEntries(url.searchParams);
  let payload;

  if (ctype === 'application/x-www-form-urlencoded') {
    Object.assign(params, Object.fromEntries(new URLSearchParams(raw.toString('utf8'))));
    payload = decodeData(params.data || '', params.encoding);
  } else if (ctype === 'application/json') {
    let body;
    try { body = JSON.parse(raw.toString('utf8') || '{}'); } catch (e) {
      throw Object.assign(new Error('Invalid JSON body'), { status: 400 });
    }
    Object.assign(params, body);
    payload = decodeData(body.data || '', body.encoding);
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
  });
}

function serveStatic(req, res, url) {
  let rel = decodeURIComponent(url.pathname);
  if (rel === '/') rel = '/index.html';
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
    const status = err.status || 400;
    if (!res.headersSent) sendJson(res, status, { error: err.message });
  }
});

if (require.main === module) {
  server.listen(PORT, HOST, function () {
    console.log('Web Decoder listening on http://' + HOST + ':' + PORT);
  });
  const shutdown = function () { server.close(function () { process.exit(0); }); };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

module.exports = { server, sanitizeFilename, contentDisposition };
