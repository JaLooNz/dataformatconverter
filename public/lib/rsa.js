/*
 * RSA in plain JavaScript (BigInt, no dependencies).
 *
 * Keys: generation (Miller-Rabin over a small-prime sieve, crypto.getRandomValues), import of PEM / DER
 * (PKCS#1 RSAPrivateKey and RSAPublicKey, PKCS#8 PrivateKeyInfo, X.509 SubjectPublicKeyInfo), JWK, JSON
 * of hex fields, "n: .. e: .." text and bare modulus hex; export to the same formats with a minimal DER
 * encoder. Primitives: RSAEP / RSADP (CRT, blinding) and RSASP1 / RSAVP1 (RFC 8017 section 5).
 * Encryption: raw, PKCS#1 v1.5 (type 2), OAEP (hash, MGF1 hash and label selectable).
 * Signatures: raw, PKCS#1 v1.5 (DigestInfo for MD5 / SHA-1 / SHA-2 / SHA-3 / RIPEMD-160 / SM3, or 'none'),
 * PSS (salt length, hash, MGF1 hash, trailer byte) and ISO/IEC 9796-2 scheme 1 (total and partial
 * message recovery, implicit 'BC' or explicit 'xxCC' trailer) as used for EMV certificates.
 *
 * Data arguments are Uint8Arrays or hex strings (spaces, colons and 0x allowed). Functions throw an
 * Error (name 'RsaError') with a readable message on bad input; verify() returns { valid: false, reason }
 * for signatures that do not check. Hashes come from CryptoHash (public/lib/hashes.js), looked up when
 * first used. This is a tool for test keys: plain JavaScript is not a side-channel-safe implementation,
 * even though private operations are blinded and padding checks avoid early exits.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.RsaCrypto = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  class RsaError extends Error { constructor(m) { super(m); this.name = 'RsaError'; } }
  const fail = (m) => { throw new RsaError(m); };

  // ---------- bytes / hex / base64 ----------
  function hexToBytes(v, what, allowEmpty) {
    if (v instanceof Uint8Array) return v;
    if (Array.isArray(v) || (typeof ArrayBuffer !== 'undefined' && v instanceof ArrayBuffer)) return new Uint8Array(v);
    const s = String(v === undefined || v === null ? '' : v).replace(/0x/gi, '').replace(/[\s:,]/g, '');
    if (!/^[0-9a-fA-F]*$/.test(s)) fail((what || 'Value') + ': not hex');
    if (s.length % 2) fail((what || 'Value') + ': odd number of hex digits (' + s.length + ')');
    if (!s.length && !allowEmpty) fail((what || 'Value') + ': empty');
    const out = new Uint8Array(s.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
    return out;
  }
  const bytes = (v, what) => hexToBytes(v === undefined || v === null ? '' : v, what, true);
  function toHex(b) {
    let s = '';
    for (let i = 0; i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16);
    return s.toUpperCase();
  }
  function concat(...parts) {
    let n = 0;
    for (const p of parts) n += p.length;
    const o = new Uint8Array(n);
    let k = 0;
    for (const p of parts) { o.set(p, k); k += p.length; }
    return o;
  }
  function ctEqual(a, b) {
    if (a.length !== b.length) return false;
    let d = 0;
    for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
    return d === 0;
  }
  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  function b64encode(u8) {
    let s = '';
    for (let i = 0; i < u8.length; i += 3) {
      const a = u8[i], b = u8[i + 1], c = u8[i + 2];
      const n = (a << 16) | ((b || 0) << 8) | (c || 0);
      s += B64[n >> 18] + B64[(n >> 12) & 63] + (i + 1 < u8.length ? B64[(n >> 6) & 63] : '=') + (i + 2 < u8.length ? B64[n & 63] : '=');
    }
    return s;
  }
  function b64decode(str, what) {
    const s = String(str).replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
    if (!/^[A-Za-z0-9+/]*$/.test(s) || s.length % 4 === 1) fail((what || 'Value') + ': not valid base64');
    const out = new Uint8Array(Math.floor(s.length * 3 / 4));
    let bits = 0, acc = 0, k = 0;
    for (let i = 0; i < s.length; i++) {
      acc = (acc << 6) | B64.indexOf(s[i]); bits += 6;
      if (bits >= 8) { bits -= 8; out[k++] = (acc >> bits) & 255; }
    }
    return out;
  }
  const b64url = (u8) => b64encode(u8).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

  // ---------- BigInt helpers ----------
  function os2ip(u8) { return u8.length ? BigInt('0x' + toHex(u8)) : 0n; }
  function i2osp(x, len) {
    if (x < 0n) fail('Negative integer');
    let h = x.toString(16);
    if (h.length % 2) h = '0' + h;
    if (len === undefined) len = h.length / 2;
    if (h.length / 2 > len) fail('Integer too large for ' + len + ' bytes');
    return hexToBytes(h.padStart(len * 2, '0'), 'int', true);
  }
  const bitLength = (x) => (x === 0n ? 0 : x.toString(2).length);
  const byteLength = (x) => Math.ceil(bitLength(x) / 8);
  const mod = (a, m) => { const r = a % m; return r < 0n ? r + m : r; };
  function modPow(b, e, m) {
    if (m === 1n) return 0n;
    b = mod(b, m);
    if (e < 0n) fail('Negative exponent');
    if (e < 64n) {
      let r = 1n;
      while (e > 0n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; }
      return r;
    }
    // Fixed 4-bit window.
    const tbl = [1n, b];
    for (let i = 2; i < 16; i++) tbl.push((tbl[i - 1] * b) % m);
    const hex = e.toString(16);
    let r = 1n;
    for (let i = 0; i < hex.length; i++) {
      if (i) { r = (r * r) % m; r = (r * r) % m; r = (r * r) % m; r = (r * r) % m; }
      const w = parseInt(hex[i], 16);
      if (w) r = (r * tbl[w]) % m;
    }
    return r;
  }
  function gcd(a, b) { a = a < 0n ? -a : a; b = b < 0n ? -b : b; while (b) { [a, b] = [b, a % b]; } return a; }
  function modInv(a, m) {
    let [r0, r1] = [mod(a, m), m], [s0, s1] = [1n, 0n];
    while (r1) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [s0, s1] = [s1, s0 - q * s1]; }
    if (r0 !== 1n) fail('Value is not invertible');
    return mod(s0, m);
  }

  // ---------- randomness ----------
  function randomBytes(n, rng) {
    if (rng) { const r = rng(n); if (!(r instanceof Uint8Array) || r.length !== n) fail('Random source returned bad data'); return r; }
    const c = typeof globalThis !== 'undefined' && globalThis.crypto;
    if (!c || !c.getRandomValues) fail('No secure random source (crypto.getRandomValues) available');
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i += 65536) c.getRandomValues(out.subarray(i, Math.min(n, i + 65536)));
    return out;
  }
  function randomBelow(n, rng) { // uniform in [0, n)
    const len = byteLength(n), bits = bitLength(n);
    for (;;) {
      const b = randomBytes(len, rng);
      const extra = len * 8 - bits;
      if (extra) b[0] &= 0xff >> extra;
      const x = os2ip(b);
      if (x < n) return x;
    }
  }
  function nonZeroRandom(n, rng) {
    const out = randomBytes(n, rng);
    for (let i = 0; i < n; i++) while (out[i] === 0) out[i] = randomBytes(1, rng)[0];
    return out;
  }

  // ---------- hashes (CryptoHash from hashes.js) ----------
  function hashLib() {
    // eslint-disable-next-line no-undef
    if (typeof CryptoHash !== 'undefined') return CryptoHash;
    if (typeof require === 'function') return require('./hashes.js');
    fail('Hash library (hashes.js) is not loaded');
  }
  const HASHES = ['md5', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512', 'sha512-224', 'sha512-256',
    'sha3-224', 'sha3-256', 'sha3-384', 'sha3-512', 'sm3', 'ripemd160'];
  function normHash(name) {
    let s = String(name || '').toLowerCase().replace(/[\s_]/g, '');
    s = s.replace(/^sha-(?=\d)/, 'sha').replace(/^(sha512)\/(224|256)$/, '$1-$2').replace(/^sha3(\d{3})$/, 'sha3-$1');
    if (s === 'ripemd-160' || s === 'rmd160') s = 'ripemd160';
    if (HASHES.indexOf(s) < 0) fail('Unknown hash "' + name + '" (known: ' + HASHES.join(', ') + ')');
    return s;
  }
  function digest(name, data) {
    const r = hashLib().digest(normHash(name), data);
    if (r instanceof Uint8Array) return r;
    if (r && r.bytes instanceof Uint8Array) return r.bytes;
    if (r && r.error) fail(r.error);
    return hexToBytes(r && r.hex !== undefined ? r.hex : r, 'digest');
  }
  const HLEN = { md5: 16, sha1: 20, sha224: 28, sha256: 32, sha384: 48, sha512: 64, 'sha512-224': 28, 'sha512-256': 32,
    'sha3-224': 28, 'sha3-256': 32, 'sha3-384': 48, 'sha3-512': 64, sm3: 32, ripemd160: 20 };
  const hashLen = (name) => HLEN[normHash(name)];
  function mgf1(hash, seed, len) {
    const out = new Uint8Array(len);
    const h = hashLen(hash);
    const c = new Uint8Array(4);
    for (let i = 0, off = 0; off < len; i++, off += h) {
      c[0] = i >>> 24; c[1] = (i >>> 16) & 255; c[2] = (i >>> 8) & 255; c[3] = i & 255;
      const d = digest(hash, concat(seed, c));
      out.set(d.subarray(0, Math.min(h, len - off)), off);
    }
    return out;
  }

  // ---------- minimal DER ----------
  function derLen(n) {
    if (n < 128) return Uint8Array.of(n);
    const b = i2osp(BigInt(n));
    return concat(Uint8Array.of(0x80 | b.length), b);
  }
  const tlv = (tag, content) => concat(Uint8Array.of(tag), derLen(content.length), content);
  const derSeq = (...items) => tlv(0x30, concat(...items));
  function derInt(x) {
    let b = typeof x === 'bigint' ? i2osp(x) : Uint8Array.of(x);
    if (!b.length) b = Uint8Array.of(0);
    if (b[0] & 0x80) b = concat(Uint8Array.of(0), b);
    return tlv(0x02, b);
  }
  function derOid(str) {
    const p = str.split('.').map(Number);
    const out = [40 * p[0] + p[1]];
    for (let i = 2; i < p.length; i++) {
      let v = p[i]; const tmp = [v & 127];
      while ((v = Math.floor(v / 128)) > 0) tmp.unshift(0x80 | (v & 127));
      out.push(...tmp);
    }
    return tlv(0x06, Uint8Array.from(out));
  }
  function oidToString(c) {
    const parts = [];
    let v = 0;
    for (let i = 0; i < c.length; i++) {
      v = v * 128 + (c[i] & 127);
      if (!(c[i] & 0x80)) {
        if (!parts.length) { const a = v < 80 ? Math.floor(v / 40) : 2; parts.push(a, v - 40 * a); } else parts.push(v);
        v = 0;
      }
    }
    return parts.join('.');
  }
  const DER_NULL = Uint8Array.of(0x05, 0x00);
  // Parse one TLV at off; returns { tag, start, end, next, content }.
  function derRead(u8, off, what) {
    const bad = () => fail((what || 'DER') + ': malformed DER at offset ' + off);
    if (off + 2 > u8.length) bad();
    const tag = u8[off];
    if ((tag & 0x1f) === 0x1f) bad();
    let len = u8[off + 1], p = off + 2;
    if (len & 0x80) {
      const n = len & 0x7f;
      if (!n || n > 4 || p + n > u8.length) bad();
      len = 0;
      for (let i = 0; i < n; i++) len = len * 256 + u8[p++];
    }
    if (p + len > u8.length) bad();
    return { tag, start: p, end: p + len, next: p + len, content: u8.subarray(p, p + len) };
  }
  function derChildren(u8, what) {
    const out = [];
    for (let off = 0; off < u8.length;) { const t = derRead(u8, off, what); out.push(t); off = t.next; }
    return out;
  }
  function derExpect(t, tag, what) { if (!t || t.tag !== tag) fail(what + ': unexpected DER structure'); return t; }
  const derBig = (t, what) => { derExpect(t, 0x02, what); if (t.content.length && t.content[0] & 0x80) fail(what + ': negative INTEGER'); return os2ip(t.content); };

  const OID_RSA = '1.2.840.113549.1.1.1';
  const OID_PSS = '1.2.840.113549.1.1.10';

  // ---------- keys ----------
  const FIELDS = ['n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi'];
  function keyHex(key) {
    const o = {};
    for (const f of FIELDS) if (typeof key[f] === 'bigint') { let h = key[f].toString(16).toUpperCase(); if (h.length % 2) h = '0' + h; o[f] = h; }
    return o;
  }
  // Completes and checks a key from its BigInt fields.
  function makeKey(f, source) {
    let { n, e, d, p, q, dp, dq, qi } = f;
    if (p && q && !n) n = p * q;
    if (!n) fail('Key has no modulus');
    if (n < 3n || !(n & 1n)) fail('Modulus must be an odd number of at least 2 bits');
    if (p && q && p * q !== n) fail('Key: p * q does not equal n');
    if (p && q && p < q && qi === undefined) { [p, q] = [q, p]; }
    if (e === undefined && d === undefined) e = 65537n;
    if (p && q) {
      const lam = ((p - 1n) * (q - 1n)) / gcd(p - 1n, q - 1n);
      if (d === undefined && e !== undefined) d = modInv(e, lam);
      if (e === undefined && d !== undefined) e = modInv(d, lam);
      if (dp === undefined) dp = d % (p - 1n);
      if (dq === undefined) dq = d % (q - 1n);
      if (qi === undefined) qi = modInv(q, p);
    }
    const key = { n, e };
    if (d !== undefined) key.d = d;
    if (p && q) Object.assign(key, { p, q, dp, dq, qi });
    key.bits = bitLength(n);
    key.bytes = byteLength(n);
    key.isPrivate = d !== undefined;
    if (source) key.source = source;
    Object.defineProperty(key, 'toHex', { value: () => keyHex(key), enumerable: false });
    return key;
  }
  function publicOf(key) { key = asKey(key); return makeKey({ n: key.n, e: key.e }); }
  function asKey(k) {
    if (k && typeof k.n === 'bigint' && typeof k.bits === 'number') return k;
    return parseKey(k);
  }
  const bigField = (v, name) => {
    if (typeof v === 'bigint') return v;
    if (typeof v === 'number') return BigInt(v);
    let s = String(v).trim().replace(/^0x/i, '').replace(/[\s:]/g, '');
    if (s.length % 2) s = '0' + s;
    return os2ip(hexToBytes(s, 'Key field ' + name));
  };

  function parsePkcs1Private(der) {
    const seq = derChildren(derExpect(derRead(der, 0, 'RSAPrivateKey'), 0x30, 'RSAPrivateKey').content, 'RSAPrivateKey');
    if (seq.length < 9) fail('RSAPrivateKey: expected 9 integers, found ' + seq.length);
    const v = derBig(seq[0], 'RSAPrivateKey version');
    if (v > 1n) fail('RSAPrivateKey: unsupported version ' + v);
    const [n, e, d, p, q, dp, dq, qi] = seq.slice(1, 9).map((t, i) => derBig(t, 'RSAPrivateKey ' + FIELDS[i]));
    return { n, e, d, p, q, dp, dq, qi };
  }
  function parsePkcs1Public(der) {
    const seq = derChildren(derExpect(derRead(der, 0, 'RSAPublicKey'), 0x30, 'RSAPublicKey').content, 'RSAPublicKey');
    if (seq.length !== 2) fail('RSAPublicKey: expected modulus and exponent');
    return { n: derBig(seq[0], 'modulus'), e: derBig(seq[1], 'publicExponent') };
  }
  function algOid(t, what) {
    const a = derChildren(derExpect(t, 0x30, what).content, what);
    const oid = oidToString(derExpect(a[0], 0x06, what).content);
    if (oid !== OID_RSA && oid !== OID_PSS) fail(what + ': not an RSA key (algorithm ' + oid + ')');
    return oid;
  }
  function parseSpki(der) {
    const seq = derChildren(derExpect(derRead(der, 0, 'SubjectPublicKeyInfo'), 0x30, 'SubjectPublicKeyInfo').content, 'SubjectPublicKeyInfo');
    const oid = algOid(seq[0], 'SubjectPublicKeyInfo');
    const bs = derExpect(seq[1], 0x03, 'SubjectPublicKeyInfo').content;
    if (bs[0] !== 0) fail('SubjectPublicKeyInfo: unused bits in key');
    return { fields: parsePkcs1Public(bs.subarray(1)), oid };
  }
  function parsePkcs8(der) {
    const seq = derChildren(derExpect(derRead(der, 0, 'PrivateKeyInfo'), 0x30, 'PrivateKeyInfo').content, 'PrivateKeyInfo');
    if (seq[0] && seq[0].tag === 0x30 && seq[1] && seq[1].tag === 0x04) fail('Encrypted PKCS#8 keys are not supported (decrypt the key first)');
    derBig(seq[0], 'PrivateKeyInfo version');
    const oid = algOid(seq[1], 'PrivateKeyInfo');
    return { fields: parsePkcs1Private(derExpect(seq[2], 0x04, 'PrivateKeyInfo').content), oid };
  }
  function parseDer(der) {
    // Try each structure in turn; the first that parses wins.
    const tries = [
      ['pkcs8', (d) => parsePkcs8(d).fields], ['pkcs1', parsePkcs1Private],
      ['spki', (d) => parseSpki(d).fields], ['pkcs1-public', parsePkcs1Public],
    ];
    let first;
    for (const [name, fn] of tries) {
      try { const f = fn(der); return makeKey(f, name); } catch (e) {
        if (/Encrypted PKCS#8/.test(e.message)) throw e;
        if (!first) first = e;
      }
    }
    fail('Not an RSA key in DER (PKCS#1, PKCS#8 or SubjectPublicKeyInfo expected)');
  }
  function parseFieldsObject(o, source) {
    if (o.kty !== undefined) {
      if (o.kty !== 'RSA') fail('JWK: kty is "' + o.kty + '", not RSA');
      const g = (k) => (o[k] === undefined ? undefined : os2ip(b64decode(o[k], 'JWK ' + k)));
      return makeKey({ n: g('n'), e: g('e'), d: g('d'), p: g('p'), q: g('q'), dp: g('dp'), dq: g('dq'), qi: g('qi') }, 'jwk');
    }
    const alias = { modulus: 'n', exponent: 'e', publicexponent: 'e', privateexponent: 'd', prime1: 'p', prime2: 'q',
      exponent1: 'dp', exponent2: 'dq', coefficient: 'qi', coef: 'qi', iq: 'qi', u: 'qi', dmp1: 'dp', dmq1: 'dq', iqmp: 'qi' };
    const f = {};
    for (const k of Object.keys(o)) {
      const name = alias[k.toLowerCase()] || k.toLowerCase();
      if (FIELDS.indexOf(name) >= 0 && o[k] !== undefined && o[k] !== null && o[k] !== '') f[name] = bigField(o[k], name);
    }
    if (!f.n && !(f.p && f.q)) fail('Key: modulus (n) missing');
    return makeKey(f, source || 'json');
  }

  // parseKey(input, opts): PEM, DER (Uint8Array, hex or base64), JWK / JSON object or text, "n: .. e: .." text,
  // or a bare modulus in hex (exponent from opts.e, default 65537).
  function parseKey(input, opts) {
    opts = opts || {};
    if (input === undefined || input === null || input === '') fail('No key given');
    if (input instanceof Uint8Array) return parseDer(input);
    if (typeof input === 'object') return parseFieldsObject(input);
    const s = String(input).trim();
    const pem = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/.exec(s);
    if (pem) {
      const label = pem[1];
      if (/Proc-Type:\s*4,ENCRYPTED/i.test(pem[2]) || label === 'ENCRYPTED PRIVATE KEY') fail('Encrypted PEM keys are not supported (decrypt the key first)');
      const body = pem[2].replace(/^[A-Za-z-]+:.*$/gm, '');
      const der = b64decode(body, 'PEM body');
      if (label === 'RSA PRIVATE KEY') return makeKey(parsePkcs1Private(der), 'pkcs1');
      if (label === 'RSA PUBLIC KEY') return makeKey(parsePkcs1Public(der), 'pkcs1-public');
      if (label === 'PRIVATE KEY') return makeKey(parsePkcs8(der).fields, 'pkcs8');
      if (label === 'PUBLIC KEY') return makeKey(parseSpki(der).fields, 'spki');
      if (label === 'CERTIFICATE') fail('PEM is a certificate; paste the public key (PUBLIC KEY) instead');
      fail('Unsupported PEM type "' + label + '"');
    }
    if (/^\{[\s\S]*\}$/.test(s)) {
      let o;
      try { o = JSON.parse(s); } catch (e) { fail('Key JSON: ' + e.message); }
      return parseFieldsObject(o);
    }
    // "n: HEX  e: HEX" / "modulus=... exponent=..." text.
    const KV = /^\s*(n|e|d|p|q|dp|dq|qi|modulus|exponent|publicexponent|privateexponent|coefficient|coef)\s*[:=]\s*(.*)$/i;
    const lines = s.split(/[\r\n;]+/).filter((l) => l.trim());
    if (lines.length && KV.test(lines[0])) {
      const o = {};
      let last;
      for (const l of lines) {
        const m = KV.exec(l);
        if (m) { last = m[1]; o[last] = m[2]; } else if (last) o[last] += l; // value continued on the next line
      }
      return parseFieldsObject(o, 'fields');
    }
    const compact = s.replace(/0x/gi, '').replace(/[\s:]/g, '');
    if (/^[0-9a-fA-F]+$/.test(compact) && compact.length % 2 === 0) {
      const b = hexToBytes(compact, 'Key');
      if (b[0] === 0x30) { try { return parseDer(b); } catch (e) { if (/Encrypted/.test(e.message)) throw e; } }
      const e = opts.e !== undefined ? bigField(opts.e, 'e') : 65537n;
      return makeKey({ n: os2ip(b), e }, 'modulus');
    }
    if (/^[A-Za-z0-9+/=_\-\s]+$/.test(s)) return parseDer(b64decode(s, 'Key'));
    fail('Key format not recognised (PEM, DER hex/base64, JWK/JSON or modulus hex expected)');
  }

  function pkcs1PrivateDer(k) {
    if (!k.isPrivate || !k.p) fail('Export needs a private key with p and q (CRT values)');
    return derSeq(derInt(0), ...[k.n, k.e, k.d, k.p, k.q, k.dp, k.dq, k.qi].map(derInt));
  }
  const pkcs1PublicDer = (k) => derSeq(derInt(k.n), derInt(k.e));
  const algId = () => derSeq(derOid(OID_RSA), DER_NULL);
  function pem(label, der) {
    const b = b64encode(der).replace(/(.{64})/g, '$1\n').replace(/\n$/, '');
    return '-----BEGIN ' + label + '-----\n' + b + '\n-----END ' + label + '-----\n';
  }
  // exportKey(key, format, encoding): format 'pkcs1' | 'pkcs8' | 'spki' | 'pkcs1-public' | 'json' | 'jwk';
  // encoding 'pem' (string), 'der' (Uint8Array) or 'hex' (string). json / jwk return a JSON string.
  function exportKey(key, format, encoding) {
    key = asKey(key);
    format = String(format || 'spki').toLowerCase();
    encoding = String(encoding || 'pem').toLowerCase();
    if (format === 'json') return JSON.stringify(keyHex(key), null, 2);
    if (format === 'jwk') {
      const o = { kty: 'RSA' };
      for (const f of FIELDS) if (typeof key[f] === 'bigint' && (key.isPrivate || f === 'n' || f === 'e')) o[f] = b64url(i2osp(key[f]));
      return JSON.stringify(o, null, 2);
    }
    let der, label;
    if (format === 'pkcs1') { der = pkcs1PrivateDer(key); label = 'RSA PRIVATE KEY'; }
    else if (format === 'pkcs8') { der = derSeq(derInt(0), algId(), tlv(0x04, pkcs1PrivateDer(key))); label = 'PRIVATE KEY'; }
    else if (format === 'spki') { der = derSeq(algId(), tlv(0x03, concat(Uint8Array.of(0), pkcs1PublicDer(key)))); label = 'PUBLIC KEY'; }
    else if (format === 'pkcs1-public') { der = pkcs1PublicDer(key); label = 'RSA PUBLIC KEY'; }
    else fail('Unknown key format "' + format + '" (pkcs1, pkcs8, spki, pkcs1-public, json, jwk)');
    if (encoding === 'der') return der;
    if (encoding === 'hex') return toHex(der);
    if (encoding === 'pem') return pem(label, der);
    fail('Unknown encoding "' + encoding + '" (pem, der, hex)');
  }

  // Key consistency check and summary.
  function keyInfo(key) {
    key = asKey(key);
    const checks = [];
    const add = (name, ok) => checks.push({ name, ok });
    add('modulus is odd', (key.n & 1n) === 1n);
    if (key.e !== undefined) add('public exponent is odd and > 1', key.e > 1n && (key.e & 1n) === 1n);
    if (key.p) {
      add('p * q = n', key.p * key.q === key.n);
      add('p is probably prime', isProbablePrime(key.p, 8));
      add('q is probably prime', isProbablePrime(key.q, 8));
      add('dp = d mod (p - 1)', key.dp === key.d % (key.p - 1n));
      add('dq = d mod (q - 1)', key.dq === key.d % (key.q - 1n));
      add('qi * q = 1 mod p', (key.qi * key.q) % key.p === 1n);
      if (key.e !== undefined) {
        const lam = ((key.p - 1n) * (key.q - 1n)) / gcd(key.p - 1n, key.q - 1n);
        add('e * d = 1 mod lcm(p - 1, q - 1)', (key.e * key.d) % lam === 1n);
      }
    } else if (key.isPrivate && key.e !== undefined) {
      const m = 2n + (key.n >> 3n);
      add('private exponent inverts the public one (test value)', modPow(modPow(m, key.e, key.n), key.d, key.n) === m);
    }
    return {
      bits: key.bits, bytes: key.bytes, isPrivate: key.isPrivate, hasCrt: !!key.p, source: key.source,
      e: key.e !== undefined ? key.e.toString() : undefined, eHex: key.e !== undefined ? keyHex(key).e : undefined,
      checks, valid: checks.every((c) => c.ok),
    };
  }

  // ---------- key generation ----------
  const SMALL_PRIMES = (() => {
    const lim = 20000, sv = new Uint8Array(lim), out = [];
    for (let i = 3; i < lim; i += 2) if (!sv[i]) { out.push(i); for (let j = i * i; j < lim; j += 2 * i) sv[j] = 1; }
    return out;
  })();
  function millerRabin(n, rounds, rng) {
    if (n < 4n) return n === 2n || n === 3n;
    if (!(n & 1n)) return false;
    let d = n - 1n, s = 0;
    while (!(d & 1n)) { d >>= 1n; s++; }
    for (let i = 0; i < rounds; i++) {
      const a = 2n + randomBelow(n - 3n, rng);
      let x = modPow(a, d, n);
      if (x === 1n || x === n - 1n) continue;
      let ok = false;
      for (let r = 1; r < s; r++) { x = (x * x) % n; if (x === n - 1n) { ok = true; break; } }
      if (!ok) return false;
    }
    return true;
  }
  function isProbablePrime(n, rounds, rng) {
    if (n < 2n) return false;
    for (const p of SMALL_PRIMES.slice(0, 200)) { const bp = BigInt(p); if (n === bp) return true; if (n % bp === 0n) return false; }
    return millerRabin(n, rounds || 20, rng);
  }
  const mrRounds = (bits) => (bits >= 1536 ? 4 : bits >= 1024 ? 5 : bits >= 512 ? 7 : bits >= 256 ? 12 : 20);
  // Generator: yields after each Miller-Rabin test, returns a prime of exactly `bits` bits with the top two bits
  // set and gcd(e, p - 1) = 1.
  function* primeGen(bits, e, rng) {
    const W = 4096, rounds = mrRounds(bits);
    for (;;) {
      const b = randomBytes(Math.ceil(bits / 8), rng);
      const extra = b.length * 8 - bits;
      b[0] &= 0xff >> extra;
      let base = os2ip(b) | (3n << BigInt(bits - 2)) | 1n;
      const sieve = new Uint8Array(W);
      for (const p of SMALL_PRIMES) {
        const r = Number(base % BigInt(p));
        // base + 2i = 0 (mod p)  ->  i = -r / 2 (mod p)
        let i = ((p - r) % p) * ((p + 1) / 2) % p;
        for (; i < W; i += p) sieve[i] = 1;
      }
      for (let i = 0; i < W; i++) {
        if (sieve[i]) continue;
        const c = base + BigInt(2 * i);
        if (bitLength(c) !== bits) break;
        if (gcd(e, c - 1n) !== 1n) continue;
        const ok = millerRabin(c, rounds, rng);
        yield;
        if (ok) return c;
      }
    }
  }
  function* keyGen(bits, e, opts) {
    bits = Number(bits);
    if (!Number.isInteger(bits) || bits < 512 || bits > 4096) fail('Key size must be 512 to 4096 bits');
    e = e === undefined || e === null || e === '' ? 65537n : bigField(e, 'e');
    if (e < 3n || !(e & 1n)) fail('Public exponent must be odd and at least 3');
    if (bitLength(e) >= bits / 2) fail('Public exponent is too large for this key size');
    const rng = opts && opts.rng;
    const pb = Math.ceil(bits / 2), qb = bits - pb;
    for (;;) {
      const p = yield* primeGen(pb, e, rng);
      let q;
      do { q = yield* primeGen(qb, e, rng); } while (q === p);
      // |p - q| must not be tiny (FIPS 186-4 asks for > 2^(bits/2 - 100)).
      const diff = p > q ? p - q : q - p;
      if (bitLength(diff) <= Math.max(qb - 100, 16)) continue;
      const key = makeKey({ p: p > q ? p : q, q: p > q ? q : p, e }, 'generated');
      if (key.bits !== bits) continue;
      if (bitLength(key.d) <= pb) continue; // d must exceed 2^(bits/2)
      return key;
    }
  }
  function generate(bits, e, opts) {
    const g = keyGen(bits === undefined ? 2048 : bits, e, opts);
    for (;;) { const r = g.next(); if (r.done) return r.value; }
  }
  // Same as generate() but gives the event loop a turn every ~30 ms (for a browser UI). opts.onProgress(tests)
  // is called at each pause.
  async function generateAsync(bits, e, opts) {
    const g = keyGen(bits === undefined ? 2048 : bits, e, opts);
    let last = Date.now(), tests = 0;
    for (;;) {
      const r = g.next();
      if (r.done) return r.value;
      tests++;
      if (Date.now() - last > 30) {
        if (opts && typeof opts.onProgress === 'function') opts.onProgress(tests);
        await new Promise((res) => setTimeout(res, 0));
        last = Date.now();
      }
    }
  }

  // ---------- primitives (RFC 8017 section 5) ----------
  function needPrivate(key) { if (!key.isPrivate) fail('This operation needs a private key'); }
  function needPublic(key) { if (key.e === undefined) fail('This operation needs the public exponent'); }
  function rsaep(key, m) {
    needPublic(key);
    if (m < 0n || m >= key.n) fail('Message representative out of range (must be less than the modulus)');
    return modPow(m, key.e, key.n);
  }
  function rsadp(key, c, opts) {
    needPrivate(key);
    if (c < 0n || c >= key.n) fail('Ciphertext representative out of range (must be less than the modulus)');
    const blind = key.e !== undefined && !(opts && opts.noBlinding);
    let r, x = c;
    if (blind) {
      r = 2n + randomBelow(key.n - 3n);
      x = (c * modPow(r, key.e, key.n)) % key.n;
    }
    let m;
    if (key.p) {
      const m1 = modPow(x % key.p, key.dp, key.p), m2 = modPow(x % key.q, key.dq, key.q);
      const h = mod(key.qi * (m1 - m2), key.p);
      m = m2 + h * key.q;
    } else m = modPow(x, key.d, key.n);
    if (blind) m = (m * modInv(r, key.n)) % key.n;
    // Fault check: re-encrypting must give the input back.
    if (key.e !== undefined && modPow(m, key.e, key.n) !== c) fail('Private key operation failed its consistency check (key values do not match)');
    return m;
  }
  const rsasp1 = (key, m, opts) => { needPrivate(key); if (m < 0n || m >= key.n) fail('Message representative out of range (must be less than the modulus)'); return rsadp(key, m, opts); };
  const rsavp1 = (key, s) => { needPublic(key); if (s < 0n || s >= key.n) fail('Signature representative out of range (must be less than the modulus)'); return modPow(s, key.e, key.n); };

  const primitives = {
    encrypt: (key, data) => { key = asKey(key); return i2osp(rsaep(key, os2ip(bytes(data))), key.bytes); },
    decrypt: (key, data, opts) => { key = asKey(key); return i2osp(rsadp(key, os2ip(bytes(data)), opts), key.bytes); },
    sign: (key, data, opts) => { key = asKey(key); return i2osp(rsasp1(key, os2ip(bytes(data)), opts), key.bytes); },
    verify: (key, data) => { key = asKey(key); return i2osp(rsavp1(key, os2ip(bytes(data))), key.bytes); },
  };

  function inputBlock(key, data, what, exact) {
    const b = bytes(data, what);
    if (!b.length) fail(what + ' is empty');
    if (exact && b.length !== key.bytes) fail(what + ' must be ' + key.bytes + ' bytes (the modulus length), got ' + b.length);
    if (b.length > key.bytes) fail(what + ' is longer than the modulus (' + b.length + ' > ' + key.bytes + ' bytes)');
    return b;
  }

  // ---------- encryption ----------
  function schemeOf(opts, def) { return String((opts && (opts.scheme || opts.padding)) || def).toLowerCase().replace(/[\s_]/g, ''); }
  function encrypt(key, data, opts) {
    opts = opts || {};
    key = asKey(key);
    const k = key.bytes, m = bytes(data, 'Data');
    const scheme = schemeOf(opts, 'oaep');
    let em;
    if (scheme === 'raw' || scheme === 'none') {
      if (m.length > k) fail('Data is longer than the modulus (' + m.length + ' > ' + k + ' bytes)');
      em = m;
    } else if (scheme === 'pkcs1' || scheme === 'pkcs1v15' || scheme === 'pkcs1-v1_5') {
      if (m.length > k - 11) fail('Message too long for PKCS#1 v1.5 (max ' + (k - 11) + ' bytes for a ' + key.bits + '-bit key, got ' + m.length + ')');
      em = concat(Uint8Array.of(0, 2), nonZeroRandom(k - m.length - 3, opts.rng), Uint8Array.of(0), m);
    } else if (scheme === 'oaep') {
      const hash = normHash(opts.hash || 'sha1'), mgfHash = normHash(opts.mgf1Hash || hash);
      const hLen = hashLen(hash), label = bytes(opts.label, 'Label');
      if (k < 2 * hLen + 2) fail('Key too short for OAEP with ' + hash);
      if (m.length > k - 2 * hLen - 2) fail('Message too long for OAEP (max ' + (k - 2 * hLen - 2) + ' bytes with ' + hash + ', got ' + m.length + ')');
      const db = concat(digest(hash, label), new Uint8Array(k - m.length - 2 * hLen - 2), Uint8Array.of(1), m);
      const seed = opts.seed !== undefined ? bytes(opts.seed, 'Seed') : randomBytes(hLen, opts.rng);
      if (seed.length !== hLen) fail('OAEP seed must be ' + hLen + ' bytes');
      const dbMask = mgf1(mgfHash, seed, db.length);
      const mdb = db.map((v, i) => v ^ dbMask[i]);
      const sMask = mgf1(mgfHash, mdb, hLen);
      const mseed = seed.map((v, i) => v ^ sMask[i]);
      em = concat(Uint8Array.of(0), mseed, mdb);
    } else fail('Unknown encryption scheme "' + scheme + '" (raw, pkcs1, oaep)');
    return i2osp(rsaep(key, os2ip(em)), k);
  }
  function decrypt(key, data, opts) {
    opts = opts || {};
    key = asKey(key);
    needPrivate(key);
    const scheme = schemeOf(opts, 'oaep');
    const k = key.bytes;
    const c = inputBlock(key, data, 'Ciphertext', scheme !== 'raw' && scheme !== 'none');
    const em = i2osp(rsadp(key, os2ip(c)), k);
    if (scheme === 'raw' || scheme === 'none') return em;
    if (scheme === 'pkcs1' || scheme === 'pkcs1v15' || scheme === 'pkcs1-v1_5') {
      // Scan the whole block without early exit.
      let bad = (em[0] | (em[1] ^ 2)), sep = 0, found = 0;
      for (let i = 2; i < k; i++) {
        const z = em[i] === 0 ? 1 : 0;
        const first = z & (found ^ 1);
        sep = first ? i : sep;
        found |= z;
      }
      bad |= (found ^ 1) | (sep < 10 ? 1 : 0);
      if (bad) fail('Decryption error: PKCS#1 v1.5 padding is not valid (wrong key or not PKCS#1 v1.5)');
      return em.slice(sep + 1);
    }
    if (scheme === 'oaep') {
      const hash = normHash(opts.hash || 'sha1'), mgfHash = normHash(opts.mgf1Hash || hash);
      const hLen = hashLen(hash), label = bytes(opts.label, 'Label');
      if (k < 2 * hLen + 2) fail('Key too short for OAEP with ' + hash);
      const mseed = em.subarray(1, 1 + hLen), mdb = em.subarray(1 + hLen);
      const sMask = mgf1(mgfHash, mdb, hLen);
      const seed = mseed.map((v, i) => v ^ sMask[i]);
      const dbMask = mgf1(mgfHash, seed, mdb.length);
      const db = mdb.map((v, i) => v ^ dbMask[i]);
      const lh = digest(hash, label);
      let bad = em[0];
      for (let i = 0; i < hLen; i++) bad |= db[i] ^ lh[i];
      let one = -1, nonZero = 0;
      for (let i = hLen; i < db.length; i++) {
        const isOne = db[i] === 1 ? 1 : 0, isZero = db[i] === 0 ? 1 : 0;
        const first = isOne & (one < 0 ? 1 : 0) & (nonZero ^ 1);
        one = first ? i : one;
        nonZero |= (isZero ^ 1) & (isOne ^ 1) & (one < 0 ? 1 : 0);
      }
      bad |= nonZero | (one < 0 ? 1 : 0);
      if (bad) fail('Decryption error: OAEP padding is not valid (wrong key, hash, MGF1 hash or label)');
      return db.slice(one + 1);
    }
    fail('Unknown encryption scheme "' + scheme + '" (raw, pkcs1, oaep)');
  }

  // ---------- PKCS#1 v1.5 signatures ----------
  const HASH_OIDS = {
    md5: '1.2.840.113549.2.5', sha1: '1.3.14.3.2.26', sha224: '2.16.840.1.101.3.4.2.4', sha256: '2.16.840.1.101.3.4.2.1',
    sha384: '2.16.840.1.101.3.4.2.2', sha512: '2.16.840.1.101.3.4.2.3', 'sha512-224': '2.16.840.1.101.3.4.2.5',
    'sha512-256': '2.16.840.1.101.3.4.2.6', 'sha3-224': '2.16.840.1.101.3.4.2.7', 'sha3-256': '2.16.840.1.101.3.4.2.8',
    'sha3-384': '2.16.840.1.101.3.4.2.9', 'sha3-512': '2.16.840.1.101.3.4.2.10', ripemd160: '1.3.36.3.2.1',
    // SM3: OpenSSL writes the sm3WithRSAEncryption OID in the DigestInfo; the plain SM3 OID (1.2.156.10197.1.401)
    // is accepted when verifying too.
    sm3: '1.2.156.10197.1.504',
  };
  const HASH_OID_ALIASES = { '1.2.156.10197.1.401': 'sm3' };
  const digestInfo = (hash, h) => derSeq(derSeq(derOid(HASH_OIDS[hash]), DER_NULL), tlv(0x04, h));
  function parseDigestInfo(t) {
    try {
      const top = derRead(t, 0, 'DigestInfo');
      if (top.tag !== 0x30 || top.next !== t.length) return null;
      const seq = derChildren(top.content);
      const alg = derChildren(derExpect(seq[0], 0x30, 'DigestInfo').content);
      const oid = oidToString(derExpect(alg[0], 0x06, 'DigestInfo').content);
      const hash = Object.keys(HASH_OIDS).find((h) => HASH_OIDS[h] === oid) || HASH_OID_ALIASES[oid] || null;
      const params = !alg[1] ? 'absent' : alg[1].tag === 0x05 && !alg[1].content.length ? 'NULL' : 'tag ' + alg[1].tag.toString(16) + ': ' + toHex(alg[1].content);
      return { oid, hash, params, digest: toHex(derExpect(seq[1], 0x04, 'DigestInfo').content) };
    } catch (e) { return null; }
  }
  function messageHash(hash, data, opts) {
    const d = bytes(data, 'Data');
    if (opts.prehashed) {
      if (d.length !== hashLen(hash)) fail('Prehashed value must be ' + hashLen(hash) + ' bytes for ' + hash + ', got ' + d.length);
      return d;
    }
    return digest(hash, d);
  }
  function pkcs1Encode(key, t) {
    const k = key.bytes;
    if (t.length > k - 11) fail('Key too short: DigestInfo is ' + t.length + ' bytes, a ' + key.bits + '-bit key holds at most ' + (k - 11));
    const em = new Uint8Array(k).fill(0xff);
    em[0] = 0; em[1] = 1; em[k - t.length - 1] = 0; em.set(t, k - t.length);
    return em;
  }

  // ---------- PSS ----------
  function pssSaltLen(opt, hLen, emLen, verify) {
    if (opt === undefined || opt === null || opt === '' || opt === 'hash' || opt === 'digest') return hLen;
    if (opt === 'max') return emLen - hLen - 2;
    if (opt === 'auto') return verify ? -1 : emLen - hLen - 2;
    const n = Number(opt);
    if (!Number.isInteger(n) || n < 0) fail('Salt length must be a number, "hash", "max" or "auto"');
    return n;
  }
  function trailerByte(opts) {
    if (opts.trailer === undefined || opts.trailer === null || opts.trailer === '' || opts.trailer === 1) return 0xbc;
    const b = bytes(opts.trailer, 'Trailer');
    if (b.length !== 1) fail('PSS trailer must be one byte');
    return b[0];
  }
  function pssEncode(mHash, emBits, hash, mgfHash, sLen, trailer, salt) {
    const hLen = hashLen(hash), emLen = Math.ceil(emBits / 8);
    if (emLen < hLen + sLen + 2) fail('Key too short for PSS with ' + hash + ' and a ' + sLen + '-byte salt');
    if (salt.length !== sLen) fail('Salt must be ' + sLen + ' bytes');
    const H = digest(hash, concat(new Uint8Array(8), mHash, salt));
    const db = concat(new Uint8Array(emLen - sLen - hLen - 2), Uint8Array.of(1), salt);
    const mask = mgf1(mgfHash, H, db.length);
    for (let i = 0; i < db.length; i++) db[i] ^= mask[i];
    db[0] &= 0xff >> (8 * emLen - emBits);
    return concat(db, H, Uint8Array.of(trailer));
  }
  function pssVerify(mHash, em, emBits, hash, mgfHash, sLen, trailer) {
    const hLen = hashLen(hash), emLen = Math.ceil(emBits / 8);
    const no = (reason, extra) => Object.assign({ valid: false, reason }, extra);
    if (em.length !== emLen) return no('encoded message length mismatch');
    if (emLen < hLen + 2 + Math.max(sLen, 0)) return no('key too short for this hash and salt length');
    if (em[emLen - 1] !== trailer) return no('trailer byte is ' + toHex(em.subarray(emLen - 1)) + ', expected ' + toHex(Uint8Array.of(trailer)));
    const mdb = em.subarray(0, emLen - hLen - 1), H = em.subarray(emLen - hLen - 1, emLen - 1);
    const topMask = 0xff >> (8 * emLen - emBits);
    if (mdb[0] & ~topMask & 0xff) return no('leftmost bits of the encoded message are not zero');
    const mask = mgf1(mgfHash, H, mdb.length);
    const db = mdb.map((v, i) => v ^ mask[i]);
    db[0] &= topMask;
    let i = 0;
    while (i < db.length && db[i] === 0) i++;
    if (i >= db.length || db[i] !== 1) return no('padding separator (01) not found');
    const foundSalt = db.length - i - 1;
    if (sLen >= 0 && foundSalt !== sLen) return no('salt length is ' + foundSalt + ', expected ' + sLen, { saltLength: foundSalt });
    const salt = db.slice(i + 1);
    const H2 = digest(hash, concat(new Uint8Array(8), mHash, salt));
    const valid = ctEqual(H, H2);
    return { valid, reason: valid ? undefined : 'hash does not match', saltLength: foundSalt, salt: toHex(salt), H: toHex(H), computedH: toHex(H2) };
  }

  // ---------- ISO/IEC 9796-2 scheme 1 ----------
  // Hash identifiers for the explicit trailer 'xx CC' (ISO/IEC 10118).
  const ISO_HASH_ID = { ripemd160: 0x31, sha1: 0x33, sha256: 0x34, sha512: 0x35, sha384: 0x36, sha224: 0x38, 'sha512-224': 0x39, 'sha512-256': 0x3a };
  // Representative length: the whole modulus length when the bit length is a multiple of 8, otherwise one byte
  // less, so that the representative (starting 01xx xxxx) is always below n.
  const isoLen = (key) => (key.bits % 8 === 0 ? key.bytes : Math.floor(key.bits / 8));
  function isoTrailer(opts, hash) {
    const t = String(opts.trailer || 'implicit').toLowerCase();
    if (t === 'implicit' || t === 'bc') return Uint8Array.of(0xbc);
    if (t === 'explicit' || t === 'cc') {
      if (ISO_HASH_ID[hash] === undefined) fail('No ISO/IEC 10118 hash identifier for ' + hash + ' (use the implicit trailer)');
      return Uint8Array.of(ISO_HASH_ID[hash], 0xcc);
    }
    fail('ISO 9796-2 trailer must be "implicit" (BC) or "explicit" (xx CC)');
  }
  function isoSign(key, data, opts) {
    const hash = normHash(opts.hash || 'sha1'), hLen = hashLen(hash);
    const trailer = isoTrailer(opts, hash);
    const emLen = isoLen(key), cap = emLen - hLen - trailer.length - 1;
    if (cap < 1) fail('Key too short for ISO 9796-2 with ' + hash);
    let m1, m2, h;
    if (opts.prehashed) {
      h = bytes(data, 'Hash');
      if (h.length !== hLen) fail('Prehashed value must be ' + hLen + ' bytes for ' + hash);
      m1 = bytes(opts.recoverable, 'Recoverable part');
      if (m1.length > cap) fail('Recoverable part is longer than the capacity (' + cap + ' bytes)');
      m2 = new Uint8Array(0);
    } else {
      const m = bytes(data, 'Data');
      m1 = m.slice(0, cap); m2 = m.slice(m1.length);
      h = digest(hash, m);
    }
    const partial = opts.prehashed ? opts.partial !== false && m1.length === cap : m2.length > 0;
    let head;
    const padLen = cap - m1.length; // bytes of padding before the message (total recovery of a short message)
    if (padLen === 0) head = Uint8Array.of(partial ? 0x6a : 0x4a);
    else {
      if (partial) fail('Partial recovery needs a recoverable part that fills the capacity (' + cap + ' bytes)');
      head = new Uint8Array(padLen + 1).fill(0xbb);
      head[0] = 0x4b; head[padLen] = 0xba;
    }
    const x = concat(head, m1, h, trailer);
    const s = i2osp(rsasp1(key, os2ip(x)), key.bytes);
    return {
      signature: s, hex: toHex(s), scheme: 'iso9796-2', hash, representative: toHex(x), header: toHex(head.subarray(0, 1)),
      recovery: partial ? 'partial' : 'total', recoverable: toHex(m1), remainder: m2, remainderHex: toHex(m2), capacity: cap,
      hashValue: toHex(h), trailer: toHex(trailer),
    };
  }
  // Recovers and parses an ISO 9796-2 scheme 1 representative (no hash check).
  function isoParse(key, sig) {
    const s = inputBlock(key, sig, 'Signature', true);
    const emLen = isoLen(key);
    const xi = rsavp1(key, os2ip(s));
    if (bitLength(xi) > emLen * 8) return { ok: false, reason: 'recovered value is longer than the representative length', x: i2osp(xi, key.bytes) };
    const x = i2osp(xi, emLen);
    const out = { ok: false, x, representative: toHex(x), header: toHex(x.subarray(0, 1)) };
    if ((x[0] & 0xc0) !== 0x40) return Object.assign(out, { reason: 'header bits are not 01 (header ' + out.header + ')' });
    out.recovery = x[0] & 0x20 ? 'partial' : 'total';
    let start;
    if ((x[0] & 0x0f) === 0x0a) start = 1;
    else if ((x[0] & 0x0f) === 0x0b) {
      let i = 1;
      while (i < x.length && x[i] === 0xbb) i++;
      if (i >= x.length || x[i] !== 0xba) return Object.assign(out, { reason: 'padding (BB .. BA) not terminated' });
      start = i + 1;
    } else return Object.assign(out, { reason: 'header low nibble is not A or B (header ' + out.header + ')' });
    const last = x[x.length - 1];
    let tlen, hashId;
    if (last === 0xbc) tlen = 1;
    else if (last === 0xcc) { tlen = 2; hashId = x[x.length - 2]; }
    else return Object.assign(out, { reason: 'trailer is ' + toHex(Uint8Array.of(last)) + ', expected BC or xx CC' });
    out.trailer = toHex(x.subarray(x.length - tlen));
    out.hashId = hashId;
    out.start = start; out.tlen = tlen;
    out.ok = true;
    return out;
  }
  function isoVerify(key, data, sig, opts) {
    const p = isoParse(key, sig);
    const details = { scheme: 'iso9796-2', representative: p.representative, header: p.header, recovery: p.recovery, trailer: p.trailer };
    if (!p.ok) return { valid: false, reason: p.reason, details };
    let hash;
    if (p.hashId !== undefined) {
      hash = Object.keys(ISO_HASH_ID).find((h) => ISO_HASH_ID[h] === p.hashId);
      if (!hash) return { valid: false, reason: 'unknown hash identifier ' + toHex(Uint8Array.of(p.hashId)) + ' in trailer', details };
      if (opts.hash && normHash(opts.hash) !== hash) return { valid: false, reason: 'trailer names ' + hash + ' but ' + normHash(opts.hash) + ' was expected', details };
    } else hash = normHash(opts.hash || 'sha1');
    const hLen = hashLen(hash);
    const x = p.x, hEnd = x.length - p.tlen, hStart = hEnd - hLen;
    if (hStart < p.start) return { valid: false, reason: 'representative too short for ' + hash, details };
    const m1 = x.slice(p.start, hStart), h = x.slice(hStart, hEnd);
    const m2 = bytes(data, 'Remainder');
    if (p.recovery === 'total' && m2.length) return { valid: false, reason: 'total recovery signature, but a non-recoverable part was given', details };
    if (p.recovery === 'partial' && p.start !== 1) return { valid: false, reason: 'partial recovery with padding is not allowed', details };
    let computed, hashOk;
    if (opts.prehashed) { computed = bytes(data, 'Hash'); hashOk = ctEqual(computed, h); }
    else { computed = digest(hash, concat(m1, m2)); hashOk = ctEqual(computed, h); }
    Object.assign(details, { hash, recovered: toHex(m1), hashValue: toHex(h), computedHash: toHex(computed), hashOk, message: toHex(concat(m1, opts.prehashed ? new Uint8Array(0) : m2)) });
    return { valid: hashOk, reason: hashOk ? undefined : 'hash does not match (recovered part + remainder)', recovered: m1, recoveredHex: toHex(m1), details };
  }
  // Recover the message part of an ISO 9796-2 signature without a hash check needing the remainder.
  function recover(key, sig, opts) {
    key = asKey(key);
    opts = opts || {};
    const r = isoVerify(key, opts.remainder || '', sig, opts);
    return r;
  }

  // ---------- sign / verify ----------
  function sign(key, data, opts) {
    opts = opts || {};
    key = asKey(key);
    needPrivate(key);
    const scheme = schemeOf(opts, 'pkcs1');
    const k = key.bytes;
    if (scheme === 'raw' || scheme === 'none') {
      const m = bytes(data, 'Data');
      if (m.length > k) fail('Data is longer than the modulus (' + m.length + ' > ' + k + ' bytes)');
      const s = i2osp(rsasp1(key, os2ip(m), opts), k);
      return { signature: s, hex: toHex(s), scheme: 'raw' };
    }
    if (scheme === 'pkcs1' || scheme === 'pkcs1v15' || scheme === 'pkcs1-v1_5') {
      const hashName = String(opts.hash || 'sha256').toLowerCase();
      let t, hash;
      if (hashName === 'none') { t = bytes(data, 'Data'); hash = 'none'; }
      else { hash = normHash(hashName); if (!HASH_OIDS[hash]) fail('No DigestInfo OID for ' + hash); t = digestInfo(hash, messageHash(hash, data, opts)); }
      const em = pkcs1Encode(key, t);
      const s = i2osp(rsasp1(key, os2ip(em)), k);
      return { signature: s, hex: toHex(s), scheme: 'pkcs1', hash, encoded: toHex(em), digestInfo: hash === 'none' ? undefined : toHex(t) };
    }
    if (scheme === 'pss') {
      const hash = normHash(opts.hash || 'sha256'), mgfHash = normHash(opts.mgf1Hash || hash);
      const emBits = key.bits - 1, emLen = Math.ceil(emBits / 8);
      const sLen = pssSaltLen(opts.saltLength, hashLen(hash), emLen, false);
      const salt = opts.salt !== undefined ? bytes(opts.salt, 'Salt') : randomBytes(sLen, opts.rng);
      const em = pssEncode(messageHash(hash, data, opts), emBits, hash, mgfHash, sLen, trailerByte(opts), salt);
      const s = i2osp(rsasp1(key, os2ip(em)), k);
      return { signature: s, hex: toHex(s), scheme: 'pss', hash, mgf1Hash: mgfHash, saltLength: sLen, salt: toHex(salt), encoded: toHex(em) };
    }
    if (scheme === 'iso9796-2' || scheme === 'iso9796' || scheme === 'iso97962') return isoSign(key, data, opts);
    fail('Unknown signature scheme "' + scheme + '" (raw, pkcs1, pss, iso9796-2)');
  }
  function verify(key, data, sig, opts) {
    opts = opts || {};
    key = asKey(key);
    needPublic(key);
    const scheme = schemeOf(opts, 'pkcs1');
    const k = key.bytes;
    if (scheme === 'iso9796-2' || scheme === 'iso9796' || scheme === 'iso97962') return isoVerify(key, data, sig, opts);
    const s = inputBlock(key, sig, 'Signature', scheme !== 'raw' && scheme !== 'none');
    const em = i2osp(rsavp1(key, os2ip(s)), k);
    if (scheme === 'raw' || scheme === 'none') {
      const m = bytes(data, 'Data');
      const valid = m.length <= k && os2ip(m) === os2ip(em);
      return { valid, reason: valid ? undefined : 'recovered value differs from the data', details: { scheme: 'raw', recovered: toHex(em) } };
    }
    if (scheme === 'pkcs1' || scheme === 'pkcs1v15' || scheme === 'pkcs1-v1_5') {
      const details = { scheme: 'pkcs1', encoded: toHex(em) };
      let i = 2;
      while (i < k && em[i] === 0xff) i++;
      if (em[0] !== 0 || em[1] !== 1 || i >= k || em[i] !== 0 || i < 10) return { valid: false, reason: 'not a PKCS#1 v1.5 type 1 block (00 01 FF .. FF 00 expected)', details };
      const t = em.slice(i + 1);
      details.payload = toHex(t);
      const di = parseDigestInfo(t);
      if (di) details.digestInfo = di;
      let hashName = String(opts.hash || 'sha256').toLowerCase();
      if (hashName === 'auto') { if (!di || !di.hash) return { valid: false, reason: 'no known DigestInfo in the signature', details }; hashName = di.hash; }
      if (hashName === 'none') {
        const valid = ctEqual(t, bytes(data, 'Data'));
        details.hash = 'none';
        return { valid, reason: valid ? undefined : 'payload differs from the data', details };
      }
      const hash = normHash(hashName);
      details.hash = hash;
      const expected = digestInfo(hash, messageHash(hash, data, opts));
      details.expectedDigestInfo = toHex(expected);
      let valid = ctEqual(t, expected);
      if (!valid && hash === 'sm3' && di && di.hash === 'sm3' && di.params === 'NULL') valid = ctEqual(t, derSeq(derSeq(derOid('1.2.156.10197.1.401'), DER_NULL), tlv(0x04, messageHash(hash, data, opts))));
      let reason;
      if (!valid) reason = di && di.hash && di.hash !== hash ? 'signature uses ' + di.hash + ', not ' + hash : di ? 'hash does not match' : 'payload is not a DigestInfo';
      return { valid, reason, details };
    }
    if (scheme === 'pss') {
      const hash = normHash(opts.hash || 'sha256'), mgfHash = normHash(opts.mgf1Hash || hash);
      const emBits = key.bits - 1, emLen = Math.ceil(emBits / 8);
      const sLen = pssSaltLen(opts.saltLength === undefined ? 'auto' : opts.saltLength, hashLen(hash), emLen, true);
      const emT = emLen < k ? em.subarray(k - emLen) : em;
      if (emLen < k && em[0] !== 0) return { valid: false, reason: 'encoded message longer than emBits', details: { scheme: 'pss' } };
      const r = pssVerify(messageHash(hash, data, opts), emT, emBits, hash, mgfHash, sLen, trailerByte(opts));
      return { valid: r.valid, reason: r.reason, details: Object.assign({ scheme: 'pss', hash, mgf1Hash: mgfHash, encoded: toHex(emT) }, r, { valid: undefined, reason: undefined }) };
    }
    fail('Unknown signature scheme "' + scheme + '" (raw, pkcs1, pss, iso9796-2)');
  }

  // ---------- EMV ----------
  const EMV_FORMATS = { '02': 'Issuer Public Key Certificate', '03': 'Signed Static Application Data', '04': 'ICC Public Key Certificate',
    '05': 'Signed Dynamic Application Data', '11': 'CA/Issuer certificate (format 11)', '12': 'Issuer Public Key Certificate (ECC)',
    '14': 'ICC Public Key Certificate (ECC)', '95': 'Signed Dynamic Application Data (CDA)' };
  // RSA public operation on an EMV certificate / signed data and the basic layout check (EMV Book 2).
  function emvRecover(key, signature) {
    key = asKey(key);
    const s = bytes(signature, 'Signature');
    if (s.length !== key.bytes) fail('Signature must be ' + key.bytes + ' bytes (the key\'s modulus length), got ' + s.length);
    const x = i2osp(rsavp1(key, os2ip(s)), key.bytes);
    const header = x[0], trailer = x[x.length - 1], format = toHex(x.subarray(1, 2));
    const headerOk = header === 0x6a, trailerOk = trailer === 0xbc;
    const hashLenSha1 = 20;
    return {
      recovered: x, hex: toHex(x), header: toHex(x.subarray(0, 1)), headerOk, format, formatName: EMV_FORMATS[format] || 'unknown',
      trailer: toHex(x.subarray(x.length - 1)), trailerOk, valid: headerOk && trailerOk,
      hashResult: x.length > hashLenSha1 + 2 ? toHex(x.subarray(x.length - 1 - hashLenSha1, x.length - 1)) : undefined,
      data: toHex(x.subarray(1, Math.max(1, x.length - 1 - hashLenSha1))),
      reason: headerOk && trailerOk ? undefined : !headerOk ? 'header is ' + toHex(x.subarray(0, 1)) + ', expected 6A (wrong key or not a certificate)' : 'trailer is ' + toHex(x.subarray(x.length - 1)) + ', expected BC',
    };
  }

  return {
    generate, generateAsync, parseKey, exportKey, publicOf, keyInfo, keyHex,
    encrypt, decrypt, sign, verify, recover, emvRecover, primitives,
    isProbablePrime: (n, rounds) => isProbablePrime(typeof n === 'bigint' ? n : os2ip(bytes(n)), rounds),
    HASHES: HASHES.slice(), DIGESTINFO_HASHES: Object.keys(HASH_OIDS), ISO9796_HASH_IDS: Object.assign({}, ISO_HASH_ID),
    raw: { modPow, modInv, gcd, os2ip, i2osp, bitLength, mgf1, digestInfo, hexToBytes, toHex, b64encode, b64decode },
    RsaError,
  };
});
