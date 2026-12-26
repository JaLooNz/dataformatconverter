/*
 * Cryptographic hash functions in plain synchronous JavaScript (no dependencies, no WebCrypto), so
 * the browser (also over plain HTTP) and Node give the same answers. Browser: window.CryptoHash;
 * Node: require().
 *
 *   CryptoHash.list() -> [{ id, name, outLen, blockLen, xof? }]
 *   CryptoHash.digest(id, u8, { outLen }?) -> Uint8Array
 *       ids: md5, sha1, sha224, sha256, sha384, sha512, sha512-224, sha512-256,
 *            sha3-224, sha3-256, sha3-384, sha3-512, shake128, shake256, sm3, ripemd160
 *       shake128 / shake256 are XOFs: opts.outLen bytes, default 16 / 32 (same defaults as OpenSSL).
 *   CryptoHash.create(id, { outLen }?) -> { update(u8) -> this, digest() -> Uint8Array }
 *   CryptoHash.hmac(id, key, data) -> Uint8Array                      (RFC 2104; not for SHAKE)
 *   CryptoHash.hkdf(id, ikm, salt, info, len) -> Uint8Array            (RFC 5869)
 *   CryptoHash.pbkdf2(id, password, salt, iterations, len) -> Uint8Array  (RFC 8018, HMAC PRF)
 *   CryptoHash.mgf1(id, seed, len) -> Uint8Array                      (PKCS #1 v2.2 B.2.1)
 *
 * Inputs are Uint8Arrays; a string is taken as UTF-8 text. Unknown ids / bad arguments throw Error.
 * These are reference implementations for test data: not hardened against side channels.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.CryptoHash = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  function bytes(v, what) {
    if (v instanceof Uint8Array) return v;
    if (v === undefined || v === null) return new Uint8Array(0);
    if (typeof v === 'string') return new TextEncoder().encode(v);
    if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
    if (v instanceof ArrayBuffer) return new Uint8Array(v);
    if (Array.isArray(v)) return Uint8Array.from(v);
    throw new Error((what || 'Input') + ': expected bytes');
  }

  // ---------------------------------------------------------------- Merkle-Damgard engine
  // compress(d, o) processes one block of d at offset o; out() returns the digest bytes.
  function md(bs, lenBytes, bigEndian, compress, out) {
    const buf = new Uint8Array(bs);
    let fill = 0, total = 0, done = false;
    function update(d) {
      let i = 0;
      total += d.length;
      if (fill) {
        const n = Math.min(bs - fill, d.length);
        buf.set(d.subarray(0, n), fill);
        fill += n; i = n;
        if (fill === bs) { compress(buf, 0); fill = 0; }
      }
      for (; i + bs <= d.length; i += bs) compress(d, i);
      if (i < d.length) { buf.set(d.subarray(i), 0); fill = d.length - i; }
    }
    return {
      update(d) { if (done) throw new Error('digest() already called'); update(bytes(d)); return this; },
      digest() {
        if (done) throw new Error('digest() already called');
        const bits = total * 8;
        const padLen = (((bs - lenBytes - 1 - fill) % bs) + bs) % bs;
        const tail = new Uint8Array(1 + padLen + lenBytes);
        tail[0] = 0x80;
        const hi = Math.floor(bits / 4294967296) >>> 0, lo = bits >>> 0, e = tail.length;
        for (let k = 0; k < 4; k++) {
          if (bigEndian) { tail[e - 1 - k] = (lo >>> (8 * k)) & 0xff; tail[e - 5 - k] = (hi >>> (8 * k)) & 0xff; }
          else { tail[e - 8 + k] = (lo >>> (8 * k)) & 0xff; tail[e - 4 + k] = (hi >>> (8 * k)) & 0xff; }
        }
        update(tail);
        done = true;
        return out();
      },
    };
  }
  function words(ws, bigEndian, n) {
    const o = new Uint8Array(n);
    for (let i = 0; i < n; i++) o[i] = (ws[i >> 2] >>> (bigEndian ? 24 - 8 * (i & 3) : 8 * (i & 3))) & 0xff;
    return o;
  }
  const be32 = (d, o) => (d[o] << 24) | (d[o + 1] << 16) | (d[o + 2] << 8) | d[o + 3];
  const le32 = (d, o) => d[o] | (d[o + 1] << 8) | (d[o + 2] << 16) | (d[o + 3] << 24);
  const rol = (x, n) => (x << n) | (x >>> (32 - n));

  // ---------------------------------------------------------------- MD5 (RFC 1321)
  const MD5_K = new Int32Array(64);
  for (let i = 0; i < 64; i++) MD5_K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) | 0;
  const MD5_S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
  function md5() {
    const h = new Int32Array([0x67452301, 0xefcdab89 | 0, 0x98badcfe | 0, 0x10325476]);
    const x = new Int32Array(16);
    return md(64, 8, false, (d, o) => {
      for (let i = 0; i < 16; i++) x[i] = le32(d, o + 4 * i);
      let a = h[0], b = h[1], c = h[2], e = h[3];
      for (let i = 0; i < 64; i++) {
        const r = i >> 4;
        let f, g;
        if (r === 0) { f = (b & c) | (~b & e); g = i; }
        else if (r === 1) { f = (e & b) | (~e & c); g = (5 * i + 1) & 15; }
        else if (r === 2) { f = b ^ c ^ e; g = (3 * i + 5) & 15; }
        else { f = c ^ (b | ~e); g = (7 * i) & 15; }
        const t = e; e = c; c = b;
        b = (b + rol((a + f + MD5_K[i] + x[g]) | 0, MD5_S[(r << 2) | (i & 3)])) | 0;
        a = t;
      }
      h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + e) | 0;
    }, () => words(h, false, 16));
  }

  // ---------------------------------------------------------------- SHA-1 (FIPS 180-4)
  function sha1() {
    const h = new Int32Array([0x67452301, 0xefcdab89 | 0, 0x98badcfe | 0, 0x10325476, 0xc3d2e1f0 | 0]);
    const w = new Int32Array(80);
    return md(64, 8, true, (d, o) => {
      for (let i = 0; i < 16; i++) w[i] = be32(d, o + 4 * i);
      for (let i = 16; i < 80; i++) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
      let a = h[0], b = h[1], c = h[2], e = h[3], f5 = h[4];
      for (let i = 0; i < 80; i++) {
        let f, k;
        if (i < 20) { f = (b & c) | (~b & e); k = 0x5a827999; }
        else if (i < 40) { f = b ^ c ^ e; k = 0x6ed9eba1; }
        else if (i < 60) { f = (b & c) | (b & e) | (c & e); k = 0x8f1bbcdc | 0; }
        else { f = b ^ c ^ e; k = 0xca62c1d6 | 0; }
        const t = (rol(a, 5) + f + f5 + k + w[i]) | 0;
        f5 = e; e = c; c = rol(b, 30); b = a; a = t;
      }
      h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + e) | 0; h[4] = (h[4] + f5) | 0;
    }, () => words(h, true, 20));
  }

  // ---------------------------------------------------------------- SHA-2 constants (derived, not typed in)
  // K: first 64 bits of the fractional parts of the cube roots of the first 80 primes;
  // IVs: fractional parts of the square roots of primes 1-8 (SHA-256/512) and 9-16 (SHA-384; its
  // low halves are the SHA-224 IV). SHA-512/t IVs are generated as FIPS 180-4 5.3.6 describes.
  function iroot(n, k) {
    if (n < 2n) return n;
    const K = BigInt(k);
    let x = 1n << BigInt(Math.ceil(n.toString(2).length / k) + 1);
    for (;;) {
      const y = ((K - 1n) * x + n / (x ** (K - 1n))) / K;
      if (y >= x) return x;
      x = y;
    }
  }
  const PRIMES = [];
  for (let n = 2; PRIMES.length < 80; n++) if (PRIMES.every((p) => n % p)) PRIMES.push(n);
  function frac64(p, k) {
    const r = iroot(BigInt(p) << BigInt(64 * k), k) & ((1n << 64n) - 1n);
    return [Number(r >> 32n) | 0, Number(r & 0xffffffffn) | 0];
  }
  const K512H = new Int32Array(80), K512L = new Int32Array(80);
  for (let i = 0; i < 80; i++) { const f = frac64(PRIMES[i], 3); K512H[i] = f[0]; K512L[i] = f[1]; }
  const IV512 = [], IV384 = [];
  for (let i = 0; i < 8; i++) { IV512.push(frac64(PRIMES[i], 2)); IV384.push(frac64(PRIMES[i + 8], 2)); }
  const IV256 = IV512.map((v) => v[0]);
  const IV224 = IV384.map((v) => v[1]);

  function sha256(iv, outLen) {
    const h = Int32Array.from(iv);
    const w = new Int32Array(64);
    return md(64, 8, true, (d, o) => {
      for (let i = 0; i < 16; i++) w[i] = be32(d, o + 4 * i);
      for (let i = 16; i < 64; i++) {
        const a = w[i - 15], b = w[i - 2];
        const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
        const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      let a = h[0], b = h[1], c = h[2], dd = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
      for (let i = 0; i < 64; i++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const t1 = (hh + S1 + ((e & f) ^ (~e & g)) + K512H[i] + w[i]) | 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        hh = g; g = f; f = e; e = (dd + t1) | 0; dd = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + dd) | 0;
      h[4] = (h[4] + e) | 0; h[5] = (h[5] + f) | 0; h[6] = (h[6] + g) | 0; h[7] = (h[7] + hh) | 0;
    }, () => words(h, true, outLen));
  }

  // SHA-512 family on 32-bit halves. iv: [[hi, lo] x 8].
  function sha512(iv, outLen) {
    const H = new Int32Array(8), L = new Int32Array(8);
    for (let i = 0; i < 8; i++) { H[i] = iv[i][0]; L[i] = iv[i][1]; }
    const wh = new Int32Array(80), wl = new Int32Array(80);
    let rh = 0, rl = 0;
    function rotr(h, l, n) {
      if (n < 32) { rh = (h >>> n) | (l << (32 - n)); rl = (l >>> n) | (h << (32 - n)); }
      else { n -= 32; rh = (l >>> n) | (h << (32 - n)); rl = (h >>> n) | (l << (32 - n)); }
    }
    function sig(h, l, a, b, c, shift) {
      rotr(h, l, a); let xh = rh, xl = rl;
      rotr(h, l, b); xh ^= rh; xl ^= rl;
      if (shift) { xh ^= h >>> c; xl ^= (l >>> c) | (h << (32 - c)); } else { rotr(h, l, c); xh ^= rh; xl ^= rl; }
      rh = xh; rl = xl;
    }
    const C32 = 4294967296;
    return md(128, 16, true, (d, o) => {
      for (let i = 0; i < 16; i++) { wh[i] = be32(d, o + 8 * i); wl[i] = be32(d, o + 8 * i + 4); }
      for (let i = 16; i < 80; i++) {
        sig(wh[i - 15], wl[i - 15], 1, 8, 7, true); const s0h = rh, s0l = rl;
        sig(wh[i - 2], wl[i - 2], 19, 61, 6, true);
        const lo = (wl[i - 16] >>> 0) + (s0l >>> 0) + (wl[i - 7] >>> 0) + (rl >>> 0);
        wh[i] = (wh[i - 16] + s0h + wh[i - 7] + rh + Math.floor(lo / C32)) | 0;
        wl[i] = lo | 0;
      }
      let ah = H[0], al = L[0], bh = H[1], bl = L[1], ch = H[2], cl = L[2], dh = H[3], dl = L[3];
      let eh = H[4], el = L[4], fh = H[5], fl = L[5], gh = H[6], gl = L[6], hh = H[7], hl = L[7];
      for (let i = 0; i < 80; i++) {
        sig(eh, el, 14, 18, 41, false); const S1h = rh, S1l = rl;
        const chh = (eh & fh) ^ (~eh & gh), chl = (el & fl) ^ (~el & gl);
        const t1l = (hl >>> 0) + (S1l >>> 0) + (chl >>> 0) + (K512L[i] >>> 0) + (wl[i] >>> 0);
        const t1h = (hh + S1h + chh + K512H[i] + wh[i] + Math.floor(t1l / C32)) | 0;
        sig(ah, al, 28, 34, 39, false); const S0h = rh, S0l = rl;
        const mjh = (ah & bh) ^ (ah & ch) ^ (bh & ch), mjl = (al & bl) ^ (al & cl) ^ (bl & cl);
        const t2l = (S0l >>> 0) + (mjl >>> 0);
        const t2h = (S0h + mjh + Math.floor(t2l / C32)) | 0;
        hh = gh; hl = gl; gh = fh; gl = fl; fh = eh; fl = el;
        const e2 = (dl >>> 0) + ((t1l | 0) >>> 0);
        eh = (dh + t1h + Math.floor(e2 / C32)) | 0; el = e2 | 0;
        dh = ch; dl = cl; ch = bh; cl = bl; bh = ah; bl = al;
        const a2 = ((t1l | 0) >>> 0) + ((t2l | 0) >>> 0);
        ah = (t1h + t2h + Math.floor(a2 / C32)) | 0; al = a2 | 0;
      }
      const add = (i, xh, xl) => { const lo = (L[i] >>> 0) + (xl >>> 0); H[i] = (H[i] + xh + Math.floor(lo / C32)) | 0; L[i] = lo | 0; };
      add(0, ah, al); add(1, bh, bl); add(2, ch, cl); add(3, dh, dl); add(4, eh, el); add(5, fh, fl); add(6, gh, gl); add(7, hh, hl);
    }, () => {
      const ws = [];
      for (let i = 0; i < 8; i++) ws.push(H[i], L[i]);
      return words(ws, true, outLen);
    });
  }
  // FIPS 180-4 5.3.6: IV for SHA-512/t = SHA-512 with IV ^ a5a5... over the ASCII string "SHA-512/t".
  function ivT(t) {
    const iv = IV512.map(([h, l]) => [h ^ 0xa5a5a5a5, l ^ 0xa5a5a5a5]);
    const d = sha512(iv, 64).update(new TextEncoder().encode('SHA-512/' + t)).digest();
    const out = [];
    for (let i = 0; i < 8; i++) out.push([be32(d, 8 * i), be32(d, 8 * i + 4)]);
    return out;
  }
  let IV512_224 = null, IV512_256 = null;

  // ---------------------------------------------------------------- SM3 (GB/T 32905-2016)
  const SM3_IV = [0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600 | 0, 0xa96f30bc | 0, 0x163138aa, 0xe38dee4d | 0, 0xb0fb0e4e | 0];
  const SM3_T = new Int32Array(64);
  for (let j = 0; j < 64; j++) { const t = j < 16 ? 0x79cc4519 : 0x7a879d8a; SM3_T[j] = j % 32 ? rol(t, j % 32) : t; }
  function sm3() {
    const v = Int32Array.from(SM3_IV);
    const w = new Int32Array(68);
    const p1 = (x) => x ^ rol(x, 15) ^ rol(x, 23);
    return md(64, 8, true, (d, o) => {
      for (let i = 0; i < 16; i++) w[i] = be32(d, o + 4 * i);
      for (let j = 16; j < 68; j++) w[j] = p1(w[j - 16] ^ w[j - 9] ^ rol(w[j - 3], 15)) ^ rol(w[j - 13], 7) ^ w[j - 6];
      let a = v[0], b = v[1], c = v[2], dd = v[3], e = v[4], f = v[5], g = v[6], h = v[7];
      for (let j = 0; j < 64; j++) {
        const a12 = rol(a, 12);
        const ss1 = rol((a12 + e + SM3_T[j]) | 0, 7);
        const ss2 = ss1 ^ a12;
        const ff = j < 16 ? a ^ b ^ c : (a & b) | (a & c) | (b & c);
        const gg = j < 16 ? e ^ f ^ g : (e & f) | (~e & g);
        const tt1 = (ff + dd + ss2 + (w[j] ^ w[j + 4])) | 0;
        const tt2 = (gg + h + ss1 + w[j]) | 0;
        dd = c; c = rol(b, 9); b = a; a = tt1;
        h = g; g = rol(f, 19); f = e; e = tt2 ^ rol(tt2, 9) ^ rol(tt2, 17);
      }
      v[0] ^= a; v[1] ^= b; v[2] ^= c; v[3] ^= dd; v[4] ^= e; v[5] ^= f; v[6] ^= g; v[7] ^= h;
    }, () => words(v, true, 32));
  }

  // ---------------------------------------------------------------- RIPEMD-160
  const RL = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13];
  const RR = [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11];
  const SL = [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6];
  const SR = [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11];
  const KL = [0, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc | 0, 0xa953fd4e | 0];
  const KR = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0];
  function rf(j, x, y, z) {
    if (j < 16) return x ^ y ^ z;
    if (j < 32) return (x & y) | (~x & z);
    if (j < 48) return (x | ~y) ^ z;
    if (j < 64) return (x & z) | (y & ~z);
    return x ^ (y | ~z);
  }
  function ripemd160() {
    const h = new Int32Array([0x67452301, 0xefcdab89 | 0, 0x98badcfe | 0, 0x10325476, 0xc3d2e1f0 | 0]);
    const x = new Int32Array(16);
    return md(64, 8, false, (d, o) => {
      for (let i = 0; i < 16; i++) x[i] = le32(d, o + 4 * i);
      let al = h[0], bl = h[1], cl = h[2], dl = h[3], el = h[4];
      let ar = al, br = bl, cr = cl, dr = dl, er = el;
      for (let j = 0; j < 80; j++) {
        const r = j >> 4;
        let t = (rol((al + rf(j, bl, cl, dl) + x[RL[j]] + KL[r]) | 0, SL[j]) + el) | 0;
        al = el; el = dl; dl = rol(cl, 10); cl = bl; bl = t;
        t = (rol((ar + rf(79 - j, br, cr, dr) + x[RR[j]] + KR[r]) | 0, SR[j]) + er) | 0;
        ar = er; er = dr; dr = rol(cr, 10); cr = br; br = t;
      }
      const t = (h[1] + cl + dr) | 0;
      h[1] = (h[2] + dl + er) | 0; h[2] = (h[3] + el + ar) | 0; h[3] = (h[4] + al + br) | 0; h[4] = (h[0] + bl + cr) | 0; h[0] = t;
    }, () => words(h, false, 20));
  }

  // ---------------------------------------------------------------- Keccak / SHA-3 / SHAKE (FIPS 202)
  // 25 lanes of 64 bits stored as (hi, lo) Int32 pairs; lane index x + 5y.
  const RC_H = new Int32Array(24), RC_L = new Int32Array(24);
  (function () {
    let r = 1;
    for (let i = 0; i < 24; i++) {
      for (let j = 0; j < 7; j++) {
        if (r & 1) { const pos = (1 << j) - 1; if (pos < 32) RC_L[i] |= 1 << pos; else RC_H[i] |= 1 << (pos - 32); }
        r = ((r << 1) ^ (r & 0x80 ? 0x71 : 0)) & 0xff;
      }
    }
  })();
  const RHO = new Int32Array(25), PI = new Int32Array(25);
  (function () {
    let x = 1, y = 0;
    for (let t = 0; t < 24; t++) { RHO[x + 5 * y] = ((t + 1) * (t + 2) / 2) % 64; const nx = y; y = (2 * x + 3 * y) % 5; x = nx; }
    for (let xx = 0; xx < 5; xx++) for (let yy = 0; yy < 5; yy++) PI[xx + 5 * yy] = yy + 5 * ((2 * xx + 3 * yy) % 5);
  })();
  function keccakF(sh, sl) {
    const ch = new Int32Array(5), cl = new Int32Array(5), bh = new Int32Array(25), bl = new Int32Array(25);
    for (let round = 0; round < 24; round++) {
      for (let x = 0; x < 5; x++) {
        ch[x] = sh[x] ^ sh[x + 5] ^ sh[x + 10] ^ sh[x + 15] ^ sh[x + 20];
        cl[x] = sl[x] ^ sl[x + 5] ^ sl[x + 10] ^ sl[x + 15] ^ sl[x + 20];
      }
      for (let x = 0; x < 5; x++) {
        const nh = ch[(x + 1) % 5], nl = cl[(x + 1) % 5];
        const dh = ch[(x + 4) % 5] ^ ((nh << 1) | (nl >>> 31));
        const dl = cl[(x + 4) % 5] ^ ((nl << 1) | (nh >>> 31));
        for (let y = 0; y < 25; y += 5) { sh[x + y] ^= dh; sl[x + y] ^= dl; }
      }
      for (let i = 0; i < 25; i++) {
        let h = sh[i], l = sl[i], n = RHO[i];
        if (n >= 32) { const t = h; h = l; l = t; n -= 32; }
        const j = PI[i];
        if (n) { bh[j] = (h << n) | (l >>> (32 - n)); bl[j] = (l << n) | (h >>> (32 - n)); }
        else { bh[j] = h; bl[j] = l; }
      }
      for (let y = 0; y < 25; y += 5) {
        for (let x = 0; x < 5; x++) {
          const a = y + ((x + 1) % 5), b = y + ((x + 2) % 5);
          sh[y + x] = bh[y + x] ^ (~bh[a] & bh[b]);
          sl[y + x] = bl[y + x] ^ (~bl[a] & bl[b]);
        }
      }
      sh[0] ^= RC_H[round]; sl[0] ^= RC_L[round];
    }
  }
  function keccak(rate, suffix, outLen) {
    const sh = new Int32Array(25), sl = new Int32Array(25);
    let pos = 0, done = false;
    const xorByte = (k, v) => {
      const lane = k >> 3, b = k & 7;
      if (b < 4) sl[lane] ^= v << (8 * b); else sh[lane] ^= v << (8 * (b - 4));
    };
    const getByte = (k) => {
      const lane = k >> 3, b = k & 7;
      return ((b < 4 ? sl[lane] >>> (8 * b) : sh[lane] >>> (8 * (b - 4)))) & 0xff;
    };
    return {
      update(d) {
        if (done) throw new Error('digest() already called');
        d = bytes(d);
        for (let i = 0; i < d.length; i++) {
          xorByte(pos++, d[i]);
          if (pos === rate) { keccakF(sh, sl); pos = 0; }
        }
        return this;
      },
      digest() {
        if (done) throw new Error('digest() already called');
        done = true;
        xorByte(pos, suffix); xorByte(rate - 1, 0x80);
        keccakF(sh, sl);
        const out = new Uint8Array(outLen);
        for (let i = 0, k = 0; i < outLen; i++, k++) {
          if (k === rate) { keccakF(sh, sl); k = 0; }
          out[i] = getByte(k);
        }
        return out;
      },
    };
  }

  // ---------------------------------------------------------------- registry
  const ALGS = [
    { id: 'md5', name: 'MD5', outLen: 16, blockLen: 64, make: md5 },
    { id: 'sha1', name: 'SHA-1', outLen: 20, blockLen: 64, make: sha1 },
    { id: 'sha224', name: 'SHA-224', outLen: 28, blockLen: 64, make: () => sha256(IV224, 28) },
    { id: 'sha256', name: 'SHA-256', outLen: 32, blockLen: 64, make: () => sha256(IV256, 32) },
    { id: 'sha384', name: 'SHA-384', outLen: 48, blockLen: 128, make: () => sha512(IV384, 48) },
    { id: 'sha512', name: 'SHA-512', outLen: 64, blockLen: 128, make: () => sha512(IV512, 64) },
    { id: 'sha512-224', name: 'SHA-512/224', outLen: 28, blockLen: 128, make: () => sha512(IV512_224 || (IV512_224 = ivT(224)), 28) },
    { id: 'sha512-256', name: 'SHA-512/256', outLen: 32, blockLen: 128, make: () => sha512(IV512_256 || (IV512_256 = ivT(256)), 32) },
    { id: 'sha3-224', name: 'SHA3-224', outLen: 28, blockLen: 144, make: () => keccak(144, 0x06, 28) },
    { id: 'sha3-256', name: 'SHA3-256', outLen: 32, blockLen: 136, make: () => keccak(136, 0x06, 32) },
    { id: 'sha3-384', name: 'SHA3-384', outLen: 48, blockLen: 104, make: () => keccak(104, 0x06, 48) },
    { id: 'sha3-512', name: 'SHA3-512', outLen: 64, blockLen: 72, make: () => keccak(72, 0x06, 64) },
    { id: 'shake128', name: 'SHAKE128', outLen: 16, blockLen: 168, xof: true, make: (n) => keccak(168, 0x1f, n) },
    { id: 'shake256', name: 'SHAKE256', outLen: 32, blockLen: 136, xof: true, make: (n) => keccak(136, 0x1f, n) },
    { id: 'sm3', name: 'SM3', outLen: 32, blockLen: 64, make: sm3 },
    { id: 'ripemd160', name: 'RIPEMD-160', outLen: 20, blockLen: 64, make: ripemd160 },
  ];
  const BY_ID = {};
  for (const a of ALGS) BY_ID[a.id] = a;
  const ALIASES = { 'sha-1': 'sha1', 'sha-224': 'sha224', 'sha-256': 'sha256', 'sha-384': 'sha384', 'sha-512': 'sha512',
    'sha512/224': 'sha512-224', 'sha512/256': 'sha512-256', 'sha-512/224': 'sha512-224', 'sha-512/256': 'sha512-256',
    'rmd160': 'ripemd160', 'ripemd-160': 'ripemd160', 'sha3_256': 'sha3-256' };

  function info(id) {
    const k = String(id || '').toLowerCase();
    const a = BY_ID[k] || BY_ID[ALIASES[k]];
    if (!a) throw new Error('Unknown hash algorithm: ' + id);
    return a;
  }
  function create(id, opts) {
    const a = info(id);
    let n = a.outLen;
    if (a.xof && opts && opts.outLen !== undefined) {
      n = Number(opts.outLen);
      if (!Number.isInteger(n) || n < 1 || n > 1 << 20) throw new Error(a.name + ': output length must be 1 to 1048576 bytes');
    }
    return a.make(n);
  }
  function digest(id, data, opts) { return create(id, opts).update(bytes(data)).digest(); }

  function hmac(id, key, data) {
    const a = info(id);
    if (a.xof) throw new Error('HMAC is not defined for ' + a.name);
    key = bytes(key, 'Key');
    if (key.length > a.blockLen) key = digest(a.id, key);
    const ip = new Uint8Array(a.blockLen), op = new Uint8Array(a.blockLen);
    for (let i = 0; i < a.blockLen; i++) { const k = key[i] || 0; ip[i] = k ^ 0x36; op[i] = k ^ 0x5c; }
    const inner = a.make(a.outLen).update(ip).update(bytes(data)).digest();
    return a.make(a.outLen).update(op).update(inner).digest();
  }
  function hkdf(id, ikm, salt, infoBytes, len) {
    const a = info(id);
    len = Number(len);
    if (!Number.isInteger(len) || len < 1 || len > 255 * a.outLen) throw new Error('HKDF length must be 1 to ' + 255 * a.outLen + ' bytes');
    salt = bytes(salt);
    const prk = hmac(a.id, salt.length ? salt : new Uint8Array(a.outLen), bytes(ikm));
    const inf = bytes(infoBytes);
    const out = new Uint8Array(len);
    let t = new Uint8Array(0);
    for (let i = 1, o = 0; o < len; i++) {
      const m = new Uint8Array(t.length + inf.length + 1);
      m.set(t); m.set(inf, t.length); m[m.length - 1] = i;
      t = hmac(a.id, prk, m);
      out.set(t.subarray(0, Math.min(t.length, len - o)), o);
      o += t.length;
    }
    return out;
  }
  function pbkdf2(id, pw, salt, iterations, len) {
    const a = info(id);
    iterations = Number(iterations); len = Number(len);
    if (!Number.isInteger(iterations) || iterations < 1) throw new Error('PBKDF2 iterations must be a positive integer');
    if (!Number.isInteger(len) || len < 1 || len > 1 << 20) throw new Error('PBKDF2 length must be 1 to 1048576 bytes');
    pw = bytes(pw); salt = bytes(salt);
    // Precompute the keyed inner / outer states once (same result as calling hmac each time, much faster).
    let key = pw.length > a.blockLen ? digest(a.id, pw) : pw;
    const ip = new Uint8Array(a.blockLen), op = new Uint8Array(a.blockLen);
    for (let i = 0; i < a.blockLen; i++) { const k = key[i] || 0; ip[i] = k ^ 0x36; op[i] = k ^ 0x5c; }
    const prf = (m) => a.make(a.outLen).update(op).update(a.make(a.outLen).update(ip).update(m).digest()).digest();
    const out = new Uint8Array(len);
    for (let block = 1, o = 0; o < len; block++) {
      const s = new Uint8Array(salt.length + 4);
      s.set(salt);
      s[salt.length] = block >>> 24; s[salt.length + 1] = (block >>> 16) & 0xff; s[salt.length + 2] = (block >>> 8) & 0xff; s[salt.length + 3] = block & 0xff;
      let u = prf(s);
      const t = Uint8Array.from(u);
      for (let i = 1; i < iterations; i++) { u = prf(u); for (let j = 0; j < t.length; j++) t[j] ^= u[j]; }
      out.set(t.subarray(0, Math.min(t.length, len - o)), o);
      o += t.length;
    }
    return out;
  }
  function mgf1(id, seed, len) {
    const a = info(id);
    seed = bytes(seed);
    len = Number(len);
    if (!Number.isInteger(len) || len < 0) throw new Error('MGF1 length must be a non-negative integer');
    const out = new Uint8Array(len);
    const c = new Uint8Array(4);
    for (let i = 0, o = 0; o < len; i++) {
      c[0] = i >>> 24; c[1] = (i >>> 16) & 0xff; c[2] = (i >>> 8) & 0xff; c[3] = i & 0xff;
      const h = a.make(a.outLen).update(seed).update(c).digest();
      out.set(h.subarray(0, Math.min(h.length, len - o)), o);
      o += h.length;
    }
    return out;
  }

  return {
    list: () => ALGS.map((a) => { const o = { id: a.id, name: a.name, outLen: a.outLen, blockLen: a.blockLen }; if (a.xof) o.xof = true; return o; }),
    info: (id) => { const a = info(id); return { id: a.id, name: a.name, outLen: a.outLen, blockLen: a.blockLen, xof: !!a.xof }; },
    digest, create, hmac, hkdf, pbkdf2, mgf1,
  };
});
