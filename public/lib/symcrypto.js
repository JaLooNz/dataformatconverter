/*
 * Symmetric cryptography in plain synchronous JavaScript (no WebCrypto), so every browser (also on
 * plain HTTP) and Node agree. Browser: window.SymCrypto (load emv-crypto.js and hashes.js first);
 * Node: require().
 *
 * Block ciphers: AES-128/192/256 and DES / TDES (from EmvCrypto.raw), SM4 (GB/T 32907-2016, here).
 * Modes: ECB, CBC, CFB (full-block CFB-128 / CFB-64), CFB8, OFB, CTR (whole block is the counter),
 *        GCM (16-byte ciphers: AES, SM4; any IV length, tag 4-16 bytes, AAD) and CCM (AES, SM4;
 *        nonce 7-13 bytes, tag 4-16 even, AAD).
 * Padding: none, pkcs7, iso9797-1 (method 1, zeros; removal strips trailing 00 bytes), iso9797-2
 *        (method 2, 80 00.. = ISO 7816-4), x923 (ANSI X9.23), iso10126 (random bytes + length).
 *
 *   SymCrypto.encrypt({ alg, mode, key, iv, data, padding, aad, tagLen }) -> { data, iv?, tag? }
 *   SymCrypto.decrypt({ alg, mode, key, iv, data, padding, aad, tag })    -> { data, note? }
 *        throws Error('authentication tag mismatch') when a GCM / CCM tag does not verify.
 *   SymCrypto.mac({ type, alg, hash, key, data, iv, macLen, padding }) -> Uint8Array
 *        type 'cmac'   (NIST SP 800-38B / ISO 9797-1 alg 5): alg aes | tdes | des | sm4
 *        type 'cbcmac' (ISO 9797-1 MAC algorithm 1): any alg, padding iso9797-1 (default) | iso9797-2 | ...
 *        type 'retail' (ISO 9797-1 MAC algorithm 3, ANSI X9.19): 16- or 24-byte DES key, padding as cbcmac
 *        type 'hmac'   (RFC 2104): hash = any CryptoHash id except SHAKE
 *        type 'gmac'   (SP 800-38D): alg aes | sm4, iv required
 *        macLen truncates to the leftmost bytes (default: full length).
 *   SymCrypto.macVerify({ ...same, mac }) -> { valid, computed }  (constant-time compare; macLen defaults to mac length)
 *   SymCrypto.list() -> { ciphers, modes, paddings, macs, hashes } for building a UI.
 *   SymCrypto.raw: { cipher(alg, key), sm4(key), pad, unpad, ghash, ctEqual, ... } low-level helpers.
 *
 * key / iv / data / aad / tag / mac accept Uint8Array or hex strings (spaces allowed). Bad input
 * throws Error with a readable message. For test data only: not side-channel hardened.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory(require('./emv-crypto.js'), require('./hashes.js'));
  else root.SymCrypto = factory(root.EmvCrypto, root.CryptoHash);
})(typeof self !== 'undefined' ? self : this, function (EmvCrypto, CryptoHash) {
  'use strict';

  const fail = (m) => { throw new Error(m); };

  function bytes(v, what, required) {
    if (v instanceof Uint8Array) return v;
    if (v === undefined || v === null || v === '') {
      if (required) fail(what + ' is required');
      return new Uint8Array(0);
    }
    if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
    if (Array.isArray(v)) return Uint8Array.from(v);
    const s = String(v).replace(/0x/gi, '').replace(/[\s:,\-]/g, '');
    if (!/^[0-9a-fA-F]*$/.test(s)) fail(what + ': not hex (only 0-9, A-F and spaces are allowed)');
    if (s.length % 2) fail(what + ': odd number of hex digits (' + s.length + ')');
    const o = new Uint8Array(s.length / 2);
    for (let i = 0; i < o.length; i++) o[i] = parseInt(s.substr(i * 2, 2), 16);
    if (required && !o.length) fail(what + ' is required');
    return o;
  }
  function concat(...parts) {
    let n = 0;
    for (const p of parts) n += p.length;
    const o = new Uint8Array(n);
    let k = 0;
    for (const p of parts) { o.set(p, k); k += p.length; }
    return o;
  }
  function xorInto(dst, off, src, ks, n) { for (let i = 0; i < n; i++) dst[off + i] = src[off + i] ^ ks[i]; }
  function ctEqual(a, b) {
    if (a.length !== b.length) return false;
    let d = 0;
    for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
    return d === 0;
  }
  function randomBytes(n) {
    const o = new Uint8Array(n);
    const c = typeof globalThis !== 'undefined' && globalThis.crypto;
    if (c && c.getRandomValues) c.getRandomValues(o);
    else for (let i = 0; i < n; i++) o[i] = Math.floor(Math.random() * 256);
    return o;
  }

  // ---------------------------------------------------------------- SM4 (GB/T 32907-2016)
  const SM4_SBOX = Uint8Array.from([
    0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
    0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3, 0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
    0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
    0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
    0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba, 0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
    0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
    0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
    0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52, 0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
    0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
    0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
    0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60, 0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
    0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
    0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
    0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd, 0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
    0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
    0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48,
  ]);
  const SM4_FK = [0xa3b1bac6 | 0, 0x56aa3350, 0x677d9197, 0xb27022dc | 0];
  const SM4_CK = new Int32Array(32);
  for (let i = 0; i < 32; i++) {
    let w = 0;
    for (let j = 0; j < 4; j++) w = (w << 8) | (((4 * i + j) * 7) & 0xff);
    SM4_CK[i] = w;
  }
  const rol = (x, n) => (x << n) | (x >>> (32 - n));
  const tau = (a) => (SM4_SBOX[a >>> 24] << 24) | (SM4_SBOX[(a >>> 16) & 0xff] << 16) | (SM4_SBOX[(a >>> 8) & 0xff] << 8) | SM4_SBOX[a & 0xff];
  function sm4Keys(key) {
    const k = new Int32Array(36), rk = new Int32Array(32);
    for (let i = 0; i < 4; i++) k[i] = ((key[4 * i] << 24) | (key[4 * i + 1] << 16) | (key[4 * i + 2] << 8) | key[4 * i + 3]) ^ SM4_FK[i];
    for (let i = 0; i < 32; i++) {
      const b = tau(k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ SM4_CK[i]);
      k[i + 4] = k[i] ^ b ^ rol(b, 13) ^ rol(b, 23);
      rk[i] = k[i + 4];
    }
    return rk;
  }
  function sm4Block(rk, inp, decrypt) {
    let x0 = (inp[0] << 24) | (inp[1] << 16) | (inp[2] << 8) | inp[3];
    let x1 = (inp[4] << 24) | (inp[5] << 16) | (inp[6] << 8) | inp[7];
    let x2 = (inp[8] << 24) | (inp[9] << 16) | (inp[10] << 8) | inp[11];
    let x3 = (inp[12] << 24) | (inp[13] << 16) | (inp[14] << 8) | inp[15];
    for (let i = 0; i < 32; i++) {
      const b = tau(x1 ^ x2 ^ x3 ^ rk[decrypt ? 31 - i : i]);
      const n = x0 ^ b ^ rol(b, 2) ^ rol(b, 10) ^ rol(b, 18) ^ rol(b, 24);
      x0 = x1; x1 = x2; x2 = x3; x3 = n;
    }
    const o = new Uint8Array(16), w = [x3, x2, x1, x0];
    for (let i = 0; i < 16; i++) o[i] = (w[i >> 2] >>> (24 - 8 * (i & 3))) & 0xff;
    return o;
  }
  function sm4Cipher(key) {
    if (key.length !== 16) fail('SM4 key must be 16 bytes, got ' + key.length);
    const rk = sm4Keys(key);
    return { name: 'SM4', blockSize: 16, encrypt: (b) => sm4Block(rk, b, false), decrypt: (b) => sm4Block(rk, b, true) };
  }

  // ---------------------------------------------------------------- cipher registry
  const CIPHERS = [
    { id: 'aes', name: 'AES', blockSize: 16, keySizes: [16, 24, 32] },
    { id: 'des', name: 'DES', blockSize: 8, keySizes: [8] },
    { id: 'tdes', name: 'TDES (3DES / TDEA)', blockSize: 8, keySizes: [16, 24] },
    { id: 'sm4', name: 'SM4', blockSize: 16, keySizes: [16] },
  ];
  const CIPHER_BY_ID = {};
  for (const c of CIPHERS) CIPHER_BY_ID[c.id] = c;
  const ALG_ALIASES = { '3des': 'tdes', 'des3': 'tdes', 'tdea': 'tdes', 'aes128': 'aes', 'aes192': 'aes', 'aes256': 'aes' };
  function cipherInfo(alg) {
    const k = String(alg || '').toLowerCase().replace(/[-_ ]/g, '');
    const c = CIPHER_BY_ID[k] || CIPHER_BY_ID[ALG_ALIASES[k]];
    if (!c) fail('Unknown algorithm "' + alg + '" (use aes, des, tdes or sm4)');
    return c;
  }
  function makeCipher(alg, key) {
    const c = cipherInfo(alg);
    key = bytes(key, 'Key', true);
    if (c.keySizes.indexOf(key.length) < 0) {
      fail(c.name + ' key must be ' + c.keySizes.join(', ').replace(/, (\d+)$/, ' or $1') + ' bytes, got ' + key.length);
    }
    if (c.id === 'aes') return EmvCrypto.raw.aes(key);
    if (c.id === 'sm4') return sm4Cipher(key);
    return EmvCrypto.raw.des(key);
  }

  // ---------------------------------------------------------------- padding
  const PADDINGS = [
    { id: 'none', name: 'None' },
    { id: 'pkcs7', name: 'PKCS#7 / PKCS#5' },
    { id: 'iso9797-1', name: 'ISO 9797-1 method 1 (zeros)' },
    { id: 'iso9797-2', name: 'ISO 9797-1 method 2 / ISO 7816-4 (80 00..)' },
    { id: 'x923', name: 'ANSI X9.23 (00.. + length)' },
    { id: 'iso10126', name: 'ISO 10126 (random + length)' },
  ];
  const PAD_ALIASES = { '': 'none', m1: 'iso9797-1', zeros: 'iso9797-1', zero: 'iso9797-1', method1: 'iso9797-1',
    m2: 'iso9797-2', method2: 'iso9797-2', 'iso7816-4': 'iso9797-2', iso7816: 'iso9797-2', pkcs5: 'pkcs7', 'ansix9.23': 'x923' };
  function padId(p) {
    const k = String(p === undefined || p === null ? 'none' : p).toLowerCase();
    const id = PAD_ALIASES[k] !== undefined ? PAD_ALIASES[k] : k;
    if (!PADDINGS.some((x) => x.id === id)) fail('Unknown padding "' + p + '"');
    return id;
  }
  function pad(data, padding, n) {
    const id = padId(padding);
    if (id === 'none') return data;
    if (id === 'iso9797-1') return data.length && data.length % n === 0 ? data : concat(data, new Uint8Array(n - (data.length % n)));
    const extra = n - (data.length % n);
    const o = concat(data, new Uint8Array(extra));
    if (id === 'pkcs7') o.fill(extra, data.length);
    else if (id === 'iso9797-2') o[data.length] = 0x80;
    else if (id === 'x923') o[o.length - 1] = extra;
    else if (id === 'iso10126') { o.set(randomBytes(extra - 1), data.length); o[o.length - 1] = extra; }
    return o;
  }
  // Returns { data, note? }; throws on a malformed pad.
  function unpad(data, padding, n) {
    const id = padId(padding);
    if (id === 'none') return { data };
    if (id === 'iso9797-1') {
      let i = data.length;
      while (i > 0 && data[i - 1] === 0) i--;
      return { data: data.subarray(0, i), note: data.length - i ? 'Removed ' + (data.length - i) + ' trailing zero byte(s); method 1 padding cannot be told apart from zero data' : undefined };
    }
    if (!data.length) fail('Cannot remove ' + id + ' padding: no data');
    if (id === 'iso9797-2') {
      let i = data.length - 1;
      while (i >= 0 && data[i] === 0) i--;
      if (i < 0 || data[i] !== 0x80 || data.length - i > n) fail('Invalid ISO 9797-1 method 2 padding: expected 80 followed by 00 bytes at the end (wrong key or IV?)');
      return { data: data.subarray(0, i) };
    }
    const k = data[data.length - 1];
    if (k < 1 || k > n || k > data.length) fail('Invalid ' + id + ' padding: last byte ' + k.toString(16).padStart(2, '0').toUpperCase() + ' is not a length 01..' + n.toString(16).padStart(2, '0').toUpperCase() + ' (wrong key or IV?)');
    for (let i = data.length - k; i < data.length - 1; i++) {
      if (id === 'pkcs7' && data[i] !== k) fail('Invalid PKCS#7 padding: the last ' + k + ' bytes are not all ' + k.toString(16).padStart(2, '0').toUpperCase() + ' (wrong key or IV?)');
      if (id === 'x923' && data[i] !== 0) fail('Invalid ANSI X9.23 padding: expected 00 bytes before the length byte (wrong key or IV?)');
    }
    return { data: data.subarray(0, data.length - k) };
  }

  // ---------------------------------------------------------------- confidentiality modes
  const MODES = [
    { id: 'ecb', name: 'ECB', iv: false, block: true },
    { id: 'cbc', name: 'CBC', iv: true, block: true },
    { id: 'cfb', name: 'CFB (full block)', iv: true },
    { id: 'cfb8', name: 'CFB-8', iv: true },
    { id: 'ofb', name: 'OFB', iv: true },
    { id: 'ctr', name: 'CTR', iv: true },
    { id: 'gcm', name: 'GCM', iv: true, aead: true, blockSize: 16 },
    { id: 'ccm', name: 'CCM', iv: true, aead: true, blockSize: 16 },
  ];
  const MODE_BY_ID = {};
  for (const m of MODES) MODE_BY_ID[m.id] = m;
  function modeInfo(mode) {
    const k = String(mode || 'ecb').toLowerCase().replace(/[-_ ]/g, '');
    const m = MODE_BY_ID[k === 'cfb128' || k === 'cfb64' ? 'cfb' : k];
    if (!m) fail('Unknown mode "' + mode + '"');
    return m;
  }
  function blockIv(iv, n, modeName) {
    iv = bytes(iv, 'IV');
    if (!iv.length) return new Uint8Array(n);
    if (iv.length !== n) fail(modeName + ' IV must be ' + n + ' bytes (the cipher block size), got ' + iv.length);
    return iv;
  }
  function incBlock(b) { for (let i = b.length - 1; i >= 0; i--) { b[i] = (b[i] + 1) & 0xff; if (b[i]) break; } }

  function ecbCbc(c, cbc, enc, data, iv) {
    const n = c.blockSize;
    if (data.length % n) fail('Data length ' + data.length + ' is not a multiple of the ' + n + '-byte block; choose a padding method');
    const out = new Uint8Array(data.length);
    let prev = iv;
    const tmp = new Uint8Array(n);
    for (let i = 0; i < data.length; i += n) {
      const blk = data.subarray(i, i + n);
      if (enc) {
        if (cbc) { for (let j = 0; j < n; j++) tmp[j] = blk[j] ^ prev[j]; } else tmp.set(blk);
        const r = c.encrypt(tmp);
        out.set(r, i);
        prev = r;
      } else {
        const r = c.decrypt(blk);
        if (cbc) for (let j = 0; j < n; j++) r[j] ^= prev[j];
        out.set(r, i);
        prev = blk;
      }
    }
    return out;
  }
  function streamMode(c, mode, enc, data, iv) {
    const n = c.blockSize, out = new Uint8Array(data.length);
    if (mode === 'cfb8') {
      const reg = Uint8Array.from(iv);
      for (let i = 0; i < data.length; i++) {
        const k = c.encrypt(reg)[0];
        out[i] = data[i] ^ k;
        reg.copyWithin(0, 1);
        reg[n - 1] = enc ? out[i] : data[i];
      }
      return out;
    }
    let state = Uint8Array.from(iv);
    for (let i = 0; i < data.length; i += n) {
      const len = Math.min(n, data.length - i);
      const ks = c.encrypt(state);
      xorInto(out, i, data, ks, len);
      if (mode === 'cfb') state = len === n ? Uint8Array.from((enc ? out : data).subarray(i, i + n)) : state;
      else if (mode === 'ofb') state = ks;
      else incBlock(state);
    }
    return out;
  }

  // ---------------------------------------------------------------- GHASH / GCM (NIST SP 800-38D)
  function ghashKey(h) {
    // Shoup 4-bit tables: T[i] = i * H (for the 16 nibble values), as 4 x 32-bit words.
    const v = [rd32(h, 0), rd32(h, 4), rd32(h, 8), rd32(h, 12)];
    const T = [];
    for (let i = 0; i < 16; i++) T.push(new Int32Array(4));
    // T[8] = H, T[4] = H*x, T[2] = H*x^2, T[1] = H*x^3 (bit order is reflected in GCM).
    T[8].set(v);
    for (let k = 4; k >= 1; k >>= 1) {
      const p = T[k * 2], q = T[k];
      const lsb = p[3] & 1;
      q[3] = (p[3] >>> 1) | (p[2] << 31); q[2] = (p[2] >>> 1) | (p[1] << 31); q[1] = (p[1] >>> 1) | (p[0] << 31); q[0] = p[0] >>> 1;
      if (lsb) q[0] ^= 0xe1000000;
    }
    for (let i = 2; i < 16; i <<= 1) for (let j = 1; j < i; j++) for (let w = 0; w < 4; w++) T[i + j][w] = T[i][w] ^ T[j][w];
    return T;
  }
  // R[i]: reduction constant for the 4 bits shifted out (top word only).
  const GH_R = new Int32Array(16);
  for (let i = 0; i < 16; i++) {
    let r = 0;
    for (let b = 0; b < 4; b++) if (i & (1 << b)) r ^= 0xe1000000 >>> (3 - b) << 0;
    GH_R[i] = r;
  }
  const rd32 = (b, o) => (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3];
  // y = (y ^ block) * H, in place (y: Int32Array(4)).
  function ghashBlock(T, y, blk, off, len) {
    const x = new Uint8Array(16);
    for (let i = 0; i < 16; i++) x[i] = ((y[i >> 2] >>> (24 - 8 * (i & 3))) & 0xff) ^ (i < len ? blk[off + i] : 0);
    let z0 = 0, z1 = 0, z2 = 0, z3 = 0;
    for (let i = 15; i >= 0; i--) {
      for (let half = 0; half < 2; half++) {
        const nib = half ? x[i] >>> 4 : x[i] & 15;
        if (!(i === 15 && half === 0)) {
          const rem = z3 & 15;
          z3 = (z3 >>> 4) | (z2 << 28); z2 = (z2 >>> 4) | (z1 << 28); z1 = (z1 >>> 4) | (z0 << 28); z0 = (z0 >>> 4) ^ GH_R[rem];
        }
        const t = T[nib];
        z0 ^= t[0]; z1 ^= t[1]; z2 ^= t[2]; z3 ^= t[3];
      }
    }
    y[0] = z0; y[1] = z1; y[2] = z2; y[3] = z3;
  }
  function ghash(T, y, data) {
    for (let i = 0; i < data.length; i += 16) ghashBlock(T, y, data, i, Math.min(16, data.length - i));
  }
  function lenBlock(aBytes, cBytes) {
    const b = new Uint8Array(16);
    const put = (o, n) => {
      const bits = n * 8, hi = Math.floor(bits / 4294967296), lo = bits >>> 0;
      b[o] = hi >>> 24; b[o + 1] = (hi >>> 16) & 0xff; b[o + 2] = (hi >>> 8) & 0xff; b[o + 3] = hi & 0xff;
      b[o + 4] = lo >>> 24; b[o + 5] = (lo >>> 16) & 0xff; b[o + 6] = (lo >>> 8) & 0xff; b[o + 7] = lo & 0xff;
    };
    put(0, aBytes); put(8, cBytes);
    return b;
  }
  const yBytes = (y) => { const o = new Uint8Array(16); for (let i = 0; i < 16; i++) o[i] = (y[i >> 2] >>> (24 - 8 * (i & 3))) & 0xff; return o; };
  function inc32(b) { for (let i = 15; i >= 12; i--) { b[i] = (b[i] + 1) & 0xff; if (b[i]) break; } }
  function gcmCore(c, iv, aad, data, enc, tagLen) {
    if (c.blockSize !== 16) fail('GCM needs a 16-byte block cipher (AES or SM4)');
    if (!iv.length) fail('GCM IV is required (12 bytes recommended)');
    if (!Number.isInteger(tagLen) || tagLen < 4 || tagLen > 16) fail('GCM tag length must be 4 to 16 bytes, got ' + tagLen);
    const T = ghashKey(c.encrypt(new Uint8Array(16)));
    let j0;
    if (iv.length === 12) { j0 = new Uint8Array(16); j0.set(iv); j0[15] = 1; }
    else { const y = new Int32Array(4); ghash(T, y, iv); ghash(T, y, lenBlock(0, iv.length)); j0 = yBytes(y); }
    const ctr = Uint8Array.from(j0);
    const out = new Uint8Array(data.length);
    for (let i = 0; i < data.length; i += 16) {
      inc32(ctr);
      xorInto(out, i, data, c.encrypt(ctr), Math.min(16, data.length - i));
    }
    const ct = enc ? out : data;
    const y = new Int32Array(4);
    ghash(T, y, aad); ghash(T, y, ct); ghash(T, y, lenBlock(aad.length, ct.length));
    const s = yBytes(y), ek = c.encrypt(j0);
    for (let i = 0; i < 16; i++) s[i] ^= ek[i];
    return { data: out, tag: s.subarray(0, tagLen) };
  }

  // ---------------------------------------------------------------- CCM (NIST SP 800-38C / RFC 3610)
  function ccmCore(c, nonce, aad, data, enc, tagLen, tagIn) {
    if (c.blockSize !== 16) fail('CCM needs a 16-byte block cipher (AES or SM4)');
    if (nonce.length < 7 || nonce.length > 13) fail('CCM nonce (IV) must be 7 to 13 bytes, got ' + nonce.length);
    if (!Number.isInteger(tagLen) || tagLen < 4 || tagLen > 16 || tagLen % 2) fail('CCM tag length must be 4, 6, 8, 10, 12, 14 or 16 bytes, got ' + tagLen);
    const q = 15 - nonce.length;
    if (q < 8 && data.length >= 2 ** (8 * q)) fail('CCM: data too long for a ' + nonce.length + '-byte nonce');
    const ctrBlock = (i) => {
      const b = new Uint8Array(16);
      b[0] = q - 1; b.set(nonce, 1);
      for (let k = 0, v = i; k < q; k++, v = Math.floor(v / 256)) b[15 - k] = v & 0xff;
      return b;
    };
    const out = new Uint8Array(data.length);
    for (let i = 0, blk = 1; i < data.length; i += 16, blk++) xorInto(out, i, data, c.encrypt(ctrBlock(blk)), Math.min(16, data.length - i));
    const plain = enc ? data : out;
    // CBC-MAC over B0 || encoded AAD || payload (each zero-padded to a block).
    const b0 = new Uint8Array(16);
    b0[0] = (aad.length ? 64 : 0) | (((tagLen - 2) / 2) << 3) | (q - 1);
    b0.set(nonce, 1);
    for (let k = 0, v = plain.length; k < q; k++, v = Math.floor(v / 256)) b0[15 - k] = v & 0xff;
    let a = new Uint8Array(0);
    if (aad.length) {
      const L = aad.length;
      const hdr = L < 0xff00 ? Uint8Array.of(L >>> 8, L & 0xff) : Uint8Array.of(0xff, 0xfe, L >>> 24, (L >>> 16) & 0xff, (L >>> 8) & 0xff, L & 0xff);
      a = concat(hdr, aad);
    }
    const zp = (x) => (x.length % 16 ? concat(x, new Uint8Array(16 - (x.length % 16))) : x);
    const macIn = concat(b0, zp(a), zp(plain));
    let x = new Uint8Array(16);
    for (let i = 0; i < macIn.length; i += 16) { for (let j = 0; j < 16; j++) x[j] ^= macIn[i + j]; x = c.encrypt(x); }
    const s0 = c.encrypt(ctrBlock(0));
    const tag = new Uint8Array(tagLen);
    for (let i = 0; i < tagLen; i++) tag[i] = x[i] ^ s0[i];
    return { data: out, tag };
  }

  // ---------------------------------------------------------------- encrypt / decrypt
  function prepare(o) {
    if (!o || typeof o !== 'object') fail('Options object expected');
    const info = cipherInfo(o.alg);
    const m = modeInfo(o.mode);
    if (m.blockSize && info.blockSize !== m.blockSize) fail(m.name + ' is only available for AES and SM4 (16-byte block ciphers)');
    const c = makeCipher(info.id, o.key);
    return { info, m, c, data: bytes(o.data, 'Data') };
  }
  function encrypt(o) {
    const { info, m, c, data } = prepare(o);
    const n = c.blockSize;
    if (m.aead) {
      const iv = bytes(o.iv, 'IV', true), aad = bytes(o.aad, 'AAD');
      const tagLen = o.tagLen === undefined || o.tagLen === null || o.tagLen === '' ? 16 : Number(o.tagLen);
      const plain = pad(data, o.padding, n);
      const r = m.id === 'gcm' ? gcmCore(c, iv, aad, plain, true, tagLen) : ccmCore(c, iv, aad, plain, true, tagLen);
      return { data: r.data, tag: r.tag, iv };
    }
    const plain = pad(data, o.padding, n);
    if (m.id === 'ecb') return { data: ecbCbc(c, false, true, plain) };
    const iv = blockIv(o.iv, n, m.name + ' (' + info.name + ')');
    if (m.id === 'cbc') return { data: ecbCbc(c, true, true, plain, iv), iv };
    return { data: streamMode(c, m.id, true, plain, iv), iv };
  }
  function decrypt(o) {
    const { info, m, c, data } = prepare(o);
    const n = c.blockSize;
    let plain;
    if (m.aead) {
      const iv = bytes(o.iv, 'IV', true), aad = bytes(o.aad, 'AAD'), tag = bytes(o.tag, 'Tag', true);
      const r = m.id === 'gcm' ? gcmCore(c, iv, aad, data, false, tag.length) : ccmCore(c, iv, aad, data, false, tag.length);
      if (!ctEqual(r.tag, tag)) fail('authentication tag mismatch');
      plain = r.data;
    } else if (m.id === 'ecb') plain = ecbCbc(c, false, false, data);
    else {
      const iv = blockIv(o.iv, n, m.name + ' (' + info.name + ')');
      plain = m.id === 'cbc' ? ecbCbc(c, true, false, data, iv) : streamMode(c, m.id, false, data, iv);
    }
    const u = unpad(plain, o.padding, n);
    const res = { data: u.data };
    if (u.note) res.note = u.note;
    return res;
  }

  // ---------------------------------------------------------------- MACs
  function shift1(b, rb) {
    const o = new Uint8Array(b.length);
    for (let i = 0; i < b.length; i++) o[i] = ((b[i] << 1) | (i + 1 < b.length ? b[i + 1] >> 7 : 0)) & 0xff;
    if (b[0] & 0x80) o[b.length - 1] ^= rb;
    return o;
  }
  function cmac(c, data) {
    const n = c.blockSize, rb = n === 16 ? 0x87 : 0x1b;
    const L = c.encrypt(new Uint8Array(n));
    const k1 = shift1(L, rb), k2 = shift1(k1, rb);
    const blocks = Math.max(1, Math.ceil(data.length / n));
    const complete = data.length > 0 && data.length % n === 0;
    const lastIn = data.subarray((blocks - 1) * n);
    const last = complete ? Uint8Array.from(lastIn) : pad(lastIn, 'iso9797-2', n);
    const k = complete ? k1 : k2;
    for (let j = 0; j < n; j++) last[j] ^= k[j];
    let x = new Uint8Array(n);
    for (let i = 0; i < blocks - 1; i++) { for (let j = 0; j < n; j++) x[j] ^= data[i * n + j]; x = c.encrypt(x); }
    for (let j = 0; j < n; j++) x[j] ^= last[j];
    return c.encrypt(x);
  }
  function cbcMacRaw(c, data, iv) {
    const n = c.blockSize;
    if (!data.length) fail('CBC-MAC: no data (use padding method 1 or 2 for empty input)');
    if (data.length % n) fail('Data length ' + data.length + ' is not a multiple of the ' + n + '-byte block; choose a padding method');
    let x = Uint8Array.from(iv);
    for (let i = 0; i < data.length; i += n) { for (let j = 0; j < n; j++) x[j] ^= data[i + j]; x = c.encrypt(x); }
    return x;
  }
  const MACS = [
    { id: 'cmac', name: 'CMAC (NIST SP 800-38B, ISO 9797-1 alg 5)', algs: ['aes', 'tdes', 'des', 'sm4'] },
    { id: 'cbcmac', name: 'CBC-MAC (ISO 9797-1 MAC algorithm 1)', algs: ['aes', 'tdes', 'des', 'sm4'], padding: true, iv: true },
    { id: 'retail', name: 'Retail MAC (ISO 9797-1 MAC algorithm 3, ANSI X9.19)', algs: ['tdes'], keySizes: [16, 24], padding: true, iv: true },
    { id: 'hmac', name: 'HMAC (RFC 2104)', hash: true },
    { id: 'gmac', name: 'GMAC (NIST SP 800-38D)', algs: ['aes', 'sm4'], iv: true },
  ];
  function mac(o) {
    if (!o || typeof o !== 'object') fail('Options object expected');
    const type = String(o.type || '').toLowerCase().replace(/[-_ ]/g, '');
    const data = bytes(o.data, 'Data');
    let full;
    if (type === 'hmac') {
      if (!o.hash) fail('HMAC needs a hash algorithm');
      full = CryptoHash.hmac(o.hash, bytes(o.key, 'Key'), data);
    } else if (type === 'cmac') {
      full = cmac(makeCipher(o.alg, o.key), data);
    } else if (type === 'cbcmac') {
      const c = makeCipher(o.alg, o.key);
      full = cbcMacRaw(c, pad(data, o.padding === undefined ? 'iso9797-1' : o.padding, c.blockSize), blockIv(o.iv, c.blockSize, 'CBC-MAC'));
    } else if (type === 'retail' || type === 'retailmac' || type === 'x919') {
      if (o.alg && cipherInfo(o.alg).blockSize !== 8) fail('Retail MAC is defined here for DES keys only (16 or 24 bytes)');
      const key = bytes(o.key, 'Key', true);
      if (key.length !== 16 && key.length !== 24) fail('Retail MAC key must be 16 or 24 bytes (double or triple length DES), got ' + key.length);
      const k1 = EmvCrypto.raw.des(key.subarray(0, 8)), k2 = EmvCrypto.raw.des(key.subarray(8, 16));
      const k3 = key.length === 24 ? EmvCrypto.raw.des(key.subarray(16, 24)) : k1;
      const h = cbcMacRaw(k1, pad(data, o.padding === undefined ? 'iso9797-1' : o.padding, 8), blockIv(o.iv, 8, 'Retail MAC'));
      full = k3.encrypt(k2.decrypt(h));
    } else if (type === 'gmac') {
      const info = cipherInfo(o.alg);
      if (info.blockSize !== 16) fail('GMAC is only available for AES and SM4');
      full = gcmCore(makeCipher(info.id, o.key), bytes(o.iv, 'IV', true), data, new Uint8Array(0), true, 16).tag;
    } else fail('Unknown MAC type "' + o.type + '" (use cmac, cbcmac, retail, hmac or gmac)');
    if (o.macLen === undefined || o.macLen === null || o.macLen === '') return full;
    const n = Number(o.macLen);
    if (!Number.isInteger(n) || n < 1 || n > full.length) fail('MAC length must be 1 to ' + full.length + ' bytes, got ' + o.macLen);
    return full.slice(0, n);
  }
  function macVerify(o) {
    const want = bytes(o && o.mac, 'MAC', true);
    const opts = Object.assign({}, o);
    if (opts.macLen === undefined || opts.macLen === null || opts.macLen === '') opts.macLen = want.length;
    const computed = mac(opts);
    return { valid: ctEqual(computed, want), computed };
  }

  function list() {
    return {
      ciphers: CIPHERS.map((c) => ({ id: c.id, name: c.name, blockSize: c.blockSize, keySizes: c.keySizes.slice(),
        modes: MODES.filter((m) => !m.blockSize || m.blockSize === c.blockSize).map((m) => m.id) })),
      modes: MODES.map((m) => ({ id: m.id, name: m.name, iv: m.iv, aead: !!m.aead, needsBlockMultiple: !!m.block,
        ivLen: m.id === 'gcm' ? 'any (12 recommended)' : m.id === 'ccm' ? '7-13' : m.iv ? 'block size' : 0,
        tagLens: m.id === 'gcm' ? [4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16] : m.id === 'ccm' ? [4, 6, 8, 10, 12, 14, 16] : undefined })),
      paddings: PADDINGS.map((p) => Object.assign({}, p)),
      macs: MACS.map((m) => Object.assign({}, m, { algs: m.algs && m.algs.slice() })),
      hashes: CryptoHash.list(),
    };
  }

  return {
    encrypt, decrypt, mac, macVerify, list,
    raw: {
      cipher: makeCipher, sm4: (key) => sm4Cipher(bytes(key, 'Key', true)), pad, unpad, cmac, cbcMac: cbcMacRaw, ctEqual,
      gcm: gcmCore, ccm: ccmCore, ghash: (h, data) => { const y = new Int32Array(4); ghash(ghashKey(h), y, data); return yBytes(y); },
      bytes,
    },
  };
});
