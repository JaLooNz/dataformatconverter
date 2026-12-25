/*
 * EMV / payment cryptography helpers, in plain JavaScript (no dependencies).
 *
 * Block ciphers: DES, TDES (2-key and 3-key), AES-128/192/256 with ECB / CBC.
 * Padding: ISO/IEC 9797-1 methods 1 (zeros) and 2 (80 then zeros).
 * MACs: ISO/IEC 9797-1 MAC algorithm 1 (CBC-MAC) and 3 (retail MAC), CMAC (NIST SP 800-38B)
 * for AES and TDES. Key check values, odd-parity check / fix, XOR.
 * EMV: ICC master key derivation (EMV Book 2 A1.4, options A and B), session keys (EMV common
 * session key derivation, Book 2 A1.3, and Mastercard SKD), ARQC / TC / AAC, ARPC methods 1 and 2,
 * CDOL1 data block builder. PIN blocks (ISO 9564-1 formats 0, 1, 2, 3, 4). Visa CVV / Mastercard CVC.
 *
 * Every public function takes hex strings (spaces and colons allowed) or Uint8Arrays and returns a
 * plain object; bad input gives { error } instead of throwing. Nothing is stored or sent anywhere.
 * These are for test keys only: plain JavaScript is not a constant-time or side-channel-safe
 * implementation.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.EmvCrypto = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // ---------- hex helpers ----------
  class InputError extends Error {}
  const fail = (msg) => { throw new InputError(msg); };

  function hexToBytes(v, what, opt) {
    if (v instanceof Uint8Array) return v;
    const s = String(v === undefined || v === null ? '' : v).replace(/0x/gi, '').replace(/[\s:,\-]/g, '');
    if (!/^[0-9a-fA-F]*$/.test(s)) fail((what || 'Value') + ': not hex (only 0-9, A-F and spaces are allowed)');
    if (s.length % 2) fail((what || 'Value') + ': odd number of hex digits (' + s.length + ')');
    if (!s.length && !(opt && opt.empty)) fail((what || 'Value') + ': empty');
    const out = new Uint8Array(s.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
    return out;
  }
  function toHex(b) {
    let s = '';
    for (let i = 0; i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16);
    return s.toUpperCase();
  }
  function digits(v, what, min, max) {
    const s = String(v === undefined || v === null ? '' : v).replace(/[\s\-]/g, '');
    if (!/^[0-9]*$/.test(s)) fail(what + ': digits only');
    if (s.length < min || s.length > max) fail(what + ': ' + (min === max ? min : min + '-' + max) + ' digits expected, got ' + s.length);
    return s;
  }
  function xorBytes(a, b) {
    const n = Math.min(a.length, b.length);
    const o = new Uint8Array(n);
    for (let i = 0; i < n; i++) o[i] = a[i] ^ b[i];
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
  function equal(a, b) {
    if (a.length !== b.length) return false;
    let d = 0;
    for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
    return d === 0;
  }
  // Digit string -> packed BCD bytes (length must be even).
  function bcd(s) {
    const o = new Uint8Array(s.length / 2);
    for (let i = 0; i < o.length; i++) o[i] = parseInt(s.substr(i * 2, 2), 16);
    return o;
  }
  // Wrap a public function: InputError (and any other failure) becomes { error }.
  function safe(fn) {
    return function (...args) {
      try { return fn.apply(null, args); } catch (e) { return { error: e instanceof InputError ? e.message : 'Internal error: ' + (e && e.message) }; }
    };
  }

  // ---------- DES (FIPS 46-3) ----------
  const IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7];
  const FP = [40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25];
  const E = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1];
  const P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25];
  const PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4];
  const PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32];
  const SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
  const S = [
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
      4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
      0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
      13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
      10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
      4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
      9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
      1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
      7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
  ];
  // Bit helpers on arrays of 0/1 (bit 1 = MSB of byte 0, as in the standard).
  function toBits(b) {
    const o = new Uint8Array(b.length * 8);
    for (let i = 0; i < o.length; i++) o[i] = (b[i >> 3] >> (7 - (i & 7))) & 1;
    return o;
  }
  function fromBits(bits) {
    const o = new Uint8Array(bits.length >> 3);
    for (let i = 0; i < bits.length; i++) o[i >> 3] |= bits[i] << (7 - (i & 7));
    return o;
  }
  const perm = (bits, table) => { const o = new Uint8Array(table.length); for (let i = 0; i < table.length; i++) o[i] = bits[table[i] - 1]; return o; };

  function desSchedule(key8) {
    const k = perm(toBits(key8), PC1);
    let c = k.slice(0, 28), d = k.slice(28);
    const subs = [];
    for (let r = 0; r < 16; r++) {
      for (let s = 0; s < SHIFTS[r]; s++) {
        c = Uint8Array.from([...c.slice(1), c[0]]);
        d = Uint8Array.from([...d.slice(1), d[0]]);
      }
      subs.push(perm(concat(c, d), PC2));
    }
    return subs;
  }
  function desBlock(subs, block, decrypt) {
    const b = perm(toBits(block), IP);
    let l = b.slice(0, 32), r = b.slice(32);
    for (let i = 0; i < 16; i++) {
      const k = subs[decrypt ? 15 - i : i];
      const x = perm(r, E);
      for (let j = 0; j < 48; j++) x[j] ^= k[j];
      const f = new Uint8Array(32);
      for (let s = 0; s < 8; s++) {
        const o = s * 6;
        const row = (x[o] << 1) | x[o + 5];
        const col = (x[o + 1] << 3) | (x[o + 2] << 2) | (x[o + 3] << 1) | x[o + 4];
        const v = S[s][row * 16 + col];
        for (let t = 0; t < 4; t++) f[s * 4 + t] = (v >> (3 - t)) & 1;
      }
      const pf = perm(f, P);
      const nr = new Uint8Array(32);
      for (let j = 0; j < 32; j++) nr[j] = l[j] ^ pf[j];
      l = r; r = nr;
    }
    return fromBits(perm(concat(r, l), FP));
  }

  // A cipher object: { blockSize, encrypt(block), decrypt(block), name }.
  function desCipher(key) {
    if (key.length === 8) {
      const k = desSchedule(key);
      return { name: 'DES', blockSize: 8, encrypt: (b) => desBlock(k, b, false), decrypt: (b) => desBlock(k, b, true) };
    }
    if (key.length === 16 || key.length === 24) {
      const k1 = desSchedule(key.subarray(0, 8)), k2 = desSchedule(key.subarray(8, 16));
      const k3 = key.length === 24 ? desSchedule(key.subarray(16, 24)) : k1;
      return {
        name: key.length === 16 ? 'TDES (2-key)' : 'TDES (3-key)', blockSize: 8,
        encrypt: (b) => desBlock(k3, desBlock(k2, desBlock(k1, b, false), true), false),
        decrypt: (b) => desBlock(k1, desBlock(k2, desBlock(k3, b, true), false), true),
      };
    }
    fail('DES / TDES key must be 8, 16 or 24 bytes, got ' + key.length);
  }

  // ---------- AES (FIPS 197) ----------
  const SBOX = new Uint8Array(256), INV = new Uint8Array(256);
  (function initAes() {
    let p = 1, q = 1;
    do {
      p = p ^ ((p << 1) & 0xff) ^ (p & 0x80 ? 0x1b : 0);
      q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xff;
      if (q & 0x80) q ^= 0x09;
      const x = q ^ ((q << 1 | q >> 7) & 0xff) ^ ((q << 2 | q >> 6) & 0xff) ^ ((q << 3 | q >> 5) & 0xff) ^ ((q << 4 | q >> 4) & 0xff) ^ 0x63;
      SBOX[p] = x; INV[x] = p;
    } while (p !== 1);
    SBOX[0] = 0x63; INV[0x63] = 0;
  })();
  const xt = (a) => ((a << 1) ^ (a & 0x80 ? 0x1b : 0)) & 0xff;
  function gmul(a, b) {
    let r = 0;
    while (b) { if (b & 1) r ^= a; a = xt(a); b >>= 1; }
    return r;
  }
  function aesExpand(key) {
    const nk = key.length / 4, nr = nk + 6;
    const w = new Uint8Array(16 * (nr + 1));
    w.set(key);
    let rcon = 1;
    for (let i = nk; i < 4 * (nr + 1); i++) {
      let t = w.slice((i - 1) * 4, i * 4);
      if (i % nk === 0) {
        t = Uint8Array.of(SBOX[t[1]] ^ rcon, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]);
        rcon = xt(rcon);
      } else if (nk > 6 && i % nk === 4) {
        t = t.map((x) => SBOX[x]);
      }
      for (let j = 0; j < 4; j++) w[i * 4 + j] = w[(i - nk) * 4 + j] ^ t[j];
    }
    return { w, nr };
  }
  function aesEnc(ks, inp) {
    const s = Uint8Array.from(inp);
    const { w, nr } = ks;
    for (let i = 0; i < 16; i++) s[i] ^= w[i];
    for (let r = 1; r <= nr; r++) {
      for (let i = 0; i < 16; i++) s[i] = SBOX[s[i]];
      // ShiftRows (column-major state: s[r + 4c])
      let t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
      t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
      t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
      if (r !== nr) {
        for (let c = 0; c < 4; c++) {
          const a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
          s[4 * c] = xt(a0) ^ xt(a1) ^ a1 ^ a2 ^ a3;
          s[4 * c + 1] = a0 ^ xt(a1) ^ xt(a2) ^ a2 ^ a3;
          s[4 * c + 2] = a0 ^ a1 ^ xt(a2) ^ xt(a3) ^ a3;
          s[4 * c + 3] = xt(a0) ^ a0 ^ a1 ^ a2 ^ xt(a3);
        }
      }
      for (let i = 0; i < 16; i++) s[i] ^= w[r * 16 + i];
    }
    return s;
  }
  function aesDec(ks, inp) {
    const s = Uint8Array.from(inp);
    const { w, nr } = ks;
    for (let i = 0; i < 16; i++) s[i] ^= w[nr * 16 + i];
    for (let r = nr - 1; r >= 0; r--) {
      // InvShiftRows
      let t = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;
      t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
      t = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = t;
      for (let i = 0; i < 16; i++) s[i] = INV[s[i]];
      for (let i = 0; i < 16; i++) s[i] ^= w[r * 16 + i];
      if (r !== 0) {
        for (let c = 0; c < 4; c++) {
          const a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
          s[4 * c] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
          s[4 * c + 1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
          s[4 * c + 2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
          s[4 * c + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
        }
      }
    }
    return s;
  }
  function aesCipher(key) {
    if (key.length !== 16 && key.length !== 24 && key.length !== 32) fail('AES key must be 16, 24 or 32 bytes, got ' + key.length);
    const ks = aesExpand(key);
    return { name: 'AES-' + key.length * 8, blockSize: 16, encrypt: (b) => aesEnc(ks, b), decrypt: (b) => aesDec(ks, b) };
  }
  function makeCipher(alg, key) {
    if (alg === 'aes') return aesCipher(key);
    if (alg === 'des' || alg === 'tdes') return desCipher(key);
    fail('Unknown algorithm ' + alg);
  }

  // ---------- modes and padding ----------
  function pad(data, method, n) {
    if (method === 'none' || !method) return data;
    if (method === 'm1') {
      if (data.length && data.length % n === 0) return data;
      return concat(data, new Uint8Array(n - (data.length % n)));
    }
    if (method === 'm2') {
      const extra = n - (data.length % n);
      const o = concat(data, new Uint8Array(extra));
      o[data.length] = 0x80;
      return o;
    }
    fail('Unknown padding ' + method);
  }
  function unpadM2(data) {
    let i = data.length - 1;
    while (i >= 0 && data[i] === 0) i--;
    if (i < 0 || data[i] !== 0x80) return null;
    return data.subarray(0, i);
  }
  function runMode(c, mode, op, data, iv) {
    const n = c.blockSize;
    if (data.length % n) fail('Data length ' + data.length + ' is not a multiple of the ' + n + '-byte block; choose a padding method');
    if (mode === 'cbc') {
      iv = iv && iv.length ? iv : new Uint8Array(n);
      if (iv.length !== n) fail('IV must be ' + n + ' bytes, got ' + iv.length);
    } else if (mode !== 'ecb') fail('Unknown mode ' + mode);
    const out = new Uint8Array(data.length);
    let prev = iv;
    for (let i = 0; i < data.length; i += n) {
      const blk = data.subarray(i, i + n);
      if (op === 'encrypt') {
        const r = c.encrypt(mode === 'cbc' ? xorBytes(blk, prev) : blk);
        out.set(r, i);
        prev = r;
      } else {
        const r = c.decrypt(blk);
        out.set(mode === 'cbc' ? xorBytes(r, prev) : r, i);
        prev = blk;
      }
    }
    return out;
  }

  // ---------- MACs ----------
  function cbcMac(c, data) {
    let x = new Uint8Array(c.blockSize);
    for (let i = 0; i < data.length; i += c.blockSize) x = c.encrypt(xorBytes(x, data.subarray(i, i + c.blockSize)));
    return x;
  }
  // ISO/IEC 9797-1 MAC algorithm 3 with DES: CBC with K1, last block decrypt K2, encrypt K1 (or K3).
  function retailMac(key, data) {
    if (key.length !== 16 && key.length !== 24) fail('Retail MAC key must be 16 or 24 bytes, got ' + key.length);
    const k1 = desCipher(key.subarray(0, 8)), k2 = desCipher(key.subarray(8, 16));
    const k3 = key.length === 24 ? desCipher(key.subarray(16, 24)) : k1;
    const h = cbcMac(k1, data);
    return k3.encrypt(k2.decrypt(h));
  }
  function shift1(b, rb) {
    const o = new Uint8Array(b.length);
    for (let i = 0; i < b.length; i++) o[i] = ((b[i] << 1) | (i + 1 < b.length ? b[i + 1] >> 7 : 0)) & 0xff;
    if (b[0] & 0x80) o[b.length - 1] ^= rb;
    return o;
  }
  function cmacRaw(c, data) {
    const n = c.blockSize, rb = n === 16 ? 0x87 : 0x1b;
    const L = c.encrypt(new Uint8Array(n));
    const k1 = shift1(L, rb), k2 = shift1(k1, rb);
    const blocks = Math.max(1, Math.ceil(data.length / n));
    const complete = data.length > 0 && data.length % n === 0;
    const last = complete ? xorBytes(data.subarray((blocks - 1) * n), k1) : xorBytes(pad(data.subarray((blocks - 1) * n), 'm2', n), k2);
    let x = new Uint8Array(n);
    for (let i = 0; i < blocks - 1; i++) x = c.encrypt(xorBytes(x, data.subarray(i * n, i * n + n)));
    return { mac: c.encrypt(xorBytes(x, last)), L, k1, k2 };
  }

  // ---------- SHA-1 (for EMV option B only) ----------
  function sha1(msg) {
    const ml = msg.length;
    const len = ((ml + 9 + 63) >> 6) << 6;
    const m = new Uint8Array(len);
    m.set(msg); m[ml] = 0x80;
    const bits = ml * 8;
    m[len - 4] = (bits >>> 24) & 0xff; m[len - 3] = (bits >>> 16) & 0xff; m[len - 2] = (bits >>> 8) & 0xff; m[len - 1] = bits & 0xff;
    m[len - 5] = Math.floor(bits / 0x100000000) & 0xff;
    let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
    const w = new Int32Array(80);
    const rol = (x, n) => (x << n) | (x >>> (32 - n));
    for (let o = 0; o < len; o += 64) {
      for (let i = 0; i < 16; i++) w[i] = (m[o + 4 * i] << 24) | (m[o + 4 * i + 1] << 16) | (m[o + 4 * i + 2] << 8) | m[o + 4 * i + 3];
      for (let i = 16; i < 80; i++) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
      let a = h0, b = h1, c = h2, d = h3, e = h4;
      for (let i = 0; i < 80; i++) {
        let f, k;
        if (i < 20) { f = (b & c) | (~b & d); k = 0x5a827999; } else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; } else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; } else { f = b ^ c ^ d; k = 0xca62c1d6; }
        const t = (rol(a, 5) + f + e + k + w[i]) | 0;
        e = d; d = c; c = rol(b, 30); b = a; a = t;
      }
      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0; h4 = (h4 + e) | 0;
    }
    const out = new Uint8Array(20);
    [h0, h1, h2, h3, h4].forEach((h, i) => { out[4 * i] = h >>> 24; out[4 * i + 1] = (h >>> 16) & 0xff; out[4 * i + 2] = (h >>> 8) & 0xff; out[4 * i + 3] = h & 0xff; });
    return out;
  }

  // ---------- parity ----------
  const oddParity = (b) => { let x = b; x ^= x >> 4; x ^= x >> 2; x ^= x >> 1; return (x & 1) === 1; };
  const fixParity = (key) => key.map((b) => (oddParity(b) ? b : b ^ 1));

  // ---------- public API ----------
  const PADDINGS = { none: 'none', m1: 'ISO 9797-1 method 1 (zeros)', m2: 'ISO 9797-1 method 2 (80 00..)' };

  // opts: { alg: 'tdes' | 'aes' ('des' = 'tdes'; key length picks DES / 2-key / 3-key), mode: 'ecb' | 'cbc',
  //         op: 'encrypt' | 'decrypt', key, data, iv?, padding?: 'none' | 'm1' | 'm2' (encrypt adds it, decrypt strips method 2) }
  const cipher = safe(function (o) {
    const key = hexToBytes(o.key, 'Key');
    const c = makeCipher(o.alg || 'tdes', key);
    let data = hexToBytes(o.data, 'Data', { empty: true });
    const iv = o.iv ? hexToBytes(o.iv, 'IV', { empty: true }) : null;
    const op = o.op === 'decrypt' ? 'decrypt' : 'encrypt';
    const mode = o.mode || 'ecb';
    const padding = o.padding || 'none';
    const res = { cipher: c.name, mode: mode.toUpperCase() };
    if (op === 'encrypt') {
      data = pad(data, padding, c.blockSize);
      if (!data.length) fail('Data: empty');
      res.input = toHex(data);
      res.hex = toHex(runMode(c, mode, op, data, iv));
    } else {
      if (!data.length) fail('Data: empty');
      const out = runMode(c, mode, op, data, iv);
      res.raw = toHex(out);
      if (padding === 'm2') {
        const u = unpadM2(out);
        if (!u) fail('Decrypted data does not end with method 2 padding (80 00..). Raw result: ' + toHex(out));
        res.hex = toHex(u);
      } else res.hex = res.raw;
    }
    return res;
  });

  // opts: { alg: 'm1' | 'm3' | 'cmac', cipher: 'tdes' | 'aes' (m1 / cmac), key, data, padding: 'm1' | 'm2' (m1 / m3), length?: bytes }
  const mac = safe(function (o) {
    const key = hexToBytes(o.key, 'Key');
    const data = hexToBytes(o.data, 'Data', { empty: true });
    const alg = o.alg || 'm3';
    const res = {};
    let m;
    if (alg === 'cmac') {
      const c = makeCipher(o.cipher || 'aes', key);
      const r = cmacRaw(c, data);
      m = r.mac;
      Object.assign(res, { name: c.name + '-CMAC (NIST SP 800-38B)', L: toHex(r.L), k1: toHex(r.k1), k2: toHex(r.k2) });
    } else {
      const padding = o.padding || 'm2';
      if (padding !== 'm1' && padding !== 'm2') fail('MAC padding must be method 1 or 2');
      if (alg === 'm3') {
        const p = pad(data, padding, 8);
        if (!p.length) fail('Data: empty (method 1 padding needs at least one byte)');
        m = retailMac(key, p);
        res.name = 'ISO 9797-1 MAC algorithm 3 (retail MAC, DES)';
        res.padded = toHex(p);
      } else if (alg === 'm1') {
        const c = makeCipher(o.cipher || 'tdes', key);
        const p = pad(data, padding, c.blockSize);
        if (!p.length) fail('Data: empty (method 1 padding needs at least one byte)');
        m = cbcMac(c, p);
        res.name = 'ISO 9797-1 MAC algorithm 1 (CBC-MAC, ' + c.name + ')';
        res.padded = toHex(p);
      } else fail('Unknown MAC algorithm ' + alg);
    }
    res.full = toHex(m);
    const len = o.length ? Math.max(1, Math.min(m.length, o.length | 0)) : m.length;
    res.hex = toHex(m.subarray(0, len));
    return res;
  });

  // opts: { key, alg: 'tdes' | 'aes', method: 'encrypt' | 'cmac', length?: 3 }
  const kcv = safe(function (o) {
    const key = hexToBytes(o.key, 'Key');
    const c = makeCipher(o.alg || 'tdes', key);
    const zeros = new Uint8Array(c.blockSize);
    const method = o.method || 'encrypt';
    const full = method === 'cmac' ? cmacRaw(c, zeros).mac : c.encrypt(zeros);
    const len = Math.max(1, Math.min(full.length, (o.length | 0) || 3));
    return {
      cipher: c.name, hex: toHex(full.subarray(0, len)), full: toHex(full),
      method: method === 'cmac' ? 'CMAC of ' + c.blockSize + ' zero bytes' : c.name + ' encryption of ' + c.blockSize + ' zero bytes',
    };
  });

  const parity = safe(function (o) {
    const key = hexToBytes(o.key, 'Key');
    const bad = [];
    for (let i = 0; i < key.length; i++) if (!oddParity(key[i])) bad.push(i);
    return { ok: bad.length === 0, badBytes: bad, fixed: toHex(fixParity(key)) };
  });

  const xor = safe(function (o) {
    const a = hexToBytes(o.a, 'Value A'), b = hexToBytes(o.b, 'Value B');
    if (a.length !== b.length) fail('Values have different lengths (' + a.length + ' and ' + b.length + ' bytes)');
    return { hex: toHex(xorBytes(a, b)) };
  });

  // Option B decimalisation (EMV Book 2 A1.4.2): digits of the SHA-1 hex first, then A-F as 0-5.
  function decimalize(hex, n) {
    let out = '';
    for (const ch of hex) if (out.length < n && ch >= '0' && ch <= '9') out += ch;
    for (const ch of hex) if (out.length < n && ch >= 'A') out += String(ch.charCodeAt(0) - 65);
    return out;
  }
  // TDES only (the AES variants are not implemented here).
  // opts: { imk (16 or 24 bytes), pan, psn ('00' if absent), method: 'auto' | 'A' | 'B', parity: true (set odd parity on the result) }
  const deriveIccMk = safe(function (o) {
    const imk = hexToBytes(o.imk, 'IMK');
    if (imk.length !== 16 && imk.length !== 24) fail('IMK must be a 16 or 24 byte TDES key, got ' + imk.length);
    const c = desCipher(imk);
    const pan = digits(o.pan, 'PAN', 1, 19);
    const psn = o.psn === undefined || o.psn === null || String(o.psn).trim() === '' ? '00' : digits(o.psn, 'PAN sequence number', 1, 2).padStart(2, '0');
    let method = o.method || 'auto';
    if (method === 'auto') method = pan.length > 16 ? 'B' : 'A';
    const res = { method: 'Option ' + method, pan, psn };
    let y;
    if (method === 'A') {
      y = (pan + psn).slice(-16).padStart(16, '0');
    } else if (method === 'B') {
      let x = pan + psn;
      if (x.length % 2) x = '0' + x;
      const h = toHex(sha1(bcd(x)));
      res.sha1 = h;
      y = decimalize(h, 16);
    } else fail('Unknown derivation method ' + method);
    res.y = y;
    const yb = bcd(y);
    const zl = c.encrypt(yb), zr = c.encrypt(yb.map((b) => b ^ 0xff));
    res.zl = toHex(zl); res.zr = toHex(zr);
    let mk = concat(zl, zr);
    res.raw = toHex(mk);
    if (o.parity !== false) mk = fixParity(mk);
    res.hex = toHex(mk);
    res.kcv = toHex(desCipher(mk).encrypt(new Uint8Array(8)).subarray(0, 3));
    return res;
  });

  // opts: { mk, atc (2 bytes), un? (4 bytes, Mastercard SKD), method: 'emv' | 'mc' | 'none', alg: 'tdes' | 'aes' }
  const deriveSessionKey = safe(function (o) {
    const alg = o.alg || 'tdes';
    const mk = hexToBytes(o.mk, 'ICC master key');
    const c = makeCipher(alg, mk);
    const atc = hexToBytes(o.atc, 'ATC');
    if (atc.length !== 2) fail('ATC must be 2 bytes, got ' + atc.length);
    const method = o.method || 'emv';
    if (method === 'none') return { method: 'None (ICC master key used directly)', hex: toHex(mk) };
    if (method === 'mc') {
      if (c.blockSize !== 8) fail('Mastercard SKD is defined for TDES keys');
      const un = hexToBytes(o.un, 'Unpredictable number');
      if (un.length !== 4) fail('Unpredictable number must be 4 bytes, got ' + un.length);
      const rl = concat(atc, Uint8Array.of(0xf0, 0x00), un), rr = concat(atc, Uint8Array.of(0x0f, 0x00), un);
      const sk = fixParity(concat(c.encrypt(rl), c.encrypt(rr)));
      return { method: 'Mastercard SKD', rLeft: toHex(rl), rRight: toHex(rr), hex: toHex(sk) };
    }
    if (method !== 'emv') fail('Unknown session key method ' + method);
    if (c.blockSize === 8) {
      const rl = concat(atc, Uint8Array.of(0xf0, 0, 0, 0, 0, 0)), rr = concat(atc, Uint8Array.of(0x0f, 0, 0, 0, 0, 0));
      const sk = fixParity(concat(c.encrypt(rl), c.encrypt(rr)));
      return { method: 'EMV common session key (Book 2 A1.3.1)', rLeft: toHex(rl), rRight: toHex(rr), hex: toHex(sk) };
    }
    if (mk.length !== 16) fail('AES session key derivation is only implemented for AES-128 master keys');
    const r = concat(atc, new Uint8Array(14));
    return { method: 'EMV common session key (Book 2 A1.3.1, AES-128)', rLeft: toHex(r), hex: toHex(c.encrypt(r)) };
  });

  // ---------- CDOL1 data block ----------
  const CDOL_TAGS = [
    ['9F02', 6, 'Amount, Authorised'], ['9F03', 6, 'Amount, Other'], ['9F1A', 2, 'Terminal Country Code'],
    ['95', 5, 'Terminal Verification Results'], ['5F2A', 2, 'Transaction Currency Code'], ['9A', 3, 'Transaction Date'],
    ['9C', 1, 'Transaction Type'], ['9F37', 4, 'Unpredictable Number'], ['82', 2, 'Application Interchange Profile'],
    ['9F36', 2, 'Application Transaction Counter'], ['9F10', 0, 'Issuer Application Data'],
  ];
  function parseTlv(b) {
    const map = {};
    let i = 0;
    const walk = (end) => {
      while (i < end) {
        if (b[i] === 0x00 || b[i] === 0xff) { i++; continue; }
        const ts = i;
        const constructed = b[i] & 0x20;
        if ((b[i++] & 0x1f) === 0x1f) { while (i < end && b[i] & 0x80) i++; i++; }
        if (i >= end) fail('TLV: truncated tag at offset ' + ts);
        const tag = toHex(b.subarray(ts, i));
        let len = b[i++];
        if (len & 0x80) {
          const n = len & 0x7f;
          if (n < 1 || n > 3 || i + n > end) fail('TLV: bad length for tag ' + tag);
          len = 0;
          for (let k = 0; k < n; k++) len = len * 256 + b[i++];
        }
        if (i + len > end) fail('TLV: value of tag ' + tag + ' runs past the end');
        if (constructed) { const e = i + len; walk(e); i = e; } else { if (!(tag in map)) map[tag] = b.subarray(i, i + len); i += len; }
      }
    };
    walk(b.length);
    return map;
  }
  // opts: { tlv } (hex of TLV data elements, nested templates such as 77 / 70 are searched too)
  const buildCdol1 = safe(function (o) {
    const map = parseTlv(hexToBytes(o.tlv, 'TLV data'));
    const parts = [];
    const missing = [];
    const warnings = [];
    for (const [tag, len, name] of CDOL_TAGS) {
      const v = map[tag];
      if (!v) { missing.push(tag); continue; }
      if (len && v.length !== len) warnings.push(tag + ' is ' + v.length + ' bytes, expected ' + len);
      parts.push({ tag, name, hex: toHex(v) });
    }
    return { hex: parts.map((p) => p.hex).join(''), parts, missing, warnings };
  });

  // Application cryptogram (ARQC / TC / AAC are computed the same way).
  // opts: { sk, data, padding: 'm2' | 'm1', alg: 'tdes' | 'aes', mac?: 'm3' | 'm1' (TDES only; default m3) }
  function acCore(o) {
    const alg = o.alg || 'tdes';
    const sk = hexToBytes(o.sk, 'Session key');
    const data = hexToBytes(o.data, 'Transaction data');
    const padding = o.padding || 'm2';
    if (alg === 'aes') {
      const c = aesCipher(sk);
      const r = cmacRaw(c, data);
      return { name: 'AES-CMAC, leftmost 8 bytes', padded: toHex(data), full: toHex(r.mac), hex: toHex(r.mac.subarray(0, 8)) };
    }
    if (sk.length !== 16 && sk.length !== 24) fail('Session key must be a 16 or 24 byte TDES key, got ' + sk.length);
    if (padding !== 'm1' && padding !== 'm2') fail('Padding must be method 1 or 2');
    const p = pad(data, padding, 8);
    const m = (o.mac || 'm3') === 'm1' ? cbcMac(desCipher(sk), p) : retailMac(sk, p);
    return { name: (o.mac === 'm1' ? 'ISO 9797-1 MAC algorithm 1 (TDES CBC-MAC)' : 'ISO 9797-1 MAC algorithm 3 (retail MAC)') + ', ' + PADDINGS[padding], padded: toHex(p), hex: toHex(m) };
  }
  const cryptogram = safe(function (o) {
    const r = acCore(o);
    if (o.expected !== undefined && String(o.expected).trim() !== '') {
      const exp = hexToBytes(o.expected, 'Cryptogram to verify');
      r.match = equal(exp, hexToBytes(r.hex));
    }
    return r;
  });

  // opts: { method: 1 | 2, sk, arqc (8 bytes), arc (2 bytes, method 1), csu (4 bytes, method 2), pad (proprietary auth data, 0-8 bytes), alg }
  const arpc = safe(function (o) {
    const alg = o.alg || 'tdes';
    const sk = hexToBytes(o.sk, 'Session key');
    const ac = hexToBytes(o.arqc, 'ARQC');
    if (ac.length !== 8) fail('ARQC must be 8 bytes, got ' + ac.length);
    if (String(o.method) === '2') {
      const csu = hexToBytes(o.csu, 'CSU');
      if (csu.length !== 4) fail('CSU must be 4 bytes, got ' + csu.length);
      const pad8 = hexToBytes(o.pad || '', 'Proprietary Authentication Data', { empty: true });
      if (pad8.length > 8) fail('Proprietary Authentication Data is at most 8 bytes');
      const data = concat(ac, csu, pad8);
      const r = acCore({ alg, sk, data, padding: 'm2' });
      return { method: 'ARPC method 2', input: toHex(data), padded: r.padded, full: r.hex, hex: r.hex.slice(0, 8), response: r.hex.slice(0, 8) + toHex(csu) + toHex(pad8) };
    }
    const arc = hexToBytes(o.arc, 'ARC');
    if (arc.length !== 2) fail('ARC must be 2 bytes, got ' + arc.length);
    const c = alg === 'aes' ? aesCipher(sk) : desCipher(sk);
    if (alg !== 'aes' && sk.length === 8) fail('Session key must be a 16 or 24 byte TDES key');
    const y = new Uint8Array(c.blockSize);
    y.set(ac);
    y[0] ^= arc[0]; y[1] ^= arc[1];
    const out = c.encrypt(y);
    return { method: 'ARPC method 1', input: toHex(y), full: toHex(out), hex: toHex(out.subarray(0, 8)), response: toHex(out.subarray(0, 8)) + toHex(arc) };
  });

  // ---------- PIN blocks (ISO 9564-1) ----------
  function randomNibbles(n, from) {
    const r = new Uint8Array(n);
    if (typeof crypto !== 'undefined' && crypto.getRandomValues) crypto.getRandomValues(r);
    else for (let i = 0; i < n; i++) r[i] = Math.floor(Math.random() * 256);
    let s = '';
    for (let i = 0; i < n; i++) s += (from === 'A' ? 10 + (r[i] % 6) : r[i] % 16).toString(16).toUpperCase();
    return s;
  }
  function panField(pan, format) {
    if (format === 4) {
      const m = pan.length - 12;
      return hexToBytes((m.toString(16) + pan).padEnd(32, '0'));
    }
    return hexToBytes('0000' + pan.slice(0, -1).slice(-12).padStart(12, '0'));
  }
  // opts: { format: 0 | 1 | 2 | 3 | 4, pin, pan (0, 3, 4), fill? (hex nibbles for formats 1 / 3 / 4, random otherwise), key? (TDES / AES PEK) }
  const pinBlock = safe(function (o) {
    const f = parseInt(o.format, 10);
    if (![0, 1, 2, 3, 4].includes(f)) fail('PIN block format must be 0, 1, 2, 3 or 4');
    const pin = digits(o.pin, 'PIN', 4, 12);
    const fillIn = String(o.fill || '').replace(/\s/g, '').toUpperCase();
    if (fillIn && !/^[0-9A-F]*$/.test(fillIn)) fail('Fill: hex digits only');
    const head = f.toString(16) + pin.length.toString(16).toUpperCase() + pin;
    const res = { format: f };
    let block;
    if (f === 4) {
      const pan = digits(o.pan, 'PAN', 12, 19);
      const fill = fillIn || randomNibbles(16);
      if (fill.length !== 16) fail('Fill for format 4 must be 16 hex digits (the random half)');
      const pinField = (head.padEnd(16, 'A')) + fill;
      res.pinField = pinField; res.panField = toHex(panField(pan, 4));
      if (!o.key) { res.hex = pinField; res.note = 'Format 4 is only defined enciphered; enter an AES key to get the PIN block'; return res; }
      const c = aesCipher(hexToBytes(o.key, 'PIN key'));
      const i1 = c.encrypt(hexToBytes(pinField));
      res.intermediate = toHex(i1);
      res.hex = res.encrypted = toHex(c.encrypt(xorBytes(i1, panField(pan, 4))));
      return res;
    }
    const n = 16 - head.length;
    let fill;
    if (f === 0 || f === 2) fill = 'F'.repeat(n);
    else {
      fill = fillIn ? fillIn.slice(0, n) : randomNibbles(n, f === 3 ? 'A' : '');
      if (fill.length < n) fail('Fill: ' + n + ' hex digits needed');
      if (f === 3 && !/^[A-F]*$/.test(fill)) fail('Format 3 fill digits must be A-F');
    }
    const pinField = head + fill;
    res.pinField = pinField;
    block = hexToBytes(pinField);
    if (f === 0 || f === 3) {
      const pan = digits(o.pan, 'PAN', 13, 19);
      const pf = panField(pan, 0);
      res.panField = toHex(pf);
      block = xorBytes(block, pf);
    }
    res.hex = toHex(block);
    if (o.key) {
      const c = desCipher(hexToBytes(o.key, 'PIN key'));
      res.encrypted = toHex(c.encrypt(block));
    }
    return res;
  });
  // opts: { block (clear, or enciphered when key is given), format?: auto from the first nibble (0, 1, 2, 3; 4 needs key + pan), pan, key? }
  const parsePinBlock = safe(function (o) {
    let b = hexToBytes(o.block, 'PIN block');
    const res = {};
    const fmt = o.format === undefined || o.format === '' || o.format === 'auto' ? null : parseInt(o.format, 10);
    if (fmt === 4 || b.length === 16) {
      const pan = digits(o.pan, 'PAN', 12, 19);
      const c = aesCipher(hexToBytes(o.key, 'PIN key (AES, format 4)'));
      if (b.length !== 16) fail('Format 4 PIN block must be 16 bytes');
      const i1 = xorBytes(c.decrypt(b), panField(pan, 4));
      res.intermediate = toHex(i1);
      b = c.decrypt(i1);
      res.pinField = toHex(b);
    } else {
      if (b.length !== 8) fail('PIN block must be 8 bytes, got ' + b.length);
      if (o.key) { b = desCipher(hexToBytes(o.key, 'PIN key')).decrypt(b); res.clear = toHex(b); }
      const f0 = b[0] >> 4;
      if (f0 === 0 || f0 === 3) {
        const pan = digits(o.pan, 'PAN', 13, 19);
        const pf = panField(pan, 0);
        res.panField = toHex(pf);
        b = xorBytes(b, pf);
      }
      res.pinField = toHex(b);
    }
    const s = res.pinField;
    res.format = parseInt(s[0], 16);
    if (fmt !== null && fmt !== res.format) fail('Format nibble is ' + s[0] + ', expected ' + fmt + ' (wrong PAN or key?)');
    if (res.format > 4) fail('Unknown PIN block format nibble ' + s[0] + ' (wrong PAN or key?)');
    const n = parseInt(s[1], 16);
    if (n < 4 || n > 12) fail('PIN length nibble is ' + s[1] + ' (4-12 expected; wrong PAN or key?)');
    const pin = s.substr(2, n);
    if (!/^[0-9]+$/.test(pin)) fail('PIN digits are not decimal: ' + pin + ' (wrong PAN or key?)');
    const fill = res.format === 4 ? s.slice(2 + n, 16) : s.slice(2 + n);
    if ((res.format === 0 || res.format === 2) && !/^F*$/.test(fill)) res.warning = 'Fill is not all F: ' + fill;
    if (res.format === 3 && !/^[A-F]*$/.test(fill)) res.warning = 'Format 3 fill should be A-F: ' + fill;
    if (res.format === 4 && !/^A*$/.test(fill)) res.warning = 'Format 4 fill should be A: ' + fill;
    res.pin = pin;
    res.fill = fill;
    return res;
  });

  // ---------- CVV / CVC (Visa CVV, Mastercard CVC1; CVV2 / CVC2 use service code 000) ----------
  // opts: { cvka, cvkb (or cvk = 16 bytes), pan, exp (YYMM), svc (3 digits) }
  const cvv = safe(function (o) {
    let ka, kb;
    if (o.cvk) {
      const k = hexToBytes(o.cvk, 'CVK');
      if (k.length !== 16) fail('CVK pair must be 16 bytes');
      ka = k.subarray(0, 8); kb = k.subarray(8);
    } else {
      ka = hexToBytes(o.cvka, 'CVK A'); kb = hexToBytes(o.cvkb, 'CVK B');
      if (ka.length !== 8 || kb.length !== 8) fail('CVK A and CVK B must be 8 bytes each');
    }
    const pan = digits(o.pan, 'PAN', 12, 19);
    const exp = digits(o.exp, 'Expiry (YYMM)', 4, 4);
    const svc = digits(o.svc, 'Service code', 3, 3);
    const d = (pan + exp + svc).padEnd(32, '0');
    const b1 = hexToBytes(d.slice(0, 16)), b2 = hexToBytes(d.slice(16));
    const r1 = desCipher(ka).encrypt(b1);
    const x = xorBytes(r1, b2);
    const r2 = desCipher(concat(ka, kb)).encrypt(x);
    const h = toHex(r2);
    const dec = decimalize(h, 16);
    return { data: d, block1: toHex(b1), block2: toHex(b2), step1: toHex(r1), xored: toHex(x), result: h, decimalized: dec, hex: dec.slice(0, 3) };
  });

  // Low-level primitives (Uint8Array in / out; these throw on bad sizes).
  const raw = {
    des: (key) => desCipher(key), aes: (key) => aesCipher(key),
    ecb: (c, op, data) => runMode(c, 'ecb', op, data), cbc: (c, op, data, iv) => runMode(c, 'cbc', op, data, iv),
    cmac: (c, data) => cmacRaw(c, data).mac, retailMac, cbcMac, pad, unpadM2, sha1, xor: xorBytes, hexToBytes, toHex,
  };

  return {
    cipher, mac, kcv, parity, xor, deriveIccMk, deriveSessionKey, buildCdol1, cryptogram, arpc, pinBlock, parsePinBlock, cvv,
    parseHex: safe((v) => ({ bytes: hexToBytes(v, 'Value', { empty: true }) })),
    CDOL_TAGS: CDOL_TAGS.map(([tag, len, name]) => ({ tag, len, name })),
    raw,
  };
});
