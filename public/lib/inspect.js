/*
 * Hex editor helpers: "Copy as" formatters, hex paste parsing, checksums / CRCs / hashes
 * and data-inspector values. Pure functions, no DOM. Browser: window.Inspect; Node: require().
 *
 *   Inspect.format(bytes, kind, { base }) -> { text, warning }   kinds: Inspect.FORMATS[].id
 *   Inspect.parseHex(text) -> Uint8Array (throws Error on invalid input)
 *   Inspect.ALGORITHMS: [{ id, name, bits, kind, note? }]
 *   Inspect.createHasher(id) -> { update(u8), digest() -> { value, hex, text } }
 *   Inspect.checksums(bytes, ids?) -> { id: text }        (synchronous convenience)
 *   Inspect.inspect(bytes, offset, range?) -> [{ id, label, le, be } | { id, label, value }]
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.Inspect = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const DASH = '—';
  const HEXU = [];
  const HEXL = [];
  for (let i = 0; i < 256; i++) {
    HEXL.push((i < 16 ? '0' : '') + i.toString(16));
    HEXU.push(HEXL[i].toUpperCase());
  }

  // ---------------------------------------------------------------- formatters
  const FORMATS = [
    { id: 'hex', name: 'Hex' },
    { id: 'hexSpaced', name: 'Hex (spaced)' },
    { id: 'hexList', name: '0x list' },
    { id: 'c', name: 'C array' },
    { id: 'java', name: 'Java byte array' },
    { id: 'csharp', name: 'C# byte array' },
    { id: 'python', name: 'Python bytes literal' },
    { id: 'base64', name: 'Base64' },
    { id: 'base64url', name: 'Base64url' },
    { id: 'binary', name: 'Binary' },
    { id: 'utf8', name: 'UTF-8 text' },
    { id: 'hexdump', name: 'Hexdump (classic)' },
  ];

  function joinMap(b, fn, sep) {
    const out = new Array(b.length);
    for (let i = 0; i < b.length; i++) out[i] = fn(b[i]);
    return out.join(sep);
  }

  // `items` (strings) laid out `per` to a line inside `{ ... }`.
  function block(head, items, per, tail) {
    if (!items.length) return head + '{ }' + tail;
    const lines = [];
    for (let i = 0; i < items.length; i += per) lines.push('    ' + items.slice(i, i + per).join(', ') + (i + per < items.length ? ',' : ''));
    return head + '{\n' + lines.join('\n') + '\n}' + tail;
  }

  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  function base64(b, url) {
    const abc = url ? B64.slice(0, 62) + '-_' : B64;
    const parts = [];
    let s = '';
    let i = 0;
    for (; i + 2 < b.length; i += 3) {
      const n = (b[i] << 16) | (b[i + 1] << 8) | b[i + 2];
      s += abc[n >> 18] + abc[(n >> 12) & 63] + abc[(n >> 6) & 63] + abc[n & 63];
      if (s.length >= 8192) { parts.push(s); s = ''; }
    }
    const rest = b.length - i;
    if (rest === 1) {
      const n = b[i] << 16;
      s += abc[n >> 18] + abc[(n >> 12) & 63] + (url ? '' : '==');
    } else if (rest === 2) {
      const n = (b[i] << 16) | (b[i + 1] << 8);
      s += abc[n >> 18] + abc[(n >> 12) & 63] + abc[(n >> 6) & 63] + (url ? '' : '=');
    }
    parts.push(s);
    return parts.join('');
  }

  function pyBytes(b) {
    let s = "b'";
    for (let i = 0; i < b.length; i++) {
      const c = b[i];
      if (c === 0x5c) s += '\\\\';
      else if (c === 0x27) s += "\\'";
      else if (c === 0x09) s += '\\t';
      else if (c === 0x0a) s += '\\n';
      else if (c === 0x0d) s += '\\r';
      else if (c >= 0x20 && c < 0x7f) s += String.fromCharCode(c);
      else s += '\\x' + HEXL[c];
    }
    return s + "'";
  }

  function hexdump(b, base) {
    const lines = [];
    const off = (n) => n.toString(16).padStart(8, '0');
    for (let r = 0; r < b.length; r += 16) {
      let hx = '';
      let asc = '';
      for (let c = 0; c < 16; c++) {
        if (c === 8) hx += ' ';
        if (r + c < b.length) {
          const v = b[r + c];
          hx += HEXL[v] + ' ';
          asc += v >= 0x20 && v < 0x7f ? String.fromCharCode(v) : '.';
        } else hx += '   ';
      }
      lines.push(off(base + r) + '  ' + hx + ' |' + asc + '|');
    }
    lines.push(off(base + b.length));
    return lines.join('\n');
  }

  function utf8Valid(b) {
    if (typeof TextDecoder === 'undefined') return true;
    try { new TextDecoder('utf-8', { fatal: true }).decode(b); return true; } catch (e) { return false; }
  }

  function format(bytes, kind, opts) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
    const base = (opts && opts.base) | 0;
    switch (kind) {
      case 'hex': return { text: joinMap(b, (v) => HEXU[v], '') };
      case 'hexSpaced': return { text: joinMap(b, (v) => HEXU[v], ' ') };
      case 'hexList': return { text: joinMap(b, (v) => '0x' + HEXU[v], ', ') };
      case 'c': {
        const items = Array.from(b, (v) => '0x' + HEXU[v]);
        return { text: block('unsigned char data[' + b.length + '] = ', items, 16, ';') };
      }
      case 'java': {
        const items = Array.from(b, (v) => (v >= 0x80 ? '(byte) ' : '') + '0x' + HEXU[v]);
        return { text: block('byte[] data = ', items, 16, ';') };
      }
      case 'csharp': {
        const items = Array.from(b, (v) => '0x' + HEXU[v]);
        return { text: block('byte[] data = new byte[] ', items, 16, ';') };
      }
      case 'python': return { text: pyBytes(b) };
      case 'base64': return { text: base64(b, false) };
      case 'base64url': return { text: base64(b, true) };
      case 'binary': return { text: joinMap(b, (v) => v.toString(2).padStart(8, '0'), ' ') };
      case 'utf8': {
        const valid = utf8Valid(b);
        const text = typeof TextDecoder !== 'undefined' ? new TextDecoder('utf-8').decode(b) : String.fromCharCode.apply(null, b);
        return valid ? { text } : { text, warning: 'Not valid UTF-8: invalid sequences were replaced with U+FFFD.' };
      }
      case 'hexdump': return { text: hexdump(b, base) };
      default: throw new Error('Unknown format: ' + kind);
    }
  }

  // Accepts plain hex (any whitespace / , ; : - separators), 0x-prefixed lists and C / Java / C# arrays.
  function parseHex(text) {
    const t = String(text || '').trim();
    if (!t) throw new Error('Nothing to paste');
    if (/0x[0-9a-f]/i.test(t)) {
      const out = [];
      const re = /0x([0-9a-f]+)/gi;
      let m;
      while ((m = re.exec(t))) {
        if (m[1].length > 2) throw new Error('0x value too large for a byte: 0x' + m[1]);
        out.push(parseInt(m[1], 16));
      }
      return Uint8Array.from(out);
    }
    const s = t.replace(/\\x/gi, '').replace(/[\s,;:\-]/g, '');
    if (!/^[0-9a-f]*$/i.test(s)) throw new Error('Not hex: only 0-9, A-F and separators are allowed');
    if (s.length % 2) throw new Error('Odd number of hex digits (' + s.length + ')');
    const out = new Uint8Array(s.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
    return out;
  }

  // ---------------------------------------------------------------- CRC engine
  function reflect(v, w) {
    let r = 0;
    for (let i = 0; i < w; i++) { r = (r * 2) + (v & 1); v >>>= 1; }
    return r >>> 0;
  }
  const crcTables = {};
  // Rocksoft model: width (<= 32), poly, init, refin === refout, xorout.
  function crcHasher(p) {
    const w = p.width;
    const mask = w === 32 ? 0xffffffff : (1 << w) - 1;
    const key = w + ':' + p.poly + ':' + p.refin;
    let table = crcTables[key];
    if (!table) {
      table = new Uint32Array(256);
      if (p.refin) {
        const rp = reflect(p.poly, w);
        for (let n = 0; n < 256; n++) {
          let c = n;
          for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ rp : c >>> 1;
          table[n] = c >>> 0;
        }
      } else {
        // Work in a 32-bit register aligned to the top so all widths share one loop.
        const sh = 32 - w;
        const tp = (p.poly << sh) >>> 0;
        for (let n = 0; n < 256; n++) {
          let c = (n << 24) >>> 0;
          for (let k = 0; k < 8; k++) c = c & 0x80000000 ? ((c << 1) ^ tp) >>> 0 : (c << 1) >>> 0;
          table[n] = c;
        }
      }
      crcTables[key] = table;
    }
    let crc;
    if (p.refin) crc = reflect(p.init, w);
    else crc = (p.init << (32 - w)) >>> 0;
    return {
      update(d) {
        let c = crc;
        if (p.refin) for (let i = 0; i < d.length; i++) c = (table[(c ^ d[i]) & 0xff] ^ (c >>> 8)) >>> 0;
        else for (let i = 0; i < d.length; i++) c = (table[((c >>> 24) ^ d[i]) & 0xff] ^ (c << 8)) >>> 0;
        crc = c;
        return this;
      },
      digest() {
        const v = ((p.refin ? crc : crc >>> (32 - w)) ^ p.xorout) & mask;
        return v >>> 0;
      },
    };
  }

  const CRC = {
    'crc8': { width: 8, poly: 0x07, init: 0, refin: false, xorout: 0 },
    'crc16-ccitt-false': { width: 16, poly: 0x1021, init: 0xffff, refin: false, xorout: 0 },
    'crc16-x25': { width: 16, poly: 0x1021, init: 0xffff, refin: true, xorout: 0xffff },
    'crc16-kermit': { width: 16, poly: 0x1021, init: 0, refin: true, xorout: 0 },
    'crc16-modbus': { width: 16, poly: 0x8005, init: 0xffff, refin: true, xorout: 0 },
    'crc16-arc': { width: 16, poly: 0x8005, init: 0, refin: true, xorout: 0 },
    'crc-a': { width: 16, poly: 0x1021, init: 0xc6c6, refin: true, xorout: 0 },
    'crc-b': { width: 16, poly: 0x1021, init: 0xffff, refin: true, xorout: 0xffff },
    'crc32': { width: 32, poly: 0x04c11db7, init: 0xffffffff, refin: true, xorout: 0xffffffff },
    'crc32c': { width: 32, poly: 0x1edc6f41, init: 0xffffffff, refin: true, xorout: 0xffffffff },
  };

  // ---------------------------------------------------------------- simple sums
  function xorHasher() { let x = 0; return { update(d) { for (let i = 0; i < d.length; i++) x ^= d[i]; return this; }, digest: () => x }; }
  function sumHasher(lrc) {
    let s = 0;
    return {
      update(d) { for (let i = 0; i < d.length; i++) s = (s + d[i]) & 0xff; return this; },
      digest: () => (lrc ? (0x100 - s) & 0xff : s),
    };
  }
  function adlerHasher() {
    let a = 1;
    let b = 0;
    return {
      update(d) {
        for (let i = 0; i < d.length;) {
          const end = Math.min(d.length, i + 3800); // keep sums below 2^32 between reductions
          for (; i < end; i++) { a += d[i]; b += a; }
          a %= 65521;
          b %= 65521;
        }
        return this;
      },
      digest: () => ((b << 16) | a) >>> 0,
    };
  }

  // ---------------------------------------------------------------- Merkle-Damgard helper
  function mdHasher(bs, lenBytes, bigEndian, compress, out) {
    const buf = new Uint8Array(bs);
    let fill = 0;
    let total = 0;
    function update(d) {
      let i = 0;
      total += d.length;
      if (fill) {
        const n = Math.min(bs - fill, d.length);
        buf.set(d.subarray(0, n), fill);
        fill += n;
        i = n;
        if (fill === bs) { compress(buf, 0); fill = 0; }
      }
      for (; i + bs <= d.length; i += bs) compress(d, i);
      if (i < d.length) { buf.set(d.subarray(i), 0); fill = d.length - i; }
    }
    return {
      update(d) { update(d); return this; },
      digest() {
        const bits = total * 8;
        const padLen = (((bs - lenBytes - 1 - fill) % bs) + bs) % bs;
        const tail = new Uint8Array(1 + padLen + lenBytes);
        tail[0] = 0x80;
        const hi = Math.floor(bits / 4294967296) >>> 0;
        const lo = bits >>> 0;
        const e = tail.length;
        for (let k = 0; k < 4; k++) {
          if (bigEndian) { tail[e - 1 - k] = (lo >>> (8 * k)) & 0xff; tail[e - 5 - k] = (hi >>> (8 * k)) & 0xff; }
          else { tail[e - 8 + k] = (lo >>> (8 * k)) & 0xff; tail[e - 4 + k] = (hi >>> (8 * k)) & 0xff; }
        }
        update(tail);
        return out();
      },
    };
  }
  function wordsToBytes(words, bigEndian, n) {
    const o = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      const w = words[i >> 2];
      const s = bigEndian ? 24 - 8 * (i & 3) : 8 * (i & 3);
      o[i] = (w >>> s) & 0xff;
    }
    return o;
  }

  // ---------------------------------------------------------------- MD5
  const MD5_K = new Int32Array(64);
  for (let i = 0; i < 64; i++) MD5_K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) | 0;
  const MD5_S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
  function md5Hasher() {
    const h = new Int32Array([0x67452301, 0xefcdab89 | 0, 0x98badcfe | 0, 0x10325476]);
    const x = new Int32Array(16);
    function compress(d, o) {
      for (let i = 0; i < 16; i++, o += 4) x[i] = d[o] | (d[o + 1] << 8) | (d[o + 2] << 16) | (d[o + 3] << 24);
      let a = h[0], b = h[1], c = h[2], e = h[3];
      for (let i = 0; i < 64; i++) {
        let f, g;
        const r = i >> 4;
        if (r === 0) { f = (b & c) | (~b & e); g = i; }
        else if (r === 1) { f = (e & b) | (~e & c); g = (5 * i + 1) & 15; }
        else if (r === 2) { f = b ^ c ^ e; g = (3 * i + 5) & 15; }
        else { f = c ^ (b | ~e); g = (7 * i) & 15; }
        const t = e;
        e = c;
        c = b;
        const s = MD5_S[(r << 2) | (i & 3)];
        const sum = (a + f + MD5_K[i] + x[g]) | 0;
        b = (b + ((sum << s) | (sum >>> (32 - s)))) | 0;
        a = t;
      }
      h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + e) | 0;
    }
    return mdHasher(64, 8, false, compress, () => wordsToBytes(h, false, 16));
  }

  // ---------------------------------------------------------------- SHA-1
  function sha1Hasher() {
    const h = new Int32Array([0x67452301, 0xefcdab89 | 0, 0x98badcfe | 0, 0x10325476, 0xc3d2e1f0 | 0]);
    const w = new Int32Array(80);
    function compress(d, o) {
      for (let i = 0; i < 16; i++, o += 4) w[i] = (d[o] << 24) | (d[o + 1] << 16) | (d[o + 2] << 8) | d[o + 3];
      for (let i = 16; i < 80; i++) { const v = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]; w[i] = (v << 1) | (v >>> 31); }
      let a = h[0], b = h[1], c = h[2], e = h[3], f5 = h[4];
      for (let i = 0; i < 80; i++) {
        let f, k;
        if (i < 20) { f = (b & c) | (~b & e); k = 0x5a827999; }
        else if (i < 40) { f = b ^ c ^ e; k = 0x6ed9eba1; }
        else if (i < 60) { f = (b & c) | (b & e) | (c & e); k = 0x8f1bbcdc | 0; }
        else { f = b ^ c ^ e; k = 0xca62c1d6 | 0; }
        const t = (((a << 5) | (a >>> 27)) + f + f5 + k + w[i]) | 0;
        f5 = e; e = c; c = (b << 30) | (b >>> 2); b = a; a = t;
      }
      h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + e) | 0; h[4] = (h[4] + f5) | 0;
    }
    return mdHasher(64, 8, true, compress, () => wordsToBytes(h, true, 20));
  }

  // ---------------------------------------------------------------- SHA-2 constants (derived, not typed in)
  // K: first 64 bits of the fractional parts of the cube roots of the first 80 primes;
  // IVs: fractional parts of the square roots of primes 1-8 (SHA-256/512) and 9-16 (SHA-384).
  function iroot(n, k) {
    if (n < 2n) return n;
    const bits = n.toString(2).length;
    let x = 1n << BigInt(Math.ceil(bits / k) + 1);
    const K = BigInt(k);
    for (;;) {
      const y = ((K - 1n) * x + n / (x ** (K - 1n))) / K;
      if (y >= x) return x;
      x = y;
    }
  }
  const PRIMES = [];
  for (let n = 2; PRIMES.length < 80; n++) if (PRIMES.every((p) => n % p)) PRIMES.push(n);
  const M64 = (1n << 64n) - 1n;
  function frac64(p, k) {
    const r = iroot(BigInt(p) << BigInt(64 * k), k) & M64;
    return [Number(r >> 32n) | 0, Number(r & 0xffffffffn) | 0];
  }
  const K512H = new Int32Array(80);
  const K512L = new Int32Array(80);
  for (let i = 0; i < 80; i++) { const f = frac64(PRIMES[i], 3); K512H[i] = f[0]; K512L[i] = f[1]; }
  const K256 = K512H.slice(0, 64);
  const IV512 = [];
  const IV384 = [];
  for (let i = 0; i < 8; i++) { IV512.push(frac64(PRIMES[i], 2)); IV384.push(frac64(PRIMES[i + 8], 2)); }

  // ---------------------------------------------------------------- SHA-256
  function sha256Hasher() {
    const h = new Int32Array(IV512.map((v) => v[0]));
    const w = new Int32Array(64);
    function compress(d, o) {
      for (let i = 0; i < 16; i++, o += 4) w[i] = (d[o] << 24) | (d[o + 1] << 16) | (d[o + 2] << 8) | d[o + 3];
      for (let i = 16; i < 64; i++) {
        const a = w[i - 15];
        const b = w[i - 2];
        const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
        const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      let a = h[0], b = h[1], c = h[2], e4 = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
      for (let i = 0; i < 64; i++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const t1 = (hh + S1 + ch + K256[i] + w[i]) | 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) | 0;
        hh = g; g = f; f = e; e = (e4 + t1) | 0; e4 = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + e4) | 0;
      h[4] = (h[4] + e) | 0; h[5] = (h[5] + f) | 0; h[6] = (h[6] + g) | 0; h[7] = (h[7] + hh) | 0;
    }
    return mdHasher(64, 8, true, compress, () => wordsToBytes(h, true, 32));
  }

  // ---------------------------------------------------------------- SHA-512 / SHA-384 (32-bit halves)
  function sha512Hasher(outLen) {
    const iv = outLen === 48 ? IV384 : IV512;
    const H = new Int32Array(8);
    const L = new Int32Array(8);
    for (let i = 0; i < 8; i++) { H[i] = iv[i][0]; L[i] = iv[i][1]; }
    const wh = new Int32Array(80);
    const wl = new Int32Array(80);
    let rh = 0;
    let rl = 0;
    // rotr / shr of the 64-bit value (h, l); result in (rh, rl).
    function rotr(h, l, n) {
      if (n < 32) { rh = (h >>> n) | (l << (32 - n)); rl = (l >>> n) | (h << (32 - n)); }
      else { n -= 32; rh = (l >>> n) | (h << (32 - n)); rl = (h >>> n) | (l << (32 - n)); }
    }
    function sig(h, l, a, b, c, shift) {
      rotr(h, l, a); let xh = rh, xl = rl;
      rotr(h, l, b); xh ^= rh; xl ^= rl;
      if (shift) { xh ^= h >>> c; xl ^= (l >>> c) | (h << (32 - c)); }
      else { rotr(h, l, c); xh ^= rh; xl ^= rl; }
      rh = xh; rl = xl;
    }
    function compress(d, o) {
      for (let i = 0; i < 16; i++, o += 8) {
        wh[i] = (d[o] << 24) | (d[o + 1] << 16) | (d[o + 2] << 8) | d[o + 3];
        wl[i] = (d[o + 4] << 24) | (d[o + 5] << 16) | (d[o + 6] << 8) | d[o + 7];
      }
      for (let i = 16; i < 80; i++) {
        sig(wh[i - 15], wl[i - 15], 1, 8, 7, true); const s0h = rh, s0l = rl;
        sig(wh[i - 2], wl[i - 2], 19, 61, 6, true);
        const lo = (wl[i - 16] >>> 0) + (s0l >>> 0) + (wl[i - 7] >>> 0) + (rl >>> 0);
        wh[i] = (wh[i - 16] + s0h + wh[i - 7] + rh + Math.floor(lo / 4294967296)) | 0;
        wl[i] = lo | 0;
      }
      let ah = H[0], al = L[0], bh = H[1], bl = L[1], ch = H[2], cl = L[2], dh = H[3], dl = L[3];
      let eh = H[4], el = L[4], fh = H[5], fl = L[5], gh = H[6], gl = L[6], hh = H[7], hl = L[7];
      for (let i = 0; i < 80; i++) {
        sig(eh, el, 14, 18, 41, false); const S1h = rh, S1l = rl;
        const chh = (eh & fh) ^ (~eh & gh);
        const chl = (el & fl) ^ (~el & gl);
        const t1l = (hl >>> 0) + (S1l >>> 0) + (chl >>> 0) + (K512L[i] >>> 0) + (wl[i] >>> 0);
        const t1h = (hh + S1h + chh + K512H[i] + wh[i] + Math.floor(t1l / 4294967296)) | 0;
        sig(ah, al, 28, 34, 39, false); const S0h = rh, S0l = rl;
        const mjh = (ah & bh) ^ (ah & ch) ^ (bh & ch);
        const mjl = (al & bl) ^ (al & cl) ^ (bl & cl);
        const t2l = (S0l >>> 0) + (mjl >>> 0);
        const t2h = (S0h + mjh + Math.floor(t2l / 4294967296)) | 0;
        hh = gh; hl = gl; gh = fh; gl = fl; fh = eh; fl = el;
        const el2 = (dl >>> 0) + ((t1l | 0) >>> 0);
        eh = (dh + t1h + Math.floor(el2 / 4294967296)) | 0; el = el2 | 0;
        dh = ch; dl = cl; ch = bh; cl = bl; bh = ah; bl = al;
        const al2 = ((t1l | 0) >>> 0) + ((t2l | 0) >>> 0);
        ah = (t1h + t2h + Math.floor(al2 / 4294967296)) | 0; al = al2 | 0;
      }
      const add = (i, xh, xl) => { const lo = (L[i] >>> 0) + (xl >>> 0); H[i] = (H[i] + xh + Math.floor(lo / 4294967296)) | 0; L[i] = lo | 0; };
      add(0, ah, al); add(1, bh, bl); add(2, ch, cl); add(3, dh, dl); add(4, eh, el); add(5, fh, fl); add(6, gh, gl); add(7, hh, hl);
    }
    return mdHasher(128, 16, true, compress, () => {
      const words = [];
      for (let i = 0; i < 8; i++) words.push(H[i], L[i]);
      return wordsToBytes(words, true, outLen);
    });
  }

  // ---------------------------------------------------------------- algorithm list
  const ALGORITHMS = [
    { id: 'xor8', name: 'XOR (LRC, XOR of bytes)', bits: 8, create: xorHasher },
    { id: 'lrc8', name: 'LRC (two\u2019s-complement of sum)', bits: 8, create: () => sumHasher(true) },
    { id: 'sum8', name: 'Sum-8 (mod 256)', bits: 8, create: () => sumHasher(false) },
    { id: 'crc8', name: 'CRC-8 (poly 0x07)', bits: 8 },
    { id: 'crc16-ccitt-false', name: 'CRC-16/CCITT-FALSE', bits: 16 },
    { id: 'crc16-x25', name: 'CRC-16/X-25', bits: 16 },
    { id: 'crc16-kermit', name: 'CRC-16/KERMIT', bits: 16 },
    { id: 'crc16-modbus', name: 'CRC-16/MODBUS', bits: 16 },
    { id: 'crc16-arc', name: 'CRC-16/ARC', bits: 16 },
    { id: 'crc-a', name: 'CRC_A (ISO/IEC 14443-A)', bits: 16, lsbFirst: true },
    { id: 'crc-b', name: 'CRC_B (ISO/IEC 14443-B)', bits: 16, lsbFirst: true },
    { id: 'crc32', name: 'CRC-32', bits: 32 },
    { id: 'crc32c', name: 'CRC-32C (Castagnoli)', bits: 32 },
    { id: 'adler32', name: 'Adler-32', bits: 32, create: adlerHasher },
    { id: 'md5', name: 'MD5', hash: true, create: md5Hasher },
    { id: 'sha1', name: 'SHA-1', hash: true, subtle: 'SHA-1', create: sha1Hasher },
    { id: 'sha256', name: 'SHA-256', hash: true, subtle: 'SHA-256', create: sha256Hasher },
    { id: 'sha384', name: 'SHA-384', hash: true, subtle: 'SHA-384', create: () => sha512Hasher(48) },
    { id: 'sha512', name: 'SHA-512', hash: true, subtle: 'SHA-512', create: () => sha512Hasher(64) },
  ];
  const ALG_BY_ID = {};
  for (const a of ALGORITHMS) ALG_BY_ID[a.id] = a;

  function toHex(b) { let s = ''; for (let i = 0; i < b.length; i++) s += HEXL[b[i]]; return s; }

  // Display text for a finished checksum value (number) or hash (Uint8Array).
  function describe(alg, v) {
    if (alg.hash) return toHex(v);
    const hex = v.toString(16).toUpperCase().padStart(alg.bits / 4, '0');
    let t = '0x' + hex;
    if (alg.lsbFirst) t += ' (sent LSB first: ' + hex.slice(2) + ' ' + hex.slice(0, 2) + ')';
    return t;
  }

  function createHasher(id) {
    const alg = ALG_BY_ID[id];
    if (!alg) throw new Error('Unknown algorithm: ' + id);
    const h = alg.create ? alg.create() : crcHasher(CRC[id]);
    return {
      update(d) { h.update(d); return this; },
      digest() {
        const v = h.digest();
        return { value: v, text: describe(alg, v) };
      },
    };
  }

  function checksums(bytes, ids) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
    const out = {};
    for (const id of ids || ALGORITHMS.map((a) => a.id)) out[id] = createHasher(id).update(b).digest().text;
    return out;
  }

  // ---------------------------------------------------------------- data inspector
  function f32(v) {
    if (Number.isNaN(v)) return 'NaN';
    if (!Number.isFinite(v)) return v > 0 ? 'Infinity' : '-Infinity';
    if (Object.is(v, -0)) return '-0';
    for (let p = 1; p <= 9; p++) {
      const s = v.toPrecision(p);
      if (Math.fround(parseFloat(s)) === v) return String(parseFloat(s));
    }
    return String(v);
  }
  function f64(v) { return Object.is(v, -0) ? '-0' : String(v); }

  function bcd(b) {
    let s = '';
    for (let i = 0; i < b.length; i++) {
      const hi = b[i] >> 4;
      const lo = b[i] & 15;
      if (hi > 9 || lo > 9) return null;
      s += hi + '' + lo;
    }
    return s;
  }

  const UNIX_MIN = 315532800; // 1980-01-01
  const UNIX_MAX = 4102444800; // 2100-01-01
  function unixTime(t) {
    if (t < UNIX_MIN || t >= UNIX_MAX) return 'not a plausible date (' + t + ')';
    return new Date(t * 1000).toISOString().replace('.000Z', 'Z');
  }

  function dosDateTime(time, date) {
    const y = 1980 + (date >> 9);
    const mo = (date >> 5) & 15;
    const d = date & 31;
    const h = time >> 11;
    const mi = (time >> 5) & 63;
    const s = (time & 31) * 2;
    const dt = new Date(Date.UTC(y, mo - 1, d));
    if (mo < 1 || mo > 12 || d < 1 || dt.getUTCDate() !== d || h > 23 || mi > 59 || s > 59) return 'invalid';
    const p = (n) => String(n).padStart(2, '0');
    return y + '-' + p(mo) + '-' + p(d) + ' ' + p(h) + ':' + p(mi) + ':' + p(s);
  }

  function cpLabel(cp) {
    const u = 'U+' + cp.toString(16).toUpperCase().padStart(4, '0');
    if (cp < 0x20 || (cp >= 0x7f && cp < 0xa0)) return u + ' (control)';
    return '"' + String.fromCodePoint(cp) + '" ' + u;
  }

  function utf8At(b, i) {
    const c = b[i];
    if (c < 0x80) return cpLabel(c);
    let n, cp, min;
    if (c >= 0xc2 && c < 0xe0) { n = 1; cp = c & 0x1f; min = 0x80; }
    else if (c >= 0xe0 && c < 0xf0) { n = 2; cp = c & 0x0f; min = 0x800; }
    else if (c >= 0xf0 && c < 0xf5) { n = 3; cp = c & 0x07; min = 0x10000; }
    else return c >= 0x80 && c < 0xc0 ? 'continuation byte' : 'invalid UTF-8 lead byte';
    if (i + n >= b.length) return 'truncated ' + (n + 1) + '-byte sequence';
    for (let k = 1; k <= n; k++) {
      const x = b[i + k];
      if ((x & 0xc0) !== 0x80) return 'invalid UTF-8 sequence';
      cp = (cp << 6) | (x & 0x3f);
    }
    if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp < 0xe000)) return 'invalid UTF-8 sequence';
    return cpLabel(cp) + ' (' + (n + 1) + ' bytes)';
  }

  function utf16At(b, i, le) {
    if (i + 2 > b.length) return DASH;
    const u = (j) => (le ? b[j] | (b[j + 1] << 8) : (b[j] << 8) | b[j + 1]);
    const a = u(i);
    if (a >= 0xd800 && a < 0xdc00) {
      if (i + 4 > b.length) return 'high surrogate (truncated)';
      const c = u(i + 2);
      if (c < 0xdc00 || c >= 0xe000) return 'lone high surrogate';
      return cpLabel(0x10000 + ((a - 0xd800) << 10) + (c - 0xdc00)) + ' (surrogate pair)';
    }
    if (a >= 0xdc00 && a < 0xe000) return 'lone low surrogate';
    return cpLabel(a);
  }

  function guid(b, i, ms) {
    const x = (j) => HEXL[b[i + j]];
    const r = (idx) => idx.map(x).join('');
    const p1 = ms ? r([3, 2, 1, 0]) : r([0, 1, 2, 3]);
    const p2 = ms ? r([5, 4]) : r([4, 5]);
    const p3 = ms ? r([7, 6]) : r([6, 7]);
    return p1 + '-' + p2 + '-' + p3 + '-' + r([8, 9]) + '-' + r([10, 11, 12, 13, 14, 15]);
  }

  function uint(b, i, n, le) {
    let v = 0n;
    for (let k = 0; k < n; k++) v = (v << 8n) | BigInt(b[i + (le ? n - 1 - k : k)]);
    return v;
  }

  function inspect(bytes, offset, range) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
    const i = offset | 0;
    const have = (n) => i >= 0 && i + n <= b.length;
    const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
    const rows = [];
    const pair = (id, label, n, fn) => rows.push({ id, label, le: have(n) ? fn(true) : DASH, be: have(n) ? fn(false) : DASH });
    const one = (id, label, n, fn) => rows.push({ id, label, value: have(n) ? fn() : DASH });

    one('int8', 'int8', 1, () => String(dv.getInt8(i)));
    one('uint8', 'uint8', 1, () => String(b[i]));
    pair('int16', 'int16', 2, (le) => String(dv.getInt16(i, le)));
    pair('uint16', 'uint16', 2, (le) => String(dv.getUint16(i, le)));
    pair('int32', 'int32', 4, (le) => String(dv.getInt32(i, le)));
    pair('uint32', 'uint32', 4, (le) => String(dv.getUint32(i, le)));
    pair('int64', 'int64', 8, (le) => String(dv.getBigInt64(i, le)));
    pair('uint64', 'uint64', 8, (le) => String(dv.getBigUint64(i, le)));
    pair('float32', 'float32', 4, (le) => f32(dv.getFloat32(i, le)));
    pair('float64', 'float64', 8, (le) => f64(dv.getFloat64(i, le)));
    one('binary', 'Binary', 1, () => b[i].toString(2).padStart(8, '0'));
    one('octal', 'Octal', 1, () => '0' + b[i].toString(8));
    one('bcd', 'BCD', 1, () => { const s = bcd(b.subarray(i, i + 1)); return s === null ? 'not BCD' : s; });
    one('utf8', 'ASCII / UTF-8 char', 1, () => utf8At(b, i));
    rows.push({ id: 'utf16', label: 'UTF-16 char', le: have(2) ? utf16At(b, i, true) : DASH, be: have(2) ? utf16At(b, i, false) : DASH });
    pair('unix32', 'Unix time (32-bit)', 4, (le) => unixTime(dv.getUint32(i, le)));
    one('dos', 'DOS date/time (LE time, date)', 4, () => dosDateTime(dv.getUint16(i, true), dv.getUint16(i + 2, true)));
    one('guid', 'GUID (RFC 4122)', 16, () => guid(b, i, false));
    one('guidms', 'GUID (Microsoft, mixed-endian)', 16, () => guid(b, i, true));

    if (range && range.end > range.start) {
      const s = range.start;
      const n = range.end - range.start;
      if (n <= 8 && s >= 0 && range.end <= b.length) {
        const hx = (v) => v.toString(16).toUpperCase().padStart(n * 2, '0');
        const u = (le) => uint(b, s, n, le);
        const sgn = (v) => BigInt.asIntN(n * 8, v);
        rows.push({ id: 'selu', label: 'Selection (' + n + ' byte' + (n === 1 ? '' : 's') + ') unsigned', le: String(u(true)) + ' (0x' + hx(u(true)) + ')', be: String(u(false)) + ' (0x' + hx(u(false)) + ')' });
        rows.push({ id: 'sels', label: 'Selection signed', le: String(sgn(u(true))), be: String(sgn(u(false))) });
        const d = bcd(b.subarray(s, range.end));
        rows.push({ id: 'selbcd', label: 'Selection BCD', value: d === null ? 'not BCD' : d });
      } else {
        rows.push({ id: 'selu', label: 'Selection as number', value: 'select 1 to 8 bytes (' + n + ' selected)' });
      }
    }
    return rows;
  }

  return { FORMATS, format, parseHex, ALGORITHMS, createHasher, checksums, inspect, toHex, DASH };
});
