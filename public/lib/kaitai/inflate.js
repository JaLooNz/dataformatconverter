/*
 * Small synchronous DEFLATE / zlib decoder (RFC 1950 / 1951) for Kaitai
 * `process: zlib` fields. Plain code, no dependencies, no eval.
 * Output is capped (default 32 MiB) so a compression bomb cannot exhaust
 * memory. MIT license (part of this repository).
 *
 * KaitaiInflate.inflate(u8, { maxOutput, raw }) -> Uint8Array  (zlib unless raw)
 * KaitaiInflate.inflateRaw(u8, opts)                         (raw deflate)
 * KaitaiInflate.inflateRawEx(u8, { start, maxOutput })     -> { data, end }
 *   (raw deflate from offset `start`; `end` is the offset just after the
 *   stream, e.g. where a gzip / zlib trailer begins)
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.KaitaiInflate = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const LEN_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
  const LEN_EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
  const DIST_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
  const DIST_EXTRA = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
  const CL_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

  function fail(msg) { throw new Error('inflate: ' + msg); }

  // Canonical Huffman table: counts per length + symbols sorted by code.
  function buildTree(lengths, n) {
    const counts = new Uint16Array(16);
    const offs = new Uint16Array(16);
    const symbols = new Uint16Array(n);
    for (let i = 0; i < n; i++) counts[lengths[i]]++;
    counts[0] = 0;
    let left = 1;
    for (let i = 1; i < 16; i++) { left = (left << 1) - counts[i]; if (left < 0) fail('over-subscribed code'); }
    for (let i = 1; i < 16; i++) offs[i] = offs[i - 1] + counts[i - 1];
    for (let i = 0; i < n; i++) if (lengths[i]) symbols[offs[lengths[i]]++] = i;
    return { counts, symbols };
  }

  let FIXED_LIT = null;
  let FIXED_DIST = null;
  function fixedTrees() {
    if (!FIXED_LIT) {
      const l = new Uint8Array(288);
      for (let i = 0; i < 144; i++) l[i] = 8;
      for (let i = 144; i < 256; i++) l[i] = 9;
      for (let i = 256; i < 280; i++) l[i] = 7;
      for (let i = 280; i < 288; i++) l[i] = 8;
      FIXED_LIT = buildTree(l, 288);
      const d = new Uint8Array(30).fill(5);
      FIXED_DIST = buildTree(d, 30);
    }
    return [FIXED_LIT, FIXED_DIST];
  }

  function inflateRaw(src, opts) {
    const maxOut = (opts && opts.maxOutput) || 32 * 1024 * 1024;
    let pos = (opts && opts.start) || 0;
    let bitBuf = 0;
    let bitCnt = 0;
    let out = new Uint8Array(Math.min(maxOut, Math.max(1024, src.length * 4)));
    let outLen = 0;

    function bits(n) {
      while (bitCnt < n) {
        if (pos >= src.length) fail('unexpected end of data');
        bitBuf |= src[pos++] << bitCnt;
        bitCnt += 8;
      }
      const v = bitBuf & ((1 << n) - 1);
      bitBuf >>>= n;
      bitCnt -= n;
      return v;
    }
    function decode(t) {
      let code = 0;
      let first = 0;
      let index = 0;
      for (let len = 1; len < 16; len++) {
        code |= bits(1);
        const count = t.counts[len];
        if (code - first < count) return t.symbols[index + code - first];
        index += count;
        first = (first + count) << 1;
        code <<= 1;
      }
      fail('invalid Huffman code');
    }
    function ensure(n) {
      if (outLen + n <= out.length) return;
      if (outLen + n > maxOut) fail('output exceeds ' + maxOut + ' bytes');
      let size = out.length * 2;
      while (size < outLen + n) size *= 2;
      const next = new Uint8Array(Math.min(size, maxOut));
      next.set(out.subarray(0, outLen));
      out = next;
    }

    let final = 0;
    do {
      final = bits(1);
      const type = bits(2);
      if (type === 0) {
        bitBuf = 0; bitCnt = 0;
        if (pos + 4 > src.length) fail('unexpected end of data');
        const len = src[pos] | (src[pos + 1] << 8);
        const nlen = src[pos + 2] | (src[pos + 3] << 8);
        pos += 4;
        if ((len ^ 0xffff) !== nlen) fail('stored block length mismatch');
        if (pos + len > src.length) fail('unexpected end of data');
        ensure(len);
        out.set(src.subarray(pos, pos + len), outLen);
        outLen += len;
        pos += len;
        continue;
      }
      let lit;
      let dist;
      if (type === 1) {
        [lit, dist] = fixedTrees();
      } else if (type === 2) {
        const hlit = bits(5) + 257;
        const hdist = bits(5) + 1;
        const hclen = bits(4) + 4;
        const cl = new Uint8Array(19);
        for (let i = 0; i < hclen; i++) cl[CL_ORDER[i]] = bits(3);
        const clTree = buildTree(cl, 19);
        const lens = new Uint8Array(hlit + hdist);
        for (let i = 0; i < hlit + hdist;) {
          const sym = decode(clTree);
          if (sym < 16) { lens[i++] = sym; continue; }
          let rep = 0;
          let val = 0;
          if (sym === 16) { if (i === 0) fail('repeat with no previous length'); val = lens[i - 1]; rep = 3 + bits(2); }
          else if (sym === 17) rep = 3 + bits(3);
          else rep = 11 + bits(7);
          if (i + rep > hlit + hdist) fail('too many code lengths');
          while (rep--) lens[i++] = val;
        }
        lit = buildTree(lens.subarray(0, hlit), hlit);
        dist = buildTree(lens.subarray(hlit), hdist);
      } else {
        fail('invalid block type');
      }
      for (;;) {
        const sym = decode(lit);
        if (sym < 256) { ensure(1); out[outLen++] = sym; continue; }
        if (sym === 256) break;
        const li = sym - 257;
        if (li >= 29) fail('invalid length symbol');
        const len = LEN_BASE[li] + bits(LEN_EXTRA[li]);
        const di = decode(dist);
        if (di >= 30) fail('invalid distance symbol');
        const d = DIST_BASE[di] + bits(DIST_EXTRA[di]);
        if (d > outLen) fail('distance too far back');
        ensure(len);
        for (let k = 0; k < len; k++, outLen++) out[outLen] = out[outLen - d];
      }
    } while (!final);
    return { data: out.slice(0, outLen), end: pos };
  }

  function inflate(src, opts) {
    if (!(src instanceof Uint8Array)) src = new Uint8Array(src);
    if (opts && opts.raw) return inflateRaw(src, opts).data;
    if (src.length < 2) fail('zlib header too short');
    const cmf = src[0];
    const flg = src[1];
    if ((cmf & 0x0f) !== 8 || ((cmf << 8) | flg) % 31 !== 0) fail('invalid zlib header');
    if (flg & 0x20) fail('preset dictionary not supported');
    return inflateRaw(src, Object.assign({}, opts, { start: 2 })).data;
  }

  const asU8 = (src) => (src instanceof Uint8Array ? src : new Uint8Array(src));
  return {
    inflate,
    inflateRaw: (src, opts) => inflateRaw(asU8(src), opts).data,
    inflateRawEx: (src, opts) => inflateRaw(asU8(src), opts),
  };
});
