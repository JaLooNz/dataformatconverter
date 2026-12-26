/*
 * 7z archive reader / writer with its own LZMA / LZMA2 decoder and a small
 * LZMA encoder. Pure synchronous JS, no dependencies, no eval.
 *
 * SevenZip.isSevenZip(u8)            -> boolean (magic 37 7A BC AF 27 1C)
 * SevenZip.list(u8, opts)            -> { entries, solid, folders, headerEncoded, version, warnings }
 * SevenZip.extract(u8, index, opts)  -> Uint8Array (throws on error / CRC mismatch)
 * SevenZip.extractAll(u8, opts)      -> [{ name, dir, data } | { name, dir, error }]
 * SevenZip.create(files, opts)       -> Uint8Array
 *   files: [{ name, data: Uint8Array, mtime: Date, dir: bool }]
 *   opts:  { method: 'copy' | 'lzma', solid: true, level: 1..9 }
 * SevenZip.lzmaDecode / lzma2Decode / lzmaEncode are exported for tests.
 *
 * Decoders: Copy, LZMA, LZMA2, Deflate (via lib/kaitai/inflate.js), BCJ x86,
 * BCJ2, Delta. Everything else (PPMd, BZip2, ARM filters, AES ...) is listed
 * with a per-entry error. Every count and length read from the file is checked
 * against the buffer, declared output is capped (opts.maxOutput, default
 * 256 MiB, opts.maxEntries, default 100 000) so bombs fail early, and every
 * loop is bounded by input or output size.
 *
 * Works in the browser (window.SevenZip) and in Node (module.exports).
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.SevenZip = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const MAGIC = [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c];
  const DEFAULT_MAX_OUTPUT = 256 * 1024 * 1024;
  const DEFAULT_MAX_ENTRIES = 100000;
  const MAX_CODERS = 32;
  const MAX_STREAMS = 64;

  function fail(msg) { throw new Error('7z: ' + msg); }

  function inflater() {
    const g = typeof globalThis !== 'undefined' ? globalThis : {};
    if (g.KaitaiInflate) return g.KaitaiInflate;
    if (typeof require === 'function') return require('./kaitai/inflate.js');
    return null;
  }

  // ---------- CRC32 ----------
  let CRC_TABLE = null;
  function crc32(u8, start, end) {
    if (!CRC_TABLE) {
      CRC_TABLE = new Int32Array(256);
      for (let n = 0; n < 256; n++) {
        let c = n;
        for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
        CRC_TABLE[n] = c;
      }
    }
    const t = CRC_TABLE;
    let c = -1;
    for (let i = start || 0, n = end === undefined ? u8.length : end; i < n; i++) c = t[(c ^ u8[i]) & 0xff] ^ (c >>> 8);
    return (c ^ -1) >>> 0;
  }
  const hex32 = (n) => (n >>> 0).toString(16).toUpperCase().padStart(8, '0');

  // ======================================================================
  // LZMA probability model layout (one Uint16Array per decoder / encoder)
  // ======================================================================
  const kNumStates = 12;
  const P_IS_MATCH = 0; // [state << 4 | posState]
  const P_IS_REP = 192;
  const P_IS_REP_G0 = 204;
  const P_IS_REP_G1 = 216;
  const P_IS_REP_G2 = 228;
  const P_IS_REP0_LONG = 240; // [state << 4 | posState]
  const P_POS_SLOT = 432; // 4 x 64
  const P_SPEC_POS = 688; // 114
  const P_ALIGN = 802; // 16
  const P_LEN = 818; // length coder: choice, choice2, low[16][8], mid[16][8], high[256]
  const P_REP_LEN = 1332;
  const P_LITERAL = 1846;
  const LEN_CHOICE = 0, LEN_CHOICE2 = 1, LEN_LOW = 2, LEN_MID = 130, LEN_HIGH = 258;
  const MATCH_MIN = 2;
  const MATCH_MAX = 273;

  const nextStateLit = (s) => (s < 4 ? 0 : s < 10 ? s - 3 : s - 6);

  // ---------- LZMA decoder ----------
  // Decodes into a flat output buffer that also serves as the dictionary
  // (7z always knows the unpacked size, so no sliding window is needed).
  function LzmaDecoder(out) {
    this.out = out;
    this.probs = null;
    this.lc = 0; this.lp = 0; this.pb = 0;
    this.state = 0; this.rep0 = 0; this.rep1 = 0; this.rep2 = 0; this.rep3 = 0;
    this.dictStart = 0;
    this.pending = 0; // match bytes left over at a chunk end (LZMA2)
  }
  LzmaDecoder.prototype.setProps = function (lc, lp, pb) {
    if (lc > 8 || lp > 4 || pb > 4) fail('LZMA: invalid properties');
    const n = P_LITERAL + (0x300 << (lc + lp));
    if (!this.probs || this.probs.length !== n) this.probs = new Uint16Array(n);
    this.lc = lc; this.lp = lp; this.pb = pb;
  };
  LzmaDecoder.prototype.resetState = function () {
    this.probs.fill(1024);
    this.state = 0; this.rep0 = this.rep1 = this.rep2 = this.rep3 = 0;
    this.pending = 0;
  };
  // Decode from src[inPos..inEnd) until outEnd bytes are produced (or an end
  // marker when allowEos). Returns the input position after the stream.
  LzmaDecoder.prototype.decode = function (src, inPos, inEnd, outPos, outEnd, allowEos) {
    const out = this.out;
    const p = this.probs;
    const lc = this.lc;
    const lpMask = (1 << this.lp) - 1;
    const pbMask = (1 << this.pb) - 1;
    const dictStart = this.dictStart;
    let state = this.state;
    let rep0 = this.rep0, rep1 = this.rep1, rep2 = this.rep2, rep3 = this.rep3;
    let ip = inPos;

    // finish a match cut by the previous chunk end
    while (this.pending > 0 && outPos < outEnd) { out[outPos] = out[outPos - rep0 - 1]; outPos++; this.pending--; }

    if (inEnd - ip < 5) fail('LZMA: truncated stream');
    if (src[ip] !== 0) fail('LZMA: corrupt stream (bad first byte)');
    // range / code live in a Uint32Array: unboxed, and wrap like uint32 registers
    const R = new Uint32Array(2);
    R[1] = (src[ip + 1] << 24) | (src[ip + 2] << 16) | (src[ip + 3] << 8) | src[ip + 4];
    R[0] = 0xffffffff;
    ip += 5;
    if (R[1] === R[0]) fail('LZMA: corrupt stream');

    function bit(i) {
      const prob = p[i];
      const bound = (R[0] >>> 11) * prob;
      let b;
      if (R[1] < bound) { R[0] = bound; p[i] = prob + ((2048 - prob) >>> 5); b = 0; } else { R[0] -= bound; R[1] -= bound; p[i] = prob - (prob >>> 5); b = 1; }
      if (R[0] < 0x1000000) {
        if (ip >= inEnd) eod();
        R[0] <<= 8; R[1] = (R[1] << 8) | src[ip++];
      }
      return b;
    }
    function tree(base, nbits) {
      let m = 1;
      for (let i = 0; i < nbits; i++) m = (m << 1) | bit(base + m);
      return m - (1 << nbits);
    }
    function revTree(base, nbits) {
      let m = 1, sym = 0;
      for (let i = 0; i < nbits; i++) { const b = bit(base + m); m = (m << 1) | b; sym |= b << i; }
      return sym;
    }
    function direct(nbits) {
      let r = 0;
      for (let i = 0; i < nbits; i++) {
        R[0] >>>= 1;
        let b = 0;
        if (R[1] >= R[0]) { R[1] -= R[0]; b = 1; }
        r = ((r << 1) | b) >>> 0;
        if (R[0] < 0x1000000) {
          if (ip >= inEnd) eod();
          R[0] <<= 8; R[1] = (R[1] << 8) | src[ip++];
        }
      }
      return r;
    }
    function len(base, posState) {
      if (bit(base + LEN_CHOICE) === 0) return tree(base + LEN_LOW + (posState << 3), 3);
      if (bit(base + LEN_CHOICE2) === 0) return 8 + tree(base + LEN_MID + (posState << 3), 3);
      return 16 + tree(base + LEN_HIGH, 8);
    }

    while (outPos < outEnd) {
      const pos = outPos - dictStart;
      const posState = pos & pbMask;
      if (bit(P_IS_MATCH + (state << 4) + posState) === 0) {
        // literal
        const prev = pos > 0 ? out[outPos - 1] : 0;
        const base = P_LITERAL + 0x300 * (((pos & lpMask) << lc) + (prev >>> (8 - lc)));
        let sym = 1;
        if (state >= 7) {
          if (rep0 >= pos) fail('LZMA: corrupt stream (distance beyond dictionary)');
          let mb = out[outPos - rep0 - 1];
          while (sym < 0x100) {
            const mbit = (mb >>> 7) & 1;
            mb <<= 1;
            const b = bit(base + ((1 + mbit) << 8) + sym);
            sym = (sym << 1) | b;
            if (mbit !== b) break;
          }
        }
        while (sym < 0x100) sym = (sym << 1) | bit(base + sym);
        out[outPos++] = sym & 0xff;
        state = nextStateLit(state);
        continue;
      }
      let l;
      if (bit(P_IS_REP + state) === 1) {
        if (pos === 0) fail('LZMA: corrupt stream (match at start)');
        if (bit(P_IS_REP_G0 + state) === 0) {
          if (bit(P_IS_REP0_LONG + (state << 4) + posState) === 0) {
            // short rep: one byte at rep0
            state = state < 7 ? 9 : 11;
            if (rep0 >= pos) fail('LZMA: corrupt stream (distance beyond dictionary)');
            out[outPos] = out[outPos - rep0 - 1];
            outPos++;
            continue;
          }
        } else {
          let d;
          if (bit(P_IS_REP_G1 + state) === 0) d = rep1;
          else {
            if (bit(P_IS_REP_G2 + state) === 0) d = rep2;
            else { d = rep3; rep3 = rep2; }
            rep2 = rep1;
          }
          rep1 = rep0; rep0 = d;
        }
        l = len(P_REP_LEN, posState);
        state = state < 7 ? 8 : 11;
      } else {
        rep3 = rep2; rep2 = rep1; rep1 = rep0;
        l = len(P_LEN, posState);
        state = state < 7 ? 7 : 10;
        const slot = tree(P_POS_SLOT + ((l < 3 ? l : 3) << 6), 6);
        let d;
        if (slot < 4) d = slot;
        else {
          const nd = (slot >>> 1) - 1;
          d = ((2 | (slot & 1)) << nd) >>> 0;
          if (slot < 14) d += revTree(P_SPEC_POS + d - slot - 1, nd);
          else {
            d = (d + direct(nd - 4) * 16) >>> 0;
            d = (d + revTree(P_ALIGN, 4)) >>> 0;
          }
        }
        if (d === 0xffffffff) {
          if (!allowEos) fail('LZMA: unexpected end marker');
          break;
        }
        rep0 = d;
      }
      l += MATCH_MIN;
      if (rep0 >= pos) fail('LZMA: corrupt stream (distance beyond dictionary)');
      let n = outEnd - outPos;
      if (l < n) n = l; else this.pending = l - n;
      const from = outPos - rep0 - 1;
      if (n > 64 && rep0 + 1 >= n) out.copyWithin(outPos, from, from + n);
      else for (let k = 0; k < n; k++) out[outPos + k] = out[from + k];
      outPos += n;
    }
    this.state = state; this.rep0 = rep0; this.rep1 = rep1; this.rep2 = rep2; this.rep3 = rep3;
    this.outPos = outPos;
    return ip;
  };

  function eod() { fail('LZMA: unexpected end of compressed data'); }

  function lzmaProps(props) {
    if (!props || props.length < 5) fail('LZMA: missing coder properties');
    let d = props[0];
    if (d >= 9 * 5 * 5) fail('LZMA: invalid properties');
    const lc = d % 9; d = (d / 9) | 0;
    const lp = d % 5;
    const pb = (d / 5) | 0;
    const dict = (props[1] | (props[2] << 8) | (props[3] << 16) | (props[4] << 24)) >>> 0;
    return { lc, lp, pb, dict };
  }

  // Raw LZMA stream with 7z coder properties (5 bytes) and a known size.
  function lzmaDecode(src, props, outSize) {
    const pr = lzmaProps(props);
    const out = new Uint8Array(outSize);
    if (outSize === 0) return out;
    const dec = new LzmaDecoder(out);
    dec.setProps(pr.lc, pr.lp, pr.pb);
    dec.resetState();
    dec.decode(src, 0, src.length, 0, outSize, true);
    if (dec.outPos !== outSize) fail('LZMA: stream ended early (' + dec.outPos + ' of ' + outSize + ' bytes)');
    return out;
  }

  function lzma2DictSize(b) {
    if (b > 40) fail('LZMA2: invalid dictionary size property');
    if (b === 40) return 0xffffffff;
    return (2 | (b & 1)) * Math.pow(2, (b >>> 1) + 11);
  }

  function lzma2Decode(src, outSize) {
    const out = new Uint8Array(outSize);
    const dec = new LzmaDecoder(out);
    let ip = 0, op = 0;
    let needDict = true, needProps = true;
    const n = src.length;
    for (;;) {
      if (ip >= n) fail('LZMA2: unexpected end of data (no end marker)');
      const c = src[ip++];
      if (c === 0) break;
      if (c === 1 || c === 2) {
        if (ip + 2 > n) fail('LZMA2: truncated chunk header');
        const size = ((src[ip] << 8) | src[ip + 1]) + 1;
        ip += 2;
        if (c === 1) { dec.dictStart = op; needDict = false; } else if (needDict) fail('LZMA2: missing dictionary reset');
        if (ip + size > n) fail('LZMA2: truncated uncompressed chunk');
        if (op + size > outSize) fail('LZMA2: data larger than declared size');
        out.set(src.subarray(ip, ip + size), op);
        ip += size; op += size;
        dec.pending = 0;
        continue;
      }
      if (c < 0x80) fail('LZMA2: invalid control byte 0x' + c.toString(16));
      if (ip + 4 > n) fail('LZMA2: truncated chunk header');
      const usize = ((c & 0x1f) << 16) + ((src[ip] << 8) | src[ip + 1]) + 1;
      const psize = ((src[ip + 2] << 8) | src[ip + 3]) + 1;
      ip += 4;
      const mode = (c >>> 5) & 3;
      if (mode === 3) { dec.dictStart = op; needDict = false; } else if (needDict) fail('LZMA2: missing dictionary reset');
      if (mode >= 2) {
        if (ip >= n) fail('LZMA2: truncated chunk header');
        let d = src[ip++];
        if (d >= 9 * 5 * 5) fail('LZMA2: invalid properties');
        const lc = d % 9; d = (d / 9) | 0;
        const lp = d % 5, pb = (d / 5) | 0;
        if (lc + lp > 4) fail('LZMA2: invalid properties (lc + lp > 4)');
        dec.setProps(lc, lp, pb);
        needProps = false;
      } else if (needProps) fail('LZMA2: missing properties');
      if (mode >= 1) dec.resetState();
      if (ip + psize > n) fail('LZMA2: truncated compressed chunk');
      if (op + usize > outSize) fail('LZMA2: data larger than declared size');
      dec.decode(src, ip, ip + psize, op, op + usize, false);
      op = dec.outPos;
      ip += psize;
    }
    if (op !== outSize) fail('LZMA2: size mismatch (' + op + ' of ' + outSize + ' bytes)');
    return out;
  }

  // ---------- filters ----------
  const MASK_ALLOWED = [1, 1, 1, 0, 1, 0, 0, 0];
  const MASK_BITNUM = [0, 1, 2, 2, 3, 3, 3, 3];
  const msb86 = (b) => b === 0 || b === 0xff;
  // x86 BCJ (E8 / E9 call / jmp relative -> absolute) for a whole buffer.
  function bcjX86(data, encoding) {
    const size = data.length;
    if (size < 5) return data;
    const ip = 5;
    let pos = 0;
    let prevPos = -1;
    let prevMask = 0;
    const limit = size - 4;
    while (pos < limit) {
      if ((data[pos] & 0xfe) !== 0xe8) { pos++; continue; }
      const gap = pos - prevPos;
      if (gap > 3) prevMask = 0;
      else {
        prevMask = (prevMask << (gap - 1)) & 7;
        if (prevMask !== 0) {
          const b = data[pos + 4 - MASK_BITNUM[prevMask]];
          if (!MASK_ALLOWED[prevMask] || msb86(b)) {
            prevPos = pos;
            prevMask = ((prevMask << 1) & 7) | 1;
            pos++;
            continue;
          }
        }
      }
      prevPos = pos;
      if (msb86(data[pos + 4])) {
        let src = ((data[pos + 4] << 24) | (data[pos + 3] << 16) | (data[pos + 2] << 8) | data[pos + 1]) >>> 0;
        let dest;
        for (;;) {
          dest = encoding ? (src + ip + pos) >>> 0 : (src - (ip + pos)) >>> 0;
          if (prevMask === 0) break;
          const idx = MASK_BITNUM[prevMask] * 8;
          const b = (dest >>> (24 - idx)) & 0xff;
          if (!msb86(b)) break;
          src = (dest ^ (Math.pow(2, 32 - idx) - 1)) >>> 0;
        }
        data[pos + 4] = (dest >>> 24) & 1 ? 0xff : 0;
        data[pos + 3] = (dest >>> 16) & 0xff;
        data[pos + 2] = (dest >>> 8) & 0xff;
        data[pos + 1] = dest & 0xff;
        pos += 5;
      } else {
        prevMask = ((prevMask << 1) & 7) | 1;
        pos++;
      }
    }
    return data;
  }

  // BCJ2 (x86 branch converter with 4 input streams: main, call, jump, range coder)
  function bcj2Decode(inputs, outSize) {
    const [main, call, jump, rcb] = inputs;
    const out = new Uint8Array(outSize);
    const p = new Uint16Array(258).fill(1024);
    if (rcb.length < 5) fail('BCJ2: truncated range coder stream');
    let rp = 0;
    let code = 0;
    for (let i = 0; i < 5; i++) code = ((code * 256) + rcb[rp++]) >>> 0;
    let range = 0xffffffff;
    let ip = 0, op = 0, cp = 0, jp = 0;
    let prev = 0;
    while (op < outSize) {
      // copy plain bytes up to the next E8 / E9 / 0F 8x
      let b = 0, found = false;
      while (ip < main.length && op < outSize) {
        b = main[ip++];
        out[op++] = b;
        if ((b & 0xfe) === 0xe8 || (prev === 0x0f && (b & 0xf0) === 0x80)) { found = true; break; }
        prev = b;
      }
      if (!found || op === outSize) break;
      const pi = b === 0xe8 ? prev : b === 0xe9 ? 256 : 257;
      const prob = p[pi];
      const bound = (range >>> 11) * prob;
      let bit;
      if (code < bound) { range = bound; p[pi] = prob + ((2048 - prob) >>> 5); bit = 0; } else { range -= bound; code -= bound; p[pi] = prob - (prob >>> 5); bit = 1; }
      if (range < 0x1000000) {
        if (rp >= rcb.length) fail('BCJ2: unexpected end of range coder stream');
        range = (range * 256) >>> 0; code = ((code * 256) + rcb[rp++]) >>> 0;
      }
      if (bit === 0) { prev = b; continue; }
      let v, at;
      if (b === 0xe8) { v = call; at = cp; cp += 4; } else { v = jump; at = jp; jp += 4; }
      if (at + 4 > v.length) fail('BCJ2: unexpected end of ' + (b === 0xe8 ? 'call' : 'jump') + ' stream');
      const dest = ((((v[at] << 24) | (v[at + 1] << 16) | (v[at + 2] << 8) | v[at + 3]) >>> 0) - (op + 4)) >>> 0;
      for (let k = 0; k < 4 && op < outSize; k++) out[op++] = (dest >>> (8 * k)) & 0xff;
      prev = (dest >>> 24) & 0xff;
    }
    if (op !== outSize) fail('BCJ2: size mismatch (' + op + ' of ' + outSize + ' bytes)');
    return out;
  }

  function deltaDecode(data, props) {
    const dist = (props && props.length ? props[0] : 0) + 1;
    for (let i = dist; i < data.length; i++) data[i] = (data[i] + data[i - dist]) & 0xff;
    return data;
  }

  // ======================================================================
  // Methods
  // ======================================================================
  const METHODS = {
    '00': 'Copy', '03': 'Delta', '04': 'x86', '05': 'PPC', '06': 'IA64', '07': 'ARM', '08': 'ARMT', '09': 'SPARC', '0a': 'ARM64', '0b': 'RISCV',
    '21': 'LZMA2', '030101': 'LZMA', '03030103': 'BCJ', '0303011b': 'BCJ2', '03030205': 'PPC', '03030401': 'IA64',
    '03030501': 'ARM', '03030701': 'ARMT', '03030805': 'SPARC', '030401': 'PPMD', '040108': 'Deflate', '040109': 'Deflate64',
    '040202': 'BZip2', '06f10701': '7zAES', '04f71101': 'ZSTD', '04f71102': 'Brotli', '04f71104': 'LZ4', '04f71105': 'LZ5', '04f71106': 'LIZARD',
  };

  function sizeLabel(n) {
    for (let i = 0; i < 64; i++) if (Math.pow(2, i) === n) return String(i);
    if (n % 1048576 === 0) return n / 1048576 + 'm';
    if (n % 1024 === 0) return n / 1024 + 'k';
    return String(n);
  }

  function coderLabel(c) {
    const name = METHODS[c.id] || ('0x' + (c.id || '').toUpperCase());
    const pr = c.props;
    try {
      if (name === 'LZMA' && pr && pr.length >= 5) {
        const p = lzmaProps(pr);
        let s = 'LZMA:' + sizeLabel(p.dict);
        if (p.lc !== 3) s += ':lc' + p.lc;
        if (p.lp !== 0) s += ':lp' + p.lp;
        if (p.pb !== 2) s += ':pb' + p.pb;
        return s;
      }
      if (name === 'LZMA2' && pr && pr.length >= 1) return 'LZMA2:' + sizeLabel(lzma2DictSize(pr[0]));
      if (name === 'Delta') return 'Delta:' + ((pr && pr.length ? pr[0] : 0) + 1);
      if (name === '7zAES' && pr && pr.length >= 1) return '7zAES:' + (pr[0] & 0x3f);
      if (name === 'PPMD' && pr && pr.length >= 5) return 'PPMD:o' + pr[0] + ':mem' + sizeLabel((pr[1] | (pr[2] << 8) | (pr[3] << 16) | (pr[4] << 24)) >>> 0);
    } catch (e) { /* fall through */ }
    return name;
  }

  function coderSupported(c) {
    switch (c.id) {
      case '00': case '030101': case '21': case '03030103': case '03':
        return c.numIn === 1 && c.numOut === 1 ? null : 'method ' + coderLabel(c) + ' not supported (stream layout)';
      case '0303011b': return c.numIn === 4 && c.numOut === 1 ? null : 'method BCJ2 not supported (stream layout)';
      case '040108': return inflater() ? null : 'method Deflate not supported (inflate.js not loaded)';
      case '06f10701': return 'encrypted with AES — not supported';
      default: {
        const name = METHODS[c.id] || ('0x' + c.id.toUpperCase());
        return 'method ' + (name === 'PPMD' ? 'PPMd' : name) + ' not supported';
      }
    }
  }

  function runCoder(c, inputs, outSize) {
    const src = inputs[0];
    let out;
    switch (c.id) {
      case '00':
        if (src.length < outSize) fail('Copy: data truncated');
        return src.length === outSize ? src : src.subarray(0, outSize);
      case '030101': return lzmaDecode(src, c.props, outSize);
      case '21':
        if (!c.props || c.props.length < 1) fail('LZMA2: missing coder properties');
        lzma2DictSize(c.props[0]);
        return lzma2Decode(src, outSize);
      case '040108': {
        const inf = inflater();
        if (!inf) fail('Deflate: inflate.js not loaded');
        out = inf.inflateRaw(src, { maxOutput: Math.max(1, outSize) });
        if (out.length !== outSize) fail('Deflate: size mismatch (' + out.length + ' of ' + outSize + ' bytes)');
        return out;
      }
      case '03030103':
        if (src.length < outSize) fail('BCJ: data truncated');
        return bcjX86(src.slice(0, outSize), false);
      case '0303011b': return bcj2Decode(inputs, outSize);
      case '03':
        if (src.length < outSize) fail('Delta: data truncated');
        return deltaDecode(src.slice(0, outSize), c.props);
      default: fail(coderSupported(c) || 'unsupported method');
    }
    return out;
  }

  // ======================================================================
  // Header parsing
  // ======================================================================
  const K = {
    End: 0, Header: 1, ArchiveProperties: 2, AdditionalStreamsInfo: 3, MainStreamsInfo: 4, FilesInfo: 5, PackInfo: 6, UnpackInfo: 7,
    SubStreamsInfo: 8, Size: 9, CRC: 10, Folder: 11, CodersUnpackSize: 12, NumUnpackStream: 13, EmptyStream: 14, EmptyFile: 15, Anti: 16,
    Name: 17, CTime: 18, ATime: 19, MTime: 20, WinAttributes: 21, Comment: 22, EncodedHeader: 23, StartPos: 24, Dummy: 25,
  };

  function Reader(buf, pos, end) { this.b = buf; this.p = pos; this.e = end; }
  Reader.prototype.byte = function () {
    if (this.p >= this.e) fail('header truncated');
    return this.b[this.p++];
  };
  Reader.prototype.num = function () {
    const first = this.byte();
    let mask = 0x80;
    let value = 0;
    for (let i = 0; i < 8; i++) {
      if ((first & mask) === 0) {
        const v = value + (first & (mask - 1)) * Math.pow(2, 8 * i);
        if (v > Number.MAX_SAFE_INTEGER) fail('number too large in header');
        return v;
      }
      value += this.byte() * Math.pow(2, 8 * i);
      mask >>>= 1;
    }
    if (value > Number.MAX_SAFE_INTEGER) fail('number too large in header');
    return value;
  };
  // A count of items that each take at least `min` bytes in the header.
  Reader.prototype.count = function (what, limit, min) {
    const n = this.num();
    if (n > limit) fail('too many ' + what + ' (' + n + ')');
    if (min && n * min > this.e - this.p) fail('header truncated (' + what + ')');
    return n;
  };
  Reader.prototype.u32 = function () {
    if (this.p + 4 > this.e) fail('header truncated');
    const b = this.b, p = this.p;
    this.p += 4;
    return (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0;
  };
  Reader.prototype.u64 = function () {
    const lo = this.u32();
    const hi = this.u32();
    return hi * 4294967296 + lo;
  };
  Reader.prototype.bytes = function (n) {
    if (n > this.e - this.p) fail('header truncated');
    const r = this.b.subarray(this.p, this.p + n);
    this.p += n;
    return r;
  };
  Reader.prototype.bits = function (n) {
    const r = new Uint8Array(n);
    let mask = 0, v = 0;
    for (let i = 0; i < n; i++) {
      if (mask === 0) { v = this.byte(); mask = 0x80; }
      r[i] = v & mask ? 1 : 0;
      mask >>>= 1;
    }
    return r;
  };
  Reader.prototype.defined = function (n) {
    const all = this.byte();
    if (all) return new Uint8Array(n).fill(1);
    return this.bits(n);
  };
  Reader.prototype.digests = function (n) {
    const def = this.defined(n);
    const crcs = new Array(n).fill(null);
    for (let i = 0; i < n; i++) if (def[i]) crcs[i] = this.u32();
    return crcs;
  };
  Reader.prototype.skipData = function () {
    const n = this.num();
    if (n > this.e - this.p) fail('header truncated (property size)');
    this.p += n;
  };

  function readPackInfo(r, si) {
    si.packPos = r.num();
    const n = r.count('pack streams', 1 << 20, 0);
    si.packSizes = new Array(n).fill(0);
    si.packCrcs = new Array(n).fill(null);
    for (let guard = 0; guard < 64; guard++) {
      const id = r.num();
      if (id === K.End) return;
      if (id === K.Size) { for (let i = 0; i < n; i++) si.packSizes[i] = r.num(); } else if (id === K.CRC) si.packCrcs = r.digests(n);
      else r.skipData();
    }
    fail('malformed PackInfo');
  }

  function readFolder(r) {
    const numCoders = r.count('coders', MAX_CODERS, 1);
    if (numCoders === 0) fail('folder without coders');
    const coders = [];
    let totalIn = 0, totalOut = 0;
    for (let i = 0; i < numCoders; i++) {
      const flag = r.byte();
      if (flag & 0x80) fail('alternative coder methods are not supported');
      const idLen = flag & 0x0f;
      const idb = r.bytes(idLen);
      let id = '';
      for (let k = 0; k < idLen; k++) id += (idb[k] < 16 ? '0' : '') + idb[k].toString(16);
      let numIn = 1, numOut = 1;
      if (flag & 0x10) { numIn = r.count('coder streams', MAX_STREAMS, 0); numOut = r.count('coder streams', MAX_STREAMS, 0); }
      let props = null;
      if (flag & 0x20) { const ps = r.num(); props = r.bytes(ps); }
      coders.push({ id, numIn, numOut, props, inBase: totalIn, outBase: totalOut });
      totalIn += numIn; totalOut += numOut;
    }
    if (totalOut === 0) fail('folder without output streams');
    const bindPairs = [];
    for (let i = 0; i < totalOut - 1; i++) {
      const inIndex = r.num(), outIndex = r.num();
      if (inIndex >= totalIn || outIndex >= totalOut) fail('bad bind pair');
      bindPairs.push({ inIndex, outIndex });
    }
    const numPacked = totalIn - bindPairs.length;
    if (numPacked < 1) fail('bad folder stream layout');
    const packed = [];
    if (numPacked === 1) {
      for (let i = 0; i < totalIn; i++) if (!bindPairs.some((bp) => bp.inIndex === i)) { packed.push(i); break; }
      if (!packed.length) fail('bad folder stream layout');
    } else {
      for (let i = 0; i < numPacked; i++) { const v = r.num(); if (v >= totalIn) fail('bad packed stream index'); packed.push(v); }
    }
    let mainOut = -1;
    for (let i = 0; i < totalOut; i++) if (!bindPairs.some((bp) => bp.outIndex === i)) { mainOut = i; break; }
    if (mainOut < 0) fail('bad folder stream layout');
    return { coders, totalIn, totalOut, bindPairs, packed, mainOut, unpackSizes: [], crc: null };
  }

  function readUnpackInfo(r, si) {
    if (r.num() !== K.Folder) fail('expected Folder in UnpackInfo');
    const n = r.count('folders', 1 << 20, 2);
    if (r.byte() !== 0) fail('external folders are not supported');
    si.folders = [];
    for (let i = 0; i < n; i++) si.folders.push(readFolder(r));
    if (r.num() !== K.CodersUnpackSize) fail('expected CodersUnpackSize');
    for (const f of si.folders) for (let i = 0; i < f.totalOut; i++) f.unpackSizes.push(r.num());
    for (let guard = 0; guard < 64; guard++) {
      const id = r.num();
      if (id === K.End) return;
      if (id === K.CRC) { const c = r.digests(n); for (let i = 0; i < n; i++) si.folders[i].crc = c[i]; } else r.skipData();
    }
    fail('malformed UnpackInfo');
  }

  function readSubStreamsInfo(r, si, maxEntries) {
    const folders = si.folders;
    for (const f of folders) f.numStreams = 1;
    let id = r.num();
    if (id === K.NumUnpackStream) {
      for (const f of folders) f.numStreams = r.count('streams in folder', maxEntries, 0);
      id = r.num();
    }
    const total = folders.reduce((a, f) => a + f.numStreams, 0);
    if (total > maxEntries) fail('too many streams (' + total + ') — output limit');
    const sizes = [];
    const hasSizes = id === K.Size;
    for (const f of folders) {
      if (f.numStreams === 0) continue;
      const fsize = f.unpackSizes[f.mainOut];
      let sum = 0;
      for (let i = 1; i < f.numStreams; i++) {
        const s = hasSizes ? r.num() : 0;
        sizes.push(s); sum += s;
      }
      if (sum > fsize) fail('substream sizes exceed folder size');
      sizes.push(fsize - sum);
    }
    if (hasSizes) id = r.num();
    // CRCs: folders with one stream and a folder CRC already have theirs
    const crcs = [];
    let need = 0;
    for (const f of folders) if (!(f.numStreams === 1 && f.crc !== null)) need += f.numStreams;
    let digests = null;
    for (let guard = 0; guard < 64 && id !== K.End; guard++) {
      if (id === K.CRC) digests = r.digests(need);
      else r.skipData();
      id = r.num();
    }
    if (id !== K.End) fail('malformed SubStreamsInfo');
    let k = 0;
    for (const f of folders) {
      if (f.numStreams === 1 && f.crc !== null) crcs.push(f.crc);
      else for (let i = 0; i < f.numStreams; i++) crcs.push(digests ? digests[k++] : null);
    }
    si.subSizes = sizes;
    si.subCrcs = crcs;
  }

  function readStreamsInfo(r, maxEntries) {
    const si = { packPos: 0, packSizes: [], packCrcs: [], folders: [], subSizes: null, subCrcs: null };
    for (let guard = 0; guard < 16; guard++) {
      const id = r.num();
      if (id === K.End) break;
      if (id === K.PackInfo) readPackInfo(r, si);
      else if (id === K.UnpackInfo) readUnpackInfo(r, si);
      else if (id === K.SubStreamsInfo) readSubStreamsInfo(r, si, maxEntries);
      else fail('unexpected property ' + id + ' in StreamsInfo');
      if (guard === 15) fail('malformed StreamsInfo');
    }
    if (!si.subSizes) {
      si.subSizes = []; si.subCrcs = [];
      for (const f of si.folders) { f.numStreams = 1; si.subSizes.push(f.unpackSizes[f.mainOut]); si.subCrcs.push(f.crc); }
    }
    // pack stream offsets per folder
    let pi = 0;
    let off = 32 + si.packPos;
    const packOffsets = si.packSizes.map((s) => { const o = off; off += s; return o; });
    si.packEnd = off;
    for (const f of si.folders) {
      f.packIndex = pi;
      f.packOffsets = packOffsets.slice(pi, pi + f.packed.length);
      f.packSizes = si.packSizes.slice(pi, pi + f.packed.length);
      if (f.packSizes.length !== f.packed.length) fail('not enough pack streams for folders');
      pi += f.packed.length;
      f.error = null;
      for (const c of f.coders) { const e = coderSupported(c); if (e) { f.error = e; if (c.id === '06f10701') break; } }
      if (f.coders.some((c) => c.id === '06f10701')) f.error = 'encrypted with AES — not supported';
      // same order as 7-Zip shows it: last coder first ("BCJ LZMA:24", "LZMA2:24 7zAES")
      f.method = f.coders.map(coderLabel).reverse().join(' ');
    }
    return si;
  }

  function folderUnpackTotal(f) { return f.unpackSizes.reduce((a, b) => a + b, 0); }

  function decodeFolder(u8, f, budget) {
    if (f.error) throw new Error(f.error);
    const total = folderUnpackTotal(f);
    if (total > budget.left) fail('output limit exceeded (' + total + ' bytes declared, limit ' + budget.max + ')');
    budget.left -= total;
    for (let i = 0; i < f.packed.length; i++) {
      if (f.packOffsets[i] + f.packSizes[i] > u8.length) fail('packed data extends past end of file (truncated archive?)');
    }
    const depth = { n: 0 };
    function outStream(outIndex) {
      if (++depth.n > 64) fail('bad folder stream layout');
      const ci = f.coders.findIndex((c) => outIndex >= c.outBase && outIndex < c.outBase + c.numOut);
      const c = f.coders[ci];
      if (c.numOut !== 1) fail('method ' + coderLabel(c) + ' not supported');
      const inputs = [];
      for (let j = 0; j < c.numIn; j++) {
        const inIndex = c.inBase + j;
        const bp = f.bindPairs.find((b) => b.inIndex === inIndex);
        if (bp) inputs.push(outStream(bp.outIndex));
        else {
          const k = f.packed.indexOf(inIndex);
          if (k < 0) fail('bad folder stream layout');
          inputs.push(u8.subarray(f.packOffsets[k], f.packOffsets[k] + f.packSizes[k]));
        }
      }
      return runCoder(c, inputs, f.unpackSizes[outIndex]);
    }
    const out = outStream(f.mainOut);
    if (f.crc !== null && f.crc !== undefined && crc32(out) !== f.crc) fail('CRC mismatch in folder data');
    return out;
  }

  function utf16(u8, start, end) {
    let s = '';
    for (let i = start; i + 1 < end; i += 2) s += String.fromCharCode(u8[i] | (u8[i + 1] << 8));
    return s;
  }

  function readFilesInfo(r, maxEntries, warnings) {
    const n = r.count('files', maxEntries, 0);
    if (n > maxEntries) fail('too many entries — output limit');
    const files = [];
    for (let i = 0; i < n; i++) files.push({ name: '', emptyStream: false, emptyFile: false, anti: false, attributes: null, mtime: null });
    let emptyStreams = 0;
    for (let guard = 0; guard < 1024; guard++) {
      const type = r.num();
      if (type === K.End) return files;
      const size = r.num();
      if (size > r.e - r.p) fail('header truncated (file property)');
      const end = r.p + size;
      const sub = new Reader(r.b, r.p, end);
      switch (type) {
        case K.EmptyStream: {
          const v = sub.bits(n);
          emptyStreams = 0;
          for (let i = 0; i < n; i++) { files[i].emptyStream = !!v[i]; if (v[i]) emptyStreams++; }
          break;
        }
        case K.EmptyFile: case K.Anti: {
          const v = sub.bits(emptyStreams);
          let k = 0;
          for (let i = 0; i < n; i++) if (files[i].emptyStream) { if (v[k++]) files[i][type === K.EmptyFile ? 'emptyFile' : 'anti'] = true; }
          break;
        }
        case K.Name: {
          if (sub.byte() !== 0) fail('external file names are not supported');
          let p = sub.p;
          for (let i = 0; i < n; i++) {
            let q = p;
            while (q + 1 < end && (r.b[q] | r.b[q + 1]) !== 0) q += 2;
            if (q + 1 >= end) fail('file name not terminated');
            files[i].name = utf16(r.b, p, q);
            p = q + 2;
          }
          break;
        }
        case K.WinAttributes: case K.MTime: {
          const def = sub.defined(n);
          if (sub.byte() !== 0) fail('external file properties are not supported');
          for (let i = 0; i < n; i++) {
            if (!def[i]) continue;
            if (type === K.WinAttributes) files[i].attributes = sub.u32();
            else {
              const ft = sub.u64();
              const ms = (ft - 116444736000000000) / 10000;
              files[i].mtime = ft > 0 && Math.abs(ms) < 8.64e15 ? new Date(Math.round(ms)) : null;
            }
          }
          break;
        }
        case K.Dummy: case K.CTime: case K.ATime: case K.StartPos: case K.Comment:
          break;
        default:
          warnings.push('unknown file property ' + type + ' ignored');
      }
      r.p = end;
    }
    fail('malformed FilesInfo');
  }

  function skipArchiveProperties(r) {
    for (let guard = 0; guard < 1024; guard++) {
      if (r.num() === 0) return;
      r.skipData();
    }
    fail('malformed ArchiveProperties');
  }

  function parse(u8, opts) {
    if (!(u8 instanceof Uint8Array)) u8 = new Uint8Array(u8);
    opts = opts || {};
    const maxEntries = opts.maxEntries || DEFAULT_MAX_ENTRIES;
    const maxOutput = opts.maxOutput || DEFAULT_MAX_OUTPUT;
    const budget = { left: maxOutput, max: maxOutput };
    if (!isSevenZip(u8)) fail('not a 7z archive (bad signature)');
    if (u8.length < 32) fail('file too short for a 7z signature header');
    const warnings = [];
    const major = u8[6], minor = u8[7];
    if (major !== 0) fail('unsupported 7z format version ' + major + '.' + minor);
    const hr = new Reader(u8, 8, 32);
    const startCrc = hr.u32();
    if (crc32(u8, 12, 32) !== startCrc) fail('start header CRC mismatch (corrupt archive)');
    const nhOff = hr.u64(), nhSize = hr.u64(), nhCrc = hr.u32();
    const res = { u8, warnings, version: major + '.' + minor, headerEncoded: false, si: null, files: [] };
    if (nhSize === 0) return res; // empty archive
    if (32 + nhOff + nhSize > u8.length) fail('header lies past end of file (truncated archive?)');
    const hStart = 32 + nhOff;
    if (crc32(u8, hStart, hStart + nhSize) !== nhCrc) fail('header CRC mismatch (corrupt archive)');
    let hbuf = u8;
    let r = new Reader(u8, hStart, hStart + nhSize);
    for (let level = 0; ; level++) {
      const id = r.num();
      if (id === K.Header) break;
      if (id !== K.EncodedHeader) fail('unexpected header type ' + id);
      if (level >= 4) fail('too many nested encoded headers');
      res.headerEncoded = true;
      const si = readStreamsInfo(r, maxEntries);
      if (!si.folders.length) fail('encoded header without folders');
      const parts = [];
      for (const f of si.folders) {
        if (f.error) {
          if (/AES/.test(f.error)) fail('archive headers are encrypted (AES) — not supported');
          fail('header compressed with an unsupported method: ' + f.error);
        }
        parts.push(decodeFolder(u8, f, budget));
      }
      let total = 0;
      for (const p of parts) total += p.length;
      hbuf = new Uint8Array(total);
      let o = 0;
      for (const p of parts) { hbuf.set(p, o); o += p.length; }
      r = new Reader(hbuf, 0, hbuf.length);
    }
    let si = null;
    let files = [];
    for (let guard = 0; guard < 16; guard++) {
      const id = r.num();
      if (id === K.End) break;
      if (id === K.ArchiveProperties) skipArchiveProperties(r);
      else if (id === K.AdditionalStreamsInfo) readStreamsInfo(r, maxEntries);
      else if (id === K.MainStreamsInfo) si = readStreamsInfo(r, maxEntries);
      else if (id === K.FilesInfo) files = readFilesInfo(r, maxEntries, warnings);
      else fail('unexpected property ' + id + ' in header');
    }
    if (!si) si = { folders: [], subSizes: [], subCrcs: [], packEnd: 32 };
    if (si.packEnd > u8.length) warnings.push('packed data extends past end of file (truncated archive?)');
    res.si = si;
    res.files = files;
    res.budget = budget;
    // map files to folders / substreams
    let fi = 0, inFolder = 0, sub = 0;
    for (let i = 0; i < files.length; i++) {
      const f = files[i];
      f.index = i;
      if (f.emptyStream) { f.folder = null; f.size = 0; f.crc = null; continue; }
      while (fi < si.folders.length && inFolder >= si.folders[fi].numStreams) { fi++; inFolder = 0; }
      if (fi >= si.folders.length) fail('more files with data than streams in the archive');
      f.folder = fi;
      f.streamInFolder = inFolder;
      f.size = si.subSizes[sub];
      f.crc = si.subCrcs[sub];
      f.substream = sub;
      sub++; inFolder++;
    }
    if (sub < si.subSizes.length) warnings.push((si.subSizes.length - sub) + ' stream(s) not referenced by any file');
    return res;
  }

  function isSevenZip(u8) {
    if (!u8 || u8.length < 6) return false;
    for (let i = 0; i < 6; i++) if (u8[i] !== MAGIC[i]) return false;
    return true;
  }

  function entryOf(res, f) {
    const si = res.si;
    const folder = f.folder === null ? null : si.folders[f.folder];
    const dir = !!(f.attributes !== null && f.attributes & 0x10) || (f.emptyStream && !f.emptyFile);
    let packedSize = 0;
    if (folder) packedSize = folder.numStreams === 1 ? folder.packSizes.reduce((a, b) => a + b, 0) : null;
    return {
      index: f.index,
      name: f.name,
      dir,
      size: f.size,
      packedSize,
      mtime: f.mtime,
      attributes: f.attributes,
      crc32: f.crc === undefined ? null : f.crc,
      method: folder ? folder.method : '',
      encrypted: !!(folder && folder.coders.some((c) => c.id === '06f10701')),
      folder: f.folder,
      anti: f.anti || undefined,
      error: folder ? folder.error : null,
    };
  }

  function list(u8, opts) {
    const res = parse(u8, opts);
    const si = res.si;
    return {
      entries: res.files.map((f) => entryOf(res, f)),
      solid: !!(si && si.folders.some((f) => f.numStreams > 1)),
      folders: si ? si.folders.length : 0,
      headerEncoded: res.headerEncoded,
      version: res.version,
      warnings: res.warnings,
    };
  }

  function sliceEntry(res, f, data, verify) {
    let off = 0;
    for (let s = f.substream - f.streamInFolder; s < f.substream; s++) off += res.si.subSizes[s];
    if (off + f.size > data.length) fail('stream data shorter than declared');
    const out = data.subarray(off, off + f.size);
    if (verify && f.crc !== null && f.crc !== undefined) {
      const got = crc32(out);
      if (got !== f.crc) fail('CRC mismatch for "' + f.name + '" (expected ' + hex32(f.crc) + ', got ' + hex32(got) + ')');
    }
    return out;
  }

  function extract(u8, index, opts) {
    const res = parse(u8, opts);
    const f = res.files[index];
    if (!f) fail('no entry with index ' + index);
    if (f.folder === null) return new Uint8Array(0);
    const data = decodeFolder(res.u8, res.si.folders[f.folder], res.budget);
    return sliceEntry(res, f, data, !(opts && opts.verifyCrc === false)).slice();
  }

  function extractAll(u8, opts) {
    const res = parse(u8, opts);
    const verify = !(opts && opts.verifyCrc === false);
    const cache = new Map();
    const out = [];
    for (const f of res.files) {
      const e = entryOf(res, f);
      const item = { name: f.name, dir: e.dir };
      if (f.folder === null) { if (!e.dir) item.data = new Uint8Array(0); out.push(item); continue; }
      let data = cache.get(f.folder);
      if (data === undefined) {
        try { data = decodeFolder(res.u8, res.si.folders[f.folder], res.budget); } catch (err) {
          if (/output limit/.test(err.message)) throw err;
          data = { error: err.message };
        }
        cache.set(f.folder, data);
      }
      if (data.error) { item.error = data.error; out.push(item); continue; }
      try { item.data = sliceEntry(res, f, data, verify); } catch (err) { item.error = err.message; }
      out.push(item);
    }
    return out;
  }

  // ======================================================================
  // LZMA encoder (greedy hash-chain match finder + reps)
  // ======================================================================
  function RangeEncoder(cap) {
    this.buf = new Uint8Array(Math.max(64, cap));
    this.n = 0;
    this.low = 0; // up to 2^33
    this.range = 0xffffffff;
    this.cache = 0;
    this.cacheSize = 1;
  }
  RangeEncoder.prototype.put = function (b) {
    if (this.n >= this.buf.length) { const nb = new Uint8Array(this.buf.length * 2); nb.set(this.buf); this.buf = nb; }
    this.buf[this.n++] = b;
  };
  RangeEncoder.prototype.shiftLow = function () {
    const low = this.low;
    const lo32 = low % 4294967296;
    if (lo32 < 0xff000000 || low >= 4294967296) {
      const carry = low >= 4294967296 ? 1 : 0;
      let temp = this.cache;
      do { this.put((temp + carry) & 0xff); temp = 0xff; } while (--this.cacheSize !== 0);
      this.cache = (lo32 >>> 24) & 0xff;
    }
    this.cacheSize++;
    this.low = (lo32 % 16777216) * 256;
  };
  RangeEncoder.prototype.flush = function () { for (let i = 0; i < 5; i++) this.shiftLow(); return this.buf.subarray(0, this.n); };

  function lzmaEncode(data, opts) {
    opts = opts || {};
    const lc = 3, lp = 0, pb = 2;
    const n = data.length;
    let dictSize = 1 << 12;
    while (dictSize < n && dictSize < (1 << 26)) dictSize *= 2;
    const level = opts.level || 5;
    const depth = level <= 1 ? 4 : level <= 3 ? 12 : level <= 5 ? 32 : level <= 7 ? 96 : 256;
    const nice = level <= 3 ? 32 : level <= 5 ? 64 : level <= 7 ? 128 : MATCH_MAX;
    const props = new Uint8Array([lc + lp * 9 + pb * 45, dictSize & 0xff, (dictSize >>> 8) & 0xff, (dictSize >>> 16) & 0xff, (dictSize >>> 24) & 0xff]);
    const rc = new RangeEncoder((n >>> 1) + 1024);
    const p = new Uint16Array(P_LITERAL + (0x300 << (lc + lp))).fill(1024);
    const pbMask = (1 << pb) - 1;

    function bit(i, b) {
      const prob = p[i];
      const bound = (rc.range >>> 11) * prob;
      if (b === 0) { rc.range = bound; p[i] = prob + ((2048 - prob) >>> 5); } else { rc.low += bound; rc.range -= bound; p[i] = prob - (prob >>> 5); }
      while (rc.range < 0x1000000) { rc.range = (rc.range * 256) >>> 0; rc.shiftLow(); }
    }
    function tree(base, nbits, sym) {
      let m = 1;
      for (let i = nbits - 1; i >= 0; i--) { const b = (sym >>> i) & 1; bit(base + m, b); m = (m << 1) | b; }
    }
    function revTree(base, nbits, sym) {
      let m = 1;
      for (let i = 0; i < nbits; i++) { const b = sym & 1; sym >>>= 1; bit(base + m, b); m = (m << 1) | b; }
    }
    function direct(nbits, v) {
      for (let i = nbits - 1; i >= 0; i--) {
        rc.range >>>= 1;
        if ((v >>> i) & 1) rc.low += rc.range;
        while (rc.range < 0x1000000) { rc.range = (rc.range * 256) >>> 0; rc.shiftLow(); }
      }
    }
    function len(base, l, posState) {
      l -= MATCH_MIN;
      if (l < 8) { bit(base + LEN_CHOICE, 0); tree(base + LEN_LOW + (posState << 3), 3, l); } else if (l < 16) {
        bit(base + LEN_CHOICE, 1); bit(base + LEN_CHOICE2, 0); tree(base + LEN_MID + (posState << 3), 3, l - 8);
      } else { bit(base + LEN_CHOICE, 1); bit(base + LEN_CHOICE2, 1); tree(base + LEN_HIGH, 8, l - 16); }
    }

    const HBITS = n < (1 << 16) ? 14 : n < (1 << 20) ? 17 : 20;
    const head = new Int32Array(1 << HBITS).fill(-1);
    const chain = new Int32Array(Math.max(1, n));
    const hash = (i) => (Math.imul(data[i] | (data[i + 1] << 8) | (data[i + 2] << 16), 0x9e3779b1) >>> (32 - HBITS));
    let inserted = 0;
    function insertUpTo(end) {
      const lim = Math.min(end, n - 2);
      for (; inserted < lim; inserted++) { const h = hash(inserted); chain[inserted] = head[h]; head[h] = inserted; }
      if (inserted < end) inserted = end;
    }

    let state = 0;
    const reps = [0, 0, 0, 0];
    let i = 0;
    while (i < n) {
      const posState = i & pbMask;
      const maxLen = Math.min(MATCH_MAX, n - i);
      // rep candidates
      let repLen = 0, repIdx = 0;
      if (i > 0 && maxLen >= 2) {
        for (let r = 0; r < 4; r++) {
          const d = reps[r] + 1;
          if (d > i) continue;
          let l = 0;
          while (l < maxLen && data[i + l] === data[i + l - d]) l++;
          if (l > repLen) { repLen = l; repIdx = r; }
        }
      }
      // hash chain
      let mainLen = 0, mainDist = 0;
      if (maxLen >= 3) {
        insertUpTo(i);
        let cand = head[hash(i)];
        for (let k = 0; k < depth && cand >= 0; k++) {
          const d = i - cand;
          if (d > dictSize) break;
          if (data[cand + mainLen] === data[i + mainLen]) {
            let l = 0;
            while (l < maxLen && data[cand + l] === data[i + l]) l++;
            if (l > mainLen) { mainLen = l; mainDist = d; if (l >= nice) break; }
          }
          cand = chain[cand];
        }
      }
      if (mainLen === 3 && mainDist > 0x8000) mainLen = 0;
      const st4 = state << 4;
      if (repLen >= 2 && (repLen + 1 >= mainLen || (repLen + 2 >= mainLen && mainDist > 0x200) || (repLen + 3 >= mainLen && mainDist > 0x8000))) {
        bit(P_IS_MATCH + st4 + posState, 1);
        bit(P_IS_REP + state, 1);
        if (repIdx === 0) { bit(P_IS_REP_G0 + state, 0); bit(P_IS_REP0_LONG + st4 + posState, 1); } else {
          bit(P_IS_REP_G0 + state, 1);
          const d = reps[repIdx];
          if (repIdx === 1) bit(P_IS_REP_G1 + state, 0);
          else { bit(P_IS_REP_G1 + state, 1); bit(P_IS_REP_G2 + state, repIdx === 3 ? 1 : 0); if (repIdx === 3) reps[3] = reps[2]; reps[2] = reps[1]; }
          reps[1] = reps[0]; reps[0] = d;
        }
        len(P_REP_LEN, repLen, posState);
        state = state < 7 ? 8 : 11;
        i += repLen;
      } else if (mainLen >= 3) {
        bit(P_IS_MATCH + st4 + posState, 1);
        bit(P_IS_REP + state, 0);
        len(P_LEN, mainLen, posState);
        const dist = mainDist - 1;
        let slot;
        if (dist < 4) slot = dist;
        else { const nb = 31 - Math.clz32(dist); slot = (nb << 1) | ((dist >>> (nb - 1)) & 1); }
        const l2 = mainLen - MATCH_MIN;
        tree(P_POS_SLOT + ((l2 < 3 ? l2 : 3) << 6), 6, slot);
        if (slot >= 4) {
          const fb = (slot >>> 1) - 1;
          const base = (2 | (slot & 1)) << fb;
          const red = dist - base;
          if (slot < 14) revTree(P_SPEC_POS + base - slot - 1, fb, red);
          else { direct(fb - 4, red >>> 4); revTree(P_ALIGN, 4, red & 15); }
        }
        reps[3] = reps[2]; reps[2] = reps[1]; reps[1] = reps[0]; reps[0] = dist;
        state = state < 7 ? 7 : 10;
        i += mainLen;
      } else if (i > 0 && reps[0] < i && data[i] === data[i - reps[0] - 1] && state >= 7) {
        // short rep (only after a match, where a matched literal would be costly)
        bit(P_IS_MATCH + st4 + posState, 1);
        bit(P_IS_REP + state, 1);
        bit(P_IS_REP_G0 + state, 0);
        bit(P_IS_REP0_LONG + st4 + posState, 0);
        state = state < 7 ? 9 : 11;
        i++;
      } else {
        bit(P_IS_MATCH + st4 + posState, 0);
        const prev = i > 0 ? data[i - 1] : 0;
        const base = P_LITERAL + 0x300 * (((i & ((1 << lp) - 1)) << lc) + (prev >>> (8 - lc)));
        const byte = data[i];
        let ctx = 1;
        let k = 7;
        if (state >= 7) {
          let mb = data[i - reps[0] - 1];
          for (; k >= 0; k--) {
            const mbit = (mb >>> 7) & 1;
            mb = (mb << 1) & 0xff;
            const b = (byte >>> k) & 1;
            bit(base + ((1 + mbit) << 8) + ctx, b);
            ctx = (ctx << 1) | b;
            if (mbit !== b) { k--; break; }
          }
        }
        for (; k >= 0; k--) { const b = (byte >>> k) & 1; bit(base + ctx, b); ctx = (ctx << 1) | b; }
        state = nextStateLit(state);
        i++;
      }
    }
    return { props, data: rc.flush().slice() };
  }

  // ======================================================================
  // Writer
  // ======================================================================
  function Writer() { this.buf = new Uint8Array(256); this.n = 0; }
  Writer.prototype.byte = function (b) {
    if (this.n >= this.buf.length) { const nb = new Uint8Array(this.buf.length * 2); nb.set(this.buf); this.buf = nb; }
    this.buf[this.n++] = b & 0xff;
  };
  Writer.prototype.bytes = function (u8) { for (let i = 0; i < u8.length; i++) this.byte(u8[i]); };
  Writer.prototype.num = function (v) {
    if (v < 0x80) { this.byte(v); return; }
    // find the shortest encoding: i extra bytes + high bits in the first byte
    for (let i = 1; i <= 8; i++) {
      if (i === 8 || v < Math.pow(2, 7 * (i + 1))) {
        const lowPart = v % Math.pow(2, 8 * i);
        const high = Math.floor(v / Math.pow(2, 8 * i));
        const first = ((0xff << (8 - i)) & 0xff) | high;
        this.byte(first);
        let x = lowPart;
        for (let k = 0; k < i; k++) { this.byte(x % 256); x = Math.floor(x / 256); }
        return;
      }
    }
  };
  Writer.prototype.u32 = function (v) { for (let k = 0; k < 4; k++) this.byte((v >>> (8 * k)) & 0xff); };
  Writer.prototype.u64big = function (v) { for (let k = 0; k < 8; k++) { this.byte(Number(v & 0xffn)); v >>= 8n; } };
  Writer.prototype.bits = function (arr) {
    let b = 0, m = 0x80;
    for (const x of arr) { if (x) b |= m; m >>>= 1; if (!m) { this.byte(b); b = 0; m = 0x80; } }
    if (m !== 0x80) this.byte(b);
  };
  Writer.prototype.out = function () { return this.buf.subarray(0, this.n); };

  function create(files, opts) {
    opts = opts || {};
    if (!Array.isArray(files)) fail('create: files must be an array');
    if (files.length > DEFAULT_MAX_ENTRIES) fail('create: too many files');
    const method = (opts.method || 'copy').toLowerCase();
    if (method !== 'copy' && method !== 'lzma') fail('create: unsupported method "' + opts.method + '" (use copy or lzma)');
    const solid = opts.solid !== false;
    const items = files.map((f, i) => {
      if (!f || typeof f.name !== 'string' || !f.name) fail('create: file ' + i + ' has no name');
      const dir = !!f.dir;
      let data = dir ? new Uint8Array(0) : f.data;
      if (data === undefined || data === null) data = new Uint8Array(0);
      if (typeof data === 'string') data = new TextEncoder().encode(data);
      if (!(data instanceof Uint8Array)) fail('create: data of "' + f.name + '" must be a Uint8Array');
      return { name: f.name.replace(/\\/g, '/').replace(/\/+$/, ''), dir, data, mtime: f.mtime instanceof Date && !isNaN(f.mtime) ? f.mtime : null };
    });
    const withData = items.filter((it) => it.data.length > 0);
    // folders: one solid folder, or one per file
    const groups = withData.length === 0 ? [] : solid ? [withData] : withData.map((it) => [it]);
    const packs = [];
    const folders = [];
    for (const g of groups) {
      let total = 0;
      for (const it of g) total += it.data.length;
      const raw = new Uint8Array(total);
      let o = 0;
      for (const it of g) { raw.set(it.data, o); o += it.data.length; }
      let packed = raw, coder;
      if (method === 'lzma') {
        const enc = lzmaEncode(raw, { level: opts.level });
        packed = enc.data;
        coder = { id: [3, 1, 1], props: enc.props };
      } else coder = { id: [0], props: null };
      packs.push(packed);
      folders.push({ coder, size: total, crc: crc32(raw), items: g });
    }

    const h = new Writer();
    h.byte(K.Header);
    if (folders.length) {
      h.byte(K.MainStreamsInfo);
      h.byte(K.PackInfo); h.num(0); h.num(packs.length);
      h.byte(K.Size); for (const p of packs) h.num(p.length);
      h.byte(K.End);
      h.byte(K.UnpackInfo); h.byte(K.Folder); h.num(folders.length); h.byte(0);
      for (const f of folders) {
        h.num(1);
        h.byte(f.coder.id.length | (f.coder.props ? 0x20 : 0));
        h.bytes(f.coder.id);
        if (f.coder.props) { h.num(f.coder.props.length); h.bytes(f.coder.props); }
      }
      h.byte(K.CodersUnpackSize); for (const f of folders) h.num(f.size);
      h.byte(K.End);
      h.byte(K.SubStreamsInfo);
      if (folders.some((f) => f.items.length !== 1)) { h.byte(K.NumUnpackStream); for (const f of folders) h.num(f.items.length); }
      if (folders.some((f) => f.items.length > 1)) {
        h.byte(K.Size);
        for (const f of folders) for (let i = 0; i < f.items.length - 1; i++) h.num(f.items[i].data.length);
      }
      h.byte(K.CRC); h.byte(1);
      for (const f of folders) for (const it of f.items) h.u32(crc32(it.data));
      h.byte(K.End);
      h.byte(K.End);
    }
    // file order: files with data first (stream order), then empty ones, as 7-Zip does
    const ordered = withData.concat(items.filter((it) => it.data.length === 0));
    if (ordered.length) {
      h.byte(K.FilesInfo); h.num(ordered.length);
      const prop = (id, w) => { h.byte(id); h.num(w.n); h.bytes(w.out()); };
      const empties = ordered.map((it) => it.data.length === 0);
      if (empties.some(Boolean)) {
        let w = new Writer(); w.bits(empties); prop(K.EmptyStream, w);
        const ef = ordered.filter((it) => it.data.length === 0).map((it) => !it.dir);
        if (ef.some(Boolean)) { w = new Writer(); w.bits(ef); prop(K.EmptyFile, w); }
      }
      let w = new Writer();
      w.byte(0);
      for (const it of ordered) { for (let i = 0; i < it.name.length; i++) { const c = it.name.charCodeAt(i); w.byte(c & 0xff); w.byte(c >>> 8); } w.byte(0); w.byte(0); }
      prop(K.Name, w);
      const hasTime = ordered.map((it) => !!it.mtime);
      if (hasTime.some(Boolean)) {
        w = new Writer();
        if (hasTime.every(Boolean)) w.byte(1); else { w.byte(0); w.bits(hasTime); }
        w.byte(0);
        for (const it of ordered) if (it.mtime) w.u64big(BigInt(it.mtime.getTime()) * 10000n + 116444736000000000n);
        prop(K.MTime, w);
      }
      w = new Writer();
      w.byte(1); w.byte(0);
      for (const it of ordered) w.u32(it.dir ? 0x10 : 0x20);
      prop(K.WinAttributes, w);
      h.byte(K.End);
    }
    h.byte(K.End);
    const header = h.out();

    let packTotal = 0;
    for (const p of packs) packTotal += p.length;
    const out = new Uint8Array(32 + packTotal + header.length);
    out.set(MAGIC, 0); out[6] = 0; out[7] = 4;
    let o = 32;
    for (const p of packs) { out.set(p, o); o += p.length; }
    out.set(header, o);
    const sh = new Writer();
    const putU64 = (v) => { sh.u32(v % 4294967296); sh.u32(Math.floor(v / 4294967296)); };
    putU64(packTotal);
    putU64(header.length);
    sh.u32(crc32(header));
    out.set(sh.out(), 12);
    const sc = crc32(out, 12, 32);
    for (let k = 0; k < 4; k++) out[8 + k] = (sc >>> (8 * k)) & 0xff;
    return out;
  }

  return {
    isSevenZip,
    list,
    extract,
    extractAll,
    create,
    crc32: (u8) => crc32(u8),
    lzmaDecode,
    lzma2Decode,
    lzmaEncode,
    bcjX86,
  };
});
