/*
 * Binary container encodings for the Convert tab: gzip / zlib / raw deflate
 * (RFC 1952 / 1950 / 1951), CBOR (RFC 8949) and MessagePack.
 *
 * Decoding is synchronous and pure JS (inflate reuses lib/kaitai/inflate.js);
 * compression prefers the browser's CompressionStream (async) and falls back
 * to stored deflate blocks. CBOR / MessagePack decode into a "JSON view"
 * (a JSON text that shows every item: tags, byte strings, simple values, big
 * integers kept exactly) and never throw: they return { ok, error }.
 * Encoders take a lossless JSON tree (Codec.parseJsonTree) so integers of any
 * size and number literals are encoded without going through a double.
 *
 * Works in the browser (window.BinEnc) and in Node (module.exports). No eval.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.BinEnc = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const MAX_OUTPUT = 64 * 1024 * 1024; // decompression cap (bomb guard)
  const MAX_DEPTH = 256; // CBOR / MessagePack nesting
  const MAX_ITEMS = 4 * 1024 * 1024; // CBOR / MessagePack items per document

  function inflater() {
    const g = typeof globalThis !== 'undefined' ? globalThis : {};
    if (g.KaitaiInflate) return g.KaitaiInflate;
    if (typeof require === 'function') return require('./kaitai/inflate.js');
    throw new Error('inflate.js is not loaded');
  }

  function hex(u8, from, to) {
    let s = '';
    for (let i = from || 0, n = to === undefined ? u8.length : to; i < n; i++) s += (u8[i] < 16 ? '0' : '') + u8[i].toString(16).toUpperCase();
    return s;
  }
  const hex32 = (n) => (n >>> 0).toString(16).toUpperCase().padStart(8, '0');
  const fmtN = (n) => n.toLocaleString('en-US');
  const mib = (n) => (n / 1048576) + ' MiB';

  // ---------- Checksums ----------
  let CRC_TABLE = null;
  function crc32(u8, crc) {
    if (!CRC_TABLE) {
      CRC_TABLE = new Uint32Array(256);
      for (let n = 0; n < 256; n++) {
        let c = n;
        for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
        CRC_TABLE[n] = c >>> 0;
      }
    }
    let c = (crc === undefined ? 0 : crc) ^ 0xffffffff;
    for (let i = 0; i < u8.length; i++) c = CRC_TABLE[(c ^ u8[i]) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  }

  function adler32(u8) {
    let a = 1, b = 0;
    for (let i = 0; i < u8.length;) {
      const end = Math.min(i + 5552, u8.length);
      for (; i < end; i++) { a += u8[i]; b += a; }
      a %= 65521; b %= 65521;
    }
    return ((b << 16) | a) >>> 0;
  }

  // ---------- Decompression ----------
  function capOf(opts) { return (opts && opts.maxOutput) || MAX_OUTPUT; }

  function runInflate(u8, start, cap, what) {
    try {
      return inflater().inflateRawEx(u8, { start, maxOutput: cap });
    } catch (e) {
      const m = String(e && e.message || e).replace(/^inflate: /, '');
      if (/^output exceeds/.test(m)) {
        throw new Error(what + ': decompressed output exceeds the ' + mib(cap) + ' limit (possible decompression bomb); nothing was loaded');
      }
      if (/unexpected end of data/.test(m)) throw new Error(what + ': compressed data is truncated (unexpected end of data)');
      throw new Error(what + ': invalid deflate data (' + m + ')');
    }
  }

  const GZIP_OS = ['FAT', 'Amiga', 'VMS', 'Unix', 'VM/CMS', 'Atari TOS', 'HPFS', 'Macintosh', 'Z-System', 'CP/M', 'TOPS-20', 'NTFS', 'QDOS', 'Acorn RISCOS'];

  function latin1(u8, from, to) {
    let s = '';
    for (let i = from; i < to; i++) s += String.fromCharCode(u8[i]);
    return s;
  }

  // RFC 1952. Concatenated members are decoded in order. Returns { bytes, info: [lines], members: [...] }.
  function gunzip(u8, opts) {
    const cap = capOf(opts);
    const parts = [];
    const info = [];
    const members = [];
    let total = 0;
    let pos = 0;
    const need = (n, what) => { if (pos + n > u8.length) throw new Error('gzip: truncated ' + what + ' at offset ' + pos); };
    while (pos < u8.length) {
      const start = pos;
      if (u8[pos] !== 0x1f || u8[pos + 1] !== 0x8b) {
        if (members.length) {
          let zeros = true;
          for (let i = pos; i < u8.length; i++) if (u8[i]) { zeros = false; break; }
          if (zeros) { info.push(fmtN(u8.length - pos) + ' zero padding bytes after the last member were ignored'); break; }
          throw new Error('gzip: ' + fmtN(u8.length - pos) + ' trailing bytes after member ' + members.length + ' at offset ' + pos + ' are not another gzip member');
        }
        throw new Error('gzip: missing 1F 8B signature at offset 0 (found ' + hex(u8, 0, Math.min(2, u8.length)) + ')');
      }
      need(10, 'header');
      if (u8[pos + 2] !== 8) throw new Error('gzip: unsupported compression method ' + u8[pos + 2] + ' (only 8 = deflate)');
      const flg = u8[pos + 3];
      if (flg & 0xe0) throw new Error('gzip: reserved flag bits set in FLG (' + hex(u8, pos + 3, pos + 4) + ')');
      const mtime = (u8[pos + 4] | (u8[pos + 5] << 8) | (u8[pos + 6] << 16) | (u8[pos + 7] << 24)) >>> 0;
      const xfl = u8[pos + 8];
      const os = u8[pos + 9];
      pos += 10;
      const m = { offset: start, mtime, os, xfl, text: !!(flg & 1) };
      if (flg & 4) {
        need(2, 'FEXTRA length');
        const xlen = u8[pos] | (u8[pos + 1] << 8);
        pos += 2;
        need(xlen, 'FEXTRA field');
        m.extraLength = xlen;
        pos += xlen;
      }
      const zstr = (what) => {
        const s = pos;
        while (pos < u8.length && u8[pos] !== 0) pos++;
        if (pos >= u8.length) throw new Error('gzip: unterminated ' + what);
        const v = latin1(u8, s, pos);
        pos++;
        return v;
      };
      if (flg & 8) m.name = zstr('FNAME');
      if (flg & 16) m.comment = zstr('FCOMMENT');
      if (flg & 2) {
        need(2, 'FHCRC');
        const stored = u8[pos] | (u8[pos + 1] << 8);
        const calc = crc32(u8.subarray(start, pos)) & 0xffff;
        if (stored !== calc) throw new Error('gzip: header CRC16 mismatch (stored ' + stored.toString(16).toUpperCase() + ', computed ' + calc.toString(16).toUpperCase() + ')');
        m.headerCrc = true;
        pos += 2;
      }
      const r = runInflate(u8, pos, cap - total, 'gzip');
      pos = r.end;
      need(8, 'trailer (CRC32 + ISIZE)');
      const storedCrc = (u8[pos] | (u8[pos + 1] << 8) | (u8[pos + 2] << 16) | (u8[pos + 3] << 24)) >>> 0;
      const isize = (u8[pos + 4] | (u8[pos + 5] << 8) | (u8[pos + 6] << 16) | (u8[pos + 7] << 24)) >>> 0;
      pos += 8;
      const calc = crc32(r.data);
      if (calc !== storedCrc) throw new Error('gzip: CRC32 mismatch in member ' + (members.length + 1) + ' (stored ' + hex32(storedCrc) + ', computed ' + hex32(calc) + '): the data is corrupt');
      if (isize !== (r.data.length >>> 0)) throw new Error('gzip: ISIZE mismatch (stored ' + isize + ', decompressed ' + r.data.length + ' bytes)');
      m.crc32 = hex32(calc);
      m.compressedSize = pos - start;
      m.size = r.data.length;
      members.push(m);
      parts.push(r.data);
      total += r.data.length;
      const bits = [];
      if (m.name !== undefined) bits.push('FNAME "' + m.name + '"');
      if (m.comment !== undefined) bits.push('FCOMMENT "' + m.comment + '"');
      bits.push('MTIME ' + (mtime ? new Date(mtime * 1000).toISOString().replace('.000Z', 'Z') : '0 (not set)'));
      bits.push('OS ' + (GZIP_OS[os] || (os === 255 ? 'unknown' : String(os))));
      if (xfl === 2) bits.push('XFL 2 (max compression)'); else if (xfl === 4) bits.push('XFL 4 (fastest)');
      if (m.extraLength !== undefined) bits.push('FEXTRA ' + m.extraLength + ' bytes');
      if (m.headerCrc) bits.push('header CRC16 OK');
      bits.push('CRC32 ' + m.crc32 + ' OK', 'ISIZE ' + fmtN(isize) + ' OK');
      info.push('gzip' + (members.length > 1 || pos < u8.length ? ' member ' + members.length : '') + ': ' + bits.join(', '));
    }
    if (!members.length) throw new Error('gzip: empty input');
    return { bytes: concat(parts, total), info, members };
  }

  // RFC 1950.
  function zlibInflate(u8, opts) {
    const cap = capOf(opts);
    if (u8.length < 2) throw new Error('zlib: header too short');
    const cmf = u8[0], flg = u8[1];
    if ((cmf & 0x0f) !== 8) throw new Error('zlib: unsupported compression method ' + (cmf & 0x0f) + ' (only 8 = deflate)');
    if ((cmf >> 4) > 7) throw new Error('zlib: invalid window size (CINFO ' + (cmf >> 4) + ')');
    if (((cmf << 8) | flg) % 31) throw new Error('zlib: header check (FCHECK) failed for ' + hex(u8, 0, 2));
    if (flg & 0x20) throw new Error('zlib: a preset dictionary (FDICT) is required, which is not supported');
    const r = runInflate(u8, 2, cap, 'zlib');
    if (r.end + 4 > u8.length) throw new Error('zlib: truncated Adler-32 trailer');
    const stored = ((u8[r.end] << 24) | (u8[r.end + 1] << 16) | (u8[r.end + 2] << 8) | u8[r.end + 3]) >>> 0;
    const calc = adler32(r.data);
    if (stored !== calc) throw new Error('zlib: Adler-32 mismatch (stored ' + hex32(stored) + ', computed ' + hex32(calc) + '): the data is corrupt');
    const levels = ['fastest', 'fast', 'default', 'maximum'];
    const info = ['zlib: window ' + (1 << ((cmf >> 4) + 8)) / 1024 + ' KiB, level hint ' + levels[flg >> 6] + ', Adler-32 ' + hex32(calc) + ' OK'];
    const extra = u8.length - (r.end + 4);
    if (extra) throw new Error('zlib: ' + fmtN(extra) + ' trailing bytes after the Adler-32 trailer at offset ' + (r.end + 4));
    return { bytes: r.data, info };
  }

  function inflateRaw(u8, opts) {
    const r = runInflate(u8, 0, capOf(opts), 'deflate');
    const info = ['raw deflate: ' + fmtN(r.end) + ' compressed bytes'];
    if (r.end < u8.length) info.push(fmtN(u8.length - r.end) + ' bytes after the end of the deflate stream were ignored');
    return { bytes: r.data, info };
  }

  function decompress(u8, format, opts) {
    if (format === 'gzip') return gunzip(u8, opts);
    if (format === 'zlib') return zlibInflate(u8, opts);
    if (format === 'deflate') return inflateRaw(u8, opts);
    throw new Error('Unknown compression format: ' + format);
  }

  function concat(parts, total) {
    if (parts.length === 1) return parts[0];
    const out = new Uint8Array(total);
    let o = 0;
    for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  }

  // ---------- Compression ----------
  // Stored (uncompressed) deflate blocks: valid everywhere, used when CompressionStream is missing.
  function deflateStored(u8) {
    const blocks = Math.max(1, Math.ceil(u8.length / 65535));
    const out = new Uint8Array(u8.length + blocks * 5);
    let o = 0;
    for (let b = 0; b < blocks; b++) {
      const from = b * 65535;
      const len = Math.min(65535, u8.length - from);
      out[o++] = b === blocks - 1 ? 1 : 0;
      out[o++] = len & 0xff; out[o++] = len >> 8;
      out[o++] = ~len & 0xff; out[o++] = (~len >> 8) & 0xff;
      out.set(u8.subarray(from, from + len), o);
      o += len;
    }
    return out;
  }

  function wrap(format, u8, deflated) {
    if (format === 'deflate') return deflated;
    if (format === 'zlib') {
      const out = new Uint8Array(deflated.length + 6);
      out[0] = 0x78; out[1] = 0x01;
      out.set(deflated, 2);
      const a = adler32(u8);
      out.set([a >>> 24, (a >>> 16) & 0xff, (a >>> 8) & 0xff, a & 0xff], deflated.length + 2);
      return out;
    }
    if (format === 'gzip') {
      const out = new Uint8Array(deflated.length + 18);
      out.set([0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255]);
      out.set(deflated, 10);
      const c = crc32(u8);
      const n = u8.length >>> 0;
      out.set([c & 0xff, (c >>> 8) & 0xff, (c >>> 16) & 0xff, c >>> 24, n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, n >>> 24], deflated.length + 10);
      return out;
    }
    throw new Error('Unknown compression format: ' + format);
  }

  function compressSync(u8, format) {
    return { bytes: wrap(format, u8, deflateStored(u8)), method: 'stored deflate blocks (no compression; CompressionStream is not available)' };
  }

  const CS_NAMES = { gzip: 'gzip', zlib: 'deflate', deflate: 'deflate-raw' };
  // -> Promise<{ bytes, method }>
  async function compress(u8, format, opts) {
    if (!CS_NAMES[format]) throw new Error('Unknown compression format: ' + format);
    const CS = (opts && 'CompressionStream' in opts) ? opts.CompressionStream : (typeof CompressionStream === 'function' ? CompressionStream : null);
    if (CS && typeof Blob === 'function' && typeof Response === 'function') {
      try {
        const stream = new Blob([u8]).stream().pipeThrough(new CS(CS_NAMES[format]));
        const buf = new Uint8Array(await new Response(stream).arrayBuffer());
        return { bytes: buf, method: 'CompressionStream("' + CS_NAMES[format] + '")' };
      } catch (e) { /* e.g. deflate-raw unsupported: fall back */ }
    }
    return compressSync(u8, format);
  }

  // ---------- JSON view ----------
  // View nodes: string, boolean, null, Array, Int { s } (exact integer text),
  // Float { v }, Bytes { u8 } (shown as "h'..'"), Obj { entries: [[key, node]] }.
  function Int(s) { this.s = s; }
  function Float(v) { this.v = v; }
  function Bytes(u8) { this.u8 = u8; }
  function Obj(entries) { this.entries = entries; }

  function floatText(v) {
    if (Number.isNaN(v)) return '"NaN"';
    if (v === Infinity) return '"Infinity"';
    if (v === -Infinity) return '"-Infinity"';
    if (Object.is(v, -0)) return '-0.0';
    const s = String(v);
    return /[.e]/.test(s) ? s : s + '.0';
  }

  // Map keys that are not strings use their compact JSON view as the key text.
  function keyText(node) {
    return typeof node === 'string' ? node : viewToJson(node, '');
  }

  function viewToJson(node, indent) {
    const unit = indent === undefined ? '  ' : indent;
    const out = [];
    const pads = [''];
    const nl = (lvl) => {
      if (!unit) return;
      while (pads.length <= lvl) pads.push(pads[pads.length - 1] + unit);
      out.push('\n' + pads[lvl]);
    };
    const sep = unit ? ': ' : ':';
    (function emit(n, lvl) {
      if (n === null) out.push('null');
      else if (typeof n === 'string') out.push(JSON.stringify(n));
      else if (typeof n === 'boolean') out.push(String(n));
      else if (n instanceof Int) out.push(n.s);
      else if (n instanceof Float) out.push(floatText(n.v));
      else if (n instanceof Bytes) out.push('"h\'' + hex(n.u8) + '\'"');
      else if (Array.isArray(n)) {
        if (!n.length) { out.push('[]'); return; }
        out.push('[');
        for (let i = 0; i < n.length; i++) { if (i) out.push(','); nl(lvl + 1); emit(n[i], lvl + 1); }
        nl(lvl); out.push(']');
      } else if (n instanceof Obj) {
        if (!n.entries.length) { out.push('{}'); return; }
        out.push('{');
        for (let i = 0; i < n.entries.length; i++) {
          if (i) out.push(',');
          nl(lvl + 1);
          out.push(JSON.stringify(n.entries[i][0]), sep);
          emit(n.entries[i][1], lvl + 1);
        }
        nl(lvl); out.push('}');
      } else out.push('null');
    })(node, 0);
    return out.join('');
  }

  const utf8 = typeof TextDecoder === 'function' ? new TextDecoder('utf-8', { fatal: true }) : null;
  function decodeUtf8(u8, at, what) {
    try { return utf8.decode(u8); } catch (e) { throw new Error('invalid UTF-8 in ' + what + ' at offset ' + at); }
  }

  function bigFromBytes(u8) {
    let v = 0n;
    for (let i = 0; i < u8.length; i++) v = (v << 8n) | BigInt(u8[i]);
    return v;
  }

  function halfToNumber(h) {
    const e = (h >> 10) & 0x1f, m = h & 0x3ff;
    let v;
    if (e === 0) v = m * Math.pow(2, -24);
    else if (e === 31) v = m ? NaN : Infinity;
    else v = (m + 1024) * Math.pow(2, e - 25);
    return h & 0x8000 ? -v : v;
  }

  // Half-precision bits that represent d exactly, or null.
  function numberToHalf(d) {
    if (Number.isNaN(d)) return 0x7e00;
    const sign = d < 0 || Object.is(d, -0) ? 0x8000 : 0;
    const a = Math.abs(d);
    if (a === 0) return sign;
    if (a === Infinity) return sign | 0x7c00;
    if (a > 65504) return null;
    if (a < Math.pow(2, -14)) {
      const m = a * Math.pow(2, 24);
      return Number.isInteger(m) ? sign | m : null;
    }
    let e = Math.floor(Math.log2(a));
    if (Math.pow(2, e) > a) e--;
    if (Math.pow(2, e + 1) <= a) e++;
    const m = (a / Math.pow(2, e) - 1) * 1024;
    return Number.isInteger(m) ? sign | ((e + 15) << 10) | m : null;
  }

  function wrapDecode(kind, u8, fn) {
    if (!(u8 instanceof Uint8Array)) u8 = new Uint8Array(u8 || 0);
    try {
      const r = fn(u8);
      return { ok: true, value: r.value, text: viewToJson(r.value), end: r.end, items: r.items };
    } catch (e) {
      const msg = e && e.message ? e.message : String(e);
      return { ok: false, error: kind + ': ' + (e instanceof RangeError && !/offset/.test(msg) ? 'nesting too deep' : msg) };
    }
  }

  // ---------- CBOR (RFC 8949) ----------
  function cborDecode(input, opts) {
    const maxDepth = (opts && opts.maxDepth) || MAX_DEPTH;
    const allowTrailing = !!(opts && opts.allowTrailing);
    return wrapDecode('CBOR', input, (u8) => {
      const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
      let pos = 0;
      let items = 0;
      const BREAK = {};
      if (!u8.length) throw new Error('empty input');
      function need(n, at) { if (pos + n > u8.length) throw new Error('unexpected end of data in item at offset ' + at); }
      // Argument as a Number (exact up to 2^53) plus a BigInt for 8-byte values.
      function arg(ai, at) {
        if (ai < 24) return { n: ai };
        if (ai === 24) { need(1, at); return { n: u8[pos++] }; }
        if (ai === 25) { need(2, at); const v = dv.getUint16(pos); pos += 2; return { n: v }; }
        if (ai === 26) { need(4, at); const v = dv.getUint32(pos); pos += 4; return { n: v }; }
        if (ai === 27) { need(8, at); const big = dv.getBigUint64(pos); pos += 8; return { n: Number(big), big }; }
        throw new Error('reserved additional information ' + ai + ' at offset ' + at);
      }
      function length(ai, at, what) {
        const a = arg(ai, at);
        if (a.n > u8.length - pos) throw new Error(what + ' at offset ' + at + ' declares ' + (a.big !== undefined ? a.big : a.n) + ' but only ' + (u8.length - pos) + ' bytes remain');
        return a.n;
      }
      function item(depth) {
        if (depth > maxDepth) throw new Error('nesting deeper than ' + maxDepth + ' levels at offset ' + pos);
        if (++items > MAX_ITEMS) throw new Error('more than ' + MAX_ITEMS + ' items');
        const at = pos;
        need(1, at);
        const ib = u8[pos++];
        const mt = ib >> 5, ai = ib & 31;
        if (ai === 31) {
          if (mt === 7) return BREAK;
          if (mt === 0 || mt === 1 || mt === 6) throw new Error('indefinite length is not allowed for major type ' + mt + ' at offset ' + at);
          if (mt === 2 || mt === 3) {
            const chunks = [];
            let total = 0;
            for (;;) {
              need(1, at);
              if (u8[pos] === 0xff) { pos++; break; }
              const cAt = pos;
              const c = u8[pos++];
              if (c >> 5 !== mt || (c & 31) === 31) throw new Error('chunk of an indefinite-length ' + (mt === 2 ? 'byte' : 'text') + ' string at offset ' + cAt + ' has the wrong type');
              const len = length(c & 31, cAt, 'string chunk');
              const chunk = u8.subarray(pos, pos + len);
              if (mt === 3) decodeUtf8(chunk, cAt, 'text string chunk');
              chunks.push(chunk);
              total += len;
              pos += len;
            }
            const all = concat(chunks.length ? chunks : [new Uint8Array(0)], total);
            return mt === 2 ? new Bytes(all) : decodeUtf8(all, at, 'text string');
          }
          if (mt === 4) {
            const arr = [];
            for (;;) {
              const v = item(depth + 1);
              if (v === BREAK) return arr;
              arr.push(v);
            }
          }
          const entries = [];
          for (;;) {
            const kAt = pos;
            const k = item(depth + 1);
            if (k === BREAK) return new Obj(entries);
            const v = item(depth + 1);
            if (v === BREAK) throw new Error('map at offset ' + at + ' has a key without a value (break at offset ' + (pos - 1) + ', key at ' + kAt + ')');
            entries.push([keyText(k), v]);
          }
        }
        switch (mt) {
          case 0: { const a = arg(ai, at); return new Int(a.big !== undefined ? a.big.toString() : String(a.n)); }
          case 1: { const a = arg(ai, at); return new Int(a.big !== undefined ? (-1n - a.big).toString() : String(-1 - a.n)); }
          case 2: { const len = length(ai, at, 'byte string'); const b = u8.slice(pos, pos + len); pos += len; return new Bytes(b); }
          case 3: { const len = length(ai, at, 'text string'); const s = decodeUtf8(u8.subarray(pos, pos + len), at, 'text string'); pos += len; return s; }
          case 4: {
            const n = length(ai, at, 'array');
            const arr = new Array(n);
            for (let i = 0; i < n; i++) {
              const v = item(depth + 1);
              if (v === BREAK) throw new Error('unexpected break (FF) at offset ' + (pos - 1));
              arr[i] = v;
            }
            return arr;
          }
          case 5: {
            const n = length(ai, at, 'map');
            const entries = [];
            for (let i = 0; i < n; i++) {
              const k = item(depth + 1);
              const v = k === BREAK ? k : item(depth + 1);
              if (v === BREAK) throw new Error('unexpected break (FF) at offset ' + (pos - 1));
              entries.push([keyText(k), v]);
            }
            return new Obj(entries);
          }
          case 6: {
            const a = arg(ai, at);
            const tag = a.big !== undefined ? a.big.toString() : String(a.n);
            const v = item(depth + 1);
            if (v === BREAK) throw new Error('unexpected break (FF) at offset ' + (pos - 1));
            if ((tag === '2' || tag === '3') && v instanceof Bytes) {
              const big = bigFromBytes(v.u8);
              return new Int((tag === '2' ? big : -1n - big).toString());
            }
            return new Obj([['tag', new Int(tag)], ['value', v]]);
          }
          default: {
            if (ai < 20) return new Obj([['simple', new Int(String(ai))]]);
            if (ai === 20) return false;
            if (ai === 21) return true;
            if (ai === 22) return null;
            if (ai === 23) return new Obj([['simple', 'undefined']]);
            if (ai === 24) {
              need(1, at);
              const v = u8[pos++];
              if (v < 32) throw new Error('simple value ' + v + ' must use the one-byte form (offset ' + at + ')');
              return new Obj([['simple', new Int(String(v))]]);
            }
            if (ai === 25) { need(2, at); const h = dv.getUint16(pos); pos += 2; return new Float(halfToNumber(h)); }
            if (ai === 26) { need(4, at); const f = dv.getFloat32(pos); pos += 4; return new Float(f); }
            if (ai === 27) { need(8, at); const f = dv.getFloat64(pos); pos += 8; return new Float(f); }
            throw new Error('reserved additional information ' + ai + ' at offset ' + at);
          }
        }
      }
      const value = item(0);
      if (value === BREAK) throw new Error('unexpected break (FF) at offset 0');
      if (pos !== u8.length && !allowTrailing) throw new Error(fmtN(u8.length - pos) + ' trailing bytes after the first item (ends at offset ' + pos + ')');
      return { value, end: pos, items };
    });
  }

  // ---------- Encoding helpers ----------
  function Writer() { this.buf = new Uint8Array(256); this.len = 0; }
  Writer.prototype.ensure = function (n) {
    if (this.len + n <= this.buf.length) return;
    let size = this.buf.length * 2;
    while (size < this.len + n) size *= 2;
    const b = new Uint8Array(size);
    b.set(this.buf.subarray(0, this.len));
    this.buf = b;
  };
  Writer.prototype.byte = function (b) { this.ensure(1); this.buf[this.len++] = b; };
  Writer.prototype.bytes = function (u8) { this.ensure(u8.length); this.buf.set(u8, this.len); this.len += u8.length; };
  Writer.prototype.uint = function (v, n) { // v: BigInt, n bytes big-endian
    this.ensure(n);
    for (let i = n - 1; i >= 0; i--) { this.buf[this.len + i] = Number(v & 0xffn); v >>= 8n; }
    this.len += n;
  };
  Writer.prototype.f32 = function (d) { this.ensure(4); new DataView(this.buf.buffer).setFloat32(this.len, d); this.len += 4; };
  Writer.prototype.f64 = function (d) { this.ensure(8); new DataView(this.buf.buffer).setFloat64(this.len, d); this.len += 8; };
  Writer.prototype.done = function () { return this.buf.slice(0, this.len); };

  const enc = typeof TextEncoder === 'function' ? new TextEncoder() : null;
  const U64 = (1n << 64n);

  function pathSeg(p, k) { return typeof k === 'number' ? p + '[' + k + ']' : p + (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(k) ? '.' + k : '[' + JSON.stringify(k) + ']'); }

  // tree: { t: 'num', s } | { t: 'str', v } | { t: 'lit', v } | { t: 'arr', items } | { t: 'obj', entries: [[k, node]] }
  function walkNumber(node, path, warnings) {
    if (/^-?[0-9]+$/.test(node.s)) return { int: BigInt(node.s) };
    const d = Number(node.s);
    if (!isFinite(d)) warnings.push(path + ': ' + node.s + ' is outside the double range; encoded as ' + d);
    return { float: d };
  }

  function cborEncode(tree) {
    const w = new Writer();
    const warnings = [];
    function head(mt, v) { // v: BigInt
      if (v < 24n) w.byte((mt << 5) | Number(v));
      else if (v < 0x100n) { w.byte((mt << 5) | 24); w.uint(v, 1); }
      else if (v < 0x10000n) { w.byte((mt << 5) | 25); w.uint(v, 2); }
      else if (v < 0x100000000n) { w.byte((mt << 5) | 26); w.uint(v, 4); }
      else { w.byte((mt << 5) | 27); w.uint(v, 8); }
    }
    function bignum(tag, v) {
      const bytes = [];
      while (v > 0n) { bytes.unshift(Number(v & 0xffn)); v >>= 8n; }
      head(6, BigInt(tag));
      head(2, BigInt(bytes.length));
      w.bytes(Uint8Array.from(bytes));
    }
    function float(d) {
      const h = numberToHalf(d);
      if (h !== null) { w.byte(0xf9); w.uint(BigInt(h), 2); }
      else if (Math.fround(d) === d) { w.byte(0xfa); w.f32(d); }
      else { w.byte(0xfb); w.f64(d); }
    }
    function str(s) { const b = enc.encode(s); head(3, BigInt(b.length)); w.bytes(b); }
    (function emit(n, path) {
      switch (n.t) {
        case 'num': {
          const r = walkNumber(n, path, warnings);
          if (r.float !== undefined) return float(r.float);
          if (r.int >= 0n) { if (r.int < U64) head(0, r.int); else bignum(2, r.int); }
          else { const m = -1n - r.int; if (m < U64) head(1, m); else bignum(3, m); }
          return;
        }
        case 'str': return str(n.v);
        case 'lit': return w.byte(n.v === true ? 0xf5 : n.v === false ? 0xf4 : 0xf6);
        case 'arr': head(4, BigInt(n.items.length)); n.items.forEach((x, i) => emit(x, pathSeg(path, i))); return;
        case 'obj': head(5, BigInt(n.entries.length)); for (const [k, v] of n.entries) { str(k); emit(v, pathSeg(path, k)); } return;
        default: throw new Error('unknown JSON node');
      }
    })(tree, '$');
    return { bytes: w.done(), warnings };
  }

  // ---------- MessagePack ----------
  function msgpackDecode(input, opts) {
    const maxDepth = (opts && opts.maxDepth) || MAX_DEPTH;
    const allowTrailing = !!(opts && opts.allowTrailing);
    return wrapDecode('MessagePack', input, (u8) => {
      const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
      let pos = 0;
      let items = 0;
      if (!u8.length) throw new Error('empty input');
      function need(n, at) { if (pos + n > u8.length) throw new Error('unexpected end of data in item at offset ' + at); }
      function len(n, at, what) {
        need(n, at);
        const v = n === 1 ? u8[pos] : n === 2 ? dv.getUint16(pos) : dv.getUint32(pos);
        pos += n;
        if (what !== 'items' && v > u8.length - pos) throw new Error(what + ' at offset ' + at + ' declares ' + v + ' bytes but only ' + (u8.length - pos) + ' remain');
        if (what === 'items' && v > u8.length - pos) throw new Error('container at offset ' + at + ' declares ' + v + ' entries but only ' + (u8.length - pos) + ' bytes remain');
        return v;
      }
      function str(n, at) { const s = decodeUtf8(u8.subarray(pos, pos + n), at, 'str'); pos += n; return s; }
      function bin(n) { const b = u8.slice(pos, pos + n); pos += n; return new Bytes(b); }
      function arr(n, depth) { const a = new Array(n); for (let i = 0; i < n; i++) a[i] = item(depth + 1); return a; }
      function map(n, depth) {
        const e = [];
        for (let i = 0; i < n; i++) { const k = item(depth + 1); e.push([keyText(k), item(depth + 1)]); }
        return new Obj(e);
      }
      function ext(type, n, at) {
        const data = u8.slice(pos, pos + n);
        pos += n;
        if (type === -1) {
          const t = timestamp(data);
          if (t) return t;
        }
        return new Obj([['ext', new Int(String(type))], ['data', hex(data)]]);
      }
      function timestamp(d) {
        const v = new DataView(d.buffer, d.byteOffset, d.byteLength);
        let sec, nsec;
        if (d.length === 4) { sec = BigInt(v.getUint32(0)); nsec = 0; }
        else if (d.length === 8) { const x = v.getBigUint64(0); nsec = Number(x >> 34n); sec = x & 0x3ffffffffn; }
        else if (d.length === 12) { nsec = v.getUint32(0); sec = v.getBigInt64(4); }
        else return null;
        if (nsec > 999999999) return null;
        const entries = [['ext', new Int('-1')]];
        const ms = Number(sec) * 1000;
        if (Math.abs(ms) <= 8.64e15) {
          let iso = new Date(ms).toISOString().replace(/\.000Z$/, '');
          if (nsec) iso += '.' + String(nsec).padStart(9, '0').replace(/0+$/, '');
          entries.push(['timestamp', iso + 'Z']);
        }
        entries.push(['seconds', new Int(sec.toString())], ['nanoseconds', new Int(String(nsec))]);
        return new Obj(entries);
      }
      function item(depth) {
        if (depth > maxDepth) throw new Error('nesting deeper than ' + maxDepth + ' levels at offset ' + pos);
        if (++items > MAX_ITEMS) throw new Error('more than ' + MAX_ITEMS + ' items');
        const at = pos;
        need(1, at);
        const b = u8[pos++];
        if (b <= 0x7f) return new Int(String(b));
        if (b >= 0xe0) return new Int(String(b - 256));
        if (b <= 0x8f) { const n = b & 15; if (n > u8.length - pos) throw new Error('map at offset ' + at + ' declares ' + n + ' entries but only ' + (u8.length - pos) + ' bytes remain'); return map(n, depth); }
        if (b <= 0x9f) { const n = b & 15; if (n > u8.length - pos) throw new Error('array at offset ' + at + ' declares ' + n + ' entries but only ' + (u8.length - pos) + ' bytes remain'); return arr(n, depth); }
        if (b <= 0xbf) { const n = b & 31; need(n, at); return str(n, at); }
        switch (b) {
          case 0xc0: return null;
          case 0xc2: return false;
          case 0xc3: return true;
          case 0xc4: return bin(len(1, at, 'bin 8'));
          case 0xc5: return bin(len(2, at, 'bin 16'));
          case 0xc6: return bin(len(4, at, 'bin 32'));
          case 0xc7: { const n = len(1, at, 'ext 8'); need(1 + n, at); const t = dv.getInt8(pos++); return ext(t, n, at); }
          case 0xc8: { const n = len(2, at, 'ext 16'); need(1 + n, at); const t = dv.getInt8(pos++); return ext(t, n, at); }
          case 0xc9: { const n = len(4, at, 'ext 32'); need(1 + n, at); const t = dv.getInt8(pos++); return ext(t, n, at); }
          case 0xca: { need(4, at); const f = dv.getFloat32(pos); pos += 4; return new Float(f); }
          case 0xcb: { need(8, at); const f = dv.getFloat64(pos); pos += 8; return new Float(f); }
          case 0xcc: need(1, at); return new Int(String(u8[pos++]));
          case 0xcd: { need(2, at); const v = dv.getUint16(pos); pos += 2; return new Int(String(v)); }
          case 0xce: { need(4, at); const v = dv.getUint32(pos); pos += 4; return new Int(String(v)); }
          case 0xcf: { need(8, at); const v = dv.getBigUint64(pos); pos += 8; return new Int(v.toString()); }
          case 0xd0: need(1, at); return new Int(String(dv.getInt8(pos++)));
          case 0xd1: { need(2, at); const v = dv.getInt16(pos); pos += 2; return new Int(String(v)); }
          case 0xd2: { need(4, at); const v = dv.getInt32(pos); pos += 4; return new Int(String(v)); }
          case 0xd3: { need(8, at); const v = dv.getBigInt64(pos); pos += 8; return new Int(v.toString()); }
          case 0xd4: case 0xd5: case 0xd6: case 0xd7: case 0xd8: {
            const n = 1 << (b - 0xd4);
            need(1 + n, at);
            const t = dv.getInt8(pos++);
            return ext(t, n, at);
          }
          case 0xd9: { const n = len(1, at, 'str 8'); return str(n, at); }
          case 0xda: { const n = len(2, at, 'str 16'); return str(n, at); }
          case 0xdb: { const n = len(4, at, 'str 32'); return str(n, at); }
          case 0xdc: return arr(len(2, at, 'items'), depth);
          case 0xdd: return arr(len(4, at, 'items'), depth);
          case 0xde: return map(len(2, at, 'items'), depth);
          case 0xdf: return map(len(4, at, 'items'), depth);
          default: throw new Error('byte C1 at offset ' + at + ' is never used in MessagePack');
        }
      }
      const value = item(0);
      if (pos !== u8.length && !allowTrailing) throw new Error(fmtN(u8.length - pos) + ' trailing bytes after the first object (ends at offset ' + pos + ')');
      return { value, end: pos, items };
    });
  }

  function msgpackEncode(tree) {
    const w = new Writer();
    const warnings = [];
    function str(s) {
      const b = enc.encode(s);
      const n = b.length;
      if (n < 32) w.byte(0xa0 | n);
      else if (n < 0x100) { w.byte(0xd9); w.uint(BigInt(n), 1); }
      else if (n < 0x10000) { w.byte(0xda); w.uint(BigInt(n), 2); }
      else { w.byte(0xdb); w.uint(BigInt(n), 4); }
      w.bytes(b);
    }
    function count(n, fix, c16, c32) {
      if (n < 16) w.byte(fix | n);
      else if (n < 0x10000) { w.byte(c16); w.uint(BigInt(n), 2); }
      else { w.byte(c32); w.uint(BigInt(n), 4); }
    }
    function int(v, path) {
      if (v >= 0n) {
        if (v < 128n) w.byte(Number(v));
        else if (v < 0x100n) { w.byte(0xcc); w.uint(v, 1); }
        else if (v < 0x10000n) { w.byte(0xcd); w.uint(v, 2); }
        else if (v < 0x100000000n) { w.byte(0xce); w.uint(v, 4); }
        else if (v < U64) { w.byte(0xcf); w.uint(v, 8); }
        else throw new Error('MessagePack: ' + path + ': integer ' + v + ' does not fit in 64 bits');
      } else {
        if (v >= -32n) w.byte(Number(v) & 0xff);
        else if (v >= -128n) { w.byte(0xd0); w.uint(v & 0xffn, 1); }
        else if (v >= -32768n) { w.byte(0xd1); w.uint(v & 0xffffn, 2); }
        else if (v >= -2147483648n) { w.byte(0xd2); w.uint(v & 0xffffffffn, 4); }
        else if (v >= -(1n << 63n)) { w.byte(0xd3); w.uint(v & (U64 - 1n), 8); }
        else throw new Error('MessagePack: ' + path + ': integer ' + v + ' does not fit in 64 bits');
      }
    }
    (function emit(n, path) {
      switch (n.t) {
        case 'num': {
          const r = walkNumber(n, path, warnings);
          if (r.float === undefined) return int(r.int, path);
          if (Math.fround(r.float) === r.float || Number.isNaN(r.float)) { w.byte(0xca); w.f32(r.float); } else { w.byte(0xcb); w.f64(r.float); }
          return;
        }
        case 'str': return str(n.v);
        case 'lit': return w.byte(n.v === true ? 0xc3 : n.v === false ? 0xc2 : 0xc0);
        case 'arr': count(n.items.length, 0x90, 0xdc, 0xdd); n.items.forEach((x, i) => emit(x, pathSeg(path, i))); return;
        case 'obj': count(n.entries.length, 0x80, 0xde, 0xdf); for (const [k, v] of n.entries) { str(k); emit(v, pathSeg(path, k)); } return;
        default: throw new Error('unknown JSON node');
      }
    })(tree, '$');
    return { bytes: w.done(), warnings };
  }

  return {
    MAX_OUTPUT,
    crc32, adler32,
    gunzip, zlibInflate, inflateRaw, decompress,
    compress, compressSync, deflateStored,
    cborDecode, cborEncode, msgpackDecode, msgpackEncode,
    viewToJson, numberToHalf, halfToNumber,
  };
});
