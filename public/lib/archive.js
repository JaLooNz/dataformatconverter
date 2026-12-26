/*
 * Archives: ZIP, TAR, gzip, TAR.GZ and 7z (7z through lib/sevenzip.js, window.SevenZip).
 *
 *   Archive.detect(u8)                  -> 'zip' | '7z' | 'tar' | 'gzip' | 'tar.gz' | null
 *   Archive.sniff(u8)                   -> the same from the magic bytes only (gzip is never
 *                                          decompressed, so tar.gz is reported as 'gzip')
 *   Archive.open(u8, opts)              -> { format, entries: [...], comment, warnings, totalSize, totalCompressed, ... }
 *   Archive.extract(archive | u8, index, opts) -> Uint8Array
 *   Archive.create(format, files, opts) -> Promise<Uint8Array>
 *                                          format 'zip' | 'tar' | 'tar.gz' | 'gzip' | '7z'
 *                                          files [{ name, data, mtime, dir, mode }]
 *
 * Entries: { index, name, dir, size, compressedSize, mtime (Date | null), mode (unix mode | null),
 *            method, crc32 (number | null), encrypted, type ('file' | 'dir' | 'symlink' |
 *            'hardlink' | 'chardev' | 'blockdev' | 'fifo' | 'other'), linkName, error (string | null) }
 *
 * ZIP: EOCD search (comment up to 64 KiB), ZIP64 (EOCD64 locator / record, extra 0x0001),
 * stored and deflate (lib/kaitai/inflate.js), data descriptors (sizes come from the central
 * directory), DOS time and extended timestamp (0x5455), Info-ZIP Unicode path (0x7075),
 * UTF-8 flag (bit 11) else CP437 (UTF-8 is assumed for Unix / macOS hosts when the bytes are
 * valid UTF-8), unix mode from the external attributes, CRC32 check on extract. Encrypted
 * entries (bit 0, AES 0x9901) and other methods (deflate64, bzip2, LZMA, zstd, ...) are listed
 * with an error. Writing: stored or deflate (CompressionStream('deflate-raw') when available,
 * stored otherwise or when deflate is not smaller), UTF-8 flag for non-ASCII names, ZIP64
 * records when there are more than 65,534 entries or offsets / sizes reach 4 GiB.
 *
 * TAR: ustar, GNU (long names 'L' / 'K', base-256 numbers), pax ('x' / 'g': path, linkpath,
 * size, mtime) and v7 headers, header checksum check, stops at the end-of-archive zero blocks.
 * Writing: ustar, with a pax header for long or non-ASCII names and sizes of 8 GiB and more.
 *
 * Caps (opts): maxOutput (default 256 MiB) bounds every decompression and created archive,
 * maxEntries (default 100,000) the entries listed, depth / maxDepth (default 8) nested opens.
 * Malformed input throws an Error with a clear message; every loop is bounded by the input size.
 * Works in the browser (window.Archive) and in Node (module.exports). No eval, no network.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.Archive = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const G = typeof self !== 'undefined' ? self : (typeof globalThis !== 'undefined' ? globalThis : {});
  const MAX_OUTPUT = 256 * 1024 * 1024;
  const MAX_ENTRIES = 100000;
  const MAX_DEPTH = 8;
  const MiB = 1048576;

  // ---------- optional dependencies ----------
  function inflater() {
    if (G.KaitaiInflate) return G.KaitaiInflate;
    if (typeof require === 'function') return require('./kaitai/inflate.js');
    throw new Error('inflate.js is not loaded');
  }
  function binenc() {
    if (G.BinEnc) return G.BinEnc;
    if (typeof require === 'function') return require('./binenc.js');
    throw new Error('binenc.js is not loaded');
  }
  function sevenZip() {
    if (typeof G.SevenZip !== 'undefined' && G.SevenZip) return G.SevenZip;
    if (typeof require === 'function') {
      try { return require('./sevenzip.js'); } catch (e) { /* not installed */ }
    }
    return null;
  }
  function sevenZipCreateMethods() {
    const S = sevenZip();
    if (!S || typeof S.create !== 'function') return [];
    if (Array.isArray(S.createMethods)) return S.createMethods.slice();
    return typeof S.lzmaEncode === 'function' ? ['lzma', 'copy'] : ['copy'];
  }

  // ---------- helpers ----------
  const fmtN = (n) => Number(n).toLocaleString('en-US');
  const mib = (n) => (n >= MiB ? (n / MiB).toFixed(n % MiB ? 1 : 0) + ' MiB' : fmtN(n) + ' bytes');
  const hex32 = (n) => (n >>> 0).toString(16).toUpperCase().padStart(8, '0');
  function capsOf(opts) {
    const o = opts || {};
    return {
      maxOutput: o.maxOutput > 0 ? o.maxOutput : MAX_OUTPUT,
      maxEntries: o.maxEntries > 0 ? o.maxEntries : MAX_ENTRIES,
      maxDepth: o.maxDepth >= 0 ? o.maxDepth : MAX_DEPTH,
      depth: o.depth > 0 ? o.depth : 0,
    };
  }
  function toU8(x) {
    if (x instanceof Uint8Array) return x;
    if (x instanceof ArrayBuffer) return new Uint8Array(x);
    if (ArrayBuffer.isView(x)) return new Uint8Array(x.buffer, x.byteOffset, x.byteLength);
    if (typeof x === 'string') return utf8Encode(x);
    if (x == null) return new Uint8Array(0);
    throw new Error('file data must be a Uint8Array, ArrayBuffer or string');
  }

  const CRC_TABLE = (() => {
    const t = new Int32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      t[n] = c;
    }
    return t;
  })();
  function crc32(u8, crc) {
    let c = crc === undefined ? -1 : ~crc;
    for (let i = 0; i < u8.length; i++) c = CRC_TABLE[(c ^ u8[i]) & 0xff] ^ (c >>> 8);
    return ~c >>> 0;
  }

  const u16 = (b, p) => b[p] | (b[p + 1] << 8);
  const u32 = (b, p) => (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0;
  function u64(b, p, what) {
    const lo = u32(b, p);
    const hi = u32(b, p + 4);
    if (hi > 0x1fffff) throw new Error('zip: ' + what + ' is too large (' + hex32(hi) + hex32(lo) + ')');
    return hi * 4294967296 + lo;
  }

  function utf8Encode(s) {
    if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(s);
    const out = [];
    for (const ch of String(s)) {
      const c = ch.codePointAt(0);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
      else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
      else out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    }
    return new Uint8Array(out);
  }
  // Returns the string, or null when `fatal` and the bytes are not valid UTF-8.
  function utf8Decode(u8, fatal) {
    try { return new TextDecoder('utf-8', { fatal: !!fatal }).decode(u8); } catch (e) { return null; }
  }
  function latin1(u8) {
    let s = '';
    for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
    return s;
  }
  function isAscii(u8) {
    for (let i = 0; i < u8.length; i++) if (u8[i] > 0x7e || u8[i] < 0x20) return false;
    return true;
  }
  const CP437_HIGH = 'ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u00a0';
  function cp437(u8) {
    let s = '';
    for (let i = 0; i < u8.length; i++) s += u8[i] < 0x80 ? String.fromCharCode(u8[i]) : CP437_HIGH[u8[i] - 0x80];
    return s;
  }
  function concat(parts) {
    let n = 0;
    for (const p of parts) n += p.length;
    const out = new Uint8Array(n);
    let o = 0;
    for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  }

  // Warnings for names that could escape an extraction folder.
  function nameWarnings(name, label) {
    const w = [];
    if (/^[/\\]/.test(name) || /^[A-Za-z]:/.test(name)) w.push(label + ' has an absolute path');
    if (name.split(/[/\\]/).includes('..')) w.push(label + ' contains ".." (path traversal)');
    if (name.indexOf('\\') !== -1) w.push(label + ' contains backslashes');
    if (/[\x00-\x1f\x7f]/.test(name)) w.push(label + ' contains control characters');
    return w;
  }
  const label = (i, name) => 'Entry ' + (i + 1) + ' "' + name.replace(/[\x00-\x1f\x7f]/g, '?').slice(0, 200) + '"';

  function modeType(mode) {
    switch (mode & 0o170000) {
      case 0o040000: return 'dir';
      case 0o120000: return 'symlink';
      case 0o020000: return 'chardev';
      case 0o060000: return 'blockdev';
      case 0o010000: return 'fifo';
      case 0o100000: case 0: return 'file';
      default: return 'other';
    }
  }

  // ---------- detection ----------
  const startsWith = (u8, bytes, at) => {
    const o = at || 0;
    if (u8.length < o + bytes.length) return false;
    for (let i = 0; i < bytes.length; i++) if (u8[o + i] !== bytes[i]) return false;
    return true;
  };
  const SEVENZIP_MAGIC = [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c];
  function isZip(u8) {
    return startsWith(u8, [0x50, 0x4b, 0x03, 0x04]) || startsWith(u8, [0x50, 0x4b, 0x05, 0x06]) || startsWith(u8, [0x50, 0x4b, 0x07, 0x08]);
  }
  function is7z(u8) {
    const S = sevenZip();
    if (S && typeof S.isSevenZip === 'function') { try { return !!S.isSevenZip(u8); } catch (e) { return false; } }
    return startsWith(u8, SEVENZIP_MAGIC);
  }
  const isGzip = (u8) => startsWith(u8, [0x1f, 0x8b, 0x08]);

  function tarChecksumOk(b, p) {
    const stored = parseOctal(b, p + 148, 8);
    if (stored === null) return false;
    let unsigned = 0;
    let signed = 0;
    for (let i = 0; i < 512; i++) {
      const v = i >= 148 && i < 156 ? 32 : b[p + i];
      unsigned += v;
      signed += v > 127 ? v - 256 : v;
    }
    return stored === unsigned || stored === signed;
  }
  function isTar(u8) {
    if (u8.length < 512) return false;
    let zero = true;
    for (let i = 0; i < 512; i++) if (u8[i]) { zero = false; break; }
    if (zero) return false;
    return tarChecksumOk(u8, 0);
  }

  function sniff(u8) {
    u8 = toU8(u8);
    if (isZip(u8)) return 'zip';
    if (is7z(u8)) return '7z';
    if (isGzip(u8)) return 'gzip';
    if (isTar(u8)) return 'tar';
    return null;
  }
  function detect(u8, opts) {
    u8 = toU8(u8);
    const f = sniff(u8);
    if (f !== 'gzip') return f;
    try {
      const inner = binenc().gunzip(u8, { maxOutput: capsOf(opts).maxOutput }).bytes;
      return isTar(inner) ? 'tar.gz' : 'gzip';
    } catch (e) { return 'gzip'; }
  }

  // ---------- ZIP read ----------
  const ZIP_METHODS = {
    0: 'stored', 1: 'shrunk', 2: 'reduced (1)', 3: 'reduced (2)', 4: 'reduced (3)', 5: 'reduced (4)', 6: 'imploded',
    8: 'deflate', 9: 'deflate64', 10: 'PKWARE DCL imploded', 12: 'bzip2', 14: 'LZMA', 18: 'IBM TERSE', 19: 'IBM LZ77',
    20: 'zstd (old id)', 93: 'zstd', 94: 'MP3', 95: 'xz', 96: 'JPEG', 97: 'WavPack', 98: 'PPMd', 99: 'AES',
  };
  const methodName = (m) => ZIP_METHODS[m] || 'method ' + m;

  function dosDate(time, date) {
    if (!date) return null;
    const d = new Date(((date >> 9) & 0x7f) + 1980, ((date >> 5) & 0xf) - 1, date & 0x1f, (time >> 11) & 0x1f, (time >> 5) & 0x3f, (time & 0x1f) * 2);
    return isNaN(d.getTime()) ? null : d;
  }
  function toDos(d) {
    let t = d instanceof Date && !isNaN(d.getTime()) ? d : new Date();
    if (t.getFullYear() < 1980) t = new Date(1980, 0, 1);
    if (t.getFullYear() > 2107) t = new Date(2107, 11, 31, 23, 59, 58);
    return {
      time: (t.getHours() << 11) | (t.getMinutes() << 5) | (t.getSeconds() >> 1),
      date: ((t.getFullYear() - 1980) << 9) | ((t.getMonth() + 1) << 5) | t.getDate(),
    };
  }

  function findEocd(u8) {
    const SIG = 0x06054b50;
    const min = Math.max(0, u8.length - 22 - 65535);
    let fallback = -1;
    for (let p = u8.length - 22; p >= min; p--) {
      if (u8[p] !== 0x50 || u32(u8, p) !== SIG) continue;
      const clen = u16(u8, p + 20);
      if (p + 22 + clen === u8.length) return p;
      if (fallback < 0 && p + 22 + clen <= u8.length) fallback = p;
    }
    return fallback;
  }

  function parseExtra(b, start, end, cb) {
    let p = start;
    let n = 0;
    while (p + 4 <= end && n++ < 4096) {
      const id = u16(b, p);
      const size = u16(b, p + 2);
      const ds = p + 4;
      if (ds + size > end) break;
      cb(id, ds, size);
      p = ds + size;
    }
  }

  function openZip(u8, caps) {
    const warnings = [];
    if (u8.length < 22) throw new Error('zip: the file is too short to be a ZIP archive (' + u8.length + ' bytes)');
    const eocd = findEocd(u8);
    if (eocd < 0) throw new Error('zip: end of central directory record not found (the archive is truncated or not a ZIP file)');
    if (eocd + 22 + u16(u8, eocd + 20) !== u8.length) warnings.push(fmtN(u8.length - eocd - 22 - u16(u8, eocd + 20)) + ' bytes after the end of the archive were ignored');
    let disk = u16(u8, eocd + 4);
    let cdDisk = u16(u8, eocd + 6);
    let count = u16(u8, eocd + 10);
    let cdSize = u32(u8, eocd + 12);
    let cdOffset = u32(u8, eocd + 16);
    const commentBytes = u8.subarray(eocd + 22, Math.min(u8.length, eocd + 22 + u16(u8, eocd + 20)));
    let zip64 = false;
    let eocdStart = eocd;
    // ZIP64 end of central directory locator, just before the EOCD
    if (eocd >= 20 && u32(u8, eocd - 20) === 0x07064b50) {
      const recOff = u64(u8, eocd - 20 + 8, 'ZIP64 record offset');
      let rec = recOff;
      // with data in front of the archive, the stored offset is too small
      if (!(rec + 56 <= u8.length && u32(u8, rec) === 0x06064b50)) {
        const guess = eocd - 20 - 56;
        if (guess >= 0 && u32(u8, guess) === 0x06064b50) rec = guess;
        else throw new Error('zip: ZIP64 end of central directory record not found at offset ' + recOff);
      }
      zip64 = true;
      disk = u32(u8, rec + 16);
      cdDisk = u32(u8, rec + 20);
      count = u64(u8, rec + 32, 'ZIP64 entry count');
      cdSize = u64(u8, rec + 40, 'ZIP64 central directory size');
      cdOffset = u64(u8, rec + 48, 'ZIP64 central directory offset');
      eocdStart = rec;
    } else if (count === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
      warnings.push('the end of central directory record has ZIP64 markers but no ZIP64 locator');
    }
    if (disk !== 0 || cdDisk !== 0) throw new Error('zip: multi-volume (split / spanned) archives are not supported');
    if (count > caps.maxEntries) throw new Error('zip: ' + fmtN(count) + ' entries is more than the limit of ' + fmtN(caps.maxEntries));
    // data in front of the archive (e.g. a self-extractor stub) shifts every offset
    let delta = 0;
    if (cdOffset + cdSize !== eocdStart) {
      const d = eocdStart - (cdOffset + cdSize);
      if (d > 0 && cdOffset + d + 4 <= u8.length && (count === 0 || u32(u8, cdOffset + d) === 0x02014b50)) {
        delta = d;
        warnings.push(fmtN(d) + ' bytes of other data come before the archive (offsets were adjusted)');
      }
    }
    if (cdOffset + delta + cdSize > u8.length) throw new Error('zip: the central directory (offset ' + cdOffset + ', ' + cdSize + ' bytes) lies outside the file (truncated archive?)');

    const entries = [];
    const seen = new Map();
    let p = cdOffset + delta;
    const cdEnd = cdOffset + delta + cdSize;
    for (let i = 0; i < count; i++) {
      if (p + 46 > u8.length || u32(u8, p) !== 0x02014b50) {
        throw new Error('zip: central directory entry ' + (i + 1) + ' of ' + fmtN(count) + ' is missing or damaged at offset ' + p);
      }
      const verMade = u16(u8, p + 4);
      const flags = u16(u8, p + 8);
      const method = u16(u8, p + 10);
      const time = u16(u8, p + 12);
      const date = u16(u8, p + 14);
      const crc = u32(u8, p + 16);
      let csize = u32(u8, p + 20);
      let usize = u32(u8, p + 24);
      const nlen = u16(u8, p + 28);
      const xlen = u16(u8, p + 30);
      const clen = u16(u8, p + 32);
      const extAttr = u32(u8, p + 38);
      let lho = u32(u8, p + 42);
      const nameStart = p + 46;
      const xStart = nameStart + nlen;
      const next = xStart + xlen + clen;
      if (next > u8.length) throw new Error('zip: central directory entry ' + (i + 1) + ' runs past the end of the file');
      const rawName = u8.subarray(nameStart, xStart);
      const host = verMade >> 8;
      let name;
      let unicodePath = null;
      let mtime = null;
      let aes = null;
      parseExtra(u8, xStart, xStart + xlen, (id, ds, size) => {
        if (id === 0x0001) {
          let q = ds;
          const end = ds + size;
          if (usize === 0xffffffff && q + 8 <= end) { usize = u64(u8, q, 'ZIP64 size'); q += 8; }
          if (csize === 0xffffffff && q + 8 <= end) { csize = u64(u8, q, 'ZIP64 compressed size'); q += 8; }
          if (lho === 0xffffffff && q + 8 <= end) { lho = u64(u8, q, 'ZIP64 header offset'); q += 8; }
          zip64 = true;
        } else if (id === 0x5455 && size >= 5 && (u8[ds] & 1)) {
          mtime = new Date(u32(u8, ds + 1) * 1000);
        } else if (id === 0x7075 && size >= 6 && u8[ds] === 1) {
          if (u32(u8, ds + 1) === crc32(rawName)) unicodePath = utf8Decode(u8.subarray(ds + 5, ds + size), false);
        } else if (id === 0x9901 && size >= 7) {
          aes = { strength: u8[ds + 4], method: u16(u8, ds + 5) };
        }
      });
      if (flags & 0x800) name = utf8Decode(rawName, false);
      else if (unicodePath !== null) name = unicodePath;
      else if (isAscii(rawName)) name = latin1(rawName);
      else if ((host === 3 || host === 19) && utf8Decode(rawName, true) !== null) name = utf8Decode(rawName, true);
      else name = cp437(rawName);
      const comment = clen ? ((flags & 0x800) ? utf8Decode(u8.subarray(xStart + xlen, next), false) : cp437(u8.subarray(xStart + xlen, next))) : '';
      let mode = null;
      const fullMode = host === 3 || host === 19 ? extAttr >>> 16 : 0;
      if (fullMode) mode = fullMode & 0o7777;
      let type = fullMode && modeType(fullMode) === 'symlink' ? 'symlink' : 'file'; // other unix types still carry data in ZIP
      const dir = /\/$/.test(name) || (extAttr & 0x10) !== 0 || (fullMode !== 0 && modeType(fullMode) === 'dir');
      if (dir) type = 'dir';
      const encrypted = (flags & 1) !== 0 || method === 99;
      const realMethod = aes ? aes.method : method;
      let error = null;
      if (encrypted) error = 'encrypted (password-protected' + (aes || method === 99 ? ', AES' : '') + ') entries are not supported';
      else if (!dir && realMethod !== 0 && realMethod !== 8) error = 'compression method ' + realMethod + ' (' + methodName(realMethod) + ') is not supported';
      if (!mtime) mtime = dosDate(time, date);
      const e = {
        index: i, name, dir, size: usize, compressedSize: csize, mtime, mode, method: methodName(realMethod) + (aes ? ' (AES-' + [0, 128, 192, 256][aes.strength] + ')' : ''),
        crc32: crc, encrypted, type, linkName: null, error, comment,
        _zip: { lho: lho + delta, flags, method: realMethod, rawName },
      };
      if (type === 'symlink' && !error && csize <= 4096) {
        try { e.linkName = utf8Decode(zipData({ _src: { u8 } }, e, caps), false); } catch (err) { /* reported on extract */ }
      }
      for (const w of nameWarnings(name, label(i, name))) warnings.push(w);
      if (seen.has(name)) warnings.push(label(i, name) + ' has the same name as entry ' + (seen.get(name) + 1));
      else seen.set(name, i);
      entries.push(e);
      p = next;
      if (p > cdEnd) throw new Error('zip: central directory entry ' + (i + 1) + ' runs past the end of the central directory');
    }
    let comment = '';
    if (commentBytes.length) comment = utf8Decode(commentBytes, true) !== null ? utf8Decode(commentBytes, true) : cp437(commentBytes);
    return { format: 'zip', entries, comment, warnings, zip64, _src: { u8 } };
  }

  function zipData(arc, e, caps) {
    const u8 = arc._src.u8;
    const z = e._zip;
    if (e.dir) return new Uint8Array(0);
    if (e.error) throw new Error(e.name + ': ' + e.error);
    const p = z.lho;
    if (p + 30 > u8.length || u32(u8, p) !== 0x04034b50) throw new Error(e.name + ': local file header not found at offset ' + p);
    const start = p + 30 + u16(u8, p + 26) + u16(u8, p + 28);
    if (start + e.compressedSize > u8.length) throw new Error(e.name + ': the compressed data runs past the end of the file (truncated archive)');
    if (e.size > caps.maxOutput) throw new Error(e.name + ': ' + mib(e.size) + ' is larger than the ' + mib(caps.maxOutput) + ' limit');
    let out;
    if (z.method === 0) {
      if (e.compressedSize !== e.size) throw new Error(e.name + ': stored entry has a compressed size (' + e.compressedSize + ') different from its size (' + e.size + ')');
      out = u8.slice(start, start + e.size);
    } else {
      try {
        out = inflater().inflateRawEx(u8.subarray(start, start + e.compressedSize), { start: 0, maxOutput: Math.max(1, e.size) }).data;
      } catch (err) {
        const m = String(err && err.message || err).replace(/^inflate: /, '');
        if (/^output exceeds/.test(m)) throw new Error(e.name + ': the data decompresses to more than its declared size of ' + fmtN(e.size) + ' bytes (corrupt entry or decompression bomb)');
        throw new Error(e.name + ': invalid deflate data (' + m + ')');
      }
      if (out.length !== e.size) throw new Error(e.name + ': decompressed to ' + fmtN(out.length) + ' bytes, the archive says ' + fmtN(e.size));
    }
    const c = crc32(out);
    if (c !== e.crc32) throw new Error(e.name + ': CRC32 mismatch (stored ' + hex32(e.crc32) + ', computed ' + hex32(c) + '): the data is corrupt');
    return out;
  }

  // ---------- ZIP write ----------
  async function deflateRaw(u8, opts) {
    const CS = opts && 'CompressionStream' in opts ? opts.CompressionStream : (typeof CompressionStream === 'function' ? CompressionStream : null);
    if (!CS || typeof Blob !== 'function' || typeof Response !== 'function') return null;
    try {
      const stream = new Blob([u8]).stream().pipeThrough(new CS('deflate-raw'));
      return new Uint8Array(await new Response(stream).arrayBuffer());
    } catch (e) { return null; }
  }
  // Uncompressed deflate blocks (a valid deflate stream).
  function deflateStoredBlocks(u8) {
    const n = Math.max(1, Math.ceil(u8.length / 65535));
    const out = new Uint8Array(u8.length + n * 5);
    let o = 0;
    for (let i = 0; i < n; i++) {
      const s = i * 65535;
      const len = Math.min(65535, u8.length - s);
      out[o++] = i === n - 1 ? 1 : 0;
      out[o++] = len & 0xff; out[o++] = len >> 8;
      out[o++] = ~len & 0xff; out[o++] = (~len >> 8) & 0xff;
      out.set(u8.subarray(s, s + len), o);
      o += len;
    }
    return out;
  }

  function cleanName(name, dir, i) {
    let n = String(name == null ? '' : name).replace(/\\/g, '/').replace(/^(?:[A-Za-z]:)?\/+/, '').replace(/\/{2,}/g, '/');
    n = n.split('/').filter((s) => s !== '.' && s !== '..').join('/');
    if (dir) n = n.replace(/\/*$/, '/');
    if (!n || n === '/') n = dir ? 'folder' + (i + 1) + '/' : 'file' + (i + 1);
    return n;
  }
  function normFiles(files, caps) {
    if (!Array.isArray(files)) throw new Error('files must be an array');
    if (files.length > caps.maxEntries) throw new Error(fmtN(files.length) + ' files is more than the limit of ' + fmtN(caps.maxEntries));
    let total = 0;
    return files.map((f, i) => {
      const dir = !!(f && f.dir);
      const data = dir ? new Uint8Array(0) : toU8(f && f.data);
      total += data.length;
      if (total > caps.maxOutput) throw new Error('the files add up to more than the ' + mib(caps.maxOutput) + ' limit');
      const mtime = f && f.mtime instanceof Date && !isNaN(f.mtime.getTime()) ? f.mtime : (f && typeof f.mtime === 'number' ? new Date(f.mtime) : new Date());
      const mode = f && typeof f.mode === 'number' ? f.mode & 0o7777 : (dir ? 0o755 : 0o644);
      return { name: cleanName(f && f.name, dir, i), dir, data, mtime, mode };
    });
  }

  class Writer {
    constructor() { this.parts = []; this.length = 0; }
    push(u8) { this.parts.push(u8); this.length += u8.length; }
    bytes() { return concat(this.parts); }
  }
  function le(n, size) {
    const b = new Uint8Array(size);
    let v = n;
    for (let i = 0; i < size; i++) {
      b[i] = v % 256;
      v = Math.floor(v / 256);
    }
    return b;
  }
  function bytesOf(...fields) { return concat(fields.map((f) => (f instanceof Uint8Array ? f : le(f[0], f[1])))); }

  async function createZip(files, opts, caps) {
    const list = normFiles(files, caps);
    const deflate = !opts || opts.method !== 'stored';
    const w = new Writer();
    const central = [];
    for (const f of list) {
      const nameBytes = utf8Encode(f.name);
      if (nameBytes.length > 65535) throw new Error('zip: the name of ' + f.name.slice(0, 40) + '... is too long');
      const crc = crc32(f.data);
      let method = 0;
      let body = f.data;
      if (deflate && !f.dir && f.data.length) {
        const d = await deflateRaw(f.data, opts);
        if (d && d.length < f.data.length) { method = 8; body = d; }
      }
      const offset = w.length;
      const big = f.data.length >= 0xffffffff || body.length >= 0xffffffff;
      const bigOff = offset >= 0xffffffff;
      const { time, date } = toDos(f.mtime);
      const flags = isAscii(nameBytes) ? 0 : 0x800;
      const unix = Math.max(0, Math.min(0xffffffff, Math.floor(f.mtime.getTime() / 1000)));
      const ext = bytesOf([0x5455, 2], [5, 2], [1, 1], [unix, 4]);
      const z64local = big ? bytesOf([1, 2], [16, 2], [f.data.length, 8], [body.length, 8]) : new Uint8Array(0);
      const need = big || bigOff ? 45 : 20;
      w.push(bytesOf([0x04034b50, 4], [need, 2], [flags, 2], [method, 2], [time, 2], [date, 2], [crc, 4],
        [big ? 0xffffffff : body.length, 4], [big ? 0xffffffff : f.data.length, 4], [nameBytes.length, 2], [ext.length + z64local.length, 2]));
      w.push(nameBytes); w.push(ext); w.push(z64local);
      w.push(body);
      if (w.length > caps.maxOutput + 1024 * 1024) throw new Error('zip: the archive would be larger than the ' + mib(caps.maxOutput) + ' limit');
      const z64 = [];
      if (big) z64.push([f.data.length, 8], [body.length, 8]);
      if (bigOff) z64.push([offset, 8]);
      const z64cd = z64.length ? bytesOf([1, 2], [z64.length * 8, 2], ...z64) : new Uint8Array(0);
      const extAttr = ((f.dir ? 0o040000 : 0o100000) | f.mode) * 65536 + (f.dir ? 0x10 : 0);
      central.push(bytesOf([0x02014b50, 4], [(3 << 8) | need, 2], [need, 2], [flags, 2], [method, 2], [time, 2], [date, 2], [crc, 4],
        [big ? 0xffffffff : body.length, 4], [big ? 0xffffffff : f.data.length, 4], [nameBytes.length, 2], [ext.length + z64cd.length, 2],
        [0, 2], [0, 2], [0, 2], [extAttr, 4], [bigOff ? 0xffffffff : offset, 4]), nameBytes, ext, z64cd);
    }
    const cdOffset = w.length;
    for (const c of central) w.push(c);
    const cdSize = w.length - cdOffset;
    const comment = utf8Encode(String((opts && opts.comment) || '')).subarray(0, 65535);
    const n = list.length;
    const needs64 = n > 0xfffe || cdOffset >= 0xffffffff || cdSize >= 0xffffffff;
    if (needs64) {
      const rec = w.length;
      w.push(bytesOf([0x06064b50, 4], [44, 8], [(3 << 8) | 45, 2], [45, 2], [0, 4], [0, 4], [n, 8], [n, 8], [cdSize, 8], [cdOffset, 8]));
      w.push(bytesOf([0x07064b50, 4], [0, 4], [rec, 8], [1, 4]));
    }
    w.push(bytesOf([0x06054b50, 4], [0, 2], [0, 2], [needs64 ? 0xffff : n, 2], [needs64 ? 0xffff : n, 2],
      [needs64 ? 0xffffffff : cdSize, 4], [needs64 ? 0xffffffff : cdOffset, 4], [comment.length, 2]));
    w.push(comment);
    return w.bytes();
  }

  // ---------- TAR read ----------
  function cstr(b, p, n) {
    let e = p;
    while (e < p + n && b[e] !== 0) e++;
    return b.subarray(p, e);
  }
  function str(u8) { const s = utf8Decode(u8, true); return s === null ? latin1(u8) : s; }
  function parseOctal(b, p, n) {
    let i = p;
    const end = p + n;
    while (i < end && (b[i] === 32 || b[i] === 0)) i++;
    let v = 0;
    let digits = 0;
    while (i < end && b[i] >= 0x30 && b[i] <= 0x37) { v = v * 8 + (b[i] - 0x30); i++; digits++; }
    while (i < end && (b[i] === 32 || b[i] === 0)) i++;
    if (i !== end) return null;
    return digits ? v : 0;
  }
  // octal, or GNU base-256 (high bit of the first byte set)
  function tarNum(b, p, n, what, offset) {
    if (b[p] & 0x80) {
      if (b[p] === 0xff) throw new Error('tar: negative ' + what + ' in the header at offset ' + offset);
      let v = b[p] & 0x7f;
      for (let i = 1; i < n; i++) {
        v = v * 256 + b[p + i];
        if (v > Number.MAX_SAFE_INTEGER) throw new Error('tar: ' + what + ' is too large in the header at offset ' + offset);
      }
      return v;
    }
    const v = parseOctal(b, p, n);
    if (v === null) throw new Error('tar: invalid ' + what + ' field in the header at offset ' + offset);
    return v;
  }
  function parsePax(data, offset) {
    const out = {};
    let p = 0;
    let guard = 0;
    while (p < data.length && guard++ < 100000) {
      let q = p;
      let len = 0;
      while (q < data.length && data[q] >= 0x30 && data[q] <= 0x39 && q - p < 20) { len = len * 10 + data[q] - 0x30; q++; }
      if (q === p || data[q] !== 0x20 || len <= q - p + 1 || p + len > data.length) {
        if (data.subarray(p).every((x) => x === 0)) break;
        throw new Error('tar: malformed pax header record at offset ' + (offset + p));
      }
      const rec = data.subarray(q + 1, p + len - (data[p + len - 1] === 0x0a ? 1 : 0));
      const eq = rec.indexOf(0x3d);
      if (eq > 0) out[utf8Decode(rec.subarray(0, eq), false)] = utf8Decode(rec.subarray(eq + 1), false);
      p += len;
    }
    return out;
  }
  const TAR_TYPES = { '0': 'file', '\0': 'file', '7': 'file', '1': 'hardlink', '2': 'symlink', '3': 'chardev', '4': 'blockdev', '5': 'dir', '6': 'fifo' };
  const TAR_OTHER = { S: 'GNU sparse file', V: 'volume label', D: 'GNU dump directory', M: 'GNU multi-volume continuation', N: 'GNU old long name' };

  function openTar(u8, caps, format) {
    const entries = [];
    const warnings = [];
    let pos = 0;
    let longName = null;
    let longLink = null;
    let pax = null;
    let globalPax = {};
    let ended = false;
    let guard = 0;
    while (pos + 512 <= u8.length) {
      if (++guard > caps.maxEntries * 4 + 16) throw new Error('tar: more than ' + fmtN(caps.maxEntries) + ' entries');
      let zero = true;
      for (let i = pos; i < pos + 512; i++) if (u8[i]) { zero = false; break; }
      if (zero) {
        let zero2 = pos + 1024 <= u8.length;
        if (zero2) for (let i = pos + 512; i < pos + 1024; i++) if (u8[i]) { zero2 = false; break; }
        if (zero2 || pos + 1024 > u8.length) { ended = true; break; }
        pos += 512; // a single zero block: keep reading (seen in concatenated archives)
        continue;
      }
      if (!tarChecksumOk(u8, pos)) {
        if (pos === 0) throw new Error('tar: header checksum mismatch at offset 0 (not a tar archive or the archive is corrupt)');
        throw new Error('tar: header checksum mismatch at offset ' + pos + ' (the archive is corrupt; ' + fmtN(entries.length) + ' entries were read before it)');
      }
      const h = pos;
      const magic = latin1(u8.subarray(h + 257, h + 263));
      const ustar = magic === 'ustar\0';
      const gnu = magic === 'ustar ';
      const tf = String.fromCharCode(u8[h + 156]);
      let size = tarNum(u8, h + 124, 12, 'size', h);
      const dataStart = h + 512;
      const blocks = Math.ceil(size / 512);
      if (tf === 'x' || tf === 'g' || tf === 'L' || tf === 'K') {
        if (size > 16 * MiB) throw new Error('tar: ' + (tf === 'L' || tf === 'K' ? 'GNU long name' : 'pax header') + ' at offset ' + h + ' is too large (' + fmtN(size) + ' bytes)');
        if (dataStart + size > u8.length) throw new Error('tar: the archive is truncated (header data at offset ' + h + ')');
        const data = u8.subarray(dataStart, dataStart + size);
        if (tf === 'x') pax = Object.assign(pax || {}, parsePax(data, dataStart));
        else if (tf === 'g') globalPax = Object.assign(globalPax, parsePax(data, dataStart));
        else if (tf === 'L') longName = str(cstr(data, 0, data.length));
        else longLink = str(cstr(data, 0, data.length));
        pos = dataStart + blocks * 512;
        continue;
      }
      const px = Object.assign({}, globalPax, pax || {});
      let name = str(cstr(u8, h, 100));
      if (ustar) {
        const prefix = str(cstr(u8, h + 345, 155));
        if (prefix) name = prefix + '/' + name;
      }
      if (longName !== null) name = longName;
      if (px.path !== undefined) name = px.path;
      let linkName = str(cstr(u8, h + 157, 100));
      if (longLink !== null) linkName = longLink;
      if (px.linkpath !== undefined) linkName = px.linkpath;
      if (px.size !== undefined) {
        if (!/^\d+$/.test(px.size) || Number(px.size) > Number.MAX_SAFE_INTEGER) throw new Error('tar: invalid pax size "' + px.size.slice(0, 30) + '" at offset ' + h);
        size = Number(px.size);
      }
      let mtime = tarNum(u8, h + 136, 12, 'mtime', h);
      let mtimeDate = new Date(mtime * 1000);
      if (px.mtime !== undefined && /^-?\d+(\.\d+)?$/.test(px.mtime)) mtimeDate = new Date(Math.round(parseFloat(px.mtime) * 1000));
      const mode = tarNum(u8, h + 100, 8, 'mode', h) & 0o7777;
      let type = TAR_TYPES[tf] || 'other';
      if (type === 'file' && /\/$/.test(name) && !(ustar || gnu)) type = 'dir';
      const dir = type === 'dir';
      const hasData = type === 'file' || type === 'other';
      let error = null;
      if (type === 'other') error = (TAR_OTHER[tf] || 'entry type "' + tf.replace(/[^\x20-\x7e]/g, '?') + '"') + ' is not supported';
      const dataSize = hasData ? size : (tf === '1' || tf === '2' || tf === '5' || tf === '3' || tf === '4' || tf === '6' ? 0 : size);
      const end = dataStart + Math.ceil(dataSize / 512) * 512;
      const truncated = dataStart + dataSize > u8.length;
      if (truncated) {
        error = 'the archive is truncated: the data of this entry runs past the end';
        warnings.push(label(entries.length, name) + ' is truncated');
      }
      const e = {
        index: entries.length, name: dir ? name.replace(/\/*$/, '/') : name, dir, size: dir ? 0 : dataSize,
        compressedSize: format === 'tar.gz' ? null : (dir ? 0 : dataSize),
        mtime: isNaN(mtimeDate.getTime()) ? null : mtimeDate, mode, method: format === 'tar.gz' ? 'deflate (whole archive)' : 'stored',
        crc32: null, encrypted: false, type, linkName: type === 'symlink' || type === 'hardlink' ? linkName : null, error,
        _tar: { start: dataStart, size: dataSize },
      };
      for (const w of nameWarnings(name, label(e.index, name))) warnings.push(w);
      if (linkName && (type === 'symlink' || type === 'hardlink')) {
        if (/^\//.test(linkName) || linkName.split('/').includes('..')) warnings.push(label(e.index, name) + ' links outside its folder (' + linkName.slice(0, 200) + ')');
      }
      entries.push(e);
      if (entries.length > caps.maxEntries) throw new Error('tar: more than ' + fmtN(caps.maxEntries) + ' entries');
      longName = null; longLink = null; pax = null;
      if (truncated) break;
      pos = end;
    }
    if (!ended && pos < u8.length && !entries.some((e) => e.error && /truncated/.test(e.error))) {
      if (u8.length - pos < 512) warnings.push(fmtN(u8.length - pos) + ' trailing bytes after the last entry were ignored');
      else warnings.push('the end-of-archive marker (two zero blocks) is missing');
    } else if (!ended && !entries.length) {
      throw new Error('tar: no entries found');
    } else if (!ended && pos >= u8.length && !entries.some((e) => e.error)) {
      warnings.push('the end-of-archive marker (two zero blocks) is missing');
    }
    return { format: format || 'tar', entries, comment: '', warnings, _src: { u8 } };
  }

  function tarData(arc, e, caps, depth) {
    if (e.type === 'hardlink') {
      if ((depth || 0) > 32) throw new Error(e.name + ': hard link chain is too long');
      const target = arc.entries.slice(0, e.index).reverse().find((x) => x.name === e.linkName && !x.dir);
      if (!target) throw new Error(e.name + ': hard link to "' + e.linkName + '", which is not in the archive before it');
      return tarData(arc, target, caps, (depth || 0) + 1);
    }
    if (e.type === 'symlink') return utf8Encode(e.linkName || '');
    if (e.dir || e.type === 'chardev' || e.type === 'blockdev' || e.type === 'fifo') return new Uint8Array(0);
    if (e.error) throw new Error(e.name + ': ' + e.error);
    if (e.size > caps.maxOutput) throw new Error(e.name + ': ' + mib(e.size) + ' is larger than the ' + mib(caps.maxOutput) + ' limit');
    return arc._src.u8.slice(e._tar.start, e._tar.start + e._tar.size);
  }

  // ---------- TAR write ----------
  function octal(n, len) { return n.toString(8).padStart(len - 1, '0').slice(-(len - 1)); }
  function tarHeader(fields) {
    const b = new Uint8Array(512);
    const put = (p, s, n) => { const bytes = typeof s === 'string' ? utf8Encode(s) : s; b.set(bytes.subarray(0, n), p); };
    put(0, fields.name, 100);
    put(100, octal(fields.mode, 8), 7);
    put(108, octal(0, 8), 7);
    put(116, octal(0, 8), 7);
    if (fields.size > 0o77777777777) {
      b[124] = 0x80;
      let v = fields.size;
      for (let i = 135; i > 124; i--) { b[i] = v % 256; v = Math.floor(v / 256); }
    } else put(124, octal(fields.size, 12), 11);
    put(136, octal(Math.max(0, Math.min(0o77777777777, fields.mtime)), 12), 11);
    b.fill(32, 148, 156);
    b[156] = fields.type.charCodeAt(0);
    put(257, 'ustar\x0000', 8);
    let sum = 0;
    for (let i = 0; i < 512; i++) sum += b[i];
    put(148, octal(sum, 7), 6);
    b[154] = 0; b[155] = 32;
    return b;
  }
  function paxRecord(key, value) {
    const body = utf8Encode(' ' + key + '=' + value + '\n');
    let len = body.length + 1;
    while (String(len).length + body.length !== len) len = String(len).length + body.length;
    return concat([utf8Encode(String(len)), body]);
  }
  function pad512(n) { return new Uint8Array((512 - (n % 512)) % 512); }
  function createTar(files, caps) {
    const list = normFiles(files, caps);
    const w = new Writer();
    for (const f of list) {
      const nb = utf8Encode(f.name);
      const mtime = Math.floor(f.mtime.getTime() / 1000);
      const size = f.dir ? 0 : f.data.length;
      const recs = [];
      if (nb.length > 100 || !isAscii(nb)) recs.push(paxRecord('path', f.name));
      if (size > 0o77777777777) recs.push(paxRecord('size', String(size)));
      const shortName = isAscii(nb) && nb.length <= 100 ? f.name : f.name.replace(/[^\x20-\x7e]/g, '_').slice(-99);
      if (recs.length) {
        const data = concat(recs);
        w.push(tarHeader({ name: 'PaxHeaders/' + shortName.replace(/\/$/, '').split('/').pop().slice(0, 80), mode: 0o644, size: data.length, mtime, type: 'x' }));
        w.push(data); w.push(pad512(data.length));
      }
      w.push(tarHeader({ name: shortName, mode: f.mode, size, mtime, type: f.dir ? '5' : '0' }));
      if (size) { w.push(f.data); w.push(pad512(size)); }
    }
    w.push(new Uint8Array(1024));
    return w.bytes();
  }

  // ---------- gzip ----------
  function openGzip(u8, caps, opts) {
    const r = binenc().gunzip(u8, { maxOutput: caps.maxOutput });
    const m = r.members[0] || {};
    const inner = r.bytes;
    if (isTar(inner)) {
      const t = openTar(inner, caps, 'tar.gz');
      t.compressedSize = u8.length;
      t.innerName = m.name || null;
      t.comment = m.comment || '';
      t.gzipInfo = r.info;
      return t;
    }
    let name = m.name;
    if (!name) {
      const outer = String((opts && opts.name) || '').split(/[/\\]/).pop();
      name = /\.t?gz$/i.test(outer) ? outer.replace(/\.gz$/i, '').replace(/\.tgz$/i, '.tar') : (outer ? outer + '.out' : 'data');
    }
    const warnings = nameWarnings(name, 'The stored name "' + name.slice(0, 200) + '"');
    if (r.members.length > 1) warnings.push(fmtN(r.members.length) + ' gzip members were joined into one file');
    const crcs = r.members.length === 1 ? parseInt(m.crc32, 16) : crc32(inner);
    return {
      format: 'gzip',
      entries: [{
        index: 0, name, dir: false, size: inner.length, compressedSize: u8.length, mtime: m.mtime ? new Date(m.mtime * 1000) : null,
        mode: null, method: 'deflate', crc32: crcs, encrypted: false, type: 'file', linkName: null, error: null,
      }],
      comment: m.comment || '', warnings, gzipInfo: r.info, _src: { u8: inner },
    };
  }
  async function gzipBytes(data, opts, name, mtime) {
    let d = await deflateRaw(data, opts);
    if (!d) d = deflateStoredBlocks(data);
    let flg = 0;
    let fname = new Uint8Array(0);
    if (name && /^[\x20-\x7e\xa0-\xff]+$/.test(name)) {
      flg |= 8;
      fname = new Uint8Array(name.length + 1);
      for (let i = 0; i < name.length; i++) fname[i] = name.charCodeAt(i);
    }
    const t = mtime instanceof Date && !isNaN(mtime.getTime()) ? Math.max(0, Math.min(0xffffffff, Math.floor(mtime.getTime() / 1000))) : 0;
    return concat([bytesOf([0x1f, 1], [0x8b, 1], [8, 1], [flg, 1], [t, 4], [0, 1], [255, 1]), fname, d, bytesOf([crc32(data), 4], [data.length >>> 0, 4])]);
  }

  // ---------- 7z ----------
  function open7z(u8, caps) {
    const S = sevenZip();
    if (!S || typeof S.list !== 'function') throw new Error('7z: support for 7z archives (lib/sevenzip.js) is not loaded');
    const l = S.list(u8, { maxOutput: caps.maxOutput, maxEntries: caps.maxEntries });
    const list = (l && l.entries) || [];
    if (list.length > caps.maxEntries) throw new Error('7z: ' + fmtN(list.length) + ' entries is more than the limit of ' + fmtN(caps.maxEntries));
    const warnings = ((l && l.warnings) || []).slice();
    const entries = list.map((x, i) => {
      const attr = typeof x.attributes === 'number' ? x.attributes : 0;
      const mode = attr & 0x8000 ? (attr >>> 16) & 0xffff : null;
      let type = x.dir ? 'dir' : 'file';
      if (mode && !x.dir) { const t = modeType(mode); if (t !== 'file') type = t; }
      const name = String(x.name || '');
      for (const w of nameWarnings(name, label(i, name))) warnings.push(w);
      return {
        index: i, name: x.dir && name && !/\/$/.test(name) ? name + '/' : name, dir: !!x.dir, size: x.size || 0,
        compressedSize: typeof x.packedSize === 'number' ? x.packedSize : null, mtime: x.mtime instanceof Date ? x.mtime : null,
        mode: mode ? mode & 0o7777 : null, method: x.method || '', crc32: typeof x.crc32 === 'number' ? x.crc32 : null,
        encrypted: !!x.encrypted, type, linkName: null, error: x.error || (x.encrypted ? 'encrypted entries are not supported' : null),
        _7z: typeof x.index === 'number' ? x.index : i,
      };
    });
    return { format: '7z', entries, comment: '', warnings, solid: !!(l && l.solid), headerEncoded: !!(l && l.headerEncoded), _src: { u8 } };
  }
  function sevenData(arc, e, caps) {
    if (e.dir) return new Uint8Array(0);
    if (e.error) throw new Error(e.name + ': ' + e.error);
    if (e.size > caps.maxOutput) throw new Error(e.name + ': ' + mib(e.size) + ' is larger than the ' + mib(caps.maxOutput) + ' limit');
    const S = sevenZip();
    if (!S) throw new Error('7z: support for 7z archives is not loaded');
    const out = S.extract(arc._src.u8, e._7z, { maxOutput: caps.maxOutput });
    if (out.length > caps.maxOutput) throw new Error(e.name + ': larger than the ' + mib(caps.maxOutput) + ' limit');
    return out;
  }

  // ---------- public API ----------
  function open(u8, opts) {
    u8 = toU8(u8);
    const caps = capsOf(opts);
    if (caps.depth > caps.maxDepth) throw new Error('archives are nested more than ' + caps.maxDepth + ' levels deep');
    let fmt = (opts && opts.format) || sniff(u8);
    if (!fmt && u8.length >= 22 && findEocd(u8) >= 0) fmt = 'zip'; // e.g. a self-extracting archive
    let arc;
    if (fmt === 'zip') arc = openZip(u8, caps);
    else if (fmt === '7z') arc = open7z(u8, caps);
    else if (fmt === 'gzip' || fmt === 'tar.gz') arc = openGzip(u8, caps, opts);
    else if (fmt === 'tar') arc = openTar(u8, caps, 'tar');
    else throw new Error('not a recognised archive (ZIP, 7z, TAR, gzip or TAR.GZ)');
    let size = 0;
    let packed = 0;
    let packedKnown = true;
    for (const e of arc.entries) {
      size += e.size || 0;
      if (typeof e.compressedSize === 'number') packed += e.compressedSize; else packedKnown = false;
    }
    arc.totalSize = size;
    arc.totalCompressed = arc.format === 'tar.gz' || arc.format === 'gzip' ? u8.length : (packedKnown ? packed : null);
    arc.fileSize = u8.length;
    Object.defineProperty(arc, '_src', { value: arc._src, enumerable: false });
    Object.defineProperty(arc, '_caps', { value: caps, enumerable: false });
    for (const e of arc.entries) for (const k of ['_zip', '_tar', '_7z']) if (k in e) Object.defineProperty(e, k, { value: e[k], enumerable: false });
    return arc;
  }

  function extract(arcOrU8, index, opts) {
    const arc = arcOrU8 instanceof Uint8Array || arcOrU8 instanceof ArrayBuffer ? open(arcOrU8, opts) : arcOrU8;
    if (!arc || !arc.entries || !arc._src) throw new Error('extract: not an opened archive');
    const e = arc.entries[index];
    if (!e) throw new Error('extract: no entry ' + index + ' (the archive has ' + arc.entries.length + ')');
    const caps = opts ? capsOf(opts) : (arc._caps || capsOf());
    if (arc.format === 'zip') return zipData(arc, e, caps);
    if (arc.format === 'tar' || arc.format === 'tar.gz') return tarData(arc, e, caps);
    if (arc.format === 'gzip') return arc._src.u8;
    if (arc.format === '7z') return sevenData(arc, e, caps);
    throw new Error('extract: unknown archive format ' + arc.format);
  }

  // Every extractable entry: [{ name, dir, data | error }], total bounded by maxOutput.
  function extractAll(arc, opts) {
    const caps = opts ? capsOf(opts) : (arc._caps || capsOf());
    let total = 0;
    const S = arc.format === '7z' ? sevenZip() : null;
    if (S && typeof S.extractAll === 'function') {
      // one pass: solid blocks are decoded once instead of once per file
      const all = S.extractAll(arc._src.u8, { maxOutput: caps.maxOutput });
      return arc.entries.map((e, i) => {
        const r = all[e._7z !== undefined ? e._7z : i] || {};
        if (e.dir) return { name: e.name, dir: true, mtime: e.mtime, data: new Uint8Array(0) };
        if (e.error || r.error || !r.data) return { name: e.name, dir: false, mtime: e.mtime, error: e.error || r.error || 'no data' };
        total += r.data.length;
        if (total > caps.maxOutput) throw new Error('the extracted files add up to more than the ' + mib(caps.maxOutput) + ' limit');
        return { name: e.name, dir: false, mtime: e.mtime, data: r.data };
      });
    }
    return arc.entries.map((e) => {
      if (e.dir) return { name: e.name, dir: true, mtime: e.mtime, data: new Uint8Array(0) };
      try {
        const data = extract(arc, e.index, opts);
        total += data.length;
        if (total > caps.maxOutput) throw new Error('the extracted files add up to more than the ' + mib(caps.maxOutput) + ' limit');
        return { name: e.name, dir: false, mtime: e.mtime, data };
      } catch (err) {
        if (/add up to more/.test(err.message)) throw err;
        return { name: e.name, dir: false, mtime: e.mtime, error: err.message };
      }
    });
  }

  const CREATE_FORMATS = ['zip', 'tar', 'tar.gz', 'gzip', '7z'];
  async function create(format, files, opts) {
    const o = opts || {};
    const caps = capsOf(o);
    if (format === 'zip') return createZip(files, o, caps);
    if (format === 'tar') return createTar(files, caps);
    if (format === 'tar.gz') return gzipBytes(createTar(files, caps), o, o.innerName || '', new Date());
    if (format === 'gzip') {
      const list = normFiles(files, caps).filter((f) => !f.dir);
      if (list.length !== 1) throw new Error('gzip holds exactly one file (' + list.length + ' given); use TAR.GZ or ZIP for several');
      return gzipBytes(list[0].data, o, list[0].name.split('/').pop(), list[0].mtime);
    }
    if (format === '7z') {
      const S = sevenZip();
      if (!S || typeof S.create !== 'function') throw new Error('7z: creating 7z archives is not available (lib/sevenzip.js is not loaded)');
      const list = normFiles(files, caps);
      const methods = sevenZipCreateMethods();
      const method = o.method && methods.includes(o.method) ? o.method : (methods.includes('lzma') && o.method !== 'copy' ? 'lzma' : 'copy');
      const out = await S.create(list.map((f) => ({ name: f.name.replace(/\/$/, ''), data: f.data, mtime: f.mtime, dir: f.dir })), { method });
      return toU8(out);
    }
    throw new Error('unknown archive format "' + format + '" (use ' + CREATE_FORMATS.join(', ') + ')');
  }

  return {
    detect, sniff, open, extract, extractAll, create, crc32, sevenZipCreateMethods,
    isZip, isTar, isGzip, is7z, cp437, CREATE_FORMATS,
    MAX_OUTPUT, MAX_ENTRIES, MAX_DEPTH,
  };
});
