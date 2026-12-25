/*
 * StructureCore: format detection and conversion of Kaitai Struct object
 * trees into the shared Field model ({ name, hex, value, note, severity,
 * children, offset, length }).
 *
 * StructureCore.detect(bytes, { filename }) -> [{ id, title, confidence, reason }]
 * StructureCore.parse(id, bytes, opts)      -> { fields, errors, stats }
 *     the parser must be loaded (KaitaiFormats.load / loadSync); in Node and
 *     in workers it is loaded synchronously when needed.
 * StructureCore.autoParse(bytes, opts)      -> { id, detected, fields, errors }
 *     detection followed by trial parses of the best candidates.
 *
 * Hostile input: parsing and conversion run under a time budget (checked
 * inside the stream reads and while walking the tree), arrays are capped
 * and the number of emitted fields is limited. In the page the whole thing
 * runs in a worker that is terminated on timeout (structure-worker.js).
 *
 * MIT license (part of this repository).
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory(require('./registry.js'));
  else root.StructureCore = factory(root.KaitaiFormats);
})(typeof self !== 'undefined' ? self : this, function (KF) {
  'use strict';

  const KaitaiStream = KF.KaitaiStream;
  const DEFAULTS = {
    timeMs: 4000,          // parse + conversion budget
    maxFields: 60000,      // fields emitted in total
    maxArray: 2000,        // elements shown per array
    maxDepth: 48,
    hexMax: 64,            // fields up to this many bytes get a hex dump
    maxString: 300,
  };

  // ---- time budget inside the Kaitai runtime ---------------------------
  // Every read/seek/isEof call counts; every 2048 calls the clock is checked.
  let deadline = Infinity;
  let ticks = 0;
  class BudgetError extends Error {}
  function tick() {
    if ((++ticks & 2047) === 0 && Date.now() > deadline) throw new BudgetError('time budget exceeded');
  }
  (function patchRuntime() {
    const proto = KaitaiStream && KaitaiStream.prototype;
    if (!proto || proto.__budgetPatched) return;
    Object.defineProperty(proto, '__budgetPatched', { value: true });
    for (const name of Object.getOwnPropertyNames(proto)) {
      if (!/^(read|seek|isEof|ensureFixedContents|alignToByte)/.test(name)) continue;
      const d = Object.getOwnPropertyDescriptor(proto, name);
      if (!d || typeof d.value !== 'function') continue;
      const orig = d.value;
      proto[name] = function () { tick(); return orig.apply(this, arguments); };
    }
  })();

  // ---- helpers ------------------------------------------------------------
  const HEX = [];
  for (let i = 0; i < 256; i++) HEX.push((i < 16 ? '0' : '') + i.toString(16).toUpperCase());
  function toHex(u8, start, end) {
    let s = '';
    for (let i = start; i < end; i++) s += HEX[u8[i]];
    return s;
  }
  function hexNum(n) {
    return '0x' + n.toString(16).toUpperCase();
  }
  function bytesEq(u8, off, hex) {
    const n = hex.length / 2;
    if (off < 0 || off + n > u8.length) return false;
    for (let i = 0; i < n; i++) if (u8[off + i] !== parseInt(hex.substr(i * 2, 2), 16)) return false;
    return true;
  }
  function isPrintable(u8) {
    for (let i = 0; i < u8.length; i++) { const c = u8[i]; if (c < 0x20 || c > 0x7e) return false; }
    return true;
  }
  function u32le(u8, o) { return o + 4 <= u8.length ? (u8[o] | (u8[o + 1] << 8) | (u8[o + 2] << 16) | (u8[o + 3] << 24)) >>> 0 : -1; }
  function u32be(u8, o) { return o + 4 <= u8.length ? ((u8[o] << 24) | (u8[o + 1] << 16) | (u8[o + 2] << 8) | u8[o + 3]) >>> 0 : -1; }
  function u16be(u8, o) { return o + 2 <= u8.length ? (u8[o] << 8) | u8[o + 1] : -1; }
  function extOf(name) {
    const m = /\.([A-Za-z0-9]{1,8})$/.exec(String(name || ''));
    return m ? m[1].toLowerCase() : '';
  }
  // A readable field name from a camelCase Kaitai attribute.
  function prettyName(k) {
    return k.replace(/^_m_/, '');
  }
  function errorMessage(e) {
    if (!e) return 'unknown error';
    if (typeof e === 'string') return e;
    let m = e.message || String(e);
    if (e.name && e.name !== 'Error' && !m.startsWith(e.name)) m = e.name + ': ' + m;
    if (e.srcPath) m += ' (' + e.srcPath + ')';
    return m;
  }

  // ---- detection ----------------------------------------------------------
  function magicScore(nbytes) {
    if (nbytes >= 8) return 0.95;
    if (nbytes >= 6) return 0.9;
    if (nbytes >= 4) return 0.85;
    if (nbytes >= 3) return 0.75;
    if (nbytes >= 2) return 0.6;
    return 0.4;
  }

  // Format-specific refinements for magic numbers shared by several formats.
  const REFINE = {
    microsoft_pe(u8) {
      const pe = u32le(u8, 0x3c);
      if (pe > 0 && bytesEq(u8, pe, '50450000')) return [0.97, 'PE\\0\\0 signature at ' + hexNum(pe)];
      return [0.25, 'MZ header without PE signature'];
    },
    dos_mz(u8) {
      const pe = u32le(u8, 0x3c);
      if (pe > 0 && bytesEq(u8, pe, '50450000')) return [0.5, 'MZ stub of a PE file'];
      return [0.7, 'MZ header'];
    },
    java_class(u8) {
      const v = u32be(u8, 4);
      return v >= 0 && v < 40 ? [0.2, 'CAFEBABE, but looks like a Mach-O fat binary'] : [0.9, 'CAFEBABE, class file version ' + (v & 0xffff)];
    },
    mach_o_fat(u8) {
      const v = u32be(u8, 4);
      return v >= 1 && v < 40 ? [0.9, 'CAFEBABE with ' + v + ' architecture(s)'] : [0.15, 'CAFEBABE, but looks like a Java class'];
    },
    riff() { return [0.5, 'RIFF container']; },
    asn1_der(u8) {
      let len = -1;
      let hdr = 0;
      if (u8[1] === 0x81) { len = u8[2]; hdr = 3; } else if (u8[1] === 0x82) { len = u16be(u8, 2); hdr = 4; }
      if (len >= 0 && hdr + len === u8.length) return [0.85, 'DER SEQUENCE covering the whole input'];
      if (len >= 0 && hdr + len < u8.length) return [0.45, 'DER SEQUENCE (followed by other data)'];
      return [0.3, 'starts like a DER SEQUENCE'];
    },
    quicktime_mov(u8) {
      const n = u32be(u8, 0);
      return n >= 8 || n === 1 ? [0.9, 'ISO BMFF box "' + String.fromCharCode(u8[4], u8[5], u8[6], u8[7]) + '"'] : [0.3, 'box type without a valid size'];
    },
    mbr_partition_table(u8) {
      return [0.6, 'boot signature 55AA at 0x1FE'];
    },
    bmp(u8) {
      const n = u32le(u8, 2);
      return n === u8.length ? [0.9, 'BM header with matching file size'] : [0.5, 'BM header'];
    },
  };

  // Heuristics for formats without a magic number.
  const HEURISTIC = {
    ipv4_packet(u8) {
      if (u8.length >= 20 && (u8[0] >> 4) === 4 && (u8[0] & 15) >= 5 && u16be(u8, 2) === u8.length) return [0.6, 'IPv4 header with matching total length'];
      return null;
    },
    ipv6_packet(u8) {
      if (u8.length >= 40 && (u8[0] >> 4) === 6 && u16be(u8, 4) + 40 === u8.length) return [0.6, 'IPv6 header with matching payload length'];
      return null;
    },
    ethernet_frame(u8) {
      const t = u16be(u8, 12);
      if (u8.length >= 34 && (t === 0x0800 || t === 0x86dd || t === 0x8100)) return [0.4, 'EtherType ' + hexNum(t) + ' at offset 12'];
      return null;
    },
    bson(u8) {
      if (u8.length >= 5 && u32le(u8, 0) === u8.length && u8[u8.length - 1] === 0) return [0.6, 'document length matches input size'];
      return null;
    },
    tls_client_hello(u8) {
      // The spec starts at the ClientHello body (version 3.x).
      if (u8.length > 38 && u8[0] === 3 && u8[1] <= 4) return [0.2, 'starts like a TLS ClientHello body'];
      return null;
    },
  };

  function detect(bytes, opts) {
    const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || []);
    const ext = extOf(opts && opts.filename);
    const out = [];
    if (!u8.length) return out;
    for (const f of KF.list()) {
      let conf = 0;
      let reason = '';
      for (const m of f.magic) {
        const parts = [m].concat(m.and || []);
        if (!parts.every((p) => bytesEq(u8, p.offset, p.bytes))) continue;
        const n = parts.reduce((s, p) => s + p.bytes.length / 2, 0);
        const c = magicScore(n);
        if (c > conf) {
          conf = c;
          reason = 'magic ' + parts.map((p) => p.bytes + ' at ' + (p.offset ? hexNum(p.offset) : '0')).join(' + ');
        }
      }
      if (conf && REFINE[f.id]) {
        const r = REFINE[f.id](u8);
        conf = r[0];
        reason += '; ' + r[1];
      }
      if (!conf && HEURISTIC[f.id]) {
        const r = HEURISTIC[f.id](u8);
        if (r) { conf = r[0]; reason = r[1]; }
      }
      if (ext && f.extensions.includes(ext)) {
        if (conf) { conf = Math.min(0.99, conf + 0.05); reason += '; extension .' + ext; } else { conf = 0.3; reason = 'file extension .' + ext; }
      }
      if (conf > 0) out.push({ id: f.id, title: f.title, confidence: Math.round(conf * 100) / 100, reason });
    }
    out.sort((a, b) => b.confidence - a.confidence || a.title.localeCompare(b.title));
    return out;
  }

  // ---- conversion ---------------------------------------------------------
  // Note: KaitaiStream#buffer is a getter that may reallocate the stream
  // (_trimAlloc); only ever look at io._buffer here.
  function isStruct(v) {
    return v && typeof v === 'object' && v._io instanceof KaitaiStream;
  }

  // Getter-defined instances on the prototype chain of a generated class.
  const instanceCache = new WeakMap();
  function instanceNames(obj) {
    const proto = Object.getPrototypeOf(obj);
    if (!proto) return [];
    if (instanceCache.has(proto)) return instanceCache.get(proto);
    const names = [];
    for (const k of Object.getOwnPropertyNames(proto)) {
      if (k === 'constructor' || k.charAt(0) === '_') continue;
      const d = Object.getOwnPropertyDescriptor(proto, k);
      if (d && typeof d.get === 'function') names.push(k);
    }
    instanceCache.set(proto, names);
    return names;
  }

  function convert(rootObj, rootBuffer, u8, opts) {
    const o = Object.assign({}, DEFAULTS, opts || {});
    const stats = { fields: 0, truncated: false, incomplete: [] };
    const seen = new WeakSet();

    function budgetLeft() {
      if (stats.fields >= o.maxFields || Date.now() > deadline) { stats.truncated = true; return false; }
      return true;
    }

    // Absolute position of a debug entry read from `io`; null when the
    // bytes live in a decoded (decompressed, xor-ed, ...) buffer.
    function absRange(dbg, io) {
      if (!dbg || typeof dbg.start !== 'number') return null;
      if (io && io._buffer !== rootBuffer) return null;
      const start = (dbg.ioOffset || 0) + dbg.start;
      let end = typeof dbg.end === 'number' ? (dbg.ioOffset || 0) + dbg.end : null;
      return { start, end };
    }

    function enumName(dbg, v) {
      if (!dbg || !dbg.enumName || typeof v !== 'number') return null;
      const map = KF.resolveEnum(dbg.enumName);
      if (!map) return null;
      const n = map[v];
      return typeof n === 'string' ? n : null;
    }

    function fmtNumber(v) {
      if (Number.isInteger(v)) return v >= 0 ? v + ' (' + hexNum(v) + ')' : String(v);
      return String(v);
    }

    function fmtString(s) {
      const t = s.length > o.maxString ? s.slice(0, o.maxString) + '…' : s;
      return JSON.stringify(t);
    }

    function applyRange(field, range, io) {
      if (!range) return;
      field.offset = range.start;
      if (range.end !== null) {
        field.length = Math.max(0, range.end - range.start);
      } else {
        // The read failed inside this field: the stream position tells how far it got.
        const reached = io && io._buffer === rootBuffer ? io.byteOffset + io.pos : null;
        field.length = reached !== null && reached >= range.start ? reached - range.start : 0;
        field.severity = 'error';
        field.note = (field.note ? field.note + '; ' : '') + 'incomplete: parsing stopped inside this field';
        stats.incomplete.push(range.start);
      }
      if (field.length <= o.hexMax && range.start + field.length <= u8.length) field.hex = toHex(u8, range.start, range.start + field.length);
    }

    // value -> Field; `dbg` is the debug entry, `io` the stream the owner read from.
    function make(name, v, dbg, io, depth) {
      stats.fields++;
      const field = { name };
      const range = absRange(dbg, io);
      applyRange(field, range, io);
      if (dbg && dbg.validationError) {
        field.severity = 'error';
        field.note = 'validation failed: ' + errorMessage(dbg.validationError);
      }
      if (v === undefined || v === null) {
        if (!field.note) field.value = '(not read)';
        return field;
      }
      const t = typeof v;
      if (t === 'number') {
        const en = enumName(dbg, v);
        field.value = en !== null ? en + ' (' + v + ')' : fmtNumber(v);
        if (dbg && dbg.enumName && en === null) field.note = (field.note ? field.note + '; ' : '') + 'value not in enum ' + dbg.enumName.split('.').pop();
      } else if (t === 'bigint') {
        field.value = v.toString() + ' (0x' + v.toString(16).toUpperCase() + ')';
      } else if (t === 'boolean') {
        field.value = v ? 'true' : 'false';
      } else if (t === 'string') {
        field.value = fmtString(v);
      } else if (v instanceof Uint8Array) {
        if (!range || range.end === null || field.length !== v.length) {
          // Decoded data (or bytes from another stream): describe the value itself.
          field.value = v.length + ' bytes' + (range ? ' (decoded)' : '');
          if (v.length <= o.hexMax) field.value += ': ' + toHex(v, 0, v.length);
        } else {
          field.value = v.length + ' bytes';
        }
        if (v.length && v.length <= o.maxString && isPrintable(v)) field.value += ' ' + JSON.stringify(String.fromCharCode.apply(null, v));
      } else if (Array.isArray(v)) {
        delete field.hex;
        field.value = v.length + ' item' + (v.length === 1 ? '' : 's');
        field.children = [];
        const arr = dbg && Array.isArray(dbg.arr) ? dbg.arr : [];
        const n = Math.min(v.length, o.maxArray);
        for (let i = 0; i < n; i++) {
          if (!budgetLeft()) break;
          field.children.push(make('[' + i + ']', v[i], arr[i], io, depth + 1));
        }
        if (v.length > n) field.children.push({ name: '…', value: (v.length - n) + ' more item(s) not shown', severity: 'info' });
        else if (field.children.length < v.length) field.children.push({ name: '…', value: 'truncated (budget exhausted)', severity: 'warn' });
      } else if (isStruct(v)) {
        delete field.hex; // the children show the bytes
        const typeName = v.constructor && v.constructor.name;
        if (typeName) field.value = typeName;
        if (depth >= o.maxDepth) {
          field.note = (field.note ? field.note + '; ' : '') + 'nesting too deep, not expanded';
        } else if (seen.has(v)) {
          field.note = (field.note ? field.note + '; ' : '') + 'already shown above';
        } else {
          seen.add(v);
          field.children = structChildren(v, depth + 1);
          if (v._io._buffer !== rootBuffer) field.note = (field.note ? field.note + '; ' : '') + 'decoded data: offsets inside refer to the decoded bytes, not the file';
        }
      } else {
        field.value = String(v);
      }
      return field;
    }

    function structChildren(obj, depth) {
      const out = [];
      const dbgAll = obj._debug || {};
      const done = new Set();
      const io = obj._io;
      for (const key of Object.keys(dbgAll)) {
        if (!budgetLeft()) { out.push({ name: '…', value: 'truncated (budget exhausted)', severity: 'warn' }); return out; }
        const isInst = key.startsWith('_m_');
        const name = prettyName(key);
        done.add(name);
        let v;
        try { v = obj[key]; } catch (e) { v = undefined; }
        const f = make(name, v, dbgAll[key], io, depth);
        if (isInst) f.note = (f.note ? f.note + '; ' : '') + (dbgAll[key] && typeof dbgAll[key].start === 'number' ? 'instance' : 'computed value');
        out.push(f);
      }
      // Instances (computed on access). Parse instances add a _debug entry
      // when read; value instances do not.
      for (const name of instanceNames(obj)) {
        if (done.has(name)) continue;
        if (!budgetLeft()) { out.push({ name: '…', value: 'truncated (budget exhausted)', severity: 'warn' }); return out; }
        let v;
        let err = null;
        try { v = obj[name]; } catch (e) { if (e instanceof BudgetError) { stats.truncated = true; } err = e; }
        const dbg = dbgAll['_m_' + name];
        if (err && !dbg) {
          stats.fields++;
          out.push({ name, value: '(error)', note: 'instance: ' + errorMessage(err), severity: 'warn' });
          continue;
        }
        if (v === undefined && !dbg) continue; // `if` false
        const f = make(name, v, dbg, io, depth);
        f.note = (f.note ? f.note + '; ' : '') + (dbg && typeof dbg.start === 'number' ? 'instance' : 'computed value') + (err ? ': ' + errorMessage(err) : '');
        if (err) f.severity = f.severity || 'warn';
        out.push(f);
      }
      return out;
    }

    seen.add(rootObj);
    const fields = structChildren(rootObj, 0);
    return { fields, stats };
  }

  function ensureLoaded(id) {
    const e = KF.get(id);
    if (!e) throw new Error('unknown format ' + id);
    if (!KF.isLoaded(id)) KF.loadSync(id); // Node / worker; the page loads asynchronously first
    return e;
  }

  function parse(id, bytes, opts) {
    const o = Object.assign({}, DEFAULTS, opts || {});
    const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || []);
    const errors = [];
    let entry;
    try {
      entry = ensureLoaded(id);
    } catch (e) {
      return { fields: [], errors: [{ message: errorMessage(e), offset: null }], stats: { fields: 0 } };
    }
    const started = Date.now();
    deadline = started + o.timeMs;
    ticks = 0;
    let res;
    try {
      res = entry.parse(u8);
    } catch (e) {
      deadline = Infinity;
      return { fields: [], errors: [{ message: 'parser failed: ' + errorMessage(e), offset: 0 }], stats: { fields: 0 } };
    }
    let conv;
    try {
      conv = convert(res.root, res.buffer, u8, o);
    } catch (e) {
      conv = { fields: [], stats: { fields: 0, truncated: true, incomplete: [] } };
      errors.push({ message: 'could not convert the parse tree: ' + errorMessage(e), offset: null });
    } finally {
      deadline = Infinity;
    }
    if (res.error) {
      const inc = conv.stats.incomplete;
      const off = inc.length ? Math.max.apply(null, inc) : null;
      errors.unshift({
        message: (res.error instanceof BudgetError ? 'Parsing stopped: ' : 'Parse error: ') + errorMessage(res.error),
        offset: off,
      });
    }
    if (conv.stats.truncated) errors.push({ message: 'Output truncated: the file is too large or complex to show completely (limit ' + o.maxFields + ' fields / ' + o.timeMs + ' ms).', offset: null, severity: 'warn' });
    return { fields: conv.fields, errors, stats: { fields: conv.stats.fields, ms: Date.now() - started } };
  }

  /*
   * Detect, then try the best candidates (up to `tries`) and keep the first
   * that parses without error; otherwise keep the one with the most fields.
   */
  function autoParse(bytes, opts) {
    const o = Object.assign({ tries: 3 }, opts || {});
    const detected = detect(bytes, o);
    let best = null;
    for (const d of detected.slice(0, o.tries)) {
      const r = parse(d.id, bytes, o);
      r.id = d.id;
      const hardErrors = r.errors.filter((e) => e.severity !== 'warn');
      if (!hardErrors.length) { best = r; break; }
      if (!best || r.stats.fields > best.stats.fields) best = r;
    }
    if (!best) return { id: null, detected, fields: [], errors: [] };
    best.detected = detected;
    return best;
  }

  return { detect, parse, autoParse, convert, DEFAULTS, formats: () => KF.list() };
});
