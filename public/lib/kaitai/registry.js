/*
 * KaitaiFormats: registry of the generated Kaitai Struct parsers.
 *
 * Works in three environments:
 *  - Node (tests): parsers are require()d from ./formats/.
 *  - Web Worker: parsers are loaded synchronously with importScripts().
 *  - Page: parsers are loaded on demand with a <script> element from the
 *    same origin (allowed by the CSP script-src 'self'; no eval).
 *
 * KaitaiFormats.list()              -> format entries (see format-index.js)
 * KaitaiFormats.get(id)             -> entry | null
 * KaitaiFormats.isLoaded(id)        -> boolean
 * KaitaiFormats.loadSync(id)        -> entry (Node / worker only)
 * KaitaiFormats.load(id)            -> Promise<entry>
 * entry.parse(Uint8Array)           -> { root, error }  (parser must be loaded)
 *
 * MIT license (part of this repository).
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory(root, require('./format-index.js'), require('./KaitaiStream.js'), require('./inflate.js'), true);
  } else {
    root.KaitaiFormats = factory(root, root.KaitaiFormatIndex, root.KaitaiStream, root.KaitaiInflate, false);
  }
})(typeof self !== 'undefined' ? self : this, function (root, INDEX, KaitaiStream, KaitaiInflate, isNode) {
  'use strict';

  const isWorker = !isNode && typeof importScripts === 'function' && typeof document === 'undefined';
  const parsers = isNode ? {} : (root.KaitaiParsers = root.KaitaiParsers || {});

  // `process: zlib` uses KaitaiStream.zlib.inflate when require() is not
  // available; in Node it would use require('zlib') without a size limit.
  // Use the bounded decoder everywhere.
  if (KaitaiStream && KaitaiInflate) {
    KaitaiStream.zlib = { inflate: (buf) => KaitaiInflate.inflate(buf), inflateSync: (buf) => Buffer.from(KaitaiInflate.inflate(new Uint8Array(buf))) };
  }

  // Directory of this script, used to load formats/*.js on demand.
  let base = 'lib/kaitai/';
  if (!isNode) {
    if (isWorker && root.location) base = String(root.location.href).replace(/[^/]*([?#].*)?$/, '');
    else if (typeof document !== 'undefined' && document.currentScript && document.currentScript.src) base = document.currentScript.src.replace(/[^/]*([?#].*)?$/, '');
  }

  const loadedFiles = new Set();
  const pendingFiles = new Map();

  function fileLoadedSync(name) {
    if (loadedFiles.has(name)) return;
    if (!/^[A-Za-z0-9_]+\.js$/.test(name)) throw new Error('bad parser file name ' + name);
    if (isNode) {
      const mod = require('./formats/' + name);
      Object.assign(parsers, { [name.replace(/\.js$/, '')]: mod });
    } else if (isWorker) {
      importScripts(base + 'formats/' + name);
    } else {
      throw new Error('synchronous loading is only available in Node and workers');
    }
    loadedFiles.add(name);
  }

  function fileLoadAsync(name) {
    if (loadedFiles.has(name)) return Promise.resolve();
    if (isNode || isWorker) { try { fileLoadedSync(name); return Promise.resolve(); } catch (e) { return Promise.reject(e); } }
    if (!/^[A-Za-z0-9_]+\.js$/.test(name)) return Promise.reject(new Error('bad parser file name ' + name));
    if (pendingFiles.has(name)) return pendingFiles.get(name);
    const p = new Promise((resolve, reject) => {
      const s = document.createElement('script');
      s.src = base + 'formats/' + name;
      s.async = true;
      s.addEventListener('load', () => { loadedFiles.add(name); pendingFiles.delete(name); resolve(); });
      s.addEventListener('error', () => { pendingFiles.delete(name); s.remove(); reject(new Error('could not load parser ' + name)); });
      document.head.appendChild(s);
    });
    pendingFiles.set(name, p);
    return p;
  }

  function klass(className) {
    const ns = parsers[className];
    return ns && ns[className];
  }

  /*
   * Run the parser. Debug-mode parsers do not read in the constructor; the
   * caller gets the (possibly partial) object even if _read() throws.
   */
  function runParser(entry, bytes) {
    const Cls = klass(entry.className);
    if (!Cls) throw new Error('parser for ' + entry.id + ' is not loaded');
    if (!(bytes instanceof Uint8Array)) bytes = new Uint8Array(bytes);
    // The stream must cover exactly these bytes: copy when it is a view.
    const buf = (bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength) ? bytes.buffer : Uint8Array.prototype.slice.call(bytes).buffer; // (Buffer#slice would be a view)
    const io = new KaitaiStream(buf, 0);
    const obj = new Cls(io, null, null);
    let error = null;
    try {
      obj._read();
    } catch (e) {
      error = e;
    }
    return { root: obj, error, buffer: buf };
  }

  const entries = INDEX.formats.map((f) => {
    const e = Object.assign({}, f);
    e.parse = (bytes) => runParser(e, bytes);
    return Object.freeze(e);
  });
  const byId = new Map(entries.map((e) => [e.id, e]));

  return {
    index: INDEX,
    parsers,
    list: () => entries.slice(),
    get: (id) => byId.get(id) || null,
    isLoaded: (id) => { const e = byId.get(id); return !!e && e.files.every((f) => loadedFiles.has(f)); },
    loadSync(id) {
      const e = byId.get(id);
      if (!e) throw new Error('unknown format ' + id);
      e.files.forEach(fileLoadedSync);
      return e;
    },
    load(id) {
      const e = byId.get(id);
      if (!e) return Promise.reject(new Error('unknown format ' + id));
      return Promise.all(e.files.map(fileLoadAsync)).then(() => e);
    },
    // Resolve "Png.ColorType" / "Png.AtchChunk.CompressionAttachMethods" enum maps.
    resolveEnum(path) {
      const parts = String(path).split('.');
      let cur = klass(parts[0]);
      for (let i = 1; cur && i < parts.length; i++) cur = cur[parts[i]];
      return cur && typeof cur === 'object' ? cur : null;
    },
    KaitaiStream,
  };
});
