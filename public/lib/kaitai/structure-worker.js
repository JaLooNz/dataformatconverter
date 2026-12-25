/*
 * Web Worker for the Structure tab: detection and parsing run here so that a
 * big or hostile file cannot freeze the page; the page terminates the worker
 * when it takes too long. Scripts are loaded from the same origin only.
 *
 * Messages in:  { seq, cmd: 'detect' | 'parse', bytes: ArrayBuffer, format: id | 'auto', filename }
 * Messages out: { seq, ok: true, detected, id, fields, errors, stats } | { seq, ok: false, error }
 *
 * MIT license (part of this repository).
 */
'use strict';
importScripts('KaitaiStream.js', 'inflate.js', 'format-index.js', 'registry.js', 'structure-core.js');

self.addEventListener('message', function (ev) {
  const msg = ev.data || {};
  const seq = msg.seq;
  try {
    const bytes = new Uint8Array(msg.bytes || new ArrayBuffer(0));
    const opts = { filename: typeof msg.filename === 'string' ? msg.filename : '' };
    const lim = msg.limits || {};
    for (const k of ['maxFields', 'timeMs', 'maxArray']) if (Number.isFinite(lim[k]) && lim[k] > 0) opts[k] = lim[k];
    if (msg.cmd === 'detect') {
      self.postMessage({ seq, ok: true, detected: StructureCore.detect(bytes, opts) });
      return;
    }
    if (msg.cmd !== 'parse') throw new Error('unknown command');
    let res;
    if (!msg.format || msg.format === 'auto') {
      res = StructureCore.autoParse(bytes, opts);
    } else {
      res = StructureCore.parse(String(msg.format), bytes, opts);
      res.id = String(msg.format);
      res.detected = StructureCore.detect(bytes, opts);
    }
    self.postMessage({ seq, ok: true, id: res.id, detected: res.detected, fields: res.fields, errors: res.errors, stats: res.stats });
  } catch (e) {
    self.postMessage({ seq, ok: false, error: String(e && e.message || e) });
  }
});
