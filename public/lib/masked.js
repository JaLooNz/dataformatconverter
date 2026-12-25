/*
 * Masked hex: logs often hide card data with X nibbles ("5A0834XXXXXXXXXXXXXF"), and sometimes
 * the mask is shorter than the length the data declares ("8408XXXXXXXX": 8 bytes declared,
 * 4 shown). The decoders need real bytes with consistent lengths, so these functions return:
 *
 *   { hex, masks: [{ tag?, name?, offset, length, shown, declared, padded }] }
 *
 *   hex       X replaced by 0; where a mask is short, zero bytes are added after it so every
 *             declared length matches (and the lengths of enclosing constructed tags are re-encoded)
 *   offset    byte offset of the masked value in `hex`; length = its byte length there
 *   shown     bytes of the value present in the input; declared = bytes it should have
 *   padded    bytes added (declared - shown, 0 for an exact mask)
 *
 * unmaskTlv(hex)       BER-TLV string (string-level parse, never throws)
 * unmaskCommand(hex)   command APDU (Lc against the data shown)
 * unmaskResponse(hex)  response APDU (TLV data + SW1 SW2)
 * unmask(hex, kind)    kind 'tlv' | 'command' | 'response' | 'auto' | 'raw'
 * markFields(field, masks)  marks decoded fields covering masked bytes ("Masked: " value, warn, note)
 * notice(masks)        a top-level warning field for the decoded output
 * isMaskedHex(text)    hex with X nibbles (what format detection would otherwise call Base64 / text)
 *
 * Browser: window.Masked. Node: require('./masked.js').
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    let FO = null;
    try { FO = require('./field-offsets.js'); } catch (e) { FO = null; }
    module.exports = factory(FO);
  } else root.Masked = factory(root.FieldOffsets || null);
})(typeof self !== 'undefined' ? self : this, function (FieldOffsets) {
  'use strict';

  const MAX_DEPTH = 32;
  const LOOKAHEAD = 64;

  function clean(hex) { return String(hex == null ? '' : hex).replace(/[\s:]/g, '').toUpperCase(); }
  function hasX(s, a, b) {
    const i = s.indexOf('X', a);
    return i !== -1 && i < b;
  }
  function zero(s) { return s.replace(/X/g, '0'); }
  function h2(n) { return (n < 16 ? '0' : '') + n.toString(16).toUpperCase(); }
  function berLen(n) {
    if (n < 0x80) return h2(n);
    if (n < 0x100) return '81' + h2(n);
    if (n < 0x10000) return '82' + h2(n >> 8) + h2(n & 0xff);
    return '83' + h2(n >> 16) + h2((n >> 8) & 0xff) + h2(n & 0xff);
  }
  function byteAt(s, p) {
    if (p + 2 > s.length) return -1;
    const c = s.substr(p, 2);
    return /^[0-9A-F]{2}$/.test(c) ? parseInt(c, 16) : -1;
  }

  function isMaskedHex(text) {
    const s = String(text == null ? '' : text).replace(/[\s:]/g, '');
    return s.length >= 2 && /^[0-9A-Fa-fXx]+$/.test(s) && /[Xx]/.test(s) && /[0-9A-Fa-f]/.test(s);
  }

  // Masks for every X run, without any length repair (raw data, or a fallback).
  function generic(s, base, name) {
    const masks = [];
    const re = /X+/g;
    let m;
    while ((m = re.exec(s))) {
      const a = m.index >> 1;
      const b = (m.index + m[0].length + 1) >> 1;
      const mk = { offset: base + a, length: b - a, shown: b - a, declared: b - a, padded: 0 };
      if (name) mk.name = name;
      masks.push(mk);
    }
    return masks;
  }

  // Header (tag + length) at nibble position p, or null. Tag and length must be free of X.
  function header(s, p, end) {
    const t0 = byteAt(s, p);
    if (t0 < 0 || p + 4 > end) return null;
    let q = p + 2;
    if ((t0 & 0x1f) === 0x1f) {
      let b;
      let n = 0;
      do {
        b = byteAt(s, q);
        if (b < 0 || ++n > 4) return null;
        q += 2;
      } while (b & 0x80);
    }
    const tag = s.slice(p, q);
    const l0 = byteAt(s, q);
    if (l0 < 0) return null;
    q += 2;
    let len = l0;
    if (l0 === 0x80) return null; // indefinite: not handled here
    if (l0 > 0x80) {
      const k = l0 & 0x7f;
      if (k > 3) return null;
      len = 0;
      for (let i = 0; i < k; i++) {
        const b = byteAt(s, q);
        if (b < 0) return null;
        len = len * 256 + b;
        q += 2;
      }
    }
    return { tag: tag, constructed: !!(t0 & 0x20), len: len, vs: q };
  }

  // How well the data from p on parses as TLV (headers free of X, values in range). With rem >= 0
  // (bytes the following siblings must declare to fill their parent), a perfect fit scores
  // LOOKAHEAD; otherwise reaching `end` exactly (00/FF padding allowed) does. Else the number of
  // objects parsed.
  function score(s, p, end, rem) {
    let n = 0;
    let sum = 0;
    while (n < LOOKAHEAD) {
      if (rem >= 0 && sum === rem) return LOOKAHEAD;
      if (rem >= 0 && sum > rem) return 0;
      if (p === end) return rem >= 0 ? n : LOOKAHEAD;
      if (rem < 0 && /^(?:00|FF)+$/.test(s.slice(p, end))) return LOOKAHEAD;
      const h = header(s, p, end);
      if (!h || h.tag === '00' || h.tag === 'FF') return n;
      const ve = h.vs + 2 * h.len;
      if (ve > end) return n;
      sum += (ve - p) / 2;
      p = ve;
      n++;
    }
    return n;
  }

  // Parse objects from nibble p. `budget` (bytes, or -1 for "to end"): stop once the declared
  // sizes of the objects reach it (that is where a constructed parent's value ends, whatever the
  // masks shortened). Returns { out, p, declared, masks, ok }.
  function parseSeq(s, p, end, budget, outBase, depth) {
    let out = '';
    let declared = 0;
    let masks = [];
    while (p < end && (budget < 0 || declared < budget)) {
      if (budget < 0 && /^(?:00|FF)+$/.test(s.slice(p, end))) { out += s.slice(p, end); p = end; break; }
      const h = header(s, p, end);
      if (!h || depth > MAX_DEPTH) return { out: out, p: p, declared: declared, masks: masks, ok: false };
      const hdrBytes = (h.vs - p) / 2;
      const declEnd = h.vs + 2 * h.len;
      let value;
      let vEnd;
      if (!hasX(s, h.vs, Math.min(declEnd, end))) {
        if (declEnd > end) return { out: out, p: p, declared: declared, masks: masks, ok: false };
        value = s.slice(h.vs, declEnd);
        vEnd = declEnd;
      } else if (h.constructed) {
        const inner = parseSeq(s, h.vs, end, h.len, 0, depth + 1);
        if (inner.declared > 0 && (inner.ok || score(s, inner.p, end, budget < 0 ? -1 : budget - declared - hdrBytes - h.len) >= LOOKAHEAD)) {
          value = inner.out;
          vEnd = inner.p;
          const hdr = h.tag + berLen(value.length / 2);
          const vb = outBase + out.length / 2 + hdr.length / 2;
          inner.masks.forEach(function (m) { m.offset += vb; masks.push(m); });
          out += hdr + value;
          p = vEnd;
          declared += hdrBytes + h.len;
          continue;
        }
        // children do not parse: treat as primitive
        const r = primitive(s, h, end, budget < 0 ? -1 : budget - declared - hdrBytes - h.len);
        value = r.value;
        vEnd = r.vEnd;
      } else {
        const r = primitive(s, h, end, budget < 0 ? -1 : budget - declared - hdrBytes - h.len);
        value = r.value;
        vEnd = r.vEnd;
      }
      const shownBytes = (vEnd - h.vs) / 2;
      const hdr = h.tag + berLen(h.len);
      const vb = outBase + out.length / 2 + hdr.length / 2;
      let v = zero(value);
      if (hasX(value, 0, value.length)) {
        const pad = Math.max(0, h.len - shownBytes);
        // the missing bytes are the masked ones: insert the padding where the last X run ends
        let at = value.lastIndexOf('X') + 1;
        if (at % 2) at++;
        v = v.slice(0, at) + '00'.repeat(pad) + v.slice(at);
        masks.push({ tag: h.tag, offset: vb, length: h.len, shown: Math.min(shownBytes, h.len), declared: h.len, padded: pad });
      }
      out += hdr + v;
      p = vEnd;
      declared += hdrBytes + h.len;
    }
    return { out: out, p: p, declared: declared, masks: masks, ok: budget < 0 ? p >= end : declared === budget };
  }

  // Value of a primitive tag whose declared range holds an X: either the declared length, or the
  // value ends where (or shortly after) an X run ends; whichever leaves the rest parsing best.
  function primitive(s, h, end, rem) {
    const declEnd = h.vs + 2 * h.len;
    const cands = [];
    if (declEnd <= end) cands.push(declEnd);
    const re = /X+/g;
    re.lastIndex = h.vs;
    let m;
    while ((m = re.exec(s)) && m.index < Math.min(declEnd, end)) {
      let e = m.index + m[0].length;
      if ((e - h.vs) % 2) e++;
      for (let k = 0; k <= 4; k += 2) {
        const c = e + k;
        if (c < declEnd && c <= end && cands.indexOf(c) === -1) cands.push(c);
      }
    }
    if (!cands.length) return { value: s.slice(h.vs, end), vEnd: end };
    let best = cands[0];
    let bestScore = -1;
    cands.forEach(function (c) {
      const sc = score(s, c, end, rem);
      if (sc > bestScore) { bestScore = sc; best = c; }
    });
    return { value: s.slice(h.vs, best), vEnd: best };
  }

  function unmaskTlv(hex) {
    const s = clean(hex);
    try {
      if (s.length % 2 || !hasX(s, 0, s.length)) return { hex: zero(s), masks: generic(s, 0), ok: !hasX(s, 0, s.length) };
      const r = parseSeq(s, 0, s.length, -1, 0, 0);
      if (r.ok) return { hex: r.out, masks: r.masks, ok: true };
      // Keep what parsed, the rest as raw bytes.
      const rest = s.slice(r.p);
      return { hex: r.out + zero(rest), masks: r.masks.concat(generic(rest, r.out.length / 2)), ok: false };
    } catch (e) {
      return { hex: zero(s), masks: generic(s, 0), ok: false };
    }
  }

  function unmaskCommand(hex) {
    const s = clean(hex);
    const n = s.length / 2;
    if (s.length % 2 || n < 6 || hasX(s, 0, 10)) return { hex: zero(s), masks: generic(s.slice(8), 4, 'Command data'), ok: false };
    let lc = byteAt(s, 8);
    let ds = 10;
    if (lc === 0 && n > 7) {
      const b1 = byteAt(s, 10);
      const b2 = byteAt(s, 12);
      if (b1 < 0 || b2 < 0) return { hex: zero(s), masks: generic(s, 0), ok: false };
      lc = b1 * 256 + b2;
      ds = 14;
    }
    const rest = (s.length - ds) / 2;
    if (rest === lc || rest === lc + 1 || rest === lc + 2 || rest === lc + 3) {
      return { hex: zero(s), masks: hasX(s, ds, ds + 2 * lc) ? [{ name: 'Command data', offset: ds / 2, length: lc, shown: lc, declared: lc, padded: 0 }] : [], ok: true };
    }
    if (rest > lc) return { hex: zero(s), masks: generic(s.slice(ds), ds / 2, 'Command data'), ok: false };
    // Short mask: the last byte is Le when it is not part of the masked run.
    const lastX = s.lastIndexOf('X');
    const hasLe = rest >= 2 && lastX < s.length - 2 && (ds === 10 ? true : rest >= 3);
    const leHex = hasLe ? s.slice(ds === 10 ? s.length - 2 : s.length - 4) : '';
    const data = s.slice(ds, s.length - leHex.length);
    const shown = data.length / 2;
    let e = lastX + 1;
    if ((e - ds) % 2) e++;
    if (e > ds + data.length) e = ds + data.length;
    const pad = lc - shown;
    const out = zero(s.slice(0, e)) + '00'.repeat(pad) + zero(s.slice(e, ds + data.length)) + leHex;
    return { hex: out, masks: [{ name: 'Command data', offset: ds / 2, length: lc, shown: shown, declared: lc, padded: pad }], ok: true };
  }

  function unmaskResponse(hex) {
    const s = clean(hex);
    if (s.length % 2 || s.length < 4 || hasX(s, s.length - 4, s.length)) return Object.assign(unmaskTlv(s), { ok: false });
    const sw = s.slice(-4);
    const data = s.slice(0, -4);
    if (!data) return { hex: sw, masks: [], ok: true };
    const r = unmaskTlv(data);
    return { hex: r.hex + sw, masks: r.masks, ok: r.ok };
  }

  function unmask(hex, kind) {
    const s = clean(hex);
    if (!hasX(s, 0, s.length)) return { hex: s, masks: [], ok: true };
    if (kind === 'tlv') return unmaskTlv(s);
    if (kind === 'command') return unmaskCommand(s);
    if (kind === 'response') return unmaskResponse(s);
    if (kind === 'raw') return { hex: zero(s), masks: generic(s, 0), ok: true };
    // auto: TLV (with or without a status word), else command, else raw
    const r = unmaskResponse(s);
    if (r.ok) return r;
    const t = unmaskTlv(s);
    if (t.ok) return t;
    const c = unmaskCommand(s);
    if (c.ok) return c;
    return { hex: zero(s), masks: generic(s, 0), ok: true };
  }

  function maskNote(m) {
    return m.padded > 0
      ? 'Masked in the log (X); ' + m.shown + ' of ' + m.declared + ' bytes shown, padded for decoding'
      : 'Masked in the log (X); masked digits are decoded as 0';
  }

  function isNum(v) { return typeof v === 'number' && isFinite(v); }

  function markOne(f, m, deep) {
    if (!f.maskedMark) {
      f.value = 'Masked: ' + (f.value === undefined || f.value === null || f.value === '' ? '(value hidden)' : f.value);
      if (f.severity !== 'error') f.severity = 'warn';
      Object.defineProperty(f, 'maskedMark', { value: true, enumerable: false, configurable: true });
    }
    if (!deep) f.note = f.note ? maskNote(m) + '. ' + f.note : maskNote(m);
  }

  // Deepest field whose bytes contain the mask; it and its descendants overlapping it are marked.
  function markFields(field, masks) {
    if (!field || !masks || !masks.length) return field;
    if (FieldOffsets && !isNum(field.offset)) {
      try { FieldOffsets.annotate(field, 0); } catch (e) { /* positions are optional */ }
    }
    masks.forEach(function (m) {
      const a = m.offset;
      const b = m.offset + Math.max(1, m.length);
      let best = null;
      (function walk(f) {
        if (isNum(f.offset) && isNum(f.length)) {
          const vo = isNum(f.valueOffset) ? f.valueOffset : f.offset;
          const ve = isNum(f.valueOffset) ? f.valueOffset + f.valueLength : f.offset + f.length;
          if (vo <= a && ve >= b) best = f;
          else if (f.offset > a || f.offset + f.length < b) return;
        }
        (f.children || []).forEach(walk);
      })(field);
      if (!best && m.tag) {
        (function walk(f) { if (!best && f.tag === m.tag) best = f; (f.children || []).forEach(walk); })(field);
      }
      if (!best) best = field;
      markOne(best, m, false);
      (function down(f) {
        (f.children || []).forEach(function (c) {
          const pos = isNum(c.offset) && isNum(c.length);
          // positioned children that overlap the mask, and derived ones (no position of their own)
          if (c.value !== undefined && (!pos || (c.offset < b && c.offset + c.length > a))) markOne(c, m, true);
          down(c);
        });
      })(best);
    });
    return field;
  }

  function notice(masks) {
    const n = masks.length;
    const short = masks.filter(function (m) { return m.padded > 0; }).length;
    return {
      name: 'Masked data',
      value: n + ' masked value' + (n === 1 ? '' : 's') + (short ? ', ' + short + ' shorter than declared' : ''),
      severity: 'warn',
      note: 'The input hides some digits with X. They are decoded as 0' +
        (short ? ', and where a mask is shorter than the declared length zero bytes are added so the rest still decodes' : '') +
        '. Values marked "Masked:" are not the real ones.',
    };
  }

  return {
    isMaskedHex: isMaskedHex, unmask: unmask, unmaskTlv: unmaskTlv, unmaskCommand: unmaskCommand,
    unmaskResponse: unmaskResponse, markFields: markFields, notice: notice, maskNote: maskNote,
  };
});
