/*
 * Byte positions for decoder Fields (see decode-util.js for the Field model).
 * Browser: window.FieldOffsets. Node: require('./field-offsets.js').
 *
 * The decoders describe fields by their raw bytes (`hex`) but not by where those
 * bytes sit in the input. annotate() recovers that by searching each child's
 * bytes inside its parent's bytes, and adds:
 *   offset, length            bytes covered by the field (for a TLV field: tag + length + value)
 *   valueOffset, valueLength  only for TLV fields whose `hex` is the value alone
 *   BitRow.offset             absolute offset of the byte a bitmap row describes
 * Fields that already carry numeric offset/length (e.g. Kaitai results) are left as they are.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.FieldOffsets = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const isNum = (v) => typeof v === 'number' && isFinite(v);
  const hasPos = (f) => isNum(f.offset) && isNum(f.length);
  const isHex = (h) => typeof h === 'string' && h.length % 2 === 0 && /^[0-9A-Fa-f]*$/.test(h);

  // indexOf restricted to even (byte) boundaries.
  function indexOfByte(hay, needle, from) {
    if (!needle) return -1;
    let i = hay.indexOf(needle, from);
    while (i !== -1 && i % 2) i = hay.indexOf(needle, i + 1);
    return i;
  }

  // BER length encodings a value of n bytes can have (definite forms only).
  function lengthForms(n) {
    const out = [];
    const h2 = (b) => (b < 16 ? '0' : '') + b.toString(16).toUpperCase();
    if (n < 0x80) out.push(h2(n));
    if (n < 0x100) out.push('81' + h2(n));
    if (n < 0x10000) out.push('82' + h2(n >> 8) + h2(n & 0xff));
    if (n < 0x1000000) out.push('83' + h2(n >> 16) + h2((n >> 8) & 0xff) + h2(n & 0xff));
    out.push('84' + h2((n >>> 24) & 0xff) + h2((n >> 16) & 0xff) + h2((n >> 8) & 0xff) + h2(n & 0xff));
    return out;
  }

  // Find field `f` inside `hay` starting at hex index `from`.
  // Returns { pos, len, vpos } in hex digits, or null.
  function locate(f, hay, from) {
    const v = f.hex.toUpperCase();
    if (f.tag && isHex(f.tag)) {
      const t = f.tag.toUpperCase();
      let best = null;
      for (const l of lengthForms(v.length / 2)) {
        const i = indexOfByte(hay, t + l + v, from);
        if (i !== -1 && (!best || i < best.pos)) best = { pos: i, len: t.length + l.length + v.length, vpos: i + t.length + l.length };
      }
      if (best) return best;
    }
    const i = indexOfByte(hay, v, from);
    return i === -1 ? null : { pos: i, len: v.length, vpos: -1 };
  }

  function annotateBits(f) {
    if (!f.bits || !hasPos(f)) return;
    const base = isNum(f.valueOffset) ? f.valueOffset : f.offset;
    for (const r of f.bits) if (r && isNum(r.byte) && !isNum(r.offset)) r.offset = base + r.byte - 1;
  }

  // Annotate `kids` against the parent bytes `hay` (uppercase hex) that start at absolute `base`.
  // state.cursor is the moving search position (hex digits) shared by siblings and by
  // the children of hex-less containers.
  function annotateKids(kids, hay, base, state) {
    for (const c of kids || []) {
      if (!c || typeof c !== 'object') continue;
      if (hasPos(c)) {
        state.cursor = Math.max(state.cursor, (c.offset - base + c.length) * 2);
        annotateTree(c);
        continue;
      }
      if (isHex(c.hex) && (c.hex.length || c.tag)) {
        let m = locate(c, hay, state.cursor);
        if (m) state.cursor = m.pos + m.len;
        else m = locate(c, hay, 0); // listed out of order: don't move the cursor
        if (m) {
          c.offset = base + m.pos / 2;
          c.length = m.len / 2;
          if (m.vpos >= 0 && m.vpos !== m.pos) {
            c.valueOffset = base + m.vpos / 2;
            c.valueLength = c.hex.length / 2;
          }
          annotateTree(c);
        }
        continue; // not found: a derived value, left without a position
      }
      if (!c.hex && c.children && c.children.length) {
        // Grouping node without bytes: its children live in the same parent.
        annotateKids(c.children, hay, base, state);
        spanOfChildren(c);
      }
    }
  }

  function spanOfChildren(c) {
    let lo = Infinity;
    let hi = -Infinity;
    for (const k of c.children) {
      if (k && hasPos(k)) { lo = Math.min(lo, k.offset); hi = Math.max(hi, k.offset + k.length); }
    }
    if (lo !== Infinity) { c.offset = lo; c.length = hi - lo; annotateBits(c); }
  }

  // f already has offset/length: annotate its bits and children.
  function annotateTree(f) {
    annotateBits(f);
    if (!f.children || !f.children.length) return;
    if (isHex(f.hex) && f.hex.length) {
      const base = isNum(f.valueOffset) ? f.valueOffset : f.offset;
      annotateKids(f.children, f.hex.toUpperCase(), base, { cursor: 0 });
    } else {
      for (const c of f.children) if (c && hasPos(c)) annotateTree(c);
    }
  }

  // Annotate one root field (or an array of roots, each starting at baseOffset).
  function annotate(field, baseOffset) {
    const base = isNum(baseOffset) ? baseOffset : 0;
    if (Array.isArray(field)) { field.forEach((f) => annotate(f, base)); return field; }
    if (!field || typeof field !== 'object') return field;
    if (!hasPos(field)) {
      if (isHex(field.hex)) {
        field.offset = base;
        field.length = field.hex.length / 2;
      } else if (field.children && field.children.length) {
        field.children.forEach((c) => annotate(c, base));
        spanOfChildren(field);
        return field;
      } else {
        return field;
      }
    }
    annotateTree(field);
    return field;
  }

  // Annotate sibling fields that together were decoded from `hex` (e.g. describeTlv(bytes)),
  // where the fields' own hex may be value-only.
  function annotateList(fields, hex, baseOffset) {
    const base = isNum(baseOffset) ? baseOffset : 0;
    annotateKids(fields, String(hex || '').toUpperCase(), base, { cursor: 0 });
    return fields;
  }

  // Depth-first, pre-order. fn(field, path) where path is root-first and ends with field.
  // Return false from fn to skip a field's children.
  function walk(field, fn, path) {
    const p = path || [];
    if (Array.isArray(field)) { for (const f of field) walk(f, fn, p); return; }
    if (!field || typeof field !== 'object') return;
    const here = p.concat([field]);
    if (fn(field, here) === false) return;
    for (const c of field.children || []) walk(c, fn, here);
  }

  const contains = (f, off) => hasPos(f) && off >= f.offset && off < f.offset + Math.max(f.length, 0);

  // Path (root first) of the fields containing byte `offset`, ending with the deepest one;
  // [] when no field contains it. Accepts one root or an array of roots.
  function findDeepest(field, offset) {
    const roots = Array.isArray(field) ? field : [field];
    let best = [];
    function visit(f, path) {
      const here = path.concat([f]);
      if (contains(f, offset) && here.length > best.length) best = here;
      for (const c of f.children || []) {
        // Containers without a position may still hold positioned children.
        if (c && typeof c === 'object' && (contains(c, offset) || !hasPos(c))) visit(c, here);
      }
    }
    for (const r of roots) {
      if (!r || typeof r !== 'object') continue;
      visit(r, []);
      if (best.length) break;
    }
    return best;
  }

  return { annotate, annotateList, findDeepest, walk, lengthForms };
});
