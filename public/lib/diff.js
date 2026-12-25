/*
 * Byte-level diff of two Uint8Arrays.
 * Browser: window.ByteDiff. Node: require('./diff.js').
 *
 *   const r = ByteDiff.diff(a, b, {
 *     mode: 'aligned',      // 'aligned' (Myers O(ND), default) or 'positional' (same offsets)
 *     maxD: 2000,           // edit-distance limit for the aligned mode
 *     maxWork: 200000000,   // limit on the aligned search's inner-loop steps
 *   });
 *   r.ops:   [{ kind: 'equal' | 'replace' | 'insert' | 'delete', aStart, aLen, bStart, bLen }]
 *            in order; together they cover all of A and all of B. 'replace' has aLen === bLen;
 *            'insert' has aLen 0, 'delete' has bLen 0.
 *   r.stats: { equal, changed, inserted, deleted, differences, firstDiff: { a, b } | null }
 *   r.mode:  the mode used; r.fallback: why an aligned compare fell back to positional ('' if not);
 *   r.identical, r.aLength, r.bLength, r.editDistance (aligned mode, inserted + deleted bytes
 *   of the edit script, where a replace counts once on each side).
 *
 * The aligned mode trims the common prefix and suffix, then runs Myers' greedy O((N+M)·D)
 * algorithm on the rest, keeping only the band of each V array (O(D²) integers in total).
 * When D exceeds maxD or the work exceeds maxWork it gives up and compares positionally,
 * so time and memory stay bounded for large, very different inputs. No O(N·M) tables.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.ByteDiff = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const DEFAULT_MAX_D = 2000;
  const DEFAULT_MAX_WORK = 200000000;

  function asBytes(x) {
    if (x instanceof Uint8Array) return x;
    if (x instanceof ArrayBuffer) return new Uint8Array(x);
    if (ArrayBuffer.isView(x)) return new Uint8Array(x.buffer, x.byteOffset, x.byteLength);
    return new Uint8Array(x || 0);
  }

  // Appends an op, merging with the previous one when it has the same kind.
  function push(ops, kind, aStart, aLen, bStart, bLen) {
    if (aLen === 0 && bLen === 0) return;
    const last = ops[ops.length - 1];
    if (last && last.kind === kind && last.aStart + last.aLen === aStart && last.bStart + last.bLen === bStart) {
      last.aLen += aLen;
      last.bLen += bLen;
      return;
    }
    ops.push({ kind, aStart, aLen, bStart, bLen });
  }

  // A run of dc deleted A bytes and ic inserted B bytes with no equal bytes in between.
  function pushChange(ops, aStart, dc, bStart, ic) {
    const r = Math.min(dc, ic);
    push(ops, 'replace', aStart, r, bStart, r);
    if (dc > r) push(ops, 'delete', aStart + r, dc - r, bStart + r, 0);
    if (ic > r) push(ops, 'insert', aStart + r, 0, bStart + r, ic - r);
  }

  function positionalOps(a, b) {
    const ops = [];
    const n = Math.min(a.length, b.length);
    let i = 0;
    while (i < n) {
      const same = a[i] === b[i];
      let j = i + 1;
      while (j < n && (a[j] === b[j]) === same) j++;
      push(ops, same ? 'equal' : 'replace', i, j - i, i, j - i);
      i = j;
    }
    if (a.length > n) push(ops, 'delete', n, a.length - n, n, 0);
    if (b.length > n) push(ops, 'insert', n, 0, n, b.length - n);
    return ops;
  }

  // Myers' greedy forward search on a[aS..aE) vs b[bS..bE). Returns ops (absolute offsets) or null.
  function myers(a, aS, aE, b, bS, bE, maxD, maxWork) {
    const N = aE - aS;
    const M = bE - bS;
    const out = [];
    if (N === 0 && M === 0) return { ops: out, d: 0 };
    if (N === 0) { push(out, 'insert', aS, 0, bS, M); return { ops: out, d: M }; }
    if (M === 0) { push(out, 'delete', aS, N, bS, 0); return { ops: out, d: N }; }
    const MAX = Math.min(N + M, maxD);
    const off = MAX + 1;
    const V = new Int32Array(2 * MAX + 3);
    const trace = []; // trace[d] = V[-d..d] after step d
    let work = 0;
    let D = -1;
    outer:
    for (let d = 0; d <= MAX; d++) {
      for (let k = -d; k <= d; k += 2) {
        let x;
        if (k === -d || (k !== d && V[off + k - 1] < V[off + k + 1])) x = V[off + k + 1];
        else x = V[off + k - 1] + 1;
        let y = x - k;
        const x0 = x;
        while (x < N && y < M && a[aS + x] === b[bS + y]) { x++; y++; }
        work += 1 + (x - x0);
        V[off + k] = x;
        if (x >= N && y >= M) {
          trace.push(V.slice(off - d, off + d + 1));
          D = d;
          break outer;
        }
      }
      trace.push(V.slice(off - d, off + d + 1));
      if (work > maxWork) return null;
    }
    if (D < 0) return null;

    // Backtrack into reversed edit steps: ['E', len] | ['D'] | ['I'] with the position before the step.
    const steps = []; // [type, x, y, len]: type 0 equal run starting at (x,y) of len; 1 delete a[x]; 2 insert b[y]
    let x = N;
    let y = M;
    for (let d = D; d > 0; d--) {
      const prev = trace[d - 1];
      const get = (kk) => prev[kk + d - 1];
      const k = x - y;
      let prevK;
      if (k === -d || (k !== d && get(k - 1) < get(k + 1))) prevK = k + 1;
      else prevK = k - 1;
      const px = get(prevK);
      const py = px - prevK;
      const mx = prevK === k + 1 ? px : px + 1; // point after the single edit
      const my = mx - k;
      if (x > mx) steps.push([0, mx, my, x - mx]);
      if (prevK === k + 1) steps.push([2, px, py, 1]);
      else steps.push([1, px, py, 1]);
      x = px;
      y = py;
    }
    if (x > 0) steps.push([0, 0, 0, x]);
    steps.reverse();

    let dc = 0;
    let ic = 0;
    let gA = 0;
    let gB = 0;
    for (const s of steps) {
      if (s[0] === 0) {
        if (dc || ic) { pushChange(out, aS + gA, dc, bS + gB, ic); dc = ic = 0; }
        push(out, 'equal', aS + s[1], s[3], bS + s[2], s[3]);
      } else {
        if (!dc && !ic) { gA = s[1]; gB = s[2]; }
        if (s[0] === 1) dc++; else ic++;
      }
    }
    if (dc || ic) pushChange(out, aS + gA, dc, bS + gB, ic);
    return { ops: out, d: D };
  }

  function stats(ops) {
    const s = { equal: 0, changed: 0, inserted: 0, deleted: 0, differences: 0, firstDiff: null };
    for (const o of ops) {
      if (o.kind === 'equal') { s.equal += o.aLen; continue; }
      s.differences++;
      if (!s.firstDiff) s.firstDiff = { a: o.aStart, b: o.bStart };
      if (o.kind === 'replace') s.changed += o.aLen;
      else if (o.kind === 'insert') s.inserted += o.bLen;
      else s.deleted += o.aLen;
    }
    return s;
  }

  function diff(aIn, bIn, options) {
    const opts = options || {};
    const a = asBytes(aIn);
    const b = asBytes(bIn);
    const t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
    const maxD = opts.maxD > 0 ? opts.maxD | 0 : DEFAULT_MAX_D;
    const maxWork = opts.maxWork > 0 ? opts.maxWork : DEFAULT_MAX_WORK;
    let mode = opts.mode === 'positional' ? 'positional' : 'aligned';
    let fallback = '';
    let ops = null;
    let editDistance = null;

    if (mode === 'aligned') {
      const n = Math.min(a.length, b.length);
      let p = 0;
      while (p < n && a[p] === b[p]) p++;
      let s = 0;
      while (s < n - p && a[a.length - 1 - s] === b[b.length - 1 - s]) s++;
      const mid = myers(a, p, a.length - s, b, p, b.length - s, maxD, maxWork);
      if (mid) {
        ops = [];
        push(ops, 'equal', 0, p, 0, p);
        for (const o of mid.ops) push(ops, o.kind, o.aStart, o.aLen, o.bStart, o.bLen);
        push(ops, 'equal', a.length - s, s, b.length - s, s);
        editDistance = mid.d;
      } else {
        mode = 'positional';
        fallback = 'The inputs differ too much to align within the limit (' + maxD +
          ' inserted / deleted bytes); they were compared byte by byte at the same offsets instead.';
      }
    }
    if (!ops) ops = positionalOps(a, b);
    const st = stats(ops);
    const t1 = typeof performance !== 'undefined' ? performance.now() : Date.now();
    return {
      ops, stats: st, mode, fallback, editDistance,
      identical: st.differences === 0,
      aLength: a.length, bLength: b.length,
      timeMs: t1 - t0,
    };
  }

  // Rebuilds B from A and the ops (B supplies replaced / inserted bytes); used by tests and as a check.
  function apply(aIn, bIn, ops) {
    const a = asBytes(aIn);
    const b = asBytes(bIn);
    let len = 0;
    for (const o of ops) len += o.bLen;
    const out = new Uint8Array(len);
    let pos = 0;
    let ai = 0;
    for (const o of ops) {
      if (o.aStart !== ai) throw new Error('ops are not contiguous in A at ' + ai);
      if (o.bStart !== pos) throw new Error('ops are not contiguous in B at ' + pos);
      if (o.kind === 'equal') {
        if (o.aLen !== o.bLen) throw new Error('equal op with different lengths');
        out.set(a.subarray(o.aStart, o.aStart + o.aLen), pos);
      } else if (o.kind === 'replace' || o.kind === 'insert') {
        out.set(b.subarray(o.bStart, o.bStart + o.bLen), pos);
      }
      pos += o.bLen;
      ai += o.aLen;
    }
    if (ai !== a.length) throw new Error('ops do not cover A');
    return out;
  }

  return { diff, apply, DEFAULT_MAX_D, DEFAULT_MAX_WORK };
});
