/*
 * Read-only, virtualised hex viewer with range highlights.
 * Browser: window.HexView.
 *
 *   const hv = HexView.create(container, {
 *     bytesPerRow: 16,          // 8 is used automatically while a 16-byte row does not fit (~560-630px)
 *     autoNarrow: true,         // set false to always use bytesPerRow
 *     label: 'Bytes',           // accessible name
 *     onHover: (offset|null) => {},   // pointer over a byte, or keyboard cursor moved
 *     onSelect: (offset) => {},       // click / Enter / Space on a byte
 *   });
 *   hv.setBytes(uint8array);
 *   hv.highlight([{ start, end, cls }]);  // end exclusive. cls: 'hl-primary' | 'hl-secondary' | 'hl-hover' | 'hl-hover-anc'.
 *                                         // Replaces earlier ranges of the same cls; an empty array for a cls is
 *                                         // done with hv.clearHighlight(cls) (or highlight([{cls, start:0, end:0}])).
 *   hv.scrollTo(offset);
 *   hv.setCursor(offset); hv.getCursor();
 *   hv.destroy();
 *
 * Only the rows in view (plus a small buffer) exist in the DOM. Rows have a fixed height and a
 * spacer gives the scroller its full height; very large buffers scale the scroll range so the
 * spacer stays under browser element-size limits. Content is built with textContent only.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.HexView = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const ROW_H = 20; // px, must match .hv-row in style.css
  const BUFFER_ROWS = 6;
  const MAX_SPACER = 8000000; // px; beyond this the scroll position is scaled
  const NARROW = 560;
  const HEX = [];
  for (let i = 0; i < 256; i++) HEX.push((i < 16 ? '0' : '') + i.toString(16).toUpperCase());
  const ASC = [];
  for (let i = 0; i < 256; i++) ASC.push(i >= 0x20 && i < 0x7f ? String.fromCharCode(i) : '.');
  const CLASSES = ['hl-secondary', 'hl-primary', 'hl-hover-anc', 'hl-hover'];
  let uid = 0;

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }

  function create(container, options) {
    const opts = options || {};
    const id = 'hv' + (++uid);
    let bytes = new Uint8Array(0);
    let bpr = 16;
    let cursor = 0;
    let hoverOff = null;
    const ranges = {}; // cls -> [{start, end}]
    let rows = []; // pooled row elements
    let firstRow = 0;
    let destroyed = false;

    const rootEl = el('div', 'hv');
    const head = el('div', 'hv-row hv-head');
    head.setAttribute('aria-hidden', 'true');
    const scroller = el('div', 'hv-scroll');
    scroller.tabIndex = 0;
    scroller.setAttribute('role', 'group');
    scroller.setAttribute('aria-roledescription', 'hex viewer');
    scroller.setAttribute('aria-label', (opts.label || 'Bytes') +
      '. Arrow keys move, Page Up / Page Down scroll, Enter selects the field at the cursor.');
    scroller.setAttribute('aria-describedby', id + '-live');
    const spacer = el('div', 'hv-spacer');
    const layer = el('div', 'hv-layer');
    const empty = el('div', 'hv-empty muted', 'No bytes.');
    const probe = el('span', 'hv-probe', '0000000000');
    probe.setAttribute('aria-hidden', 'true');
    const live = el('div', 'hv-sr');
    live.id = id + '-live';
    live.setAttribute('aria-live', 'polite');
    spacer.appendChild(layer);
    scroller.append(spacer, empty);
    rootEl.append(head, scroller, live, probe);
    container.appendChild(rootEl);

    function totalRows() { return Math.ceil(bytes.length / bpr); }
    function viewH() { return scroller.clientHeight || ROW_H * 10; }
    function spacerH() { return Math.min(totalRows() * ROW_H, MAX_SPACER); }
    // Fractional top row for a scrollTop (exact 1 px = 1 px when not scaled).
    function rowAt(scrollTop) {
      const range = spacerH() - viewH();
      const rowsRange = totalRows() - viewH() / ROW_H;
      if (range <= 0 || rowsRange <= 0) return 0;
      if (totalRows() * ROW_H <= MAX_SPACER) return scrollTop / ROW_H;
      return Math.min(rowsRange, (scrollTop / range) * rowsRange);
    }
    function scrollTopFor(row) {
      if (totalRows() * ROW_H <= MAX_SPACER) return row * ROW_H;
      const range = spacerH() - viewH();
      const rowsRange = totalRows() - viewH() / ROW_H;
      return rowsRange > 0 ? (row / rowsRange) * range : 0;
    }

    function buildHead() {
      head.textContent = '';
      head.appendChild(el('span', 'hv-off', 'Offset'));
      const hx = el('span', 'hv-hex');
      for (let c = 0; c < bpr; c++) hx.appendChild(el('span', 'hv-b', HEX[c]));
      head.append(hx, el('span', 'hv-asc', 'ASCII'));
    }

    function makeRow() {
      const r = el('div', 'hv-row');
      r.style.height = ROW_H + 'px';
      const off = el('span', 'hv-off');
      const hx = el('span', 'hv-hex');
      const asc = el('span', 'hv-asc');
      r._b = [];
      r._c = [];
      for (let c = 0; c < bpr; c++) {
        const b = el('span', 'hv-b');
        b._col = c;
        hx.appendChild(b);
        r._b.push(b);
        const a = el('span', 'hv-c');
        a._col = c;
        asc.appendChild(a);
        r._c.push(a);
      }
      r.append(off, hx, asc);
      r._off = off;
      r._row = -1;
      return r;
    }

    function resetPool() {
      layer.textContent = '';
      rows = [];
      buildHead();
    }

    function classFor(i) {
      let cls = '';
      for (const k of CLASSES) {
        const list = ranges[k];
        if (!list) continue;
        for (const r of list) {
          if (i >= r.start && i < r.end) {
            cls += ' ' + k;
            if (i === r.start) cls += ' ' + k + '-s';
            if (i === r.end - 1) cls += ' ' + k + '-e';
            break;
          }
        }
      }
      if (i === cursor) cls += ' hv-cur';
      return cls;
    }

    function fillRow(r, row) {
      r._row = row;
      const start = row * bpr;
      r._off.textContent = start.toString(16).toUpperCase().padStart(8, '0');
      for (let c = 0; c < bpr; c++) {
        const i = start + c;
        const b = r._b[c];
        const a = r._c[c];
        if (i < bytes.length) {
          const v = bytes[i];
          b.textContent = HEX[v];
          a.textContent = ASC[v];
          const cls = classFor(i);
          b.className = 'hv-b' + cls;
          a.className = 'hv-c' + cls;
          b._i = a._i = i;
        } else {
          b.textContent = '  ';
          a.textContent = ' ';
          b.className = 'hv-b pad';
          a.className = 'hv-c pad';
          b._i = a._i = -1;
        }
      }
    }

    function render(force) {
      if (destroyed) return;
      empty.hidden = bytes.length > 0;
      const n = totalRows();
      spacer.style.height = spacerH() + 'px';
      const top = rowAt(scroller.scrollTop);
      const vis = Math.ceil(viewH() / ROW_H) + 1;
      const want = Math.min(n, vis + 2 * BUFFER_ROWS);
      while (rows.length < want) { const r = makeRow(); rows.push(r); layer.appendChild(r); }
      while (rows.length > want) rows.pop().remove();
      const first = Math.max(0, Math.min(n - want, Math.floor(top) - BUFFER_ROWS));
      firstRow = first;
      // Rows are positioned relative to the current scrollTop so scaled scrolling still lines up.
      const y = scroller.scrollTop - (top - first) * ROW_H;
      layer.style.transform = 'translateY(' + Math.round(y) + 'px)';
      for (let k = 0; k < rows.length; k++) {
        const row = first + k;
        if (force || rows[k]._row !== row) fillRow(rows[k], row);
      }
    }

    function repaintClasses() {
      for (const r of rows) {
        if (r._row < 0) continue;
        const start = r._row * bpr;
        for (let c = 0; c < bpr; c++) {
          const i = start + c;
          if (i >= bytes.length) break;
          const cls = classFor(i);
          r._b[c].className = 'hv-b' + cls;
          r._c[c].className = 'hv-c' + cls;
        }
      }
    }

    // Width a row of n bytes needs: offset + gaps + hex (3ch each, +1ch middle gap) + ASCII, plus padding.
    function rowWidth(n) {
      const cw = probe.getBoundingClientRect().width / 10;
      return cw > 0 ? (8 + 4 + n * 4 + (n > 8 ? 1 : 0)) * cw + 24 : 0;
    }
    function pickBpr() {
      const base = opts.bytesPerRow > 0 ? opts.bytesPerRow | 0 : 16;
      const w = container.clientWidth;
      if (opts.autoNarrow === false || w <= 0 || base <= 8) return base;
      return w < Math.max(NARROW, rowWidth(base)) ? 8 : base;
    }

    function relayout() {
      const nb = pickBpr();
      if (nb !== bpr) {
        const keep = firstRow * bpr;
        bpr = nb;
        rootEl.classList.toggle('hv-narrow', bpr <= 8);
        resetPool();
        scroller.scrollTop = scrollTopFor(Math.floor(keep / bpr));
        render(true);
      } else {
        render(false);
      }
    }

    function scrollTo(offset) {
      if (!bytes.length) return;
      const o = Math.max(0, Math.min(bytes.length - 1, offset | 0));
      const row = Math.floor(o / bpr);
      const top = rowAt(scroller.scrollTop);
      const visRows = viewH() / ROW_H;
      if (row >= Math.ceil(top) && row + 1 <= top + visRows - 0.01) return; // already fully visible
      const target = Math.max(0, row - Math.floor(visRows / 3));
      scroller.scrollTop = scrollTopFor(target);
      render(false);
    }

    function describe(i) {
      if (i < 0 || i >= bytes.length) return '';
      const v = bytes[i];
      return 'Offset 0x' + i.toString(16).toUpperCase() + ' (' + i + '), byte ' + HEX[v] +
        (v >= 0x20 && v < 0x7f ? ' "' + ASC[v] + '"' : '');
    }

    function setCursor(i, announce) {
      if (!bytes.length) return;
      cursor = Math.max(0, Math.min(bytes.length - 1, i));
      repaintClasses();
      scrollTo(cursor);
      if (announce) live.textContent = describe(cursor);
    }

    // ---- events ----
    function cellOf(t) {
      while (t && t !== layer) {
        if (typeof t._i === 'number') return t._i;
        t = t.parentNode;
      }
      return -1;
    }
    function setHover(i) {
      const v = i >= 0 ? i : null;
      if (v === hoverOff) return;
      hoverOff = v;
      if (opts.onHover) opts.onHover(v);
    }
    const onMove = (e) => setHover(cellOf(e.target));
    const onLeave = () => setHover(-1);
    const onClick = (e) => {
      const i = cellOf(e.target);
      if (i < 0) return;
      cursor = i;
      repaintClasses();
      live.textContent = describe(i);
      if (opts.onSelect) opts.onSelect(i);
    };
    const onKey = (e) => {
      if (!bytes.length || e.altKey) return;
      const k = e.key;
      const page = Math.max(1, Math.floor(viewH() / ROW_H) - 1) * bpr;
      let n = null;
      if (k === 'ArrowLeft') n = cursor - 1;
      else if (k === 'ArrowRight') n = cursor + 1;
      else if (k === 'ArrowUp') n = cursor - bpr;
      else if (k === 'ArrowDown') n = cursor + bpr;
      else if (k === 'PageUp') n = cursor - page;
      else if (k === 'PageDown') n = cursor + page;
      else if (k === 'Home') n = e.ctrlKey || e.metaKey ? 0 : cursor - (cursor % bpr);
      else if (k === 'End') n = e.ctrlKey || e.metaKey ? bytes.length - 1 : cursor - (cursor % bpr) + bpr - 1;
      else if (k === 'Enter' || k === ' ') {
        e.preventDefault();
        if (opts.onSelect) opts.onSelect(cursor);
        return;
      } else return;
      e.preventDefault();
      setCursor(n, true);
      hoverOff = cursor;
      if (opts.onHover) opts.onHover(cursor);
    };
    const onFocus = () => { repaintClasses(); };
    const onBlur = () => {
      if (hoverOff !== null && !rootEl.matches(':hover')) setHover(-1);
    };
    let raf = 0;
    const onScroll = () => {
      if (raf) return;
      raf = requestAnimationFrame(() => { raf = 0; render(false); });
    };

    layer.addEventListener('mousemove', onMove);
    layer.addEventListener('mouseleave', onLeave);
    layer.addEventListener('click', onClick);
    scroller.addEventListener('keydown', onKey);
    scroller.addEventListener('focus', onFocus);
    scroller.addEventListener('blur', onBlur);
    scroller.addEventListener('scroll', onScroll, { passive: true });
    let ro = null;
    if (typeof ResizeObserver !== 'undefined') {
      ro = new ResizeObserver(() => relayout());
      ro.observe(container);
      ro.observe(scroller);
    }

    bpr = pickBpr();
    rootEl.classList.toggle('hv-narrow', bpr <= 8);
    resetPool();
    render(true);

    return {
      setBytes(u8) {
        bytes = u8 instanceof Uint8Array ? u8 : new Uint8Array(u8 || 0);
        cursor = 0;
        hoverOff = null;
        for (const k of Object.keys(ranges)) delete ranges[k];
        scroller.scrollTop = 0;
        bpr = pickBpr();
        rootEl.classList.toggle('hv-narrow', bpr <= 8);
        resetPool();
        render(true);
      },
      getBytes() { return bytes; },
      highlight(list) {
        const touched = new Set();
        for (const r of list || []) {
          if (!r || CLASSES.indexOf(r.cls) === -1) continue;
          if (!touched.has(r.cls)) { touched.add(r.cls); ranges[r.cls] = []; }
          const s = Math.max(0, r.start | 0);
          const e = Math.min(bytes.length, r.end | 0);
          if (e > s) ranges[r.cls].push({ start: s, end: e });
        }
        repaintClasses();
      },
      clearHighlight(cls) {
        if (cls) delete ranges[cls];
        else for (const k of Object.keys(ranges)) delete ranges[k];
        repaintClasses();
      },
      scrollTo,
      setCursor(i) { setCursor(i, false); },
      getCursor() { return cursor; },
      focus() { scroller.focus(); },
      element: rootEl,
      destroy() {
        destroyed = true;
        if (ro) ro.disconnect();
        if (raf) cancelAnimationFrame(raf);
        layer.removeEventListener('mousemove', onMove);
        layer.removeEventListener('mouseleave', onLeave);
        layer.removeEventListener('click', onClick);
        scroller.removeEventListener('keydown', onKey);
        scroller.removeEventListener('focus', onFocus);
        scroller.removeEventListener('blur', onBlur);
        scroller.removeEventListener('scroll', onScroll);
        rootEl.remove();
      },
    };
  }

  return { create, ROW_HEIGHT: ROW_H };
});
