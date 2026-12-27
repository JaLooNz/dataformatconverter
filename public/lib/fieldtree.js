/*
 * Collapsible, keyboard accessible tree for the decoder Field model (see decode-util.js).
 * Browser: window.FieldTree (uses window.FieldOffsets for byte lookups).
 *
 *   const t = FieldTree.render(container, fields, {
 *     showUnsetBits: false,          // bitmap rows that are 0 are hidden unless true
 *     openDepth: 4,                  // nodes shallower than this start expanded
 *     separateRoots: false,          // true: every top-level field has its own byte space (a trace)
 *     label: 'Decoded fields',       // accessible name of the tree
 *     onSelect: (field, path) => {}, // path = root-first array ending with field
 *     onHover: (field|null, info) => {},  // info.offset is set when hovering a bitmap row (its byte)
 *   });
 *   t.select(field, { silent, focus })  // selects, expands its parents, scrolls it into view; fires onSelect unless silent
 *   t.selectByOffset(offset, root?)     // -> field|null; deepest field containing the byte (within `root`, or the
 *                                       //    selected field's root when separateRoots)
 *   t.hoverByOffset(offset|null, root?) // -> path array; marks the deepest field (and its ancestors fainter)
 *   t.selected() -> field|null, t.pathOf(field) -> path, t.destroy()
 *   t.byId(id) -> field|null            // field with Field.id === id
 *   t.follow(field) -> target|null      // follows field.link (as the link button / Enter do)
 *   t.back() -> field|null              // returns to where the last followed link started (Alt+Left)
 *   t.fieldOf(element) -> field|null    // field of the tree item containing element (e.g. a context menu target)
 *   t.setExpanded(field, on)            // expands / collapses a field that has children or bits
 *   t.collapseSiblings(field) -> n      // collapses the field's expanded siblings; returns how many
 *
 * Links (Field.id / Field.link = { to: id, label }, docs/DECODER-CONTRACT.md): a field with a link gets a
 * small button in its row (text = label, accessible name "Go to <label>"). Clicking it, or Enter on the
 * focused tree item, selects the target (expanding its parents, scrolling to it, focusing it and firing
 * onSelect, so its bytes are highlighted as for any selection). The target row then shows a "Back"
 * button; Alt+Left goes back as well. The buttons are not Tab stops (tabindex -1), so the tree keeps
 * one Tab stop; the tree item carries aria-keyshortcuts. A link to an id that is not in the tree is
 * shown as plain text. Tree items of fields with an id carry data-field-id.
 *
 * DOM is built with textContent only.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory(require('./field-offsets.js'));
  else root.FieldTree = factory(root.FieldOffsets);
})(typeof self !== 'undefined' ? self : this, function (FO) {
  'use strict';

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }

  const isNum = (v) => typeof v === 'number' && isFinite(v);
  function spanText(f) {
    if (!isNum(f.offset) || !isNum(f.length)) return '';
    const s = 'Bytes ' + f.offset + (f.length > 1 ? '–' + (f.offset + f.length - 1) : '') +
      ' (0x' + f.offset.toString(16).toUpperCase() + ', ' + f.length + ' byte' + (f.length === 1 ? '' : 's') + ')';
    return s;
  }

  function render(container, fields, options) {
    const opts = options || {};
    const list = Array.isArray(fields) ? fields : fields ? [fields] : [];
    const openDepth = isNum(opts.openDepth) ? opts.openDepth : 4;
    const nodes = new Map(); // field -> li
    const parents = new Map(); // field -> parent field
    let sel = null;
    let hoverEls = [];
    let hovered = null;
    const ids = new Map(); // Field.id -> field
    const backStack = []; // [{ from: field, to: field }]
    let backBtn = null;

    container.textContent = '';
    const tree = el('ul', 'ft-tree');
    tree.setAttribute('role', 'tree');
    tree.setAttribute('aria-label', opts.label || 'Decoded fields');

    function renderBits(bits) {
      const t = el('table', 'bits');
      let lastByte = 0;
      for (const b of bits) {
        const single = b.mask && (b.mask & (b.mask - 1)) === 0;
        const show = opts.showUnsetBits || (b.rfu ? b.value !== 0 : (b.set || !single));
        if (!show) continue;
        const tr = el('tr', (b.set ? 'on' : 'off') + (b.rfu ? ' rfu' : '') + (b.rfu && b.value ? ' warn' : ''));
        if (isNum(b.offset)) tr._byteOffset = b.offset;
        tr.appendChild(el('td', 'bbyte', b.byte !== lastByte ? 'Byte ' + b.byte : ''));
        lastByte = b.byte;
        tr.appendChild(el('td', 'bpat', b.pattern));
        tr.appendChild(el('td', 'btext', b.text || (b.rfu ? 'RFU' : '')));
        t.appendChild(tr);
      }
      return t;
    }

    function renderList(fs, depth, parent) {
      const ul = el('ul', 'ft-group');
      ul.setAttribute('role', 'group');
      for (const f of fs) {
        if (!f || typeof f !== 'object') continue;
        if (parent) parents.set(f, parent);
        ul.appendChild(renderField(f, depth));
      }
      return ul;
    }

    function renderField(f, depth) {
      const li = el('li', 'ft-item' + (f.severity ? ' sev-' + f.severity : ''));
      li.setAttribute('role', 'treeitem');
      li.setAttribute('aria-level', String(depth + 1));
      li.setAttribute('aria-selected', 'false');
      li.tabIndex = -1;
      li._field = f;
      nodes.set(f, li);
      if (typeof f.id === 'string' && f.id && !ids.has(f.id)) { ids.set(f.id, f); li.dataset.fieldId = f.id; }
      const kids = (f.children || []).filter((c) => c && typeof c === 'object');
      const collapsible = kids.length > 0 || (f.bits && f.bits.length > 0);
      const row = el('div', 'ft-row');
      const tog = el('span', 'ft-toggle');
      tog.setAttribute('aria-hidden', 'true');
      row.appendChild(tog);
      const head = el('span', 'fnode');
      head.appendChild(el('span', 'fname', f.name));
      if (f.tag) head.appendChild(el('span', 'ftag', f.tag));
      if (f.value) head.appendChild(el('span', 'fval', f.value));
      if (f.hex && f.hex !== f.value) {
        head.appendChild(el('code', 'fhex', f.hex.length > 96 ? f.hex.slice(0, 96) + '… (' + f.hex.length / 2 + ' bytes)' : f.hex));
      }
      row.appendChild(head);
      if (f.link && typeof f.link === 'object' && typeof f.link.to === 'string') {
        row.appendChild(linkButton(f.link));
        li.setAttribute('aria-keyshortcuts', 'Enter');
      }
      const st = spanText(f);
      if (st) row.title = st;
      li.appendChild(row);
      const body = collapsible ? el('div', 'ft-body') : li;
      if (f.note) body.appendChild(el('div', 'fnote', f.note));
      if (f.bits && f.bits.length) body.appendChild(renderBits(f.bits));
      if (kids.length) body.appendChild(renderList(kids, depth + 1, f));
      if (collapsible) {
        li.appendChild(body);
        li._body = body;
        setExpanded(li, depth < openDepth);
      }
      return li;
    }

    function linkText(link) { return String(link.label || ('to ' + link.to)).replace(/^\s*(→|->)\s*/, ''); }
    function linkButton(link) {
      const b = el('button', 'ft-link');
      b.type = 'button';
      b.tabIndex = -1;
      b.appendChild(el('span', 'ft-link-arrow', '→ ')).setAttribute('aria-hidden', 'true');
      b.appendChild(el('span', 'visually-hidden', 'Go to '));
      b.appendChild(document.createTextNode(linkText(link)));
      b.title = 'Go to ' + linkText(link) + ' (Enter)';
      return b;
    }
    // A link whose target is not in this tree becomes plain text.
    function checkLinks() {
      for (const b of tree.querySelectorAll('button.ft-link')) {
        const li = itemOf(b);
        const f = li && li._field;
        if (f && f.link && ids.has(f.link.to)) continue;
        const s = el('span', 'ft-link-dead', linkText(f.link) + ' (not in this view)');
        b.replaceWith(s);
        if (li) li.removeAttribute('aria-keyshortcuts');
      }
    }
    function linkTarget(f) { return f && f.link && typeof f.link.to === 'string' ? ids.get(f.link.to) || null : null; }
    function clearBack() {
      if (!backBtn) return;
      const li = itemOf(backBtn);
      backBtn.remove();
      backBtn = null;
      if (li) { if (li._field && linkTarget(li._field)) li.setAttribute('aria-keyshortcuts', 'Enter'); else li.removeAttribute('aria-keyshortcuts'); }
    }
    function follow(f) {
      const t = linkTarget(f);
      if (!t || !nodes.get(t)) return null;
      backStack.push({ from: f, to: t });
      if (backStack.length > 50) backStack.shift();
      clearBack();
      select(t, { focus: true });
      const li = nodes.get(t);
      const b = el('button', 'ft-back');
      b.type = 'button';
      b.tabIndex = -1;
      b.appendChild(el('span', 'ft-link-arrow', '← ')).setAttribute('aria-hidden', 'true');
      b.appendChild(document.createTextNode('Back'));
      b.appendChild(el('span', 'visually-hidden', ' to ' + (f.name || 'the previous field')));
      b.title = 'Back to ' + (f.name || 'the previous field') + ' (Alt+Left)';
      li.firstChild.appendChild(b);
      backBtn = b;
      li.setAttribute('aria-keyshortcuts', (linkTarget(t) ? 'Enter ' : '') + 'Alt+ArrowLeft');
      return t;
    }
    function back() {
      const e = backStack.pop();
      clearBack();
      if (!e || !nodes.get(e.from)) return null;
      return select(e.from, { focus: true });
    }

    function setExpanded(li, on) {
      if (!li._body) return;
      li.setAttribute('aria-expanded', on ? 'true' : 'false');
      li._body.hidden = !on;
    }
    const isExpanded = (li) => li.getAttribute('aria-expanded') === 'true';

    for (const f of list) if (f && typeof f === 'object') tree.appendChild(renderField(f, 0));
    container.appendChild(tree);
    const firstItem = tree.querySelector('[role=treeitem]');
    if (firstItem) firstItem.tabIndex = 0;

    function pathOf(f) {
      const p = [];
      for (let x = f; x; x = parents.get(x)) p.unshift(x);
      return p;
    }
    function rootOf(f) { const p = pathOf(f); return p[0] || null; }

    function setTabStop(li) {
      tree.querySelectorAll('[role=treeitem][tabindex="0"]').forEach((x) => { x.tabIndex = -1; });
      li.tabIndex = 0;
    }

    function select(f, o) {
      const so = o || {};
      const li = f && nodes.get(f);
      if (!li) return null;
      if (sel && nodes.get(sel)) {
        const old = nodes.get(sel);
        old.classList.remove('ft-selected');
        old.setAttribute('aria-selected', 'false');
      }
      sel = f;
      for (let p = parents.get(f); p; p = parents.get(p)) setExpanded(nodes.get(p), true);
      li.classList.add('ft-selected');
      li.setAttribute('aria-selected', 'true');
      setTabStop(li);
      const row = li.firstChild;
      if (so.focus) li.focus({ preventScroll: true });
      if (row && row.scrollIntoView && so.scroll !== false) row.scrollIntoView({ block: 'nearest' });
      if (!so.silent && opts.onSelect) opts.onSelect(f, pathOf(f));
      return f;
    }

    function scopeFor(root) {
      if (root) return [root];
      if (!opts.separateRoots) return list;
      return [sel ? rootOf(sel) : list[0]].filter(Boolean);
    }

    function clearHover() {
      for (const e of hoverEls) e.classList.remove('ft-hover', 'ft-hover-anc');
      hoverEls = [];
    }
    function hoverByOffset(offset, root) {
      clearHover();
      if (offset === null || offset === undefined || offset < 0) return [];
      const path = FO.findDeepest(scopeFor(root), offset);
      path.forEach((f, i) => {
        const li = nodes.get(f);
        if (!li) return;
        li.classList.add(i === path.length - 1 ? 'ft-hover' : 'ft-hover-anc');
        hoverEls.push(li);
      });
      return path;
    }
    function selectByOffset(offset, root) {
      const path = FO.findDeepest(scopeFor(root), offset);
      if (!path.length) return null;
      return select(path[path.length - 1]);
    }

    // ---- events ----
    const itemOf = (t) => (t && t.closest ? t.closest('[role=treeitem]') : null);
    function visibleItems() {
      return [...tree.querySelectorAll('[role=treeitem]')].filter((li) => {
        for (let p = li.parentElement; p && p !== tree; p = p.parentElement) if (p.hidden) return false;
        return true;
      });
    }
    const onClick = (e) => {
      const li = itemOf(e.target);
      if (!li || !tree.contains(li)) return;
      if (e.target.closest('.ft-link')) { follow(li._field); return; }
      if (e.target.closest('.ft-back')) { back(); return; }
      if (e.target.closest('.ft-toggle') && li._body) {
        setExpanded(li, !isExpanded(li));
        setTabStop(li);
        return;
      }
      if (e.target.closest('.ft-row')) select(li._field, { focus: true });
    };
    const onDbl = (e) => {
      const li = itemOf(e.target);
      if (e.target.closest('.ft-link, .ft-back')) return;
      if (li && li._body && e.target.closest('.ft-row') && !e.target.closest('.ft-toggle')) setExpanded(li, !isExpanded(li));
    };
    function emitHover(f, info) {
      if (f === hovered && !info) return;
      hovered = f;
      if (opts.onHover) opts.onHover(f, info || {});
    }
    const onOver = (e) => {
      const tr = e.target.closest && e.target.closest('tr');
      const li = itemOf(e.target);
      if (tr && isNum(tr._byteOffset) && li) { hovered = null; emitHover(li._field, { offset: tr._byteOffset }); return; }
      emitHover(li ? li._field : null);
    };
    const onLeave = () => emitHover(null);
    const onKey = (e) => {
      const li = itemOf(e.target);
      if (li && e.altKey && !e.ctrlKey && !e.metaKey && e.key === 'ArrowLeft' && backStack.length) {
        e.preventDefault();
        back();
        return;
      }
      if (!li || e.altKey || e.ctrlKey || e.metaKey) return;
      const k = e.key;
      let target = null;
      if (k === 'ArrowDown' || k === 'ArrowUp' || k === 'Home' || k === 'End') {
        const items = visibleItems();
        const i = items.indexOf(li);
        target = k === 'Home' ? items[0] : k === 'End' ? items[items.length - 1] : items[i + (k === 'ArrowDown' ? 1 : -1)];
      } else if (k === 'ArrowRight') {
        if (li._body && !isExpanded(li)) setExpanded(li, true);
        else if (li._body) target = li._body.querySelector('[role=treeitem]');
      } else if (k === 'ArrowLeft') {
        if (li._body && isExpanded(li)) setExpanded(li, false);
        else target = itemOf(li.parentElement);
      } else if (k === 'Enter' && linkTarget(li._field)) {
        follow(li._field);
      } else if (k === 'Enter' || k === ' ') {
        select(li._field, { focus: true });
      } else return;
      e.preventDefault();
      if (target && tree.contains(target)) select(target._field, { focus: true });
    };
    checkLinks();
    tree.addEventListener('click', onClick);
    tree.addEventListener('dblclick', onDbl);
    tree.addEventListener('mouseover', onOver);
    tree.addEventListener('mouseleave', onLeave);
    tree.addEventListener('keydown', onKey);

    return {
      select,
      selectByOffset,
      hoverByOffset,
      selected: () => sel,
      byId: (id) => ids.get(id) || null,
      follow,
      back,
      pathOf,
      rootOf,
      fieldOf(e) {
        const li = itemOf(e);
        return li && tree.contains(li) ? li._field || null : null;
      },
      setExpanded(f, on) {
        const li = nodes.get(f);
        if (li) setExpanded(li, !!on);
      },
      collapseSiblings(f) {
        const p = parents.get(f);
        const sibs = p ? (p.children || []) : list;
        let n = 0;
        for (const s of sibs) {
          const li = s && s !== f ? nodes.get(s) : null;
          if (li && li._body && isExpanded(li)) { setExpanded(li, false); n++; }
        }
        return n;
      },
      element: tree,
      destroy() {
        tree.removeEventListener('click', onClick);
        tree.removeEventListener('dblclick', onDbl);
        tree.removeEventListener('mouseover', onOver);
        tree.removeEventListener('mouseleave', onLeave);
        tree.removeEventListener('keydown', onKey);
        tree.remove();
        nodes.clear();
        parents.clear();
        ids.clear();
        backStack.length = 0;
      },
    };
  }

  return { render };
});
