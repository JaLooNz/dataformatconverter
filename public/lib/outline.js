/*
 * Outline panel: a compact, collapsible navigation tree beside a tab's main output, plus a small
 * context menu. Browser: window.Outline. Node model: public/lib/outline-model.js.
 *
 *   const p = Outline.create({
 *     host,                 // the main output element; it is wrapped in a layout with the panel
 *     id: 'apduOutline',    // id of the panel (<aside>); ids of its parts derive from it
 *     label: 'Trace outline',   // accessible name of the tree (default: the title)
 *     title: 'Outline',     // heading / drawer button text
 *     onChoose(node),       // an item was activated (click, Enter, Space): jump to node.target
 *   });
 *   p.setNodes(nodes, { note })   // replace the tree (an empty list hides the panel)
 *   p.setMessage(text, isError)   // no tree, just a message (e.g. "Not valid JSON: ...")
 *   p.clear()                     // hide the panel
 *   p.reveal(candidates, { focus }) // expand to and select the first node whose target is one of the
 *                                 //   candidates (same object, or same Field.id / { id }); -> node | null
 *   p.element (the <aside>), p.tree (the role=tree list), p.nodeCount()
 *
 * Wide screens (>= 1100px): a sticky side panel left of the output that scrolls on its own.
 * Narrow screens: an "Outline" button above the output opens it as a drawer (aria-expanded).
 * Keyboard (WAI-ARIA tree pattern): Up / Down, Home / End, Right (expand / first child), Left
 * (collapse / parent), Enter or Space (choose), * (expand siblings), type-ahead on labels.
 * The filter box shows matching items with their ancestors. Large child lists are rendered in
 * chunks with a "Show more" item.
 *
 *   Outline.menu(items, { x, y } | anchorElement, returnFocusTo)   // a role=menu popup
 *     items: [{ label, run(), disabled? }]; Up / Down / Home / End, Enter, Escape, Tab closes.
 *   Outline.attachContextMenu(el, getItems(itemElement, event) -> items | null) -> detach()
 *     Right click, long press (touch), the Menu key or Shift+F10 on a [role=treeitem] inside el.
 *   Outline.copyText(text) -> Promise<boolean>
 *   Outline.forFieldTree({ host, id, label, treeContainer, getTree, status, pathText }) -> panel
 *     a panel whose node targets are Fields of a FieldTree (or { id }), with the tree's context menu
 *     (Show in outline, Copy value, Copy path, Collapse siblings)
 *
 * DOM is built with textContent only.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.Outline = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const CHUNK = 200; // children rendered at once
  const FILTER_MAX = 300; // matches shown while filtering

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }
  const kidsOf = (n) => (n && Array.isArray(n.children) ? n.children.filter((c) => c && typeof c === 'object') : []);
  const idOf = (t) => (t && typeof t === 'object' && typeof t.id === 'string' && t.id ? t.id : null);

  function create(opts) {
    const o = opts || {};
    const id = o.id || 'outline' + Math.random().toString(36).slice(2, 8);
    const title = o.title || 'Outline';
    const host = o.host;

    const layout = el('div', 'ol-layout');
    const side = el('aside', 'ol-side');
    side.id = id;
    side.hidden = true;
    const head = el('div', 'ol-head');
    const h = el('h3', 'ol-title', title);
    h.id = id + '-title';
    side.setAttribute('aria-labelledby', h.id);
    const toggle = el('button', 'ol-toggle');
    toggle.type = 'button';
    toggle.id = id + '-toggle';
    toggle.setAttribute('aria-expanded', 'false');
    toggle.setAttribute('aria-controls', id + '-body');
    toggle.appendChild(el('span', 'ol-toggle-icon')).setAttribute('aria-hidden', 'true');
    toggle.appendChild(el('span', null, title));
    const countEl = el('span', 'ol-count');
    toggle.appendChild(countEl);
    head.appendChild(h);
    head.appendChild(toggle);
    const body = el('div', 'ol-body');
    body.id = id + '-body';
    const filter = el('input', 'ol-filter');
    filter.type = 'search';
    filter.id = id + '-filter';
    filter.placeholder = 'Filter';
    filter.autocomplete = 'off';
    filter.spellcheck = false;
    filter.setAttribute('aria-label', 'Filter the ' + (o.label || title).toLowerCase());
    const note = el('p', 'ol-note');
    note.id = id + '-note';
    note.setAttribute('aria-live', 'polite');
    filter.setAttribute('aria-describedby', note.id);
    const tree = el('ul', 'ol-tree');
    tree.setAttribute('role', 'tree');
    tree.id = id + '-tree';
    tree.setAttribute('aria-label', o.label || title);
    const msg = el('p', 'ol-msg');
    msg.hidden = true;
    body.appendChild(filter);
    body.appendChild(note);
    body.appendChild(msg);
    body.appendChild(tree);
    if (o.hint) body.appendChild(el('p', 'ol-hint', o.hint));
    side.appendChild(head);
    side.appendChild(body);
    const main = el('div', 'ol-main');
    if (host && host.parentNode) {
      host.parentNode.insertBefore(layout, host);
      main.appendChild(host);
    }
    layout.appendChild(side);
    layout.appendChild(main);

    let nodes = [];
    let total = 0;
    const meta = new Map(); // node -> { parent, li, level }
    const expanded = new Set();
    let selected = null;
    let query = '';
    let shown = null; // Set of nodes visible while filtering
    let byTarget = new Map();
    let byId = new Map();
    let baseNote = '';

    function setOpen(on) {
      side.classList.toggle('ol-open', on);
      toggle.setAttribute('aria-expanded', on ? 'true' : 'false');
    }
    toggle.addEventListener('click', () => {
      const on = !side.classList.contains('ol-open');
      setOpen(on);
      if (on) focusCurrent();
    });
    function isDrawer() {
      return typeof getComputedStyle === 'function' && getComputedStyle(toggle).display !== 'none';
    }

    function index() {
      byTarget = new Map();
      byId = new Map();
      meta.clear();
      total = 0;
      const st = nodes.map((n) => [n, null, 1]).reverse();
      const later = [];
      while (st.length) {
        const [n, parent, level] = st.pop();
        total++;
        meta.set(n, { parent, li: null, level });
        if (n.open && kidsOf(n).length) expanded.add(n);
        const t = n.target;
        const put = (map, key) => { if (!map.has(key)) map.set(key, n); };
        if (t && typeof t === 'object') {
          if (n.group) later.push(n);
          else {
            put(byTarget, t);
            const tid = idOf(t);
            if (tid) put(byId, tid);
          }
        }
        const k = kidsOf(n);
        for (let i = k.length - 1; i >= 0; i--) st.push([k[i], n, level + 1]);
      }
      for (const n of later) {
        if (!byTarget.has(n.target)) byTarget.set(n.target, n);
      }
    }

    // ----- rendering -----
    function renderItem(n, level, pos, size) {
      const li = el('li', 'ol-item');
      li.setAttribute('role', 'treeitem');
      li.setAttribute('aria-level', String(level));
      li.setAttribute('aria-setsize', String(size));
      li.setAttribute('aria-posinset', String(pos));
      li.setAttribute('aria-selected', n === selected ? 'true' : 'false');
      li.tabIndex = -1;
      li._node = n;
      const m = meta.get(n);
      if (m) m.li = li;
      const row = el('div', 'ol-row');
      row.appendChild(el('span', 'ol-tog')).setAttribute('aria-hidden', 'true');
      row.appendChild(el('span', 'ol-label', n.label));
      if (n.detail) row.appendChild(el('span', 'ol-detail', n.detail));
      const b = n.badge && typeof n.badge === 'object' ? n.badge : n.badge ? { text: String(n.badge), kind: 'info' } : null;
      if (b && b.text) row.appendChild(el('span', 'ol-badge ol-badge-' + (b.kind || 'info'), b.text));
      if (String(n.label || '').length + String(n.detail || '').length > 24) row.title = n.label + (n.detail ? ' — ' + n.detail : '') + (b && b.text ? ' (' + b.text + ')' : '');
      li.appendChild(row);
      const kids = visibleKids(n);
      if (kids.length) {
        const open = shown ? true : expanded.has(n);
        li.setAttribute('aria-expanded', open ? 'true' : 'false');
        if (open) li.appendChild(renderGroup(n, kids, level + 1));
      }
      return li;
    }
    function visibleKids(n) {
      const k = kidsOf(n);
      return shown ? k.filter((c) => shown.has(c)) : k;
    }
    function renderGroup(parent, kids, level) {
      const ul = el('ul', 'ol-group');
      ul.setAttribute('role', 'group');
      appendChunk(ul, kids, 0, level);
      return ul;
    }
    function appendChunk(ul, kids, from, level) {
      const to = Math.min(kids.length, from + CHUNK);
      const frag = document.createDocumentFragment();
      for (let i = from; i < to; i++) frag.appendChild(renderItem(kids[i], level, i + 1, kids.length));
      if (to < kids.length) {
        const more = el('li', 'ol-item ol-more');
        more.setAttribute('role', 'treeitem');
        more.setAttribute('aria-level', String(level));
        more.setAttribute('aria-selected', 'false');
        more.tabIndex = -1;
        const left = kids.length - to;
        const row = el('div', 'ol-row');
        row.appendChild(el('span', 'ol-tog')).setAttribute('aria-hidden', 'true');
        row.appendChild(el('span', 'ol-label', 'Show ' + Math.min(CHUNK, left) + ' more (' + left + ' not shown)'));
        more.appendChild(row);
        more._more = { kids, from: to, level };
        frag.appendChild(more);
      }
      ul.appendChild(frag);
    }
    function showMore(li) {
      const m = li._more;
      const ul = li.parentElement;
      li.remove();
      appendChunk(ul, m.kids, m.from, m.level);
      const next = ul.children[m.from];
      if (next) setTabStop(next, true);
    }
    function renderAll() {
      tree.textContent = '';
      for (const m of meta.values()) m.li = null;
      const top = shown ? nodes.filter((n) => shown.has(n)) : nodes;
      appendChunk(tree, top, 0, 1);
      const cur = (selected && liOf(selected)) || tree.querySelector('[role=treeitem]');
      if (cur) setTabStop(cur, false);
    }
    const liOf = (n) => { const m = meta.get(n); return m && m.li && tree.contains(m.li) ? m.li : null; };

    function setExpanded(li, on) {
      const n = li._node;
      if (!n || !li.hasAttribute('aria-expanded')) return;
      if (on) expanded.add(n); else expanded.delete(n);
      const g = li.querySelector(':scope > ul');
      if (on && !g) li.appendChild(renderGroup(n, visibleKids(n), Number(li.getAttribute('aria-level')) + 1));
      if (!on && g) {
        if (g.contains(document.activeElement)) setTabStop(li, true);
        g.remove();
      }
      li.setAttribute('aria-expanded', on ? 'true' : 'false');
    }
    function setTabStop(li, focus) {
      tree.querySelectorAll('[role=treeitem][tabindex="0"]').forEach((x) => { x.tabIndex = -1; });
      li.tabIndex = 0;
      if (focus) {
        li.focus({ preventScroll: true });
        scrollIntoView(li);
      }
    }
    function scrollIntoView(li) {
      const row = li.firstChild;
      if (row && row.scrollIntoView) row.scrollIntoView({ block: 'nearest' });
    }
    function focusCurrent() {
      const li = tree.querySelector('[role=treeitem][tabindex="0"]') || tree.querySelector('[role=treeitem]');
      if (li) li.focus({ preventScroll: true });
    }
    function markSelected(n) {
      const old = selected && liOf(selected);
      if (old) old.setAttribute('aria-selected', 'false');
      selected = n;
      const li = liOf(n);
      if (li) li.setAttribute('aria-selected', 'true');
    }
    function choose(li) {
      if (li._more) { showMore(li); return; }
      const n = li._node;
      if (!n) return;
      markSelected(n);
      setTabStop(li, false);
      if (typeof o.onChoose === 'function') o.onChoose(n);
    }

    function visibleItems() {
      return [...tree.querySelectorAll('[role=treeitem]')];
    }
    const itemOf = (t) => (t && t.closest ? t.closest('[role=treeitem]') : null);

    // type-ahead
    let typed = '';
    let typedAt = 0;
    function typeAhead(li, ch) {
      const now = Date.now();
      typed = now - typedAt > 700 ? ch : typed + ch;
      typedAt = now;
      const items = visibleItems();
      const start = items.indexOf(li);
      const norm = (s) => String(s || '').toLowerCase().replace(/^[#<@!?\s]+/, '');
      for (let k = 1; k <= items.length; k++) {
        const it = items[(start + (typed.length > 1 ? k - 1 : k)) % items.length];
        const n = it._node;
        if (n && norm(n.label).startsWith(typed)) { setTabStop(it, true); return; }
      }
    }

    tree.addEventListener('click', (e) => {
      const li = itemOf(e.target);
      if (!li || !tree.contains(li)) return;
      if (e.target.closest('.ol-tog') && li.hasAttribute('aria-expanded')) {
        setExpanded(li, li.getAttribute('aria-expanded') !== 'true');
        setTabStop(li, true);
        return;
      }
      choose(li);
    });
    tree.addEventListener('keydown', (e) => {
      const li = itemOf(e.target);
      if (!li || e.altKey || e.ctrlKey || e.metaKey) return;
      const k = e.key;
      const items = () => visibleItems();
      let target = null;
      if (k === 'ArrowDown' || k === 'ArrowUp') {
        const it = items();
        target = it[it.indexOf(li) + (k === 'ArrowDown' ? 1 : -1)];
      } else if (k === 'Home') target = items()[0];
      else if (k === 'End') { const it = items(); target = it[it.length - 1]; }
      else if (k === 'ArrowRight') {
        if (li.getAttribute('aria-expanded') === 'false') setExpanded(li, true);
        else if (li.getAttribute('aria-expanded') === 'true') target = li.querySelector(':scope > ul > [role=treeitem]');
      } else if (k === 'ArrowLeft') {
        if (li.getAttribute('aria-expanded') === 'true') setExpanded(li, false);
        else target = itemOf(li.parentElement);
      } else if (k === 'Enter' || k === ' ') {
        choose(li);
      } else if (k === '*') {
        const ul = li.parentElement;
        for (const s of ul.children) if (s.getAttribute('aria-expanded') === 'false') setExpanded(s, true);
      } else if (k.length === 1 && /\S/.test(k)) {
        typeAhead(li, k.toLowerCase());
      } else if (k === 'Escape' && isDrawer() && side.classList.contains('ol-open')) {
        setOpen(false);
        toggle.focus();
      } else return;
      e.preventDefault();
      if (target && tree.contains(target)) setTabStop(target, true);
    });

    // ----- filter -----
    let filterTimer = 0;
    function applyFilter() {
      query = filter.value.trim().toLowerCase();
      if (!query) {
        shown = null;
        renderAll();
        note.textContent = baseNote;
        return;
      }
      shown = new Set();
      let matches = 0;
      let more = false;
      const st = nodes.slice().reverse();
      while (st.length) {
        const n = st.pop();
        const hay = (String(n.label || '') + ' ' + String(n.detail || '')).toLowerCase();
        if (hay.indexOf(query) !== -1) {
          if (matches >= FILTER_MAX) { more = true; break; }
          matches++;
          for (let x = n; x && !shown.has(x); x = (meta.get(x) || {}).parent) shown.add(x);
        }
        const k = kidsOf(n);
        for (let i = k.length - 1; i >= 0; i--) st.push(k[i]);
      }
      renderAll();
      note.textContent = matches ? (more ? 'The first ' + FILTER_MAX + ' matches are shown' : matches + ' match' + (matches === 1 ? '' : 'es')) : 'No matches';
    }
    filter.addEventListener('input', () => {
      clearTimeout(filterTimer);
      filterTimer = setTimeout(applyFilter, 150);
    });
    filter.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown') { e.preventDefault(); const li = tree.querySelector('[role=treeitem]'); if (li) setTabStop(li, true); }
      else if (e.key === 'Enter') { e.preventDefault(); clearTimeout(filterTimer); applyFilter(); }
    });

    function setNodes(list, so) {
      const s = so || {};
      nodes = (Array.isArray(list) ? list : []).filter((n) => n && typeof n === 'object');
      expanded.clear();
      selected = null;
      index();
      msg.hidden = true;
      msg.textContent = '';
      filter.hidden = false;
      tree.hidden = false;
      baseNote = s.note || '';
      side.hidden = !nodes.length;
      layout.classList.toggle('ol-has', !side.hidden);
      countEl.textContent = nodes.length ? ' (' + total + ')' : '';
      if (filter.value.trim()) applyFilter();
      else { shown = null; renderAll(); note.textContent = baseNote; }
    }
    function setMessage(text, isError) {
      nodes = [];
      index();
      tree.textContent = '';
      tree.hidden = true;
      filter.hidden = true;
      note.textContent = '';
      msg.textContent = text || '';
      msg.className = 'ol-msg' + (isError ? ' ol-msg-error' : '');
      msg.hidden = !text;
      countEl.textContent = '';
      side.hidden = !text;
      layout.classList.toggle('ol-has', !side.hidden);
    }
    function findNode(cands) {
      for (const c of cands || []) {
        if (!c) continue;
        if (byTarget.has(c)) return byTarget.get(c);
        const cid = idOf(c);
        if (cid && byId.has(cid)) return byId.get(cid);
      }
      return null;
    }
    function reveal(cands, ro) {
      const r = ro || {};
      const n = findNode(Array.isArray(cands) ? cands : [cands]);
      if (!n) return null;
      if (shown && !shown.has(n)) { filter.value = ''; shown = null; note.textContent = baseNote; }
      const chain = [];
      for (let x = (meta.get(n) || {}).parent; x; x = (meta.get(x) || {}).parent) chain.unshift(x);
      for (const x of chain) expanded.add(x);
      markSelected(n);
      renderAll();
      let li = liOf(n);
      // inside a chunk that is not rendered yet: render the chunks up to it
      for (let guard = 0; !li && guard < 1000; guard++) {
        const more = tree.querySelector('.ol-more');
        if (!more) break;
        showMore(more);
        li = liOf(n);
      }
      if (!li) return null;
      if (isDrawer()) setOpen(true);
      setTabStop(li, r.focus !== false);
      if (r.focus === false) scrollIntoView(li);
      return n;
    }

    return {
      element: side,
      tree,
      layout,
      setNodes,
      setMessage,
      clear() { setNodes([]); },
      reveal,
      findNode: (c) => findNode(Array.isArray(c) ? c : [c]),
      nodeCount: () => total,
      open: setOpen,
    };
  }

  // ---------- menu ----------
  let openMenu = null;
  function closeMenu(restore) {
    if (!openMenu) return;
    const m = openMenu;
    openMenu = null;
    document.removeEventListener('pointerdown', m.outside, true);
    window.removeEventListener('resize', m.close);
    window.removeEventListener('blur', m.close);
    m.el.remove();
    if (restore && m.returnFocus && m.returnFocus.isConnected) m.returnFocus.focus({ preventScroll: true });
  }
  function menu(items, at, returnFocus) {
    closeMenu(false);
    const list = (items || []).filter(Boolean);
    if (!list.length) return null;
    const box = el('div', 'ol-menu');
    box.setAttribute('role', 'menu');
    box.setAttribute('aria-label', 'Actions');
    box.tabIndex = -1;
    const buttons = [];
    for (const it of list) {
      const b = el('button', 'ol-menuitem', it.label);
      b.type = 'button';
      b.setAttribute('role', 'menuitem');
      b.tabIndex = -1;
      if (it.disabled) { b.setAttribute('aria-disabled', 'true'); b.classList.add('ol-disabled'); }
      b._item = it;
      buttons.push(b);
      box.appendChild(b);
    }
    document.body.appendChild(box);
    // position: next to the point / element, kept inside the viewport
    let x = 0;
    let y = 0;
    if (at && typeof at.getBoundingClientRect === 'function') {
      const r = at.getBoundingClientRect();
      x = r.left + Math.min(24, r.width / 2);
      y = r.top + Math.min(r.height, 24);
    } else if (at) { x = at.x; y = at.y; }
    const w = box.offsetWidth;
    const hh = box.offsetHeight;
    const vw = document.documentElement.clientWidth;
    const vh = document.documentElement.clientHeight;
    box.style.left = Math.max(4, Math.min(x, vw - w - 4)) + 'px';
    box.style.top = Math.max(4, y + hh > vh - 4 ? y - hh : y) + 'px';
    function run(b) {
      const it = b._item;
      if (it.disabled) return;
      closeMenu(true);
      try { it.run(); } catch (err) { /* actions report their own errors */ }
    }
    box.addEventListener('click', (e) => {
      const b = e.target.closest && e.target.closest('.ol-menuitem');
      if (b) run(b);
    });
    box.addEventListener('keydown', (e) => {
      const i = buttons.indexOf(document.activeElement);
      let t = -1;
      if (e.key === 'ArrowDown') t = (i + 1) % buttons.length;
      else if (e.key === 'ArrowUp') t = (i - 1 + buttons.length) % buttons.length;
      else if (e.key === 'Home') t = 0;
      else if (e.key === 'End') t = buttons.length - 1;
      else if (e.key === 'Escape') { e.preventDefault(); closeMenu(true); return; }
      else if (e.key === 'Tab') { e.preventDefault(); closeMenu(true); return; }
      else if ((e.key === 'Enter' || e.key === ' ') && i >= 0) { e.preventDefault(); run(buttons[i]); return; }
      else if (e.key.length === 1) {
        const ch = e.key.toLowerCase();
        for (let k = 1; k <= buttons.length; k++) {
          const j = (i + k) % buttons.length;
          if (buttons[j].textContent.toLowerCase().startsWith(ch)) { t = j; break; }
        }
      } else return;
      e.preventDefault();
      if (t >= 0) buttons[t].focus();
    });
    const m = {
      el: box,
      returnFocus: returnFocus || null,
      outside: (e) => { if (!box.contains(e.target)) closeMenu(false); },
      close: () => closeMenu(false),
    };
    openMenu = m;
    document.addEventListener('pointerdown', m.outside, true);
    window.addEventListener('resize', m.close);
    window.addEventListener('blur', m.close);
    const first = buttons.find((b) => !b._item.disabled) || buttons[0];
    first.focus();
    return box;
  }

  function attachContextMenu(container, getItems) {
    let timer = 0;
    let start = null;
    let suppressClick = false;
    function open(li, at, ev) {
      const items = getItems(li, ev);
      if (!items || !items.length) return false;
      menu(items, at, li);
      return true;
    }
    const itemIn = (t) => {
      const li = t && t.closest ? t.closest('[role=treeitem]') : null;
      return li && container.contains(li) ? li : null;
    };
    const onContext = (e) => {
      const li = itemIn(e.target);
      if (!li) return;
      if (openMenu) { e.preventDefault(); return; } // opened by the long press already
      if (open(li, e.clientX || e.clientY ? { x: e.clientX, y: e.clientY } : li.firstChild || li, e)) e.preventDefault();
    };
    const onKey = (e) => {
      if (!(e.key === 'ContextMenu' || (e.key === 'F10' && e.shiftKey))) return;
      const li = itemIn(e.target);
      if (!li) return;
      if (open(li, li.firstChild || li, e)) e.preventDefault();
    };
    const cancel = () => { clearTimeout(timer); timer = 0; start = null; };
    const onDown = (e) => {
      if (e.pointerType !== 'touch') return;
      const li = itemIn(e.target);
      if (!li) return;
      start = { x: e.clientX, y: e.clientY };
      clearTimeout(timer);
      timer = setTimeout(() => {
        timer = 0;
        if (open(li, start, e)) suppressClick = true;
      }, 550);
    };
    const onMove = (e) => {
      if (start && (Math.abs(e.clientX - start.x) > 10 || Math.abs(e.clientY - start.y) > 10)) cancel();
    };
    const onClick = (e) => {
      if (suppressClick) { suppressClick = false; e.preventDefault(); e.stopPropagation(); }
    };
    container.addEventListener('contextmenu', onContext);
    container.addEventListener('keydown', onKey);
    container.addEventListener('pointerdown', onDown);
    container.addEventListener('pointermove', onMove);
    container.addEventListener('pointerup', cancel);
    container.addEventListener('pointercancel', cancel);
    container.addEventListener('click', onClick, true);
    return function detach() {
      cancel();
      container.removeEventListener('contextmenu', onContext);
      container.removeEventListener('keydown', onKey);
      container.removeEventListener('pointerdown', onDown);
      container.removeEventListener('pointermove', onMove);
      container.removeEventListener('pointerup', cancel);
      container.removeEventListener('pointercancel', cancel);
      container.removeEventListener('click', onClick, true);
    };
  }

  // An outline panel for a FieldTree (lib/fieldtree.js), plus the tree's context menu:
  // Show in outline, Copy value, Copy path, Collapse siblings.
  //   forFieldTree({ host, id, label, treeContainer, getTree: () => FieldTree instance | null,
  //                  status(msg, isError), pathText(path) }) -> panel (as create()) 
  // Outline node targets are Fields of the tree, or { id } for a Field.id.
  function forFieldTree(fo) {
    const say = typeof fo.status === 'function' ? fo.status : () => {};
    const pathText = typeof fo.pathText === 'function' ? fo.pathText : (p) => p.map((f) => f.name).join(' › ');
    function fieldFor(t) {
      const tr = fo.getTree();
      if (!tr || !t) return null;
      if (typeof t.id === 'string' && !('name' in t)) return tr.byId(t.id);
      return t;
    }
    const panel = create({
      host: fo.host, id: fo.id, label: fo.label, title: 'Outline',
      hint: 'Right-click a field in the tree, or press Shift+F10 or the Menu key on it, for more actions.',
      onChoose(node) {
        const tr = fo.getTree();
        const f = fieldFor(node.target);
        if (!tr || !f || !tr.select(f, { focus: true })) say('That field is not in the decoded tree', true);
      },
    });
    const copy = (text, what) => copyText(text).then((ok) => say(ok ? 'Copied the ' + what : 'Copy failed: the browser did not allow it', !ok));
    attachContextMenu(fo.treeContainer, (li) => {
      const tr = fo.getTree();
      const f = tr && tr.fieldOf(li);
      if (!f) return null;
      const path = tr.pathOf(f);
      const up = path.slice().reverse();
      const value = f.hex || f.value || '';
      const sibs = path.length > 1 ? (path[path.length - 2].children || []) : null;
      return [
        { label: 'Show in outline', disabled: !panel.findNode(up), run: () => panel.reveal(up) },
        { label: 'Copy value', disabled: !value, run: () => copy(value, 'value') },
        { label: 'Copy path', run: () => copy(pathText(path), 'path') },
        {
          label: 'Collapse siblings', disabled: !!sibs && sibs.length < 2,
          run: () => {
            const n = tr.collapseSiblings(f);
            tr.select(f, { focus: true });
            say(n ? 'Collapsed ' + n + ' sibling' + (n === 1 ? '' : 's') : 'No expanded siblings');
          },
        },
      ];
    });
    return panel;
  }

  // Synchronous execCommand copy works without a secure context; navigator.clipboard is the fallback.
  function copyText(text) {
    let ok = false;
    const onCopy = (e) => { e.clipboardData.setData('text/plain', text); e.preventDefault(); ok = true; };
    document.addEventListener('copy', onCopy, true);
    try { document.execCommand('copy'); } catch (err) { ok = false; }
    document.removeEventListener('copy', onCopy, true);
    if (ok) return Promise.resolve(true);
    if (navigator.clipboard && navigator.clipboard.writeText) return navigator.clipboard.writeText(text).then(() => true, () => false);
    return Promise.resolve(false);
  }

  return { create, forFieldTree, menu, closeMenu, attachContextMenu, copyText };
});
