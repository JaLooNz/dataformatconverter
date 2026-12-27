/*
 * Outline models: turn decoded data into the node model of the outline panel (public/lib/outline.js).
 * Browser: window.OutlineModel. Node: module.exports. Pure functions, no DOM.
 *
 * Node: { label, detail?, badge?: { text, kind: 'error' | 'warn' | 'info' }, target, children?, open?, group? }
 *   target is what the tab jumps to when the node is chosen: a decoder Field (APDU / TLV / ASN.1 /
 *   Structure trees), { id } (a Field.id, e.g. 'exchange-5'), { start, end } (a text range, JSON / XML)
 *   or { level, index } (an archive entry). open: start expanded. group: a grouping node (phase, SFI,
 *   folder) whose target is only a representative; 'Show in outline' prefers other nodes.
 *
 *   fromTrace(fields)          APDU trace (Decoder.decodeTrace output): phases, exchanges, key data elements
 *   fromFields(fields, opts)   any Field list; opts.tagged: only TLV data elements (label "tag name"),
 *                              opts.depth (default 4, tagged 16), opts.openDepth (levels expanded at
 *                              first; default 1, tagged 2), opts.max (default 5000 nodes)
 *   fromJson(src, Codec)       -> { nodes, count, truncated }   (Codec.jsonTokens; throws on invalid JSON)
 *   fromXml(doc)               -> { nodes, count, truncated }   (doc = XmlText.parse(src))
 *   fromArchive(entries, opts) folder tree of archive entries; opts: { level, size(n) -> text,
 *                              nested: Map(entryIndex -> nodes) for archives opened inside (expandable) }
 *   severityBadge(fields)      worst severity in the fields' subtrees as a badge, or null
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.OutlineModel = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const MAX_NODES = 200000; // JSON / XML outlines stop here
  const cut = (s, n) => { s = String(s == null ? '' : s); return s.length > n ? s.slice(0, n - 1) + '…' : s; };
  const oneLine = (s) => String(s == null ? '' : s).replace(/\s+/g, ' ').trim();
  const plural = (n, w, ws) => n + ' ' + (n === 1 ? w : ws || w + 's');
  const hexByte = (b) => (b < 16 ? '0' : '') + b.toString(16).toUpperCase();
  function hexBytes(h) {
    if (typeof h !== 'string' || !/^[0-9A-Fa-f]*$/.test(h) || h.length % 2) return null;
    const out = [];
    for (let i = 0; i < h.length; i += 2) out.push(parseInt(h.substr(i, 2), 16));
    return out;
  }

  // ---------- severities ----------
  const RANK = { info: 1, warn: 2, error: 3 };
  function worst(fields, skip) {
    let w = 0;
    let count = 0;
    const st = (fields || []).slice();
    while (st.length) {
      const f = st.pop();
      if (!f || typeof f !== 'object' || (skip && skip(f))) continue;
      const r = RANK[f.severity] || 0;
      if (r >= 2) count++;
      if (r > w) w = r;
      if (f.children) for (const c of f.children) st.push(c);
    }
    return { rank: w, count };
  }
  function severityBadge(fields, skip) {
    const w = worst(fields, skip);
    if (w.rank === 3) return { text: 'error', kind: 'error' };
    if (w.rank === 2) return { text: 'warning', kind: 'warn' };
    return null;
  }
  function fieldBadge(f) {
    if (f.severity === 'error') return { text: 'error', kind: 'error' };
    if (f.severity === 'warn') return { text: 'warning', kind: 'warn' };
    return null;
  }

  // ---------- generic Field lists ----------
  function fieldLabel(f, tagged) {
    const name = String(f.name || '');
    if (!f.tag) return name || '(unnamed)';
    if (tagged) return f.tag + ' ' + (name && name !== f.tag ? name : '');
    return name.indexOf(f.tag) !== -1 ? name : name + ' (' + f.tag + ')';
  }
  function fieldDetail(f) {
    if (f.value) return cut(oneLine(f.value), 48);
    if (f.hex && !(f.children && f.children.length)) return cut(f.hex, 24);
    return '';
  }

  function fromFields(fields, opts) {
    const o = opts || {};
    const tagged = !!o.tagged;
    const maxDepth = typeof o.depth === 'number' ? o.depth : tagged ? 16 : 4;
    const budget = { n: typeof o.max === 'number' ? o.max : 5000 };
    const openDepth = typeof o.openDepth === 'number' ? o.openDepth : tagged ? 2 : 1;
    function walk(list, depth) {
      const out = [];
      for (const f of list || []) {
        if (!f || typeof f !== 'object') continue;
        if (budget.n <= 0) break;
        const kids = (f.children || []).filter((c) => c && typeof c === 'object');
        if (tagged && !f.tag) {
          // untagged wrappers (e.g. "Response data") are flattened; problems still show
          const sub = depth < maxDepth ? walk(kids, depth) : [];
          if (sub.length) out.push.apply(out, sub);
          else if (f.severity === 'error' && depth === 0) { budget.n--; out.push({ label: String(f.name || 'Error'), detail: fieldDetail(f), badge: fieldBadge(f), target: f }); }
          continue;
        }
        budget.n--;
        const node = { label: fieldLabel(f, tagged), detail: fieldDetail(f), target: f };
        const b = fieldBadge(f) || (kids.length ? childBadge(kids) : null);
        if (b) node.badge = b;
        if (depth + 1 < maxDepth && kids.length) {
          const sub = walk(kids, depth + 1);
          if (sub.length) node.children = sub;
        }
        if (node.children && (depth < openDepth || (depth === 0 && list.length === 1))) node.open = true;
        out.push(node);
      }
      return out;
    }
    return walk(fields, 0);
  }
  function childBadge(kids) {
    const w = worst(kids);
    if (w.rank === 3) return { text: plural(w.count, 'problem'), kind: 'error' };
    if (w.rank === 2) return { text: plural(w.count, 'warning'), kind: 'warn' };
    return null;
  }

  // ---------- APDU traces ----------
  const SETUP_RE = /\b(ATR|ATS|ATQA|ATQB|SAK|REQA|WUPA|REQB|WUPB|RATS|PPS|ATTRIB|anticollision|HLTA|UID|polling|field (on|off)|carrier|card (detected|removed|present)|reset)\b/i;
  const PHASES = {
    setup: 'Card activation (ATR / contactless setup)',
    ppse: 'PPSE: select the payment environment',
    pse: 'PSE: select the payment environment',
    select: 'Application selection (SELECT AID)',
    gpo: 'Get processing options (AIP / AFL)',
    read: 'Read records',
    getdata: 'Get data',
    auth: 'Authentication',
    verify: 'Cardholder verification (VERIFY)',
    genac: 'Generate application cryptogram',
    other: 'Other commands',
    notes: 'Summary and notes',
  };
  const AC_TYPES = ['AAC', 'TC', 'ARQC', 'RFU'];

  function insNameOf(f) {
    const m = /^Command \d+: (.*)$/.exec(String(f.name || ''));
    return m ? m[1] : String(f.value || f.name || '');
  }
  function swOf(resp) {
    if (!resp) return null;
    const m = /^Response \d+: ([0-9A-F]{4})\b/.exec(String(resp.name || ''));
    if (m) return m[1];
    const b = hexBytes(resp.hex);
    return b && b.length >= 2 ? hexByte(b[b.length - 2]) + hexByte(b[b.length - 1]) : null;
  }
  function swBadge(sw, resp) {
    if (!resp) return { text: 'no response', kind: 'warn' };
    if (/no response/i.test(String(resp.name || ''))) return { text: 'no response', kind: 'warn' };
    if (!sw) return { text: 'invalid response', kind: 'error' };
    if (sw === '9000' || /^61/.test(sw) || /^9F/.test(sw)) return null;
    if (/^6[23]/.test(sw)) return { text: sw, kind: 'warn' };
    return { text: sw, kind: 'error' };
  }
  function ascii(bytes) {
    if (!bytes || !bytes.length || bytes.some((b) => b < 0x20 || b > 0x7e)) return null;
    return String.fromCharCode.apply(null, bytes);
  }

  // Classify one command: { phase, label, sfi? }
  function classify(n, cmdField, counters) {
    const ins = insNameOf(cmdField);
    const b = hexBytes(cmdField.hex) || [];
    const p1 = b[2];
    const p2 = b[3];
    const data = b.length > 5 ? b.slice(5, 5 + b[4]) : [];
    const up = ins.toUpperCase();
    const head = '#' + n + ' ';
    if (/^SELECT\b/.test(up) && b[1] === 0xa4) {
      const name = ascii(data);
      if (name && /^[12]PAY\.SYS\.DDF01$/i.test(name)) {
        return { phase: name[0] === '2' ? 'ppse' : 'pse', label: head + 'SELECT ' + (name[0] === '2' ? 'PPSE' : 'PSE') + ' (' + name + ')' };
      }
      const aid = data.map(hexByte).join('');
      return { phase: 'select', label: head + 'SELECT' + (aid ? ' ' + (p1 === 0x04 ? 'AID ' : '') + (name && !/^[0-9A-F]+$/.test(aid) ? name : aid) : '') };
    }
    if (/GET PROCESSING OPTIONS/.test(up)) return { phase: 'gpo', label: head + 'GET PROCESSING OPTIONS' };
    if (/^READ RECORD/.test(up) && typeof p2 === 'number') {
      const sfi = p2 >> 3;
      if ((p2 & 7) === 4 && sfi) return { phase: 'read', sfi, label: head + 'READ RECORD SFI ' + sfi + ' rec ' + p1 };
      return { phase: 'read', sfi: sfi || null, label: head + 'READ RECORD' + (typeof p1 === 'number' ? ' rec ' + p1 : '') };
    }
    if (/^GET DATA/.test(up)) return { phase: 'getdata', label: head + 'GET DATA' + (typeof p1 === 'number' && typeof p2 === 'number' ? ' ' + (p1 ? hexByte(p1) : '') + hexByte(p2) : '') };
    if (/GENERATE (APPLICATION CRYPTOGRAM|AC)/.test(up)) {
      counters.genac = (counters.genac || 0) + 1;
      const t = typeof p1 === 'number' ? AC_TYPES[(p1 >> 6) & 3] : '';
      return { phase: 'genac', label: head + 'GENERATE AC ' + counters.genac + (t ? ' (' + t + (p1 & 0x10 ? ', CDA' : '') + ')' : '') };
    }
    if (/AUTHENTICATE|GET CHALLENGE|COMPUTE CRYPTOGRAPHIC CHECKSUM/.test(up)) return { phase: 'auth', label: head + ins };
    if (/^VERIFY/.test(up)) return { phase: 'verify', label: head + ins + (typeof p2 === 'number' ? (p2 === 0x80 ? ' (plaintext PIN)' : p2 === 0x88 ? ' (enciphered PIN)' : '') : '') };
    return { phase: 'other', label: head + (ins || 'command') };
  }

  // Key data elements of a command or response: TLV data elements (templates opened), fields with a
  // link (e.g. AFL records -> READ RECORD), and fields with problems.
  function keyElements(fields, budget, depth) {
    const out = [];
    for (const f of fields || []) {
      if (!f || typeof f !== 'object' || budget.n <= 0) continue;
      const kids = (f.children || []).filter((c) => c && typeof c === 'object');
      const hasLink = f.link && typeof f.link === 'object' && typeof f.link.to === 'string';
      if (f.tag || hasLink || f.severity === 'error' || f.severity === 'warn') {
        budget.n--;
        const node = { label: f.tag ? f.tag + ' ' + (f.name && f.name !== f.tag ? f.name : '') : String(f.name || ''), target: f };
        node.detail = f.tag === '61' ? appDetail(f) : fieldDetail(f);
        const b = fieldBadge(f);
        if (b) node.badge = b;
        const sub = depth < 6 ? keyElements(kids, budget, depth + 1) : [];
        if (hasLink) sub.unshift({ label: '→ ' + String(f.link.label || f.link.to).replace(/^\s*(→|->)\s*/, ''), detail: 'linked', target: { id: f.link.to } });
        if (sub.length) node.children = sub;
        out.push(node);
      } else if (kids.length && depth < 6) {
        out.push.apply(out, keyElements(kids, budget, depth + 1));
      }
    }
    return out;
  }
  // Application Template (61) in a PPSE / PSE / directory record: "label · AID"
  function appDetail(f) {
    const kids = f.children || [];
    const aid = kids.find((c) => c && c.tag === '4F');
    const lbl = kids.find((c) => c && (c.tag === '50' || c.tag === '9F12'));
    const parts = [];
    const lb = lbl && hexBytes(lbl.hex);
    const lt = lb ? ascii(lb) : null;
    if (lt) parts.push(lt);
    if (aid && aid.hex) parts.push(aid.hex);
    return parts.join(' · ') || fieldDetail(f);
  }

  function fromTrace(fields) {
    const list = (fields || []).filter((f) => f && typeof f === 'object');
    const exByN = new Map();
    const seq = []; // { ex } | { field }
    for (const f of list) {
      const id = typeof f.id === 'string' ? f.id : '';
      let m = /^exchange-(\d+)$/.exec(id);
      if (m) { const ex = { n: +m[1], cmd: f, resp: null }; exByN.set(ex.n, ex); seq.push({ ex }); continue; }
      m = /^exchange-(\d+)-response$/.exec(id) || /^Response (\d+): no response/.exec(String(f.name || ''));
      if (m && exByN.has(+m[1]) && !exByN.get(+m[1]).resp) { exByN.get(+m[1]).resp = f; continue; }
      seq.push({ field: f });
    }
    if (!exByN.size) return fromFields(list);
    const counters = {};
    const groups = [];
    let cur = null;
    for (const it of seq) {
      let phase;
      let item;
      if (it.ex) {
        const ex = it.ex;
        const c = classify(ex.n, ex.cmd, counters);
        phase = c.phase;
        const sw = swOf(ex.resp);
        const budget = { n: 200 };
        const cmdKids = keyElements(ex.cmd.children, budget, 0);
        const respKids = ex.resp ? keyElements(ex.resp.children, budget, 0) : [];
        const children = [{ label: 'Command', detail: cut(ex.cmd.hex || '', 28), target: ex.cmd, children: cmdKids.length ? cmdKids : undefined }];
        if (ex.resp) {
          const rb = fieldBadge(ex.resp);
          children.push({ label: 'Response', detail: sw ? sw : '', target: ex.resp, badge: rb || undefined, children: respKids.length ? respKids : undefined });
        }
        const noResp = !ex.resp || /no response/i.test(String(ex.resp.name || ''));
        item = { label: c.label, detail: noResp ? '→ no response' : '→ ' + (sw || 'invalid'), target: ex.cmd, children, sfi: c.sfi };
        // the SW1-SW2 field repeats a failed SW; problems elsewhere (ODA, AFL) get their own badge
        const b = swBadge(sw, ex.resp) || severityBadge([ex.cmd, ex.resp].filter(Boolean), (f) => f.name === 'SW1-SW2');
        if (b) item.badge = b;
      } else {
        const f = it.field;
        phase = SETUP_RE.test(String(f.name || '')) ? 'setup' : 'notes';
        item = { label: String(f.name || 'Entry'), detail: fieldDetail(f), target: f };
        const b = fieldBadge(f) || childBadge(f.children || []);
        if (b) item.badge = b;
      }
      if (!cur || cur.phase !== phase) {
        cur = { phase, items: [] };
        groups.push(cur);
      }
      cur.items.push(item);
    }
    return groups.map((g) => {
      let kids = g.items;
      if (g.phase === 'read') {
        // sub-groups by SFI, in the order the SFIs are first read
        const bySfi = new Map();
        for (const it of kids) {
          const k = it.sfi == null ? 'other' : it.sfi;
          if (!bySfi.has(k)) bySfi.set(k, []);
          bySfi.get(k).push(it);
        }
        if (bySfi.size > 1 || !bySfi.has('other')) {
          kids = [...bySfi.entries()].map(([k, items]) => ({
            label: k === 'other' ? 'Other records' : 'SFI ' + k,
            detail: plural(items.length, 'record'),
            target: items[0].target,
            badge: groupBadge(items),
            children: items,
            group: true,
            open: true,
          }));
        }
      }
      for (const it of g.items) delete it.sfi;
      const nEx = g.items.length;
      return {
        label: PHASES[g.phase] || g.phase,
        detail: g.phase === 'notes' || g.phase === 'setup' ? plural(nEx, 'entry', 'entries') : plural(nEx, 'exchange'),
        target: g.items[0].target,
        badge: groupBadge(g.items),
        children: kids,
        open: true,
        group: true,
      };
    });
  }
  function groupBadge(items) {
    let e = 0;
    let w = 0;
    for (const it of items) {
      if (!it.badge) continue;
      if (it.badge.kind === 'error') e++;
      else if (it.badge.kind === 'warn') w++;
    }
    if (e) return { text: plural(e + w, 'problem'), kind: 'error' };
    if (w) return { text: plural(w, 'warning'), kind: 'warn' };
    return undefined;
  }

  // JSON and XML trees open the same way: the top level (the JSON root, the XML root element) is
  // expanded, and so is each of its children, as long as the rows shown stay under OPEN_ROWS_MAX
  // (a large document keeps the children that do not fit, and every deeper level, collapsed).
  const OPEN_ROWS_MAX = 400;
  function openTop(top) {
    let rows = top.length;
    for (const n of top) {
      if (n.children && n.children.length) { n.open = true; rows += n.children.length; }
    }
    for (const n of top) {
      for (const c of n.children || []) {
        if (!c.children || !c.children.length || rows + c.children.length > OPEN_ROWS_MAX) continue;
        c.open = true;
        rows += c.children.length;
      }
    }
  }

  // ---------- JSON ----------
  function fromJson(src, Codec) {
    const text = String(src);
    const tokens = Codec.jsonTokens(text);
    const lossy = typeof Codec.jsonNumberLosesPrecision === 'function' ? Codec.jsonNumberLosesPrecision : () => false;
    let count = 0;
    let truncated = false;
    const rootList = [];
    const stack = []; // { node, keys: Map | null, index }
    let key = null; // { text, start }
    function place(node, start) {
      const f = stack[stack.length - 1];
      if (!f) { node.label = '(root)'; node.target = { start, end: -1 }; rootList.push(node); return true; }
      count++;
      if (count > MAX_NODES) { truncated = true; return false; }
      if (f.keys) {
        node.label = key.text === '' ? '""' : key.text;
        node.target = { start: key.start, end: -1 };
        const prev = f.keys.get(key.text);
        if (prev) prev.badge = { text: 'duplicate key: ignored', kind: 'warn' };
        f.keys.set(key.text, node);
      } else {
        node.label = '[' + f.index + ']';
        node.target = { start, end: -1 };
      }
      f.index++;
      f.node.children.push(node);
      return true;
    }
    for (let k = 0; k < tokens.length; k++) {
      const t = tokens[k];
      switch (t.t) {
        case 'key': key = { text: JSON.parse(t.s), start: t.o }; break;
        case '{': case '[': {
          const node = { label: '', detail: '', target: null, children: [], kind: t.t === '{' ? 'object' : 'array' };
          const ok = place(node, t.o);
          stack.push({ node: ok ? node : { children: [] }, keys: t.t === '{' ? new Map() : null, index: 0, real: ok });
          break;
        }
        case '}': case ']': {
          const f = stack.pop();
          if (!f.real) break;
          const n = f.node;
          n.target.end = t.o + 1;
          n.detail = n.kind === 'object' ? 'object · ' + plural(f.index, 'key') : 'array · ' + plural(f.index, 'item');
          if (!n.children.length) delete n.children;
          delete n.kind;
          break;
        }
        case 'str': case 'num': case 'lit': {
          const node = { label: '', detail: '', target: null };
          if (t.t === 'str') node.detail = cut(oneLine(t.s), 64);
          else node.detail = t.s;
          if (t.t === 'num' && lossy(t.s)) node.badge = { text: 'rounded by JavaScript', kind: 'warn' };
          if (place(node, t.o)) node.target.end = t.o + t.s.length;
          break;
        }
        default: break;
      }
    }
    openTop(rootList);
    return { nodes: rootList, count: count + rootList.length, truncated };
  }

  // ---------- XML ----------
  function fromXml(doc) {
    let count = 0;
    let truncated = false;
    function conv(node, depth) {
      if (count >= MAX_NODES) { truncated = true; return null; }
      count++;
      const target = { start: node.start, end: node.end };
      switch (node.type) {
        case 'element': {
          const kids = [];
          for (const a of node.attrs) {
            if (count >= MAX_NODES) { truncated = true; break; }
            count++;
            kids.push({ label: '@' + a.name, detail: cut(oneLine(a.value), 64), target: { start: a.start, end: a.end } });
          }
          let elems = 0;
          for (const c of node.children) {
            if (c.type === 'text' && !/[^ \t\r\n]/.test(c.raw)) continue;
            if (c.type === 'element') elems++;
            const k = conv(c, depth + 1);
            if (k) kids.push(k);
          }
          const onlyText = node.children.length && node.children.every((c) => c.type === 'text' || c.type === 'cdata');
          const detail = onlyText ? cut(oneLine(node.children.map((c) => c.value).join('')), 64)
            : elems ? plural(elems, 'element') : node.attrs.length ? plural(node.attrs.length, 'attribute') : 'empty';
          const out = { label: '<' + node.name + '>', detail, target };
          if (onlyText) out.children = kids.filter((k) => k.label[0] === '@');
          else out.children = kids;
          if (!out.children.length) delete out.children;
          return out;
        }
        case 'text': return { label: '#text', detail: cut(oneLine(node.value), 64), target };
        case 'cdata': return { label: '#cdata', detail: cut(oneLine(node.value), 64), target };
        case 'comment': return { label: '<!-- -->', detail: cut(oneLine(node.value), 64) || 'comment', target };
        case 'pi': return { label: '<?' + node.target + '?>', detail: cut(oneLine(node.value), 64), target };
        case 'decl': return { label: '<?xml?>', detail: cut(oneLine(node.raw.slice(5, -2)), 64), target };
        case 'doctype': return { label: '<!DOCTYPE>', detail: cut(oneLine(node.raw.slice(9, -1)), 64), target, badge: { text: 'not processed', kind: 'info' } };
        default: return null;
      }
    }
    const nodes = [];
    for (const c of doc.children) { const k = conv(c, 0); if (k) nodes.push(k); }
    openTop(nodes);
    return { nodes, count, truncated };
  }

  // ---------- Archives ----------
  function fromArchive(entries, opts) {
    const o = opts || {};
    const level = o.level || 0;
    const size = typeof o.size === 'function' ? o.size : (n) => n + ' bytes';
    const nested = o.nested || new Map();
    const rootDir = { dirs: new Map(), files: [], entry: null };
    function dirFor(parts) {
      let d = rootDir;
      for (const p of parts) {
        if (!d.dirs.has(p)) d.dirs.set(p, { name: p, dirs: new Map(), files: [], entry: null });
        d = d.dirs.get(p);
      }
      return d;
    }
    for (const e of entries || []) {
      if (!e) continue;
      const parts = String(e.name || '').split('/').filter((p) => p !== '' && p !== '.');
      if (!parts.length) parts.push(String(e.name || '(no name)'));
      if (e.dir) { dirFor(parts).entry = e; continue; }
      const d = dirFor(parts.slice(0, -1));
      d.files.push({ base: parts[parts.length - 1], e });
    }
    const cmp = (a, b) => a.localeCompare(b, 'en', { numeric: true, sensitivity: 'base' });
    function conv(d) {
      const out = [];
      for (const k of [...d.dirs.keys()].sort(cmp)) {
        const sub = d.dirs.get(k);
        const children = conv(sub);
        const files = countFiles(sub);
        const node = { label: k + '/', detail: plural(files, 'file'), target: sub.entry ? { level, index: sub.entry.index } : firstTarget(children), children, group: true };
        const b = groupBadge(children);
        if (b) node.badge = b;
        if (!children.length) delete node.children;
        out.push(node);
      }
      for (const f of d.files.sort((a, b) => cmp(a.base, b.base))) {
        const e = f.e;
        const node = { label: f.base, detail: e.type && e.type !== 'file' ? e.type : size(e.size), target: { level, index: e.index } };
        if (e.error) node.badge = { text: 'cannot extract', kind: 'error' };
        else if (e.encrypted) node.badge = { text: 'encrypted', kind: 'warn' };
        const sub = nested.get(e.index);
        if (sub) {
          node.children = sub;
          node.open = true;
          if (!node.badge) node.badge = { text: 'opened', kind: 'info' };
        }
        out.push(node);
      }
      return out;
    }
    function countFiles(d) {
      let n = d.files.length;
      for (const s of d.dirs.values()) n += countFiles(s);
      return n;
    }
    function firstTarget(nodes) {
      for (const n of nodes) { if (n.target) return n.target; }
      return null;
    }
    return conv(rootDir);
  }

  return { fromTrace, fromFields, fromJson, fromXml, fromArchive, severityBadge, classify };
});
