/*
 * Archive tab: list, test and extract ZIP / 7z / TAR / gzip / TAR.GZ archives, and create them
 * (lib/archive.js, window.Archive; 7z through lib/sevenzip.js, window.SevenZip, when loaded).
 *
 * Open: a loaded file, the shared buffer (window.AppBuffer) or a dropped file (drop.js calls
 * window.AppPanels.archive.load(bytes, name)). Shows the format, totals, comment and warnings,
 * and a filterable table of entries (first ROW_MAX rows rendered) with per-entry Download,
 * Hex editor (the entry becomes the working buffer), Open in... (routed like a dropped file by
 * drop.js, with its "Open in" chooser) and Browse for entries that are archives themselves
 * (a breadcrumb goes back up). Test all checks every CRC; Extract all as ZIP repacks the files.
 * Create: files added from disk or the buffer, with editable names, as ZIP / TAR / TAR.GZ /
 * gzip / 7z, downloaded (a Blob built in the browser) or used as the buffer.
 * DOM content is built with textContent only; no network access.
 */
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const panel = $('tab-archive');
  if (!panel || typeof Archive === 'undefined') return;

  const ROW_MAX = 5000; // table rows rendered at once
  const ARCHIVE_NAME_RE = /\.(zip|jar|war|ear|apk|aar|xpi|epub|docx|xlsx|pptx|odt|ods|odp|7z|tar|tgz|taz|gz|tar\.gz|whl|nupkg|vsix|crx)$/i;

  const els = {};
  for (const id of ['arFile', 'arBuf', 'arCloseBtn', 'arErr', 'arCrumbs', 'arInfo', 'arInfoTitle', 'arFacts', 'arWarnBox', 'arWarnTitle',
    'arWarnings', 'arListBox', 'arFilter', 'arTestAll', 'arExtractAll', 'arListNote', 'arRows', 'arAddFiles', 'arBufName', 'arAddBuf',
    'arClearFiles', 'arCreateErr', 'arFilesNote', 'arFiles', 'arFormat', 'arOutName', 'arCreate', 'arCreateUse', 'arCreateInfo']) {
    els[id] = $(id);
  }

  const num = (n) => Number(n).toLocaleString('en-US');
  const plural = (n, w) => num(n) + ' ' + (n === 1 ? w : (w === 'entry' ? 'entries' : w + 's'));
  const FORMAT_LABEL = { zip: 'ZIP', '7z': '7z', tar: 'TAR', gzip: 'gzip', 'tar.gz': 'TAR.GZ (gzip-compressed TAR)' };
  function size(n) {
    if (n === null || n === undefined) return '—';
    if (n < 1024) return plural(n, 'byte');
    const u = ['KiB', 'MiB', 'GiB', 'TiB'];
    let v = n / 1024;
    let i = 0;
    while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
    return v.toFixed(v < 10 ? 1 : 0) + ' ' + u[i];
  }
  const pad = (n) => String(n).padStart(2, '0');
  function when(d) {
    if (!(d instanceof Date) || isNaN(d.getTime())) return '—';
    return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
  }
  const hex32 = (n) => (n >>> 0).toString(16).toUpperCase().padStart(8, '0');
  function status(msg, isError) {
    const p = window.AppPanels;
    if (p && typeof p.status === 'function') p.status(msg, isError);
  }
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }
  // The folder part of an entry name ("logs/sub/"), with a line-break opportunity (<wbr>) after
  // each '/', so long names wrap at path separators rather than inside a word.
  const BASE_NOWRAP_MAX = 40;
  function pathSpan(dirs) {
    const span = el('span', 'ar-path');
    for (const part of dirs.split(/(?<=\/)/)) {
      span.appendChild(document.createTextNode(part));
      span.appendChild(document.createElement('wbr'));
    }
    return span;
  }
  function button(text, act, i, aria, title) {
    const b = el('button', 'ar-act', text);
    b.type = 'button';
    b.dataset.act = act;
    b.dataset.i = String(i);
    if (aria) b.setAttribute('aria-label', aria);
    if (title) b.title = title;
    return b;
  }
  function safeFilename(name, fallback) {
    let n = String(name || '').split(/[/\\]/).filter(Boolean).pop() || '';
    n = n.replace(/[\x00-\x1f\x7f"<>:|?*\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g, '_').trim();
    if (!n || n === '.' || n === '..') n = fallback || 'file.bin';
    return n.slice(0, 200);
  }
  function download(bytes, name) {
    const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  }
  function readFile(file) {
    return new Promise((resolve, reject) => {
      const r = new FileReader();
      r.onload = () => resolve(new Uint8Array(r.result));
      r.onerror = () => reject(new Error('Could not read ' + file.name));
      r.readAsArrayBuffer(file);
    });
  }
  function bufferBytes() {
    const b = typeof AppBuffer !== 'undefined' ? AppBuffer.get() : null;
    return b && b.length ? b : null;
  }
  function bufferName() {
    return (typeof AppBuffer !== 'undefined' && typeof AppBuffer.name === 'function' && AppBuffer.name()) || '';
  }

  // ========== Open ==========
  // stack of { name, arc, check: Map(index -> { ok, text }) }; the last one is shown
  let stack = [];
  const cur = () => stack[stack.length - 1] || null;

  function setErr(msg) { els.arErr.textContent = msg || ''; }

  function openBytes(u8, name, nested, fromIndex) {
    setErr('');
    let arc;
    try {
      arc = Archive.open(u8, { name, depth: nested ? stack.length : 0 });
    } catch (e) {
      setErr('Cannot open ' + (name || 'the data') + ': ' + (e && e.message || e));
      return false;
    }
    if (!nested) stack = [];
    stack.push({ name: name || 'archive', arc, check: new Map(), from: nested ? fromIndex : null });
    els.arFilter.value = '';
    render();
    return true;
  }

  function closeAll() {
    stack = [];
    setErr('');
    render();
  }

  function renderCrumbs() {
    const c = els.arCrumbs;
    c.textContent = '';
    if (stack.length < 2) { c.hidden = true; return; }
    const ol = el('ol', 'ar-crumb-list');
    stack.forEach((s, i) => {
      const li = el('li');
      if (i === stack.length - 1) {
        const span = el('span', 'ar-crumb-cur', s.name);
        span.setAttribute('aria-current', 'location');
        li.appendChild(span);
      } else {
        const b = el('button', 'ar-crumb', s.name);
        b.type = 'button';
        b.dataset.level = String(i);
        b.setAttribute('aria-label', 'Back to ' + s.name);
        li.appendChild(b);
      }
      ol.appendChild(li);
    });
    c.appendChild(ol);
    c.hidden = false;
  }

  function renderInfo() {
    const s = cur();
    els.arFacts.textContent = '';
    els.arWarnings.textContent = '';
    if (!s) { els.arInfo.hidden = true; els.arWarnBox.hidden = true; return; }
    const a = s.arc;
    els.arInfoTitle.textContent = s.name;
    const files = a.entries.filter((e) => !e.dir).length;
    const dirs = a.entries.length - files;
    const facts = [
      'Format: ' + (FORMAT_LABEL[a.format] || a.format) + (a.zip64 ? ' (ZIP64)' : '') + (a.solid ? ', solid' : '') + (a.headerEncoded ? ', compressed headers' : ''),
      'Entries: ' + plural(files, 'file') + ', ' + plural(dirs, 'folder'),
      'Total size: ' + size(a.totalSize) + (a.totalCompressed !== null && a.totalCompressed !== undefined ? '; packed: ' + size(a.totalCompressed) : '') +
        '; archive file: ' + size(a.fileSize),
    ];
    if (a.innerName) facts.push('Name stored in the gzip header: ' + a.innerName);
    const errs = a.entries.filter((e) => e.error).length;
    if (errs) facts.push(plural(errs, 'entry') + ' cannot be extracted (see the Check column)');
    for (const f of facts) els.arFacts.appendChild(el('li', null, f));
    if (a.comment) {
      const li = el('li', 'ar-comment');
      li.appendChild(el('span', null, 'Comment: '));
      li.appendChild(el('span', 'ar-comment-text', a.comment.length > 4000 ? a.comment.slice(0, 4000) + '…' : a.comment));
      els.arFacts.appendChild(li);
    }
    const w = a.warnings || [];
    if (w.length) {
      els.arWarnTitle.textContent = 'Warning: ' + plural(w.length, 'problem') + ' found' + (w.length > 50 ? ' (the first 50 are listed)' : '') + ':';
      for (const t of w.slice(0, 50)) els.arWarnings.appendChild(el('li', null, t));
      els.arWarnBox.hidden = false;
    } else els.arWarnBox.hidden = true;
    els.arInfo.hidden = false;
  }

  function checkText(s, e) {
    if (e.error) return { cls: 'ar-bad', text: '✗ ' + e.error };
    const c = s.check.get(e.index);
    if (c) return c;
    if (e.dir) return { cls: '', text: 'folder' };
    if (e.type === 'symlink') return { cls: '', text: 'link → ' + (e.linkName || '?') };
    if (e.type === 'hardlink') return { cls: '', text: 'hard link → ' + (e.linkName || '?') };
    if (e.type !== 'file') return { cls: '', text: e.type };
    if (typeof e.crc32 === 'number') return { cls: '', text: 'CRC32 ' + hex32(e.crc32) + ' (not tested)' };
    return { cls: '', text: s.arc.format === 'gzip' ? 'CRC32 OK' : 'header checksum OK' };
  }

  function renderRows() {
    const s = cur();
    els.arRows.textContent = '';
    if (!s) { els.arListBox.hidden = true; return; }
    els.arListBox.hidden = false;
    const q = els.arFilter.value.trim().toLowerCase();
    const all = s.arc.entries;
    const match = q ? all.filter((e) => e.name.toLowerCase().indexOf(q) !== -1) : all;
    const frag = document.createDocumentFragment();
    const shown = match.slice(0, ROW_MAX);
    for (const e of shown) {
      const tr = el('tr');
      if (e.error) tr.className = 'ar-row-err';
      tr.dataset.i = String(e.index);
      const th = el('th', 'ar-name');
      th.scope = 'row';
      th.tabIndex = -1;
      const trimmed = e.name.replace(/\/$/, '');
      const cut = trimmed.lastIndexOf('/');
      const depth = trimmed ? trimmed.split('/').length - 1 : 0;
      if (depth) th.style.paddingLeft = Math.min(depth, 12) * 12 + 'px';
      if (cut >= 0) th.appendChild(pathSpan(trimmed.slice(0, cut + 1)));
      const base = trimmed.slice(cut + 1) + (e.dir ? '/' : '');
      // a file name stays on one line (the column grows to fit it); only very long ones may wrap
      th.appendChild(el('span', 'ar-base' + (e.dir ? ' ar-dirname' : '') + (base.length > BASE_NOWRAP_MAX ? ' ar-base-long' : ''), base));
      if (e.encrypted) th.appendChild(el('span', 'ar-tag', 'encrypted'));
      tr.appendChild(th);
      tr.appendChild(el('td', 'ar-num', e.dir ? '—' : size(e.size)));
      tr.appendChild(el('td', 'ar-num', e.dir ? '—' : size(e.compressedSize)));
      const ratio = !e.dir && e.size > 0 && typeof e.compressedSize === 'number' ? Math.round((e.compressedSize / e.size) * 100) + '%' : '—';
      tr.appendChild(el('td', 'ar-num', ratio));
      const wd = el('td', 'ar-when');
      const w = when(e.mtime);
      // date and time each stay on one line; the cell may wrap between them
      w.split(' ').forEach((part, k) => { if (k) wd.appendChild(document.createTextNode(' ')); wd.appendChild(el('span', null, part)); });
      tr.appendChild(wd);
      tr.appendChild(el('td', null, e.dir ? '—' : e.method || '—'));
      const c = checkText(s, e);
      tr.appendChild(el('td', 'ar-check ' + c.cls, c.text));
      const td = el('td', 'ar-acts');
      if (!e.dir) {
        const can = !e.error;
        const nm = e.name;
        const b1 = button('Download', 'dl', e.index, 'Download ' + nm);
        const b2 = button('Hex editor', 'hex', e.index, 'Open ' + nm + ' in the hex editor (makes it the working buffer)');
        const b3 = button('Open in…', 'route', e.index, 'Open in… ' + nm + ': the best matching tab, as if the file were dropped');
        for (const b of [b1, b2, b3]) { b.disabled = !can; td.appendChild(b); }
        if (can && ARCHIVE_NAME_RE.test(nm)) td.appendChild(button('Browse', 'browse', e.index, 'Browse the archive ' + nm));
      }
      tr.appendChild(td);
      frag.appendChild(tr);
    }
    els.arRows.appendChild(frag);
    let note = q ? plural(match.length, 'entry') + ' of ' + num(all.length) + ' match "' + els.arFilter.value.trim() + '"' : plural(all.length, 'entry');
    if (match.length > shown.length) note += '; the first ' + num(shown.length) + ' are shown, use the filter to find others';
    els.arListNote.textContent = note + '.';
    els.arExtractAll.disabled = !all.some((e) => !e.dir && !e.error);
    els.arTestAll.disabled = !all.some((e) => !e.dir && !e.error);
  }

  function render() {
    renderCrumbs();
    renderInfo();
    renderRows();
    renderOutline();
    els.arCloseBtn.disabled = !stack.length;
  }

  // ----- outline: folder tree of the open archive, with archives opened inside it (Browse) nested -----
  const outline = typeof Outline !== 'undefined' && typeof OutlineModel !== 'undefined'
    ? Outline.create({ host: els.arListBox, id: 'arOutline', title: 'Outline', label: 'Archive contents', onChoose: (n) => { if (n.target) goToEntry(n.target.level, n.target.index); } })
    : null;
  function renderOutline() {
    if (!outline) return;
    if (!stack.length) { outline.clear(); return; }
    let nested = null;
    for (let k = stack.length - 1; k >= 0; k--) {
      const s = stack[k];
      const m = new Map();
      if (nested && stack[k + 1] && typeof stack[k + 1].from === 'number') m.set(stack[k + 1].from, nested);
      nested = OutlineModel.fromArchive(s.arc.entries, { level: k, size, nested: m });
    }
    outline.setNodes(nested || []);
  }
  // Show entry `index` of the archive at stack level `level` (going back up to it when needed).
  function goToEntry(level, index) {
    if (level >= stack.length || !stack[level].arc.entries[index]) return;
    if (level < stack.length - 1) {
      stack = stack.slice(0, level + 1);
      els.arFilter.value = '';
      render();
    }
    const s = cur();
    const e = s.arc.entries[index];
    const rowOf = () => els.arRows.querySelector('tr[data-i="' + index + '"]');
    if (!rowOf()) { els.arFilter.value = ''; renderRows(); }
    if (!rowOf()) { els.arFilter.value = e.name; renderRows(); }
    const tr = rowOf();
    if (!tr) return;
    els.arRows.querySelectorAll('tr.ar-row-cur').forEach((x) => { x.classList.remove('ar-row-cur'); x.removeAttribute('aria-current'); });
    tr.classList.add('ar-row-cur');
    tr.setAttribute('aria-current', 'true');
    const th = tr.querySelector('th');
    th.focus({ preventScroll: true });
    th.scrollIntoView({ block: 'nearest' });
    status('Entry ' + e.name + (stack.length > 1 ? ' in ' + s.name : ''));
  }

  function entryBytes(i) {
    const s = cur();
    const e = s.arc.entries[i];
    try {
      const data = Archive.extract(s.arc, i);
      if (typeof e.crc32 === 'number' && s.arc.format !== 'tar' && s.arc.format !== 'tar.gz') s.check.set(i, { cls: 'ar-ok', text: '✓ CRC32 ' + hex32(e.crc32) + ' OK' });
      return { e, data };
    } catch (err) {
      const msg = String(err && err.message || err);
      s.check.set(i, { cls: 'ar-bad', text: '✗ ' + msg.replace(e.name + ': ', '') });
      setErr('Cannot extract ' + e.name + ': ' + msg.replace(e.name + ': ', ''));
      return null;
    }
  }

  // Refresh the check cell of one row in place (keeps focus on its buttons).
  function refreshCheck(i) {
    const s = cur();
    const b = els.arRows.querySelector('button[data-i="' + i + '"]');
    const tr = b && b.closest('tr');
    if (!tr) return;
    const c = checkText(s, s.arc.entries[i]);
    const td = tr.querySelector('.ar-check');
    td.className = 'ar-check ' + c.cls;
    td.textContent = c.text;
  }

  els.arRows.addEventListener('click', (ev) => {
    const b = ev.target.closest && ev.target.closest('button.ar-act');
    if (!b || b.disabled || !cur()) return;
    const i = Number(b.dataset.i);
    setErr('');
    const r = entryBytes(i);
    refreshCheck(i);
    if (!r) return;
    const nm = safeFilename(r.e.name, 'entry' + (i + 1) + '.bin');
    const p = window.AppPanels;
    if (b.dataset.act === 'dl') {
      download(r.data, nm);
      status('Saved ' + nm + ' (' + plural(r.data.length, 'byte') + ')');
    } else if (b.dataset.act === 'hex') {
      if (p && p.hexeditor && typeof p.hexeditor.load === 'function') p.hexeditor.load(r.data, nm);
      else if (typeof AppBuffer !== 'undefined') AppBuffer.set(r.data, 'archive');
      status('The buffer now holds ' + nm + ' (' + plural(r.data.length, 'byte') + ')');
    } else if (b.dataset.act === 'route') {
      if (window.DropRoute && typeof window.DropRoute.open === 'function') window.DropRoute.open(r.data, nm);
      else if (p && p.hexeditor) p.hexeditor.load(r.data, nm);
    } else if (b.dataset.act === 'browse') {
      if (openBytes(r.data, nm, true, i)) {
        status('Opened ' + nm + ' inside ' + stack[stack.length - 2].name);
        els.arFilter.focus();
      }
    }
  });

  els.arCrumbs.addEventListener('click', (ev) => {
    const b = ev.target.closest && ev.target.closest('button.ar-crumb');
    if (!b) return;
    stack = stack.slice(0, Number(b.dataset.level) + 1);
    render();
    const last = els.arCrumbs.querySelector('button.ar-crumb:last-of-type');
    (els.arCrumbs.hidden ? els.arFilter : (last || els.arFilter)).focus();
  });

  let filterTimer = 0;
  els.arFilter.addEventListener('input', () => {
    clearTimeout(filterTimer);
    filterTimer = setTimeout(renderRows, 150);
  });

  els.arTestAll.addEventListener('click', () => {
    const s = cur();
    if (!s) return;
    setErr('');
    let items;
    try { items = Archive.extractAll(s.arc); } catch (e) { setErr('Cannot test: ' + (e && e.message || e)); return; }
    let ok = 0;
    const bad = [];
    const crcFormat = s.arc.format !== 'tar' && s.arc.format !== 'tar.gz';
    s.arc.entries.forEach((e, i) => {
      if (e.dir || e.error) return;
      const it = items[i];
      if (it && !it.error) {
        ok++;
        s.check.set(e.index, { cls: 'ar-ok', text: '✓ ' + (typeof e.crc32 === 'number' && crcFormat ? 'CRC32 ' + hex32(e.crc32) + ' OK' : 'OK') });
      } else {
        bad.push(e.name);
        s.check.set(e.index, { cls: 'ar-bad', text: '✗ ' + String(it && it.error || 'failed').replace(e.name + ': ', '') });
      }
    });
    renderRows();
    const skipped = s.arc.entries.filter((e) => e.error).length;
    const msg = 'Tested ' + plural(ok + bad.length, 'file') + ': ' + num(ok) + ' OK' + (bad.length ? ', ' + num(bad.length) + ' failed (' + bad.slice(0, 3).join(', ') + (bad.length > 3 ? ', …' : '') + ')' : '') +
      (skipped ? '; ' + plural(skipped, 'entry') + ' cannot be extracted' : '') + '.';
    els.arListNote.textContent = msg;
    status(msg, bad.length > 0);
  });

  els.arExtractAll.addEventListener('click', async () => {
    const s = cur();
    if (!s) return;
    setErr('');
    let items;
    try { items = Archive.extractAll(s.arc); } catch (e) { setErr('Cannot extract: ' + e.message); return; }
    const files = [];
    let failed = 0;
    for (const it of items) {
      if (it.error) { failed++; continue; }
      files.push({ name: it.name, dir: it.dir, data: it.data, mtime: it.mtime || undefined });
    }
    if (!files.some((f) => !f.dir)) { setErr('Nothing could be extracted.'); return; }
    try {
      const out = await Archive.create('zip', files, {});
      const base = safeFilename(s.name, 'archive').replace(/\.(tar\.gz|tgz|tar|gz|7z|zip)$/i, '') || 'archive';
      const nm = base + (s.arc.format === 'zip' ? '-extracted' : '') + '.zip';
      download(out, nm);
      status('Saved ' + nm + ' with ' + plural(files.filter((f) => !f.dir).length, 'file') + (failed ? '; ' + num(failed) + ' could not be extracted' : ''), failed > 0);
    } catch (e) {
      setErr('Cannot create the ZIP archive: ' + e.message);
    }
  });

  els.arFile.addEventListener('change', async (ev) => {
    const f = ev.target.files && ev.target.files[0];
    ev.target.value = '';
    if (!f) return;
    try {
      const u8 = await readFile(f);
      if (openBytes(u8, f.name, false)) status('Opened ' + f.name + ' (' + plural(u8.length, 'byte') + ')');
    } catch (e) { setErr(e.message); }
  });
  els.arBuf.addEventListener('click', () => {
    const b = bufferBytes();
    if (!b) { setErr('The buffer is empty. Load or paste data in the Convert tab first.'); return; }
    openBytes(b, bufferName() || 'buffer', false);
  });
  els.arCloseBtn.addEventListener('click', () => { closeAll(); els.arFile.focus(); });

  // ========== Create ==========
  let files = []; // { name, data, mtime }

  const SZ = () => (typeof SevenZip !== 'undefined' && SevenZip && typeof SevenZip.create === 'function' ? SevenZip : null);
  function sevenMethods() {
    const S = SZ();
    if (!S) return [];
    return typeof Archive.sevenZipCreateMethods === 'function' ? Archive.sevenZipCreateMethods() : (Array.isArray(S.createMethods) ? S.createMethods : ['copy']);
  }
  (function addSevenZipOptions() {
    const m = sevenMethods();
    if (m.includes('lzma')) els.arFormat.appendChild(new Option('7z (LZMA)', '7z-lzma'));
    if (m.includes('copy') || !m.length) {
      const o = new Option(m.length ? '7z (stored, no compression)' : '7z (not available)', '7z-copy');
      o.disabled = !m.length;
      els.arFormat.appendChild(o);
    }
  })();
  const EXT = { zip: '.zip', 'zip-stored': '.zip', tar: '.tar', 'tar.gz': '.tar.gz', '7z-lzma': '.7z', '7z-copy': '.7z' };
  function outExt() {
    if (els.arFormat.value === 'gzip') return files.length === 1 ? null : '.gz';
    return EXT[els.arFormat.value];
  }
  function syncOutName() {
    const v = els.arOutName.value.trim();
    let base = v.replace(/\.(tar\.gz|tgz|tar|gz|7z|zip)$/i, '') || 'archive';
    if (els.arFormat.value === 'gzip') {
      els.arOutName.value = files.length === 1 ? safeFilename(files[0].name.split('/').pop(), 'file') + '.gz' : base + '.gz';
      return;
    }
    els.arOutName.value = base + outExt();
  }

  function renderFiles() {
    els.arFiles.textContent = '';
    files.forEach((f, i) => {
      const li = el('li', 'ar-file');
      const lab = el('label', 'ar-file-label');
      lab.appendChild(el('span', 'visually-hidden', 'Name in the archive of file ' + (i + 1)));
      const inp = el('input');
      inp.type = 'text';
      inp.value = f.name;
      inp.spellcheck = false;
      inp.autocomplete = 'off';
      inp.dataset.i = String(i);
      inp.className = 'ar-file-name';
      lab.appendChild(inp);
      li.appendChild(lab);
      li.appendChild(el('span', 'ar-file-size muted', size(f.data.length)));
      const rm = el('button', 'ar-file-rm', 'Remove');
      rm.type = 'button';
      rm.dataset.i = String(i);
      rm.setAttribute('aria-label', 'Remove ' + f.name);
      li.appendChild(rm);
      els.arFiles.appendChild(li);
    });
    const total = files.reduce((n, f) => n + f.data.length, 0);
    els.arFilesNote.textContent = files.length ? plural(files.length, 'file') + ', ' + size(total) + ' in total. Names may contain folders (a/b.txt).' : 'No files added yet.';
    const none = !files.length;
    els.arCreate.disabled = none;
    els.arCreateUse.disabled = none;
    els.arClearFiles.disabled = none;
  }
  function addFile(name, data) {
    files.push({ name: String(name || 'file' + (files.length + 1)).replace(/\\/g, '/'), data, mtime: new Date() });
  }

  els.arAddFiles.addEventListener('change', async (ev) => {
    const list = [...(ev.target.files || [])];
    ev.target.value = '';
    els.arCreateErr.textContent = '';
    for (const f of list) {
      try {
        const data = await readFile(f);
        files.push({ name: f.name, data, mtime: f.lastModified ? new Date(f.lastModified) : new Date() });
      } catch (e) { els.arCreateErr.textContent = e.message; }
    }
    renderFiles();
    if (els.arFormat.value === 'gzip') syncOutName();
    if (list.length) status('Added ' + plural(list.length, 'file'));
  });
  els.arAddBuf.addEventListener('click', () => {
    const b = bufferBytes();
    els.arCreateErr.textContent = '';
    if (!b) { els.arCreateErr.textContent = 'The buffer is empty. Load or paste data in the Convert tab first.'; return; }
    const nm = els.arBufName.value.trim() || bufferName() || 'buffer.bin';
    addFile(nm, b.slice());
    renderFiles();
    if (els.arFormat.value === 'gzip') syncOutName();
    status('Added the buffer as ' + nm + ' (' + plural(b.length, 'byte') + ')');
  });
  els.arClearFiles.addEventListener('click', () => { files = []; renderFiles(); els.arAddFiles.focus(); });
  els.arFiles.addEventListener('input', (ev) => {
    const t = ev.target;
    if (t.classList && t.classList.contains('ar-file-name')) files[Number(t.dataset.i)].name = t.value;
  });
  els.arFiles.addEventListener('change', (ev) => {
    const t = ev.target;
    if (!t.classList || !t.classList.contains('ar-file-name')) return;
    const rm = t.closest('li').querySelector('.ar-file-rm');
    if (rm) rm.setAttribute('aria-label', 'Remove ' + t.value);
    if (els.arFormat.value === 'gzip') syncOutName();
  });
  els.arFiles.addEventListener('click', (ev) => {
    const b = ev.target.closest && ev.target.closest('button.ar-file-rm');
    if (!b) return;
    const i = Number(b.dataset.i);
    const gone = files[i];
    files.splice(i, 1);
    renderFiles();
    const next = els.arFiles.querySelectorAll('button.ar-file-rm')[Math.min(i, files.length - 1)];
    (next || els.arAddFiles).focus();
    status('Removed ' + (gone ? gone.name : 'the file'));
  });
  els.arFormat.addEventListener('change', syncOutName);

  async function build() {
    els.arCreateErr.textContent = '';
    els.arCreateInfo.textContent = '';
    if (!files.length) { els.arCreateErr.textContent = 'Add at least one file first.'; return null; }
    const v = els.arFormat.value;
    const fmt = v === 'zip-stored' ? 'zip' : (/^7z/.test(v) ? '7z' : v);
    const opts = {};
    if (v === 'zip-stored') opts.method = 'stored';
    if (v === '7z-lzma') opts.method = 'lzma';
    if (v === '7z-copy') opts.method = 'copy';
    const names = new Set();
    for (const f of files) {
      if (!f.name.trim()) { els.arCreateErr.textContent = 'Every file needs a name.'; return null; }
      if (names.has(f.name)) { els.arCreateErr.textContent = 'Two files are both named ' + f.name + '; rename one of them.'; return null; }
      names.add(f.name);
    }
    try {
      els.arCreate.disabled = true;
      els.arCreateUse.disabled = true;
      const out = await Archive.create(fmt, files.map((f) => ({ name: f.name, data: f.data, mtime: f.mtime })), opts);
      const total = files.reduce((n, f) => n + f.data.length, 0);
      els.arCreateInfo.textContent = 'Created a ' + (els.arFormat.selectedOptions[0] || {}).textContent + ' archive of ' + size(out.length) +
        ' from ' + plural(files.length, 'file') + ' (' + size(total) + ').';
      return out;
    } catch (e) {
      els.arCreateErr.textContent = 'Cannot create the archive: ' + (e && e.message || e);
      return null;
    } finally {
      renderFiles();
    }
  }
  els.arCreate.addEventListener('click', async () => {
    const out = await build();
    if (!out) return;
    const nm = safeFilename(els.arOutName.value, 'archive' + (outExt() || '.gz'));
    download(out, nm);
    status('Saved ' + nm + ' (' + plural(out.length, 'byte') + ')');
  });
  els.arCreateUse.addEventListener('click', async () => {
    const out = await build();
    if (!out || typeof AppBuffer === 'undefined') return;
    AppBuffer.set(out, 'archive');
    status('The buffer now holds the ' + plural(out.length, 'byte') + ' archive');
  });

  render();
  renderFiles();

  window.AppPanels = window.AppPanels || {};
  window.AppPanels.archive = {
    load(u8, name) {
      const p = window.AppPanels;
      if (p && typeof p.loadFile === 'function') p.loadFile(u8, name);
      if (p && typeof p.showTab === 'function' && p.activeTab() !== 'archive') p.showTab('archive');
      openBytes(u8 instanceof Uint8Array ? u8 : new Uint8Array(u8 || 0), name || 'archive', false);
    },
  };
})();
