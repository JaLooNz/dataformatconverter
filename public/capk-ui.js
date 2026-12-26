/*
 * "CA keys" dialog: the EMV CA public keys of CapkStore (lib/capk-store.js), opened from the
 * "CA keys (n)" buttons of the APDU / Card and TLV tabs. Add / edit / delete, import (paste or file,
 * with a preview), export as JSON and clear all. The keys live in this browser's localStorage only once
 * the user saves one; app.js passes them to the decoders and decodes again when the list changes.
 * All text is set with textContent.
 */
(function () {
  'use strict';
  if (typeof document === 'undefined' || typeof CapkStore === 'undefined') return;
  const $ = (id) => document.getElementById(id);
  const dlg = $('capkDialog');
  if (!dlg) return;
  const store = CapkStore.browser();
  const openers = ['apduCapkBtn', 'tlvCapkBtn'].map($).filter(Boolean);
  let lastOpener = null;
  let editing = null; // { rid, index } of the key being edited
  let preview = null; // parseImport result

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }
  function note(text) { $('capkNote').textContent = text || ''; }
  function formMsg(text, isError) { const m = $('capkFormMsg'); m.textContent = text || ''; m.className = 'capk-msg capk-wide' + (isError ? ' error' : ''); }
  const plural = (n, w) => n + ' ' + w + (n === 1 ? '' : 's');

  function updateButtons() {
    const n = store.count();
    for (const b of openers) {
      b.textContent = 'CA keys (' + n + ')';
    }
    $('capkCount').textContent = String(n);
  }

  function keyText(k, v) {
    if (k.type === 'ecc') {
      const s = CapkStore.ECC_SUITES[k.suite];
      return k.rid + ' / ' + k.index + ' — ECC ' + (s ? s.name : 'suite ' + k.suite);
    }
    return k.rid + ' / ' + k.index + ' — RSA ' + v.bits + ' bits, exponent ' + k.exponent;
  }
  function render() {
    updateButtons();
    const list = $('capkList');
    list.textContent = '';
    const keys = store.list();
    $('capkEmpty').hidden = keys.length > 0;
    $('capkClearAll').disabled = !keys.length;
    $('capkExport').disabled = !keys.length;
    $('capkClearConfirm').hidden = true;
    for (const k of keys) {
      const v = CapkStore.validate(k);
      const li = el('li', 'capk-item');
      li.dataset.id = CapkStore.keyId(k.rid, k.index);
      li.appendChild(el('div', 'capk-item-main', keyText(k, v) + (k.label ? ' · ' + k.label : '')));
      const meta = el('div', 'capk-item-meta');
      const cs = v.checksum.status;
      const csSpan = el('span', cs === 'mismatch' ? 'capk-bad' : null,
        cs === 'valid' ? 'Check sum: valid' : cs === 'mismatch' ? 'Check sum: MISMATCH (computed ' + v.checksum.computed + ')' : 'Check sum: not given');
      meta.appendChild(csSpan);
      meta.appendChild(document.createTextNode(' · '));
      meta.appendChild(el('span', v.expired ? 'capk-warn' : null, k.expiry ? 'Expires ' + k.expiry + (v.expired ? ' (Expired)' : '') : 'No expiry date'));
      if (k.kind) meta.appendChild(document.createTextNode(' · ' + (k.kind === 'test' ? 'Test key' : 'Live key')));
      li.appendChild(meta);
      const btns = el('div', 'capk-item-btns');
      const ed = el('button', null, 'Edit');
      ed.type = 'button';
      ed.dataset.act = 'edit';
      ed.setAttribute('aria-label', 'Edit key ' + k.rid + ' / ' + k.index);
      const del = el('button', null, 'Delete');
      del.type = 'button';
      del.dataset.act = 'delete';
      del.setAttribute('aria-label', 'Delete key ' + k.rid + ' / ' + k.index);
      btns.appendChild(ed);
      btns.appendChild(del);
      li.appendChild(btns);
      list.appendChild(li);
    }
    if (!store.persistent) note('This browser does not allow local storage here: keys are kept only until the page is closed.');
    else if (store.loadError) note(store.loadError);
  }

  // ----- form -----
  function setType(t) {
    $('capkType').value = t;
    for (const e of dlg.querySelectorAll('.capk-rsa')) e.hidden = t !== 'rsa';
    for (const e of dlg.querySelectorAll('.capk-ecc')) e.hidden = t !== 'ecc';
  }
  function clearForm() {
    editing = null;
    for (const id of ['capkRid', 'capkIndex', 'capkExponent', 'capkModulus', 'capkPub', 'capkChecksum', 'capkExpiry', 'capkLabel']) $(id).value = '';
    $('capkKind').value = '';
    $('capkSuite').value = '10';
    setType('rsa');
    $('capkFormTitle').textContent = 'Add a key';
    $('capkSave').textContent = 'Save key';
    $('capkCancelEdit').hidden = true;
  }
  function fillForm(k) {
    setType(k.type);
    $('capkRid').value = k.rid;
    $('capkIndex').value = k.index;
    $('capkExponent').value = k.exponent || '';
    $('capkModulus').value = k.modulus || '';
    $('capkSuite').value = k.suite || '10';
    $('capkPub').value = k.pub || '';
    $('capkChecksum').value = k.checksum || '';
    $('capkExpiry').value = k.expiry || '';
    $('capkKind').value = k.kind || '';
    $('capkLabel').value = k.label || '';
  }
  function formKey() {
    const t = $('capkType').value;
    const o = { rid: $('capkRid').value, index: $('capkIndex').value, type: t, checksum: $('capkChecksum').value, expiry: $('capkExpiry').value,
      kind: $('capkKind').value, label: $('capkLabel').value };
    if (t === 'rsa') { o.modulus = $('capkModulus').value; o.exponent = $('capkExponent').value || '03'; } else { o.suite = $('capkSuite').value; o.pub = $('capkPub').value; }
    return o;
  }
  $('capkType').addEventListener('change', () => setType($('capkType').value));
  $('capkSave').addEventListener('click', () => {
    const input = formKey();
    const k = CapkStore.normalize(input);
    const v = CapkStore.validate(k);
    if (!v.ok) { formMsg('Not saved: ' + v.errors.join('; '), true); return; }
    try {
      store.put(input, { replace: !!editing, previous: editing });
    } catch (e) { formMsg('Not saved: ' + e.message + (editing ? '' : '. Use Edit to change a stored key.'), true); return; }
    const was = editing;
    clearForm();
    formMsg((was ? 'Updated ' : 'Saved ') + k.rid + ' / ' + k.index + ' (' + (k.type === 'rsa' ? v.bits + ' bits' : 'ECC') + ')' +
      (v.checksum.status === 'mismatch' ? '. Warning: the check sum does not match the key (computed ' + v.checksum.computed + ')' : v.checksum.status === 'valid' ? '. Check sum valid' : '') +
      (v.expired ? '. Note: this key has expired' : '') + '.', v.checksum.status === 'mismatch');
  });
  $('capkCancelEdit').addEventListener('click', () => { clearForm(); formMsg(''); });
  $('capkList').addEventListener('click', (e) => {
    const b = e.target.closest('button[data-act]');
    if (!b) return;
    const li = b.closest('li');
    const [rid, index] = li.dataset.id.split('/');
    const k = store.get(rid, index);
    if (!k) return;
    if (b.dataset.act === 'edit') {
      fillForm(k);
      editing = { rid, index };
      $('capkFormTitle').textContent = 'Edit key ' + rid + ' / ' + index;
      $('capkSave').textContent = 'Save changes';
      $('capkCancelEdit').hidden = false;
      $('capkAddBox').open = true;
      formMsg('');
      $('capkRid').focus();
    } else {
      store.remove(rid, index);
      note('Deleted ' + rid + ' / ' + index + '.');
      const first = $('capkList').querySelector('button');
      (first || $('capkClose')).focus();
    }
  });

  // ----- import -----
  function showPreview() {
    preview = CapkStore.parseImport($('capkImportText').value);
    const box = $('capkPreview');
    box.hidden = false;
    const keys = preview.keys;
    const mismatch = keys.filter((k) => k.validation.checksum.status === 'mismatch').length;
    const dupes = keys.filter((k) => store.get(k.key.rid, k.key.index)).length;
    const skipped = preview.report.filter((r) => r.status === 'skipped' && r.reason !== 'Header row').length;
    const errors = preview.report.filter((r) => r.status === 'error').length;
    const parts = [plural(keys.length, 'valid key')];
    if (mismatch) parts.push(mismatch + ' with a check sum mismatch');
    if (skipped + errors) parts.push(plural(skipped + errors, 'line') + ' skipped');
    if (dupes) parts.push(dupes + ' already stored');
    $('capkPreviewSummary').textContent = 'Preview (' + (preview.format === 'table' ? 'table / lines' : preview.format.toUpperCase()) + '): ' + parts.join(', ') + '.';
    $('capkDupWrap').hidden = !dupes;
    $('capkImportSave').disabled = !keys.length;
    $('capkImportSave').textContent = keys.length ? 'Save ' + plural(keys.length, 'key') : 'Save keys';
    const list = $('capkPreviewList');
    list.textContent = '';
    const rows = preview.report.filter((r) => r.reason !== 'Header row');
    for (const r of rows.slice(0, 300)) {
      const k = r.status === 'ok' ? keys.find((x) => x.line === r.line) : null;
      let text = (r.line ? 'Line ' + r.line + ': ' : '') + (r.status === 'ok' ? 'OK ' : r.status === 'skipped' ? 'Skipped: ' : 'Error: ') + r.reason;
      if (k) {
        if (store.get(k.key.rid, k.key.index)) text += ' (already stored)';
        if (k.key.label) text += ' · ' + k.key.label;
        if (k.key.kind) text += ' · ' + k.key.kind;
        if (k.validation.expired) text += ' · Expired';
      }
      list.appendChild(el('li', r.status === 'error' || (k && k.validation.checksum.status === 'mismatch') ? 'capk-bad' : r.status === 'skipped' ? 'capk-warn' : null, text));
    }
    if (rows.length > 300) list.appendChild(el('li', null, '… and ' + (rows.length - 300) + ' more lines'));
  }
  function hidePreview() { preview = null; $('capkPreview').hidden = true; $('capkPreviewList').textContent = ''; }
  $('capkImportCheck').addEventListener('click', showPreview);
  $('capkImportCancel').addEventListener('click', () => { hidePreview(); note('Import cancelled; nothing was stored.'); });
  $('capkImportSave').addEventListener('click', () => {
    if (!preview || !preview.keys.length) return;
    let r;
    try { r = store.putMany(preview.keys.map((k) => k.key), { duplicates: $('capkDupMode').value }); } catch (e) { note('Not imported: ' + e.message); return; }
    hidePreview();
    $('capkImportText').value = '';
    note('Imported: ' + r.added + ' added, ' + r.replaced + ' replaced, ' + r.skipped + ' skipped.');
  });
  $('capkImportFile').addEventListener('change', (e) => {
    const f = e.target.files && e.target.files[0];
    e.target.value = '';
    if (!f) return;
    if (f.size > 4 * 1024 * 1024) { note('The file is too large (limit 4 MB).'); return; }
    f.text().then((t) => { $('capkImportText').value = t; showPreview(); }, () => note('Could not read the file.'));
  });

  // ----- export / clear -----
  $('capkExport').addEventListener('click', () => {
    const url = URL.createObjectURL(new Blob([store.exportJson()], { type: 'application/json' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = 'emv-ca-public-keys.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    note('Exported ' + plural(store.count(), 'key') + ' as emv-ca-public-keys.json.');
  });
  $('capkClearAll').addEventListener('click', () => {
    $('capkClearConfirm').hidden = false;
    $('capkClearConfirm').textContent = 'Yes, delete all ' + plural(store.count(), 'stored key');
    $('capkClearConfirm').focus();
  });
  $('capkClearConfirm').addEventListener('click', () => {
    store.clear();
    note('All stored CA keys were deleted from this browser.');
    $('capkClose').focus();
  });

  // ----- open / close -----
  function open(from) {
    lastOpener = from || null;
    note('');
    render();
    if (typeof dlg.showModal === 'function') dlg.showModal(); else dlg.setAttribute('open', '');
  }
  for (const b of openers) b.addEventListener('click', () => open(b));
  $('capkClose').addEventListener('click', () => dlg.close());
  dlg.addEventListener('click', (e) => { if (e.target === dlg) dlg.close(); });
  dlg.addEventListener('close', () => { if (lastOpener) lastOpener.focus(); });
  store.onChange(render);

  // The built-in example (APDU tab) can offer its made-up CA key.
  window.CapkUi = {
    open,
    addKey(k) { try { store.put(k, { replace: true }); return true; } catch (e) { return false; } },
  };

  clearForm();
  updateButtons();
})();
