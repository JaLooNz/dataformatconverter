/*
 * Installable / offline app support (see sw.js):
 *  - registers the service worker (only on http(s) in a secure context: localhost or HTTPS;
 *    plain-HTTP addresses on a LAN get no service worker, so no offline mode);
 *  - shows "A new version is available" with a Reload button when a new build is waiting;
 *  - shows an "Offline" indicator, and in the Download tab warns that "Via the server"
 *    needs the server while "In the browser" keeps working;
 *  - shows the release version in the footer.
 */
(function () {
  'use strict';
  const $ = (id) => document.getElementById(id);

  // Announce in the shared status line, as app.js does.
  let statusTimer;
  function announce(msg, isError) {
    const el = $('status');
    if (!el) return;
    el.textContent = msg;
    el.className = 'status show' + (isError ? ' error' : '');
    clearTimeout(statusTimer);
    statusTimer = setTimeout(() => { el.className = 'status'; }, isError ? 6000 : 4000);
  }

  // ---------- Version ----------
  fetch('precache.json').then((r) => (r.ok ? r.json() : null)).then((m) => {
    if (!m || typeof m.version !== 'string') return;
    $('appVersion').textContent = m.version;
    $('appFooter').hidden = false;
  }).catch(() => {});

  // ---------- Offline indicator and server downloads ----------
  // navigator.onLine is false when the device has no network at all; the server may still be
  // reachable (e.g. a container on localhost), so a server download first checks /healthz.
  let serverDown = false;
  function serverMode() {
    const r = document.querySelector('input[name="dlMode"]:checked');
    return !!r && r.value === 'server';
  }
  function updateDlOffline() {
    const note = $('dlOffline');
    if (note) note.hidden = !(serverMode() && (serverDown || !navigator.onLine));
  }
  function probeServer() {
    return fetch('healthz', { cache: 'no-store' }).then((r) => r.ok, () => false).then((ok) => {
      serverDown = !ok;
      updateDlOffline();
      return ok;
    });
  }
  function updateOnline(announceChange) {
    const offline = !navigator.onLine;
    $('offlineBadge').hidden = !offline;
    if (offline) serverDown = true;
    updateDlOffline();
    if (announceChange) announce(offline ? 'You are offline. The app keeps working from this device.' : 'Back online');
    if (!offline) probeServer();
  }
  window.addEventListener('online', () => updateOnline(true));
  window.addEventListener('offline', () => updateOnline(true));
  updateOnline(false);

  const dlForm = $('dlForm');
  if (dlForm) {
    document.querySelectorAll('input[name="dlMode"]').forEach((r) => r.addEventListener('change', updateDlOffline));
    let recheck = false;
    // Runs after app.js's submit handler, which has filled in the form for server mode.
    dlForm.addEventListener('submit', (e) => {
      if (e.defaultPrevented || !serverMode()) return;
      if (recheck) { recheck = false; return; }
      if (!serverDown && navigator.onLine) return;
      e.preventDefault();
      probeServer().then((ok) => {
        if (ok) { recheck = true; dlForm.requestSubmit(); return; }
        announce('The server cannot be reached, so "Via the server" is unavailable offline. Choose "In the browser" to save the file.', true);
      });
    });
  }

  // ---------- Service worker and updates ----------
  if (!('serviceWorker' in navigator) || !/^https?:$/.test(location.protocol) || !window.isSecureContext) return;
  const sw = navigator.serviceWorker;
  let waiting = null;
  let reloading = false;

  function showUpdate(worker) {
    waiting = worker;
    if (!$('updateBanner').hidden) return;
    $('updateBanner').hidden = false;
    announce('A new version is available. Use Reload to update.');
  }
  $('updateReload').addEventListener('click', () => {
    reloading = true;
    if (waiting) waiting.postMessage({ type: 'SKIP_WAITING' });
    else location.reload();
  });
  sw.addEventListener('controllerchange', () => {
    if (!reloading) return; // first install claiming the page: nothing to reload
    reloading = false;
    location.reload();
  });

  function watch(reg) {
    if (reg.waiting && sw.controller) showUpdate(reg.waiting);
    reg.addEventListener('updatefound', () => {
      const w = reg.installing;
      if (!w) return;
      w.addEventListener('statechange', () => {
        if (w.state === 'installed' && sw.controller) showUpdate(w);
      });
    });
    // Long-open pages look for a new release now and then.
    const check = () => { if (navigator.onLine) reg.update().catch(() => {}); };
    setInterval(check, 60 * 60 * 1000);
    window.addEventListener('online', check);
    document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') check(); });
  }

  sw.register('sw.js').then(watch).catch(() => {
    // Blocked (e.g. browser settings) or failed: the app still works online.
  });
})();
