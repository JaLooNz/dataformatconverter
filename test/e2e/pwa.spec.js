'use strict';
// Installable / offline app: service worker, web app manifest, offline use and updates.
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { AxeBuilder } = require('@axe-core/playwright');
const { test, expect, openTab, convertInput, makePng } = require('./fixtures');

// Other specs block service workers (playwright.config.js); these need them.
test.use({ serviceWorkers: 'allow' });

const ROOT = path.join(__dirname, '..', '..');
// Requests that fail while the browser is offline are logged by Chromium as console errors.
const OFFLINE_NOISE = /ERR_INTERNET_DISCONNECTED|Failed to fetch/;

async function waitForControl(page) {
  await page.evaluate(async () => {
    await navigator.serviceWorker.ready;
    if (!navigator.serviceWorker.controller) {
      await new Promise((r) => navigator.serviceWorker.addEventListener('controllerchange', r, { once: true }));
    }
  });
}

const pageManifest = (page) => page.evaluate(() => fetch('precache.json').then((r) => r.json()));

test('service worker registers, precaches the app and controls the page', async ({ page }) => {
  await page.goto('/');
  await waitForControl(page);
  const info = await page.evaluate(async () => {
    const reg = await navigator.serviceWorker.getRegistration();
    const keys = await caches.keys();
    const cache = await caches.open(keys[0]);
    const cached = (await cache.keys()).map((r) => new URL(r.url).pathname);
    return { scope: reg.scope, script: navigator.serviceWorker.controller.scriptURL, keys, cached };
  });
  expect(info.scope).toBe(new URL('/', page.url()).href);
  expect(new URL(info.script).pathname).toBe('/sw.js');
  const manifest = await pageManifest(page);
  expect(info.keys).toEqual(['dfc-' + manifest.build]);
  for (const f of Object.keys(manifest.files)) expect(info.cached).toContain('/' + f);
  expect(info.cached).toContain('/precache.json');
  expect(info.cached).not.toContain('/sw.js');
  await expect(page.locator('#appFooter')).toBeVisible();
  await expect(page.locator('#appVersion')).toHaveText(manifest.version);
  await expect(page.locator('#updateBanner')).toBeHidden();
  await expect(page.locator('#offlineBadge')).toBeHidden();
});

test('web app manifest is valid and its icons load', async ({ page, request }) => {
  await page.goto('/');
  const href = await page.locator('link[rel=manifest]').getAttribute('href');
  const res = await request.get(href);
  expect(res.headers()['content-type']).toMatch(/^application\/manifest\+json/);
  const m = await res.json();
  expect(m).toMatchObject({ name: 'Data Format Converter', start_url: '.', scope: '.', display: 'standalone' });
  expect(m.short_name.length).toBeLessThanOrEqual(12);
  expect(m.theme_color).toMatch(/^#[0-9a-f]{6}$/i);
  expect(m.background_color).toMatch(/^#[0-9a-f]{6}$/i);
  const sizes = m.icons.map((i) => i.sizes + ' ' + (i.purpose || 'any'));
  expect(sizes).toEqual(expect.arrayContaining(['any any', '192x192 any', '512x512 any', '512x512 maskable']));
  for (const icon of m.icons) {
    const r = await request.get(icon.src);
    expect(r.status(), icon.src).toBe(200);
    expect(r.headers()['content-type']).toBe(icon.type);
    if (icon.type === 'image/png') {
      const size = await page.evaluate(async (src) => {
        const img = new Image();
        img.src = src;
        await img.decode();
        return img.naturalWidth + 'x' + img.naturalHeight;
      }, icon.src);
      expect(size).toBe(icon.sizes);
    }
  }
  const touch = await page.locator('link[rel=apple-touch-icon]').getAttribute('href');
  expect((await request.get(touch)).status()).toBe(200);
  await expect(page.locator('meta[name=theme-color]')).toHaveCount(2);
});

test('works offline after the first visit', async ({ page, context, guard }) => {
  guard.allowConsole(OFFLINE_NOISE);
  await page.goto('/');
  await waitForControl(page);
  await context.setOffline(true);
  await page.reload();
  await expect(page.locator('h1')).toHaveText('Data Format Converter');
  await expect(page.locator('#offlineBadge')).toBeVisible();
  await expect(page.locator('#appVersion')).not.toBeEmpty();

  // Structure tab: the parser runs in a worker loaded from the cache.
  await openTab(page, 'structure');
  await page.setInputFiles('#stFile', { name: 'tiny.png', mimeType: 'image/png', buffer: makePng(2, 2) });
  await expect(page.locator('#stTree [role=tree]')).toBeVisible({ timeout: 15000 });
  await expect(page.locator('#stTree')).toContainText(/IHDR/);

  // Convert still works.
  await convertInput(page, '48656C6C6F', 'hex');
  await expect(page.locator('#outText')).toHaveValue('Hello');

  // Download: browser mode works, server mode explains why it can't.
  await openTab(page, 'download');
  await expect(page.locator('#dlOffline')).toBeHidden();
  const [dl] = await Promise.all([page.waitForEvent('download'), page.click('#dlForm button[type=submit]')]);
  expect(await fs.promises.readFile(await dl.path(), 'utf8')).toBe('Hello');
  await page.check('input[name=dlMode][value=server]');
  await expect(page.locator('#dlOffline')).toBeVisible();
  await page.click('#dlForm button[type=submit]');
  await expect(page.locator('#status')).toContainText('server cannot be reached');

  const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(results.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical').map((v) => v.id)).toEqual([]);

  // Back online: the indicator and the note go away.
  await context.setOffline(false);
  await expect(page.locator('#offlineBadge')).toBeHidden();
  await expect(page.locator('#dlOffline')).toBeHidden();
});

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}

// A second server on its own port, serving a temporary copy of public/ (PUBLIC_DIR).
async function startCopyServer(version) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dfc-e2e-public-'));
  fs.cpSync(path.join(ROOT, 'public'), dir, { recursive: true });
  fs.rmSync(path.join(dir, 'precache.json'), { force: true });
  const port = await freePort();
  const child = spawn(process.execPath, ['server.js'], {
    cwd: ROOT,
    env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', PUBLIC_DIR: dir, APP_VERSION: version },
    stdio: 'ignore',
  });
  const origin = 'http://127.0.0.1:' + port;
  for (let i = 0; ; i++) {
    try { if ((await fetch(origin + '/healthz')).ok) break; } catch (e) { /* not up yet */ }
    if (i > 100 || child.exitCode !== null) throw new Error('copy server did not start');
    await new Promise((r) => setTimeout(r, 100));
  }
  const stop = () => {
    if (child.exitCode === null) child.kill('SIGTERM');
    fs.rmSync(dir, { recursive: true, force: true });
  };
  return { dir, origin, stop };
}

test('a new release shows the update banner and Reload switches to it', async ({ page, guard }) => {
  const srv = await startCopyServer('26.12.24');
  guard.allowOrigin(srv.origin);
  try {
    await page.goto(srv.origin + '/');
    await waitForControl(page);
    const v1 = await pageManifest(page);
    expect(v1.version).toBe('26.12.24');
    await expect(page.locator('#appVersion')).toHaveText('26.12.24');

    // Ship a change: any app file.
    fs.appendFileSync(path.join(srv.dir, 'style.css'), '\n/* next release */\n');
    await page.evaluate(async () => (await navigator.serviceWorker.getRegistration()).update());
    await expect(page.locator('#updateBanner')).toBeVisible({ timeout: 15000 });
    await expect(page.locator('#updateBanner')).toContainText('A new version is available');
    await expect(page.locator('#status')).toContainText('A new version is available');
    // The old version keeps running until the user reloads.
    expect((await pageManifest(page)).build).toBe(v1.build);

    await Promise.all([page.waitForEvent('load'), page.click('#updateReload')]);
    await waitForControl(page);
    const v2 = await pageManifest(page);
    expect(v2.build).not.toBe(v1.build);
    const served = await (await fetch(srv.origin + '/precache.json')).json();
    expect(v2.build).toBe(served.build);
    expect(await page.evaluate(() => caches.keys())).toEqual(['dfc-' + v2.build]);
    const css = await page.evaluate(() => fetch('style.css').then((r) => r.text()));
    expect(css).toContain('/* next release */');
    await expect(page.locator('#updateBanner')).toBeHidden();
  } finally {
    srv.stop();
  }
});
