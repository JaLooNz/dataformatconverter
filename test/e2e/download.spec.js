'use strict';
const fs = require('node:fs');
const { test, expect, convertInput, openTab } = require('./fixtures');

const HEX = '00 01 7F 80 FE FF 48 65 6C 6C 6F';
const BYTES = Buffer.from(HEX.replace(/ /g, ''), 'hex');

async function prepare(page, name) {
  await page.goto('/');
  await convertInput(page, HEX, 'hex');
  await openTab(page, 'download');
  await page.fill('#dlName', name);
  await expect(page.locator('#dlInfo')).toContainText(BYTES.length + ' bytes');
}

test.describe('Download tab', () => {
  test('browser mode saves the buffer as an attachment', async ({ page }) => {
    await prepare(page, 'browser-mode.bin');
    await page.check('input[name=dlMode][value=browser]');
    await page.selectOption('#dlDisp', 'attachment');
    const [download] = await Promise.all([
      page.waitForEvent('download'),
      page.click('#dlForm button[type=submit]'),
    ]);
    expect(download.suggestedFilename()).toBe('browser-mode.bin');
    expect(fs.readFileSync(await download.path())).toEqual(BYTES);
  });

  test('server mode POSTs to /api/download and returns the same bytes', async ({ page }) => {
    await prepare(page, 'server-mode.bin');
    await page.check('input[name=dlMode][value=server]');
    await expect(page.locator('#dlInfo')).toContainText('sent to the server');
    await page.selectOption('#dlDisp', 'attachment');
    const [download, request] = await Promise.all([
      page.waitForEvent('download'),
      page.waitForRequest((r) => r.url().includes('/api/download') && r.method() === 'POST'),
      page.click('#dlForm button[type=submit]'),
    ]);
    expect(request.headers()['content-type']).toContain('application/x-www-form-urlencoded');
    expect(download.suggestedFilename()).toBe('server-mode.bin');
    expect(fs.readFileSync(await download.path())).toEqual(BYTES);
  });

  test('an empty buffer shows an error instead of downloading', async ({ page }) => {
    await page.goto('/#download');
    let downloaded = false;
    page.on('download', () => { downloaded = true; });
    await page.click('#dlForm button[type=submit]');
    await expect(page.locator('#status')).toContainText('Nothing to download');
    expect(downloaded).toBe(false);
  });

  test('same-origin fetch from the page is allowed', async ({ page }) => {
    await page.goto('/');
    const res = await page.evaluate(async () => {
      const r = await fetch('api/download?filename=x.bin', { method: 'POST', body: new Uint8Array([1, 2, 3]), headers: { 'Content-Type': 'application/octet-stream' } });
      return { status: r.status, cd: r.headers.get('content-disposition'), body: Array.from(new Uint8Array(await r.arrayBuffer())) };
    });
    expect(res.status).toBe(200);
    expect(res.cd).toContain('x.bin');
    expect(res.body).toEqual([1, 2, 3]);
  });

  test('cross-site POSTs to /api/download are refused with 403', async ({ request }) => {
    const body = { data: '48656C6C6F', encoding: 'hex', filename: 'x.txt' };
    const byOrigin = await request.post('/api/download', { data: body, headers: { Origin: 'https://evil.example' } });
    expect(byOrigin.status()).toBe(403);
    const byFetchSite = await request.post('/api/download', {
      data: body, headers: { Origin: 'https://evil.example', 'Sec-Fetch-Site': 'cross-site' },
    });
    expect(byFetchSite.status()).toBe(403);
    // A non-browser client (no Origin / Sec-Fetch-Site) is allowed
    const plain = await request.post('/api/download', { data: body });
    expect(plain.status()).toBe(200);
    expect(await plain.body()).toEqual(Buffer.from('Hello'));
  });

  test('a cross-site form post from another page is refused', async ({ page, baseURL, guard }) => {
    guard.allowOrigin('https://evil.example');
    guard.allowConsole(/status of 403/);
    // Serve a page on a different origin (intercepted, never hits the network) that
    // auto-submits a form to the app, as a hostile site would.
    await page.route('https://evil.example/', (route) => route.fulfill({
      contentType: 'text/html',
      body: '<form method="post" action="' + baseURL + '/api/download">' +
        '<input name="data" value="SGVsbG8="><input name="encoding" value="base64"></form>' +
        '<script>document.forms[0].submit()</script>',
    }));
    const [resp] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith('/api/download')),
      page.goto('https://evil.example/'),
    ]);
    expect(resp.status()).toBe(403);
  });
});
