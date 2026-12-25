'use strict';
// Shared Playwright fixtures for the e2e suite.
// Every test gets a `page` that records, and at the end asserts there were none of:
//   - console errors / uncaught page errors
//   - Content-Security-Policy violations (securitypolicyviolation events)
//   - requests to any origin other than the app's own server (the app must work offline)
const base = require('@playwright/test');
const zlib = require('node:zlib');

const test = base.test.extend({
  guard: [async ({ page, baseURL }, use) => {
    const origin = new URL(baseURL).origin;
    const problems = { console: [], pageErrors: [], csp: [], foreign: [] };
    page.on('console', (m) => { if (m.type() === 'error') problems.console.push(m.text()); });
    page.on('pageerror', (e) => problems.pageErrors.push(String(e && e.stack || e)));
    page.on('request', (r) => {
      const u = r.url();
      if (/^(data|blob|about):/.test(u)) return;
      if (new URL(u).origin !== origin) problems.foreign.push(u);
    });
    await page.exposeFunction('__e2eCsp', (v) => problems.csp.push(v));
    await page.addInitScript(() => {
      document.addEventListener('securitypolicyviolation', (e) => {
        window.__e2eCsp(e.violatedDirective + ' ' + (e.blockedURI || '') + ' ' + (e.sourceFile || '') + ':' + e.lineNumber);
      });
    });
    // Tests that provoke errors on purpose can whitelist console text with guard.allowConsole(/re/)
    // and other origins they serve themselves (page.route) with guard.allowOrigin('https://x').
    const allowed = [];
    const origins = [];
    await use({ problems, allowConsole: (re) => allowed.push(re), allowOrigin: (o) => origins.push(o) });
    const consoleErrors = problems.console.filter((t) => !allowed.some((re) => re.test(t)));
    problems.foreign = problems.foreign.filter((u) => !origins.includes(new URL(u).origin));
    base.expect(problems.csp, 'CSP violations').toEqual([]);
    base.expect(problems.pageErrors, 'uncaught page errors').toEqual([]);
    base.expect(consoleErrors, 'console errors').toEqual([]);
    base.expect(problems.foreign, 'requests to other origins').toEqual([]);
  }, { auto: true }],
});

// All tabs present in the page, in order: [{ id, label }].
async function listTabs(page) {
  return page.$$eval('[role=tablist] [role=tab]', (els) => els.map((e) => ({ id: e.dataset.tab, label: e.textContent.trim() })));
}

// Open a tab by clicking it and wait for its panel.
async function openTab(page, id) {
  await page.locator('[role=tab][data-tab="' + id + '"]').click();
  await base.expect(page.locator('#tab-' + id)).toBeVisible();
}

// Type into the Convert input and convert.
async function convertInput(page, text, format) {
  await openTab(page, 'convert');
  if (format) await page.selectOption('#inFormat', format);
  await page.fill('#input', text);
  await page.click('#convertBtn');
}

// Minimal valid PNG (IHDR + IDAT + IEND) of a w x h 8-bit greyscale image.
function makePng(w, h) {
  const crcTable = Array.from({ length: 256 }, (_, n) => {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    return c >>> 0;
  });
  const crc32 = (buf) => {
    let c = 0xffffffff;
    for (const b of buf) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  };
  const chunk = (type, data) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length);
    const td = Buffer.concat([Buffer.from(type, 'ascii'), data]);
    const crc = Buffer.alloc(4);
    crc.writeUInt32BE(crc32(td));
    return Buffer.concat([len, td, crc]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0);
  ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 0; // greyscale
  const raw = Buffer.alloc((w + 1) * h); // filter byte 0 + pixels per row
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) raw[y * (w + 1) + 1 + x] = (x * 16 + y * 32) & 0xff;
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr),
    chunk('IDAT', zlib.deflateSync(raw)),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

module.exports = { test, expect: base.expect, listTabs, openTab, convertInput, makePng };
