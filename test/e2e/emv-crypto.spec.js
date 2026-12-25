'use strict';
const { test, expect, openTab } = require('./fixtures');

// Every section, the field its Example fills in last, and the output that must appear.
const SECTIONS = [
  { id: 'block', out: 'result', expect: '69 C4 E0 D8 6A 7B 04 30 D8 CD B7 80 70 B4 C5 5A' },
  { id: 'mac', out: 'mac', expect: 'A1 C7 2E 74 EA 3F A9 B6' },
  { id: 'kcv', out: 'kcv', expect: '08D7B4' },
  { id: 'derive', out: 'sk' },
  { id: 'ac', out: 'arpc' },
  { id: 'pin', out: 'parsed', expect: '1234', also: { clear: '04 12 AC 89 AB CD EF 67' } },
  { id: 'cvv', out: 'cvv', expect: '561' },
];

// Records every write to Web Storage, cookies and IndexedDB made by the page.
async function watchStorage(page) {
  await page.addInitScript(() => {
    const writes = [];
    window.__storageWrites = writes;
    const proto = Storage.prototype;
    for (const m of ['setItem', 'removeItem', 'clear']) {
      const orig = proto[m];
      proto[m] = function (...a) { writes.push('storage.' + m + ' ' + a.join('=')); return orig.apply(this, a); };
    }
    const desc = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie');
    Object.defineProperty(Document.prototype, 'cookie', {
      configurable: true,
      get() { return desc.get.call(this); },
      set(v) { writes.push('cookie ' + v); desc.set.call(this, v); },
    });
    if (window.indexedDB) {
      const open = IDBFactory.prototype.open;
      IDBFactory.prototype.open = function (...a) { writes.push('indexedDB.open ' + a[0]); return open.apply(this, a); };
    }
  });
}

test.describe('EMV crypto tab', () => {
  test('every Example computes without errors; no key material is stored or sent', async ({ page }) => {
    await watchStorage(page);
    const requests = [];
    page.on('request', (r) => requests.push(r.url() + ' ' + (r.postData() || '')));
    await page.goto('/');
    await openTab(page, 'emvcrypto');
    await expect(page.locator('#tab-emvcrypto')).toContainText('For test keys only. Nothing leaves your browser.');

    // Key inputs: plain text, no autocomplete or spell check
    const keys = page.locator('#tab-emvcrypto input[data-key]');
    expect(await keys.count()).toBeGreaterThanOrEqual(8);
    for (const k of await keys.all()) {
      await expect(k).toHaveAttribute('type', 'text');
      await expect(k).toHaveAttribute('autocomplete', 'off');
      await expect(k).toHaveAttribute('spellcheck', 'false');
    }

    const before = requests.length;
    const keyValues = new Set();
    for (const s of SECTIONS) {
      await test.step(s.id, async () => {
        const det = page.locator('#ec-' + s.id);
        if (!(await det.evaluate((d) => d.open))) await det.locator('> summary').click();
        await page.click('#ec-' + s.id + '-example');
        await expect(page.locator('#ec-' + s.id + '-error')).toHaveText('');
        const out = page.locator('#ec-' + s.id + '-out-' + s.out);
        if (s.expect) await expect(out).toHaveValue(s.expect);
        else await expect(out).not.toHaveValue('');
        for (const [id, v] of Object.entries(s.also || {})) await expect(page.locator('#ec-' + s.id + '-out-' + id)).toHaveValue(v);
        await expect(det.locator('.ec-steps dt').first()).toBeVisible();
        for (const k of await det.locator('input[data-key]').all()) {
          const v = (await k.inputValue()).replace(/\s/g, '');
          if (v) keyValues.add(v);
        }
      });
    }
    expect(keyValues.size).toBeGreaterThan(3);
    // ARQC / ARPC: the TLV was turned into the CDOL1 data block and verification ran
    await expect(page.locator('#ec-ac-data')).not.toHaveValue('');
    await expect(page.locator('#ec-ac-out-ac')).not.toHaveValue('');

    // No network traffic from computing, and no key in any request made at all
    expect(requests.slice(before)).toEqual([]);
    for (const r of requests) for (const k of keyValues) expect(r.toUpperCase()).not.toContain(k.toUpperCase());
    // Nothing written to storage; the URL only names the tab
    expect(await page.evaluate(() => window.__storageWrites)).toEqual([]);
    expect(await page.evaluate(() => localStorage.length + sessionStorage.length)).toBe(0);
    expect(await page.evaluate(() => document.cookie)).toBe('');
    await expect(page).toHaveURL(/#emvcrypto$/);

    // Clear keys empties every key field and every output
    await page.click('#ecClearKeys');
    for (const k of await keys.all()) await expect(k).toHaveValue('');
    for (const o of await page.locator('#tab-emvcrypto .ec-out-val').all()) await expect(o).toHaveValue('');
    await expect(page.locator('#tab-emvcrypto .ec-steps:visible')).toHaveCount(0);
  });

  test('bad input shows an error; Enter computes from the keyboard', async ({ page }) => {
    await page.goto('/#emvcrypto');
    await expect(page.locator('#tab-emvcrypto')).toBeVisible();
    await page.fill('#ec-block-key', '0123');
    await page.fill('#ec-block-data', '00');
    await page.click('#ec-block-do-run');
    await expect(page.locator('#ec-block-error')).toContainText('key must be');
    await expect(page.locator('#ec-block-out-result')).toHaveValue('');

    await page.selectOption('#ec-block-alg', 'tdes');
    await page.fill('#ec-block-data', '4E 6F 77 20 69 73 20 74');
    await page.fill('#ec-block-key', '01 23 45 67 89 AB CD EF');
    await page.locator('#ec-block-key').press('Enter');
    await expect(page.locator('#ec-block-error')).toHaveText('');
    await expect(page.locator('#ec-block-out-result')).toHaveValue('3F A4 0E 8A 98 4D 48 15');

    // Fields that do not apply are hidden
    await expect(page.locator('#ec-block-iv')).toBeHidden();
    await page.selectOption('#ec-block-mode', 'cbc');
    await expect(page.locator('#ec-block-iv')).toBeVisible();
  });
});
