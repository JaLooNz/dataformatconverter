'use strict';
// Optional "recent inputs" history (public/history.js): off by default, localStorage only,
// never records the EMV crypto tab.
const { AxeBuilder } = require('@axe-core/playwright');
const { test, expect, openTab, convertInput } = require('./fixtures');

const KEY = 'dfc.history.v1';

// Records every Web Storage write made by the page.
async function watchStorage(page) {
  await page.addInitScript(() => {
    const writes = [];
    window.__storageWrites = writes;
    const proto = Storage.prototype;
    for (const m of ['setItem', 'removeItem', 'clear']) {
      const orig = proto[m];
      proto[m] = function (...a) { writes.push(m + ' ' + a.join('=')); return orig.apply(this, a); };
    }
  });
}
const writes = (page) => page.evaluate(() => window.__storageWrites.slice());
const stored = (page) => page.evaluate((k) => localStorage.getItem(k), KEY);

async function openHistory(page) {
  await page.click('#histOpen');
  await expect(page.locator('#histDialog')).toBeVisible();
}

async function runEmvExamples(page) {
  await openTab(page, 'emvcrypto');
  for (const id of ['block', 'mac', 'cvv']) {
    const det = page.locator('#ec-' + id);
    if (!(await det.evaluate((d) => d.open))) await det.locator('> summary').click();
    await page.click('#ec-' + id + '-example');
    await page.click('#ec-' + id + '-do-run');
    await expect(page.locator('#ec-' + id + '-error')).toHaveText('');
  }
  await expect(page.locator('#ec-cvv-out-cvv')).toHaveValue('561');
}

test.describe('recent inputs history', () => {
  test('off by default: actions write nothing to storage', async ({ page }) => {
    await watchStorage(page);
    await page.goto('/');
    await convertInput(page, '48 65 6C 6C 6F', 'hex');
    await openTab(page, 'apdu');
    await page.selectOption('#apduExample', { index: 1 });
    await expect(page.locator('#apduOut [role=treeitem]').first()).toBeVisible();
    await openTab(page, 'json');
    await page.fill('#jsonText', '{"a":1}');
    await page.click('#jsonFormat');
    await runEmvExamples(page);
    expect(await writes(page)).toEqual([]);
    expect(await page.evaluate(() => localStorage.length)).toBe(0);

    // The dialog says it is off; Escape closes it and focus returns to the button
    await openHistory(page);
    await expect(page.locator('#histEnable')).not.toBeChecked();
    await expect(page.locator('#histDialog')).toContainText('never sent anywhere');
    await expect(page.locator('#histEmpty')).toContainText('History is off');
    await page.keyboard.press('Escape');
    await expect(page.locator('#histDialog')).toBeHidden();
    await expect(page.locator('#histOpen')).toBeFocused();
    expect(await writes(page)).toEqual([]);
  });

  test('enable, record Convert and APDU decode, restore, delete, clear, disable', async ({ page }) => {
    await page.goto('/');
    await openHistory(page);
    await page.locator('#histEnable').check();
    await expect(page.locator('#histNote')).toContainText('History is on');
    expect(JSON.parse(await stored(page))).toEqual({ v: 1, entries: [] });
    await page.keyboard.press('Escape');

    await convertInput(page, 'SGVsbG8gaGlzdG9yeQ==', 'base64');
    await expect(page.locator('#outText')).toHaveValue('Hello history');
    await convertInput(page, 'SGVsbG8gaGlzdG9yeQ==', 'base64'); // same again: deduplicated
    await openTab(page, 'apdu');
    await page.fill('#apduInput', '00A404000E315041592E5359532E444446303100');
    await page.click('#apduDecodeBtn');
    await expect(page.locator('#apduOut [role=treeitem]').first()).toBeVisible();

    let entries = JSON.parse(await stored(page)).entries;
    expect(entries.map((e) => [e.tab, e.data])).toEqual([
      ['apdu', '00A404000E315041592E5359532E444446303100'],
      ['convert', 'SGVsbG8gaGlzdG9yeQ=='],
    ]);
    expect(entries[1].opts.format).toBe('base64');

    await openHistory(page);
    const items = page.locator('#histList > li');
    await expect(items).toHaveCount(2);
    await expect(items.nth(0)).toContainText('APDU / Card');
    await expect(items.nth(0)).toContainText('just now');
    await expect(items.nth(1)).toContainText('Convert');
    await expect(items.nth(1)).toContainText('SGVsbG8gaGlzdG9yeQ==');

    // Restore the Convert entry: switches tab, fills the input with its format and converts
    await items.nth(1).getByRole('button', { name: /^Restore/ }).click();
    await expect(page.locator('#histDialog')).toBeHidden();
    await expect(page.locator('#tab-convert')).toBeVisible();
    await expect(page.locator('#inFormat')).toHaveValue('base64');
    await expect(page.locator('#input')).toHaveValue('SGVsbG8gaGlzdG9yeQ==');
    await expect(page.locator('#outText')).toHaveValue('Hello history');
    // Restoring does not add an entry
    expect(JSON.parse(await stored(page)).entries).toHaveLength(2);

    // Restore the APDU entry
    await openTab(page, 'json');
    await openHistory(page);
    await items.nth(0).getByRole('button', { name: /^Restore/ }).click();
    await expect(page.locator('#tab-apdu')).toBeVisible();
    await expect(page.locator('#apduInput')).toHaveValue('00A404000E315041592E5359532E444446303100');
    await expect(page.locator('#apduOut')).toContainText(/SELECT/i);

    // EMV crypto with history on: still nothing recorded from that tab
    const before = await stored(page);
    await runEmvExamples(page);
    expect(await stored(page)).toBe(before);
    expect(before).not.toMatch(/emvcrypto/);

    // Delete one entry
    await openHistory(page);
    await items.nth(0).getByRole('button', { name: /^Delete/ }).click();
    await expect(items).toHaveCount(1);
    await expect(items.nth(0)).toContainText('Convert');

    // Clear removes all entries (history stays on)
    await page.click('#histClear');
    await expect(items).toHaveCount(0);
    await expect(page.locator('#histEmpty')).toBeVisible();
    expect(JSON.parse(await stored(page)).entries).toEqual([]);

    // Turning it off removes the storage key; later actions store nothing
    await page.locator('#histEnable').uncheck();
    await expect(page.locator('#histNote')).toContainText('deleted');
    expect(await stored(page)).toBeNull();
    await page.keyboard.press('Escape');
    await convertInput(page, '00 01 02', 'hex');
    expect(await page.evaluate(() => localStorage.length)).toBe(0);
  });

  test('file loads into the hex editor are recorded as binary and restored', async ({ page }) => {
    await page.goto('/');
    await page.evaluate((k) => localStorage.setItem(k, '{"v":1,"entries":[]}'), KEY);
    await page.reload();
    await openTab(page, 'hexeditor');
    await page.setInputFiles('#fileInput', { name: 'blob.bin', mimeType: 'application/octet-stream', buffer: Buffer.from([0xde, 0xad, 0xbe, 0xef, 0, 1]) });
    await expect.poll(async () => (JSON.parse(await stored(page)).entries[0] || {}).data).toBe(Buffer.from([0xde, 0xad, 0xbe, 0xef, 0, 1]).toString('base64'));
    const e = JSON.parse(await stored(page)).entries[0];
    expect(e.tab).toBe('hexeditor');
    expect(e.kind).toBe('binary');
    expect(e.label).toContain('blob.bin');

    await convertInput(page, 'ff', 'hex');
    await openHistory(page);
    await page.locator('#histList > li').filter({ hasText: 'blob.bin' }).getByRole('button', { name: /^Restore/ }).click();
    await expect(page.locator('#tab-hexeditor')).toBeVisible();
    await openTab(page, 'convert');
    await expect(page.locator('#outHex')).toHaveValue('DE AD BE EF 00 01');
  });

  test('corrupt stored history is ignored and repaired', async ({ page }) => {
    await page.goto('/');
    await page.evaluate((k) => localStorage.setItem(k, '{broken'), KEY);
    await page.reload();
    await openHistory(page);
    await expect(page.locator('#histEnable')).toBeChecked();
    await expect(page.locator('#histList > li')).toHaveCount(0);
    await page.keyboard.press('Escape');
    await convertInput(page, '41 42', 'hex');
    expect(JSON.parse(await stored(page)).entries.map((x) => x.data)).toEqual(['41 42']);
  });
  test('Compare, TLV, JSON and ASN.1 actions are recorded; Compare restores; dialog is axe-clean', async ({ page }) => {
    await page.goto('/');
    await page.evaluate((k) => localStorage.setItem(k, '{"v":1,"entries":[]}'), KEY);
    await page.reload();
    await openTab(page, 'compare');
    await page.fill('#cmpInA', '00 11 22');
    await page.fill('#cmpInB', '00 11 33');
    await page.click('#cmpCompare');
    await openTab(page, 'tlv');
    await page.fill('#tlvInput', '5A0841111111111111119F02060000000001005F2A020978');
    await page.click('#tlvDecodeBtn');
    await page.fill('#tlvJson', '[{"tag":"50","text":"VISA"}]');
    await page.click('#tlvEncodeBtn');
    await openTab(page, 'json');
    await page.fill('#jsonText', '{"b":2}');
    await page.click('#jsonFormat');
    await openTab(page, 'asn1');
    await page.selectOption('#asn1Example', { index: 1 });
    await expect(page.locator('#asn1Summary')).not.toBeEmpty();
    const entries = JSON.parse(await stored(page)).entries;
    expect(entries.map((e) => e.tab + ':' + (e.opts.mode || ''))).toEqual(['asn1:', 'json:', 'tlv:encode', 'tlv:decode', 'compare:']);
    expect(entries[1].data).toBe('{\n  "b": 2\n}');

    for (const scheme of ['light', 'dark']) {
      await page.emulateMedia({ colorScheme: scheme });
      await openHistory(page);
      const res = await new AxeBuilder({ page }).include('#histDialog').withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
      expect(res.violations.map((v) => v.id + ' ' + v.nodes.map((n) => n.target.join(' ')).join(', '))).toEqual([]);
      await page.keyboard.press('Escape');
    }

    await openTab(page, 'convert');
    await openHistory(page);
    await page.locator('#histList > li').filter({ hasText: 'Compare' }).getByRole('button', { name: /^Restore/ }).click();
    await expect(page.locator('#tab-compare')).toBeVisible();
    await expect(page.locator('#cmpInB')).toHaveValue('00 11 33');
    await expect(page.locator('#cmpSummary')).not.toBeEmpty();
  });
});
