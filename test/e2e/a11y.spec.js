'use strict';
const { AxeBuilder } = require('@axe-core/playwright');
const { test, expect, listTabs, openTab, convertInput, makePng } = require('./fixtures');

const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
const BLOCKING = new Set(['serious', 'critical']);
// Known issues in public/ awaiting a fix, as { tabId: ['axe-rule-id', ...] }. They are reported as
// annotations instead of failing the run; remove an entry once it is fixed.
const KNOWN = {
};

// Put some data in each tool so the scan covers rendered trees, hex views and outputs,
// not just empty forms. Tabs without a recipe (e.g. newly added ones) are scanned as they open.
const FILL = {
  async convert(page) { await page.selectOption('#inFormat', 'auto'); await page.fill('#input', '1010'); await expect(page.locator('#detectChips')).toBeVisible(); },
  async hexeditor(page) { await page.locator('#hexEditor .he-b[data-i="1"]').click(); await page.keyboard.press('Shift+ArrowRight'); },
  async apdu(page) {
    await page.selectOption('#apduExample', { index: 1 });
    await expect(page.locator('#apduOut [role=treeitem]').first()).toBeVisible();
    await page.locator('#apduOut [role=treeitem][aria-level="2"]').first().locator('> .ft-row').click();
    // the outline beside the tree, with a chosen item and its badges
    await page.locator('#apduOutline [role=treeitem][aria-level="2"]').first().locator(':scope > .ol-row').click();
    await expect(page.locator('#apduOutline [role=treeitem][aria-selected="true"]')).toHaveCount(1);
  },
  async tlv(page) {
    await page.fill('#tlvInput', '6F1A840E315041592E5359532E4444463031A5088801025F2D02656E');
    await page.click('#tlvDecodeBtn');
    await expect(page.locator('#tlvTree [role=treeitem]').first()).toBeVisible();
  },
  async structure(page) {
    await page.setInputFiles('#stFile', { name: 'tiny.png', mimeType: 'image/png', buffer: makePng(2, 2) });
    await expect(page.locator('#stTree [role=tree]')).toBeVisible({ timeout: 15000 });
  },
  async compare(page) {
    await page.fill('#cmpInA', '00 11 22 33 44 55 66 77');
    await page.fill('#cmpInB', '00 11 99 33 44 AA BB 55 66 77');
    await page.click('#cmpCompare');
    await page.click('#cmpNext');
    await expect(page.locator('#cmpList tr[aria-current="true"]')).toHaveCount(1);
    // the text view and binary moved blocks are scanned in compare.spec.js; here, wait until the
    // shared status toast (from the Convert step) has faded out: half-transparent, it fails the contrast check
    await expect.poll(() => page.locator('#status').evaluate((e) => getComputedStyle(e).opacity), { timeout: 8000 }).toBe('0');
  },
  async emvcrypto(page) {
    // Open every section and run its example, so outputs and intermediate values are scanned too.
    for (const d of await page.locator('#tab-emvcrypto details.ec-sec').all()) {
      if (!(await d.evaluate((e) => e.open))) await d.locator('> summary').click();
      await d.locator('button[id$="-example"]').click();
    }
    await expect(page.locator('#ec-cvv-out-cvv')).toHaveValue('561');
  },
  async crypto(page) {
    // buffer range input, every section open, a digest table, a valid and an invalid verdict, converted points
    await page.check('#crSrcBuf');
    await page.check('#crRangeOff');
    await page.fill('#crOff', '1');
    await page.fill('#crLen', '4');
    for (const d of await page.locator('#tab-crypto details.cr-sec').all()) {
      if (!(await d.evaluate((e) => e.open))) await d.locator('> summary').click();
    }
    await page.selectOption('#cr-hash-alg', 'all');
    await page.click('#cr-hash-do-run');
    await expect(page.locator('#cr-hash-table tbody tr').first()).toBeVisible();
    await page.fill('#cr-mac-key', '2b7e151628aed2a6abf7158809cf4f3c');
    await page.fill('#cr-mac-expected', '00112233');
    await page.click('#cr-mac-do-verify');
    await expect(page.locator('#cr-mac-out-verdict')).toHaveText(/^Invalid/);
    await page.click('#cr-eckey-do-gen');
    await page.click('#cr-ecsig-do-sign');
    await page.click('#cr-ecsig-do-verify');
    await expect(page.locator('#cr-ecsig-out-verdict')).toHaveText(/^Valid/);
    await page.click('#cr-ecpoint-do-usepub');
    await page.click('#cr-ecpoint-do-convert');
    await expect(page.locator('#cr-ecpoint-out-compressed')).not.toHaveValue('');
    await page.fill('#cr-sym-key', '00');
    await page.click('#cr-sym-do-enc');
    await expect(page.locator('#cr-sym-error')).not.toHaveText('');
    await expect.poll(() => page.locator('#status').evaluate((e) => getComputedStyle(e).opacity), { timeout: 8000 }).toBe('0');
  },
  async text(page) {
    // invalid input bytes, an unrepresentable character and a converted output
    await page.selectOption('#txInFmt', 'hex');
    await page.selectOption('#txFrom', 'utf-8');
    await page.fill('#txIn', '41 E2 82 AC 0D 0A 42 C3 28');
    await page.selectOption('#txTo', 'iso-8859-1');
    await page.selectOption('#txEol', 'lf');
    await expect(page.locator('#txInvalidList li')).toHaveCount(1);
    await expect(page.locator('#txUnrepNote')).toBeVisible();
  },
  async archive(page) {
    // a listing with a warning (".." in a name), an encrypted entry and a tested entry, plus files to create from
    const Archive = require('../../public/lib/archive.js');
    const z = Buffer.from(await Archive.create('zip', [{ name: 'xx/evil.txt', data: 'e' }, { name: 'dir/ok.txt', data: 'ok' }, { name: 'dir/', dir: true }], { method: 'stored' }));
    for (let i = z.indexOf('xx/evil'); i >= 0; i = z.indexOf('xx/evil', i + 1)) z.write('../', i, 'latin1');
    z.writeUInt16LE(1, z.indexOf(Buffer.from([0x50, 0x4b, 1, 2])) + 8);
    await page.setInputFiles('#arFile', { name: 'a11y.zip', mimeType: 'application/zip', buffer: z });
    await expect(page.locator('#arRows tr')).toHaveCount(3);
    await page.click('#arTestAll');
    await page.setInputFiles('#arAddFiles', [{ name: 'add.txt', mimeType: 'text/plain', buffer: Buffer.from('added') }]);
    await expect(page.locator('#arFiles li')).toHaveCount(1);
  },
  // Dialogs opened from a tab (not tabs themselves): scanned by the dialog test below.
  async capkDialog(page) {
    // the CA keys dialog with a stored key, the add form open and an import preview with a skipped line
    await openTab(page, 'apdu');
    await page.click('#apduCapkBtn');
    await expect(page.locator('#capkDialog')).toBeVisible();
    await page.locator('#capkAddBox > summary').click();
    await page.fill('#capkRid', 'A000000999');
    await page.fill('#capkIndex', '92');
    await page.fill('#capkModulus', 'C1'.repeat(127) + 'C3');
    await page.fill('#capkChecksum', '00'.repeat(20));
    await page.click('#capkSave');
    await expect(page.locator('#capkList li')).toHaveCount(1);
    await page.locator('#capkImportBox > summary').click();
    await page.fill('#capkImportText', 'A000000999,93,' + 'D1'.repeat(127) + 'D3' + ',03\nA000000999,94');
    await page.click('#capkImportCheck');
    await expect(page.locator('#capkPreviewList li')).toHaveCount(2);
  },
  async json(page) {
    // an XML tree with a selected item and badges, then an invalid JSON error (the tree shows a message)
    await page.fill('#jsonText', '<!DOCTYPE r><r a="1"><k>v</k><!-- c --></r>');
    await page.click('#jsonFormat');
    await page.locator('#jsonOutline [role=treeitem]').nth(2).locator(':scope > .ol-row').click();
    await expect(page.locator('#jsonOutline [role=treeitem][aria-selected="true"]')).toHaveCount(1);
    await page.fill('#jsonText', '{"a":1,"a":12345678901234567890,}');
    await page.click('#jsonFormat');
    await expect(page.locator('#jsonError')).not.toBeEmpty();
    await expect(page.locator('#jsonOutline .ol-msg')).toBeVisible();
  },
};

function summarize(violations) {
  return violations.map((v) => ({
    id: v.id, impact: v.impact, help: v.help,
    nodes: v.nodes.slice(0, 5).map((n) => n.target.join(' ') + ' :: ' + (n.failureSummary || '').split('\n').slice(1, 2).join('').trim()),
  }));
}

for (const scheme of ['light', 'dark']) {
  test.describe('accessibility (' + scheme + ')', () => {
    test.use({ colorScheme: scheme });

    test('every tab has no serious or critical axe violations', async ({ page }, testInfo) => {
      test.setTimeout(90000); // one axe scan per tab, plus the FILL recipes
      await page.goto('/');
      await convertInput(page, '00 11 22 33 44 55 66 77', 'hex');
      const tabs = await listTabs(page);
      const blocking = {};
      for (const t of tabs) {
        await test.step(t.label, async () => {
          await openTab(page, t.id);
          if (FILL[t.id]) await FILL[t.id](page);
          // The shared #status toast fades in and out; scanning it mid-fade reports a false contrast failure.
          await expect.poll(() => page.locator('#status').evaluate((e) => getComputedStyle(e).opacity), { timeout: 8000 }).toMatch(/^[01]$/);
          const res = await new AxeBuilder({ page }).withTags(TAGS).analyze();
          const minor = res.violations.filter((v) => !BLOCKING.has(v.impact));
          if (minor.length) {
            testInfo.annotations.push({ type: 'a11y-minor', description: t.id + ': ' + JSON.stringify(summarize(minor)) });
          }
          const known = res.violations.filter((v) => BLOCKING.has(v.impact) && (KNOWN[t.id] || []).includes(v.id));
          if (known.length) {
            testInfo.annotations.push({ type: 'a11y-known', description: t.id + ': ' + JSON.stringify(summarize(known)) });
          }
          const bad = res.violations.filter((v) => BLOCKING.has(v.impact) && !known.includes(v));
          if (bad.length) blocking[t.id] = summarize(bad);
        });
      }
      if (process.env.E2E_A11Y_LOG) console.log(JSON.stringify(testInfo.annotations, null, 1));
      expect(blocking, 'serious/critical axe violations by tab').toEqual({});
    });

    test('the CA keys dialog has no serious or critical axe violations', async ({ page }) => {
      test.setTimeout(90000);
      await page.goto('/');
      await FILL.capkDialog(page);
      await expect.poll(() => page.locator('#status').evaluate((e) => getComputedStyle(e).opacity), { timeout: 8000 }).toMatch(/^[01]$/);
      const res = await new AxeBuilder({ page }).include('#capkDialog').withTags(TAGS).analyze();
      expect(summarize(res.violations.filter((v) => BLOCKING.has(v.impact))), 'serious/critical axe violations in #capkDialog').toEqual([]);
    });
  });
}
