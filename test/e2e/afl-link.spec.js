'use strict';
// AFL records linked to their READ RECORD exchanges in the APDU tab (Field.id / Field.link, fieldtree.js).
// All data is made up.
const { AxeBuilder } = require('@axe-core/playwright');
const { test, expect } = require('./fixtures');

const AFL = '08010101' + '10010301' + '18010201' + '20010100';
const REC = '70059F08020002 9000';
const TRACE = [
  '> 00A4040007A000000999101000',
  '< 6F108407A0000009991010A5055003414243 9000',
  '> 80A8000002830000',
  '< 7716820218009410' + AFL + ' 9000',
  '> 00B2010C00', '< ' + REC,
  '> 00B2011400', '< ' + REC, // exchange #4: SFI 2 record 1
  '> 00B2021400', '< ' + REC,
  '> 00B2031400', '< ' + REC,
  '> 00B2041400', '< 6A83', // not in the AFL
  '> 00B2012400', '< ' + REC,
  '> 00B2011C00', '< ' + REC, // SFI 3 record 2 is never read
].join('\n');

const item = (page, id) => page.locator('#apduOut [role=treeitem][data-field-id="' + id + '"]');
const rowOf = (li) => li.locator(':scope > .ft-row');

async function decode(page) {
  await page.goto('/#apdu');
  await page.selectOption('#apduMode', 'trace');
  await page.fill('#apduInput', TRACE);
  await page.click('#apduDecodeBtn');
  await expect(page.locator('#apduOut [role=treeitem]').first()).toBeVisible();
}

test.describe('AFL links in a trace', () => {
  test('READ RECORD -> AFL record -> exchange, Back button and Alt+Left', async ({ page }) => {
    await decode(page);
    await expect(page.locator('#apduOut')).toContainText('4 entries, 7 records, 3 for ODA; 6 of 7 read, missing: SFI 3 record 2');

    // Command 4 has an "AFL" child linking to AFL entry 2 record 1 (collapsed deep in the GPO response).
    const cmd4 = item(page, 'exchange-4');
    const aflOf4 = cmd4.locator('[role=treeitem]').filter({ has: page.locator('.fname', { hasText: /^AFL$/ }) }).first();
    const toRec = aflOf4.locator(':scope > .ft-row button.ft-link');
    await expect(toRec).toHaveAccessibleName('Go to AFL entry 2 record 1');
    const rec = item(page, 'afl-1-e2-r1');
    await expect(rec).toBeHidden();
    await toRec.click();
    await expect(rec).toBeVisible();
    await expect(rec).toHaveAttribute('aria-selected', 'true');
    await expect(rec).toBeFocused();
    await expect(rowOf(rec)).toContainText('used for offline data authentication: yes — read in exchange #4');
    await expect(page.locator('#apduHexCap')).toContainText('Response 2');

    // From the AFL record to its exchange
    const toEx = rowOf(rec).locator('button.ft-link');
    await expect(toEx).toHaveAccessibleName('Go to exchange #4');
    await toEx.click();
    await expect(cmd4).toHaveAttribute('aria-selected', 'true');
    await expect(cmd4).toBeFocused();
    await expect(page.locator('#apduHexCap')).toContainText('Command 4');
    await expect(page.locator('#apduHex .hv-b.hl-primary').first()).toBeVisible();

    // Back button on the target row returns to the AFL record
    const back = rowOf(cmd4).locator('button.ft-back');
    await expect(back).toHaveAccessibleName(/^Back to SFI 2 record 1$/);
    await back.click();
    await expect(rec).toHaveAttribute('aria-selected', 'true');
    await expect(rowOf(cmd4).locator('button.ft-back')).toHaveCount(0);

    // and Alt+Left goes back once more, to the READ RECORD's AFL field
    await page.keyboard.press('Alt+ArrowLeft');
    await expect(aflOf4).toHaveAttribute('aria-selected', 'true');
    await expect(aflOf4).toBeFocused();
  });

  test('keyboard: Enter follows the link of the focused tree item, Alt+Left goes back', async ({ page }) => {
    await decode(page);
    const cmd4 = item(page, 'exchange-4');
    await rowOf(cmd4).locator('.fname').click();
    await expect(cmd4).toBeFocused();
    // ArrowRight into Command 4's children, then down to its AFL field (the last child)
    await page.keyboard.press('ArrowRight');
    let guard = 0;
    while (!(await page.evaluate(() => document.activeElement && document.activeElement.querySelector(':scope > .ft-row .fname').textContent === 'AFL')) && guard++ < 20) {
      await page.keyboard.press('ArrowDown');
    }
    const focusedHasLink = await page.evaluate(() => document.activeElement.getAttribute('aria-keyshortcuts'));
    expect(focusedHasLink).toBe('Enter');
    await page.keyboard.press('Enter');
    const rec = item(page, 'afl-1-e2-r1');
    await expect(rec).toBeFocused();
    await expect(rec).toHaveAttribute('aria-keyshortcuts', 'Enter Alt+ArrowLeft');
    await page.keyboard.press('Enter');
    await expect(cmd4).toBeFocused();
    await expect(cmd4).toHaveAttribute('aria-selected', 'true');
    await page.keyboard.press('Alt+ArrowLeft');
    await expect(rec).toBeFocused();
    // the tree keeps a single Tab stop: link buttons are not in the Tab order
    expect(await page.locator('#apduOut button.ft-link[tabindex="0"]').count()).toBe(0);
  });

  test('extra and missing records; the tree with links has no serious axe violations', async ({ page }) => {
    await decode(page);
    const extra = item(page, 'afl-1-x-2-4');
    const cmd7 = item(page, 'exchange-7');
    await rowOf(cmd7).locator('.fname').click();
    const notListed = cmd7.locator('[role=treeitem]').filter({ hasText: 'not listed in the AFL' }).first();
    await notListed.locator(':scope > .ft-row button.ft-link').click();
    await expect(extra).toBeFocused();
    await expect(rowOf(extra)).toContainText('requested in exchange #7');
    const missing = item(page, 'afl-1-e3-r2');
    await expect(missing).toHaveClass(/sev-warn/);
    await expect(rowOf(missing)).toContainText('not read in this trace');
    await expect(rowOf(missing).locator('button')).toHaveCount(0);

    const res = await new AxeBuilder({ page }).include('#apduOut').withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
    const bad = res.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical').map((v) => v.id + ': ' + v.nodes.length);
    expect(bad).toEqual([]);
  });
});

test('TLV tab: the AFL lists every record with its ODA use, without links', async ({ page }) => {
  await page.goto('/#tlv');
  await page.fill('#tlvInput', '9410' + AFL);
  await page.click('#tlvDecodeBtn');
  await expect(page.locator('#tlvTree [role=treeitem]').first()).toBeVisible();
  await expect(page.locator('#tlvTree')).toContainText('4 entries, 7 records, 3 for ODA');
  await expect(page.locator('#tlvTree button.ft-link')).toHaveCount(0);
});
