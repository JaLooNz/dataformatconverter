'use strict';
// PPSE directory entries linked to their SELECT exchanges in the APDU tab (Field.id / Field.link,
// dec-emv.js linkDirectories, fieldtree.js). All data is made up.
const { AxeBuilder } = require('@axe-core/playwright');
const { test, expect } = require('./fixtures');

function L(n) { const h = n.toString(16).toUpperCase(); return (h.length % 2 ? '0' : '') + h; }
function t(tag, v) { return tag + L(v.length / 2) + v; }
const a = (s) => Buffer.from(s).toString('hex').toUpperCase();

const E1 = t('61', t('4F', 'A0000000041010') + t('50', a('MASTERCARD')) + t('87', '01') + t('9F2A', '02'));
const E2 = t('61', t('4F', 'A0000000031010') + t('50', a('VISA')) + t('87', '02') + t('9F2A', '03'));
const PPSE_FCI = t('6F', t('84', a('2PAY.SYS.DDF01')) + t('A5', t('BF0C', E1 + E2)));
const TRACE = [
  '> 00A404000E' + a('2PAY.SYS.DDF01') + '00', '< ' + PPSE_FCI + '9000', // #1
  '> 00A4040007A000000003101000', '< 6A82', //                              #2 entry 2 fails
  '> 00A4040007A000000004101000', '< ' + t('6F', t('84', 'A0000000041010')) + '9000', // #3 entry 1
  '> 00A4040007A000000025010400', '< 6A82', //                              #4 not in the PPSE
].join('\n');

const item = (page, id) => page.locator('#apduOut [role=treeitem][data-field-id="' + id + '"]');
const rowOf = (li) => li.locator(':scope > .ft-row');
const dirEntryOf = (page, li) => li.locator('[role=treeitem]').filter({ has: page.locator('.fname', { hasText: /^Directory entry$/ }) }).first();

async function decode(page) {
  await page.goto('/#apdu');
  await page.selectOption('#apduMode', 'trace');
  await page.fill('#apduInput', TRACE);
  await page.click('#apduDecodeBtn');
  await expect(page.locator('#apduOut [role=treeitem]').first()).toBeVisible();
}

test.describe('PPSE links in a trace', () => {
  test('entry -> SELECT exchange -> entry, Back button and Alt+Left', async ({ page }) => {
    await decode(page);
    await expect(page.locator('#apduOut')).toContainText('2 entries; selected: entry 1 (A0000000041010); SELECT failed: entry 2 (6A82)');

    // From the SELECT by AID (command 3) to PPSE entry 1, collapsed in the PPSE response
    const cmd3 = item(page, 'exchange-3');
    const de = dirEntryOf(page, cmd3);
    const toEntry = de.locator(':scope > .ft-row button.ft-link');
    await expect(toEntry).toHaveAccessibleName('Go to PPSE entry 1');
    const entry = item(page, 'ppse-1-e1');
    await expect(entry).toBeHidden();
    await toEntry.click();
    await expect(entry).toBeVisible();
    await expect(entry).toHaveAttribute('aria-selected', 'true');
    await expect(entry).toBeFocused();
    await expect(rowOf(entry)).toContainText('Entry 1: A0000000041010');
    await expect(page.locator('#apduHexCap')).toContainText('Response 1');

    // The entry's Selection row links to the SELECT exchange (ArrowRight expands the entry)
    await page.keyboard.press('ArrowRight');
    const sel = entry.locator('[role=treeitem]').filter({ has: page.locator('.fname', { hasText: /^Selection$/ }) }).first();
    await expect(rowOf(sel)).toContainText('selected in exchange #3 (SELECT 00 A4 04 00, 9000 OK)');
    await rowOf(sel).locator('button.ft-link').click();
    await expect(cmd3).toHaveAttribute('aria-selected', 'true');
    await expect(cmd3).toBeFocused();
    await expect(page.locator('#apduHexCap')).toContainText('Command 3');

    // Back button returns to the Selection row, Alt+Left once more to the SELECT's Directory entry
    const back = rowOf(cmd3).locator('button.ft-back');
    await expect(back).toHaveAccessibleName(/^Back to Selection$/);
    await back.click();
    await expect(sel).toHaveAttribute('aria-selected', 'true');
    await page.keyboard.press('Alt+ArrowLeft');
    await expect(de).toHaveAttribute('aria-selected', 'true');
    await expect(de).toBeFocused();
  });

  test('keyboard: Enter on a SELECT\'s Directory entry follows it, Alt+Left goes back', async ({ page }) => {
    await decode(page);
    const cmd2 = item(page, 'exchange-2');
    await rowOf(cmd2).locator('.fname').click();
    await expect(cmd2).toBeFocused();
    await page.keyboard.press('ArrowRight');
    let guard = 0;
    while (!(await page.evaluate(() => document.activeElement && document.activeElement.querySelector(':scope > .ft-row .fname').textContent === 'Directory entry')) && guard++ < 20) {
      await page.keyboard.press('ArrowDown');
    }
    expect(await page.evaluate(() => document.activeElement.getAttribute('aria-keyshortcuts'))).toBe('Enter');
    await page.keyboard.press('Enter');
    const entry = item(page, 'ppse-1-e2');
    await expect(entry).toBeFocused();
    await expect(rowOf(entry)).toContainText('Entry 2: A0000000031010');
    await page.keyboard.press('Alt+ArrowLeft');
    await expect(dirEntryOf(page, cmd2)).toBeFocused();
    expect(await page.locator('#apduOut button.ft-link[tabindex="0"]').count()).toBe(0);
  });

  test('a SELECT not in the PPSE links to the directory; no serious axe violations', async ({ page }) => {
    await decode(page);
    const cmd4 = item(page, 'exchange-4');
    await rowOf(cmd4).locator('.fname').click();
    const de = dirEntryOf(page, cmd4);
    await expect(rowOf(de)).toContainText('not listed in the PPSE in exchange #1');
    await rowOf(de).locator('button.ft-link').click();
    const dir = item(page, 'ppse-1');
    await expect(dir).toBeFocused();
    await expect(rowOf(dir)).toContainText('selected but not listed: A0000000250104 (exchange #4)');

    const res = await new AxeBuilder({ page }).include('#apduOut').withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
    const bad = res.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical').map((v) => v.id + ': ' + v.nodes.length);
    expect(bad).toEqual([]);
  });
});

test('TLV tab: PPSE entries are decoded per entry, without links', async ({ page }) => {
  await page.goto('/#tlv');
  await page.fill('#tlvInput', PPSE_FCI);
  await page.click('#tlvDecodeBtn');
  await expect(page.locator('#tlvTree [role=treeitem]').first()).toBeVisible();
  await expect(page.locator('#tlvTree')).toContainText('A0000000041010 (Mastercard Credit/Debit), "MASTERCARD", priority 1, Kernel 2 (Mastercard)');
  await expect(page.locator('#tlvTree button.ft-link')).toHaveCount(0);
});
