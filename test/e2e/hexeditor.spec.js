'use strict';
const { test, expect, convertInput, openTab } = require('./fixtures');

const bufHex = (page) => page.evaluate(() => Array.from(window.AppBuffer.get(), (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase());
const cell = (page, i) => page.locator('#hexEditor .he-b[data-i="' + i + '"]');

test.describe('Hex editor tab', () => {
  test.beforeEach(async ({ page }) => {
    await page.goto('/');
    await convertInput(page, '00 11 22 33 44 55', 'hex');
    await openTab(page, 'hexeditor');
    await expect(cell(page, 5)).toHaveText('55');
  });

  test('typing overwrites bytes; undo and redo restore them', async ({ page }) => {
    await cell(page, 1).click();
    await expect(page.locator('#hexEditor')).toBeFocused();
    await page.keyboard.type('ab');
    await expect(cell(page, 1)).toHaveText('AB');
    expect(await bufHex(page)).toBe('00AB22334455');
    await expect(page.locator('#heUndo')).toBeEnabled();

    await page.keyboard.press('Control+z');
    await expect(cell(page, 1)).toHaveText('11');
    expect(await bufHex(page)).toBe('001122334455');
    await page.click('#heRedo');
    await expect(cell(page, 1)).toHaveText('AB');
    await page.click('#heUndo');
    await expect(cell(page, 1)).toHaveText('11');

    // The Convert tab follows the buffer
    await openTab(page, 'convert');
    await expect(page.locator('#outHex')).toHaveValue('00 11 22 33 44 55');
  });

  test('insert mode grows the data; Delete removes a byte', async ({ page }) => {
    await cell(page, 2).click();
    await page.keyboard.press('Insert');
    await expect(page.locator('#heMode')).toHaveAttribute('aria-pressed', 'true');
    await page.keyboard.type('FF');
    expect(await bufHex(page)).toBe('0011FF22334455');
    await page.keyboard.press('Insert');
    await cell(page, 0).click();
    await page.keyboard.press('Delete');
    expect(await bufHex(page)).toBe('11FF22334455');
  });

  test('shift+click and Shift+arrows select a range; Ctrl+A / Escape; delete selection', async ({ page }) => {
    await cell(page, 1).click();
    await cell(page, 3).click({ modifiers: ['Shift'] });
    await expect(page.locator('#hexEditor .he-b.rng')).toHaveCount(3);
    await expect(page.locator('#heInfo')).toContainText('Selection 0x1–0x3');
    await expect(page.locator('#heSelClear')).toBeEnabled();

    await page.keyboard.press('Shift+ArrowRight');
    await expect(page.locator('#hexEditor .he-b.rng')).toHaveCount(4);
    await page.keyboard.press('Escape');
    await expect(page.locator('#hexEditor .he-b.rng')).toHaveCount(0);

    await page.keyboard.press('Control+a');
    await expect(page.locator('#hexEditor .he-b.rng')).toHaveCount(6);
    await page.click('#heSelClear');
    await expect(page.locator('#hexEditor .he-b.rng')).toHaveCount(0);

    await cell(page, 1).click();
    await cell(page, 2).click({ modifiers: ['Shift'] });
    await expect(page.locator('#heDelete')).toHaveText('Delete selection');
    await page.keyboard.press('Delete');
    expect(await bufHex(page)).toBe('00334455');
    await page.keyboard.press('Control+z');
    expect(await bufHex(page)).toBe('001122334455');
  });

  test('data inspector shows the value at the cursor', async ({ page }) => {
    await cell(page, 0).click();
    await expect(page.locator('#heInfo')).toContainText('Offset 0x0');
    await expect(page.locator('#heInspBody tr').first()).toBeVisible();
  });
});
