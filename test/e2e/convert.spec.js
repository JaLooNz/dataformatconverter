'use strict';
const { test, expect, convertInput } = require('./fixtures');

test.describe('Convert tab', () => {
  test('hex -> Base64 -> binary -> hex round trip', async ({ page }) => {
    await page.goto('/');
    await convertInput(page, 'DE AD BE EF 00 7F', 'hex');
    await expect(page.locator('#outHex')).toHaveValue('DE AD BE EF 00 7F');
    await expect(page.locator('#outB64')).toHaveValue('3q2+7wB/');
    const bin = await page.locator('#outBin').inputValue();
    expect(bin.replace(/\s+/g, '')).toBe('110111101010110110111110111011110000000001111111');

    await convertInput(page, '3q2+7wB/', 'base64');
    await expect(page.locator('#outHex')).toHaveValue('DE AD BE EF 00 7F');

    await convertInput(page, bin, 'binary');
    await expect(page.locator('#outHex')).toHaveValue('DE AD BE EF 00 7F');
    await expect(page.locator('#outB64')).toHaveValue('3q2+7wB/');

    await page.uncheck('#hexSpaced');
    await expect(page.locator('#outHex')).toHaveValue('DEADBEEF007F');
    await page.check('#b64Url');
    await expect(page.locator('#outB64')).toHaveValue('3q2-7wB_');
  });

  test('text input converts to UTF-8 bytes', async ({ page }) => {
    await page.goto('/');
    await convertInput(page, 'Hi €', 'text');
    await expect(page.locator('#outHex')).toHaveValue('48 69 20 E2 82 AC');
    await expect(page.locator('#outText')).toHaveValue('Hi €');
  });

  test('auto-detect shows a label, and candidate chips for ambiguous input', async ({ page }) => {
    await page.goto('/');
    await page.fill('#input', '{"a": [1, 2]}');
    await expect(page.locator('#detected')).toHaveText(/Detected: JSON/);
    await page.click('#convertBtn');
    await expect(page.locator('#outJson')).not.toHaveValue('');

    // "1010" is valid binary, hex, Base64 and text: the guess is uncertain, chips appear.
    await page.fill('#input', '1010');
    const chips = page.locator('#detectChips button[data-format]');
    await expect(page.locator('#detectChips')).toBeVisible();
    expect(await chips.count()).toBeGreaterThan(1);
    const pressed = page.locator('#detectChips button[aria-pressed=true]');
    await expect(pressed).toHaveCount(1);
    // Choosing the hex chip converts as hex
    await page.click('#detectChips button[data-format=hex]');
    await expect(page.locator('#inFormat')).toHaveValue('hex');
    await expect(page.locator('#outHex')).toHaveValue('10 10');
    await expect(page.locator('#detectChips button[data-format=hex]')).toHaveAttribute('aria-pressed', 'true');
  });

  test('invalid input shows an inline error', async ({ page }) => {
    await page.goto('/');
    await convertInput(page, 'XYZ', 'hex');
    await expect(page.locator('#inputError')).not.toBeEmpty();
    await expect(page.locator('#input')).toHaveAttribute('aria-invalid', 'true');
    await convertInput(page, 'AB', 'hex');
    await expect(page.locator('#inputError')).toBeEmpty();
    await expect(page.locator('#input')).not.toHaveAttribute('aria-invalid', 'true');
  });
});
