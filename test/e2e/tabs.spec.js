'use strict';
const { test, expect, listTabs, openTab } = require('./fixtures');

test.describe('page and tabs', () => {
  test('loads offline-clean: no console errors, CSP violations or foreign requests', async ({ page }) => {
    // The `guard` fixture asserts the clean console / CSP / same-origin rules after the test.
    const resp = await page.goto('/');
    expect(resp.status()).toBe(200);
    const csp = resp.headers()['content-security-policy'] || '';
    expect(csp).toContain("default-src 'self'");
    await expect(page.locator('h1')).toHaveText('Data Format Converter');
    await page.waitForLoadState('networkidle');
    // Visit every tab so lazily loaded code (workers, decoders) runs too.
    for (const t of await listTabs(page)) await openTab(page, t.id);
    await page.waitForLoadState('networkidle');
  });

  test('every tab opens by click and updates the hash', async ({ page }) => {
    await page.goto('/');
    const tabs = await listTabs(page);
    expect(tabs.length).toBeGreaterThanOrEqual(7);
    for (const t of tabs) {
      await openTab(page, t.id);
      await expect(page.locator('#tabbtn-' + t.id)).toHaveAttribute('aria-selected', 'true');
      await expect(page.locator('#tabbtn-' + t.id)).toHaveAttribute('tabindex', '0');
      await expect(page).toHaveURL(new RegExp('#' + t.id + '$'));
      // exactly one visible panel
      await expect(page.locator('[role=tabpanel]:visible')).toHaveCount(1);
      await expect(page.locator('[role=tab][aria-selected=true]')).toHaveCount(1);
    }
  });

  test('every tab opens from the URL hash, on load and on hashchange', async ({ page }) => {
    await page.goto('/');
    const tabs = await listTabs(page);
    for (const t of tabs) {
      await page.goto('/#' + t.id);
      await expect(page.locator('#tab-' + t.id)).toBeVisible();
      await expect(page.locator('#tabbtn-' + t.id)).toHaveAttribute('aria-selected', 'true');
    }
    await page.goto('/#' + tabs[0].id);
    for (const t of [...tabs].reverse()) {
      await page.evaluate((h) => { location.hash = h; }, t.id);
      await expect(page.locator('#tab-' + t.id)).toBeVisible();
    }
    // Unknown hash: falls back to the first tab
    await page.goto('/#no-such-tab');
    await expect(page.locator('#tab-' + tabs[0].id)).toBeVisible();
  });

  test('arrow keys, Home and End move between tabs (roving tabindex)', async ({ page }) => {
    await page.goto('/');
    const tabs = await listTabs(page);
    await page.locator('#tabbtn-' + tabs[0].id).focus();
    for (let i = 1; i < tabs.length; i++) {
      await page.keyboard.press('ArrowRight');
      await expect(page.locator('#tabbtn-' + tabs[i].id)).toBeFocused();
      await expect(page.locator('#tab-' + tabs[i].id)).toBeVisible();
    }
    await page.keyboard.press('ArrowRight'); // wraps
    await expect(page.locator('#tabbtn-' + tabs[0].id)).toBeFocused();
    await page.keyboard.press('ArrowLeft'); // wraps back
    await expect(page.locator('#tabbtn-' + tabs[tabs.length - 1].id)).toBeFocused();
    await page.keyboard.press('Home');
    await expect(page.locator('#tabbtn-' + tabs[0].id)).toBeFocused();
    await page.keyboard.press('End');
    await expect(page.locator('#tab-' + tabs[tabs.length - 1].id)).toBeVisible();
    // Tab from the selected tab goes into the panel, not to the next tab
    await page.keyboard.press('Tab');
    const focusedRole = await page.evaluate(() => document.activeElement.getAttribute('role'));
    expect(focusedRole).not.toBe('tab');
  });
});
