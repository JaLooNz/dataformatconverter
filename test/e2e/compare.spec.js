'use strict';
const { test, expect, openTab } = require('./fixtures');

const A = '00 11 22 33 44 55 66 77';
const B = '00 11 99 33 44 AA BB 55 66 77';

async function compare(page, a, b) {
  await openTab(page, 'compare');
  await page.fill('#cmpInA', a);
  await page.fill('#cmpInB', b);
  await page.click('#cmpCompare');
  await expect(page.locator('#cmpView')).toBeVisible();
}

test.describe('Compare tab', () => {
  test('compares two hex inputs and highlights changed / inserted bytes with gaps', async ({ page }) => {
    await page.goto('/#compare');
    await compare(page, A, B);
    const summary = page.locator('#cmpSummary');
    await expect(summary).toContainText('A: 8 bytes, B: 10 bytes');
    await expect(summary).toContainText('2 differences: 1 changed, 2 inserted, 0 deleted, 7 equal');
    await expect(summary).toContainText('First difference at A 0x2, B 0x2');
    await expect(page.locator('#cmpDetA')).toHaveText('detected: hex');

    const paneA = page.locator('#cmpPaneA .hv-hex');
    const paneB = page.locator('#cmpPaneB .hv-hex');
    await expect(paneA.locator('.hv-b.df-rep')).toHaveText(['22']);
    await expect(paneB.locator('.hv-b.df-rep')).toHaveText(['99']);
    await expect(paneB.locator('.hv-b.df-ins')).toHaveText(['AA', 'BB']);
    await expect(paneA.locator('.hv-b.df-gap')).toHaveCount(2);
    await expect(page.locator('#cmpPaneA .hv-asc .hv-c.df-gap')).toHaveCount(2);
    // same row layout: both panes have the same number of filled cells
    const filled = (sel) => page.locator(sel + ' .hv-scroll .hv-hex .hv-b:not(.pad)').count();
    expect(await filled('#cmpPaneA')).toBe(10);
    expect(await filled('#cmpPaneB')).toBe(10);
    // not colour alone: changed bytes are underlined, inserted ones boxed
    const deco = await paneA.locator('.hv-b.df-rep').evaluate((e) => getComputedStyle(e).textDecorationLine);
    expect(deco).toContain('underline');
    const box = await paneB.locator('.hv-b.df-ins').first().evaluate((e) => getComputedStyle(e).boxShadow);
    expect(box).not.toBe('none');

    await expect(page.locator('#cmpList tr')).toHaveCount(2);
    await expect(page.locator('#cmpList tr').nth(1)).toContainText('inserted in B');
    await expect(page.locator('#cmpList tr').nth(1).locator('td').nth(1)).toHaveText('0x5');
  });

  test('next / previous difference, n / p keys and the list', async ({ page }) => {
    await page.goto('/');
    await compare(page, A, B);
    const cur = page.locator('#cmpCur');
    await expect(page.locator('#cmpPrev')).toBeDisabled();
    await page.click('#cmpNext');
    await expect(cur).toHaveText('Difference 1 of 2: 1 byte changed at A 0x2, B 0x2');
    await expect(page.locator('#cmpPaneB .hv-hex .df-cur')).toHaveText(['99']);
    await expect(page.locator('#cmpList tr[aria-current="true"]')).toHaveCount(1);
    await page.click('#cmpNext');
    await expect(cur).toHaveText('Difference 2 of 2: 2 bytes inserted in B at A 0x5, B 0x5');
    await expect(page.locator('#cmpPaneB .hv-hex .df-cur')).toHaveText(['AA', 'BB']);
    await expect(page.locator('#cmpPaneA .hv-hex .df-cur.df-gap')).toHaveCount(2);
    await expect(page.locator('#cmpNext')).toBeDisabled();
    await page.click('#cmpPrev');
    await expect(cur).toContainText('Difference 1 of 2');

    // keyboard shortcuts while a pane has focus
    await page.locator('#cmpPaneA .hv-scroll').focus();
    await page.keyboard.press('n');
    await expect(cur).toContainText('Difference 2 of 2');
    await page.keyboard.press('p');
    await expect(cur).toContainText('Difference 1 of 2');
    // ...but not while typing in a text box
    await page.locator('#cmpInA').focus();
    await page.keyboard.press('End');
    await page.keyboard.press('n');
    await expect(cur).toContainText('Difference 1 of 2');
    await expect(page.locator('#cmpInA')).toHaveValue(A + 'n');

    // list buttons jump
    await page.locator('#cmpList .cmp-go').nth(1).click();
    await expect(cur).toContainText('Difference 2 of 2');
    // clicking a highlighted byte selects its difference
    await page.locator('#cmpPaneA .hv-hex .hv-b.df-rep').click();
    await expect(cur).toContainText('Difference 1 of 2');
  });

  test('swap exchanges the inputs and re-compares', async ({ page }) => {
    await page.goto('/');
    await compare(page, A, B);
    await page.click('#cmpSwap');
    await expect(page.locator('#cmpInA')).toHaveValue(B);
    await expect(page.locator('#cmpInB')).toHaveValue(A);
    await expect(page.locator('#cmpSummary')).toContainText('A: 10 bytes, B: 8 bytes');
    await expect(page.locator('#cmpSummary')).toContainText('1 changed, 0 inserted, 2 deleted');
    await expect(page.locator('#cmpPaneA .hv-hex .hv-b.df-del')).toHaveText(['AA', 'BB']);
    await expect(page.locator('#cmpPaneB .hv-hex .hv-b.df-gap')).toHaveCount(2);
  });

  test('positional mode, identical inputs, errors and other input formats', async ({ page }) => {
    await page.goto('/');
    await compare(page, A, B);
    await page.selectOption('#cmpMode', 'positional');
    await expect(page.locator('#cmpSummary')).toContainText('positional');
    await expect(page.locator('#cmpSummary')).toContainText('2 inserted');
    await expect(page.locator('#cmpPaneA .hv-hex .hv-b.df-gap')).toHaveCount(2);

    await page.selectOption('#cmpMode', 'aligned');
    await page.fill('#cmpInA', 'hello');
    await page.selectOption('#cmpFmtA', 'text');
    await page.fill('#cmpInB', 'aGVsbG8=');
    await page.click('#cmpCompare');
    await expect(page.locator('#cmpSummary')).toHaveText('A and B are identical (5 bytes).');
    await expect(page.locator('#cmpDetB')).toHaveText('detected: Base64');

    await page.selectOption('#cmpFmtB', 'hex');
    await page.fill('#cmpInB', 'zz');
    await page.click('#cmpCompare');
    await expect(page.locator('#cmpErrB')).toContainText('not valid hex');
    await expect(page.locator('#cmpInB')).toHaveAttribute('aria-invalid', 'true');
  });

  test('Use buffer and AppPanels.compare with a 2 MB input stay responsive', async ({ page }) => {
    await page.goto('/');
    await openTab(page, 'convert');
    await page.fill('#input', 'DE AD BE EF');
    await page.click('#convertBtn');
    await openTab(page, 'compare');
    await page.click('#cmpBufA');
    await expect(page.locator('#cmpInA')).toHaveValue('DE AD BE EF');

    const ms = await page.evaluate(() => {
      let s = 1;
      const a = new Uint8Array(2 << 20);
      for (let i = 0; i < a.length; i++) { s = (s * 1103515245 + 12345) >>> 0; a[i] = s >>> 24; }
      const b = new Uint8Array(a.length + 3);
      b.set(a.subarray(0, 1000000));
      b.set([1, 2, 3], 1000000);
      b.set(a.subarray(1000000), 1000003);
      b[2000000] ^= 0xff;
      const t0 = performance.now();
      window.AppPanels.compare.loadA(a, 'a.bin');
      window.AppPanels.compare.loadB(b, 'b.bin');
      return performance.now() - t0;
    });
    expect(ms).toBeLessThan(5000);
    await expect(page.locator('#cmpNoteA')).toContainText('a.bin');
    await expect(page.locator('#cmpSummary')).toContainText('2 differences: 1 changed, 3 inserted, 0 deleted');
    // only the rows in view are in the DOM
    expect(await page.locator('#cmpPaneA .hv-row:not(.hv-head)').count()).toBeLessThan(200);
    await page.click('#cmpNext');
    await page.click('#cmpNext');
    await expect(page.locator('#cmpCur')).toContainText('Difference 2 of 2: 1 byte changed at A 0x1E847D, B 0x1E8480');
    await expect(page.locator('#cmpPaneA .hv-hex .df-cur')).toHaveCount(1);
    // the panes scroll together
    const tops = await page.$$eval('.cmp-hv .hv-scroll', (els) => els.map((e) => e.scrollTop));
    expect(tops[0]).toBeGreaterThan(1000);
    expect(Math.abs(tops[0] - tops[1])).toBeLessThan(2);
    await page.locator('#cmpPaneA .hv-scroll').evaluate((e) => { e.scrollTop = 4000; });
    await expect.poll(() => page.locator('#cmpPaneB .hv-scroll').evaluate((e) => e.scrollTop)).toBe(4000);
  });

  test('the drop chooser offers Compare A / Compare B', async ({ page }) => {
    await page.goto('/');
    const drop = (name, bytes) => page.evaluate(({ name, bytes }) => {
      const dt = new DataTransfer();
      dt.items.add(new File([new Uint8Array(bytes)], name, { type: 'application/octet-stream' }));
      document.body.dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
    }, { name, bytes });
    await drop('one.bin', [0, 1, 2, 3, 0xfe]);
    await page.locator('#dropBar .drop-pick[data-tab="compareA"]').click();
    await expect(page.locator('#tab-compare')).toBeVisible();
    await expect(page.locator('#cmpInA')).toHaveValue('00 01 02 03 FE');
    await drop('two.bin', [0, 1, 9, 3, 0xfe]);
    await page.locator('#dropBar .drop-pick[data-tab="compareB"]').click();
    await expect(page.locator('#cmpNoteB')).toContainText('two.bin');
    await expect(page.locator('#cmpSummary')).toContainText('1 difference: 1 changed');
  });

  test('narrow screens stack the panes', async ({ page }) => {
    await page.setViewportSize({ width: 400, height: 800 });
    await page.goto('/');
    await compare(page, A, B);
    const [ra, rb] = await page.$$eval('.cmp-pane', (els) => els.map((e) => e.getBoundingClientRect().toJSON()));
    expect(rb.top).toBeGreaterThanOrEqual(ra.bottom);
    await expect(page.locator('#cmpPaneA .hv')).toHaveClass(/hv-narrow/);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(0);
  });
});
