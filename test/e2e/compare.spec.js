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

  test('the drop chooser offers Diff A / Diff B', async ({ page }) => {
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

const TA = 'one\ntwo\nthree\nfunction foo() {\n  return 1;\n}\nfour\nfive\nsix\nseven\n';
const TB = 'one\ntwo 2\nthree\nfour\nfive\nsix\nfunction foo() {\n  return 1;\n}\nseven\neight';

async function textDiff(page, a, b) {
  await openTab(page, 'compare');
  await page.check('#cmpAsText');
  await page.fill('#cmpInA', a);
  await page.fill('#cmpInB', b);
  await page.click('#cmpCompare');
  await expect(page.locator('#cmpTextView')).toBeVisible();
}

test.describe('Diff tab: text mode and moved blocks', () => {
  test('the tab is labelled Diff and offers Binary / Text', async ({ page }) => {
    await page.goto('/');
    await expect(page.locator('#tabbtn-compare')).toHaveText('Diff');
    await openTab(page, 'compare');
    await expect(page.locator('#cmpAsBinary')).toBeChecked();
    await expect(page.getByRole('group', { name: 'Diff as' })).toBeVisible();
    await expect(page.locator('#cmpTextOpts')).toBeHidden();
    await page.getByLabel('Text (lines)').check();
    await expect(page.locator('#cmpTextOpts')).toBeVisible();
    await expect(page.locator('#cmpFmtA')).toBeDisabled();
    await expect(page.locator('#cmpModeWrap')).toBeHidden();
    await expect(page.locator('#cmpInA')).toHaveAttribute('aria-label', 'Text A');
  });

  test('side-by-side text diff: changed words, added lines, moved block with jump, n / p', async ({ page }) => {
    await page.goto('/');
    await textDiff(page, TA, TB);
    await expect(page.locator('#cmpSummary')).toContainText('A: 10 lines, B: 11 lines — 4 differences: 1 added, 0 removed, 1 changed, 3 moved (in 1 block)');
    const out = page.locator('#cmpTextOut');
    await expect(out.locator('tbody tr')).toHaveCount(14);
    await expect(out.locator('.td-hl-ins')).toHaveText([' 2']);
    await expect(out.locator('td.td-ins')).toHaveText(['eight']);
    // moved lines: marker, dashed edge (not colour alone), labelled buttons at both ends
    await expect(out.locator('td.td-mov')).toHaveCount(6);
    const style = await out.locator('td.td-mov').first().evaluate((e) => getComputedStyle(e).borderLeftStyle);
    expect(style).toBe('dashed');
    await expect(out.locator('.td-sign', { hasText: '⇅' })).toHaveCount(6);
    await expect(out.locator('.td-jump')).toHaveText(['⇅ moved to B lines 7–9', '⇅ moved from A lines 4–6']);
    await out.locator('.td-jump').first().click();
    await expect(page.locator('#cmpTextCur')).toHaveText('Difference 3 of 4: 3 lines moved from A lines 4–6 to B lines 7–9 (new position)');
    await expect(page.locator('.td-jump').nth(1)).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.locator('#cmpTextCur')).toContainText('Difference 2 of 4');
    await expect(page.locator('.td-jump').first()).toBeFocused();
    // n / p keys and the buttons
    await out.focus();
    await page.keyboard.press('n');
    await expect(page.locator('#cmpTextCur')).toContainText('Difference 3 of 4');
    await page.keyboard.press('p');
    await page.keyboard.press('p');
    await expect(page.locator('#cmpTextCur')).toHaveText('Difference 1 of 4: 1 line changed: A line 2, B line 2');
    await expect(page.locator('#cmpPrev')).toBeDisabled();
    await expect(out.locator('tr.td-cur')).toHaveCount(1);
    await page.click('#cmpNext');
    await page.click('#cmpNext');
    await page.click('#cmpNext');
    await expect(page.locator('#cmpTextCur')).toHaveText('Difference 4 of 4: 1 line added: B line 11');
    await expect(page.locator('#cmpNext')).toBeDisabled();
  });

  test('unified view, unified diff text and Copy unified diff', async ({ page, context }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await page.goto('/');
    await textDiff(page, TA, TB);
    await page.selectOption('#cmpTxtView', 'unified');
    const out = page.locator('#cmpTextOut');
    await expect(out.locator('table.td-unified')).toBeVisible();
    // changed line pair as - then +, moved lines at both places
    await expect(out.locator('tbody tr')).toHaveCount(15);
    await expect(out.locator('tr.td-u-mov')).toHaveCount(6);
    await page.locator('#cmpUnifiedBox > summary').click();
    await expect(page.locator('#cmpUnified')).toHaveValue(/^--- A\n/);
    const u = await page.locator('#cmpUnified').inputValue();
    expect(u.split('\n').slice(0, 5)).toEqual(['--- A', '+++ B', '@@ -1,10 +1,11 @@', ' one', '-two']);
    expect(u).toContain('+eight\n\\ No newline at end of file\n');
    await page.click('#cmpCopyUnified');
    await expect(page.locator('#cmpCopyStatus')).toHaveText('Copied the unified diff (19 lines).');
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(u);
  });

  test('ignore options: line endings (on by default), case, white space', async ({ page }) => {
    await page.goto('/');
    await openTab(page, 'compare');
    await page.check('#cmpAsText');
    // a file keeps its CRLF line endings (a text box would turn them into LF)
    await page.setInputFiles('#cmpFileA', { name: 'crlf.txt', mimeType: 'text/plain', buffer: Buffer.from('Alpha\r\nbeta  \r\ngamma\r\n') });
    await page.fill('#cmpInB', 'alpha\nbeta\ngamma\n');
    await page.click('#cmpCompare');
    await expect(page.locator('#cmpSummary')).toContainText('1 difference: 0 added, 0 removed, 2 changed');
    await expect(page.locator('#cmpSummary')).toContainText('Line endings: A CRLF, B LF (ignored)');
    await expect(page.locator('#cmpTextOut .td-hl-del')).toHaveText(['Alpha', '  ']);
    await page.check('#cmpTxtCase');
    await expect(page.locator('#cmpSummary')).toContainText('1 difference: 0 added, 0 removed, 1 changed');
    await page.selectOption('#cmpTxtWs', 'trailing');
    await expect(page.locator('#cmpSummary')).toContainText('no differences when ignoring trailing white space, case, line endings');
    await page.uncheck('#cmpTxtEol');
    await expect(page.locator('#cmpSummary')).toContainText('3 changed');
    await expect(page.locator('#cmpSummary')).toContainText('(compared)');
    await expect(page.locator('#cmpTextOut .td-eol')).toHaveText(['CRLF', 'LF', 'CRLF', 'LF', 'CRLF', 'LF']);
    // typing replaces the loaded text
    await page.fill('#cmpInA', 'alpha\nbeta\ngamma\n');
    await page.click('#cmpCompare');
    await expect(page.locator('#cmpSummary')).toHaveText('A and B are identical (3 lines).');
  });

  test('switching modes converts typed bytes and decodes loaded files (UTF-16, invalid UTF-8)', async ({ page }) => {
    await page.goto('/');
    await openTab(page, 'compare');
    await page.fill('#cmpInA', '68 65 6C 6C 6F 0A');
    await page.fill('#cmpInB', '68 65 6C 70 0A');
    await page.click('#cmpCompare');
    await expect(page.locator('#cmpSummary')).toContainText('A: 6 bytes, B: 5 bytes');
    await page.check('#cmpAsText');
    await expect(page.locator('#cmpInA')).toHaveValue('hello\n');
    await expect(page.locator('#cmpInB')).toHaveValue('help\n');
    await expect(page.locator('#cmpSummary')).toContainText('1 changed');
    await page.check('#cmpAsBinary');
    await expect(page.locator('#cmpInA')).toHaveValue('68 65 6C 6C 6F 0A');
    await expect(page.locator('#cmpView')).toBeVisible();

    await page.check('#cmpAsText');
    await page.setInputFiles('#cmpFileA', { name: 'u16.txt', mimeType: 'text/plain', buffer: Buffer.from([0xff, 0xfe, 0x68, 0, 0x69, 0, 0x0a, 0]) });
    await expect(page.locator('#cmpInA')).toHaveValue('hi\n');
    await expect(page.locator('#cmpNoteA')).toContainText('u16.txt (8 bytes) as UTF-16LE text (with byte order mark)');
    await page.setInputFiles('#cmpFileB', { name: 'bad.txt', mimeType: 'text/plain', buffer: Buffer.from([0x68, 0xc3, 0x28, 0x0a]) });
    await expect(page.locator('#cmpNoteB')).toContainText('not valid UTF-8');
    await expect(page.locator('#cmpSummary')).toContainText('1 changed');
    await expect(page.locator('#cmpUnified')).toBeHidden();
  });

  test('binary summary: an 8-byte moved block, a changed and an inserted byte; the legend explains the offsets', async ({ page }) => {
    await page.goto('/');
    await openTab(page, 'compare');
    await page.fill('#cmpInA', '01 02 03 04 05 06 07 08 11 12 13 14 15 16 17 18 21 22 23 24 25 26 27 28 31 32 33 34 35 36 37 38');
    await page.fill('#cmpInB', '01 02 03 04 05 06 07 08 21 22 23 24 25 26 27 28 11 12 13 14 15 16 17 18 31 32 FF 34 35 36 37 38 39');
    await page.click('#cmpCompare');
    await expect(page.locator('#cmpSummary')).toContainText('A: 32 bytes, B: 33 bytes — 3 differences: 1 changed, 1 inserted, 0 deleted, 1 moved (8 bytes, ⇅), 23 equal.');
    await expect(page.locator('#cmpList tr')).toHaveCount(4); // the ops: both ends of the move, the change, the insertion
    await expect(page.locator('#cmpCur')).toHaveText('Press Next difference (or n) to step through the 4 rows of the Differences list.');
    await page.click('#cmpNext');
    await expect(page.locator('#cmpCur')).toHaveText('Difference 1 of 4 in the list: 8 bytes deleted from A at A 0x8, B 0x8; 8 bytes moved from A 0x8 to B 0x10');
    await expect(page.locator('#tab-compare .cmp-legend').first()).toContainText("Offsets are each pane's own");
  });

  test('binary moved blocks: hex panes, list, jump to the other end, summary', async ({ page }) => {
    await page.goto('/');
    await openTab(page, 'compare');
    await page.evaluate(() => {
      let s = 5;
      const rnd = (n) => { const o = new Uint8Array(n); for (let i = 0; i < n; i++) { s = (s * 1103515245 + 12345) >>> 0; o[i] = s >>> 24; } return o; };
      const x = rnd(300);
      const blk = rnd(64);
      const a = new Uint8Array(364);
      a.set(x.subarray(0, 50)); a.set(blk, 50); a.set(x.subarray(50), 114);
      const b = new Uint8Array(364);
      b.set(x.subarray(0, 250)); b.set(blk, 250); b.set(x.subarray(250), 314);
      window.AppPanels.compare.loadA(a, 'a.bin');
      window.AppPanels.compare.loadB(b, 'b.bin');
    });
    // the moved bytes count once, as moved, not also as deleted and inserted
    await expect(page.locator('#cmpSummary')).toContainText('2 differences: 0 changed, 0 inserted, 1 deleted, 1 moved (64 bytes, ⇅), 300 equal.');
    await expect(page.locator('#cmpListNote')).toContainText('A moved block is listed at both ends');
    await expect(page.locator('#cmpPaneA .hv-hex .hv-b.df-mov').first()).toBeVisible();
    const outline = await page.locator('#cmpPaneA .hv-hex .hv-b.df-mov').first().evaluate((e) => getComputedStyle(e).outlineStyle);
    expect(outline).toBe('dashed');
    await expect(page.locator('#cmpPaneA .df-mark', { hasText: '⇅' }).first()).toBeVisible();
    const toB = page.locator('#cmpList .cmp-go-move', { hasText: 'moved from A 0x32 to B 0xFA' });
    await expect(toB).toHaveCount(2); // listed with the deletion and with the insertion
    await toB.first().click();
    await expect(page.locator('#cmpCur')).toContainText('64 bytes moved to B 0xFA from A 0x32');
    await expect(page.locator('#cmpPaneB .hv-hex .hv-b.df-mov.df-cur').first()).toBeVisible();
    await page.uncheck('#cmpBinMoves');
    await expect(page.locator('#cmpSummary')).toContainText('3 differences: 0 changed, 64 inserted, 64 deleted, 300 equal.');
    await expect(page.locator('#cmpSummary')).not.toContainText('moved');
    await expect(page.locator('#cmpPaneA .hv-hex .hv-b.df-mov')).toHaveCount(0);
  });

  test('large text inputs are capped at 5,000 rendered rows', async ({ page }) => {
    await page.goto('/');
    await openTab(page, 'compare');
    await page.check('#cmpAsText');
    await page.evaluate(() => {
      const a = [];
      for (let i = 0; i < 8000; i++) a.push('line ' + i);
      const b = a.slice();
      b[6000] = 'changed';
      b[10] = 'early change';
      const enc = new TextEncoder();
      window.AppPanels.compare.loadA(enc.encode(a.join('\n')), 'a.txt');
      window.AppPanels.compare.loadB(enc.encode(b.join('\n')), 'b.txt');
    });
    await expect(page.locator('#cmpSummary')).toContainText('A: 8,000 lines, B: 8,000 lines — 2 differences');
    await expect(page.locator('#cmpTextNote')).toContainText('Showing the first 5,000 of 8,000 rows');
    await page.click('#cmpNext');
    await page.click('#cmpNext');
    await expect(page.locator('#cmpTextCur')).toHaveText('Difference 2 of 2: 1 line changed: A line 6,001, B line 6,001 (beyond the rows shown)');
  });

  for (const scheme of ['light', 'dark']) {
    test('text view and binary moved blocks have no axe violations (' + scheme + ')', async ({ page }) => {
      const { AxeBuilder } = require('@axe-core/playwright');
      const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
      await page.emulateMedia({ colorScheme: scheme });
      await page.goto('/');
      await textDiff(page, TA, TB);
      await page.click('#cmpNext');
      await page.uncheck('#cmpTxtEol');
      await page.fill('#cmpInB', TB.replace('three', 'Three'));
      await page.click('#cmpCompare');
      await page.click('#cmpNext');
      await page.locator('#cmpUnifiedBox > summary').click();
      const ids = (res) => res.violations.map((v) => v.id + ' ' + v.nodes.slice(0, 3).map((n) => n.target.join(' ')).join(', '));
      expect(ids(await new AxeBuilder({ page }).include('#tab-compare').withTags(TAGS).analyze())).toEqual([]);
      await page.selectOption('#cmpTxtView', 'unified');
      await page.click('#cmpNext');
      expect(ids(await new AxeBuilder({ page }).include('#tab-compare').withTags(TAGS).analyze())).toEqual([]);
      await page.check('#cmpAsBinary');
      await page.evaluate(() => {
        const blk = new Uint8Array(32).map((_, i) => (i * 37 + 11) & 255);
        const x = new Uint8Array(200).map((_, i) => (i * 101 + 7) & 255);
        const a = new Uint8Array([...x.subarray(0, 20), ...blk, ...x.subarray(20)]);
        const b = new Uint8Array([...x.subarray(0, 150), ...blk, ...x.subarray(150)]);
        window.AppPanels.compare.loadA(a, 'a.bin');
        window.AppPanels.compare.loadB(b, 'b.bin');
      });
      await expect(page.locator('#cmpSummary')).toContainText(' moved (');
      await page.locator('#cmpList .cmp-go-move').first().click();
      expect(ids(await new AxeBuilder({ page }).include('#tab-compare').withTags(TAGS).analyze())).toEqual([]);
    });
  }
});
