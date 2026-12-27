'use strict';
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const { test, expect, openTab } = require('./fixtures');

const Archive = require(path.join(__dirname, '..', '..', 'public', 'lib', 'archive.js'));
const mtime = new Date(2024, 0, 2, 3, 4, 6);

async function sampleZip() {
  const inner = await Archive.create('zip', [{ name: 'inner.txt', data: 'inside the inner zip', mtime }]);
  return Buffer.from(await Archive.create('zip', [
    { name: 'readme.txt', data: 'Hello from the archive. '.repeat(20), mtime },
    { name: 'docs/', dir: true, mtime },
    { name: 'docs/notes ü.txt', data: 'notes', mtime },
    { name: 'nested.zip', data: inner, mtime },
  ], { comment: 'sample comment' }));
}

async function dropFile(page, name, buf) {
  await page.evaluate(({ name, bytes }) => {
    const dt = new DataTransfer();
    dt.items.add(new File([new Uint8Array(bytes)], name, { type: 'application/octet-stream' }));
    document.body.dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
  }, { name, bytes: [...buf] });
}

test.describe('Archive tab', () => {
  test('is placed right after Structure', async ({ page }) => {
    await page.goto('/');
    const ids = await page.$$eval('[role=tablist] [role=tab]', (els) => els.map((e) => e.dataset.tab));
    expect(ids[ids.indexOf('structure') + 1]).toBe('archive');
  });

  test('lists a ZIP: totals, comment, entries, filter, download and hex editor', async ({ page }) => {
    await page.goto('/#archive');
    await page.setInputFiles('#arFile', { name: 'sample.zip', mimeType: 'application/zip', buffer: await sampleZip() });
    await expect(page.locator('#arInfoTitle')).toHaveText('sample.zip');
    await expect(page.locator('#arFacts')).toContainText('Format: ZIP');
    await expect(page.locator('#arFacts')).toContainText('Entries: 3 files, 1 folder');
    await expect(page.locator('#arFacts')).toContainText('Comment: sample comment');
    await expect(page.locator('#arWarnBox')).toBeHidden();
    const rows = page.locator('#arRows tr');
    await expect(rows).toHaveCount(4);
    await expect(rows.nth(0).locator('th')).toHaveText('readme.txt');
    await expect(rows.nth(0)).toContainText('480 bytes');
    await expect(rows.nth(0)).toContainText('deflate');
    await expect(rows.nth(0)).toContainText('2024-01-02 03:04:06');
    await expect(rows.nth(0).locator('.ar-check')).toContainText('not tested');
    await expect(rows.nth(2).locator('th')).toHaveText('docs/notes ü.txt');
    await expect(rows.nth(1).locator('button')).toHaveCount(0); // folders have no actions

    // filter
    await page.fill('#arFilter', 'NOTES');
    await expect(rows).toHaveCount(1);
    await expect(page.locator('#arListNote')).toHaveText('1 entry of 4 match "NOTES".');
    await page.fill('#arFilter', '');
    await expect(rows).toHaveCount(4);

    // download one entry (headless Chromium without a locale renames non-ASCII download names, so use an ASCII one)
    const [dl] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('button', { name: 'Download readme.txt' }).click(),
    ]);
    expect(dl.suggestedFilename()).toBe('readme.txt');
    expect(fs.readFileSync(await dl.path(), 'utf8')).toBe('Hello from the archive. '.repeat(20));
    await expect(rows.nth(0).locator('.ar-check')).toContainText('✓ CRC32');

    // test all
    await page.click('#arTestAll');
    await expect(page.locator('#arListNote')).toHaveText('Tested 3 files: 3 OK.');

    // into the hex editor (the entry becomes the buffer)
    await page.getByRole('button', { name: /^Open readme\.txt in the hex editor/ }).click();
    await expect(page.locator('#tab-hexeditor')).toBeVisible();
    expect(await page.evaluate(() => window.AppBuffer.get().length)).toBe(480);
  });

  for (const vp of [{ width: 1280, height: 800 }, { width: 412, height: 915 }]) {
    test('the Name column has room: names wrap only at "/" and keep their indentation (' + vp.width + 'px)', async ({ page }) => {
      await page.setViewportSize(vp);
      await page.goto('/#archive');
      const zip = Buffer.from(await Archive.create('zip', [
        { name: 'readme.txt', data: 'x'.repeat(600), mtime },
        { name: 'logs/trace-0001.txt', data: 'y'.repeat(1500), mtime },
        { name: 'inner-configs.zip', data: await Archive.create('zip', [{ name: 'a.txt', data: 'a', mtime }]), mtime },
        { name: 'very/deep/folder/structure/for/testing/a-long-file-name.txt', data: 'z', mtime },
      ]));
      await page.setInputFiles('#arFile', { name: 'names.zip', mimeType: 'application/zip', buffer: zip });
      await page.click('#arTestAll');
      await expect(page.locator('#arListNote')).toHaveText('Tested 4 files: 4 OK.');
      const cells = await page.$$eval('#arRows th.ar-name', (ths) => ths.map((th) => {
        const base = th.querySelector('.ar-base');
        const r = document.createRange();
        r.selectNodeContents(th);
        const tops = new Set([...r.getClientRects()].filter((x) => x.width > 0).map((x) => Math.round(x.top)));
        return {
          text: th.textContent,
          baseLines: base.getClientRects().length,
          lines: tops.size,
          wbr: th.querySelectorAll('wbr').length,
          pad: parseFloat(getComputedStyle(th).paddingLeft),
        };
      }));
      expect(cells.map((c) => c.text)).toEqual(['readme.txt', 'logs/trace-0001.txt', 'inner-configs.zip', 'very/deep/folder/structure/for/testing/a-long-file-name.txt']);
      for (const c of cells) expect(c.baseLines, c.text + ': the file name is not split').toBe(1);
      expect(cells.slice(0, 3).map((c) => c.lines)).toEqual([1, 1, 1]); // short names fit on one line
      expect(cells.map((c) => c.wbr)).toEqual([0, 1, 0, 6]); // a break opportunity after each '/'
      expect(cells[1].pad).toBeGreaterThan(cells[0].pad); // folder depth indents the name
      expect(cells[3].pad).toBeGreaterThan(cells[1].pad);
      // the other columns keep sizes and dates on one line
      const nowrap = await page.$$eval('#arRows tr:first-child td.ar-num, #arRows tr:first-child td.ar-when span', (els) => els.map((e) => e.getClientRects().length));
      expect(nowrap.every((n) => n === 1)).toBe(true);
    });
  }

  test('nested archives open with Browse and the breadcrumb goes back', async ({ page }) => {
    await page.goto('/#archive');
    await page.setInputFiles('#arFile', { name: 'sample.zip', mimeType: 'application/zip', buffer: await sampleZip() });
    await page.getByRole('button', { name: 'Browse the archive nested.zip' }).click();
    await expect(page.locator('#arCrumbs')).toBeVisible();
    await expect(page.locator('#arCrumbs [aria-current=location]')).toHaveText('nested.zip');
    await expect(page.locator('#arRows tr')).toHaveCount(1);
    await expect(page.locator('#arRows th')).toHaveText('inner.txt');
    await page.getByRole('button', { name: 'Back to sample.zip' }).click();
    await expect(page.locator('#arCrumbs')).toBeHidden();
    await expect(page.locator('#arRows tr')).toHaveCount(4);
  });

  test('TAR.GZ from the buffer, warnings for unsafe names, unsupported entries', async ({ page }) => {
    const tgz = Buffer.from(await Archive.create('tar.gz', [{ name: 'a/b.txt', data: 'tgz data', mtime }]));
    await page.goto('/');
    await page.evaluate((b) => window.AppBuffer.set(new Uint8Array(b), 'test'), [...tgz]);
    await openTab(page, 'archive');
    await page.click('#arBuf');
    await expect(page.locator('#arFacts')).toContainText('TAR.GZ');
    await expect(page.locator('#arRows th')).toHaveText('a/b.txt');

    // a ZIP with an encrypted entry and a path traversal name (crafted from a normal one)
    const z = Buffer.from(await Archive.create('zip', [{ name: 'xx/evil.txt', data: 'e', mtime }, { name: 'ok.txt', data: 'k', mtime }], { method: 'stored' }));
    const name = Buffer.from('xx/evil.txt');
    for (let i = z.indexOf(name); i >= 0; i = z.indexOf(name, i + 1)) z.write('../', i, 'latin1');
    z.writeUInt16LE(1, z.indexOf(Buffer.from([0x50, 0x4b, 1, 2])) + 8); // central directory: encrypted flag
    await page.setInputFiles('#arFile', { name: 'bad.zip', mimeType: 'application/zip', buffer: z });
    await expect(page.locator('#arWarnBox')).toBeVisible();
    await expect(page.locator('#arWarnings')).toContainText('contains ".." (path traversal)');
    await expect(page.locator('#arRows tr').nth(0).locator('.ar-check')).toContainText('✗ encrypted');
    await expect(page.locator('#arRows tr').nth(0).getByRole('button', { name: /^Download/ })).toBeDisabled();
    await expect(page.locator('#arFacts')).toContainText('1 entry cannot be extracted');

    // not an archive
    await page.setInputFiles('#arFile', { name: 'x.bin', mimeType: 'application/octet-stream', buffer: Buffer.from('not an archive at all') });
    await expect(page.locator('#arErr')).toContainText('Cannot open x.bin: not a recognised archive');
  });

  test('create: add files and the buffer, rename, remove, TAR.GZ / ZIP / gzip downloads', async ({ page }) => {
    await page.goto('/');
    await page.evaluate(() => window.AppBuffer.set(new Uint8Array([1, 2, 3]), 'test'));
    await openTab(page, 'archive');
    await expect(page.locator('#arCreate')).toBeDisabled();
    await page.setInputFiles('#arAddFiles', [
      { name: 'one.txt', mimeType: 'text/plain', buffer: Buffer.from('first file') },
      { name: 'two.txt', mimeType: 'text/plain', buffer: Buffer.from('second file') },
    ]);
    await expect(page.locator('#arFiles li')).toHaveCount(2);
    await page.fill('#arBufName', 'bytes.bin');
    await page.click('#arAddBuf');
    await expect(page.locator('#arFiles li')).toHaveCount(3);
    await expect(page.locator('#arFilesNote')).toContainText('3 files');
    await page.getByLabel('Name in the archive of file 1').fill('folder/one.txt');
    await page.getByRole('button', { name: 'Remove two.txt' }).click();
    await expect(page.locator('#arFiles li')).toHaveCount(2);

    await page.selectOption('#arFormat', 'tar.gz');
    await expect(page.locator('#arOutName')).toHaveValue('archive.tar.gz');
    let [dl] = await Promise.all([page.waitForEvent('download'), page.click('#arCreate')]);
    expect(dl.suggestedFilename()).toBe('archive.tar.gz');
    let arc = Archive.open(new Uint8Array(fs.readFileSync(await dl.path())));
    expect(arc.format).toBe('tar.gz');
    expect(arc.entries.map((e) => e.name)).toEqual(['folder/one.txt', 'bytes.bin']);
    expect(Buffer.from(Archive.extract(arc, 1))).toEqual(Buffer.from([1, 2, 3]));
    await expect(page.locator('#arCreateInfo')).toContainText('Created a TAR.GZ archive');

    await page.selectOption('#arFormat', 'zip');
    await expect(page.locator('#arOutName')).toHaveValue('archive.zip');
    [dl] = await Promise.all([page.waitForEvent('download'), page.click('#arCreate')]);
    arc = Archive.open(new Uint8Array(fs.readFileSync(await dl.path())));
    expect(arc.format).toBe('zip');
    expect(Buffer.from(Archive.extract(arc, 0)).toString()).toBe('first file');

    // gzip takes exactly one file
    await page.selectOption('#arFormat', 'gzip');
    await page.click('#arCreate');
    await expect(page.locator('#arCreateErr')).toContainText('exactly one file');
    await page.getByRole('button', { name: 'Remove bytes.bin' }).click();
    await page.selectOption('#arFormat', 'gzip');
    await expect(page.locator('#arOutName')).toHaveValue('one.txt.gz');
    [dl] = await Promise.all([page.waitForEvent('download'), page.click('#arCreate')]);
    expect(zlib.gunzipSync(fs.readFileSync(await dl.path())).toString()).toBe('first file');

    // use as buffer, then open the buffer
    await page.selectOption('#arFormat', 'tar');
    await page.click('#arCreateUse');
    await expect.poll(() => page.evaluate(() => window.AppBuffer.get().length)).toBe(2048);
    await page.click('#arBuf');
    await expect(page.locator('#arFacts')).toContainText('Format: TAR');
    await expect(page.locator('#arRows th')).toHaveText('folder/one.txt');
  });

  test('7z: create and list (lib/sevenzip.js)', async ({ page }) => {
    await page.goto('/#archive');
    const opts = await page.locator('#arFormat option').allTextContents();
    test.skip(!opts.some((t) => /^7z/.test(t) && !/not available/.test(t)), '7z support is not loaded');
    await page.setInputFiles('#arAddFiles', [{ name: 's.txt', mimeType: 'text/plain', buffer: Buffer.from('seven '.repeat(30)) }]);
    await page.selectOption('#arFormat', { index: opts.findIndex((t) => /^7z/.test(t)) });
    await expect(page.locator('#arOutName')).toHaveValue('archive.7z');
    await page.click('#arCreateUse');
    await expect(page.locator('#arCreateInfo')).toContainText('Created a 7z');
    await page.click('#arBuf');
    await expect(page.locator('#arFacts')).toContainText('Format: 7z');
    await expect(page.locator('#arRows th')).toHaveText('s.txt');
    await page.click('#arTestAll');
    await expect(page.locator('#arListNote')).toHaveText('Tested 1 file: 1 OK.');
  });

  test('dropped archives open in the Archive tab; Structure stays in the chooser; Open in… routes an entry', async ({ page }) => {
    await page.goto('/');
    await dropFile(page, 'sample.zip', await sampleZip());
    await expect(page.locator('#tab-archive')).toBeVisible();
    await expect(page.locator('#dropMsg')).toContainText('in Archive because it is a ZIP archive');
    await expect(page.locator('#dropBar .drop-pick[data-tab="archive"]')).toHaveAttribute('aria-pressed', 'true');
    await expect(page.locator('#arRows tr')).toHaveCount(4);
    await page.locator('#dropBar .drop-pick[data-tab="structure"]').click();
    await expect(page.locator('#tab-structure')).toBeVisible();
    await page.locator('#dropBar .drop-pick[data-tab="archive"]').click();
    await expect(page.locator('#tab-archive')).toBeVisible();

    const gz = zlib.gzipSync(Buffer.from('gzipped text\n'));
    await dropFile(page, 'note.txt.gz', gz);
    await expect(page.locator('#arFacts')).toContainText('Format: gzip');
    await expect(page.locator('#arRows th')).toHaveText('note.txt');
    await page.getByRole('button', { name: /^Open in… note\.txt: the best matching tab/ }).click();
    await expect(page.locator('#tab-convert')).toBeVisible();
    await expect(page.locator('#dropMsg')).toContainText('Opened note.txt');
  });

  test('keyboard: actions are buttons with names, the list region is focusable', async ({ page }) => {
    await page.goto('/#archive');
    await page.setInputFiles('#arFile', { name: 'sample.zip', mimeType: 'application/zip', buffer: await sampleZip() });
    await page.locator('#arFilter').focus();
    await page.keyboard.press('Tab'); // Test all
    await expect(page.locator('#arTestAll')).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(page.locator('#arExtractAll')).toBeFocused();
    const [dl] = await Promise.all([page.waitForEvent('download'), page.keyboard.press('Enter')]);
    expect(dl.suggestedFilename()).toBe('sample-extracted.zip');
    const arc = Archive.open(new Uint8Array(fs.readFileSync(await dl.path())));
    expect(arc.entries.map((e) => e.name)).toEqual(['readme.txt', 'docs/', 'docs/notes ü.txt', 'nested.zip']);
    await page.keyboard.press('Tab');
    await expect(page.locator('.ar-wrap')).toBeFocused();
  });
});
