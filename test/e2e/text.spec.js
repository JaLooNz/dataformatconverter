'use strict';
const fs = require('node:fs');
const { test, expect, openTab, convertInput } = require('./fixtures');

test.describe('Text tab', () => {
  test('is placed right after Convert', async ({ page }) => {
    await page.goto('/');
    const ids = await page.$$eval('[role=tablist] [role=tab]', (els) => els.map((e) => e.dataset.tab));
    expect(ids.slice(0, 2)).toEqual(['convert', 'text']);
  });

  test('typed text: line endings are counted and converted, output shown as text and hex', async ({ page }) => {
    await page.goto('/#text');
    await expect(page.locator('#txFrom')).toBeDisabled(); // typed text is not decoded
    await page.fill('#txIn', 'a\nb\nc');
    await expect(page.locator('#txInEol')).toHaveText('Line endings: 0 CRLFs, 2 LFs, 0 lone CRs (all LF); final newline: no; 3 lines');
    await expect(page.locator('#txDetected')).toContainText('Typed text: 5 characters');
    await page.selectOption('#txEol', 'crlf');
    await expect(page.locator('#txOutHex')).toHaveValue('61 0D 0A 62 0D 0A 63');
    await expect(page.locator('#txOutEol')).toHaveText('Line endings: 2 CRLFs, 0 LFs, 0 lone CRs (all CRLF); final newline: no; 3 lines');
    await page.selectOption('#txEol', 'lf');
    await page.selectOption('#txTo', 'utf-16be');
    await page.selectOption('#txBom', 'add');
    await expect(page.locator('#txOutHex')).toHaveValue('FE FF 00 61 00 0A 00 62 00 0A 00 63');
    await expect(page.locator('#txOutInfo')).toHaveText('12 bytes in UTF-16BE, with a BOM.');
  });

  test('mixed line endings given as bytes are counted and converted', async ({ page }) => {
    await page.goto('/#text');
    await page.selectOption('#txInFmt', 'hex');
    await page.fill('#txIn', '61 0D 0A 62 0A 63 0D 64 0A');
    await expect(page.locator('#txInEol')).toHaveText('Line endings: 1 CRLF, 2 LFs, 1 lone CR (mixed); final newline: yes; 4 lines');
    for (const [eol, hex] of [['crlf', '61 0D 0A 62 0D 0A 63 0D 0A 64 0D 0A'], ['cr', '61 0D 62 0D 63 0D 64 0D'], ['lf', '61 0A 62 0A 63 0A 64 0A'], ['keep', '61 0D 0A 62 0A 63 0D 64 0A']]) {
      await page.selectOption('#txEol', eol);
      await expect(page.locator('#txOutHex')).toHaveValue(hex);
    }
  });

  test('hex input: auto-detect, invalid UTF-8 offsets and EBCDIC output', async ({ page }) => {
    await page.goto('/');
    await openTab(page, 'text');
    await page.selectOption('#txInFmt', 'hex');
    await expect(page.locator('#txFrom')).toBeEnabled();
    await page.fill('#txIn', 'EF BB BF 41 5B 0D 0A');
    await expect(page.locator('#txDetected')).toContainText('detected UTF-8: UTF-8 byte order mark (EF BB BF) at the start');
    await page.selectOption('#txTo', 'ibm037');
    await page.selectOption('#txEol', 'lf');
    await expect(page.locator('#txOutHex')).toHaveValue('C1 BA 25');
    await page.selectOption('#txTo', 'ibm1047');
    await expect(page.locator('#txOutHex')).toHaveValue('C1 AD 25');

    // not UTF-8 -> Windows-1252
    await page.fill('#txIn', '80 41');
    await page.selectOption('#txTo', 'utf-8');
    await expect(page.locator('#txDetected')).toContainText('detected Windows-1252');
    await expect(page.locator('#txOutText')).toHaveValue('€A');
    await expect(page.locator('#txOutHex')).toHaveValue('E2 82 AC 41');

    // explicit UTF-8 with invalid bytes
    await page.selectOption('#txFrom', 'utf-8');
    await page.fill('#txIn', '41 C3 28 80');
    await expect(page.locator('#txInvalid')).toContainText('2 invalid byte sequences in the UTF-8 input');
    await expect(page.locator('#txInvalidList li')).toHaveText([
      'offset 0x1 (1), 1 byte: invalid UTF-8 sequence C3 28',
      'offset 0x3 (3), 1 byte: unexpected continuation byte 80',
    ]);
    // a bad hex string is an input error
    await page.fill('#txIn', 'zz');
    await expect(page.locator('#txInErr')).toContainText('not valid hex');
    await expect(page.locator('#txIn')).toHaveAttribute('aria-invalid', 'true');
  });

  test('unrepresentable characters are replaced or reported', async ({ page }) => {
    await page.goto('/#text');
    await page.fill('#txIn', 'price: 5€\nok ✓');
    await page.selectOption('#txTo', 'iso-8859-1');
    await expect(page.locator('#txUnrepNote')).toContainText('2 characters cannot be represented in ISO-8859-1 (Latin-1) and were replaced with ?');
    await expect(page.locator('#txUnrepNote')).toContainText('"€" U+20AC at line 1, column 9');
    await expect(page.locator('#txOutText')).toHaveValue('price: 5?\nok ?');
    await page.selectOption('#txUnrep', 'error');
    await expect(page.locator('#txOutErr')).toContainText('Cannot convert: 2 characters cannot be represented in ISO-8859-1');
    await expect(page.locator('#txOutErr')).toContainText('"✓" U+2713 at line 2, column 4');
    await expect(page.locator('#txOutHex')).toHaveValue('');
    await expect(page.locator('#txDownload')).toBeDisabled();
    await page.selectOption('#txTo', 'iso-8859-15');
    await expect(page.locator('#txOutErr')).toContainText('U+2713');
    await page.selectOption('#txTo', 'windows-1252');
    await page.fill('#txIn', 'price: 5€');
    await expect(page.locator('#txOutHex')).toHaveValue('70 72 69 63 65 3A 20 35 80');
  });

  test('Base64 input, Use buffer, Use as buffer and Download', async ({ page }) => {
    await page.goto('/');
    await convertInput(page, '48 69 0A', 'hex');
    await openTab(page, 'text');
    await page.click('#txBuf');
    await expect(page.locator('#txIn')).toHaveValue('48 69 0A');
    await expect(page.locator('#txInFmt')).toHaveValue('hex');
    await expect(page.locator('#txInEol')).toContainText('1 LF');
    await page.selectOption('#txEol', 'crlf');
    await page.selectOption('#txTo', 'utf-16le');
    await expect(page.locator('#txOutHex')).toHaveValue('48 00 69 00 0D 00 0A 00');
    await page.click('#txUse');
    await openTab(page, 'convert');
    await expect(page.locator('#outHex')).toHaveValue('48 00 69 00 0D 00 0A 00');

    await openTab(page, 'text');
    await page.selectOption('#txInFmt', 'base64');
    await page.fill('#txIn', 'SGVsbG8=');
    await page.selectOption('#txTo', 'ibm037');
    await expect(page.locator('#txOutHex')).toHaveValue('C8 85 93 93 96');
    await page.fill('#txDlName', 'hello.ebc');
    const [download] = await Promise.all([page.waitForEvent('download'), page.click('#txDownload')]);
    expect(download.suggestedFilename()).toBe('hello.ebc');
    expect([...fs.readFileSync(await download.path())]).toEqual([0xc8, 0x85, 0x93, 0x93, 0x96]);
  });

  test('Load file and the drop chooser open bytes in the Text tab', async ({ page }) => {
    await page.goto('/#text');
    await page.setInputFiles('#txFile', { name: 'utf16.txt', mimeType: 'text/plain', buffer: Buffer.from('\ufeffHi\r\n', 'utf16le') });
    await expect(page.locator('#txInNote')).toHaveText('Loaded utf16.txt (10 bytes)');
    await expect(page.locator('#txDetected')).toContainText('detected UTF-16LE: UTF-16LE byte order mark (FF FE)');
    await expect(page.locator('#txOutText')).toHaveValue('Hi\n'); // text boxes normalise CRLF to LF
    await expect(page.locator('#txOutEol')).toContainText('1 CRLF');
    await expect(page.locator('#txOutHex')).toHaveValue('EF BB BF 48 69 0D 0A'); // BOM kept by default
    await expect(page.locator('#txDlName')).toHaveValue('utf16.txt');

    await page.goto('/');
    await page.evaluate(() => {
      const dt = new DataTransfer();
      dt.items.add(new File([new Uint8Array([0xc1, 0x15, 0xc2])], 'ebcdic.dat', { type: 'application/octet-stream' }));
      document.body.dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
    });
    await page.locator('#dropBar .drop-pick[data-tab="text"]').click();
    await expect(page.locator('#tab-text')).toBeVisible();
    await expect(page.locator('#txIn')).toHaveValue('C1 15 C2');
    await page.selectOption('#txFrom', 'ibm037');
    await page.check('#txNel');
    await page.selectOption('#txEol', 'lf');
    await expect(page.locator('#txOutText')).toHaveValue('A\nB');
    await expect(page.locator('#txOutHex')).toHaveValue('41 0A 42');
  });

  test('controls are labelled and Ctrl+Enter converts', async ({ page }) => {
    await page.goto('/#text');
    for (const id of ['#txInFmt', '#txFrom', '#txTo', '#txEol', '#txBom', '#txUnrep', '#txNel', '#txDlName', '#txIn', '#txOutText', '#txOutHex']) {
      const name = await page.locator(id).evaluate((e) => (e.labels && e.labels[0] && e.labels[0].textContent.trim()) || e.getAttribute('aria-label') || e.getAttribute('aria-labelledby'));
      expect(name, id).toBeTruthy();
    }
    await page.locator('#txIn').focus();
    await page.keyboard.type('x');
    await page.keyboard.press('Control+Enter');
    await expect(page.locator('#txOutHex')).toHaveValue('78');
  });
});
