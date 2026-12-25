'use strict';
// Convert tab: Base32 / Base64url / percent-encoding, gzip / zlib / deflate, CBOR and MessagePack.
const zlib = require('node:zlib');
const { AxeBuilder } = require('@axe-core/playwright');
const { test, expect, convertInput } = require('./fixtures');

test.describe('Convert tab: more encodings', () => {
  test('Base32 and Base64url in and out, with padding shown only where it applies', async ({ page }) => {
    await page.goto('/');
    await convertInput(page, 'MZXW6YTBOI======', 'base32');
    await expect(page.locator('#outText')).toHaveValue('foobar');
    // default "Encode as" is Base32 with padding
    await expect(page.locator('#outFormat')).toHaveValue('base32');
    await expect(page.locator('#outOther')).toHaveValue('MZXW6YTBOI======');
    await expect(page.locator('#outPadWrap')).toBeVisible();
    await expect(page.locator('#outFormWrap')).toBeHidden();
    await page.uncheck('#outPad');
    await expect(page.locator('#outOther')).toHaveValue('MZXW6YTBOI');
    await page.selectOption('#outFormat', 'base32hex');
    await expect(page.locator('#outOther')).toHaveValue('CPNMUOJ1E8');

    await convertInput(page, '-_8', 'base64url');
    await expect(page.locator('#outHex')).toHaveValue('FB FF');
    await page.selectOption('#outFormat', 'base64url');
    await expect(page.locator('#outOther')).toHaveValue('-_8');
    await page.check('#b64Url');
    await expect(page.locator('#outB64')).toHaveValue('-_8');
    await page.selectOption('#outFormat', 'gzip');
    await expect(page.locator('#outPadWrap')).toBeHidden();
  });

  test('percent-encoding: form option only for percent input, errors give the position', async ({ page }) => {
    await page.goto('/');
    await expect(page.locator('#inFormWrap')).toBeHidden();
    await page.selectOption('#inFormat', 'percent');
    await expect(page.locator('#inFormWrap')).toBeVisible();
    await convertInput(page, 'caf%C3%A9+au+lait');
    await expect(page.locator('#outText')).toHaveValue('café+au+lait');
    await page.check('#inForm');
    await page.click('#convertBtn');
    await expect(page.locator('#outText')).toHaveValue('café au lait');

    await page.selectOption('#outFormat', 'percent');
    await expect(page.locator('#outOther')).toHaveValue('caf%C3%A9%20au%20lait');
    await page.check('#outForm');
    await expect(page.locator('#outOther')).toHaveValue('caf%C3%A9+au+lait');

    await convertInput(page, 'a%2', 'percent');
    await expect(page.locator('#inputError')).toContainText('position 2');
    await expect(page.locator('#input')).toHaveAttribute('aria-invalid', 'true');
    await page.selectOption('#inFormat', 'hex');
    await expect(page.locator('#inFormWrap')).toBeHidden();
  });

  test('gzip: decompress with header info, compress, use as buffer and decompress again', async ({ page }) => {
    await page.goto('/');
    const gz = zlib.gzipSync(Buffer.from('Hello, gzip! '.repeat(20)));
    await convertInput(page, gz.toString('base64'), 'gzip');
    await expect(page.locator('#outText')).toHaveValue('Hello, gzip! '.repeat(20));
    await expect(page.locator('#convertInfo')).toBeVisible();
    await expect(page.locator('#convertInfo')).toContainText(/CRC32 [0-9A-F]{8} OK/);

    // corrupt CRC: an error, nothing loaded
    const bad = Buffer.from(gz); bad[bad.length - 8] ^= 1;
    await convertInput(page, bad.toString('hex'), 'gzip');
    await expect(page.locator('#inputError')).toContainText('CRC32 mismatch');
    await expect(page.locator('#convertInfo')).toBeHidden();

    await convertInput(page, 'compress me, compress me, compress me', 'text');
    await page.selectOption('#outFormat', 'gzip');
    await expect(page.locator('#outAsWrap')).toBeVisible();
    await expect(page.locator('#outOtherInfo')).toContainText('CompressionStream');
    await expect(page.locator('#outOther')).toHaveValue(/^1F 8B 08/);
    await page.selectOption('#outAs', 'base64');
    await expect(page.locator('#outOther')).toHaveValue(/^H4sI/);
    await page.click('#outOtherUse');
    await expect(page.locator('#outHex')).toHaveValue(/^1F 8B 08/);
    // the buffer (gzip bytes) is now in the input box as hex: decompress it
    await page.selectOption('#inFormat', 'gzip');
    await page.click('#convertBtn');
    await expect(page.locator('#outText')).toHaveValue('compress me, compress me, compress me');
  });

  test('a large gzip file (not copied into the input box) is decompressed in place', async ({ page }) => {
    await page.goto('/');
    const raw = require('node:crypto').randomBytes(150000).map((b) => 0x41 + (b % 26)); // letters: valid text, ~90 KB gzipped
    const gz = zlib.gzipSync(raw);
    expect(gz.length).toBeGreaterThan(64 * 1024);
    await page.setInputFiles('#fileInput', { name: 'big.txt.gz', mimeType: 'application/gzip', buffer: gz });
    await expect(page.locator('#inputNote')).toBeVisible();
    await page.selectOption('#inFormat', 'gzip');
    await page.click('#convertBtn');
    await expect(page.locator('#byteCount')).toHaveText('150,000 bytes');
    await expect(page.locator('#convertInfo')).toContainText('CRC32');
    expect((await page.locator('#outText').inputValue()).slice(0, 20)).toBe(raw.subarray(0, 20).toString());
  });

  test('zlib and raw deflate from node:zlib', async ({ page }) => {
    await page.goto('/');
    await convertInput(page, zlib.deflateSync('zlib data').toString('hex'), 'zlib');
    await expect(page.locator('#outText')).toHaveValue('zlib data');
    await expect(page.locator('#convertInfo')).toContainText('Adler-32');
    await convertInput(page, zlib.deflateRawSync('raw data').toString('base64'), 'deflate');
    await expect(page.locator('#outText')).toHaveValue('raw data');
  });

  test('auto-detect offers gzip as a chip for gzip hex', async ({ page }) => {
    await page.goto('/');
    await page.selectOption('#inFormat', 'auto');
    await page.fill('#input', zlib.gzipSync('chip').toString('hex'));
    await expect(page.locator('#detectChips button[data-format=gzip]')).toBeVisible();
    await page.click('#detectChips button[data-format=gzip]');
    await expect(page.locator('#inFormat')).toHaveValue('gzip');
    await expect(page.locator('#outText')).toHaveValue('chip');
  });

  test('CBOR and MessagePack: JSON to bytes, bytes to a JSON view', async ({ page }) => {
    await page.goto('/');
    await convertInput(page, '{"a": 1, "b": [2, 3], "big": 18446744073709551616}', 'json');
    await page.selectOption('#outFormat', 'cbor');
    await expect(page.locator('#outOther')).toHaveValue('A3 61 61 01 61 62 82 02 03 63 62 69 67 C2 49 01 00 00 00 00 00 00 00 00');
    await page.selectOption('#outFormat', 'msgpack');
    await expect(page.locator('#outOther')).toHaveValue(/does not fit in 64 bits/);

    await convertInput(page, '{"compact": true, "schema": 0}', 'json');
    await expect(page.locator('#outOther')).toHaveValue('82 A7 63 6F 6D 70 61 63 74 C3 A6 73 63 68 65 6D 61 00');

    await convertInput(page, 'D8 20 76 68 74 74 70 3A 2F 2F 77 77 77 2E 65 78 61 6D 70 6C 65 2E 63 6F 6D', 'cbor');
    await expect(page.locator('#outJson')).toHaveValue('{\n  "tag": 32,\n  "value": "http://www.example.com"\n}');
    await convertInput(page, 'D6 FF 5E 0B E1 00', 'msgpack');
    await expect(page.locator('#outJson')).toHaveValue(/"timestamp": "2020-01-01T00:00:00Z"/);
    await convertInput(page, 'FF', 'cbor');
    await expect(page.locator('#inputError')).toContainText('CBOR: unexpected break');
  });

  test('Encode-as options are accessible (axe)', async ({ page }) => {
    await page.goto('/');
    await convertInput(page, '{"x": 1}', 'json');
    for (const fmt of ['gzip', 'percent', 'base32']) {
      await page.selectOption('#outFormat', fmt);
      if (fmt === 'gzip') await expect(page.locator('#outOtherInfo')).toContainText('CompressionStream');
      const r = await new AxeBuilder({ page }).include('#tab-convert').withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
      expect(r.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical').map((v) => v.id), fmt).toEqual([]);
    }
    await page.selectOption('#inFormat', 'percent');
    const r = await new AxeBuilder({ page }).include('#tab-convert').withTags(['wcag22aa']).analyze();
    expect(r.violations.map((v) => v.id)).toEqual([]);
  });
});
