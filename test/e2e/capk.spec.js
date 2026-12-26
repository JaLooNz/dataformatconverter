'use strict';
// EMV CA public keys dialog (public/capk-ui.js + lib/capk-store.js) and certificate recovery in the
// APDU / Card and TLV tabs. The CA key, the certificates and the trace are made up by test/emv-chain.js.
const crypto = require('crypto');
const { test, expect, openTab } = require('./fixtures');
const C = require('../emv-chain.js');

const KEY = 'dfc.capks.v1';
const chain = C.rsaTrace();

async function watchStorage(page) {
  await page.addInitScript(() => {
    const writes = [];
    window.__storageWrites = writes;
    const proto = Storage.prototype;
    for (const m of ['setItem', 'removeItem', 'clear']) {
      const orig = proto[m];
      proto[m] = function (...a) { writes.push(m + ' ' + a[0]); return orig.apply(this, a); };
    }
  });
}
const writes = (page) => page.evaluate(() => window.__storageWrites.slice());
const stored = (page) => page.evaluate((k) => localStorage.getItem(k), KEY);

async function decodeTrace(page, text) {
  await openTab(page, 'apdu');
  await page.selectOption('#apduMode', 'trace');
  await page.fill('#apduInput', text);
  await page.click('#apduDecodeBtn');
  await expect(page.locator('#apduOut [role=treeitem]').first()).toBeVisible();
}
async function openDialog(page, btn) {
  await page.click(btn || '#apduCapkBtn');
  await expect(page.locator('#capkDialog')).toBeVisible();
}

test.describe('EMV CA public keys', () => {
  test('missing key is named; adding a key in the dialog recovers the certificates; persists; edit, delete, clear', async ({ page }) => {
    await watchStorage(page);
    await page.goto('/');
    await decodeTrace(page, chain.trace);
    const out = page.locator('#apduOut');
    await expect(out).toContainText('CA public key A000000999 / 92 not stored — add it under CA keys');
    await expect(page.locator('#apduCapkBtn')).toHaveText('CA keys (0)');
    // decoding and opening the dialog write nothing
    await openDialog(page);
    await expect(page.locator('#capkExplain')).toContainText("local storage on this device");
    await expect(page.locator('#capkExplain')).toContainText('public keys');
    await expect(page.locator('#capkEmpty')).toBeVisible();
    expect(await writes(page)).toEqual([]);

    // add the made-up CA key with a wrong check sum first: saved with a warning
    await page.locator('#capkAddBox > summary').click();
    await page.fill('#capkRid', chain.capk.rid);
    await page.fill('#capkIndex', chain.capk.index);
    await page.fill('#capkExponent', '03');
    await page.fill('#capkModulus', chain.capk.modulus);
    await page.fill('#capkChecksum', '00'.repeat(20));
    await page.fill('#capkExpiry', '2020-01-31');
    await page.fill('#capkLabel', 'E2E test CA');
    await page.click('#capkSave');
    await expect(page.locator('#capkFormMsg')).toContainText('check sum does not match');
    const item = page.locator('#capkList li');
    await expect(item).toHaveCount(1);
    await expect(item).toContainText('A000000999 / 92 — RSA 1152 bits, exponent 03 · E2E test CA');
    await expect(item).toContainText('Check sum: MISMATCH');
    await expect(item).toContainText('Expires 2020-01-31 (Expired)');
    await expect(page.locator('#capkCount')).toHaveText('1');
    expect(await writes(page)).toEqual(['setItem ' + KEY]);
    // a duplicate is refused
    await page.fill('#capkRid', chain.capk.rid);
    await page.fill('#capkIndex', chain.capk.index);
    await page.fill('#capkModulus', chain.capk.modulus);
    await page.click('#capkSave');
    await expect(page.locator('#capkFormMsg')).toContainText('already stored');

    // edit: fix the check sum and the expiry
    await item.getByRole('button', { name: 'Edit key A000000999 / 92' }).click();
    await expect(page.locator('#capkModulus')).toHaveValue(chain.capk.modulus);
    const cs = crypto.createHash('sha1').update(Buffer.from(chain.capk.rid + chain.capk.index + chain.capk.modulus + '03', 'hex')).digest('hex').toUpperCase();
    await page.fill('#capkChecksum', cs);
    await page.fill('#capkExpiry', '31.12.2040');
    await page.click('#capkSave');
    await expect(page.locator('#capkFormMsg')).toContainText('Updated A000000999 / 92');
    await expect(item).toContainText('Check sum: valid');
    await expect(item).toContainText('Expires 2040-12-31');
    await page.keyboard.press('Escape');
    await expect(page.locator('#capkDialog')).toBeHidden();
    await expect(page.locator('#apduCapkBtn')).toBeFocused();
    await expect(page.locator('#apduCapkBtn')).toHaveText('CA keys (1)');
    await expect(page.locator('#tlvCapkBtn')).toHaveText('CA keys (1)');

    // the trace was decoded again with the key
    await expect(out).toContainText('Recovered with CA key A000000999 / 92 (1152 bits)');
    await expect(out).toContainText('verified: recovered with CA key A000000999 / 92 (1152 bits); hash valid');
    await expect(out).toContainText('CDA: hash valid; transaction data hash valid');
    await expect(out).not.toContainText('not stored');

    // persistence: after a reload the key is still there and only our key is in storage
    await page.reload();
    await expect(page.locator('#apduCapkBtn')).toHaveText('CA keys (1)');
    expect(JSON.parse(await stored(page)).keys[0]).toMatchObject({ rid: 'A000000999', index: '92', checksum: cs, expiry: '2040-12-31', label: 'E2E test CA' });
    expect(await page.evaluate(() => Object.keys(localStorage))).toEqual([KEY]);
    await decodeTrace(page, chain.trace);
    await expect(page.locator('#apduOut')).toContainText('Recovered with CA key A000000999 / 92 (1152 bits)');

    // the TLV tab opens the same dialog; delete the key there and the APDU result is decoded again
    await openTab(page, 'tlv');
    await openDialog(page, '#tlvCapkBtn');
    await page.locator('#capkList li').getByRole('button', { name: 'Delete key A000000999 / 92' }).click();
    await expect(page.locator('#capkNote')).toContainText('Deleted A000000999 / 92');
    await expect(page.locator('#capkList li')).toHaveCount(0);
    expect(await stored(page)).toBeNull();
    await page.click('#capkClose');
    await expect(page.locator('#tlvCapkBtn')).toBeFocused();
    await openTab(page, 'apdu');
    await expect(page.locator('#apduOut')).toContainText('not stored — add it under CA keys');
  });

  test('import preview (EFTlab-style table), duplicates, export, clear all; TLV tab recovers with the key', async ({ page }) => {
    await page.goto('/');
    const mod = (n) => { const b = crypto.randomBytes(n); b[0] |= 0x80; b[n - 1] |= 1; return b.toString('hex').toUpperCase(); };
    const sha = (rid, idx, m, e) => crypto.createHash('sha1').update(Buffer.from(rid + idx + m + e, 'hex')).digest('hex').toUpperCase();
    const head = 'Issuer\tExponent\tRID Index\tRID List\tModulus\tKey length\tSHA1\tKey Type\tExpires';
    const m2 = mod(128);
    const table = [head,
      ['Made-up Scheme', '03', '92', 'A000000999', chain.capk.modulus, '1152', sha('A000000999', '92', chain.capk.modulus, '03'), 'Test', '31.12.2040'].join('\t'),
      ['Made-up Scheme', '03', '93', 'A000000999', m2, '1024', '11'.repeat(20), 'Live', 'N/A'].join('\t'),
      'Made-up Scheme\t03\t94',
      head].join('\n');
    await openTab(page, 'tlv');
    await openDialog(page, '#tlvCapkBtn');
    await page.locator('#capkImportBox > summary').click();
    await page.fill('#capkImportText', table);
    await page.click('#capkImportCheck');
    await expect(page.locator('#capkPreviewSummary')).toHaveText('Preview (table / lines): 2 valid keys, 1 with a check sum mismatch, 1 line skipped.');
    await expect(page.locator('#capkPreviewList')).toContainText('Line 2: OK A000000999 / 92 · Made-up Scheme · test');
    await expect(page.locator('#capkPreviewList')).toContainText('Line 3: OK A000000999 / 93 (check sum mismatch)');
    await expect(page.locator('#capkPreviewList')).toContainText('Line 4: Skipped: Incomplete row');
    expect(await stored(page)).toBeNull(); // nothing stored before saving
    await page.click('#capkImportSave');
    await expect(page.locator('#capkNote')).toHaveText('Imported: 2 added, 0 replaced, 0 skipped.');
    await expect(page.locator('#capkList li')).toHaveCount(2);

    // the same keys again from a file: duplicates are offered as replace / skip
    await page.setInputFiles('#capkImportFile', { name: 'keys.txt', mimeType: 'text/plain', buffer: Buffer.from(table) });
    await expect(page.locator('#capkPreviewSummary')).toContainText('2 already stored');
    await expect(page.locator('#capkDupWrap')).toBeVisible();
    await page.selectOption('#capkDupMode', 'skip');
    await page.click('#capkImportSave');
    await expect(page.locator('#capkNote')).toHaveText('Imported: 0 added, 0 replaced, 2 skipped.');

    // export
    const [dl] = await Promise.all([page.waitForEvent('download'), page.click('#capkExport')]);
    expect(dl.suggestedFilename()).toBe('emv-ca-public-keys.json');
    const fs = require('fs');
    const j = JSON.parse(fs.readFileSync(await dl.path(), 'utf8'));
    expect(j.keys.map((k) => k.index)).toEqual(['92', '93']);
    await page.click('#capkClose');

    // TLV tab: the records in one TLV string
    await page.fill('#tlvInput', C.hex(C.cat(C.tlv('4F', C.AID), chain.records.rec1, chain.records.rec2, chain.records.rec3)));
    await page.click('#tlvDecodeBtn');
    await expect(page.locator('#tlvTree')).toContainText('Recovered with CA key A000000999 / 92 (1152 bits)');
    await expect(page.locator('#tlvTree')).toContainText('static data not available');

    // clear all asks first
    await openDialog(page, '#tlvCapkBtn');
    await page.click('#capkClearAll');
    await expect(page.locator('#capkClearConfirm')).toHaveText('Yes, delete all 2 stored keys');
    await page.click('#capkClearConfirm');
    await expect(page.locator('#capkList li')).toHaveCount(0);
    expect(await stored(page)).toBeNull();
    await page.click('#capkClose');
    await expect(page.locator('#tlvTree')).toContainText('not stored — add it under CA keys');
  });

  test('built-in example offers its made-up CA key', async ({ page }) => {
    await page.goto('/');
    await openTab(page, 'apdu');
    const idx = await page.locator('#apduExample option').evaluateAll((os) => os.findIndex((o) => /offline data authentication/.test(o.textContent)));
    await page.selectOption('#apduExample', { index: idx });
    await expect(page.locator('#apduOut')).toContainText('not stored — add it under CA keys');
    await expect(page.locator('#apduCapkOffer')).toBeVisible();
    await page.click('#apduCapkAdd');
    await expect(page.locator('#apduCapkOffer')).toBeHidden();
    await expect(page.locator('#apduCapkBtn')).toHaveText('CA keys (1)');
    await expect(page.locator('#apduOut')).toContainText('verified: recovered with CA key A000000999 / 92 (1152 bits); hash valid');
    await expect(page.locator('#apduOut')).toContainText('DDA: hash valid');
  });

  test('History (when on) does not record the CA keys dialog: keys, imports and files stay out of dfc.history.v1', async ({ page }) => {
    await page.goto('/');
    await page.click('#histOpen');
    await page.locator('#histEnable').check();
    await page.keyboard.press('Escape');
    await openTab(page, 'apdu');
    await openDialog(page);
    await page.locator('#capkAddBox > summary').click();
    await page.fill('#capkRid', chain.capk.rid);
    await page.fill('#capkIndex', chain.capk.index);
    await page.fill('#capkModulus', chain.capk.modulus);
    await page.click('#capkSave');
    await page.locator('#capkImportBox > summary').click();
    await page.setInputFiles('#capkImportFile', { name: 'keys.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify([Object.assign({}, chain.capk, { index: '93' })])) });
    await page.click('#capkImportSave');
    await expect(page.locator('#capkList li')).toHaveCount(2);
    await page.click('#capkExport');
    await page.click('#capkClose');
    const hist = await page.evaluate(() => localStorage.getItem('dfc.history.v1'));
    expect(JSON.parse(hist).entries).toEqual([]);
    expect(hist).not.toContain(chain.capk.modulus.slice(0, 40));
  });
});
