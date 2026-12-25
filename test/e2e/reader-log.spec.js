'use strict';
// Reader / driver logs in the APDU and TLV tabs (public/lib/trace-log.js). Made-up logs only.
const { AxeBuilder } = require('@axe-core/playwright');
const { test, expect } = require('./fixtures');

async function axeClean(page, selector) {
  const res = await new AxeBuilder({ page }).include(selector).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
  expect(res.violations.map((v) => v.id + ': ' + v.nodes.map((n) => n.target.join(' ')).join(', '))).toEqual([]);
}

const LOG = [
  '        Host >> [ 4026B20C ]',
  '        Detect Card Start!!!',
  '                RF >> [ 26 ]',
  '                RF << [ 4400 ]',
  '        bFsdi >> [ 08 ]',
  '        pAts << [ 067577810280 ]',
  '        status << [ 0000 ]',
  'phpalI14443p4_Exchange',
  '        pTxBuffer >> [ 00A404000E325041592E5359532E444446303100 ]',
  'IsoHandling (Timeout) [43]',
  'phpalI14443p4_Exchange (480 ms)',
  '        status << [ 0102 ]',
  'phpalI14443p4_Exchange',
  '        pTxBuffer >> [ 00A4040007A000000004101000 ]',
  '                RF >> [ 0200A4040007A000000004101000 ]',
  'phpalI14443p4_Exchange (11 ms)',
  '        ppRxBuffer << [ 6F1F8407A0000000041010A514500A4D6173746572436172648701015F2D02656E9000 ]',
  '        status << [ 0000 ]',
  'DATA FINAL OUTCOME = [ 9F02060000000010009F360200019F270180 ]',
  '40 26 [FB] (480 ms)',
].join('\n');

test.describe('reader logs', () => {
  test('APDU tab: summary, channel checkboxes, timeout without response', async ({ page }) => {
    await page.goto('/#apdu');
    await page.fill('#apduInput', LOG);
    await page.click('#apduDecodeBtn');
    const sum = page.locator('#apduLogSummary');
    await expect(sum).toBeVisible();
    await expect(sum).toContainText('Reader log: decoded 3 card APDUs from pTxBuffer, ppRxBuffer');
    await expect(sum).toContainText('RF ×3');
    await expect(sum).toContainText('driver parameters ×4');
    const roots = page.locator('#apduOut [role=treeitem][aria-level="1"]');
    await expect(roots).toHaveCount(4);
    await expect(roots.nth(1)).toContainText('no response');
    await expect(roots.nth(3)).toContainText('Card responded in 11 ms');
    await expect(page.locator('#apduOut .sev-error')).toHaveCount(0);
    await axeClean(page, '#tab-apdu');

    // Including the ATS channel adds a decoded ATS root; the choice is kept on re-decode.
    const ats = page.locator('#apduLogChannels input[type=checkbox][value="pAts"]');
    await expect(ats).not.toBeChecked();
    await ats.check();
    await expect(roots).toHaveCount(5);
    await expect(roots.first()).toContainText('ATS');
    await page.click('#apduDecodeBtn');
    await expect(roots).toHaveCount(5);
    await expect(ats).toBeChecked();

    // Excluding ppRxBuffer drops the response.
    await page.locator('#apduLogChannels input[value="ppRxBuffer"]').uncheck();
    await expect(sum).toContainText('decoded 2 card APDUs');

    // A plain APDU hides the log controls again.
    await page.fill('#apduInput', '00A404000E325041592E5359532E444446303100');
    await page.click('#apduDecodeBtn');
    await expect(page.locator('#apduLogChannels')).toBeHidden();
    await expect(sum).toBeHidden();
  });

  test('APDU tab: the masked example marks masked fields', async ({ page }) => {
    await page.goto('/#apdu');
    const opt = await page.$$eval('#apduExample option', (os) => os.find((o) => /masked card data/i.test(o.textContent)).value);
    await page.selectOption('#apduExample', opt);
    await expect(page.locator('#apduOut [role=treeitem][aria-level="1"]').first()).toContainText('Masked data');
    await expect(page.locator('#apduOut')).toContainText('Masked:');
    await expect(page.locator('#apduOut')).toContainText('padded for decoding');
  });

  test('TLV tab: one root per TLV value, header skipped, channels toggle', async ({ page }) => {
    await page.goto('/#tlv');
    const opt = await page.$$eval('#tlvExample option', (os) => os.find((o) => /reader log/i.test(o.textContent)).value);
    await page.selectOption('#tlvExample', opt);
    const sum = page.locator('#tlvLogSummary');
    await expect(sum).toContainText('Reader log: decoded');
    const roots = page.locator('#tlvTree [role=treeitem][aria-level="1"]');
    await expect(roots.filter({ hasText: 'DATA FINAL OUTCOME' })).toHaveCount(1);
    await expect(roots.filter({ hasText: 'DATA Message' })).toContainText('Skipped a 2-byte header');
    await expect(roots.filter({ hasText: 'ppRxBuffer' })).toContainText('status word 9000 removed');
    await axeClean(page, '#tab-tlv');
    const before = await roots.count();
    await page.locator('#tlvLogChannels input[value="+TLV"]').check();
    await expect(roots).toHaveCount(before + 2);
  });
});
