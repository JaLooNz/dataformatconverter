'use strict';
// Outline panel (lib/outline.js, lib/outline-model.js): APDU trace phases, TLV, JSON / XML tree,
// archive folders, the field tree's context menu and the phone drawer. All card data is made up.
const path = require('node:path');
const { AxeBuilder } = require('@axe-core/playwright');
const { devices } = require('@playwright/test');
const { test, expect } = require('./fixtures');

const Archive = require(path.join(__dirname, '..', '..', 'public', 'lib', 'archive.js'));

const AFL = '08010101' + '10010201';
const REC = '70059F08020002 9000';
const TRACE = [
  '> 00A404000E325041592E5359532E444446303100',
  '< 6F23840E325041592E5359532E4444463031A511BF0C0E610C4F07A00000000310108701019000',
  '> 00A4040007A000000003101000', '< 6F108407A0000000031010A5055003414243 9000',
  '> 80A8000002830000', '< 770E820218009408' + AFL + ' 9000',
  '> 00B2010C00', '< ' + REC,
  '> 00B2011400', '< ' + REC,
  '> 00B2021400', '< 6A83',
  '> 80CA9F1700', '< 9F170103 9000',
].join('\n');

const oItem = (page, panel, label) => page.locator('#' + panel + ' [role=treeitem]').filter({ has: page.locator(':scope > .ol-row > .ol-label', { hasText: label }) }).first();

async function decodeTrace(page) {
  await page.goto('/#apdu');
  await page.selectOption('#apduMode', 'trace');
  await page.fill('#apduInput', TRACE);
  await page.click('#apduDecodeBtn');
  await expect(page.locator('#apduOut [role=treeitem]').first()).toBeVisible();
}

test.describe('Outline', () => {
  test('APDU trace: phases, exchanges by SFI, badges; choosing jumps to the field', async ({ page }) => {
    await decodeTrace(page);
    const tree = page.locator('#apduOutline [role=tree]');
    await expect(tree).toBeVisible();
    await expect(tree).toHaveAccessibleName('Decoded data outline');
    const top = page.locator('#apduOutline [role=tree] > [role=treeitem] > .ol-row > .ol-label');
    await expect(top).toHaveText(['PPSE: select the payment environment', 'Application selection (SELECT AID)',
      'Get processing options (AIP / AFL)', 'Read records', 'Get data']);
    const failed = oItem(page, 'apduOutline', '#6 READ RECORD SFI 2 rec 2');
    await expect(failed).toBeVisible();
    await expect(failed.locator(':scope > .ol-row .ol-badge')).toHaveText('6A83');
    await expect(failed.locator(':scope > .ol-row .ol-detail')).toHaveText('→ 6A83');
    await expect(oItem(page, 'apduOutline', /^SFI 2$/)).toHaveAttribute('aria-level', '2');

    // click: the command is selected (and focused) in the main tree, its bytes in the hex pane
    await failed.locator(':scope > .ol-row').click();
    const cmd6 = page.locator('#apduOut [role=treeitem][data-field-id="exchange-6"]');
    await expect(cmd6).toHaveAttribute('aria-selected', 'true');
    await expect(cmd6).toBeFocused();
    await expect(page.locator('#apduHexCap')).toContainText('Command 6');
    await expect(failed).toHaveAttribute('aria-selected', 'true');

    // keyboard: expand #6, go to its Response child and choose it with Enter
    await failed.focus();
    await page.keyboard.press('ArrowRight');
    await expect(failed).toHaveAttribute('aria-expanded', 'true');
    await page.keyboard.press('ArrowRight');
    await page.keyboard.press('ArrowDown');
    const resp = failed.locator('[role=treeitem]').filter({ has: page.locator(':scope > .ol-row > .ol-label', { hasText: /^Response$/ }) });
    await expect(resp).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.locator('#apduOut [role=treeitem][data-field-id="exchange-6-response"]')).toBeFocused();

    // key data elements: the AFL record (deep in the GPO response) and its link to READ RECORD #4
    const gpo = oItem(page, 'apduOutline', '#3 GET PROCESSING OPTIONS');
    await gpo.locator(':scope > .ol-row > .ol-tog').click();
    await expect(gpo).toHaveAttribute('aria-expanded', 'true');
    await page.fill('#apduOutline-filter', 'SFI 1 record 1');
    const rec = oItem(page, 'apduOutline', /^SFI 1 record 1$/);
    await expect(rec).toBeVisible();
    await expect(page.locator('#apduOutline-note')).toHaveText('1 match');
    await rec.locator(':scope > .ol-row').click();
    const recField = page.locator('#apduOut [role=treeitem][data-field-id="afl-1-e1-r1"]');
    await expect(recField).toBeFocused();
    await page.fill('#apduOutline-filter', '');
    await expect(page.locator('#apduOutline-note')).toBeHidden();

    // type-ahead in the outline
    await top.first().click();
    await page.locator('#apduOutline [role=tree] > [role=treeitem]').first().focus();
    await page.keyboard.press('g');
    await expect(page.locator('#apduOutline [role=tree] > [role=treeitem]').nth(2)).toBeFocused();
  });

  test('context menu on the field tree via the keyboard: show in outline, copy path, collapse siblings', async ({ page, context }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await decodeTrace(page);
    const resp6 = page.locator('#apduOut [role=treeitem][data-field-id="exchange-6-response"]');
    await resp6.locator(':scope > .ft-row').click();
    await expect(resp6).toBeFocused();
    await page.keyboard.press('Shift+F10');
    const menu = page.locator('[role=menu]');
    await expect(menu).toBeVisible();
    await expect(menu.locator('[role=menuitem]')).toHaveText(['Show in outline', 'Copy value', 'Copy path', 'Collapse siblings']);
    await expect(menu.locator('[role=menuitem]').first()).toBeFocused();
    const scan = await new AxeBuilder({ page }).include('[role=menu]').analyze();
    expect(scan.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical')).toEqual([]);
    await page.keyboard.press('Enter');
    await expect(menu).toHaveCount(0);
    const node = oItem(page, 'apduOutline', /^Response$/);
    await expect(node).toBeFocused();
    await expect(node).toHaveAttribute('aria-selected', 'true');
    // Escape closes and returns focus to the field
    await resp6.focus();
    await page.keyboard.press('ContextMenu');
    await expect(menu).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(menu).toHaveCount(0);
    await expect(resp6).toBeFocused();
    // Copy path
    await page.keyboard.press('Shift+F10');
    await page.keyboard.press('ArrowDown');
    await page.keyboard.press('ArrowDown');
    await expect(menu.locator('[role=menuitem]').nth(2)).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.locator('#status')).toHaveText('Copied the path');
    // Collapse siblings: every other top-level field of the trace is collapsed
    const cmd1 = page.locator('#apduOut [role=treeitem][data-field-id="exchange-1"]');
    await expect(cmd1).toHaveAttribute('aria-expanded', 'true');
    await resp6.focus();
    await page.keyboard.press('Shift+F10');
    await page.keyboard.press('End');
    await page.keyboard.press('Enter');
    await expect(cmd1).toHaveAttribute('aria-expanded', 'false');
    await expect(resp6).toHaveAttribute('aria-expanded', 'true');
    await expect(resp6).toBeFocused();
    // right click opens it too
    await cmd1.locator(':scope > .ft-row').click({ button: 'right' });
    await expect(menu).toBeVisible();
    await page.mouse.click(5, 5);
    await expect(menu).toHaveCount(0);
  });

  test('TLV tab: outline of tags and names', async ({ page }) => {
    await page.goto('/#tlv');
    await page.fill('#tlvInput', '6F1A840E315041592E5359532E4444463031A5088801025F2D02656E');
    await page.click('#tlvDecodeBtn');
    const item = oItem(page, 'tlvOutline', /^5F2D /);
    await expect(item).toBeVisible();
    await item.locator(':scope > .ol-row').click();
    await expect(page.locator('#tlvTree [role=treeitem][aria-selected="true"] > .ft-row')).toContainText('Language Preference');
  });

  test('JSON tree: types and counts; choosing selects the range in the text', async ({ page }) => {
    await page.goto('/#json');
    await expect(page.locator('#tabbtn-json')).toHaveText('JSON / XML');
    const lines = ['{', '  "name": "card",'];
    for (let i = 0; i < 80; i++) lines.push('  "k' + i + '": ' + i + ',');
    lines.push('  "list": [1, 2, {"deep": 12345678901234567890}]', '}');
    const src = lines.join('\n');
    await page.fill('#jsonText', src);
    await expect(page.locator('#jsonKind')).toHaveText('Detected: JSON');
    const root = oItem(page, 'jsonOutline', '(root)');
    await expect(root.locator(':scope > .ol-row .ol-detail')).toHaveText('object · 82 keys');
    const list = oItem(page, 'jsonOutline', /^list$/);
    await expect(list.locator(':scope > .ol-row .ol-detail')).toHaveText('array · 3 items');
    await expect(list).toHaveAttribute('aria-expanded', 'true');
    const deep = oItem(page, 'jsonOutline', /^\[2\]$/);
    await deep.locator(':scope > .ol-row > .ol-tog').click();
    const big = oItem(page, 'jsonOutline', /^deep$/);
    await expect(big.locator(':scope > .ol-row .ol-badge')).toHaveText('rounded by JavaScript');
    await big.locator(':scope > .ol-row').click();
    const sel = await page.locator('#jsonText').evaluate((t) => ({ text: t.value.slice(t.selectionStart, t.selectionEnd), top: t.scrollTop, focused: document.activeElement === t }));
    expect(sel.text).toBe('"deep": 12345678901234567890');
    expect(sel.focused).toBe(true);
    expect(sel.top).toBeGreaterThan(100); // scrolled down to the end of the text
    // invalid JSON: a message instead of the tree
    await page.fill('#jsonText', '{"a": 1,}');
    await expect(page.locator('#jsonOutline .ol-msg')).toContainText('Not valid JSON');
  });

  test('XML: detect, format with line:col errors, and the tree', async ({ page }) => {
    await page.goto('/#json');
    await page.fill('#jsonText', '<?xml version="1.0"?><cards><!-- test --><card id="1" type="visa"><pan>4761</pan></card><card id="2"><![CDATA[x<y]]></card></cards>');
    await expect(page.locator('#jsonKind')).toHaveText('Detected: XML');
    await page.click('#jsonFormat');
    await expect(page.locator('#jsonError')).toBeEmpty();
    await expect(page.locator('#jsonText')).toHaveValue([
      '<?xml version="1.0"?>', '<cards>', '  <!-- test -->', '  <card id="1" type="visa">', '    <pan>4761</pan>', '  </card>',
      '  <card id="2"><![CDATA[x<y]]></card>', '</cards>', ''].join('\n'));
    await page.click('#jsonMinify');
    await expect(page.locator('#jsonText')).toHaveValue('<?xml version="1.0"?><cards><!-- test --><card id="1" type="visa"><pan>4761</pan></card><card id="2"><![CDATA[x<y]]></card></cards>');
    await page.click('#jsonFormat');
    const cards = oItem(page, 'jsonOutline', '<cards>');
    await expect(cards.locator(':scope > .ol-row .ol-detail')).toHaveText('2 elements');
    const pan = oItem(page, 'jsonOutline', '<pan>');
    await expect(pan.locator(':scope > .ol-row .ol-detail')).toHaveText('4761');
    await pan.locator(':scope > .ol-row').click();
    const sel = await page.locator('#jsonText').evaluate((t) => t.value.slice(t.selectionStart, t.selectionEnd));
    expect(sel).toBe('<pan>4761</pan>');
    await expect(oItem(page, 'jsonOutline', '@type')).toBeVisible();
    await expect(page.locator('#jsonOutline .ol-detail', { hasText: 'x<y' })).toBeVisible(); // text-only element: its CDATA

    await page.fill('#jsonText', '<a>\n  <b>\n</a>');
    await page.click('#jsonValidate');
    await expect(page.locator('#jsonError')).toHaveText('Invalid XML: Closing tag </a> does not match <b> (line 2) at line 3, column 1');
    await expect(page.locator('#jsonText')).toHaveAttribute('aria-invalid', 'true');
    // entities are not expanded beyond the predefined ones
    await page.fill('#jsonText', '<!DOCTYPE a [<!ENTITY x "boom">]><a>&x;</a>');
    await page.click('#jsonValidate');
    await expect(page.locator('#jsonError')).toBeEmpty();
    await expect(page.locator('#jsonWarn')).toContainText('not processed');
  });

  test('JSON and XML trees open the same way: the root and its first level expanded', async ({ page }) => {
    await page.goto('/#json');
    const state = () => page.$$eval('#jsonOutline [role=treeitem][aria-expanded]', (els) => els.map((e) => e.getAttribute('aria-level') + ' ' + e.querySelector(':scope > .ol-row > .ol-label').textContent + ' ' + e.getAttribute('aria-expanded')));
    await page.fill('#jsonText', '{"terminal": {"id": "T1", "amounts": [1, 2], "x": {"y": 1}}, "list": [1]}');
    await page.click('#jsonFormat');
    await expect.poll(state).toEqual(['1 (root) true', '2 terminal true', '3 amounts false', '3 x false', '2 list true']);
    await page.fill('#jsonText', '<cards><card id="1"><pan>4761</pan><exp><m>1</m></exp></card><list><i>1</i></list></cards>');
    await page.click('#jsonFormat');
    await expect.poll(state).toEqual(['1 <cards> true', '2 <card> true', '3 <exp> false', '2 <list> true']);
  });

  test('an .xml file dropped on the page opens in the JSON / XML tab', async ({ page }) => {
    await page.goto('/');
    await page.evaluate(() => {
      const dt = new DataTransfer();
      dt.items.add(new File(['<root><x>1</x></root>'], 'data.xml', { type: 'text/xml' }));
      document.body.dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
    });
    await expect(page.locator('#tab-json')).toBeVisible();
    await expect(page.locator('#jsonText')).toHaveValue('<root><x>1</x></root>');
    await expect(oItem(page, 'jsonOutline', '<x>')).toBeVisible();
  });

  test('archive: folder tree; choosing a file jumps to its row; nested archives expand', async ({ page }) => {
    const inner = await Archive.create('zip', [{ name: 'inner/deep.txt', data: 'deep' }]);
    const zip = Buffer.from(await Archive.create('zip', [
      { name: 'readme.txt', data: 'hello' },
      { name: 'docs/', dir: true },
      { name: 'docs/a/notes.txt', data: 'notes' },
      { name: 'nested.zip', data: inner },
    ]));
    await page.goto('/#archive');
    await page.setInputFiles('#arFile', { name: 'outline.zip', mimeType: 'application/zip', buffer: zip });
    await expect(page.locator('#arOutline [role=tree] > [role=treeitem] > .ol-row > .ol-label')).toHaveText(['docs/', 'nested.zip', 'readme.txt']);
    const docs = oItem(page, 'arOutline', 'docs/');
    await docs.locator(':scope > .ol-row > .ol-tog').click();
    await oItem(page, 'arOutline', 'a/').locator(':scope > .ol-row > .ol-tog').click();
    await oItem(page, 'arOutline', 'notes.txt').locator(':scope > .ol-row').click();
    const row = page.locator('#arRows tr[aria-current="true"]');
    await expect(row).toHaveCount(1);
    await expect(row.locator('th')).toContainText('docs/a/notes.txt');
    await expect(row.locator('th')).toBeFocused();

    // Browse the nested archive: it shows inside its entry in the outline
    await page.getByRole('button', { name: 'Browse the archive nested.zip' }).click();
    await expect(page.locator('#arInfoTitle')).toHaveText('nested.zip');
    const nested = oItem(page, 'arOutline', 'nested.zip');
    await expect(nested).toHaveAttribute('aria-expanded', 'true');
    await expect(nested.locator(':scope > .ol-row .ol-badge')).toHaveText('opened');
    // a file of the outer archive: back up to it
    await oItem(page, 'arOutline', 'readme.txt').locator(':scope > .ol-row').click();
    await expect(page.locator('#arInfoTitle')).toHaveText('outline.zip');
    await expect(page.locator('#arRows tr[aria-current="true"] th')).toContainText('readme.txt');
  });
});

test.describe('Outline on a phone', () => {
  const { defaultBrowserType, ...phone } = devices['Pixel 7']; // eslint-disable-line no-unused-vars
  test.use(phone);
  test('the outline is a drawer above the output', async ({ page }) => {
    await page.goto('/#json');
    await page.fill('#jsonText', '{"a": {"b": [1, 2]}, "c": "x"}');
    const toggle = page.locator('#jsonOutline-toggle');
    await expect(toggle).toBeVisible();
    await expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await expect(page.locator('#jsonOutline [role=tree]')).toBeHidden();
    const tBox = await toggle.boundingBox();
    const aBox = await page.locator('#jsonText').boundingBox();
    expect(tBox.y).toBeLessThan(aBox.y);
    await toggle.tap();
    await expect(toggle).toHaveAttribute('aria-expanded', 'true');
    await expect(page.locator('#jsonOutline [role=tree]')).toBeVisible();
    await expect(oItem(page, 'jsonOutline', '(root)')).toBeFocused();
    await oItem(page, 'jsonOutline', /^c$/).locator(':scope > .ol-row').tap();
    const sel = await page.locator('#jsonText').evaluate((t) => t.value.slice(t.selectionStart, t.selectionEnd));
    expect(sel).toBe('"c": "x"');
    // Escape in the drawer closes it and returns to the button
    await oItem(page, 'jsonOutline', '(root)').focus();
    await page.keyboard.press('Escape');
    await expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await expect(toggle).toBeFocused();

    // APDU: the drawer, and choosing an exchange
    await page.goto('/#apdu');
    await page.selectOption('#apduMode', 'trace');
    await page.fill('#apduInput', TRACE);
    await page.click('#apduDecodeBtn');
    const at = page.locator('#apduOutline-toggle');
    await expect(at).toBeVisible();
    await at.tap();
    await oItem(page, 'apduOutline', '#7 GET DATA 9F17').locator(':scope > .ol-row').tap();
    await expect(page.locator('#apduOut [role=treeitem][data-field-id="exchange-7"]')).toHaveAttribute('aria-selected', 'true');
    const scan = await new AxeBuilder({ page }).include('#tab-apdu').withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
    expect(scan.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical').map((v) => v.id)).toEqual([]);
  });
});
