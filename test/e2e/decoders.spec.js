'use strict';
const { test, expect, openTab, makePng } = require('./fixtures');

// Examples whose purpose is to demonstrate error reporting may show error rows.
const EXPECTS_ERRORS = /error|invalid|malformed|bad|broken|truncated/i;

test.describe('APDU / Card tab', () => {
  test('every example decodes into a tree without errors', async ({ page }) => {
    await page.goto('/#apdu');
    const examples = await page.$$eval('#apduExample option', (os) => os.filter((o) => o.value !== '').map((o) => ({ value: o.value, label: o.textContent })));
    expect(examples.length).toBeGreaterThan(5);
    for (const ex of examples) {
      await test.step(ex.label, async () => {
        await page.selectOption('#apduExample', ex.value);
        const items = page.locator('#apduOut [role=tree] [role=treeitem]');
        await expect(items.first(), ex.label + ': tree').toBeVisible();
        if (!EXPECTS_ERRORS.test(ex.label)) {
          await expect(page.locator('#apduOut .error-text'), ex.label + ': decode error').toHaveCount(0);
          await expect(page.locator('#apduOut .sev-error'), ex.label + ': error rows').toHaveCount(0);
        }
        // the example stays selected, so the screen shows which one is loaded
        await expect(page.locator('#apduExample')).toHaveValue(ex.value);
      });
    }
  });

  test('Example pickers keep the loaded example until the input changes; Reload loads it again', async ({ page }) => {
    await page.goto('/#apdu');
    const reload = page.locator('#apduExampleReload');
    await expect(reload).toBeHidden();
    await page.selectOption('#apduExample', '1');
    await expect(page.locator('#apduExample')).toHaveValue('1');
    const text = await page.inputValue('#apduInput');
    expect(text).not.toBe('');
    await expect(reload).toBeVisible();
    // Reload (choosing the same option again fires no change event) restores the input and mode
    await page.selectOption('#apduMode', 'auto');
    await reload.click();
    await expect(page.locator('#apduInput')).toHaveValue(text);
    await expect(page.locator('#apduExample')).toHaveValue('1');
    // typing in the input: back to "Choose..."
    await page.locator('#apduInput').press('End');
    await page.keyboard.type(' 90 00');
    await expect(page.locator('#apduExample')).toHaveValue('');
    await expect(reload).toBeHidden();
    // choosing the same example again loads it again
    await page.selectOption('#apduExample', '1');
    await expect(page.locator('#apduInput')).toHaveValue(text);
    // other data loaded into the input (Use Convert input) also resets the picker
    await page.click('#apduFromInput');
    await expect(page.locator('#apduExample')).toHaveValue('');

    // TLV tab: the same behaviour
    await page.goto('/#tlv');
    await page.selectOption('#tlvExample', '0');
    await expect(page.locator('#tlvExample')).toHaveValue('0');
    await expect(page.locator('#tlvExampleReload')).toBeVisible();
    const tlv = await page.inputValue('#tlvInput');
    await page.fill('#tlvInput', '9F0206000000001000');
    await expect(page.locator('#tlvExample')).toHaveValue('');
    await page.selectOption('#tlvExample', '0');
    await expect(page.locator('#tlvInput')).toHaveValue(tlv);
    await page.locator('#tlvExampleReload').click();
    await expect(page.locator('#tlvExample')).toHaveValue('0');
  });

  test('clicking a tree node highlights its bytes in the hex pane', async ({ page }) => {
    await page.goto('/#apdu');
    await page.fill('#apduInput', '00A404000E325041592E5359532E444446303100');
    await page.selectOption('#apduMode', 'auto');
    await page.click('#apduDecodeBtn');
    const items = page.locator('#apduOut [role=treeitem]');
    await expect(items.first()).toBeVisible();
    await expect(page.locator('#apduHexPane')).toBeVisible();
    await expect(page.locator('#apduHex .hv-b').first()).toBeVisible();
    // Pick a visible child node (a field with a byte position, e.g. INS)
    const child = page.locator('#apduOut [role=treeitem][aria-level="2"]').first();
    await child.locator('> .ft-row').click();
    await expect(child).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#apduHex .hv-b.hl-primary').first()).toBeVisible();
    await expect(page.locator('#apduHexStatus')).toContainText('Selected:');

    // "show bytes" toggles the hex pane
    await page.uncheck('#apduShowBytes');
    await expect(page.locator('#apduHexPane')).toBeHidden();
  });

  test('a missing data element tag shows an error message, not an exception', async ({ page }) => {
    await page.goto('/#apdu');
    await page.selectOption('#apduMode', 'element');
    await page.fill('#apduTag', '');
    await page.fill('#apduInput', '0102');
    await page.click('#apduDecodeBtn');
    await expect(page.locator('#apduOut .error-text')).toContainText('tag');
  });
});

test.describe('TLV tab', () => {
  const SAMPLE = '6F1A840E315041592E5359532E4444463031A5088801025F2D02656E';

  test('decode, tree to JSON, encode round trip', async ({ page }) => {
    await page.goto('/#tlv');
    await page.fill('#tlvInput', SAMPLE);
    await page.click('#tlvDecodeBtn');
    const items = page.locator('#tlvTree [role=treeitem]');
    await expect(items.first()).toBeVisible();
    await expect(page.locator('#tlvTree')).toContainText('6F');
    await expect(page.locator('#tlvTree')).toContainText('1PAY.SYS.DDF01');

    // a node click highlights bytes
    await items.nth(1).locator('> .ft-row').click();
    await expect(page.locator('#tlvHex .hv-b.hl-primary').first()).toBeVisible();

    await page.click('#tlvToJson');
    const json = JSON.parse(await page.locator('#tlvJson').inputValue());
    expect(json[0].tag).toBe('6F');
    await page.click('#tlvEncodeBtn');
    await expect(page.locator('#tlvEncoded')).toHaveValue(SAMPLE);
    // the encoded bytes become the working buffer
    expect(await page.evaluate(() => window.AppBuffer.get().length)).toBe(SAMPLE.length / 2);
  });

  test('encode from hand-written JSON (value / text / children)', async ({ page }) => {
    await page.goto('/#tlv');
    await page.fill('#tlvJson', JSON.stringify([{ tag: '6F', children: [{ tag: '84', value: 'A0000000031010' }, { tag: '50', text: 'VISA' }] }]));
    await page.click('#tlvEncodeBtn');
    await expect(page.locator('#tlvEncoded')).toHaveValue('6F0F8407A0000000031010500456495341');
  });

  test('kernel choice changes kernel-dependent tags (AIP in Kernel 8)', async ({ page }) => {
    await page.goto('/#tlv');
    await page.fill('#tlvInput', '82020109');
    await page.click('#tlvDecodeBtn');
    await expect(page.locator('#tlvTree')).toContainText('CDA supported');
    await page.selectOption('#tlvKernel', '8');
    await expect(page.locator('#tlvTree')).toContainText('Local authentication supported');
    await page.selectOption('#tlvKernel', 'generic');
    await expect(page.locator('#tlvTree')).toContainText('CDA supported');
    await expect(page.locator('#tlvTree')).not.toContainText('In Kernel 8');
  });

  test('kernel selects list Auto, Generic EMV and the loaded kernel modules; APDU tab passes the kernel', async ({ page }) => {
    await page.goto('/#apdu');
    const values = await page.locator('#apduKernel option').evaluateAll((os) => os.map((o) => o.value));
    expect(values.slice(0, 2)).toEqual(['auto', 'generic']);
    expect(values).toContain('8');
    expect(await page.locator('#tlvKernel option').evaluateAll((os) => os.map((o) => o.value))).toEqual(values);
    await page.selectOption('#apduMode', 'element');
    await page.fill('#apduTag', '82');
    await page.fill('#apduInput', '0109');
    await page.click('#apduDecodeBtn');
    await expect(page.locator('#apduOut')).toContainText('In Kernel 8');
    await page.selectOption('#apduKernel', '8');
    await expect(page.locator('#apduOut')).toContainText('Local authentication supported');
    await page.selectOption('#apduKernel', 'generic');
    await expect(page.locator('#apduOut')).toContainText('CDA supported');
    await expect(page.locator('#apduOut')).not.toContainText('In Kernel 8');
  });

  test('raw (unnamed) mode and Base64 input', async ({ page }) => {
    await page.goto('/#tlv');
    await page.uncheck('#tlvNamed');
    await page.selectOption('#tlvInFormat', 'base64');
    await page.fill('#tlvInput', Buffer.from(SAMPLE, 'hex').toString('base64'));
    await page.click('#tlvDecodeBtn');
    await expect(page.locator('#tlvTree [role=treeitem]').first()).toContainText('6F');
    await expect(page.locator('#tlvTree .error-text')).toHaveCount(0);
  });
});

test.describe('JSON tab', () => {
  test('format, minify, validate and an invalid-JSON error', async ({ page }) => {
    await page.goto('/#json');
    await page.fill('#jsonText', '{"b":[1,2,{"c":null}],"a":"x"}');
    await page.click('#jsonFormat');
    await expect(page.locator('#jsonText')).toHaveValue('{\n  "b": [\n    1,\n    2,\n    {\n      "c": null\n    }\n  ],\n  "a": "x"\n}');
    await page.selectOption('#jsonIndent', '4');
    await page.click('#jsonFormat');
    expect(await page.locator('#jsonText').inputValue()).toContain('\n    "b": [');
    await page.click('#jsonMinify');
    await expect(page.locator('#jsonText')).toHaveValue('{"b":[1,2,{"c":null}],"a":"x"}');
    await page.click('#jsonValidate');
    await expect(page.locator('#jsonError')).toBeEmpty();

    await page.fill('#jsonText', '{"a": 1,}');
    await page.click('#jsonFormat');
    await expect(page.locator('#jsonError')).toContainText('Invalid JSON');
    await expect(page.locator('#jsonText')).toHaveAttribute('aria-invalid', 'true');
    await expect(page.locator('#jsonText')).toHaveValue('{"a": 1,}'); // input kept

    await page.fill('#jsonText', '[1]');
    await page.click('#jsonValidate');
    await expect(page.locator('#jsonError')).toBeEmpty();
    await expect(page.locator('#jsonText')).not.toHaveAttribute('aria-invalid', 'true');
  });

  test('warns about duplicate keys and numbers that lose precision', async ({ page }) => {
    await page.goto('/#json');
    await page.fill('#jsonText', '{"a":1,"a":2,"n":12345678901234567890}');
    await page.click('#jsonValidate');
    await expect(page.locator('#jsonWarn')).toBeVisible();
    await expect(page.locator('#jsonWarn')).toContainText('Duplicate keys');
  });
});

test.describe('Structure tab', () => {
  test('a PNG loaded through the file input is detected and parsed', async ({ page }) => {
    await page.goto('/#structure');
    const png = makePng(4, 3);
    await page.setInputFiles('#stFile', { name: 'tiny.png', mimeType: 'image/png', buffer: png });
    const tree = page.locator('#stTree [role=tree]');
    await expect(tree).toBeVisible({ timeout: 15000 });
    await expect(page.locator('#stView')).toBeVisible();
    await expect(page.locator('#stTree')).toContainText(/IHDR/);
    await expect(page.locator('#stTree')).toContainText(/IEND/);
    await expect(page.locator('#stDetected')).toContainText(/png/i);
    // the loaded file is the working buffer
    expect(await page.evaluate(() => window.AppBuffer.get().length)).toBe(png.length);
    await expect(page.locator('#stHex .hv-b').first()).toBeVisible();
  });
});
