'use strict';
const { test, expect, openTab, convertInput } = require('./fixtures');

// Crypto tab (public/crypto.js): shared input (typed data or a buffer range), hashes, ciphers,
// MACs, RSA, ECC, point conversion and the "Replace range in buffer" output action.

const SHA256_ABC = 'BA 78 16 BF 8F 01 CF EA 41 41 40 DE 5D AE 22 23 B0 03 61 A3 96 17 7A 9C B4 10 FF 61 F2 00 15 AD';
const P256_G_X = '6B 17 D1 F2 E1 2C 42 47 F8 BC E6 E5 63 A4 40 F2 77 03 7D 81 2D EB 33 A0 F4 A1 39 45 D8 98 C2 96';
const P256_G_Y = '4F E3 42 E2 FE 1A 7F 9B 8E E7 EB 4A 7C 0F 9E 16 2B CE 33 57 6B 31 5E CE CB B6 40 68 37 BF 51 F5';

async function openSec(page, id) {
  const det = page.locator('#cr-' + id);
  if (!(await det.evaluate((d) => d.open))) await det.locator('> summary').click();
}
async function act(page, sec, action) {
  await page.click('#cr-' + sec + '-do-' + action);
  await expect(page.locator('#cr-' + sec + '-error')).toHaveText('');
}
async function typed(page, text, fmt) {
  await page.check('#crSrcTyped');
  await page.selectOption('#crInFmt', fmt || 'hex');
  await page.fill('#crIn', text);
}
const bufferHex = (page) => page.evaluate(() => Array.from(window.AppBuffer.get(), (b) => b.toString(16).padStart(2, '0').toUpperCase()).join(' '));

test.describe('Crypto tab', () => {
  test('hash of a buffer range: offset + length, hex editor selection, whole buffer and the all-algorithms table', async ({ page }) => {
    await page.goto('/');
    await convertInput(page, '58 61 62 63 59', 'hex'); // "XabcY"
    await openTab(page, 'crypto');
    await expect(page.locator('#crWarning')).toContainText('keys stay in this page');
    await page.check('#crSrcBuf');
    await page.check('#crRangeOff');
    await page.fill('#crOff', '1');
    await page.fill('#crLen', '3');
    await expect(page.locator('#crInInfo')).toContainText('3 bytes from buffer bytes 0x1 to 0x3');
    await expect(page.locator('#crInInfo')).toContainText('61 62 63');
    await page.selectOption('#cr-hash-alg', 'sha256');
    await act(page, 'hash', 'run');
    await expect(page.locator('#cr-hash-out-digest')).toHaveValue(SHA256_ABC);

    // decimal numbers and validation
    await page.selectOption('#crNumBase', 'dec');
    await page.fill('#crLen', '9');
    await expect(page.locator('#crInErr')).toContainText('past the end of the buffer');
    await expect(page.locator('#crLen')).toHaveAttribute('aria-invalid', 'true');
    await page.click('#cr-hash-do-run');
    await expect(page.locator('#cr-hash-error')).toContainText('past the end');
    await page.fill('#crLen', 'zz');
    await expect(page.locator('#crInErr')).toContainText('decimal number');
    await page.fill('#crLen', '3');
    await expect(page.locator('#crInErr')).toHaveText('');

    // hex editor selection: bytes 1..3
    await page.check('#crRangeSel');
    await expect(page.locator('#crInErr')).toContainText('Nothing is selected');
    await openTab(page, 'hexeditor');
    await page.locator('#hexEditor .he-b[data-i="1"]').click();
    await page.keyboard.press('Shift+ArrowRight');
    await page.keyboard.press('Shift+ArrowRight');
    expect(await page.evaluate(() => window.AppBuffer.selection())).toEqual({ start: 1, end: 4 });
    await openTab(page, 'crypto');
    await expect(page.locator('#crInInfo')).toContainText('3 bytes from buffer bytes 0x1 to 0x3');
    await act(page, 'hash', 'run');
    await expect(page.locator('#cr-hash-out-digest')).toHaveValue(SHA256_ABC);

    // whole buffer, every algorithm
    await page.check('#crRangeAll');
    await expect(page.locator('#crInInfo')).toContainText('5 bytes from the whole buffer');
    await page.selectOption('#cr-hash-alg', 'all');
    await act(page, 'hash', 'run');
    const table = page.locator('#cr-hash-table table');
    await expect(table.locator('tbody tr')).toHaveCount(16);
    await expect(table.locator('tbody tr', { hasText: 'SM3' })).toBeVisible();

    // typed text input: SM3("abc") (GB/T 32905 example)
    await typed(page, 'abc', 'text');
    await page.selectOption('#cr-hash-alg', 'sm3');
    await act(page, 'hash', 'run');
    await expect(page.locator('#cr-hash-out-digest')).toHaveValue('66 C7 F0 F4 62 EE ED D9 D1 F2 D4 6B DC 10 E4 E2 41 67 C4 87 5C F2 F7 A2 29 7D A0 2B 8F 4B A8 E0');
  });

  test('AES-CBC encrypt / decrypt round trip through the buffer; SM4 known answer', async ({ page }) => {
    await page.goto('/');
    await openTab(page, 'crypto');
    await openSec(page, 'sym');
    // NIST SP 800-38A F.2.1 (first block)
    await typed(page, '6bc1bee22e409f96e93d7e117393172a');
    await page.selectOption('#cr-sym-alg', 'aes');
    await page.selectOption('#cr-sym-mode', 'cbc');
    await page.selectOption('#cr-sym-padding', 'none');
    await page.fill('#cr-sym-key', '2b7e151628aed2a6abf7158809cf4f3c');
    await page.fill('#cr-sym-iv', '000102030405060708090a0b0c0d0e0f');
    await act(page, 'sym', 'enc');
    await expect(page.locator('#cr-sym-out-result')).toHaveValue('76 49 AB AC 81 19 B2 46 CE E9 8E 9B 12 E9 19 7D');
    await expect(page.locator('#cr-sym-replace-result')).toBeDisabled();
    await page.click('#cr-sym-use-result');
    expect(await bufferHex(page)).toBe('76 49 AB AC 81 19 B2 46 CE E9 8E 9B 12 E9 19 7D');
    await page.check('#crSrcBuf');
    await page.check('#crRangeAll');
    await act(page, 'sym', 'dec');
    await expect(page.locator('#cr-sym-out-result')).toHaveValue('6B C1 BE E2 2E 40 9F 96 E9 3D 7E 11 73 93 17 2A');

    // PKCS#7 padding round trip with text input
    await typed(page, 'Hello, crypto!', 'text');
    await page.selectOption('#cr-sym-padding', 'pkcs7');
    await act(page, 'sym', 'enc');
    const ct = await page.inputValue('#cr-sym-out-result');
    expect(ct.split(' ')).toHaveLength(16);
    await typed(page, ct);
    await act(page, 'sym', 'dec');
    await expect(page.locator('#cr-sym-out-result')).toHaveValue('48 65 6C 6C 6F 2C 20 63 72 79 70 74 6F 21');

    // a wrong key length is reported
    await page.fill('#cr-sym-key', '0011');
    await page.click('#cr-sym-do-enc');
    await expect(page.locator('#cr-sym-error')).not.toHaveText('');

    // SM4 (GB/T 32907 example)
    await typed(page, '0123456789abcdeffedcba9876543210');
    await page.selectOption('#cr-sym-alg', 'sm4');
    await page.selectOption('#cr-sym-mode', 'ecb');
    await page.selectOption('#cr-sym-padding', 'none');
    await expect(page.locator('#cr-sym-iv')).toBeHidden();
    await page.fill('#cr-sym-key', '0123456789abcdeffedcba9876543210');
    await act(page, 'sym', 'enc');
    await expect(page.locator('#cr-sym-out-result')).toHaveValue('68 1E DF 34 D2 06 96 5E 86 B3 E9 4F 53 6E 42 46');
    await typed(page, '681edf34d206965e86b3e94f536e4246');
    await act(page, 'sym', 'dec');
    await expect(page.locator('#cr-sym-out-result')).toHaveValue('01 23 45 67 89 AB CD EF FE DC BA 98 76 54 32 10');

    // AES-GCM: Encrypt fills the tag, Decrypt checks it
    await typed(page, 'secret message', 'text');
    await page.selectOption('#cr-sym-alg', 'aes');
    await page.selectOption('#cr-sym-mode', 'gcm');
    await page.fill('#cr-sym-key', '000102030405060708090a0b0c0d0e0f');
    await page.fill('#cr-sym-iv', '000000000000000000000001');
    await act(page, 'sym', 'enc');
    const tag = await page.inputValue('#cr-sym-tag');
    expect(tag.split(' ')).toHaveLength(16);
    await typed(page, await page.inputValue('#cr-sym-out-result'));
    await act(page, 'sym', 'dec');
    await expect(page.locator('#cr-sym-out-result')).toHaveValue('73 65 63 72 65 74 20 6D 65 73 73 61 67 65');
    await page.fill('#cr-sym-tag', '00' + tag.slice(2));
    await page.click('#cr-sym-do-dec');
    await expect(page.locator('#cr-sym-error')).toContainText('authentication tag does not match');
  });

  test('CMAC generate and verify: valid and invalid', async ({ page }) => {
    await page.goto('/');
    await openTab(page, 'crypto');
    await openSec(page, 'mac');
    // NIST SP 800-38B D.1 example 2
    await typed(page, '6bc1bee22e409f96e93d7e117393172a');
    await page.selectOption('#cr-mac-type', 'cmac');
    await page.selectOption('#cr-mac-alg', 'aes');
    await page.fill('#cr-mac-key', '2b7e151628aed2a6abf7158809cf4f3c');
    await act(page, 'mac', 'gen');
    await expect(page.locator('#cr-mac-out-mac')).toHaveValue('07 0A 16 B4 6B 4D 41 44 F7 9B DD 9D D0 4A 28 7C');
    await page.fill('#cr-mac-expected', '070a16b46b4d4144f79bdd9dd04a287c');
    await act(page, 'mac', 'verify');
    await expect(page.locator('#cr-mac-out-verdict')).toHaveText(/^Valid: the MAC matches/);
    await page.fill('#cr-mac-expected', '070a16b46b4d4144f79bdd9dd04a287d');
    await act(page, 'mac', 'verify');
    await expect(page.locator('#cr-mac-out-verdict')).toHaveText(/^Invalid: the MAC does not match/);
    // truncated MAC (first 8 bytes) verifies
    await page.fill('#cr-mac-expected', '070a16b46b4d4144');
    await act(page, 'mac', 'verify');
    await expect(page.locator('#cr-mac-out-verdict')).toHaveText(/^Valid/);
    // HMAC-SHA256 (RFC 4231 test case 2)
    await typed(page, 'what do ya want for nothing?', 'text');
    await page.selectOption('#cr-mac-type', 'hmac');
    await page.selectOption('#cr-mac-hash', 'sha256');
    await page.fill('#cr-mac-key', '4a656665');
    await act(page, 'mac', 'gen');
    await expect(page.locator('#cr-mac-out-mac')).toHaveValue(/^5B DC C1 46 BF 60 75 4E 6A 04 24 26 08 95 75 C7/);
  });

  test('RSA: generate, sign / verify (PKCS#1, PSS, ISO 9796-2), encrypt / decrypt, export', async ({ page }) => {
    test.setTimeout(90000);
    await page.goto('/');
    await openTab(page, 'crypto');
    await openSec(page, 'rsakey');
    await page.selectOption('#cr-rsakey-bits', '1024');
    await page.click('#cr-rsakey-do-gen');
    await expect(page.locator('#cr-rsakey-key')).toHaveValue(/BEGIN PRIVATE KEY/, { timeout: 60000 });
    await expect(page.locator('#cr-rsakey-do-gen')).toBeEnabled();
    await expect(page.locator('#cr-rsakey-live')).toContainText('Generated a 1024-bit RSA key pair');

    await openSec(page, 'rsasig');
    await typed(page, 'message to sign', 'text');
    for (const scheme of ['pkcs1', 'pss', 'iso9796-2']) {
      await page.selectOption('#cr-rsasig-scheme', scheme);
      await act(page, 'rsasig', 'sign');
      await expect(page.locator('#cr-rsasig-out-sig')).not.toHaveValue('');
      const signed = await page.inputValue('#cr-rsasig-sig');
      await act(page, 'rsasig', 'verify');
      await expect(page.locator('#cr-rsasig-out-verdict')).toHaveText(/^Valid: the signature is correct/);
      // after Verify the Signature output holds the checked signature, with its buffer actions
      await expect(page.locator('#cr-rsasig-out-sig')).toHaveValue(signed);
      await expect(page.locator('#cr-rsasig-use-sig')).toBeEnabled();
    }
    // ISO 9796-2 total recovery: the message comes back out of the signature
    await expect(page.locator('#cr-rsasig-out-recovered')).toHaveValue('6D 65 73 73 61 67 65 20 74 6F 20 73 69 67 6E');
    await typed(page, 'message to sigN', 'text');
    await act(page, 'rsasig', 'verify');
    await expect(page.locator('#cr-rsasig-out-verdict')).toHaveText(/^Invalid/);
    await page.selectOption('#cr-rsasig-scheme', 'pkcs1');
    await act(page, 'rsasig', 'verify');
    await expect(page.locator('#cr-rsasig-out-verdict')).toHaveText(/^Invalid: the signature does not verify/);

    await openSec(page, 'rsaenc');
    await typed(page, 'top secret', 'text');
    await act(page, 'rsaenc', 'enc');
    const ct = await page.inputValue('#cr-rsaenc-out-result');
    expect(ct.split(' ')).toHaveLength(128);
    await typed(page, ct);
    await act(page, 'rsaenc', 'dec');
    await expect(page.locator('#cr-rsaenc-out-result')).toHaveValue('74 6F 70 20 73 65 63 72 65 74');

    await page.selectOption('#cr-rsakey-fmt', 'spki');
    await act(page, 'rsakey', 'export');
    await expect(page.locator('#cr-rsakey-out-export')).toHaveValue(/^-----BEGIN PUBLIC KEY-----/);
    // with only the public key, signing is refused
    await page.fill('#cr-rsakey-key', await page.inputValue('#cr-rsakey-out-export'));
    await page.click('#cr-rsasig-do-sign');
    await expect(page.locator('#cr-rsasig-error')).toContainText('private key');

    // Clear keys empties keys and results
    await page.click('#crClearKeys');
    await expect(page.locator('#cr-rsakey-key')).toHaveValue('');
    await expect(page.locator('#cr-rsaenc-out-result')).toHaveValue('');
  });

  test('ECDSA on P-521, EC-SDSA (EMV) on P-256, SM2 sign / verify and SM2 encryption', async ({ page }) => {
    await page.goto('/');
    await openTab(page, 'crypto');
    await openSec(page, 'eckey');
    await openSec(page, 'ecsig');
    await typed(page, 'EMV transaction data', 'text');

    await page.selectOption('#cr-eckey-curve', 'P-521');
    await act(page, 'eckey', 'gen');
    expect((await page.inputValue('#cr-eckey-pub')).split(' ')).toHaveLength(133);
    await page.selectOption('#cr-ecsig-scheme', 'ecdsa');
    await page.selectOption('#cr-ecsig-hash', 'sha512');
    await page.selectOption('#cr-ecsig-format', 'der');
    await act(page, 'ecsig', 'sign');
    const der = await page.inputValue('#cr-ecsig-sig');
    expect(der.startsWith('30 ')).toBe(true);
    await expect(page.locator('#cr-ecsig-out-sigDer')).toHaveValue(der);
    const raw = await page.inputValue('#cr-ecsig-out-sigRaw');
    expect(raw.split(' ')).toHaveLength(132); // r || s, 66 bytes each on P-521
    // Verify (with the input field only) fills the outputs: the checked bytes, raw r || s and DER
    await act(page, 'ecsig', 'verify');
    await expect(page.locator('#cr-ecsig-out-verdict')).toHaveText(/^Valid/);
    await expect(page.locator('#cr-ecsig-out-sig')).toHaveValue(der);
    await expect(page.locator('#cr-ecsig-out-sigRaw')).toHaveValue(raw);
    await expect(page.locator('#cr-ecsig-out-sigDer')).toHaveValue(der);
    await expect(page.locator('#cr-ecsig-use-sig')).toBeEnabled();
    // a raw r || s signature verifies too and is shown in both forms
    await page.fill('#cr-ecsig-sig', raw);
    await act(page, 'ecsig', 'verify');
    await expect(page.locator('#cr-ecsig-out-verdict')).toHaveText(/^Valid/);
    await expect(page.locator('#cr-ecsig-out-sig')).toHaveValue(raw);
    await expect(page.locator('#cr-ecsig-out-sigDer')).toHaveValue(der);
    await page.fill('#cr-ecsig-sig', der);
    // deterministic: signing again gives the same signature
    const sig1 = await page.inputValue('#cr-ecsig-sig');
    await act(page, 'ecsig', 'sign');
    await expect(page.locator('#cr-ecsig-sig')).toHaveValue(sig1);
    await typed(page, 'EMV transaction datA', 'text');
    await act(page, 'ecsig', 'verify');
    await expect(page.locator('#cr-ecsig-out-verdict')).toHaveText(/^Invalid: the signature does not verify/);

    // EC-SDSA, EMV variant
    await typed(page, 'EMV transaction data', 'text');
    await page.selectOption('#cr-eckey-curve', 'P-256');
    await act(page, 'eckey', 'gen');
    await page.selectOption('#cr-ecsig-scheme', 'ecsdsa');
    await page.selectOption('#cr-ecsig-variant', 'emv');
    await page.selectOption('#cr-ecsig-hash', 'sha256');
    await act(page, 'ecsig', 'sign');
    expect((await page.inputValue('#cr-ecsig-sig')).split(' ')).toHaveLength(64);
    await expect(page.locator('#cr-ecsig-out-sigRaw')).toBeHidden(); // EC-SDSA has one fixed encoding
    await act(page, 'ecsig', 'verify');
    await expect(page.locator('#cr-ecsig-out-verdict')).toHaveText(/^Valid/);
    await expect(page.locator('#cr-ecsig-out-sig')).toHaveValue(await page.inputValue('#cr-ecsig-sig'));
    await typed(page, 'other data', 'text');
    await act(page, 'ecsig', 'verify');
    await expect(page.locator('#cr-ecsig-out-verdict')).toHaveText(/^Invalid/);

    // SM2 on a non-SM2 curve is refused, then works on SM2
    await page.selectOption('#cr-ecsig-scheme', 'sm2');
    await page.click('#cr-ecsig-do-sign');
    await expect(page.locator('#cr-ecsig-error')).toContainText('SM2 curve');
    await page.selectOption('#cr-eckey-curve', 'SM2');
    await act(page, 'eckey', 'gen');
    await act(page, 'ecsig', 'sign');
    await act(page, 'ecsig', 'verify');
    await expect(page.locator('#cr-ecsig-out-verdict')).toHaveText(/^Valid/);
    await page.fill('#cr-ecsig-userId', 'someone else');
    await act(page, 'ecsig', 'verify');
    await expect(page.locator('#cr-ecsig-out-verdict')).toHaveText(/^Invalid/);

    await openSec(page, 'sm2enc');
    await typed(page, 'encryption standard', 'text');
    await act(page, 'sm2enc', 'enc');
    await typed(page, await page.inputValue('#cr-sm2enc-out-result'));
    await act(page, 'sm2enc', 'dec');
    await expect(page.locator('#cr-sm2enc-out-result')).toHaveValue('65 6E 63 72 79 70 74 69 6F 6E 20 73 74 61 6E 64 61 72 64');

    // export / import round trip of the SM2 key
    await page.selectOption('#cr-eckey-fmt', 'pkcs8');
    await act(page, 'eckey', 'export');
    const pem = await page.inputValue('#cr-eckey-out-export');
    expect(pem).toMatch(/^-----BEGIN PRIVATE KEY-----/);
    const priv = await page.inputValue('#cr-eckey-priv');
    await page.selectOption('#cr-eckey-curve', 'P-256');
    await page.fill('#cr-eckey-import', pem);
    await act(page, 'eckey', 'import');
    await expect(page.locator('#cr-eckey-curve')).toHaveValue('SM2');
    await expect(page.locator('#cr-eckey-priv')).toHaveValue(priv);
  });

  test('EC point compress / decompress (P-256 generator)', async ({ page }) => {
    await page.goto('/');
    await openTab(page, 'crypto');
    await openSec(page, 'eckey');
    await openSec(page, 'ecpoint');
    await page.selectOption('#cr-eckey-curve', 'P-256');
    await page.fill('#cr-ecpoint-point', '03' + P256_G_X.replace(/ /g, ''));
    await act(page, 'ecpoint', 'convert');
    await expect(page.locator('#cr-ecpoint-out-uncompressed')).toHaveValue('04 ' + P256_G_X + ' ' + P256_G_Y);
    await expect(page.locator('#cr-ecpoint-out-compressed')).toHaveValue('03 ' + P256_G_X);
    await expect(page.locator('#cr-ecpoint-out-xonly')).toHaveValue(P256_G_X);
    // uncompressed -> compressed, from the input data instead of the field
    await page.fill('#cr-ecpoint-point', '');
    await typed(page, '04' + P256_G_X + P256_G_Y);
    await act(page, 'ecpoint', 'convert');
    await expect(page.locator('#cr-ecpoint-out-compressed')).toHaveValue('03 ' + P256_G_X);
    await expect(page.locator('#cr-ecpoint-steps')).toContainText('odd');
    // a point that is not on the curve
    await page.fill('#cr-ecpoint-point', '04' + P256_G_X.replace(/ /g, '') + '00'.repeat(32));
    await page.click('#cr-ecpoint-do-convert');
    await expect(page.locator('#cr-ecpoint-error')).not.toHaveText('');
    // the public key of a generated key
    await act(page, 'eckey', 'gen');
    await act(page, 'ecpoint', 'usepub');
    await act(page, 'ecpoint', 'convert');
    const pub = (await page.inputValue('#cr-eckey-pub')).replace(/\s/g, '');
    expect((await page.inputValue('#cr-ecpoint-out-uncompressed')).replace(/\s/g, '')).toBe(pub);
  });

  test('Replace range in buffer splices the output into the input range', async ({ page }) => {
    await page.goto('/');
    await convertInput(page, '58 61 62 63 59', 'hex');
    await openTab(page, 'crypto');
    await page.check('#crSrcBuf');
    await page.check('#crRangeOff');
    await page.fill('#crOff', '1');
    await page.fill('#crLen', '3');
    await page.selectOption('#cr-hash-alg', 'sha256');
    await act(page, 'hash', 'run');
    await expect(page.locator('#cr-hash-replace-digest')).toBeEnabled();
    await page.click('#cr-hash-replace-digest');
    await expect(page.locator('#cr-hash-live')).toContainText('Replaced buffer bytes 0x1 to 0x3 (3 bytes) with 32 bytes; the buffer grew by 29 bytes (now 34 bytes)');
    expect(await bufferHex(page)).toBe('58 ' + SHA256_ABC + ' 59');
    // the offset + length now select the new bytes
    await expect(page.locator('#crLen')).toHaveValue('20');
    await expect(page.locator('#crInInfo')).toContainText('32 bytes from buffer bytes 0x1 to 0x20');
    // a stale result cannot be spliced after the buffer changed
    await page.evaluate(() => window.AppBuffer.set(new Uint8Array([1, 2, 3, 4, 5, 6]), 'test'));
    await page.click('#cr-hash-replace-digest');
    await expect(page.locator('#cr-hash-live')).toContainText('The buffer changed');
    // typed input: the button stays disabled
    await typed(page, 'abc', 'text');
    await act(page, 'hash', 'run');
    await expect(page.locator('#cr-hash-replace-digest')).toBeDisabled();
    await expect(page.locator('#cr-hash-use-digest')).toBeEnabled();
  });
});
