/*
 * EMV crypto tab: block ciphers, MACs, KCVs, EMV key derivation, ARQC / ARPC, PIN blocks, CVV.
 *
 * All computation is done by lib/emv-crypto.js in this page. Keys are kept only in the input
 * fields: they are never stored (no Web Storage, cookies, IndexedDB or URL), never sent anywhere
 * and never logged. "Clear keys" empties every key field and every output.
 * The sections are built from the SECTIONS table below; DOM content is set with textContent only.
 */
(function () {
  'use strict';

  const panel = document.getElementById('tab-emvcrypto');
  const host = document.getElementById('ecSections');
  if (!panel || !host || typeof EmvCrypto === 'undefined') return;
  const C = EmvCrypto;

  const ascii = (s) => Array.from(s, (c) => c.charCodeAt(0).toString(16).padStart(2, '0')).join(' ').toUpperCase();
  const spaced = (h) => String(h || '').replace(/(..)(?=.)/g, '$1 ');
  const ALG = [['tdes', 'DES / TDES (by key length: 8, 16 or 24 bytes)'], ['aes', 'AES (16, 24 or 32 bytes)']];
  const PAD = [['m2', 'ISO 9797-1 method 2 (80 00 ..)'], ['m1', 'ISO 9797-1 method 1 (00 ..)']];

  // Field: [id, label, kind, extra]. kind: key | hex | area | digits | text | select.
  // extra: { options: [[value, label]], placeholder, showIf(values), value (initial) }
  // Action: { id, label, primary?, outs? (outputs it replaces; default all), run(values, section) -> { error } | { out: { id: value }, steps: [[label, value]], set?: { fieldId: value } } }
  const SECTIONS = [
    {
      id: 'block', title: 'Block cipher', open: true,
      intro: 'DES, TDES (2-key or 3-key, chosen by key length) and AES-128/192/256 in ECB or CBC mode.',
      fields: [
        ['alg', 'Algorithm', 'select', { options: ALG }],
        ['mode', 'Mode', 'select', { options: [['ecb', 'ECB'], ['cbc', 'CBC']] }],
        ['op', 'Operation', 'select', { options: [['encrypt', 'Encrypt'], ['decrypt', 'Decrypt']] }],
        ['padding', 'Padding', 'select', { options: [['none', 'None (data must be whole blocks)'], ['m1', 'ISO 9797-1 method 1 (zeros; not removed on decrypt)'], ['m2', 'ISO 9797-1 method 2 (80 00 ..; removed on decrypt)']] }],
        ['key', 'Key', 'key'],
        ['iv', 'IV (CBC; empty = zeros)', 'hex', { showIf: (v) => v.mode === 'cbc' }],
        ['data', 'Data', 'area'],
      ],
      outputs: [['result', 'Result']],
      actions: [{
        id: 'run', label: 'Compute', primary: true,
        run(v) {
          const r = C.cipher({ alg: v.alg, mode: v.mode, op: v.op, padding: v.padding, key: v.key, iv: v.mode === 'cbc' ? v.iv : '', data: v.data });
          if (r.error) return r;
          const steps = [['Cipher', r.cipher + ' ' + r.mode]];
          if (r.input) steps.push(['Padded input', spaced(r.input)]);
          if (r.raw && r.raw !== r.hex) steps.push(['Decrypted (before removing padding)', spaced(r.raw)]);
          return { out: { result: r.hex }, steps };
        },
      }],
      // FIPS 197 appendix C.1 (AES-128)
      example: { alg: 'aes', mode: 'ecb', op: 'encrypt', padding: 'none', key: '00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F', iv: '', data: '00 11 22 33 44 55 66 77 88 99 AA BB CC DD EE FF' },
      exampleNote: 'FIPS 197 appendix C.1: expected 69 C4 E0 D8 6A 7B 04 30 D8 CD B7 80 70 B4 C5 5A',
    },
    {
      id: 'mac', title: 'MAC / CMAC',
      intro: 'ISO/IEC 9797-1 MAC algorithm 3 (retail MAC: single DES CBC, then decrypt with K2 and encrypt with K1), MAC algorithm 1 (plain CBC-MAC) and CMAC (NIST SP 800-38B).',
      fields: [
        ['alg', 'Algorithm', 'select', { options: [['m3', 'Retail MAC (ISO 9797-1 alg. 3, DES; 16 or 24 byte key)'], ['m1', 'CBC-MAC (ISO 9797-1 alg. 1)'], ['cmac', 'CMAC (NIST SP 800-38B)']] }],
        ['cipher', 'Block cipher', 'select', { options: ALG, showIf: (v) => v.alg !== 'm3' }],
        ['padding', 'Padding', 'select', { options: PAD, showIf: (v) => v.alg !== 'cmac' }],
        ['length', 'MAC length in bytes (empty = full block)', 'digits'],
        ['key', 'Key', 'key'],
        ['data', 'Data', 'area'],
      ],
      outputs: [['mac', 'MAC']],
      actions: [{
        id: 'run', label: 'Compute', primary: true,
        run(v) {
          const r = C.mac({ alg: v.alg, cipher: v.cipher, padding: v.padding, key: v.key, data: v.data, length: v.length ? parseInt(v.length, 10) : 0 });
          if (r.error) return r;
          const steps = [['Algorithm', r.name]];
          if (r.padded) steps.push(['Padded data', spaced(r.padded)]);
          if (r.L) steps.push(['L = E(K, 0)', spaced(r.L)], ['Subkey K1', spaced(r.k1)], ['Subkey K2', spaced(r.k2)]);
          if (r.full !== r.hex) steps.push(['Full MAC block', spaced(r.full)]);
          return { out: { mac: r.hex }, steps };
        },
      }],
      // ISO/IEC 9797-1 annex B example: "Now is the time for all ", padding method 1
      example: { alg: 'm3', cipher: 'tdes', padding: 'm1', length: '', key: '01 23 45 67 89 AB CD EF FE DC BA 98 76 54 32 10', data: ascii('Now is the time for all ') },
      exampleNote: 'ISO/IEC 9797-1 annex B, "Now is the time for all ", MAC algorithm 3, padding method 1: expected A1 C7 2E 74 EA 3F A9 B6',
    },
    {
      id: 'kcv', title: 'KCV & parity',
      intro: 'Combines up to three key components by XOR, then shows the key check value and the odd-parity status. KCV methods: encrypt a block of zeros with the key (the classic TDES KCV; also used for AES) or CMAC of a block of zeros (the AES KCV used by ANSI X9.24-1 and TR-31).',
      fields: [
        ['alg', 'Key type', 'select', { options: [['tdes', 'DES / TDES'], ['aes', 'AES']] }],
        ['method', 'KCV method', 'select', { options: [['encrypt', 'Encrypt a zero block'], ['cmac', 'CMAC of a zero block']] }],
        ['length', 'KCV length', 'select', { options: [['3', '3 bytes'], ['5', '5 bytes']] }],
        ['key', 'Key or component 1', 'key'],
        ['c2', 'Component 2 (optional, XORed)', 'key'],
        ['c3', 'Component 3 (optional, XORed)', 'key'],
      ],
      outputs: [['key', 'Key'], ['kcv', 'KCV'], ['parity', 'Parity'], ['fixed', 'Key with odd parity']],
      actions: [{
        id: 'run', label: 'Compute', primary: true,
        run(v) {
          const steps = [];
          let key = v.key;
          for (const [id, n] of [['c2', 2], ['c3', 3]]) {
            if (!v[id].trim()) continue;
            const x = C.xor({ a: key, b: v[id] });
            if (x.error) return { error: 'Component ' + n + ': ' + x.error };
            key = x.hex;
            steps.push(['After XOR with component ' + n, spaced(key)]);
          }
          const k = C.kcv({ key, alg: v.alg, method: v.method, length: parseInt(v.length, 10) });
          if (k.error) return k;
          const p = C.parity({ key });
          steps.push(['KCV method', k.method], ['Full check block', spaced(k.full)]);
          const pr = p.ok ? 'Odd parity: OK' : 'Not odd parity: byte' + (p.badBytes.length > 1 ? 's ' : ' ') + p.badBytes.map((i) => i + 1).join(', ');
          if (v.alg === 'aes') steps.push(['Note', 'AES keys have no parity bits; the parity check applies to DES keys']);
          const plain = C.parseHex(key);
          return { out: { key: spaced(C.raw.toHex(plain.bytes)), kcv: k.hex, parity: pr, fixed: p.fixed }, steps };
        },
      }],
      // Components that XOR to the classic test key 0123456789ABCDEF FEDCBA9876543210 (KCV 08D7B4)
      example: { alg: 'tdes', method: 'encrypt', length: '3', key: '11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11', c2: '10 32 54 76 98 BA DC FE EF CD AB 89 67 45 23 01', c3: '' },
      exampleNote: 'Two components XOR to 0123456789ABCDEF FEDCBA9876543210; expected KCV 08 D7 B4',
    },
    {
      id: 'derive', title: 'Key derivation (IMK to ICC MK to session key)',
      intro: 'ICC master key from the issuer master key (EMV Book 2 A1.4: option A for PANs up to 16 digits, option B with SHA-1 for longer PANs), then a session key from the ATC: EMV common session key derivation (Book 2 A1.3) or Mastercard SKD (ATC and unpredictable number). TDES keys.',
      fields: [
        ['method', 'ICC MK derivation', 'select', { options: [['auto', 'Automatic (option A, or B when the PAN has more than 16 digits)'], ['A', 'Option A'], ['B', 'Option B (SHA-1)']] }],
        ['imk', 'Issuer master key (IMK)', 'key'],
        ['pan', 'PAN', 'digits'],
        ['psn', 'PAN sequence number (5F34; empty = 00)', 'digits'],
        ['skd', 'Session key derivation', 'select', { options: [['emv', 'EMV common session key (ATC)'], ['mc', 'Mastercard SKD (ATC + UN)'], ['none', 'None: use the ICC MK (e.g. Visa CVN 10)']] }],
        ['atc', 'ATC (9F36, 2 bytes)', 'hex', { showIf: (v) => v.skd !== 'none' }],
        ['un', 'Unpredictable number (9F37, 4 bytes)', 'hex', { showIf: (v) => v.skd === 'mc' }],
      ],
      outputs: [['mk', 'ICC master key'], ['sk', 'Session key']],
      actions: [{
        id: 'run', label: 'Compute', primary: true,
        run(v) {
          const m = C.deriveIccMk({ imk: v.imk, pan: v.pan, psn: v.psn, method: v.method });
          if (m.error) return m;
          const steps = [['Method', m.method], ['PAN, PSN', m.pan + ', ' + m.psn]];
          if (m.sha1) steps.push(['SHA-1(PAN || PSN)', spaced(m.sha1)]);
          steps.push(['Y', m.y], ['ZL = TDES(IMK)[Y]', spaced(m.zl)], ['ZR = TDES(IMK)[Y xor FF..]', spaced(m.zr)], ['ICC MK KCV', m.kcv]);
          const s = C.deriveSessionKey({ mk: m.hex, atc: v.atc, un: v.un, method: v.skd || 'emv' });
          if (s.error) return { error: s.error, out: { mk: m.hex }, steps };
          steps.push(['Session key method', s.method]);
          if (s.rLeft) steps.push(['R (left half)', spaced(s.rLeft)]);
          if (s.rRight) steps.push(['R (right half)', spaced(s.rRight)]);
          const k = C.kcv({ key: s.hex });
          if (!k.error) steps.push(['Session key KCV', k.hex]);
          return { out: { mk: m.hex, sk: s.hex }, steps };
        },
      }],
      example: { method: 'auto', imk: '01 23 45 67 89 AB CD EF FE DC BA 98 76 54 32 10', pan: '5413330089600010', psn: '01', skd: 'emv', atc: '00 01', un: '12 34 56 78' },
      exampleNote: 'Self-consistent test data (the test key 0123..FEDC.. as IMK); the result is cross-checked with an independent implementation in the unit tests',
    },
    {
      id: 'ac', title: 'ARQC / ARPC',
      intro: 'Application cryptogram (ARQC, TC and AAC are computed the same way) over the transaction data (the CDOL1 data block) with the session key, and the issuer response cryptogram ARPC (method 1: TDES of ARQC xor ARC; method 2: MAC of ARQC || CSU || proprietary data, 4 bytes). "Build data" takes TLV (tags 9F02 9F03 9F1A 95 5F2A 9A 9C 9F37 82 9F36 9F10) and joins the values in that order. The AES variant follows EMV Book 2 but has not been checked against official test vectors; the TDES derivations are cross-checked with an independent implementation only.',
      fields: [
        ['alg', 'Key type', 'select', { options: [['tdes', 'TDES'], ['aes', 'AES (AES-CMAC, ARQC = leftmost 8 bytes; unverified)']] }],
        ['mac', 'MAC algorithm (TDES)', 'select', { options: [['m3', 'ISO 9797-1 alg. 3 (retail MAC, EMV)'], ['m1', 'ISO 9797-1 alg. 1 (TDES CBC-MAC)']], showIf: (v) => v.alg !== 'aes' }],
        ['padding', 'Padding (TDES)', 'select', { options: PAD, showIf: (v) => v.alg !== 'aes' }],
        ['sk', 'Session key', 'key'],
        ['tlv', 'TLV for "Build data" (optional)', 'area'],
        ['data', 'Transaction data (CDOL1 data block)', 'area'],
        ['arqc', 'ARQC to verify (optional; also the ARPC input)', 'hex'],
        ['arpcm', 'ARPC method', 'select', { options: [['1', 'Method 1 (ARC, 2 bytes)'], ['2', 'Method 2 (CSU + proprietary data)']] }],
        ['arc', 'Authorisation response code (ARC, 2 bytes)', 'hex', { showIf: (v) => v.arpcm === '1' }],
        ['csu', 'Card status update (CSU, 4 bytes)', 'hex', { showIf: (v) => v.arpcm === '2' }],
        ['pad', 'Proprietary authentication data (0-8 bytes)', 'hex', { showIf: (v) => v.arpcm === '2' }],
      ],
      outputs: [['ac', 'Cryptogram'], ['verify', 'Verification'], ['arpc', 'ARPC'], ['resp', 'Issuer authentication data (91)']],
      actions: [
        {
          id: 'build', label: 'Build data', outs: [],
          run(v) {
            const r = C.buildCdol1({ tlv: v.tlv });
            if (r.error) return r;
            const steps = r.parts.map((p) => [p.tag + ' ' + p.name, spaced(p.hex)]);
            if (r.missing.length) steps.push(['Not in the TLV', r.missing.join(' ')]);
            for (const w of r.warnings) steps.push(['Warning', w]);
            if (!r.hex) return { error: 'None of the CDOL1 tags were found in the TLV', steps };
            return { set: { data: spaced(r.hex) }, steps };
          },
        },
        {
          id: 'run', label: 'Compute ARQC', primary: true,
          run(v) {
            const r = C.cryptogram({ alg: v.alg, mac: v.mac, padding: v.padding, sk: v.sk, data: v.data, expected: v.arqc });
            if (r.error) return r;
            const steps = [['Algorithm', r.name], ['Padded data', spaced(r.padded)]];
            if (r.full) steps.push(['Full CMAC', spaced(r.full)]);
            const verify = r.match === undefined ? 'No ARQC entered' : r.match ? 'Match' : 'Does not match';
            return { out: { ac: r.hex, verify }, steps };
          },
        },
        {
          id: 'arpc', label: 'Compute ARPC', outs: ['arpc', 'resp'],
          run(v, sec) {
            const arqc = v.arqc.trim() ? v.arqc : sec.outputValue('ac');
            if (!arqc) return { error: 'Enter the ARQC, or compute it first' };
            const r = C.arpc({ method: v.arpcm, alg: v.alg, sk: v.sk, arqc, arc: v.arc, csu: v.csu, pad: v.pad });
            if (r.error) return r;
            const steps = [['Method', r.method], ['Input block', spaced(r.input)]];
            if (r.padded) steps.push(['Padded', spaced(r.padded)]);
            if (r.full !== r.hex) steps.push(['Full result', spaced(r.full)]);
            return { out: { arpc: r.hex, resp: r.response }, steps };
          },
        },
      ],
      example: {
        alg: 'tdes', mac: 'm3', padding: 'm2', sk: '5D F4 49 86 4F 54 7F 51 A7 AE 64 BF 31 C2 26 B5',
        tlv: '9F02 06 000000001000 9F03 06 000000000000 9F1A 02 0840 95 05 0080008000 5F2A 02 0840 9A 03 231225 9C 01 00 9F37 04 12345678 82 02 3900 9F36 02 0001 9F10 07 06010A03A00000',
        data: '', arqc: '', arpcm: '1', arc: '30 30', csu: '00 00 00 00', pad: '',
      },
      exampleActions: ['build', 'run', 'arpc'],
      exampleNote: 'Session key from the key derivation example; TLV with typical CDOL1 values',
    },
    {
      id: 'pin', title: 'PIN block',
      intro: 'ISO 9564-1 PIN blocks: format 0 (PIN xor PAN), 1 (random fill, no PAN), 2 (ICC, F fill), 3 (PIN xor PAN, A-F fill) and 4 (AES, enciphered). Optionally encrypt / decrypt with a PIN key (TDES for formats 0-3, AES for format 4).',
      fields: [
        ['format', 'Format', 'select', { options: [['0', 'Format 0 (ISO-0)'], ['1', 'Format 1 (ISO-1)'], ['2', 'Format 2 (ICC)'], ['3', 'Format 3 (ISO-3)'], ['4', 'Format 4 (ISO-4, AES)']] }],
        ['pin', 'PIN', 'digits'],
        ['pan', 'PAN (formats 0, 3, 4)', 'digits'],
        ['fill', 'Fill digits (formats 1, 3, 4; empty = random)', 'hex'],
        ['key', 'PIN key (optional; required for format 4)', 'key'],
        ['block', 'PIN block to parse', 'hex'],
        ['enc', 'Block to parse is', 'select', { options: [['clear', 'Clear'], ['enc', 'Encrypted with the PIN key']] }],
      ],
      outputs: [['clear', 'PIN block (clear)'], ['encrypted', 'PIN block (encrypted)'], ['parsed', 'Parsed PIN']],
      actions: [
        {
          id: 'run', label: 'Build', primary: true,
          run(v) {
            const r = C.pinBlock({ format: v.format, pin: v.pin, pan: v.pan, fill: v.fill, key: v.key.trim() ? v.key : '' });
            if (r.error) return r;
            const steps = [['PIN field', spaced(r.pinField)]];
            if (r.panField) steps.push(['PAN field', spaced(r.panField)]);
            if (r.intermediate) steps.push(['Intermediate block (AES)', spaced(r.intermediate)]);
            if (r.note) steps.push(['Note', r.note]);
            const out = { clear: r.format === 4 ? '' : r.hex, encrypted: r.encrypted || '' };
            return { out, steps, set: { block: r.encrypted ? spaced(r.encrypted) : spaced(r.hex), enc: r.encrypted ? 'enc' : 'clear' } };
          },
        },
        {
          id: 'parse', label: 'Parse', outs: ['parsed'],
          run(v) {
            const enc = v.enc === 'enc';
            if (enc && !v.key.trim()) return { error: 'Enter the PIN key to parse an encrypted block' };
            const r = C.parsePinBlock({ block: v.block, pan: v.pan, key: enc ? v.key : '', format: v.format === '4' ? 4 : 'auto' });
            if (r.error) return r;
            const steps = [];
            if (r.clear) steps.push(['Decrypted block', spaced(r.clear)]);
            if (r.intermediate) steps.push(['Intermediate block (AES)', spaced(r.intermediate)]);
            if (r.panField) steps.push(['PAN field', spaced(r.panField)]);
            steps.push(['PIN field', spaced(r.pinField)], ['Format', String(r.format)], ['Fill', r.fill || '(none)']);
            if (r.warning) steps.push(['Warning', r.warning]);
            return { out: { parsed: r.pin }, steps };
          },
        },
      ],
      // Wikipedia / ISO 9564 example: PIN 1234, PAN 43219876543210987 -> 0412AC89ABCDEF67
      example: { format: '0', pin: '1234', pan: '43219876543210987', fill: '', key: '01 23 45 67 89 AB CD EF FE DC BA 98 76 54 32 10', block: '', enc: 'clear' },
      exampleActions: ['run', 'parse'],
      exampleNote: 'PIN 1234, PAN 43219876543210987, format 0: expected clear block 04 12 AC 89 AB CD EF 67',
    },
    {
      id: 'cvv', title: 'CVV',
      intro: 'Visa CVV / Mastercard CVC with a CVK pair (CVK A, CVK B): PAN || expiry (YYMM) || service code, zero-padded to 32 digits, DES and TDES steps, then decimalised. CVV2 / CVC2 use service code 000; iCVV uses 999.',
      fields: [
        ['cvka', 'CVK A (8 bytes)', 'key'],
        ['cvkb', 'CVK B (8 bytes)', 'key'],
        ['pan', 'PAN', 'digits'],
        ['exp', 'Expiry date (YYMM)', 'digits'],
        ['svc', 'Service code', 'digits'],
      ],
      outputs: [['cvv', 'CVV']],
      actions: [{
        id: 'run', label: 'Compute', primary: true,
        run(v) {
          const r = C.cvv({ cvka: v.cvka, cvkb: v.cvkb, pan: v.pan, exp: v.exp, svc: v.svc });
          if (r.error) return r;
          return {
            out: { cvv: r.hex },
            steps: [['Data (32 digits)', r.data], ['Block 1', spaced(r.block1)], ['Block 2', spaced(r.block2)],
              ['DES(CVK A)[block 1]', spaced(r.step1)], ['xor block 2', spaced(r.xored)], ['TDES(CVK A || CVK B)', spaced(r.result)], ['Decimalised', r.decimalized]],
          };
        },
      }],
      example: { cvka: '01 23 45 67 89 AB CD EF', cvkb: 'FE DC BA 98 76 54 32 10', pan: '4123456789012345', exp: '8701', svc: '101' },
      exampleNote: 'Well-known Visa CVV test vector: expected 561',
    },
  ];

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }

  // Copy: execCommand on the (read-only) field works without a secure context; navigator.clipboard is the fallback.
  function copyField(input, statusEl, label) {
    const text = input.value;
    if (!text) { statusEl.textContent = 'Nothing to copy'; return; }
    let ok = false;
    const onCopy = (e) => { e.clipboardData.setData('text/plain', text); e.preventDefault(); ok = true; };
    document.addEventListener('copy', onCopy, true);
    try { document.execCommand('copy'); } catch (err) { ok = false; }
    document.removeEventListener('copy', onCopy, true);
    const done = (y) => { statusEl.textContent = y ? 'Copied ' + label : 'Clipboard not available: select the field and copy it'; };
    if (ok || !(navigator.clipboard && navigator.clipboard.writeText)) { done(ok); return; }
    navigator.clipboard.writeText(text).then(() => done(true), () => done(false));
  }

  const sections = [];
  const keyFields = [];

  function buildSection(spec) {
    const pre = 'ec-' + spec.id + '-';
    const det = el('details', 'ec-sec');
    det.id = 'ec-' + spec.id;
    if (spec.open) det.open = true;
    const sum = el('summary', null);
    sum.appendChild(el('h3', 'ec-title', spec.title));
    det.appendChild(sum);
    const body = el('div', 'ec-body');
    det.appendChild(body);
    if (spec.intro) body.appendChild(el('p', 'muted ec-intro', spec.intro));

    const grid = el('div', 'ec-grid');
    body.appendChild(grid);
    const inputs = {};
    const rows = {};
    for (const [id, label, kind, extra] of spec.fields) {
      const x = extra || {};
      const row = el('div', 'ec-field' + (kind === 'area' || kind === 'key' ? ' ec-wide' : ''));
      const lab = el('label', null, label);
      lab.htmlFor = pre + id;
      row.appendChild(lab);
      let input;
      if (kind === 'select') {
        input = el('select');
        for (const [val, text] of x.options) {
          const o = el('option', null, text);
          o.value = val;
          input.appendChild(o);
        }
      } else if (kind === 'area') {
        input = el('textarea', 'ec-area');
        input.rows = 3;
      } else {
        input = el('input');
        input.type = 'text';
        if (kind === 'digits') input.inputMode = 'numeric';
      }
      input.id = pre + id;
      if (kind !== 'select') {
        input.setAttribute('autocomplete', 'off');
        input.setAttribute('spellcheck', 'false');
        input.setAttribute('autocapitalize', 'off');
        input.setAttribute('autocorrect', 'off');
      }
      if (kind === 'key') {
        input.dataset.key = '1';
        input.classList.add('ec-key');
        keyFields.push(input);
      }
      if (kind === 'hex' || kind === 'key' || kind === 'area') input.placeholder = 'hex, spaces allowed';
      if (x.placeholder) input.placeholder = x.placeholder;
      row.appendChild(input);
      grid.appendChild(row);
      inputs[id] = input;
      rows[id] = { row, showIf: x.showIf };
    }

    const bar = el('div', 'row ec-actions');
    const buttons = {};
    for (const a of spec.actions) {
      const b = el('button', a.primary ? 'primary' : null, a.label);
      b.type = 'button';
      b.id = pre + 'do-' + a.id;
      bar.appendChild(b);
      buttons[a.id] = b;
    }
    const exBtn = el('button', null, 'Example');
    exBtn.type = 'button';
    exBtn.id = pre + 'example';
    exBtn.setAttribute('aria-label', 'Example: ' + spec.title);
    bar.appendChild(exBtn);
    body.appendChild(bar);

    const err = el('p', 'field-error');
    err.id = pre + 'error';
    err.setAttribute('role', 'alert');
    body.appendChild(err);
    const note = el('p', 'muted ec-note');
    note.id = pre + 'note';
    note.hidden = true;
    body.appendChild(note);

    const outBox = el('div', 'ec-outs');
    const outs = {};
    const live = el('p', 'muted ec-live');
    live.setAttribute('aria-live', 'polite');
    for (const [id, label] of spec.outputs) {
      const row = el('div', 'ec-out');
      const lab = el('label', null, label);
      lab.htmlFor = pre + 'out-' + id;
      const input = el('input', 'ec-out-val');
      input.type = 'text';
      input.readOnly = true;
      input.id = pre + 'out-' + id;
      input.setAttribute('autocomplete', 'off');
      input.setAttribute('spellcheck', 'false');
      const cp = el('button', 'ec-copy', 'Copy');
      cp.type = 'button';
      cp.setAttribute('aria-label', 'Copy ' + label);
      cp.addEventListener('click', () => copyField(input, live, label));
      row.append(lab, input, cp);
      outBox.appendChild(row);
      outs[id] = input;
    }
    body.appendChild(outBox);
    body.appendChild(live);
    const stepsHead = el('h4', 'ec-steps-head', 'Intermediate values');
    stepsHead.hidden = true;
    const steps = el('dl', 'ec-steps');
    steps.hidden = true;
    body.append(stepsHead, steps);

    const sec = {
      spec, det, inputs, outs, err, note, steps, stepsHead, live,
      values() { const v = {}; for (const k in inputs) v[k] = inputs[k].value; return v; },
      outputValue(id) { return outs[id] ? outs[id].value : ''; },
    };

    function applyShow() {
      const v = sec.values();
      for (const k in rows) {
        const s = rows[k];
        if (s.showIf) s.row.hidden = !s.showIf(v);
      }
    }
    sec.applyShow = applyShow;
    function setError(msg) {
      err.textContent = msg || '';
    }
    function showSteps(list) {
      steps.textContent = '';
      for (const [k, val] of list || []) {
        steps.appendChild(el('dt', null, k));
        const dd = el('dd');
        dd.appendChild(el('code', null, val));
        steps.appendChild(dd);
      }
      steps.hidden = stepsHead.hidden = !steps.childNodes.length;
    }
    function run(action) {
      let r;
      try { r = action.run(sec.values(), sec); } catch (e) { r = { error: 'Internal error: ' + (e && e.message) }; }
      r = r || {};
      setError(r.error || '');
      if (!r.error || r.out) {
        for (const id of action.outs || Object.keys(outs)) outs[id].value = '';
        for (const id in r.out || {}) if (outs[id]) outs[id].value = r.out[id] && /^[0-9A-F]+$/.test(r.out[id]) && r.out[id].length > 6 ? spaced(r.out[id]) : r.out[id] || '';
      }
      for (const id in r.set || {}) if (inputs[id]) inputs[id].value = r.set[id];
      if (r.set) applyShow();
      showSteps(r.steps);
      live.textContent = r.error ? '' : action.label + ': done';
      return !r.error;
    }
    for (const a of spec.actions) buttons[a.id].addEventListener('click', () => run(a));
    exBtn.addEventListener('click', () => {
      for (const k in spec.example) if (inputs[k]) inputs[k].value = spec.example[k];
      applyShow();
      note.textContent = spec.exampleNote ? 'Example: ' + spec.exampleNote : '';
      note.hidden = !spec.exampleNote;
      const ids = spec.exampleActions || [spec.actions.find((a) => a.primary).id];
      for (const id of ids) if (!run(spec.actions.find((a) => a.id === id))) break;
    });
    // Enter in a single-line field runs the primary action; Ctrl+Enter in a text area too.
    const primary = spec.actions.find((a) => a.primary);
    body.addEventListener('keydown', (e) => {
      if (e.key !== 'Enter' || !e.target.matches('input, textarea')) return;
      if (e.target.tagName === 'TEXTAREA' && !(e.ctrlKey || e.metaKey)) return;
      if (e.target.readOnly) return;
      e.preventDefault();
      run(primary);
    });
    body.addEventListener('change', (e) => { if (e.target.tagName === 'SELECT') applyShow(); });
    sec.clearOutputs = () => {
      for (const id in outs) outs[id].value = '';
      showSteps([]);
      setError('');
      note.hidden = true;
      live.textContent = '';
    };
    applyShow();
    host.appendChild(det);
    sections.push(sec);
  }

  SECTIONS.forEach(buildSection);

  // Clear keys: every key field, every output and intermediate value (they can hold derived keys),
  // the PIN, and the transaction cryptograms.
  const clearBtn = document.getElementById('ecClearKeys');
  const clearStatus = document.getElementById('ecClearStatus');
  function clearKeys() {
    for (const f of keyFields) f.value = '';
    for (const s of sections) {
      s.clearOutputs();
      if (s.spec.id === 'pin') { s.inputs.pin.value = ''; s.inputs.block.value = ''; }
    }
    if (clearStatus) clearStatus.textContent = 'Keys and results cleared';
  }
  if (clearBtn) clearBtn.addEventListener('click', clearKeys);
  // Do not leave key material in the page when it is put into the back/forward cache.
  window.addEventListener('pagehide', clearKeys);
})();
