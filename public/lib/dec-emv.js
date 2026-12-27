/*
 * EMV domain module for the APDU / card data decoder.
 * Covers EMV 4.4 Books 1-4 data elements and commands, plus common contactless
 * (EMV Contactless Book B, C-2 Mastercard, C-3 Visa) data elements and commands.
 * See docs/DECODER-CONTRACT.md for the module interface.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory(require('./codec.js'), require('./decode-util.js'));
  } else {
    (root.DecoderModules = root.DecoderModules || []).push(factory(root.Codec, root.DecodeUtil));
  }
})(typeof self !== 'undefined' ? self : this, function (Codec, U) {
  'use strict';

  const B3 = 'EMV Book 3';
  const B4 = 'EMV Book 4';
  const C2 = 'EMV Contactless Book C-2';
  const C3 = 'EMV Contactless Book C-3';
  const BB = 'EMV Contactless Book B';

  // ---------------------------------------------------------------- helpers

  function has(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
  function hx(b) { return U.hexByte(b); }

  // bitmap decode result without name/hex (the core adds those for tag decoders)
  function bm(bytes, spec, extra) {
    const f = U.bitmapField('x', bytes, spec, extra);
    delete f.name;
    delete f.hex;
    return f;
  }

  function err(note, extra) {
    return Object.assign({ severity: 'error', note: note }, extra || {});
  }

  function sub(bytes, a, b) { return bytes.subarray(a, b); }

  function luhnOk(digits) {
    if (!/^\d{8,19}$/.test(digits)) return null;
    let sum = 0;
    for (let i = 0; i < digits.length; i++) {
      let d = digits.charCodeAt(digits.length - 1 - i) - 48;
      if (i % 2 === 1) { d *= 2; if (d > 9) d -= 9; }
      sum += d;
    }
    return sum % 10 === 0;
  }

  function panNote(pan) {
    const ok = luhnOk(pan);
    if (ok === null) return null;
    return ok ? 'Luhn check digit OK' : 'Luhn check digit FAILED';
  }

  // Read one BER tag from a DOL / tag list. Returns { tag, next } or null.
  function readTag(bytes, pos) {
    if (pos >= bytes.length) return null;
    const start = pos;
    const first = bytes[pos++];
    if ((first & 0x1f) === 0x1f) {
      let b;
      do {
        if (pos >= bytes.length) return null;
        b = bytes[pos++];
      } while (b & 0x80);
    }
    return { tag: U.hex(sub(bytes, start, pos)), next: pos };
  }

  function lookup(ctx, tag) {
    if (ctx && typeof ctx.lookupTag === 'function') {
      try { const d = ctx.lookupTag(tag); if (d) return d; } catch (e) { /* ignore */ }
    }
    return has(TAGS, tag) ? TAGS[tag] : null;
  }

  function describeTlv(ctx, bytes, parentTag) {
    try {
      if (ctx && typeof ctx.describeTlv === 'function') return ctx.describeTlv(bytes, parentTag);
      return Codec.decodeTlv(bytes).map(function (n) {
        return U.field(n.tag, n.value, null, { tag: n.tag });
      });
    } catch (e) {
      return [U.field('Data', bytes, null, err(String(e.message || e)))];
    }
  }

  function describeElement(ctx, tag, value, parentTag) {
    if (ctx && typeof ctx.describeElement === 'function') {
      try { return ctx.describeElement(tag, value, parentTag); } catch (e) { /* fall through */ }
    }
    const def = has(TAGS, tag) ? TAGS[tag] : null;
    const f = U.field(def ? def.name : 'Tag ' + tag, value, null, { tag: tag });
    if (def && def.decode) {
      try { Object.assign(f, def.decode(value, ctx || {})); } catch (e) { f.severity = 'error'; f.note = String(e.message || e); }
    }
    return f;
  }

  function digitsField(name, bytes, extra) {
    return U.field(name, bytes, U.bcd(bytes), extra);
  }

  // ---------------------------------------------------------------- tables

  // ISO 4217 numeric currency codes: [alpha, name, exponent]
  const CURRENCIES = {
    '008': ['ALL', 'Albanian lek', 2], '012': ['DZD', 'Algerian dinar', 2], '032': ['ARS', 'Argentine peso', 2],
    '036': ['AUD', 'Australian dollar', 2], '048': ['BHD', 'Bahraini dinar', 3], '050': ['BDT', 'Bangladeshi taka', 2],
    '051': ['AMD', 'Armenian dram', 2], '124': ['CAD', 'Canadian dollar', 2], '144': ['LKR', 'Sri Lankan rupee', 2],
    '152': ['CLP', 'Chilean peso', 0], '156': ['CNY', 'Chinese yuan renminbi', 2], '170': ['COP', 'Colombian peso', 2],
    '191': ['HRK', 'Croatian kuna (withdrawn 2023)', 2], '203': ['CZK', 'Czech koruna', 2], '208': ['DKK', 'Danish krone', 2],
    '344': ['HKD', 'Hong Kong dollar', 2], '348': ['HUF', 'Hungarian forint', 2], '352': ['ISK', 'Icelandic krona', 0],
    '356': ['INR', 'Indian rupee', 2], '360': ['IDR', 'Indonesian rupiah', 2], '368': ['IQD', 'Iraqi dinar', 3],
    '376': ['ILS', 'Israeli new shekel', 2], '392': ['JPY', 'Japanese yen', 0], '398': ['KZT', 'Kazakhstani tenge', 2],
    '400': ['JOD', 'Jordanian dinar', 3], '404': ['KES', 'Kenyan shilling', 2], '410': ['KRW', 'South Korean won', 0],
    '414': ['KWD', 'Kuwaiti dinar', 3], '422': ['LBP', 'Lebanese pound', 2], '434': ['LYD', 'Libyan dinar', 3],
    '458': ['MYR', 'Malaysian ringgit', 2], '480': ['MUR', 'Mauritian rupee', 2], '484': ['MXN', 'Mexican peso', 2],
    '504': ['MAD', 'Moroccan dirham', 2], '512': ['OMR', 'Omani rial', 3], '554': ['NZD', 'New Zealand dollar', 2],
    '566': ['NGN', 'Nigerian naira', 2], '578': ['NOK', 'Norwegian krone', 2], '586': ['PKR', 'Pakistani rupee', 2],
    '604': ['PEN', 'Peruvian sol', 2], '608': ['PHP', 'Philippine peso', 2], '634': ['QAR', 'Qatari riyal', 2],
    '643': ['RUB', 'Russian ruble', 2], '682': ['SAR', 'Saudi riyal', 2], '702': ['SGD', 'Singapore dollar', 2],
    '704': ['VND', 'Vietnamese dong', 0], '710': ['ZAR', 'South African rand', 2], '752': ['SEK', 'Swedish krona', 2],
    '756': ['CHF', 'Swiss franc', 2], '764': ['THB', 'Thai baht', 2], '784': ['AED', 'UAE dirham', 2],
    '788': ['TND', 'Tunisian dinar', 3], '818': ['EGP', 'Egyptian pound', 2], '826': ['GBP', 'Pound sterling', 2],
    '840': ['USD', 'US dollar', 2], '858': ['UYU', 'Uruguayan peso', 2], '901': ['TWD', 'New Taiwan dollar', 2],
    '933': ['BYN', 'Belarusian ruble', 2], '936': ['GHS', 'Ghanaian cedi', 2], '941': ['RSD', 'Serbian dinar', 2],
    '944': ['AZN', 'Azerbaijani manat', 2], '946': ['RON', 'Romanian leu', 2], '949': ['TRY', 'Turkish lira', 2],
    '950': ['XAF', 'CFA franc BEAC', 0], '952': ['XOF', 'CFA franc BCEAO', 0], '953': ['XPF', 'CFP franc', 0],
    '975': ['BGN', 'Bulgarian lev', 2], '978': ['EUR', 'Euro', 2], '980': ['UAH', 'Ukrainian hryvnia', 2],
    '981': ['GEL', 'Georgian lari', 2], '985': ['PLN', 'Polish zloty', 2], '986': ['BRL', 'Brazilian real', 2],
  };

  // ISO 3166-1 numeric country codes
  const COUNTRIES = {
    '004': 'Afghanistan', '008': 'Albania', '012': 'Algeria', '031': 'Azerbaijan', '032': 'Argentina', '036': 'Australia',
    '040': 'Austria', '048': 'Bahrain', '050': 'Bangladesh', '051': 'Armenia', '056': 'Belgium', '076': 'Brazil',
    '100': 'Bulgaria', '112': 'Belarus', '124': 'Canada', '144': 'Sri Lanka', '152': 'Chile', '156': 'China',
    '158': 'Taiwan', '170': 'Colombia', '191': 'Croatia', '196': 'Cyprus', '203': 'Czechia', '208': 'Denmark',
    '233': 'Estonia', '246': 'Finland', '250': 'France', '268': 'Georgia', '276': 'Germany', '300': 'Greece',
    '344': 'Hong Kong', '348': 'Hungary', '352': 'Iceland', '356': 'India', '360': 'Indonesia', '364': 'Iran',
    '368': 'Iraq', '372': 'Ireland', '376': 'Israel', '380': 'Italy', '392': 'Japan', '398': 'Kazakhstan',
    '400': 'Jordan', '404': 'Kenya', '410': 'Korea, Republic of', '414': 'Kuwait', '422': 'Lebanon', '428': 'Latvia',
    '440': 'Lithuania', '442': 'Luxembourg', '458': 'Malaysia', '470': 'Malta', '484': 'Mexico', '504': 'Morocco',
    '512': 'Oman', '528': 'Netherlands', '554': 'New Zealand', '566': 'Nigeria', '578': 'Norway', '586': 'Pakistan',
    '604': 'Peru', '608': 'Philippines', '616': 'Poland', '620': 'Portugal', '634': 'Qatar', '642': 'Romania',
    '643': 'Russian Federation', '682': 'Saudi Arabia', '688': 'Serbia', '702': 'Singapore', '703': 'Slovakia',
    '704': 'Viet Nam', '705': 'Slovenia', '710': 'South Africa', '724': 'Spain', '752': 'Sweden', '756': 'Switzerland',
    '764': 'Thailand', '784': 'United Arab Emirates', '788': 'Tunisia', '792': 'Turkiye', '804': 'Ukraine',
    '818': 'Egypt', '826': 'United Kingdom', '840': 'United States of America', '858': 'Uruguay',
  };

  const LANGUAGES = {
    ar: 'Arabic', cs: 'Czech', da: 'Danish', de: 'German', el: 'Greek', en: 'English', es: 'Spanish', fi: 'Finnish',
    fr: 'French', he: 'Hebrew', hu: 'Hungarian', it: 'Italian', ja: 'Japanese', ko: 'Korean', nl: 'Dutch',
    no: 'Norwegian', pl: 'Polish', pt: 'Portuguese', ro: 'Romanian', ru: 'Russian', sk: 'Slovak', sv: 'Swedish',
    th: 'Thai', tr: 'Turkish', uk: 'Ukrainian', zh: 'Chinese',
  };

  // Known AIDs and RIDs; longest prefix wins.
  const AIDS = {
    'A000000003': 'Visa (RID)',
    'A0000000031010': 'Visa Credit/Debit',
    'A0000000032010': 'Visa Electron',
    'A0000000032020': 'V PAY',
    'A0000000033010': 'Visa Interlink',
    'A0000000038002': 'Visa Remote Authentication (Dynamic Passcode Authentication)',
    'A0000000038010': 'Visa Plus',
    'A000000004': 'Mastercard (RID)',
    'A0000000041010': 'Mastercard Credit/Debit',
    'A0000000042203': 'Mastercard US Maestro (US common debit)',
    'A0000000043060': 'Maestro',
    'A0000000046000': 'Cirrus',
    'A0000000048002': 'Mastercard Chip Authentication Program (CAP)',
    'A000000025': 'American Express (RID)',
    'A00000002501': 'American Express',
    'A000000065': 'JCB (RID)',
    'A0000000651010': 'JCB',
    'A000000152': 'Discover / Diners Club International (RID)',
    'A0000001523010': 'Discover / Diners Club International',
    'A0000001524010': 'Discover US Common Debit',
    'A000000324': 'Discover ZIP (RID)',
    'A0000003241010': 'Discover ZIP',
    'A000000333': 'UnionPay (RID)',
    'A000000333010101': 'UnionPay Debit',
    'A000000333010102': 'UnionPay Credit',
    'A000000333010103': 'UnionPay Quasi-credit',
    'A000000333010106': 'UnionPay Electronic Cash',
    'A000000277': 'Interac (RID)',
    'A0000002771010': 'Interac',
    'A000000524': 'RuPay (RID)',
    'A0000005241010': 'RuPay',
    'A000000384': 'eftpos Australia (RID)',
    'A00000038410': 'eftpos Australia Savings',
    'A00000038420': 'eftpos Australia Cheque',
    'A000000658': 'Mir (RID)',
    'A0000006581010': 'Mir Credit',
    'A0000006582010': 'Mir Debit',
    'A000000359': 'girocard / Deutsche Kreditwirtschaft (RID)',
    'A0000003591010028001': 'girocard',
    'D056000666': 'Bancontact (RID)',
    'D056000666111010': 'Bancontact',
    'A000000042': 'CB - Cartes Bancaires (RID)',
    'A0000000421010': 'CB (Cartes Bancaires)',
    '315041592E5359532E4444463031': 'PSE - Payment System Environment (1PAY.SYS.DDF01)',
    '325041592E5359532E4444463031': 'PPSE - Proximity Payment System Environment (2PAY.SYS.DDF01)',
  };

  function aidName(hexAid) {
    let best = null;
    for (const k in AIDS) {
      if (hexAid.indexOf(k) === 0 && (!best || k.length > best.length)) best = k;
    }
    return best ? { name: AIDS[best], exact: best.length === hexAid.length, prefix: best } : null;
  }

  // ---------------------------------------------------------------- value decoders

  function decAid(bytes) {
    const h = U.hex(bytes);
    const out = {};
    if (bytes.length < 5 || bytes.length > 16) {
      out.severity = 'warn';
      out.note = 'AID length should be 5..16 bytes (ISO/IEC 7816-4: RID 5 bytes + PIX 0..11 bytes)';
    }
    const m = aidName(h);
    if (U.isPrintable(bytes) && !m) out.value = '"' + U.ascii(bytes) + '"';
    if (m) {
      out.value = m.name + (m.exact ? '' : ' (' + (m.prefix.length === 10 ? 'RID match' : 'prefix ' + m.prefix) + ')');
    } else if (bytes.length >= 5 && !out.value) {
      out.value = 'RID ' + h.slice(0, 10) + (h.length > 10 ? ', PIX ' + h.slice(10) : '');
    }
    return out;
  }

  const AIP_SPEC = [
    [
      { mask: 0x80, text: 'XDA supported' },
      { mask: 0x40, text: 'SDA supported' },
      { mask: 0x20, text: 'DDA supported' },
      { mask: 0x10, text: 'Cardholder verification is supported' },
      { mask: 0x08, text: 'Terminal risk management is to be performed' },
      { mask: 0x04, text: 'Issuer authentication is supported' },
      { mask: 0x02, text: 'On device cardholder verification is supported (bit reserved for the EMV contactless specifications)' },
      { mask: 0x01, text: 'CDA supported' },
    ],
    [
      { mask: 0x80, text: 'Contactless: EMV mode is supported (Kernel 2 / MSD for Visa legacy; bit reserved for the EMV contactless specifications)' },
      { mask: 0x40, text: 'Reserved for the EMV contactless specifications (b7)' },
      { mask: 0x20, text: 'Reserved for the EMV contactless specifications (b6)' },
      { mask: 0x1E, rfu: true },
      { mask: 0x01, text: 'Relay resistance protocol is supported (Kernel 2; bit reserved for the EMV contactless specifications)' },
    ],
  ];
  function decAip(bytes) {
    if (bytes.length !== 2) return err('AIP must be 2 bytes');
    return bm(bytes, AIP_SPEC, { note: 'EMV Book 3 Annex C1 Table 41 (EMV 4.4: byte 1 b8 XDA). Bits reserved for the contactless specifications are named as Kernel 2 uses them; a kernel module gives the exact kernel meaning.' });
  }

  const AUC_SPEC = [
    [
      { mask: 0x80, text: 'Valid for domestic cash transactions' },
      { mask: 0x40, text: 'Valid for international cash transactions' },
      { mask: 0x20, text: 'Valid for domestic goods' },
      { mask: 0x10, text: 'Valid for international goods' },
      { mask: 0x08, text: 'Valid for domestic services' },
      { mask: 0x04, text: 'Valid for international services' },
      { mask: 0x02, text: 'Valid at ATMs' },
      { mask: 0x01, text: 'Valid at terminals other than ATMs' },
    ],
    [
      { mask: 0x80, text: 'Domestic cashback allowed' },
      { mask: 0x40, text: 'International cashback allowed' },
      { mask: 0x3F, rfu: true },
    ],
  ];
  function decAuc(bytes) {
    if (bytes.length !== 2) return err('Application Usage Control must be 2 bytes');
    return bm(bytes, AUC_SPEC, { note: 'EMV Book 3 Annex C2' });
  }

  const TVR_SPEC = [
    [
      { mask: 0x80, text: 'Offline data authentication was not performed' },
      { mask: 0x40, text: 'SDA failed' },
      { mask: 0x20, text: 'ICC data missing' },
      { mask: 0x10, text: 'Card appears on terminal exception file' },
      { mask: 0x08, text: 'DDA failed' },
      { mask: 0x04, text: 'CDA failed' },
      { mask: 0x02, text: 'SDA selected' },
      { mask: 0x01, text: 'XDA selected' },
    ],
    [
      { mask: 0x80, text: 'ICC and terminal have different application versions' },
      { mask: 0x40, text: 'Expired application' },
      { mask: 0x20, text: 'Application not yet effective' },
      { mask: 0x10, text: 'Requested service not allowed for card product' },
      { mask: 0x08, text: 'New card' },
      { mask: 0x04, rfu: true },
      { mask: 0x02, text: 'Biometric performed and successful' },
      { mask: 0x01, text: 'Biometric template format not supported' },
    ],
    [
      { mask: 0x80, text: 'Cardholder verification was not successful' },
      { mask: 0x40, text: 'Unrecognised CVM' },
      { mask: 0x20, text: 'PIN Try Limit exceeded' },
      { mask: 0x10, text: 'PIN entry required and PIN pad not present or not working' },
      { mask: 0x08, text: 'PIN entry required, PIN pad present, but PIN was not entered' },
      { mask: 0x04, text: 'Online CVM captured' },
      { mask: 0x02, text: 'Biometric required but biometric capture device not working' },
      { mask: 0x01, text: 'Biometric required, capture device present, but biometric subtype entry was bypassed' },
    ],
    [
      { mask: 0x80, text: 'Transaction exceeds floor limit' },
      { mask: 0x40, text: 'Lower consecutive offline limit exceeded' },
      { mask: 0x20, text: 'Upper consecutive offline limit exceeded' },
      { mask: 0x10, text: 'Transaction selected randomly for online processing' },
      { mask: 0x08, text: 'Merchant forced transaction online' },
      { mask: 0x04, text: 'Biometric Try Limit exceeded' },
      { mask: 0x02, text: 'A selected biometric type not supported' },
      { mask: 0x01, text: 'XDA signature verification failed' },
    ],
    [
      { mask: 0x80, text: 'Default TDOL used' },
      { mask: 0x40, text: 'Issuer authentication failed' },
      { mask: 0x20, text: 'Script processing failed before final GENERATE AC' },
      { mask: 0x10, text: 'Script processing failed after final GENERATE AC' },
      { mask: 0x08, text: 'Reserved for the EMV contactless specifications (Kernel 2: relay resistance threshold exceeded)' },
      { mask: 0x04, text: 'CA ECC key missing (Kernel 2: relay resistance time limits exceeded)' },
      { mask: 0x02, text: 'ECC key recovery failed (Kernel 2: with b1, relay resistance performed)' },
      { mask: 0x01, text: 'Reserved for the EMV contactless specifications (Kernel 2: with b2, relay resistance performed)' },
    ],
  ];
  function decTvr(bytes, what) {
    if (bytes.length !== 5) return err((what || 'TVR') + ' must be 5 bytes');
    return bm(bytes, TVR_SPEC, { note: 'EMV Book 3 Annex C5 Table 46 (EMV 4.4: XDA, ECC and biometric bits). Byte 5 b4 and b1 are reserved for the contactless specifications; Kernel 2 uses b4-b1 for relay resistance (a kernel module gives the exact kernel meaning).' });
  }
  function decTvrLike(bytes) {
    const f = decTvr(bytes, 'Action code');
    if (!f.severity || f.severity !== 'error') f.note = 'Same bit layout as TVR (EMV Book 3 Annex C5); a set bit selects the action for that TVR condition';
    return f;
  }

  const TSI_SPEC = [
    [
      { mask: 0x80, text: 'Offline data authentication was performed' },
      { mask: 0x40, text: 'Cardholder verification was performed' },
      { mask: 0x20, text: 'Card risk management was performed' },
      { mask: 0x10, text: 'Issuer authentication was performed' },
      { mask: 0x08, text: 'Terminal risk management was performed' },
      { mask: 0x04, text: 'Script processing was performed' },
      { mask: 0x03, rfu: true },
    ],
    [{ mask: 0xFF, rfu: true }],
  ];
  function decTsi(bytes) {
    if (bytes.length !== 2) return err('TSI must be 2 bytes');
    return bm(bytes, TSI_SPEC, { note: 'EMV Book 3 Annex C6' });
  }

  function cvmMethodText(code) {
    const c = code & 0x3F;
    const M = {
      0x00: 'Fail CVM processing',
      0x01: 'Plaintext PIN verification performed by ICC',
      0x02: 'Enciphered PIN verified online',
      0x03: 'Plaintext PIN verification performed by ICC and signature (paper)',
      0x04: 'Enciphered PIN verification performed by ICC',
      0x05: 'Enciphered PIN verification performed by ICC and signature (paper)',
      0x06: 'Facial biometric verified offline (by ICC)',
      0x07: 'Facial biometric verified online',
      0x08: 'Finger biometric verified offline (by ICC)',
      0x09: 'Finger biometric verified online',
      0x0A: 'Palm biometric verified offline (by ICC)',
      0x0B: 'Palm biometric verified online',
      0x0C: 'Iris biometric verified offline (by ICC)',
      0x0D: 'Iris biometric verified online',
      0x0E: 'Voice biometric verified offline (by ICC)',
      0x0F: 'Voice biometric verified online',
      0x1E: 'Signature (paper)',
      0x1F: 'No CVM required',
      0x3F: 'Not available for use (in CVM Results: no CVM performed)',
    };
    if (has(M, c)) return M[c];
    if (c >= 0x20 && c <= 0x2F) return 'Reserved for use by the individual payment systems';
    if (c >= 0x30 && c <= 0x3E) return 'Reserved for use by the issuer';
    return 'RFU (010000-011101 reserved for future use by EMV)';
  }

  const CVM_COND = {
    0x00: 'Always',
    0x01: 'If unattended cash',
    0x02: 'If not unattended cash and not manual cash and not purchase with cashback',
    0x03: 'If terminal supports the CVM',
    0x04: 'If manual cash',
    0x05: 'If purchase with cashback',
    0x06: 'If transaction is in the application currency and is under X value',
    0x07: 'If transaction is in the application currency and is over X value',
    0x08: 'If transaction is in the application currency and is under Y value',
    0x09: 'If transaction is in the application currency and is over Y value',
  };
  function cvmCondText(c) {
    if (has(CVM_COND, c)) return CVM_COND[c];
    if (c >= 0x80) return 'Reserved for use by individual payment systems';
    return 'RFU';
  }

  function cvmRuleField(name, b1, b2) {
    const f = U.field(name, hx(b1) + hx(b2), cvmMethodText(b1) + ', ' + cvmCondText(b2) +
      (b1 & 0x40 ? ' (apply succeeding rule if unsuccessful)' : ' (fail cardholder verification if unsuccessful)'));
    f.bits = [
      { byte: 1, mask: 0x80, value: b1 & 0x80, pattern: U.pattern(0x80, b1), set: !!(b1 & 0x80), text: 'RFU', rfu: true },
      { byte: 1, mask: 0x40, value: b1 & 0x40, pattern: U.pattern(0x40, b1), set: !!(b1 & 0x40),
        text: b1 & 0x40 ? 'Apply succeeding CV Rule if this CVM is unsuccessful' : 'Fail cardholder verification if this CVM is unsuccessful' },
      { byte: 1, mask: 0x3F, value: b1 & 0x3F, pattern: U.pattern(0x3F, b1), set: true, text: 'CVM code: ' + cvmMethodText(b1) },
      { byte: 2, mask: 0xFF, value: b2, pattern: U.pattern(0xFF, b2), set: true, text: 'Condition: ' + cvmCondText(b2) },
    ];
    if (b1 & 0x80) { f.severity = 'warn'; f.note = 'RFU bit b8 set'; }
    return f;
  }

  function amountBin(bytes) {
    return String(U.uint(bytes));
  }

  function decCvmList(bytes) {
    if (bytes.length < 8) return err('CVM List must contain Amount X (4) and Amount Y (4)');
    if (bytes.length === 8) return { value: 'No CV rules', children: [U.field('Amount X', sub(bytes, 0, 4), amountBin(sub(bytes, 0, 4))), U.field('Amount Y', sub(bytes, 4, 8), amountBin(sub(bytes, 4, 8)))], severity: 'warn', note: 'CVM List is 10-252 bytes (EMV Book 3 Annex A1): at least one CV Rule is expected' };
    const children = [
      U.field('Amount X', sub(bytes, 0, 4), amountBin(sub(bytes, 0, 4)), { note: 'binary, in units of the application currency (implicit decimal per 9F44)' }),
      U.field('Amount Y', sub(bytes, 4, 8), amountBin(sub(bytes, 4, 8)), { note: 'binary, in units of the application currency (implicit decimal per 9F44)' }),
    ];
    let n = 0;
    for (let i = 8; i + 1 < bytes.length; i += 2) {
      n++;
      children.push(cvmRuleField('CV Rule ' + n, bytes[i], bytes[i + 1]));
    }
    const out = { value: n + ' CV rule(s)', children: children, note: 'EMV Book 3 Annex C3 (Tables 43-44), Book 4 6.3' };
    if ((bytes.length - 8) % 2) Object.assign(out, err('Odd number of bytes after Amount X/Y; trailing byte ignored'), { children: children });
    return out;
  }

  function decCvmResults(bytes) {
    if (bytes.length !== 3) return err('CVM Results must be 3 bytes');
    const R = { 0: 'Unknown', 1: 'Failed', 2: 'Successful' };
    const performed = (bytes[0] & 0x3F) === 0x3F ? 'No CVM performed' : cvmMethodText(bytes[0]);
    return {
      value: performed + ', ' + cvmCondText(bytes[1]) + ', result: ' + (has(R, bytes[2]) ? R[bytes[2]] : 'RFU'),
      children: [
        U.field('CVM Performed', [bytes[0]], performed + (bytes[0] & 0x40 ? ' (b7: apply succeeding rule)' : '')),
        U.field('CVM Condition', [bytes[1]], cvmCondText(bytes[1])),
        U.field('CVM Result', [bytes[2]], has(R, bytes[2]) ? R[bytes[2]] : 'RFU'),
      ],
      note: 'EMV Book 4 Annex A4 (Table 33): byte 1 = 3F and byte 2 = 00 when no CVM was performed',
    };
  }

  const TCAP_SPEC = [
    [
      { mask: 0x80, text: 'Manual key entry' },
      { mask: 0x40, text: 'Magnetic stripe' },
      { mask: 0x20, text: 'IC with contacts' },
      { mask: 0x1F, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Plaintext PIN for ICC verification' },
      { mask: 0x40, text: 'Enciphered PIN for online verification' },
      { mask: 0x20, text: 'Signature (paper)' },
      { mask: 0x10, text: 'Enciphered PIN for offline verification (RSA ODE)' },
      { mask: 0x08, text: 'No CVM required' },
      { mask: 0x04, text: 'Online biometric' },
      { mask: 0x02, text: 'Offline biometric' },
      { mask: 0x01, text: 'Enciphered PIN for offline verification (ECC ODE)' },
    ],
    [
      { mask: 0x80, text: 'SDA' },
      { mask: 0x40, text: 'DDA' },
      { mask: 0x20, text: 'Card capture' },
      { mask: 0x10, rfu: true },
      { mask: 0x08, text: 'CDA' },
      { mask: 0x04, text: 'XDA' },
      { mask: 0x03, rfu: true },
    ],
  ];
  function decTermCap(bytes) {
    if (bytes.length !== 3) return err('Terminal Capabilities must be 3 bytes');
    return bm(bytes, TCAP_SPEC, { note: 'EMV Book 4 Annex A2 Tables 25-27 (byte 1 card data input, byte 2 CVM, byte 3 security; EMV 4.4 adds biometric, ECC ODE and XDA bits)' });
  }

  const ATCAP_SPEC = [
    [
      { mask: 0x80, text: 'Cash' }, { mask: 0x40, text: 'Goods' }, { mask: 0x20, text: 'Services' },
      { mask: 0x10, text: 'Cashback' }, { mask: 0x08, text: 'Inquiry' }, { mask: 0x04, text: 'Transfer' },
      { mask: 0x02, text: 'Payment' }, { mask: 0x01, text: 'Administrative' },
    ],
    [{ mask: 0x80, text: 'Cash deposit' }, { mask: 0x7F, rfu: true }],
    [
      { mask: 0x80, text: 'Numeric keys' }, { mask: 0x40, text: 'Alphabetic and special characters keys' },
      { mask: 0x20, text: 'Command keys' }, { mask: 0x10, text: 'Function keys' }, { mask: 0x0F, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Print or electronic, attendant' }, { mask: 0x40, text: 'Print or electronic, cardholder' },
      { mask: 0x20, text: 'Display, attendant' }, { mask: 0x10, text: 'Display, cardholder' },
      { mask: 0x0C, rfu: true }, { mask: 0x02, text: 'Code table 10' }, { mask: 0x01, text: 'Code table 9' },
    ],
    [
      { mask: 0x80, text: 'Code table 8' }, { mask: 0x40, text: 'Code table 7' }, { mask: 0x20, text: 'Code table 6' },
      { mask: 0x10, text: 'Code table 5' }, { mask: 0x08, text: 'Code table 4' }, { mask: 0x04, text: 'Code table 3' },
      { mask: 0x02, text: 'Code table 2' }, { mask: 0x01, text: 'Code table 1' },
    ],
  ];
  function decAddTermCap(bytes) {
    if (bytes.length !== 5) return err('Additional Terminal Capabilities must be 5 bytes');
    return bm(bytes, ATCAP_SPEC, { note: 'EMV Book 4 Annex A3 Tables 28-32 (bytes 1-2 transaction type, 3 data input, 4-5 data output; code table n = ISO/IEC 8859-n)' });
  }

  function decTermType(bytes) {
    const d = U.bcd(bytes);
    const OP = { '1': 'Financial institution', '2': 'Merchant', '3': 'Cardholder' };
    const ENV = {
      '1': 'Attended, online only', '2': 'Attended, offline with online capability', '3': 'Attended, offline only',
      '4': 'Unattended, online only', '5': 'Unattended, offline with online capability', '6': 'Unattended, offline only',
    };
    if (bytes.length !== 1 || !has(OP, d[0]) || !has(ENV, d[1])) return err('Unknown terminal type ' + d + ' (EMV Book 4 Annex A1)', { value: d });
    const out = { value: d + ': ' + OP[d[0]] + ' operated, ' + ENV[d[1]], note: 'EMV Book 4 Annex A1' };
    if (d[0] === '3' && '123'.indexOf(d[1]) >= 0) { out.severity = 'warn'; out.note += '; cardholder operated terminals are unattended (34-36)'; }
    if ('456'.indexOf(d[1]) >= 0 && d[0] === '1') out.note += '; an ATM when Additional Terminal Capabilities (9F40) byte 1 has the Cash bit';
    return out;
  }

  const TXN_TYPES = {
    '00': 'Goods and services (purchase)', '01': 'Cash (withdrawal / cash advance)', '02': 'Debit adjustment',
    '03': 'Cheque guarantee', '04': 'Cheque verification', '09': 'Goods and services with cash disbursement (purchase with cashback)',
    '20': 'Returns (refund)', '21': 'Deposits', '22': 'Credit adjustment', '30': 'Available funds inquiry',
    '31': 'Balance inquiry', '40': 'Cardholder accounts transfer', '50': 'Payment (ISO 8583:1993)',
  };
  function decTxnType(bytes) {
    const d = U.bcd(bytes);
    return { value: d + (has(TXN_TYPES, d) ? ': ' + TXN_TYPES[d] : ': not a common value'), note: 'First two digits of the ISO 8583:1987 Processing Code' };
  }

  const CID_SPEC = [[
    { mask: 0xC0, text: 'Cryptogram type', values: { 0x00: 'AAC (decline)', 0x40: 'TC (approve offline)', 0x80: 'ARQC (go online)', 0xC0: 'RFU' } },
    { mask: 0x30, text: 'Payment system-specific cryptogram' },
    { mask: 0x08, text: 'Advice required' },
    { mask: 0x07, text: 'Reason/advice code', values: { 0: 'No information given', 1: 'Service not allowed', 2: 'PIN Try Limit exceeded', 3: 'Issuer authentication failed', 4: 'RFU', 5: 'RFU', 6: 'RFU', 7: 'RFU' } },
  ]];
  function decCid(bytes) {
    if (bytes.length !== 1) return err('CID must be 1 byte');
    const f = bm(bytes, CID_SPEC, { note: 'EMV Book 3 Table 15' });
    const t = { 0x00: 'AAC', 0x40: 'TC', 0x80: 'ARQC', 0xC0: 'RFU' }[bytes[0] & 0xC0];
    f.value = t + (bytes[0] & 0x08 ? ', advice required' : '') + ((bytes[0] & 0x07) ? ', reason: ' + CID_SPEC[0][3].values[bytes[0] & 0x07] : '');
    return f;
  }

  const TTQ_SPEC = [
    [
      { mask: 0x80, text: 'Mag-stripe mode supported' },
      { mask: 0x40, rfu: true },
      { mask: 0x20, text: 'EMV mode supported' },
      { mask: 0x10, text: 'EMV contact chip supported' },
      { mask: 0x08, text: 'Offline-only reader' },
      { mask: 0x04, text: 'Online PIN supported' },
      { mask: 0x02, text: 'Signature supported' },
      { mask: 0x01, text: 'Offline Data Authentication for Online Authorizations supported' },
    ],
    [
      { mask: 0x80, text: 'Online cryptogram required' },
      { mask: 0x40, text: 'CVM required' },
      { mask: 0x20, text: '(Contact chip) Offline PIN supported' },
      { mask: 0x1F, rfu: true },
    ],
    [
      { mask: 0x80, text: 'Issuer Update Processing supported' },
      { mask: 0x40, text: 'Consumer Device CVM supported' },
      { mask: 0x3F, rfu: true },
    ],
    [{ mask: 0xFF, rfu: true }],
  ];
  function decTtq(bytes) {
    if (bytes.length !== 4) return err('TTQ must be 4 bytes');
    return bm(bytes, TTQ_SPEC, { note: 'EMV Contactless Book A Table 5-4 (Entry Point copy) and Book C-3 Annex A (Visa); kernels may use 9F66 differently' });
  }

  const CTQ_SPEC = [
    [
      { mask: 0x80, text: 'Online PIN required' },
      { mask: 0x40, text: 'Signature required' },
      { mask: 0x20, text: 'Go online if Offline Data Authentication fails and reader is online capable' },
      { mask: 0x10, text: 'Switch interface if Offline Data Authentication fails and reader supports contact chip' },
      { mask: 0x08, text: 'Go online if application expired' },
      { mask: 0x04, text: 'Switch interface for cash transactions' },
      { mask: 0x02, text: 'Switch interface for cashback transactions' },
      { mask: 0x01, text: 'Not valid for contactless ATM transactions (VCPS)' },
    ],
    [
      { mask: 0x80, text: 'Consumer Device CVM performed' },
      { mask: 0x40, text: 'Card supports Issuer Update Processing at the POS' },
      { mask: 0x3F, rfu: true },
    ],
  ];
  function decCtq(bytes) {
    if (bytes.length !== 2) return err('CTQ must be 2 bytes');
    return bm(bytes, CTQ_SPEC, { note: 'EMV Contactless Book C-3 (Visa). In Kernel 2 (C-2) tag 9F6C is Mag-stripe Application Version Number (Card).' });
  }

  function decFfiOrThirdParty(bytes) {
    if (bytes.length === 4) {
      const ver = bytes[0] >> 5;
      const FF = { 0: 'Standard card', 1: 'Mini card', 2: 'Non-card form factor', 3: 'Consumer mobile phone', 4: 'Wrist-worn device' };
      const ff = bytes[0] & 0x1F;
      const spec = [
        [
          { mask: 0xE0, text: 'Version number', values: { 0x00: '0', 0x20: '1', 0x40: '2', 0x60: '3', 0x80: '4', 0xA0: '5', 0xC0: '6', 0xE0: '7' } },
          { mask: 0x1F, text: 'Form factor', values: { 0: FF[0], 1: FF[1], 2: FF[2], 3: FF[3], 4: FF[4] } },
        ],
        [
          { mask: 0x80, text: 'Passcode capable' }, { mask: 0x40, text: 'Signature panel' }, { mask: 0x20, text: 'Hologram' },
          { mask: 0x10, text: 'CVV2' }, { mask: 0x08, text: 'Two-way messaging' }, { mask: 0x04, text: 'Cloud based payment credentials' },
          { mask: 0x02, text: 'Biometric cardholder verification capability' }, { mask: 0x01, rfu: true },
        ],
        [{ mask: 0xFF, rfu: true }],
        [{ mask: 0xF0, rfu: true }, { mask: 0x0F, text: 'Payment transaction technology', values: { 0: 'Proximity contactless (ISO/IEC 14443, incl. NFC)' } }],
      ];
      const f = bm(bytes, spec, { note: 'Visa Form Factor Indicator (C-3 / VCPS). In Kernel 2 (Mastercard) tag 9F6E is Third Party Data.' });
      f.value = (has(FF, ff) ? FF[ff] : 'Form factor ' + ff) + ', version ' + ver + (f.value !== 'no bits set' ? '; ' + f.value : '');
      return f;
    }
    if (bytes.length >= 5) {
      const ch = [U.field('Country Code', sub(bytes, 0, 2), countryText(U.bcd(sub(bytes, 0, 2))))];
      ch.push(U.field('Unique Identifier', sub(bytes, 2, 4)));
      let p = 4;
      if (!(bytes[2] & 0x80) && bytes.length >= 6) {
        ch.push(U.field('Device Type', sub(bytes, 4, 6), U.ascii(sub(bytes, 4, 6))));
        p = 6;
      }
      if (p < bytes.length) ch.push(U.field('Proprietary Data', sub(bytes, p)));
      return { value: 'Third Party Data (Kernel 2)', children: ch, note: 'EMV Contactless Book C-2 (Mastercard). 4-byte values are Visa Form Factor Indicator.' };
    }
    return err('Unexpected length for 9F6E (Visa FFI is 4 bytes, Mastercard Third Party Data is 5-32 bytes)');
  }

  function decScriptResults(bytes) {
    if (bytes.length % 5) return err('Issuer Script Results must be a multiple of 5 bytes');
    const R = { 0: 'Script not performed', 1: 'Script processing failed', 2: 'Script processing successful' };
    const ch = [];
    for (let i = 0; i < bytes.length; i += 5) {
      const r = bytes[i] >> 4;
      const seq = bytes[i] & 0x0F;
      const seqText = seq === 0 ? 'not specified' : seq === 0x0F ? '15 or above' : String(seq);
      ch.push(U.field('Script ' + (i / 5 + 1), sub(bytes, i, i + 5),
        (has(R, r) ? R[r] : 'RFU (' + r + ')') + '; failing command sequence: ' + seqText + '; Script Identifier ' + U.hex(sub(bytes, i + 1, i + 5))));
    }
    return { value: ch.length + ' script result(s)', children: ch, note: 'EMV Book 4 Annex A5' };
  }

  const POS_ENTRY = {
    '00': 'Unknown / unspecified', '01': 'Manual (key entry)', '02': 'Magnetic stripe read (track data may not be complete)',
    '03': 'Bar code', '04': 'OCR', '05': 'Integrated circuit card read (contact chip)', '07': 'Contactless chip (EMV mode)',
    '10': 'Credential on file', '79': 'Chip card, PAN entered manually (fallback)', '80': 'Magnetic stripe fallback from chip',
    '81': 'PAN entered via e-commerce', '90': 'Magnetic stripe read, full track data', '91': 'Contactless magnetic stripe (mag-stripe mode)',
    '95': 'Integrated circuit card read, CVV data may be unreliable',
  };
  function decPosEntry(bytes) {
    const d = U.bcd(bytes);
    return { value: d + (has(POS_ENTRY, d) ? ': ' + POS_ENTRY[d] : ''), note: 'ISO 8583 DE 22 positions 1-2; values beyond 01/02/05/90 are network specific' };
  }

  function decVersion(bytes) {
    return { value: U.hex(bytes) + ' (' + U.uint(bytes) + ')', note: 'Value assigned by the payment system (e.g. Visa 008C, Mastercard 0002)' };
  }

  function decCodeTable(bytes) {
    const d = U.bcd(bytes);
    const n = parseInt(d, 10);
    if (!(n >= 1 && n <= 10)) return err('Issuer Code Table Index must be 01..10', { value: d });
    return { value: d + ': ISO/IEC 8859-' + n };
  }

  function decPriority(bytes) {
    if (bytes.length !== 1) return err('Application Priority Indicator must be 1 byte');
    const p = bytes[0] & 0x0F;
    const spec = [[
      { mask: 0x80, text: 'Application cannot be selected without confirmation of cardholder' },
      { mask: 0x70, rfu: true },
      { mask: 0x0F, text: 'Priority', values: (function () { const v = { 0: 'No priority assigned' }; for (let i = 1; i < 16; i++) v[i] = String(i) + (i === 1 ? ' (highest)' : ''); return v; })() },
    ]];
    const f = bm(bytes, spec, { note: 'EMV Book 1 12.2.3' });
    f.value = (p ? 'Priority ' + p : 'No priority assigned') + (bytes[0] & 0x80 ? ', cardholder confirmation required' : '');
    return f;
  }

  function decSfi(bytes) {
    if (bytes.length !== 1) return err('SFI must be 1 byte');
    const s = bytes[0] & 0x1F;
    const range = s >= 1 && s <= 10 ? 'governed by EMV' : s <= 20 ? 'payment system specific' : s <= 30 ? 'issuer specific' : 'invalid';
    const out = { value: 'SFI ' + s + ' (' + range + ')' };
    if (bytes[0] & 0xE0 || s === 0 || s === 31) Object.assign(out, err('SFI must be 1..30 with b8-b6 = 0'), { value: out.value });
    return out;
  }

  const ARC = {
    Y1: 'Offline approved', Z1: 'Offline declined', Y2: 'Approval (after card-initiated referral)',
    Z2: 'Decline (after card-initiated referral)', Y3: 'Unable to go online, offline approved', Z3: 'Unable to go online, offline declined',
    '00': 'Approved', '01': 'Refer to card issuer', '02': 'Refer to card issuer, special condition', '03': 'Invalid merchant',
    '04': 'Pick up card', '05': 'Do not honour', '06': 'Error', '07': 'Pick up card, special condition', '08': 'Honour with identification',
    '10': 'Approved for partial amount', '11': 'Approved (VIP)', '12': 'Invalid transaction', '13': 'Invalid amount',
    '14': 'Invalid card number', '15': 'No such issuer', '30': 'Format error', '41': 'Lost card, pick up', '43': 'Stolen card, pick up',
    '51': 'Insufficient funds', '54': 'Expired card', '55': 'Incorrect PIN', '57': 'Transaction not permitted to cardholder',
    '58': 'Transaction not permitted to terminal', '59': 'Suspected fraud', '61': 'Exceeds withdrawal amount limit',
    '62': 'Restricted card', '63': 'Security violation', '65': 'Exceeds withdrawal frequency limit', '75': 'Allowable number of PIN tries exceeded',
    '91': 'Issuer or switch inoperative', '96': 'System malfunction',
  };
  function decArc(bytes) {
    const s = U.ascii(bytes);
    return {
      value: s + (has(ARC, s) ? ': ' + ARC[s] : ''),
      note: /^[YZ][123]$/.test(s) ? 'Terminal-generated code (EMV Book 4 Annex A6)' : 'Issuer response code (ISO 8583 DE 39; network specific)',
    };
  }

  function decKernelId(bytes) {
    if (!bytes.length) return err('Empty Kernel Identifier');
    const type = bytes[0] >> 6;
    const short = bytes[0] & 0x3F;
    const TYPES = { 0: 'International kernel', 1: 'RFU', 2: 'Domestic kernel, EMVCo format', 3: 'Domestic kernel, proprietary format' };
    const K = { 0: 'Default kernel', 1: 'Kernel 1 (some JCB/Visa cards)', 2: 'Kernel 2 (Mastercard)', 3: 'Kernel 3 (Visa)', 4: 'Kernel 4 (American Express)', 5: 'Kernel 5 (JCB)', 6: 'Kernel 6 (Discover)', 7: 'Kernel 7 (UnionPay)', 8: 'Kernel 8 (EMVCo)' };
    const ch = [U.field('Kernel Type', null, TYPES[type]), U.field('Short Kernel ID', null, String(short) + (type === 0 && has(K, short) ? ': ' + K[short] : ''))];
    if (type >= 2 && bytes.length >= 3) ch.push(U.field('Extended Kernel ID', sub(bytes, 1, 3)));
    return { value: (type === 0 && has(K, short) ? K[short] : TYPES[type] + ' ' + short), children: ch, note: 'EMV Contactless Book B 3.3.2' };
  }

  // Directory entry (61, PPSE / PSE record): the elements that application selection uses.
  // Returns null when the value is not TLV. Used by the 61 decoder and the trace links (linkDirectories).
  function dirEntryInfo(bytes) {
    let nodes;
    try { nodes = Codec.decodeTlv(bytes, { strict: true }); } catch (e) { return null; }
    const get = (t) => { const n = nodes.find((x) => x.tag === t); return n ? Codec.hexToBytes(n.value || '') : null; };
    const aid = get('4F'); const ddf = get('9D'); const label = get('50'); const prio = get('87');
    const kid = get('9F2A'); const ext = get('9F29'); const pref = get('9F12');
    return {
      aid: aid ? U.hex(aid) : null,
      ddf: ddf ? U.hex(ddf) : null,
      label: label ? U.ascii(label) : null,
      pref: pref ? U.ascii(pref) : null,
      prio: prio && prio.length === 1 ? prio[0] & 0x0F : null,
      confirm: !!(prio && prio.length === 1 && prio[0] & 0x80),
      kernel: kid && kid.length && kid.length !== 2 ? decKernelId(kid).value : kid ? U.hex(kid) : null,
      ext: ext ? U.hex(ext) : null,
    };
  }
  function dirEntryText(e) {
    const parts = [];
    if (e.aid) { const m = aidName(e.aid); parts.push(e.aid + (m ? ' (' + m.name + ')' : '')); }
    else if (e.ddf) parts.push('DDF ' + e.ddf);
    else parts.push('no ADF Name (4F)');
    if (e.label != null) parts.push('"' + e.label + '"');
    if (e.pref != null) parts.push('preferred name "' + e.pref + '"');
    parts.push(e.prio ? 'priority ' + e.prio : 'no priority');
    if (e.confirm) parts.push('cardholder confirmation required');
    if (e.kernel) parts.push(e.kernel);
    if (e.ext) parts.push('extended selection ' + e.ext);
    return parts.join(', ');
  }
  function decDirEntry(bytes) {
    const e = dirEntryInfo(bytes);
    if (!e) return null; // the core shows the TLV error
    const out = { value: dirEntryText(e), note: 'Directory entry: EMV Book 1 12.2.3 (PSE), EMV Contactless Book B 3.3 (PPSE)' };
    if (!e.aid && !e.ddf) { out.severity = 'warn'; out.note = 'A directory entry carries the ADF Name (4F), or the DDF Name (9D) in a PSE. ' + out.note; }
    return out;
  }

  function currencyText(d) {
    const c = d.length === 4 ? d.slice(1) : d;
    return has(CURRENCIES, c) ? c + ' ' + CURRENCIES[c][0] + ' (' + CURRENCIES[c][1] + ')' : c + ' (unknown ISO 4217 code)';
  }
  function countryText(d) {
    const c = d.length === 4 ? d.slice(1) : d;
    return has(COUNTRIES, c) ? c + ' ' + COUNTRIES[c] : c + ' (unknown ISO 3166 code)';
  }
  function decCurrency(bytes) {
    if (bytes.length !== 2) return err('Currency code is n3 in 2 bytes');
    return { value: currencyText(U.bcd(bytes)) };
  }
  function decCountry(bytes) {
    if (bytes.length !== 2) return err('Country code is n3 in 2 bytes');
    return { value: countryText(U.bcd(bytes)) };
  }

  function decLanguage(bytes) {
    const s = U.ascii(bytes);
    const parts = [];
    for (let i = 0; i + 1 < s.length; i += 2) {
      const c = s.slice(i, i + 2).toLowerCase();
      parts.push(c + (has(LANGUAGES, c) ? ' (' + LANGUAGES[c] + ')' : ''));
    }
    return { value: parts.join(', '), note: 'ISO 639-1 codes in order of preference' };
  }

  function decAmountN(bytes) {
    const d = U.bcd(bytes);
    if (!/^\d+$/.test(d)) return err('Amount must be BCD digits', { value: d });
    const n = d.replace(/^0+(?=\d{3})/, '');
    const s = n.length < 3 ? n.padStart(3, '0') : n;
    return { value: s.slice(0, -2) + '.' + s.slice(-2), note: 'n12; shown with 2 decimals; the actual exponent is the Transaction Currency Exponent (5F36)' };
  }

  function decBinNum(bytes) { return { value: String(U.uint(bytes)) }; }

  function decDate(bytes) {
    const d = U.bcd(bytes);
    if (bytes.length !== 3 || !/^\d{6}$/.test(d)) return err('Date must be n6 YYMMDD', { value: d });
    const m = +d.slice(2, 4); const dd = +d.slice(4, 6);
    const out = { value: U.bcdDate(bytes) };
    if (m < 1 || m > 12 || dd < 1 || dd > 31) Object.assign(out, err('Invalid month/day'), { value: out.value });
    return out;
  }
  function decTime(bytes) {
    const d = U.bcd(bytes);
    if (bytes.length !== 3 || !/^\d{6}$/.test(d)) return err('Time must be n6 HHMMSS', { value: d });
    return { value: d.slice(0, 2) + ':' + d.slice(2, 4) + ':' + d.slice(4, 6) };
  }

  function decPan(bytes) {
    const pan = U.cn(bytes);
    const out = { value: pan };
    const note = panNote(pan);
    if (note) out.note = note;
    if (note && note.indexOf('FAILED') >= 0) out.severity = 'warn';
    return out;
  }

  const SVC1 = {
    '1': 'International interchange OK', '2': 'International interchange OK, use IC (chip) where feasible',
    '5': 'National interchange only except under bilateral agreement',
    '6': 'National interchange only except under bilateral agreement, use IC (chip) where feasible',
    '7': 'No interchange except under bilateral agreement (closed loop)', '9': 'Test',
  };
  const SVC2 = { '0': 'Normal authorization', '2': 'Contact issuer via online means', '4': 'Contact issuer via online means except under bilateral agreement' };
  const SVC3 = {
    '0': 'No restrictions, PIN required', '1': 'No restrictions', '2': 'Goods and services only (no cash)',
    '3': 'ATM only, PIN required', '4': 'Cash only', '5': 'Goods and services only (no cash), PIN required',
    '6': 'No restrictions, use PIN where feasible', '7': 'Goods and services only (no cash), use PIN where feasible',
  };
  function serviceCodeField(sc, hexStr) {
    const f = U.field('Service Code', hexStr, sc);
    if (!/^\d{3}$/.test(sc)) return Object.assign(f, err('Service code must be 3 digits'));
    f.children = [
      U.field('Digit 1 (interchange / technology)', null, sc[0] + ': ' + (SVC1[sc[0]] || 'RFU')),
      U.field('Digit 2 (authorization processing)', null, sc[1] + ': ' + (SVC2[sc[1]] || 'RFU')),
      U.field('Digit 3 (allowed services / PIN)', null, sc[2] + ': ' + (SVC3[sc[2]] || 'RFU')),
    ];
    f.note = 'ISO/IEC 7813';
    return f;
  }
  function decServiceCode(bytes) {
    const d = U.bcd(bytes).replace(/^0(?=\d{3}$)/, '');
    const f = serviceCodeField(d);
    delete f.name;
    return f;
  }

  function expiryYYMM(s) {
    if (!/^\d{4}$/.test(s)) return s;
    return '20' + s.slice(0, 2) + '-' + s.slice(2, 4);
  }

  function decTrack2(bytes) {
    const s = U.trimTrailing(U.bcd(bytes), 'F');
    const i = s.indexOf('D');
    if (i < 0) return err('No field separator D found in Track 2 Equivalent Data', { value: s });
    const pan = s.slice(0, i);
    const rest = s.slice(i + 1);
    const ch = [U.field('PAN', null, pan, panNote(pan) ? { note: panNote(pan) } : undefined), U.field('Field Separator', null, 'D')];
    if (rest.length >= 4) ch.push(U.field('Expiration Date (YYMM)', null, rest.slice(0, 4) + ' (' + expiryYYMM(rest.slice(0, 4)) + ')'));
    if (rest.length >= 7) ch.push(serviceCodeField(rest.slice(4, 7)));
    if (rest.length > 7) ch.push(U.field('Discretionary Data', null, rest.slice(7)));
    const out = { value: pan + ' exp ' + expiryYYMM(rest.slice(0, 4)) + (rest.length >= 7 ? ' svc ' + rest.slice(4, 7) : ''), children: ch };
    if (pan.length > 19) Object.assign(out, err('PAN longer than 19 digits'), { children: ch, value: out.value });
    if (rest.length < 7) Object.assign(out, err('Track 2 truncated (expiry/service code missing)'), { children: ch, value: out.value });
    return out;
  }

  function decTrack1(bytes) {
    const s = U.ascii(bytes);
    const parts = s.split('^');
    if (parts.length < 3) return err('Track 1 needs two ^ separators', { value: s });
    const fc = parts[0][0];
    const pan = parts[0].slice(1);
    const rest = parts.slice(2).join('^');
    const ch = [
      U.field('Format Code', null, fc + (fc === 'B' ? ' (bank / financial)' : '')),
      U.field('PAN', null, pan, panNote(pan) ? { note: panNote(pan) } : undefined),
      U.field('Name', null, parts[1].trim()),
    ];
    if (rest.length >= 4) ch.push(U.field('Expiration Date (YYMM)', null, rest.slice(0, 4) + ' (' + expiryYYMM(rest.slice(0, 4)) + ')'));
    if (rest.length >= 7) ch.push(serviceCodeField(rest.slice(4, 7)));
    if (rest.length > 7) ch.push(U.field('Discretionary Data', null, rest.slice(7)));
    const out = { value: s, children: ch, note: 'ISO/IEC 7813 Track 1 format' };
    if (fc !== 'B') { out.severity = 'warn'; out.note += '; format code is not B'; }
    return out;
  }

  // AFL
  function decAfl(bytes) {
    if (!bytes.length || bytes.length % 4) return err('AFL length must be a non-zero multiple of 4');
    const ch = [];
    let records = 0, odaRecords = 0;
    for (let i = 0; i < bytes.length; i += 4) {
      const sfi = bytes[i] >> 3;
      const first = bytes[i + 1]; const last = bytes[i + 2]; const oda = bytes[i + 3];
      const f = U.field('AFL entry ' + (i / 4 + 1), sub(bytes, i, i + 4),
        'SFI ' + sfi + ', records ' + first + (last !== first ? '-' + last : '') + ', ' + oda + ' record(s) for offline data authentication');
      f.children = [
        U.field('SFI', [bytes[i]], String(sfi) + ' (READ RECORD P2 = ' + hx((sfi << 3) | 4) + ')'),
        U.field('First record', [first], String(first)),
        U.field('Last record', [last], String(last)),
        U.field('Records involved in offline data authentication', [oda], String(oda)),
      ];
      const problems = [];
      if (bytes[i] & 0x07) problems.push('byte 1 b3-b1 must be 0');
      if (sfi < 1 || sfi > 30) problems.push('SFI must be 1..30');
      if (first === 0) problems.push('first record must not be 0');
      if (last < first) problems.push('last record < first record');
      if (oda > last - first + 1) problems.push('ODA record count exceeds number of records');
      if (problems.length) { f.severity = 'error'; f.note = problems.join('; '); }
      else {
        // One child per record, marked (non-enumerable aflRecord) so a trace can link it to its READ RECORD.
        for (let rec = first; rec <= last; rec++) {
          const isOda = rec < first + oda;
          const r = U.field('SFI ' + sfi + ' record ' + rec, null, aflOdaText(isOda));
          Object.defineProperty(r, 'aflRecord', { value: { entry: i / 4 + 1, sfi: sfi, rec: rec, oda: isOda, first: first, last: last }, enumerable: false, configurable: true });
          f.children.push(r);
          records++;
          if (isOda) odaRecords++;
        }
      }
      ch.push(f);
    }
    return { value: aflSummary(ch.length, records, odaRecords), children: ch, note: 'EMV Book 3 10.2' };
  }
  function aflOdaText(isOda) { return 'used for offline data authentication: ' + (isOda ? 'yes' : 'no'); }
  function aflSummary(entries, records, oda) {
    return entries + ' entr' + (entries === 1 ? 'y' : 'ies') + ', ' + records + ' record' + (records === 1 ? '' : 's') + ', ' + oda + ' for ODA';
  }

  // DOL
  function parseDol(bytes) {
    const items = [];
    let p = 0;
    while (p < bytes.length) {
      const t = readTag(bytes, p);
      if (!t || t.next >= bytes.length) return { items: items, error: 'Truncated DOL entry at offset ' + p };
      items.push({ tag: t.tag, length: bytes[t.next], offset: p, end: t.next + 1 });
      p = t.next + 1;
    }
    return { items: items };
  }
  function decDol(bytes, ctx) {
    const r = parseDol(bytes);
    let total = 0;
    const ch = r.items.map(function (it) {
      total += it.length;
      const def = lookup(ctx, it.tag);
      const f = U.field(def ? def.name : 'Unknown tag', sub(bytes, it.offset, it.end), 'length ' + it.length, { tag: it.tag });
      if (def && def.constructed) { f.severity = 'warn'; f.note = 'Constructed tag in a DOL (EMV Book 3 5.4: not allowed)'; }
      else { const ln = dolLenNote(it.tag, it.length); if (ln) f.note = ln; }
      return f;
    });
    const out = { value: ch.length + ' data object(s), ' + total + ' bytes of related data', children: ch, note: 'EMV Book 3 5.4' };
    if (r.error) Object.assign(out, err(r.error), { children: ch, value: out.value });
    return out;
  }

  // Split DOL-related data according to a DOL (when the DOL is known)
  function splitDolData(dolBytes, data, ctx) {
    const r = parseDol(dolBytes);
    const ch = [];
    let p = 0;
    for (const it of r.items) {
      if (p + it.length > data.length) { ch.push(U.field('Missing ' + it.tag, null, null, err('Data shorter than DOL'))); break; }
      ch.push(describeElement(ctx, it.tag, sub(data, p, p + it.length)));
      p += it.length;
    }
    if (p < data.length) ch.push(U.field('Extra data', sub(data, p), null, { severity: 'warn', note: 'Data longer than DOL' }));
    return ch;
  }

  // Issuer Application Data
  const VISA_CVR_SPEC = [
    [
      { mask: 0xC0, text: 'AC returned in second GENERATE AC', values: { 0x00: 'AAC', 0x40: 'TC', 0x80: 'Second GENERATE AC not requested', 0xC0: 'RFU' } },
      { mask: 0x30, text: 'AC returned in first GENERATE AC', values: { 0x00: 'AAC', 0x10: 'TC', 0x20: 'ARQC', 0x30: 'RFU' } },
      { mask: 0x08, text: 'Issuer authentication performed and failed' },
      { mask: 0x04, text: 'Offline PIN verification performed' },
      { mask: 0x02, text: 'Offline PIN verification failed' },
      { mask: 0x01, text: 'Unable to go online' },
    ],
    [
      { mask: 0x80, text: 'Last online transaction not completed' },
      { mask: 0x40, text: 'PIN Try Limit exceeded' },
      { mask: 0x20, text: 'Exceeded velocity checking counters' },
      { mask: 0x10, text: 'New card' },
      { mask: 0x08, text: 'Issuer authentication failure on last online transaction' },
      { mask: 0x04, text: 'Issuer authentication not performed after online authorization' },
      { mask: 0x02, text: 'Application blocked by card because PIN Try Limit exceeded' },
      { mask: 0x01, text: 'Offline static data authentication failed on last transaction and transaction declined offline' },
    ],
    [
      { mask: 0xF0, text: 'Number of issuer script commands processed on last transaction' },
      { mask: 0x08, text: 'Issuer script processing failed' },
      { mask: 0x04, text: 'Offline dynamic data authentication failed on last transaction and transaction declined offline' },
      { mask: 0x02, text: 'Offline dynamic data authentication performed' },
      { mask: 0x01, rfu: true },
    ],
  ];
  const MC_CVR_SPEC = [
    [
      { mask: 0xC0, text: 'AC returned in second GENERATE AC', values: { 0x00: 'AAC', 0x40: 'TC', 0x80: 'Second GENERATE AC not requested', 0xC0: 'RFU' } },
      { mask: 0x30, text: 'AC returned in first GENERATE AC', values: { 0x00: 'AAC', 0x10: 'TC', 0x20: 'ARQC', 0x30: 'RFU' } },
      { mask: 0x08, text: 'Date check failed' },
      { mask: 0x04, text: 'Offline PIN verification performed' },
      { mask: 0x02, text: 'Offline encrypted PIN verification performed' },
      { mask: 0x01, text: 'Offline PIN verification successful' },
    ],
    [
      { mask: 0x80, text: 'DDA returned' },
      { mask: 0x40, text: 'Combined DDA/AC generation returned in first GENERATE AC' },
      { mask: 0x20, text: 'Combined DDA/AC generation returned in second GENERATE AC' },
      { mask: 0x10, text: 'Issuer authentication performed' },
      { mask: 0x08, text: 'CIAC-Default skipped on CAT3' },
      { mask: 0x07, text: 'Proprietary / version specific (not decoded here)' },
    ],
    [
      { mask: 0x80, text: 'Lower consecutive offline limit exceeded' },
      { mask: 0x40, text: 'Upper consecutive offline limit exceeded' },
      { mask: 0x20, text: 'Lower cumulative offline limit exceeded' },
      { mask: 0x10, text: 'Upper cumulative offline limit exceeded' },
      { mask: 0x08, text: 'Go online on next transaction was set' },
      { mask: 0x04, text: 'Unable to go online' },
      { mask: 0x03, text: 'Proprietary / version specific (not decoded here)' },
    ],
    [
      { mask: 0xF0, text: 'Number of successfully processed issuer script commands containing secure messaging' },
      { mask: 0x08, text: 'Issuer script processing failed' },
      { mask: 0x04, text: 'Offline data authentication failed on previous transaction' },
      { mask: 0x03, text: 'Proprietary / version specific (not decoded here)' },
    ],
    [
      { mask: 0xF0, text: 'Low order nibble of PIN Try Counter' },
      { mask: 0x08, text: 'Last online transaction not completed' },
      { mask: 0x07, text: 'Proprietary / version specific (not decoded here)' },
    ],
    [
      { mask: 0x80, text: 'Match found in additional check table' },
      { mask: 0x40, text: 'No match found in additional check table' },
      { mask: 0x3F, text: 'Proprietary / version specific (not decoded here)' },
    ],
  ];

  // EMV Common Core Definitions CVR (EMV Book 3 Annex C7.3), 5 bytes, IAD Format A.
  const CCD_CVR_SPEC = [
    [
      { mask: 0xC0, text: 'AC returned in second GENERATE AC', values: { 0x00: 'AAC', 0x40: 'TC', 0x80: 'Second GENERATE AC not requested', 0xC0: 'RFU' } },
      { mask: 0x30, text: 'AC returned in first GENERATE AC', values: { 0x00: 'AAC', 0x10: 'TC', 0x20: 'ARQC', 0x30: 'RFU' } },
      { mask: 0x08, text: 'CDA performed' },
      { mask: 0x04, text: 'Offline DDA performed' },
      { mask: 0x02, text: 'Issuer authentication not performed' },
      { mask: 0x01, text: 'Issuer authentication failed' },
    ],
    [
      { mask: 0xF0, text: 'Low order nibble of PIN Try Counter' },
      { mask: 0x08, text: 'Offline PIN verification performed' },
      { mask: 0x04, text: 'Offline PIN verification performed and PIN not successfully verified' },
      { mask: 0x02, text: 'PIN Try Limit exceeded' },
      { mask: 0x01, text: 'Last online transaction not completed' },
    ],
    [
      { mask: 0x80, text: 'Lower offline transaction count limit exceeded' },
      { mask: 0x40, text: 'Upper offline transaction count limit exceeded' },
      { mask: 0x20, text: 'Lower cumulative offline amount limit exceeded' },
      { mask: 0x10, text: 'Upper cumulative offline amount limit exceeded' },
      { mask: 0x08, text: 'Issuer-discretionary bit 1' },
      { mask: 0x04, text: 'Issuer-discretionary bit 2' },
      { mask: 0x02, text: 'Issuer-discretionary bit 3' },
      { mask: 0x01, text: 'Issuer-discretionary bit 4' },
    ],
    [
      { mask: 0xF0, text: 'Number of issuer script commands containing secure messaging processed' },
      { mask: 0x08, text: 'Issuer script processing failed' },
      { mask: 0x04, text: 'Offline data authentication failed on previous transaction' },
      { mask: 0x02, text: 'Go online on next transaction was set' },
      { mask: 0x01, text: 'Unable to go online' },
    ],
    [{ mask: 0xFF, rfu: true }],
  ];

  // Visa Cryptogram Version Numbers (byte 3 of IAD format 0/1/3, byte 2 of format 2).
  const VISA_CVN = {
    0x0A: 'CVN 10: VIS 1.4/1.5 cryptogram, Triple DES with the card unique key (no session key)',
    0x0C: 'CVN 12 (Visa)',
    0x11: 'CVN 17: qVSDC (contactless) cryptogram with reduced input data',
    0x12: 'CVN 18: VIS 1.5 cryptogram with EMV common session key derivation',
    0x22: "CVN '22': IAD format 2 (VIS 1.6, 32-byte IAD)",
  };
  function visaCvnShort(b) { return VISA_CVN[b] && b !== 0x22 ? VISA_CVN[b].split(':')[0] + " ('" + hx(b) + "')" : "CVN '" + hx(b) + "'"; }
  function visaCvnText(b) { return VISA_CVN[b] || ("CVN '" + hx(b) + "' (" + b + ' decimal)'); }

  function decIad(bytes) {
    const n = bytes.length;
    if (n >= 7 && bytes[0] === 0x06 && bytes[3] === 0x03) {
      const cvr = U.bitmapField('Card Verification Results (CVR)', sub(bytes, 4, 7), VISA_CVR_SPEC, { note: 'CVR length byte 03 + 3 bytes (VIS 1.5 / VCPS)' });
      const ch = [
        U.field('Length', [bytes[0]], '6 (Visa discretionary data)'),
        U.field('Derivation Key Index', [bytes[1]], hx(bytes[1])),
        U.field('Cryptogram Version Number', [bytes[2]], visaCvnText(bytes[2]), { note: 'Visa CVNs are usually quoted in decimal (0A = CVN 10, 11 = CVN 17, 12 = CVN 18)' }),
        U.field('CVR length', [bytes[3]], '3'),
        cvr,
      ];
      if (n > 7) {
        const idd = sub(bytes, 7);
        ch.push(U.field('Issuer Discretionary Data', idd, idd.length && idd[0] + 1 === idd.length ? 'length ' + idd[0] : null));
      }
      return { value: 'Visa IAD format 0/1/3, ' + visaCvnShort(bytes[2]), children: ch, note: 'Layout per Visa VIS / VCPS (heuristic detection: byte 1 = 06, byte 4 = 03)' };
    }
    if (n === 32 && bytes[0] === 0x0F && bytes[16] === 0x0F && (bytes[1] & 0xF0) === 0xA0) {
      // EMV Common Core Definitions, IAD Format A (EMV Book 3 Annex C7).
      const cv = bytes[1] & 0x0F;
      const cvText = { 5: 'Triple DES (CCD CVN 5)', 6: 'AES (CCD CVN 6)' }[cv] || 'cryptogram version ' + cv + ' (RFU / not CCD-defined)';
      return {
        value: 'EMV CCD IAD Format A, ' + cvText,
        children: [
          U.field('Length', [bytes[0]], '15 (EMV-defined part)'),
          U.field('Common Core Identifier', [bytes[1]], 'Format A, ' + cvText, { note: 'b8-b5 = A: IAD Format A; b4-b1: cryptogram version' }),
          U.field('Derivation Key Index', [bytes[2]], null),
          U.bitmapField('Card Verification Results (CVR)', sub(bytes, 3, 8), CCD_CVR_SPEC, { note: 'EMV Book 3 Annex C7.3' }),
          U.field('Counter bytes', sub(bytes, 8, 16), null, { note: 'Issuer-defined counters' }),
          U.field('Issuer Discretionary Data length', [bytes[16]], '15'),
          U.field('Issuer Discretionary Data', sub(bytes, 17), null),
        ],
        note: 'EMV Book 3 Annex C7 (heuristic detection: 32 bytes, bytes 1 and 17 = 0F, CCI Ax).',
      };
    }
    if (n === 32 && bytes[0] === 0x1F) {
      return {
        value: 'Visa IAD format ' + (bytes[1] >> 4) + ', ' + visaCvnShort(bytes[1]),
        children: [
          U.field('Length', [bytes[0]], '31'),
          U.field('Cryptogram Version Number', [bytes[1]], visaCvnText(bytes[1]), { note: 'High nibble = IAD format (2 or 4)' }),
          U.field('Derivation Key Index', [bytes[2]]),
          U.field('Card Verification Results (CVR)', sub(bytes, 3, 8), null, { note: 'Visa format 2/4 CVR (5 bytes); bit layout is Visa specific and not decoded here' }),
          U.field('Issuer data', sub(bytes, 8), null, { note: 'Counters / issuer discretionary data (Visa format 2/4); not decoded' }),
        ],
        note: 'Visa 32-byte IAD (heuristic detection: 32 bytes, byte 1 = 1F)',
      };
    }
    if ((n === 18 || n === 26 || n === 34) && (bytes[1] & 0xF0) === 0x10) {
      return {
        value: "Mastercard M/Chip IAD, CVN '" + hx(bytes[1]) + "'",
        children: [
          U.field('Key Derivation Index', [bytes[0]]),
          U.field('Cryptogram Version Number', [bytes[1]], "CVN '" + hx(bytes[1]) + "'"),
          U.bitmapField('Card Verification Results (CVR)', sub(bytes, 2, 8), MC_CVR_SPEC, { note: 'M/Chip 4 CVR; only well-known bits decoded' }),
          U.field('DAC / ICC Dynamic Number', sub(bytes, 8, 10)),
          U.field('Counters', sub(bytes, 10, 18), null, { note: 'Plaintext or encrypted counters (M/Chip)' }),
        ].concat(n > 18 ? [U.field('Additional data', sub(bytes, 18))] : []),
        note: 'Layout per Mastercard M/Chip (heuristic detection: length 18/26/34, CVN 1x)',
      };
    }
    return { value: n + ' bytes, payment system specific', note: 'EMV Book 3: proprietary application data for transmission to the issuer' };
  }

  function decAsciiSafe(bytes) {
    return { value: U.ascii(bytes) };
  }

  function decLogEntry(bytes) {
    if (bytes.length !== 2) return err('Log Entry must be 2 bytes');
    const out = { value: 'SFI ' + bytes[0] + ', ' + bytes[1] + ' record(s)', note: 'EMV Book 3 Annex D Table 53 (cyclic transaction log file, read with READ RECORD; record 1 = most recent)' };
    if (bytes[0] < 11 || bytes[0] > 30) { out.severity = 'warn'; out.note += '; the log SFI must be 11-30'; }
    return out;
  }

  function decTagList(bytes, ctx) {
    const ch = [];
    let p = 0;
    while (p < bytes.length) {
      const t = readTag(bytes, p);
      if (!t) { ch.push(U.field('Truncated', sub(bytes, p), null, err('Truncated tag'))); break; }
      const def = lookup(ctx, t.tag);
      ch.push(U.field(def ? def.name : 'Unknown tag', t.tag, null, { tag: t.tag }));
      p = t.next;
    }
    return { value: ch.map(function (c) { return c.tag; }).join(' '), children: ch };
  }

  function decAsrpd(bytes) {
    const ch = [];
    let p = 0;
    while (p + 3 <= bytes.length) {
      const l = bytes[p + 2];
      const end = Math.min(bytes.length, p + 3 + l);
      ch.push(U.field('Entry ID ' + U.hex(sub(bytes, p, p + 2)), sub(bytes, p, end), 'length ' + l, end - p - 3 < l ? err('Truncated') : undefined));
      p = end;
    }
    return { value: ch.length + ' entr' + (ch.length === 1 ? 'y' : 'ies'), children: ch, note: 'EMV Book B; IDs registered by EMVCo' };
  }

  function decAci(bytes) {
    if (bytes.length !== 3) return null;
    const spec = [
      [{ mask: 0xF0, text: 'ACI version number' }, { mask: 0x0F, text: 'Data storage version number' }],
      [{ mask: 0xF8, rfu: true }, { mask: 0x04, text: 'Support for field off detection' }, { mask: 0x02, text: 'Support for balance reading' }, { mask: 0x01, text: 'CDA indicator: CDA supported over TC, ARQC and AAC' }],
      [{ mask: 0xFF, text: 'SDS scheme indicator' }],
    ];
    return bm(bytes, spec, { note: 'Application Capabilities Information (EMV Contactless Book C-2)' });
  }
  function dec9F5D(bytes) {
    if (bytes.length === 3) return decAci(bytes);
    if (bytes.length === 6) return Object.assign(decAmountN(bytes), { note: 'Available Offline Spending Amount (Visa, C-3), n12' });
    return { value: U.hex(bytes) };
  }

  function dec9F66(bytes) {
    if (bytes.length === 4) return decTtq(bytes);
    if (bytes.length === 2) return { value: 'PUNATC(Track2) bitmap ' + U.hex(bytes), note: 'Kernel 2 mag-stripe: positions of UN/ATC digits in Track 2 discretionary data' };
    return err('9F66 is TTQ (4 bytes, Visa) or PUNATC(Track2) (2 bytes, Kernel 2)');
  }

  function dec9F69(bytes, ctx) {
    if (bytes.length >= 7 && bytes[0] === 0x01) {
      return {
        value: 'Card Authentication Related Data (Visa fDDA)',
        children: [
          U.field('fDDA Version Number', [bytes[0]]),
          U.field('Card Unpredictable Number', sub(bytes, 1, 5)),
          Object.assign(U.field('Card Transaction Qualifiers', sub(bytes, 5, 7)), decCtq(sub(bytes, 5, 7))),
        ].concat(bytes.length > 7 ? [U.field('Additional data', sub(bytes, 7))] : []),
      };
    }
    const d = decDol(bytes, ctx);
    d.note = 'UDOL (Kernel 2, EMV Contactless Book C-2)';
    return d;
  }

  function decDsSummary(bytes) { return { value: U.hex(bytes) }; }

  // Generic tag 80 (response template format 1)
  function decFormat1(bytes, ctx) {
    const ins = ctx && ctx.command ? ctx.command.ins : null;
    const ch = format1Children(ins, bytes, ctx);
    if (ch) return { value: format1Title(ins), children: ch };
    return { value: bytes.length + ' bytes', note: 'Response Message Template Format 1: content depends on the command (GPO: AIP+AFL; GENERATE AC: CID+ATC+AC+IAD; INTERNAL AUTHENTICATE: SDAD)' };
  }

  function format1Title(ins) {
    return { 0xA8: 'GPO response (AIP + AFL)', 0xAE: 'GENERATE AC response (CID, ATC, AC, IAD)', 0x88: 'Signed Dynamic Application Data', 0xEA: 'Relay resistance data' }[ins] || '';
  }

  function format1Children(ins, v, ctx) {
    if (ins === 0xA8) {
      if (v.length < 2) return [U.field('Data', v, null, err('GPO format 1 needs at least AIP (2 bytes)'))];
      const aip = Object.assign(U.field('Application Interchange Profile', sub(v, 0, 2), null, { tag: '82' }), decAip(sub(v, 0, 2)));
      const ch = [aip];
      if (v.length > 2) ch.push(Object.assign(U.field('Application File Locator', sub(v, 2), null, { tag: '94' }), decAfl(sub(v, 2))));
      return ch;
    }
    if (ins === 0xAE) {
      if (v.length < 11) return [U.field('Data', v, null, err('GENERATE AC format 1 needs CID (1) + ATC (2) + AC (8)'))];
      const ch = [
        Object.assign(U.field('Cryptogram Information Data', sub(v, 0, 1), null, { tag: '9F27' }), decCid(sub(v, 0, 1))),
        U.field('Application Transaction Counter', sub(v, 1, 3), String(U.uint(sub(v, 1, 3))), { tag: '9F36' }),
        U.field('Application Cryptogram', sub(v, 3, 11), null, { tag: '9F26' }),
      ];
      if (v.length > 11) {
        if (v.length > 43) ch.push(U.field('Issuer Application Data', sub(v, 11), null, Object.assign({ tag: '9F10' }, err('IAD longer than 32 bytes'))));
        else ch.push(Object.assign(U.field('Issuer Application Data', sub(v, 11), null, { tag: '9F10' }), decIad(sub(v, 11))));
      }
      return ch;
    }
    if (ins === 0x88) {
      return [U.field('Signed Dynamic Application Data', v, v.length + ' bytes', { tag: '9F4B', note: 'Recover with the ICC Public Key (EMV Book 2 6.5)' })];
    }
    if (ins === 0xEA) {
      if (v.length !== 10) return [U.field('Data', v, null, err('EXCHANGE RELAY RESISTANCE DATA response should be 10 bytes'))];
      return [
        U.field('Device Relay Resistance Entropy', sub(v, 0, 4), null, { tag: 'DF8302' }),
        U.field('Min Time For Processing Relay Resistance APDU', sub(v, 4, 6), U.uint(sub(v, 4, 6)) * 100 + ' us', { tag: 'DF8303' }),
        U.field('Max Time For Processing Relay Resistance APDU', sub(v, 6, 8), U.uint(sub(v, 6, 8)) * 100 + ' us', { tag: 'DF8304' }),
        U.field('Device Estimated Transmission Time For Relay Resistance R-APDU', sub(v, 8, 10), U.uint(sub(v, 8, 10)) * 100 + ' us', { tag: 'DF8305' }),
      ];
    }
    return null;
  }



  // User interface standard messages and statuses (EMV Contactless Book A 9.2, Table 9-5).
  const UI_MESSAGES = {
    0x03: 'Approved', 0x07: 'Not authorised', 0x09: 'Please enter your PIN', 0x0F: 'Processing error',
    0x10: 'Remove card', 0x14: 'Welcome', 0x15: 'Present card', 0x16: 'Processing',
    0x17: 'Card read OK, remove card', 0x18: 'Please insert or swipe card', 0x19: 'Please present one card only',
    0x1A: 'Approved, please sign', 0x1B: 'Authorising, please wait', 0x1C: 'Insert, swipe or try another card',
    0x1D: 'Please insert card', 0x1E: '[no message displayed]', 0xFF: 'N/A (no message)',
  };
  const UI_STATUS = { 0x00: 'Not ready', 0x01: 'Idle', 0x02: 'Ready to read', 0x03: 'Processing', 0x04: 'Card read successfully', 0x05: 'Processing error', 0xFF: 'N/A' };

  // User Interface Request Data (Kernel 2 DF8116, 22 bytes); fields per Book A Table 7-1, layout per Book C-2.
  function decUird(bytes) {
    const H = function (b) { return U.hex([b]); };
    if (bytes.length !== 22) return err('User Interface Request Data is 22 bytes (Kernel 2)');
    const m = bytes[0];
    const st = bytes[1];
    const vq = bytes[13] >> 4;
    const ch = [
      U.field('Message Identifier', [m], H(m) + ': ' + (has(UI_MESSAGES, m) ? UI_MESSAGES[m] : 'not a Book A standard message'), has(UI_MESSAGES, m) ? undefined : { severity: 'warn' }),
      U.field('Status', [st], H(st) + ': ' + (has(UI_STATUS, st) ? UI_STATUS[st] : 'unknown'), has(UI_STATUS, st) ? undefined : { severity: 'warn' }),
      U.field('Hold Time', sub(bytes, 2, 5), (parseInt(U.bcd(sub(bytes, 2, 5)), 10) * 100) + ' ms', { note: 'n6, units of 100 ms' }),
      U.field('Language Preference', sub(bytes, 5, 13), U.ascii(sub(bytes, 5, 13)).replace(/\0/g, '').replace(/\./g, '').trim() || 'none'),
      U.field('Value Qualifier', [bytes[13]], vq === 1 ? 'Amount' : vq === 2 ? 'Balance' : vq === 0 ? 'None' : 'RFU'),
      U.field('Value', sub(bytes, 14, 20), U.bcd(sub(bytes, 14, 20)).replace(/^0+(?=\d)/, ''), { note: 'n12' }),
      U.field('Currency Code', sub(bytes, 20, 22), currencyText(U.bcd(sub(bytes, 20, 22)))),
    ];
    return { value: (has(UI_MESSAGES, m) ? UI_MESSAGES[m] : H(m)) + ' / ' + (has(UI_STATUS, st) ? UI_STATUS[st] : H(st)), children: ch, note: 'EMV Contactless Book A 7.1 and 9; layout from Book C-2' };
  }

  // ---------------------------------------------------------------- EMV Contactless Book B (Entry Point)

  // Kernel Identifier-Terminal (96): bytes 1-3 as the Kernel Identifier, byte 4 Kernel 8 flags (Book B Table 3-7).
  function decKernelIdTerminal(bytes) {
    if (bytes.length !== 8) return err('Kernel Identifier-Terminal is 8 bytes (Book B Annex A)');
    const k = decKernelId(sub(bytes, 0, 3));
    const ch = [U.field('Kernel Identifier (bytes 1-3)', sub(bytes, 0, 3), k.value, { children: k.children })];
    ch.push(U.bitmapField('Byte 4: Kernel 8 support', [bytes[3]], [[
      { mask: 0x80, text: 'Kernel 8 supported by the reader' },
      { mask: 0x40, text: 'Kernel 8 supported for this AID and transaction type' },
      { mask: 0x3F, rfu: true },
    ]], { note: 'Book B Table 3-7' }));
    const rfu = sub(bytes, 4, 8);
    ch.push(U.field('Bytes 5-8', rfu, rfu.some(function (b) { return b !== 0; }) ? 'RFU (should be 00)' : 'RFU', rfu.some(function (b) { return b !== 0; }) ? { severity: 'warn' } : undefined));
    return { value: k.value + ((bytes[3] & 0x80) ? '; reader supports Kernel 8' : ''), children: ch, note: 'Kernel chosen by Entry Point for the transaction (Book B 3.3.x, Table 3-7)' };
  }

  const TERMINAL_CATEGORIES = { '0001': 'Transit gate', '0002': 'Loyalty' };
  const POI_IDS = { '0001': 'Terminal Category', '0002': 'Transit Operator ID' };

  // POI Information (8B): ID (2 bytes) L (1 byte) V entries; IDs are not BER-TLV tags (Book B Annex A.1).
  function poiEntries(bytes, from) {
    const ch = [];
    let p = from || 0;
    while (p < bytes.length) {
      if (p + 3 > bytes.length) { ch.push(U.field('Trailing bytes', sub(bytes, p, bytes.length), null, err('Incomplete POI Information entry (ID L V)'))); break; }
      const id = U.hex(sub(bytes, p, p + 2));
      const l = bytes[p + 2];
      const end = p + 3 + l;
      if (end > bytes.length) { ch.push(U.field('POI ' + id, sub(bytes, p, bytes.length), null, err('Length ' + l + ' runs past the end'))); break; }
      const v = sub(bytes, p + 3, end);
      let value = U.hex(v);
      let extra;
      if (id === '0001') {
        value = has(TERMINAL_CATEGORIES, U.hex(v)) ? U.hex(v) + ': ' + TERMINAL_CATEGORIES[U.hex(v)] : U.hex(v) + ': RFU';
        if (l !== 2) extra = { severity: 'warn', note: 'Terminal Category is 2 bytes' };
      } else if (id === '0002' && l !== 3) extra = { severity: 'warn', note: 'Transit Operator ID is 3 bytes' };
      ch.push(U.field((has(POI_IDS, id) ? POI_IDS[id] : 'POI Information ID') + ' (' + id + ')', sub(bytes, p, end), value, extra));
      p = end;
    }
    return ch;
  }
  function decPoiInfo(bytes) {
    if (bytes.length > 64) return err('POI Information is at most 64 bytes');
    const ch = poiEntries(bytes);
    return { value: ch.length + ' entr' + (ch.length === 1 ? 'y' : 'ies'), children: ch, note: 'Book B Annex A.1; IDs assigned by EMVCo' };
  }
  function decTerminalCategories(bytes) {
    if (bytes.length % 2) return err('Terminal Categories Supported List is a list of 2-byte categories');
    const ch = [];
    for (let p = 0; p < bytes.length; p += 2) {
      const c = U.hex(sub(bytes, p, p + 2));
      ch.push(U.field('Terminal Category ' + (p / 2 + 1), sub(bytes, p, p + 2), c + ': ' + (has(TERMINAL_CATEGORIES, c) ? TERMINAL_CATEGORIES[c] : 'RFU')));
    }
    return { value: ch.map(function (f) { return f.value.split(': ')[1]; }).join(', ') || 'empty', children: ch, note: 'Categories the card supports for SEND POI INFORMATION (Book B Table A-2)' };
  }

  // SDOL (9F3F) from an earlier SELECT PPSE response in the trace, for SEND POI INFORMATION.
  function findInHistory(ctx, tag) {
    const h = ctx && ctx.history;
    if (!h) return null;
    for (let i = h.length - 1; i >= 0; i--) {
      const r = h[i] && h[i].response;
      if (!r || r.length < 3) continue;
      let nodes = null;
      try { nodes = Codec.decodeTlv(r.subarray(0, r.length - 2)); } catch (e) { continue; }
      const stack = nodes.slice();
      while (stack.length) {
        const n = stack.shift();
        if (n.tag === tag) return Codec.hexToBytes(n.value);
        if (n.children) Array.prototype.push.apply(stack, n.children);
      }
    }
    return null;
  }

  // ---------------------------------------------------------------- EMV 4.4 Books 1-4 additions

  const B1 = 'EMV Book 1';
  const B2 = 'EMV Book 2';

  // Account Type (Book 3 Annex G, Table 56)
  const ACCOUNT_TYPES = { '00': 'Default - unspecified', '10': 'Savings', '20': 'Cheque/debit', '30': 'Credit' };
  function decAccountType(b) {
    const d = U.bcd(b);
    if (has(ACCOUNT_TYPES, d)) return { value: d + ': ' + ACCOUNT_TYPES[d], note: 'EMV Book 3 Annex G' };
    return { value: d + ': RFU', severity: 'warn', note: 'EMV Book 3 Annex G: only 00, 10, 20 and 30 are defined' };
  }

  // Merchant Category Code (ISO 18245): a few common codes plus the ISO range groups.
  const MCC = {
    '4111': 'Commuter transport, ferries', '4112': 'Passenger railways', '4121': 'Taxicabs and limousines', '4131': 'Bus lines',
    '4784': 'Tolls and bridge fees', '4814': 'Telecommunication services', '4829': 'Wire transfers / money orders', '4900': 'Utilities',
    '5045': 'Computers and peripherals', '5311': 'Department stores', '5411': 'Grocery stores, supermarkets', '5499': 'Miscellaneous food stores',
    '5541': 'Service stations', '5542': 'Automated fuel dispensers', '5691': "Men's and women's clothing", '5732': 'Electronics stores',
    '5812': 'Eating places, restaurants', '5813': 'Bars, taverns, night clubs', '5814': 'Fast food restaurants', '5912': 'Drug stores, pharmacies',
    '5942': 'Book stores', '5999': 'Miscellaneous and specialty retail', '6010': 'Financial institutions: manual cash disbursements',
    '6011': 'Financial institutions: automated cash disbursements (ATM)', '6012': 'Financial institutions: merchandise and services',
    '6051': 'Non-financial institutions: quasi-cash', '6300': 'Insurance', '7011': 'Hotels, motels, resorts', '7230': 'Beauty and barber shops',
    '7399': 'Business services', '7523': 'Parking lots and garages', '7832': 'Motion picture theatres', '7995': 'Betting, gambling',
    '8011': 'Doctors', '8021': 'Dentists', '8062': 'Hospitals', '8220': 'Colleges, universities', '8398': 'Charitable organisations',
    '9211': 'Court costs', '9222': 'Fines', '9311': 'Tax payments', '9399': 'Government services', '9402': 'Postal services',
  };
  const MCC_RANGES = [
    [1, 1499, 'Agricultural services'], [1500, 2999, 'Contracted services'], [3000, 3299, 'Airlines'], [3300, 3499, 'Car rental'],
    [3500, 3999, 'Lodging'], [4000, 4799, 'Transportation services'], [4800, 4999, 'Utility services'], [5000, 5599, 'Retail outlets'],
    [5600, 5699, 'Clothing stores'], [5700, 7299, 'Miscellaneous stores'], [7300, 7999, 'Business services'],
    [8000, 8999, 'Professional services and membership organisations'], [9000, 9999, 'Government services'],
  ];
  function decMcc(b) {
    const d = U.bcd(b);
    if (!/^\d{4}$/.test(d)) return err('Merchant Category Code is n4 (2 bytes BCD)', { value: d });
    if (has(MCC, d)) return { value: d + ': ' + MCC[d], note: 'ISO 18245' };
    const n = parseInt(d, 10);
    const r = MCC_RANGES.filter(function (x) { return n >= x[0] && n <= x[1]; })[0];
    return { value: d + (r ? ' (' + r[2] + ' range)' : ''), note: 'ISO 18245; individual codes are assigned by ISO 18245 and the payment systems' };
  }

  // RSA public key exponent (Book 2 B2.1: only 3 and 2^16 + 1 are allowed)
  function decExponent(b) {
    if (!b.length) return err('Empty exponent');
    const n = U.uint(b);
    if (n === 3 && (b.length === 1 || b.length === 3)) return { value: '3' };
    if (n === 65537 && b.length === 3) return { value: '65537 (2^16 + 1)' };
    return { value: b.length <= 6 ? String(n) : '0x' + U.hex(b), severity: 'warn', note: 'EMV Book 2 B2.1 allows only the exponents 3 and 2^16 + 1 (1 or 3 bytes)' };
  }

  function decRemainder(what) {
    return function (b) {
      return { value: b.length + ' byte(s)', note: 'Rightmost bytes of the ' + what + ' modulus that do not fit in its certificate (EMV Book 2 5.1 / 6.1); only present when the modulus is longer than the space in the certificate' };
    };
  }

  function decCaIndex(b) {
    if (b.length !== 1) return err('CA Public Key Index is 1 byte');
    return { value: hx(b[0]) + ' (' + b[0] + ')', note: 'Selects, with the RID of the AID, the Certification Authority public key held by the terminal (EMV Book 2 5.1, 6.1; Book 3 Annex A1)' };
  }

  // Hash algorithm and algorithm suite indicators (Book 2 B2.3 Table 47, B2.4 Tables 48-49, B3)
  const HASH_ALGS = { 0x01: 'SHA-1', 0x02: 'SHA-256', 0x03: 'SHA-512', 0x04: 'SHA-3 256 (assigned)', 0x05: 'SHA-3 512 (assigned)', 0x80: 'SM3' };
  const HASH_LEN = { 0x01: 20, 0x02: 32, 0x03: 64, 0x04: 32, 0x05: 64, 0x80: 32 };
  const SIG_SUITES = {
    0x10: ['EC-SDSA, SHA-256, P-256', 32, 64], 0x11: ['EC-SDSA, SHA-512, P-521', 66, 130],
    0x12: ['EC-SDSA, SHA-3 256, P-256 (assigned)', 32, 64], 0x13: ['EC-SDSA, SHA-3 512, P-521 (assigned)', 66, 130],
    0x80: ['SM2-DSA, SM3, SM2-P256', 32, 64],
  };
  const ODE_SUITES = { 0x00: ['P-256, DH, EtM with AES', 32], 0x01: ['P-521, DH, EtM with AES', 66], 0x88: ['SM2-P256, DH, EtM with SM4', 32] };
  function suiteText(t, b) { return t[b] ? "'" + hx(b) + "' " + t[b][0] : "'" + hx(b) + "' (unknown or proprietary)"; }

  function bcdField(name, b, fmt) {
    const d = U.bcd(b);
    return U.field(name, b, fmt ? fmt(d) : d);
  }
  function yyyymmdd(d) { return /^\d{8}$/.test(d) ? d.slice(0, 4) + '-' + d.slice(4, 6) + '-' + d.slice(6, 8) : d; }

  // Layout of the data recovered from an RSA certificate or signature (shown as a description; the
  // recovery needs the signer's public key, which a decoder does not have).
  function rsaLayout(title, rows, n) {
    return U.field('Recovered data layout (' + title + ')', null, 'after RSA recovery with the ' + rows.key + ' public key', {
      children: rows.items.map(function (r) { return U.field(r[0], null, r[1] + (r[2] ? ': ' + r[2] : '')); }),
      note: 'Fields of the recovered data, in order; N = ' + n + ' bytes (this value\'s length = the signer\'s modulus length)',
    });
  }
  const ISSUER_CERT_RSA = { key: 'Certification Authority', items: [
    ['Recovered Data Header', '1 byte', "'6A'"], ['Certificate Format', '1 byte', "'02'"],
    ['Issuer Identifier', '4 bytes cn 8', 'leftmost 3-8 PAN digits, F padded'], ['Certificate Expiration Date', '2 bytes n4', 'MMYY'],
    ['Certificate Serial Number', '3 bytes'], ['Hash Algorithm Indicator', '1 byte', "'01' = SHA-1"],
    ['Issuer Public Key Algorithm Indicator', '1 byte', "'01' = RSA"], ['Issuer Public Key Length', '1 byte', 'modulus length NI'],
    ['Issuer Public Key Exponent Length', '1 byte'], ['Issuer Public Key or its leftmost digits', 'N - 36 bytes', "padded with 'BB' when shorter"],
    ['Hash Result', '20 bytes'], ['Recovered Data Trailer', '1 byte', "'BC'"],
  ] };
  const ICC_CERT_RSA = { key: 'Issuer', items: [
    ['Recovered Data Header', '1 byte', "'6A'"], ['Certificate Format', '1 byte', "'04'"],
    ['Application PAN', '10 bytes cn 20', 'F padded'], ['Certificate Expiration Date', '2 bytes n4', 'MMYY'],
    ['Certificate Serial Number', '3 bytes'], ['Hash Algorithm Indicator', '1 byte', "'01' = SHA-1"],
    ['Public Key Algorithm Indicator', '1 byte', "'01' = RSA"], ['Public Key Length', '1 byte', 'modulus length'],
    ['Public Key Exponent Length', '1 byte'], ['Public Key or its leftmost digits', 'N - 42 bytes', "padded with 'BB' when shorter"],
    ['Hash Result', '20 bytes'], ['Recovered Data Trailer', '1 byte', "'BC'"],
  ] };
  const SSAD_RSA = { key: 'Issuer', items: [
    ['Recovered Data Header', '1 byte', "'6A'"], ['Signed Data Format', '1 byte', "'03'"], ['Hash Algorithm Indicator', '1 byte', "'01' = SHA-1"],
    ['Data Authentication Code', '2 bytes', 'issuer assigned, see 9F45'], ['Pad Pattern', 'N - 26 bytes', "'BB'"],
    ['Hash Result', '20 bytes', 'over the static data to be authenticated'], ['Recovered Data Trailer', '1 byte', "'BC'"],
  ] };
  const SDAD_RSA = { key: 'ICC', items: [
    ['Recovered Data Header', '1 byte', "'6A'"], ['Signed Data Format', '1 byte', "'05'"], ['Hash Algorithm Indicator', '1 byte', "'01' = SHA-1"],
    ['ICC Dynamic Data Length', '1 byte', 'LDD'], ['ICC Dynamic Data', 'LDD bytes', 'DDA: starts with ICC Dynamic Number length + number; CDA: also CID (1), cryptogram (8), Transaction Data Hash Code (20)'],
    ['Pad Pattern', 'N - LDD - 25 bytes', "'BB'"], ['Hash Result', '20 bytes'], ['Recovered Data Trailer', '1 byte', "'BC'"],
  ] };

  function rsaOpaque(b, layout, what, extra) {
    const out = {
      value: b.length + ' bytes (RSA, ' + (b.length * 8) + '-bit signer modulus)',
      children: [rsaLayout(what, layout, b.length)],
      note: extra || '',
    };
    if (b.length > 248) { out.severity = 'warn'; out.note = (out.note ? out.note + '; ' : '') + 'longer than the largest modulus EMV allows (248 bytes, Book 2 Table 43)'; }
    if (!out.note) delete out.note;
    return out;
  }

  // ECC Issuer Public Key Certificate (Book 2 12.3, Table 35): plain fields followed by the signature.
  function eccIssuerCert(b) {
    const ch = [];
    let p = 0;
    function take(name, n, fmt) {
      if (p + n > b.length) { ch.push(U.field(name, sub(b, p), null, err('Truncated'))); p = b.length; return null; }
      const v = sub(b, p, p + n);
      p += n;
      ch.push(fmt ? fmt(name, v) : U.field(name, v));
      return v;
    }
    take('Issuer Certificate Format', 1, function (n, v) { return U.field(n, v, "'12' (ECC issuer certificate)"); });
    take('Issuer Certificate Encoding', 1, function (n, v) { return U.field(n, v, v[0] === 0 ? "'00'" : hx(v[0]), v[0] ? { severity: 'warn', note: "Always '00' in this version" } : undefined); });
    take('Issuer Identifier', 5, function (n, v) { return U.field(n, v, U.cn(v)); });
    const suite = take('Issuer Public Key Algorithm Suite Indicator', 1, function (n, v) { return U.field(n, v, suiteText(SIG_SUITES, v[0])); });
    take('Issuer Certificate Expiration Date', 4, function (n, v) { return bcdField(n, v, yyyymmdd); });
    take('Issuer Certificate Serial Number', 3);
    take('RID', 5, function (n, v) { const m = aidName(U.hex(v)); return U.field(n, v, m ? m.name : U.hex(v)); });
    take('Certification Authority Public Key Index', 1);
    const s = suite && SIG_SUITES[suite[0]];
    const nField = s ? s[1] : 32;
    take('Issuer Public Key (x-coordinate)', nField);
    if (p < b.length) ch.push(U.field('Issuer Public Key Certificate Signature', sub(b, p), (b.length - p) + ' bytes', { note: 'Signature over the fields above, verified with the CA public key' }));
    const out = { value: 'ECC issuer certificate' + (s ? ', ' + s[0] : ''), children: ch, note: 'EMV Book 2 12.3 Table 35 (XDA / ECC)' };
    if (ch.some(function (c) { return c.severity === 'error'; })) out.severity = 'error';
    return out;
  }

  // ECC ICC Public Key Certificate (Book 2 12.4, Table 36): 9F46 (signature suite) or 9F2D (ODE suite).
  function eccIccCert(b, ode) {
    const ch = [];
    let p = 0;
    function take(name, n, fmt) {
      if (p + n > b.length) { ch.push(U.field(name, sub(b, p), null, err('Truncated'))); p = b.length; return null; }
      const v = sub(b, p, p + n);
      p += n;
      ch.push(fmt ? fmt(name, v) : U.field(name, v));
      return v;
    }
    const table = ode ? ODE_SUITES : SIG_SUITES;
    take('ICC Certificate Format', 1, function (n, v) { return U.field(n, v, "'14' (ECC ICC certificate)"); });
    take('ICC Certificate Encoding', 1, function (n, v) { return U.field(n, v, v[0] === 0 ? "'00'" : hx(v[0]), v[0] ? { severity: 'warn', note: "Always '00' in this version" } : undefined); });
    const suite = take('ICC Public Key Algorithm Suite Indicator', 1, function (n, v) { return U.field(n, v, suiteText(table, v[0]), { note: ode ? 'ODE (encryption) suite, Book 2 Table 49' : 'Signature suite, Book 2 Table 48' }); });
    take('ICC Certificate Expiration Date', 4, function (n, v) { return bcdField(n, v, yyyymmdd); });
    take('ICC Certificate Expiration Time', 2, function (n, v) { return bcdField(n, v, function (d) { return /^\d{4}$/.test(d) ? d.slice(0, 2) + ':' + d.slice(2) + ' UTC' : d; }); });
    take('ICC Certificate Serial Number', 6);
    take('ICCD Hash Encoding', 1, function (n, v) { return U.field(n, v, v[0] === 0 ? "'00' (TLV encoding of the input)" : hx(v[0])); });
    const ha = take('ICCD Hash Algorithm Indicator', 1, function (n, v) { return U.field(n, v, HASH_ALGS[v[0]] || 'unknown'); });
    take('ICCD Hash', ha && HASH_LEN[ha[0]] ? HASH_LEN[ha[0]] : 32);
    const s = suite && table[suite[0]];
    take('ICC Public Key (x-coordinate)', s ? s[1] : 32);
    if (p < b.length) ch.push(U.field('ICC Public Key Certificate Signature', sub(b, p), (b.length - p) + ' bytes', { note: 'Signature over the fields above, verified with the issuer public key' }));
    const out = { value: 'ECC ICC certificate' + (s ? ', ' + s[0] : ''), children: ch, note: 'EMV Book 2 12.4 Table 36 (' + (ode ? 'ODE' : 'XDA') + ')' };
    if (ch.some(function (c) { return c.severity === 'error'; })) out.severity = 'error';
    return out;
  }

  // An RSA certificate is enciphered, so its first byte is arbitrary: take the ECC layout only when
  // the format byte, the suite and the exact length all fit.
  function looksEccIssuer(b) {
    const s = b.length > 7 && b[0] === 0x12 ? SIG_SUITES[b[7]] : null;
    return !!s && b.length === 21 + s[1] + s[2];
  }
  function looksEccIcc(b, ode) {
    if (b.length < 20 || b[0] !== 0x14) return false;
    const s = (ode ? ODE_SUITES : SIG_SUITES)[b[2]];
    const h = HASH_LEN[b[16]];
    if (!s || !h) return false;
    const nsig = b.length - 17 - h - s[1];
    return nsig === 64 || nsig === 130;
  }
  function decIssuerCert(b) {
    if (looksEccIssuer(b)) return eccIssuerCert(b);
    return rsaOpaque(b, ISSUER_CERT_RSA, 'Book 2 Table 6 / Table 13', 'Signed by the CA key selected by 8F and the RID; an ECC certificate starts with \'12\' (Book 2 Table 35)');
  }
  function decIccCert(ode) {
    return function (b) {
      if (looksEccIcc(b, ode)) return eccIccCert(b, ode);
      return rsaOpaque(b, ICC_CERT_RSA, ode ? 'Book 2 Table 23 (PIN encipherment key)' : 'Book 2 Table 14', 'Signed by the issuer key; an ECC certificate starts with \'14\' (Book 2 Table 36)');
    };
  }
  function decSsad(b) { return rsaOpaque(b, SSAD_RSA, 'Book 2 Table 7', 'SDA: signed by the issuer key over the AFL records marked for ODA (and 9F4A)'); }
  function decSdad(b) {
    if (b[0] === 0x15 && (b.length === 65 || b.length === 131)) {
      return {
        value: 'XDA signature (' + (b.length - 1) + ' bytes)',
        children: [U.field('Signed Data Format', sub(b, 0, 1), "'15' (XDA)"), U.field('Digital Signature (r, s)', sub(b, 1), (b.length - 1) + ' bytes')],
        note: 'EMV Book 2 12.5 Table 38',
      };
    }
    return rsaOpaque(b, SDAD_RSA, 'Book 2 Tables 17 / 22', 'DDA / CDA: signed by the ICC key; an XDA signature starts with \'15\' (Book 2 Table 38)');
  }
  function decDac(b) {
    if (b.length !== 2) return err('Data Authentication Code is 2 bytes');
    return { value: U.hex(b), note: 'Issuer-assigned code recovered from the Signed Static Application Data during SDA (EMV Book 2 5.4)' };
  }
  function decIccDynNum(b) {
    const out = { value: U.hex(b), note: 'Time-variant number from the ICC, part of the signed dynamic data (EMV Book 2 6.5 / Table 19)' };
    if (b.length < 2 || b.length > 8) Object.assign(out, err('ICC Dynamic Number is 2-8 bytes'), { value: out.value });
    return out;
  }
  function decTcHash(b) {
    if (b.length !== 20) return err('TC Hash Value is 20 bytes (SHA-1 over the TDOL data)');
    return { value: U.hex(b), note: 'Hash of the TDOL-related data (EMV Book 2 Annex A / Book 3 5.4)' };
  }

  // Biometric Terminal Capabilities (Book 4 Annex A7, Tables 36-38)
  const BIO_KINDS = ['Facial', 'Finger', 'Iris', 'Palm', 'Voice'];
  const BIO_TCAP_SPEC = [
    BIO_KINDS.map(function (k, i) { return { mask: 0x80 >> i, text: k + ' biometric for offline verification' }; }).concat([{ mask: 0x07, rfu: true }]),
    BIO_KINDS.map(function (k, i) { return { mask: 0x80 >> i, text: k + ' biometric for online verification' }; }).concat([{ mask: 0x07, rfu: true }]),
    [{ mask: 0xFF, rfu: true }],
  ];
  function decBioTermCap(b) {
    if (b.length !== 3) return err('Biometric Terminal Capabilities is 3 bytes');
    return bm(b, BIO_TCAP_SPEC, { note: 'EMV Book 4 Annex A7 (byte 1 offline, byte 2 online, byte 3 RFU)' });
  }

  // Biometric Type (Book 3 Annex C7 Table 49) and Subtype (Table 50)
  const BIO_TYPES = { '02': 'Facial', '08': 'Finger (fingerprint or finger vein)', '10': 'Iris', '020000': 'Palm', '04': 'Voice' };
  function decBioType(b) {
    const h = U.hex(b);
    return has(BIO_TYPES, h) ? { value: BIO_TYPES[h] } : { value: h + ' (not an EMV biometric type)', severity: 'warn', note: 'EMV Book 3 Table 49' };
  }
  function decBioSubtype(b) {
    if (b.length !== 1) return err('Biometric Subtype is 1 byte');
    const v = b[0];
    if (v === 0) return { value: 'No information given' };
    if (!(v & 0x20)) return { value: hx(v) + ': RFU', severity: 'warn', note: 'EMV Book 3 Table 50' };
    const side = { 1: 'right', 2: 'left' }[v & 0x03] || '';
    const part = (v & 0x40)
      ? { 1: 'palm', 2: 'back of hand', 3: 'wrist' }[(v >> 2) & 0x07]
      : { 0: '', 1: 'thumb', 2: 'index finger', 3: 'middle finger', 4: 'ring finger', 5: 'little finger' }[(v >> 2) & 0x07];
    if (part === undefined) return { value: hx(v) + ': RFU', severity: 'warn', note: 'EMV Book 3 Table 50' };
    const t = [side, part].filter(Boolean).join(' ');
    return { value: t ? t.charAt(0).toUpperCase() + t.slice(1) : 'No meaning (b6 set)', note: 'EMV Book 3 Annex C7 Table 50' };
  }

  // Local TLV naming for biometric templates, whose child tags only have their meaning inside the template.
  function localTlv(bytes, table, ctx) {
    let nodes;
    try { nodes = Codec.decodeTlv(bytes); } catch (e) { return [U.field('TLV error', bytes, null, err(String(e.message || e)))]; }
    return nodes.map(function (n) { return localNode(n, table, ctx); });
  }
  function localNode(n, table, ctx) {
    const v = Codec.hexToBytes(n.value || '');
    const d = has(table, n.tag) ? table[n.tag] : null;
    if (!d) return describeElement(ctx, n.tag, v);
    const f = U.field(d.name, v, null, { tag: n.tag });
    f.source = d.source || B3;
    if (d.decode) {
      const r = d.decode(v, ctx) || {};
      for (const k in r) if (k !== 'name' && k !== 'tag' && k !== 'hex' && r[k] !== undefined) f[k] = r[k];
    } else if (n.children) {
      f.children = n.children.map(function (c) { return localNode(c, d.table || {}, ctx); });
    } else if (d.format === 'ans') {
      f.value = U.ascii(v);
    } else if (v.length) {
      f.value = U.hex(v);
    }
    if (d.len && (v.length < d.len[0] || v.length > d.len[1])) {
      f.severity = f.severity || 'warn';
      f.note = (f.note ? f.note + '; ' : '') + 'expected ' + (d.len[0] === d.len[1] ? d.len[0] : d.len[0] + '-' + d.len[1]) + ' byte(s)';
    }
    return f;
  }
  function L(name, extra) { return Object.assign({ name: name }, extra || {}); }
  const BHT_LEVEL2 = { '87': L('Format Owner', { len: [2, 2] }), '88': L('Format Type', { len: [2, 2] }) };
  const BHT_TAGS = {
    '80': L('Patron Header Version', { len: [2, 2], decode: function (v) { return { value: U.hex(v) + (U.hex(v) === '0101' ? ' (default)' : '') }; } }),
    '90': L('Biometric Solution ID'),
    '81': L('Biometric Type', { len: [1, 3], decode: decBioType }),
    '82': L('Biometric Subtype', { len: [1, 1], decode: decBioSubtype }),
    '83': L('Creation Date and Time', { len: [7, 7], decode: function (v) { const d = U.bcd(v); return { value: /^\d{14}$/.test(d) ? yyyymmdd(d.slice(0, 8)) + ' ' + d.slice(8, 10) + ':' + d.slice(10, 12) + ':' + d.slice(12) : d }; } }),
    '84': L('Creator', { format: 'ans' }),
    '85': L('Validity Period', { len: [8, 8], decode: function (v) { const d = U.bcd(v); return { value: /^\d{16}$/.test(d) ? yyyymmdd(d.slice(0, 8)) + ' to ' + yyyymmdd(d.slice(8)) : d }; } }),
    '86': L('Product Identifier (PID)', { len: [2, 2] }),
    '91': L('Biometric Matching Algorithm Parameters'), 'B1': L('Biometric Matching Algorithm Parameters'),
    '87': L('Format Owner', { len: [2, 2] }), '88': L('Format Type', { len: [2, 2] }),
    'A1': L('Biometric Header Template 1 (level 2)', { table: BHT_LEVEL2 }), 'A2': L('Biometric Header Template 2 (level 2)', { table: BHT_LEVEL2 }),
  };
  const BIT_TAGS = { 'A1': L('Biometric Header Template (BHT)', { table: BHT_TAGS }) };
  function decBit(v, ctx) { return { children: localTlv(v, BIT_TAGS, ctx), note: 'EMV Book 3 Annex C7 Table 48 (CBEFF patron format, ISO/IEC 19785-3)' }; }
  const BIT_GROUP_TAGS = { '02': L('Number of BITs in the group', { len: [1, 1], decode: function (v) { return { value: String(U.uint(v)) }; } }) };
  function decBitGroup(v, ctx) {
    const ch = localTlv(v, BIT_GROUP_TAGS, ctx);
    const out = { children: ch, note: 'EMV Book 3 Annex C8 (Tables 51-52)' };
    const cnt = ch.filter(function (c) { return c.tag === '02'; })[0];
    const bits = ch.filter(function (c) { return c.tag === '7F60'; }).length;
    if (cnt && cnt.value && +cnt.value !== bits) { out.severity = 'warn'; out.note += '; the count says ' + cnt.value + ' but ' + bits + ' BIT(s) follow'; }
    out.value = bits + ' BIT(s)';
    return out;
  }
  function tryTable(word) {
    const t = {};
    BIO_KINDS.forEach(function (k, i) {
      t['DF5' + i] = L(k + ' ' + word, { len: [1, 1], decode: function (v) { return { value: String(U.uint(v)) }; } });
    });
    return t;
  }
  const TRY_COUNTERS = tryTable('Try Counter');
  const PREFERRED = tryTable('Preferred Attempts');
  const BIO_VERIFY_TAGS = {
    '81': L('Biometric Type', { len: [1, 3], decode: decBioType }),
    '90': L('Biometric Solution ID'),
    'DF50': L('Enciphered Biometric Key Seed', { source: B2 }),
    'DF51': L('Enciphered Biometric Data', { source: B2 }),
    'DF52': L('MAC of Enciphered Biometric Data', { len: [8, 8], source: B2 }),
  };

  // Value format checks (Book 3 4.3 data element format conventions; Book 4 Annex B common character set).
  function formatProblem(fmt, b) {
    if (!b.length) return null;
    const d = U.hex(b);
    switch (fmt) {
      case 'n': return /^[0-9]*$/.test(d) ? null : 'format n: every nibble must be a decimal digit (right-justified, left zero-padded)';
      case 'cn': return /^[0-9]*F*$/.test(d) ? null : "format cn: digits, left-justified and padded on the right with 'F'";
      case 'a': return /^[A-Za-z]*$/.test(U.ascii(b)) && U.isPrintable(b) ? null : 'format a: letters only';
      case 'an': return /^[A-Za-z0-9]*$/.test(U.ascii(b)) && U.isPrintable(b) ? null : 'format an: letters and digits only';
      case 'ans': return Array.prototype.every.call(b, function (x) { return x >= 0x20 && x <= 0x7E; }) ? null : 'format ans: printable characters of the common character set (Book 4 Annex B) expected';
      default: return null;
    }
  }
  function lenText(l) {
    if (Array.isArray(l[0])) return l.map(lenText).join(' or ');
    return l[0] === l[1] ? String(l[0]) : l[0] + '-' + l[1];
  }
  function lenOk(l, n) {
    if (Array.isArray(l[0])) return l.some(function (x) { return lenOk(x, n); });
    return n >= l[0] && n <= l[1];
  }
  // Length rules from Book 3 Annex A1 (Table 37) and Book 4 Annex A, [min, max] or a list of them.
  const LEN = {
    '5F57': [1, 1], '9F01': [6, 6], '9F40': [5, 5], '81': [4, 4], '9F02': [6, 6], '9F04': [4, 4], '9F03': [6, 6], '9F3A': [4, 4],
    '9F26': [8, 8], '9F42': [2, 2], '9F44': [1, 1], '9F05': [1, 32], '5F25': [3, 3], '5F24': [3, 3], '94': [4, 252],
    '4F': [5, 16], '9F06': [5, 16], '82': [2, 2], '50': [1, 16], '9F12': [1, 16], '5A': [1, 10], '5F34': [1, 1], '87': [1, 1],
    '9F3B': [2, 8], '9F43': [1, 4], '9F36': [2, 2], '9F07': [2, 2], '9F08': [2, 2], '9F09': [2, 2], '89': [6, 6], '8A': [2, 2],
    '5F54': [[8, 8], [11, 11]], '9F30': [3, 3], '8C': [1, 252], '8D': [1, 252], '5F20': [2, 26], '9F0B': [27, 45], '8E': [10, 252],
    '9F34': [3, 3], '8F': [1, 1], '9F22': [1, 1], '9F27': [1, 1], '9F45': [2, 2], '84': [5, 16], '9D': [5, 16], '9F4C': [2, 8],
    '9F2E': [[1, 1], [3, 3]], '9F47': [[1, 1], [3, 3]], '9F32': [[1, 1], [3, 3]], '9F1E': [8, 8], '5F53': [1, 34],
    '9F0D': [5, 5], '9F0E': [5, 5], '9F0F': [5, 5], '9F10': [1, 32], '91': [8, 16], '9F11': [1, 1], '5F28': [2, 2], '5F55': [2, 2],
    '5F56': [3, 3], '42': [3, 3], '9F0C': [3, 4], '9F18': [4, 4], '5F2D': [2, 8], '9F25': [2, 2], '9F13': [2, 2], '9F4D': [2, 2],
    '9F14': [1, 1], '9F15': [2, 2], '9F16': [15, 15], '9F24': [29, 29], '9F17': [1, 1], '9F39': [1, 1], '5F30': [2, 2], '88': [1, 1],
    '9F33': [3, 3], '9F1A': [2, 2], '9F1B': [4, 4], '9F1C': [8, 8], '9F1D': [1, 8], '9F35': [1, 1], '95': [5, 5], '9F19': [6, 6],
    '57': [1, 19], '97': [1, 252], '98': [20, 20], '5F2A': [2, 2], '5F36': [1, 1], '9A': [3, 3], '9F3C': [2, 2], '9F3D': [1, 1],
    '9F41': [2, 4], '9B': [2, 2], '9F21': [3, 3], '9C': [1, 1], '9F37': [4, 4], '9F23': [1, 1],
  };
  // Format corrections from Book 3 Annex A1 where the default differs.
  const FORMAT_OF = { '89': 'ans', '9F4A': 'b' };

  // Wrap a tag decoder with the Annex A length and format checks (warnings, never errors).
  function checked(tag, def) {
    const inner = def.decode;
    const len = LEN[tag];
    const fmt = def.format;
    if (!len && ['n', 'cn', 'a', 'an', 'ans'].indexOf(fmt) < 0) return;
    def.decode = function (b, ctx) {
      const r = (inner ? inner(b, ctx) : null) || {};
      if (r.severity === 'error') return r;
      const problems = [];
      if (len && !lenOk(len, b.length)) problems.push('length ' + b.length + ' byte(s); EMV Book 3 Annex A gives ' + lenText(len));
      const fp = formatProblem(fmt, b);
      if (fp) problems.push(fp);
      if (problems.length) {
        r.severity = r.severity || 'warn';
        r.note = (r.note ? r.note + '; ' : '') + problems.join('; ');
      }
      return r;
    };
  }

  // A DOL entry whose length differs from the element's fixed length: Book 3 5.4 truncation / padding rules apply.
  function dolLenNote(tag, length) {
    const l = LEN[tag];
    if (!l || Array.isArray(l[0]) || l[0] !== l[1] || l[0] === length) return null;
    return 'element is ' + l[0] + ' byte(s); the terminal truncates or pads it to ' + length + ' (EMV Book 3 5.4)';
  }

  // ---------------------------------------------------------------- tag dictionary

  function T(name, format, source, decode, extra) {
    const d = { name: name, format: format, source: source };
    if (decode) d.decode = decode;
    if (extra) Object.assign(d, extra);
    return d;
  }
  const TPL = { constructed: true };

  const TAGS = {
    // Templates
    '61': T('Application Template', 'b', B1, decDirEntry, TPL),
    '6F': T('File Control Information (FCI) Template', 'b', B1, null, TPL),
    '70': T('READ RECORD Response Message Template', 'b', B3, null, TPL),
    '71': T('Issuer Script Template 1', 'b', B3, null, TPL),
    '72': T('Issuer Script Template 2', 'b', B3, null, TPL),
    '73': T('Directory Discretionary Template', 'b', B1, null, TPL),
    '77': T('Response Message Template Format 2', 'b', B3, null, TPL),
    '80': T('Response Message Template Format 1', 'b', B3, decFormat1),
    'A5': T('File Control Information (FCI) Proprietary Template', 'b', B1, null, TPL),
    'BF0C': T('File Control Information (FCI) Issuer Discretionary Data', 'b', B1, null, TPL),
    '83': T('Command Template', 'b', B3),

    '42': T('Issuer Identification Number (IIN)', 'n', B3),
    '4F': T('Application Dedicated File (ADF) Name (AID)', 'b', B3, decAid),
    '50': T('Application Label', 'ans', B3),
    '56': T('Track 1 Data', 'ans', C2, decTrack1),
    '57': T('Track 2 Equivalent Data', 'b', B3, decTrack2),
    '5A': T('Application Primary Account Number (PAN)', 'cn', B3, decPan),
    '5F20': T('Cardholder Name', 'ans', B3),
    '5F24': T('Application Expiration Date', 'date', B3, decDate),
    '5F25': T('Application Effective Date', 'date', B3, decDate),
    '5F28': T('Issuer Country Code', 'n', B3, decCountry),
    '5F2A': T('Transaction Currency Code', 'n', B3, decCurrency),
    '5F2D': T('Language Preference', 'an', B3, decLanguage),
    '5F30': T('Service Code', 'n', B3, decServiceCode),
    '5F34': T('Application PAN Sequence Number', 'n', B3),
    '5F36': T('Transaction Currency Exponent', 'n', B3),
    '5F50': T('Issuer URL', 'ans', B3),
    '5F53': T('International Bank Account Number (IBAN)', 'ans', B3),
    '5F54': T('Bank Identifier Code (BIC)', 'ans', B3),
    '5F55': T('Issuer Country Code (alpha2 format)', 'a', B3),
    '5F56': T('Issuer Country Code (alpha3 format)', 'a', B3),
    '5F57': T('Account Type', 'n', B3, decAccountType),
    '81': T('Amount, Authorised (Binary)', 'b', B3, decBinNum),
    '82': T('Application Interchange Profile', 'b', B3, decAip),
    '84': T('Dedicated File (DF) Name', 'b', B3, decAid),
    '86': T('Issuer Script Command', 'b', B3),
    '87': T('Application Priority Indicator', 'b', B3, decPriority),
    '88': T('Short File Identifier (SFI)', 'b', B3, decSfi),
    '89': T('Authorisation Code', 'ans', B3),
    '8A': T('Authorisation Response Code', 'an', B3, decArc),
    '8C': T('Card Risk Management Data Object List 1 (CDOL1)', 'b', B3, decDol),
    '8D': T('Card Risk Management Data Object List 2 (CDOL2)', 'b', B3, decDol),
    '8E': T('Cardholder Verification Method (CVM) List', 'b', B3, decCvmList),
    '8F': T('Certification Authority Public Key Index', 'b', B3, decCaIndex),
    '90': T('Issuer Public Key Certificate', 'b', B2, decIssuerCert),
    '91': T('Issuer Authentication Data', 'b', B3, function (b) { return decIssuerAuthData(b); }),
    '92': T('Issuer Public Key Remainder', 'b', B2, decRemainder('Issuer Public Key')),
    '93': T('Signed Static Application Data', 'b', B2, decSsad),
    '94': T('Application File Locator (AFL)', 'b', B3, decAfl),
    '95': T('Terminal Verification Results', 'b', B3, function (b) { return decTvr(b); }),
    '97': T('Transaction Certificate Data Object List (TDOL)', 'b', B3, decDol),
    '98': T('Transaction Certificate (TC) Hash Value', 'b', B3, decTcHash),
    '99': T('Transaction Personal Identification Number (PIN) Data', 'b', B3),
    '9A': T('Transaction Date', 'date', B3, decDate),
    '9B': T('Transaction Status Information', 'b', B3, decTsi),
    '9C': T('Transaction Type', 'n', B3, decTxnType),
    '9D': T('Directory Definition File (DDF) Name', 'b', B3, decAid),
    '9F01': T('Acquirer Identifier', 'n', B3),
    '9F02': T('Amount, Authorised (Numeric)', 'n', B3, decAmountN),
    '9F03': T('Amount, Other (Numeric)', 'n', B3, decAmountN),
    '9F04': T('Amount, Other (Binary)', 'b', B3, decBinNum),
    '9F05': T('Application Discretionary Data', 'b', B3),
    '9F06': T('Application Identifier (AID) - terminal', 'b', B3, decAid),
    '9F07': T('Application Usage Control', 'b', B3, decAuc),
    '9F08': T('Application Version Number (ICC)', 'b', B3, decVersion),
    '9F09': T('Application Version Number (terminal)', 'b', B3, decVersion),
    '9F0A': T('Application Selection Registered Proprietary Data', 'b', BB, decAsrpd),
    '9F0B': T('Cardholder Name Extended', 'ans', B3),
    '9F0C': T('Issuer Identification Number Extended (IINE)', 'n', B3),
    '9F0D': T('Issuer Action Code - Default', 'b', B3, decTvrLike),
    '9F0E': T('Issuer Action Code - Denial', 'b', B3, decTvrLike),
    '9F0F': T('Issuer Action Code - Online', 'b', B3, decTvrLike),
    '9F10': T('Issuer Application Data', 'b', B3, decIad),
    '9F11': T('Issuer Code Table Index', 'n', B3, decCodeTable),
    '9F12': T('Application Preferred Name', 'ans', B3),
    '9F13': T('Last Online Application Transaction Counter (ATC) Register', 'b', B3, decBinNum),
    '9F14': T('Lower Consecutive Offline Limit', 'b', B3, decBinNum),
    '9F15': T('Merchant Category Code', 'n', B3, decMcc),
    '9F16': T('Merchant Identifier', 'ans', B3),
    '9F17': T('Personal Identification Number (PIN) Try Counter', 'b', B3, function (b) { return { value: U.uint(b) + ' PIN tries remaining' }; }),
    '9F18': T('Issuer Script Identifier', 'b', B3),
    '9F19': T('Token Requestor ID', 'n', B3),
    '9F1A': T('Terminal Country Code', 'n', B3, decCountry),
    '9F1B': T('Terminal Floor Limit', 'b', B3, decBinNum),
    '9F1C': T('Terminal Identification', 'an', B3),
    '9F1D': T('Terminal Risk Management Data', 'b', B3),
    '9F1E': T('Interface Device (IFD) Serial Number', 'an', B3),
    '9F1F': T('Track 1 Discretionary Data', 'ans', B3),
    '9F20': T('Track 2 Discretionary Data', 'cn', B3),
    '9F21': T('Transaction Time', 'time', B3, decTime),
    '9F22': T('Certification Authority Public Key Index (terminal)', 'b', B3, decCaIndex),
    '9F23': T('Upper Consecutive Offline Limit', 'b', B3, decBinNum),
    '9F24': T('Payment Account Reference (PAR)', 'an', B3),
    '9F25': T('Last 4 Digits of PAN', 'n', B3),
    '9F26': T('Application Cryptogram', 'b', B3),
    '9F27': T('Cryptogram Information Data', 'b', B3, decCid),
    '9F29': T('Extended Selection', 'b', BB),
    '9F2A': T('Kernel Identifier', 'b', BB, function (b) { return b.length === 2 ? err('Kernel Identifier is 1 or 3-8 bytes, never 2 (Book B Table 3-5)') : decKernelId(b); }),
    '96': T('Kernel Identifier-Terminal', 'b', BB, decKernelIdTerminal),
    '8B': T('POI Information', 'b', BB, decPoiInfo),
    '9F3E': T('Terminal Categories Supported List', 'b', BB, decTerminalCategories),
    '9F3F': T('Selection Data Object List (SDOL)', 'b', BB, decDol),
    '9F2D': T('ICC PIN Encipherment Public Key Certificate (RSA) / ICC Public Key Certificate for ODE (ECC)', 'b', B2, decIccCert(true)),
    '9F2E': T('ICC PIN Encipherment Public Key Exponent', 'b', B2, decExponent),
    '9F2F': T('ICC PIN Encipherment Public Key Remainder', 'b', B2, decRemainder('ICC PIN Encipherment Public Key')),
    '9F30': T('Biometric Terminal Capabilities', 'b', B4, decBioTermCap),
    // '9F31' has a primitive-class tag encoding but holds BER-TLV (Book 3 Annex C8 Table 51)
    '9F31': T('Card BIT Group Template', 'b', B3, function (v, ctx) { return { children: describeTlv(ctx, v, '9F31'), note: 'EMV Book 3 Annex C8 Table 51' }; }),
    '7F60': T('Biometric Information Template (BIT)', 'b', B3, decBit, TPL),
    'BF4A': T('Offline BIT Group Template', 'b', B3, decBitGroup, TPL),
    'BF4B': T('Online BIT Group Template', 'b', B3, decBitGroup, TPL),
    'BF4C': T('Biometric Try Counters Template', 'b', B3, function (v, ctx) { return { children: localTlv(v, TRY_COUNTERS, ctx), note: 'Returned by GET DATA (EMV Book 3 6.5.7)' }; }, TPL),
    'BF4D': T('Preferred Attempts Template', 'b', B3, function (v, ctx) { return { children: localTlv(v, PREFERRED, ctx) }; }, TPL),
    'BF4E': T('Biometric Verification Data Template', 'b', B2, function (v, ctx) { return { children: localTlv(v, BIO_VERIFY_TAGS, ctx), note: 'Sent in VERIFY for biometric CVMs (EMV Book 2 Tables 27 / 42)' }; }, TPL),
    '9F32': T('Issuer Public Key Exponent', 'b', B2, decExponent),
    '9F33': T('Terminal Capabilities', 'b', B4, decTermCap),
    '9F34': T('Cardholder Verification Method (CVM) Results', 'b', B4, decCvmResults),
    '9F35': T('Terminal Type', 'n', B4, decTermType),
    '9F36': T('Application Transaction Counter (ATC)', 'b', B3, decBinNum),
    '9F37': T('Unpredictable Number', 'b', B3),
    '9F38': T('Processing Options Data Object List (PDOL)', 'b', B3, decDol),
    '9F39': T('Point-of-Service (POS) Entry Mode', 'n', B3, decPosEntry),
    '9F3A': T('Amount, Reference Currency', 'b', B3, decBinNum),
    '9F3B': T('Application Reference Currency', 'n', B3, function (b) {
      const out = []; for (let i = 0; i + 1 < b.length; i += 2) out.push(currencyText(U.bcd(sub(b, i, i + 2)))); return { value: out.join(', ') };
    }),
    '9F3C': T('Transaction Reference Currency Code', 'n', B3, decCurrency),
    '9F3D': T('Transaction Reference Currency Exponent', 'n', B3),
    '9F40': T('Additional Terminal Capabilities', 'b', B4, decAddTermCap),
    '9F41': T('Transaction Sequence Counter', 'n', B3),
    '9F42': T('Application Currency Code', 'n', B3, decCurrency),
    '9F43': T('Application Reference Currency Exponent', 'n', B3),
    '9F44': T('Application Currency Exponent', 'n', B3),
    '9F45': T('Data Authentication Code', 'b', B2, decDac),
    '9F46': T('ICC Public Key Certificate', 'b', B2, decIccCert(false)),
    '9F47': T('ICC Public Key Exponent', 'b', B2, decExponent),
    '9F48': T('ICC Public Key Remainder', 'b', B2, decRemainder('ICC Public Key')),
    '9F49': T('Dynamic Data Authentication Data Object List (DDOL)', 'b', B3, decDol),
    '9F4A': T('Static Data Authentication Tag List', 'b', B3, function (b, ctx) {
      const r = decTagList(b, ctx);
      if (r.value && r.value !== '82') { r.severity = 'warn'; r.note = "EMV Book 2 5.4: when present, the list contains only the AIP tag '82'"; }
      return r;
    }),
    '9F4B': T('Signed Dynamic Application Data', 'b', B2, decSdad),
    '9F4C': T('ICC Dynamic Number', 'b', B2, decIccDynNum),
    '9F4D': T('Log Entry', 'b', B3, decLogEntry),
    '9F4E': T('Merchant Name and Location', 'ans', B3),
    '9F4F': T('Log Format', 'b', B3, decDol),
    '9F50': T('Offline Accumulator Balance (Mastercard)', 'n', 'Mastercard M/Chip', decAmountN),
    '9F51': T('Application Currency Code (proprietary: M/Chip, VIS)', 'n', 'Mastercard M/Chip / Visa VIS', decCurrency),
    '9F52': T('Application Default Action (ADA) (proprietary: M/Chip, VIS)', 'b', 'Mastercard M/Chip / Visa VIS'),
    '9F53': T('Transaction Category Code (Mastercard terminal) / Consecutive Transaction Limit (International) (card, proprietary)', 'b', C2, function (b) {
      return b.length === 1 && U.isPrintable(b) ? { value: '"' + U.ascii(b) + '" (Transaction Category Code)' } : { value: String(U.uint(b)) };
    }),
    '9F54': T('Cumulative Total Transaction Amount Limit (proprietary) / DS ODS Card (Kernel 2)', 'b', 'Mastercard M/Chip / C-2'),
    '9F57': T('Issuer Country Code (proprietary: M/Chip, VIS)', 'n', 'Mastercard M/Chip / Visa VIS', decCountry),
    '9F58': T('Lower Consecutive Offline Limit (proprietary)', 'b', 'Mastercard M/Chip / Visa VIS', decBinNum),
    '9F59': T('Upper Consecutive Offline Limit (proprietary)', 'b', 'Mastercard M/Chip / Visa VIS', decBinNum),
    '9F5A': T('Application Program Identifier (Program ID)', 'b', B3),
    '9F5B': T('Issuer Script Results', 'b', B4, decScriptResults),
    '9F5C': T('Cumulative Total Transaction Amount Upper Limit (proprietary) / DS Requested Operator ID (Kernel 2)', 'b', 'Mastercard M/Chip / C-2'),
    '9F5D': T('Application Capabilities Information (Kernel 2) / Available Offline Spending Amount (Visa)', 'b', C2 + ' / ' + C3, dec9F5D),
    '9F5E': T('DS ID (Kernel 2)', 'b', C2),
    '9F5F': T('DS Slot Availability (Kernel 2)', 'b', C2),
    '9F60': T('CVC3 (Track1)', 'b', C2),
    '9F61': T('CVC3 (Track2)', 'b', C2),
    '9F62': T('PCVC3 (Track1)', 'b', C2),
    '9F63': T('PUNATC (Track1)', 'b', C2),
    '9F64': T('NATC (Track1)', 'b', C2),
    '9F65': T('PCVC3 (Track2)', 'b', C2),
    '9F66': T('Terminal Transaction Qualifiers (TTQ) (Visa) / PUNATC (Track2) (Kernel 2)', 'b', C3 + ' / ' + C2, dec9F66),
    '9F67': T('NATC (Track2) (Kernel 2) / MSD Offset (Visa)', 'b', C2),
    '9F68': T('Card Additional Processes (Visa)', 'b', C3),
    '9F69': T('UDOL (Kernel 2) / Card Authentication Related Data (Visa fDDA)', 'b', C2 + ' / ' + C3, dec9F69),
    '9F6A': T('Unpredictable Number (Numeric)', 'n', C2),
    '9F6B': T('Track 2 Data', 'b', C2, decTrack2),
    '9F6C': T('Card Transaction Qualifiers (CTQ) (Visa) / Mag-stripe Application Version Number (Card) (Kernel 2)', 'b', C3 + ' / ' + C2, decCtq),
    '9F6D': T('Mag-stripe Application Version Number (Reader) (Kernel 2) / VLP Reset Threshold (Visa)', 'b', C2),
    '9F6E': T('Form Factor Indicator (Visa) / Third Party Data (Kernel 2)', 'b', C3 + ' / ' + C2, decFfiOrThirdParty),
    '9F6F': T('DS Slot Management Control (Kernel 2)', 'b', C2),
    '9F70': T('Protected Data Envelope 1 (Kernel 2)', 'b', C2),
    '9F71': T('Protected Data Envelope 2 (Kernel 2)', 'b', C2),
    '9F72': T('Protected Data Envelope 3 (Kernel 2)', 'b', C2),
    '9F73': T('Protected Data Envelope 4 (Kernel 2)', 'b', C2),
    '9F74': T('Protected Data Envelope 5 (Kernel 2) / VLP Issuer Authorisation Code (Visa)', 'b', C2),
    '9F75': T('Unprotected Data Envelope 1 (Kernel 2)', 'b', C2),
    '9F76': T('Unprotected Data Envelope 2 (Kernel 2)', 'b', C2),
    '9F77': T('Unprotected Data Envelope 3 (Kernel 2)', 'b', C2),
    '9F78': T('Unprotected Data Envelope 4 (Kernel 2)', 'b', C2),
    '9F79': T('Unprotected Data Envelope 5 (Kernel 2)', 'b', C2),
    '9F7C': T('Customer Exclusive Data (Visa) / Merchant Custom Data (Kernel 2)', 'b', C3 + ' / ' + C2),
    '9F7D': T('DS Summary 1 (Kernel 2)', 'b', C2, decDsSummary),
    '9F7E': T('Mobile Support Indicator (Kernel 2)', 'b', C2),

    // Kernel 2 (C-2) proprietary DF81xx / DF83xx
    'DF4B': T('POS Cardholder Interaction Information (Kernel 2)', 'b', C2),
    'DF8101': T('DS Summary 2', 'b', C2), 'DF8102': T('DS Summary 3', 'b', C2),
    'DF8104': T('Balance Read Before Gen AC', 'n', C2, decAmountN), 'DF8105': T('Balance Read After Gen AC', 'n', C2, decAmountN),
    'DF8106': T('Data Needed', 'b', C2, decTagList), 'DF8107': T('CDOL1 Related Data', 'b', C2),
    'DF8108': T('DS AC Type', 'b', C2), 'DF8109': T('DS Input (Term)', 'b', C2), 'DF810A': T('DS ODS Info For Reader', 'b', C2),
    'DF810B': T('DS Summary Status', 'b', C2), 'DF810C': T('Kernel ID', 'b', C2), 'DF810D': T('DSVN Term', 'b', C2),
    'DF810E': T('Post-Gen AC Put Data Status', 'b', C2), 'DF810F': T('Pre-Gen AC Put Data Status', 'b', C2),
    'DF8110': T('Proceed To First Write Flag', 'b', C2), 'DF8111': T('PDOL Related Data', 'b', C2),
    'DF8112': T('Tags To Read', 'b', C2, decTagList), 'DF8113': T('DRDOL Related Data', 'b', C2),
    'DF8114': T('Reference Control Parameter', 'b', C2), 'DF8115': T('Error Indication', 'b', C2),
    'DF8116': T('User Interface Request Data', 'b', C2, decUird), 'DF8117': T('Card Data Input Capability', 'b', C2),
    'DF8118': T('CVM Capability - CVM Required', 'b', C2), 'DF8119': T('CVM Capability - No CVM Required', 'b', C2),
    'DF811A': T('Default UDOL', 'b', C2, decDol), 'DF811B': T('Kernel Configuration', 'b', C2),
    'DF811C': T('Max Lifetime of Torn Transaction Log Record', 'b', C2, decBinNum), 'DF811D': T('Max Number of Torn Transaction Log Records', 'b', C2, decBinNum),
    'DF811E': T('Mag-stripe CVM Capability - CVM Required', 'b', C2), 'DF811F': T('Security Capability', 'b', C2),
    'DF8120': T('Terminal Action Code - Default', 'b', C2, decTvrLike), 'DF8121': T('Terminal Action Code - Denial', 'b', C2, decTvrLike),
    'DF8122': T('Terminal Action Code - Online', 'b', C2, decTvrLike),
    'DF8123': T('Reader Contactless Floor Limit', 'n', C2, decAmountN),
    'DF8124': T('Reader Contactless Transaction Limit (No On-device CVM)', 'n', C2, decAmountN),
    'DF8125': T('Reader Contactless Transaction Limit (On-device CVM)', 'n', C2, decAmountN),
    'DF8126': T('Reader CVM Required Limit', 'n', C2, decAmountN), 'DF8127': T('Time Out Value', 'b', C2, decBinNum),
    'DF8128': T('IDS Status', 'b', C2), 'DF8129': T('Outcome Parameter Set', 'b', C2),
    'DF812A': T('DD Card (Track1)', 'ans', C2), 'DF812B': T('DD Card (Track2)', 'b', C2),
    'DF812C': T('Mag-stripe CVM Capability - No CVM Required', 'b', C2), 'DF812D': T('Message Hold Time', 'n', C2),
    'DF8130': T('Hold Time Value', 'b', C2), 'DF8131': T('Phone Message Table', 'b', C2),
    'DF8132': T('Minimum Relay Resistance Grace Period', 'b', C2, decBinNum), 'DF8133': T('Maximum Relay Resistance Grace Period', 'b', C2, decBinNum),
    'DF8134': T('Terminal Expected Transmission Time For Relay Resistance C-APDU', 'b', C2, decBinNum),
    'DF8135': T('Terminal Expected Transmission Time For Relay Resistance R-APDU', 'b', C2, decBinNum),
    'DF8136': T('Relay Resistance Accuracy Threshold', 'b', C2, decBinNum), 'DF8137': T('Relay Resistance Transmission Time Mismatch Threshold', 'b', C2, decBinNum),
    'DF8301': T('Terminal Relay Resistance Entropy', 'b', C2), 'DF8302': T('Device Relay Resistance Entropy', 'b', C2),
    'DF8303': T('Min Time For Processing Relay Resistance APDU', 'b', C2, function (b) { return { value: U.uint(b) * 100 + ' us' }; }),
    'DF8304': T('Max Time For Processing Relay Resistance APDU', 'b', C2, function (b) { return { value: U.uint(b) * 100 + ' us' }; }),
    'DF8305': T('Device Estimated Transmission Time For Relay Resistance R-APDU', 'b', C2, function (b) { return { value: U.uint(b) * 100 + ' us' }; }),
    'DF8306': T('Measured Relay Resistance Processing Time', 'b', C2, function (b) { return { value: U.uint(b) * 100 + ' us' }; }),
    'DF8307': T('RRP Counter', 'b', C2, decBinNum),
    'FF8101': T('Torn Record', 'b', C2, null, TPL), 'FF8102': T('Tags To Write Before Gen AC', 'b', C2, null, TPL),
    'FF8103': T('Tags To Write After Gen AC', 'b', C2, null, TPL), 'FF8104': T('Data To Send', 'b', C2, null, TPL),
    'FF8105': T('Data Record', 'b', C2, null, TPL), 'FF8106': T('Discretionary Data', 'b', C2, null, TPL),
  };

  // Default decoders by format for tags without a specific decoder
  for (const k in TAGS) {
    const d = TAGS[k];
    if (has(FORMAT_OF, k)) d.format = FORMAT_OF[k];
    if (d.decode || d.constructed) continue;
    if (d.format === 'an' || d.format === 'ans' || d.format === 'a') d.decode = decAsciiSafe;
    else if (d.format === 'n') d.decode = function (b) { return { value: U.bcd(b) }; };
    else if (d.format === 'cn') d.decode = function (b) { return { value: U.cn(b) }; };
  }
  // Length and format checks (Book 3 Annex A1) for the EMV-defined primitive data elements. Names in
  // the application code tables (9F12 Application Preferred Name) are not limited to ASCII.
  for (const k in TAGS) {
    const d = TAGS[k];
    if (d.constructed || k === '9F12' || d.source !== B3 && d.source !== B4 && d.source !== B2 && d.source !== B1) continue;
    checked(k, d);
  }

  // ---------------------------------------------------------------- issuer authentication data, PIN block

  function decIssuerAuthData(b) {
    if (b.length < 8 || b.length > 16) return err('Issuer Authentication Data must be 8..16 bytes');
    if (b.length === 10) {
      return {
        value: 'ARPC Method 1: ARPC + Authorisation Response Code',
        children: [
          U.field('ARPC', sub(b, 0, 8)),
          Object.assign(U.field('Authorisation Response Code', sub(b, 8, 10), null, { tag: '8A' }), decArc(sub(b, 8, 10))),
        ],
        note: 'EMV Book 2 8.2.1 (10 bytes => ARPC Method 1 assumed; ARPC Method 2 also allows 10 bytes)',
      };
    }
    return {
      value: 'ARPC Method 2: ARPC + Card Status Update' + (b.length > 8 ? ' + Proprietary Authentication Data' : ''),
      children: [
        U.field('ARPC', sub(b, 0, 4)),
        U.field('Card Status Update (CSU)', sub(b, 4, 8), null, { note: 'Content payment system specific' }),
      ].concat(b.length > 8 ? [U.field('Proprietary Authentication Data', sub(b, 8))] : []),
      note: 'EMV Book 2 8.2.2',
    };
  }

  function pinBlockFields(d) {
    if (d.length !== 8) return [U.field('PIN block', d, null, err('Plaintext PIN block must be 8 bytes'))];
    const h = U.hex(d);
    const c = parseInt(h[0], 16);
    const n = parseInt(h[1], 16);
    const fields = [
      U.field('Control field', null, h[0] + (c === 2 ? ' (2: plaintext PIN block)' : ''), c === 2 ? undefined : err('Control field must be 2')),
      U.field('PIN length', null, String(n), n >= 4 && n <= 12 ? undefined : err('PIN length must be 4..12')),
    ];
    if (n >= 4 && n <= 12) {
      const pin = h.slice(2, 2 + n);
      const filler = h.slice(2 + n);
      fields.push(U.field('PIN', null, pin, /^\d+$/.test(pin) ? undefined : err('PIN digits must be 0-9')));
      fields.push(U.field('Filler', null, filler, /^F*$/.test(filler) ? undefined : err('Filler must be F')));
    }
    return fields;
  }

  // ---------------------------------------------------------------- commands

  function expectZero(cmd) {
    const out = [U.field('P1', [cmd.p1], cmd.p1 === 0 ? '00' : null, cmd.p1 === 0 ? undefined : { severity: 'warn', note: 'EMV requires P1 = 00' }),
      U.field('P2', [cmd.p2], cmd.p2 === 0 ? '00' : null, cmd.p2 === 0 ? undefined : { severity: 'warn', note: 'EMV requires P2 = 00' })];
    return out;
  }

  function claScriptNote(cmd) {
    const cla = cmd.cla;
    if (cla === 0x84 || cla === 0x8C || cla === 0x04 || cla === 0x0C) return null;
    return { severity: 'warn', note: 'EMV issuer script commands use CLA 84 / 8C (secure messaging)' };
  }

  function macDataField(cmd) {
    if (!cmd.data || !cmd.data.length) return [U.field('Data', null, 'none', { severity: 'warn', note: 'Expected a MAC (secure messaging, EMV Book 2 9.2)' })];
    return [U.field('MAC', cmd.data, cmd.data.length + ' bytes', { note: 'Secure messaging MAC (EMV Book 2 9.2)' })];
  }

  function scriptCmd(ins, name, section) {
    return {
      ins: ins, cla: 'proprietary', name: name, source: 'EMV Book 3 ' + section,
      decode: function (cmd) {
        const f = expectZero(cmd).concat(macDataField(cmd));
        const n = claScriptNote(cmd);
        if (n) f.push(U.field('CLA check', [cmd.cla], null, n));
        return f;
      },
    };
  }

  function tlvResponse(data, ctx, titleIfFormat1, ins) {
    if (!data || !data.length) return null;
    if (data[0] === 0x77) return describeTlv(ctx, data);
    if (data[0] === 0x80) {
      let nodes;
      try { nodes = Codec.decodeTlv(data); } catch (e) { return [U.field('Response data', data, null, err(String(e.message || e)))]; }
      const out = [];
      for (const n of nodes) {
        const v = Codec.hexToBytes(n.value);
        if (n.tag === '80') {
          const ch = format1Children(ins, v, ctx) || [];
          out.push(U.field('Response Message Template Format 1', v, titleIfFormat1, { tag: '80', children: ch }));
        } else {
          out.push(describeElement(ctx, n.tag, v));
        }
      }
      return out;
    }
    return null;
  }

  // ---------------------------------------------------------------- command matching (core ranks by match())

  // Data objects retrieved with EMV GET DATA (EMV Book 3 6.5.7 and payment system specifications).
  const GET_DATA_EMV = {
    '9F36': 1, '9F13': 1, '9F17': 1, '9F4F': 1, '9F50': 1, '9F51': 1, '9F52': 1, '9F53': 1, '9F54': 1,
    '9F58': 1, '9F59': 1, '9F5C': 1, '9F5D': 1, '9F6D': 1, '9F77': 1, '9F78': 1, '9F79': 1, 'BF0C': 1,
  };
  function matchGetData(cmd) {
    if (!cmd.p1) return false; // one-byte tags in P2 (00XX) are interindustry / GlobalPlatform objects
    const tag = hx(cmd.p1) + hx(cmd.p2);
    if (has(GET_DATA_EMV, tag)) return 3;
    if (cmd.p1 === 0xDF) return 1; // payment-system proprietary DFxx objects (e.g. M/Chip, kernel data)
    if ((cmd.p1 === 0x9F || cmd.p1 === 0xBF) && has(TAGS, tag)) return 1;
    return false;
  }
  // EMV EXTERNAL AUTHENTICATE: CLA 00, P1 = P2 = 00, Issuer Authentication Data (8-16 bytes).
  function matchExtAuth(cmd) {
    if (cmd.cla & 0x80) return false;
    const n = cmd.data ? cmd.data.length : 0;
    return cmd.p1 === 0 && cmd.p2 === 0 && n >= 8 && n <= 16 ? 2 : 0;
  }
  // COMPUTE CRYPTOGRAPHIC CHECKSUM is always 80 2A 8E 80; other 80 2A are e.g. GP SCP11 PSO.
  function matchCcc(cmd) { return cmd.p1 === 0x8E && cmd.p2 === 0x80 ? 3 : false; }

  const COMMANDS = [
    scriptCmd(0x1E, 'APPLICATION BLOCK', '6.5.1'),
    scriptCmd(0x18, 'APPLICATION UNBLOCK', '6.5.2'),
    scriptCmd(0x16, 'CARD BLOCK', '6.5.3'),
    {
      ins: 0x82, cla: 'any', name: 'EXTERNAL AUTHENTICATE', source: 'EMV Book 3 6.5.4', match: matchExtAuth,
      decode: function (cmd) {
        const f = [U.field('P1', [cmd.p1], cmd.p1 === 0 ? '00 (EMV)' : null), U.field('P2', [cmd.p2], cmd.p2 === 0 ? '00 (EMV)' : null)];
        if (cmd.data && cmd.data.length) f.push(Object.assign(U.field('Issuer Authentication Data', cmd.data, null, { tag: '91' }), decIssuerAuthData(cmd.data)));
        return f;
      },
      statusWords: { '6300': 'Issuer authentication failed', '6985': 'Conditions of use not satisfied (e.g. EXTERNAL AUTHENTICATE already performed)' },
    },
    {
      ins: 0xAE, cla: 'proprietary', name: 'GENERATE APPLICATION CRYPTOGRAM', source: 'EMV Book 3 6.5.5',
      decode: function (cmd) {
        const spec = [[
          { mask: 0xC0, text: 'Reference control parameter', values: { 0x00: 'AAC', 0x40: 'TC', 0x80: 'ARQC', 0xC0: 'RFU' } },
          { mask: 0x20, rfu: true },
          { mask: 0x10, text: 'CDA signature requested' },
          { mask: 0x0F, rfu: true },
        ]];
        const p1 = U.bitmapField('P1', [cmd.p1], spec);
        p1.value = { 0x00: 'AAC', 0x40: 'TC', 0x80: 'ARQC', 0xC0: 'RFU' }[cmd.p1 & 0xC0] + ' requested' + (cmd.p1 & 0x10 ? ', CDA signature requested' : '');
        const f = [p1, U.field('P2', [cmd.p2], cmd.p2 === 0 ? '00' : null, cmd.p2 === 0 ? undefined : { severity: 'warn', note: 'EMV requires P2 = 00' })];
        if (cmd.data && cmd.data.length) {
          f.push(U.field('CDOL Related Data', cmd.data, cmd.data.length + ' bytes',
            { note: 'Values of the data objects listed in CDOL1 (8C) for the first GENERATE AC, or CDOL2 (8D) for the second, concatenated without tags' }));
        }
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) { return tlvResponse(data, ctx, 'GENERATE AC response (CID, ATC, AC, IAD)', 0xAE); },
      statusWords: { '6985': 'Conditions of use not satisfied (e.g. GENERATE AC sequence error)' },
    },
    {
      ins: 0x84, cla: 'any', name: 'GET CHALLENGE', source: 'EMV Book 3 6.5.6',
      decodeResponse: function (data) {
        if (!data || !data.length) return null;
        return [U.field('Unpredictable Number (ICC)', data, data.length + ' bytes', { note: 'Used for enciphered offline PIN (EMV Book 2 7.2)' })];
      },
    },
    {
      ins: 0xCA, cla: 'proprietary', name: 'GET DATA', source: 'EMV Book 3 6.5.7', match: matchGetData,
      decode: function (cmd, ctx) {
        const tag = (cmd.p1 ? hx(cmd.p1) : '') + hx(cmd.p2);
        const def = lookup(ctx, tag);
        return [U.field('P1-P2 (tag)', hx(cmd.p1) + hx(cmd.p2), tag + ' ' + (def ? def.name : 'unknown tag'),
          { tag: tag, note: 'EMV GET DATA objects: 9F36 ATC, 9F13 Last Online ATC, 9F17 PIN Try Counter, 9F4F Log Format, 9F50... (proprietary)' })];
      },
      decodeResponse: function (data, sw, cmd, ctx) { return data && data.length ? describeTlv(ctx, data) : null; },
      statusWords: { '6A88': 'Referenced data (data object) not found', '6A81': 'Function not supported' },
    },
    {
      ins: 0x1A, cla: 'proprietary', name: 'SEND POI INFORMATION', source: 'EMV Contactless Book B Annex C.1',
      match: function (cmd) { return cmd.cla === 0x80 ? 2 : 0; },
      decode: function (cmd, ctx) {
        const f = expectZero(cmd);
        const d = cmd.data || new Uint8Array(0);
        let nodes = null;
        try { nodes = Codec.decodeTlv(d); } catch (e) { /* handled below */ }
        if (!nodes || !nodes.length || nodes[0].tag !== '83') {
          f.push(U.field('Data', d, null, err('Data must be Command Template 83 (SDOL related data, then POI Information)')));
          return f;
        }
        const v = Codec.hexToBytes(nodes[0].value);
        const sdol = findInHistory(ctx, '9F3F');
        const ch = [];
        let used = 0;
        if (sdol) {
          const need = parseDol(sdol).items.reduce(function (a, e) { return a + (e.length || 0); }, 0);
          used = Math.min(need, v.length);
          ch.push(U.field('SDOL related data', sub(v, 0, used), used + ' bytes', { children: splitDolData(sdol, sub(v, 0, used), ctx), note: 'Values requested by the card in SDOL (9F3F)' }));
        }
        if (used < v.length) {
          const rest = sub(v, used, v.length);
          ch.push(U.field('POI Information data objects', rest, null, { children: poiEntries(rest), note: sdol ? 'ID L V entries after the SDOL data' : 'ID L V entries (no SDOL seen in the trace: if the card sent one, its data comes first)' }));
        }
        f.push(U.field('Command Template', v, v.length + ' bytes', { tag: '83', children: ch }));
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) { return data && data.length ? describeTlv(ctx, data) : null; },
      statusWords: { '9000': 'Card returned its (possibly changed) list of applications as an FCI' },
    },
    {
      ins: 0xA8, cla: 'proprietary', name: 'GET PROCESSING OPTIONS', source: 'EMV Book 3 6.5.8',
      decode: function (cmd, ctx) {
        const f = expectZero(cmd);
        const d = cmd.data || new Uint8Array(0);
        if (!d.length) { f.push(U.field('Data', null, null, err('GPO requires Command Template 83'))); return f; }
        let nodes = null;
        try { nodes = Codec.decodeTlv(d); } catch (e) { /* handled below */ }
        if (!nodes || !nodes.length || nodes[0].tag !== '83') {
          f.push(U.field('Data', d, null, err('Data must be Command Template 83 containing PDOL related data')));
          return f;
        }
        const v = Codec.hexToBytes(nodes[0].value);
        const pdol = ctx && ctx.pdol instanceof Uint8Array ? ctx.pdol : null;
        f.push(U.field('Command Template', v, v.length ? v.length + ' bytes of PDOL related data' : 'empty (no PDOL)', {
          tag: '83',
          note: 'Concatenated values of the data objects requested by the card in PDOL (9F38), without tags and lengths',
          children: pdol ? splitDolData(pdol, v, ctx) : undefined,
        }));
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) { return tlvResponse(data, ctx, 'GPO response (AIP + AFL)', 0xA8); },
      statusWords: { '6985': 'Conditions of use not satisfied: the card cannot be used for this transaction; terminal removes the application from the candidate list and selects another (EMV Book 1 12.4)' },
    },
    {
      ins: 0x88, cla: 'any', name: 'INTERNAL AUTHENTICATE', source: 'EMV Book 3 6.5.9',
      decode: function (cmd) {
        const f = [U.field('P1', [cmd.p1], cmd.p1 === 0 ? '00 (EMV)' : null), U.field('P2', [cmd.p2], cmd.p2 === 0 ? '00 (EMV)' : null)];
        const d = cmd.data;
        if (d && d.length) {
          f.push(U.field('Authentication-related data (DDOL related data)', d, d.length === 4 ? 'Unpredictable Number (default DDOL 9F3704)' : d.length + ' bytes',
            { note: 'Values of the data objects in DDOL (9F49) or the terminal Default DDOL' }));
        }
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) { return tlvResponse(data, ctx, 'Signed Dynamic Application Data', 0x88); },
    },
    {
      ins: 0x24, cla: 'proprietary', name: 'PIN CHANGE/UNBLOCK', source: 'EMV Book 3 6.5.10',
      decode: function (cmd) {
        const P2 = { 0: 'Unblock PIN (PIN Try Counter reset, no PIN change)', 1: 'Change PIN; data contains the current (old) PIN', 2: 'Change PIN; current PIN not provided' };
        const f = [
          U.field('P1', [cmd.p1], cmd.p1 === 0 ? '00' : null, cmd.p1 === 0 ? undefined : { severity: 'warn', note: 'EMV requires P1 = 00' }),
          U.field('P2', [cmd.p2], has(P2, cmd.p2) ? P2[cmd.p2] : 'RFU', has(P2, cmd.p2) ? undefined : { severity: 'warn' }),
        ];
        if (cmd.data && cmd.data.length) f.push(U.field('Enciphered PIN data and MAC', cmd.data, cmd.data.length + ' bytes', { note: 'Issuer script command with secure messaging (EMV Book 2 9)' }));
        const n = claScriptNote(cmd);
        if (n) f.push(U.field('CLA check', [cmd.cla], null, n));
        return f;
      },
    },
    {
      ins: 0xB2, cla: 'any', name: 'READ RECORD', source: 'EMV Book 3 6.5.11',
      decode: function (cmd) {
        const sfi = cmd.p2 >> 3;
        const f = [U.field('P1', [cmd.p1], 'Record number ' + cmd.p1), U.field('P2', [cmd.p2], (cmd.p2 & 7) === 4 ? 'SFI ' + sfi + ', P1 is a record number' : 'Reference control ' + (cmd.p2 & 7))];
        if ((cmd.p2 & 7) !== 4) { f[1].severity = 'warn'; f[1].note = 'EMV uses P2 = SFI<<3 | 4'; }
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) { return data && data.length ? describeTlv(ctx, data) : null; },
      statusWords: { '6A83': 'Record not found (end of records in this SFI)', '6A82': 'File not found (SFI not present)' },
    },
    {
      ins: 0x20, cla: 'any', name: 'VERIFY', source: 'EMV Book 3 6.5.12',
      // EMV 4.4 qualifiers for ECC PIN and biometrics (P2 89-8B) are EMV-only; others stay with ISO first.
      match: function (cmd) { return cmd.p2 >= 0x89 && cmd.p2 <= 0x8B ? 2 : 0; },
      decode: function (cmd, ctx) {
        // EMV Book 3 6.5.12 Table 24 (EMV 4.4 adds ECC PIN and biometric qualifiers)
        const P2 = {
          0x00: 'As defined in ISO/IEC 7816-4 (not used by EMV)', 0x80: 'Plaintext PIN', 0x88: 'Enciphered PIN (RSA, EMV Book 2 7)',
          0x89: 'Enciphered biometric (RSA, EMV Book 2 7)', 0x8A: 'Enciphered PIN (ECC, EMV Book 2 13)', 0x8B: 'Enciphered biometric (ECC, EMV Book 2 13)',
        };
        const p2 = cmd.p2;
        const p2Text = has(P2, p2) ? P2[p2] : (p2 & 0xFC) === 0x8C ? 'RFU for the individual payment systems'
          : (p2 & 0xF0) === 0x90 ? 'RFU for the issuer' : 'RFU for EMV';
        const f = [U.field('P1', [cmd.p1], cmd.p1 === 0 ? '00' : null), U.field('P2', [p2], p2Text)];
        const d = cmd.data;
        if (d && d.length) {
          if (p2 === 0x80) f.push(U.field('Plaintext PIN block', d, null, { children: pinBlockFields(d) }));
          else if (p2 === 0x88 || p2 === 0x8A) f.push(U.field('Enciphered PIN data', d, d.length + ' bytes', { note: p2 === 0x88 ? 'PIN block + ICC Unpredictable Number + random padding, enciphered with the ICC (PIN Encipherment) Public Key' : 'ECC enciphered PIN (EMV Book 2 13)' }));
          else if ((p2 === 0x89 || p2 === 0x8B) && d[0] === 0xBF) f.push(U.field('Biometric Verification Data Template', d, null, { children: describeTlv(ctx, d) }));
          else f.push(U.field('Transaction PIN Data', d));
        }
        return f;
      },
      statusWords: {
        '63CX': 'Wrong PIN, X PIN tries remaining',
        '6983': 'Authentication method blocked: PIN Try Limit exceeded',
        '6984': 'Referenced data invalidated: PIN Try Limit exceeded',
      },
    },
    {
      ins: 0x2A, cla: 'proprietary', name: 'COMPUTE CRYPTOGRAPHIC CHECKSUM', source: 'EMV Contactless Book C-2', match: matchCcc,
      decode: function (cmd) {
        const ok = cmd.p1 === 0x8E && cmd.p2 === 0x80;
        const f = [U.field('P1-P2', hx(cmd.p1) + hx(cmd.p2), ok ? '8E80' : null, ok ? undefined : { severity: 'warn', note: 'Expected P1P2 = 8E80' })];
        if (cmd.data && cmd.data.length) f.push(U.field('UDOL Related Data', cmd.data, cmd.data.length + ' bytes', { note: 'Values of the data objects in UDOL (9F69) or Default UDOL (DF811A = 9F6A04, unpredictable number numeric)' }));
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) { return data && data.length ? describeTlv(ctx, data) : null; },
    },
    {
      ins: 0xEA, cla: 'proprietary', name: 'EXCHANGE RELAY RESISTANCE DATA', source: 'EMV Contactless Book C-2',
      decode: function (cmd) {
        const f = expectZero(cmd);
        if (cmd.data && cmd.data.length) f.push(U.field('Terminal Relay Resistance Entropy', cmd.data, null, { tag: 'DF8301', severity: cmd.data.length === 4 ? undefined : 'warn' }));
        return f;
      },
      decodeResponse: function (data, sw, cmd, ctx) { return tlvResponse(data, ctx, 'Relay resistance data', 0xEA); },
    },
    {
      ins: 0xDA, cla: 'any', name: 'PUT DATA', source: 'EMV Book 3 (issuer script command)',
      decode: function (cmd, ctx) {
        const tag = (cmd.p1 ? hx(cmd.p1) : '') + hx(cmd.p2);
        const def = lookup(ctx, tag);
        const f = [U.field('P1-P2 (tag)', hx(cmd.p1) + hx(cmd.p2), tag + ' ' + (def ? def.name : 'unknown tag'), { tag: tag })];
        if (cmd.data && cmd.data.length) {
          const sm = (cmd.cla & 0x0C) !== 0 && cmd.data.length > 4;
          f.push(U.field('New value', sm ? sub(cmd.data, 0, cmd.data.length - 4) : cmd.data));
          if (sm) f.push(U.field('MAC', sub(cmd.data, cmd.data.length - 4), null, { note: 'Assuming a 4-byte MAC (EMV Book 2 9.2; MAC length 4-8 bytes)' }));
        }
        return f;
      },
    },
    {
      ins: 0xDC, cla: 'any', name: 'UPDATE RECORD', source: 'EMV Book 3 (issuer script command)',
      decode: function (cmd) {
        const sfi = cmd.p2 >> 3;
        const f = [U.field('P1', [cmd.p1], 'Record number ' + cmd.p1), U.field('P2', [cmd.p2], (cmd.p2 & 7) === 4 ? 'SFI ' + sfi + ', P1 is a record number' : 'Reference control ' + (cmd.p2 & 7))];
        if (cmd.data && cmd.data.length) f.push(U.field('Record data (+ MAC if secure messaging)', cmd.data));
        return f;
      },
    },
  ];

  // ---------------------------------------------------------------- ISO 8583 bitmap

  const DE_NAMES = [null,
    'Secondary bitmap', 'Primary account number (PAN)', 'Processing code', 'Amount, transaction', 'Amount, settlement',
    'Amount, cardholder billing', 'Transmission date and time', 'Amount, cardholder billing fee', 'Conversion rate, settlement',
    'Conversion rate, cardholder billing', 'System trace audit number (STAN)', 'Time, local transaction (hhmmss)',
    'Date, local transaction (MMDD)', 'Date, expiration', 'Date, settlement', 'Date, conversion', 'Date, capture',
    'Merchant type', 'Acquiring institution country code', 'PAN extended, country code', 'Forwarding institution country code',
    'Point of service entry mode', 'Application PAN sequence number', 'Network international identifier (NII)',
    'Point of service condition code', 'Point of service capture code', 'Authorizing identification response length',
    'Amount, transaction fee', 'Amount, settlement fee', 'Amount, transaction processing fee', 'Amount, settlement processing fee',
    'Acquiring institution identification code', 'Forwarding institution identification code', 'Primary account number, extended',
    'Track 2 data', 'Track 3 data', 'Retrieval reference number', 'Authorization identification response', 'Response code',
    'Service restriction code', 'Card acceptor terminal identification', 'Card acceptor identification code',
    'Card acceptor name/location', 'Additional response data', 'Track 1 data', 'Additional data (ISO)', 'Additional data (national)',
    'Additional data (private)', 'Currency code, transaction', 'Currency code, settlement', 'Currency code, cardholder billing',
    'Personal identification number (PIN) data', 'Security related control information', 'Additional amounts',
    'Reserved ISO (commonly ICC system related data / EMV data)', 'Reserved ISO', 'Reserved national', 'Reserved national',
    'Reserved national', 'Reserved national', 'Reserved private', 'Reserved private', 'Reserved private',
    'Message authentication code (MAC)', 'Bitmap, extended (tertiary)', 'Settlement code', 'Extended payment code',
    'Receiving institution country code', 'Settlement institution country code', 'Network management information code',
    'Message number', 'Message number, last', 'Date, action (YYMMDD)', 'Credits, number', 'Credits, reversal number',
    'Debits, number', 'Debits, reversal number', 'Transfer number', 'Transfer, reversal number', 'Inquiries number',
    'Authorizations, number', 'Credits, processing fee amount', 'Credits, transaction fee amount', 'Debits, processing fee amount',
    'Debits, transaction fee amount', 'Credits, amount', 'Credits, reversal amount', 'Debits, amount', 'Debits, reversal amount',
    'Original data elements', 'File update code', 'File security code', 'Response indicator', 'Service indicator',
    'Replacement amounts', 'Message security code', 'Amount, net settlement', 'Payee', 'Settlement institution identification code',
    'Receiving institution identification code', 'File name', 'Account identification 1', 'Account identification 2',
    'Transaction description',
  ];
  for (let i = 105; i <= 111; i++) DE_NAMES[i] = 'Reserved for ISO use';
  for (let i = 112; i <= 119; i++) DE_NAMES[i] = 'Reserved for national use';
  for (let i = 120; i <= 127; i++) DE_NAMES[i] = 'Reserved for private use';
  DE_NAMES[128] = 'Message authentication code (MAC)';

  function decIso8583Bitmap(bytes) {
    const f = U.field('ISO 8583 Bitmap', bytes);
    if (bytes.length !== 8 && bytes.length !== 16) return Object.assign(f, err('Bitmap must be 8 (primary) or 16 (primary + secondary) bytes'));
    const spec = [];
    for (let i = 0; i < bytes.length; i++) {
      const row = [];
      for (let b = 0; b < 8; b++) {
        const de = i * 8 + b + 1;
        row.push({ mask: 0x80 >> b, text: 'DE ' + de + ': ' + DE_NAMES[de] });
      }
      spec.push(row);
    }
    const bmf = U.bitmapField('ISO 8583 Bitmap', bytes, spec, { note: 'ISO 8583:1987 data element names' });
    const present = [];
    for (let i = 0; i < bytes.length * 8; i++) if (bytes[i >> 3] & (0x80 >> (i & 7))) present.push(i + 1);
    bmf.value = present.length ? 'DE ' + present.join(', ') : 'no data elements';
    bmf.children = present.map(function (de) { return U.field('DE ' + de, null, DE_NAMES[de]); });
    const secondary = !!(bytes[0] & 0x80);
    if (secondary && bytes.length === 8) { bmf.severity = 'warn'; bmf.note += '; bit 1 indicates a secondary bitmap, but only 8 bytes were supplied'; }
    if (!secondary && bytes.length === 16) { bmf.severity = 'warn'; bmf.note += '; 16 bytes supplied, but bit 1 (secondary bitmap present) is not set'; }
    return bmf;
  }

  // ---------------------------------------------------------------- stand-alone decoders

  function standalone(name, fn) {
    return function (bytes, ctx) {
      const f = U.field(name, bytes);
      try { Object.assign(f, fn(bytes, ctx || {})); } catch (e) { Object.assign(f, err(String(e.message || e))); }
      return f;
    };
  }

  const DECODERS = {
    'iso8583-bitmap': {
      name: 'ISO 8583 bitmap (primary / secondary)',
      decode: function (bytes) { return decIso8583Bitmap(bytes); },
      detect: function (bytes) { return bytes.length === 8 || (bytes.length === 16 && (bytes[0] & 0x80)) ? 0.1 : 0; },
    },
    tvr: { name: 'Terminal Verification Results (EMV 95)', decode: standalone('Terminal Verification Results', function (b) { return decTvr(b); }) },
    aip: { name: 'Application Interchange Profile (EMV 82)', decode: standalone('Application Interchange Profile', decAip) },
    'cvm-list': { name: 'CVM List (EMV 8E)', decode: standalone('Cardholder Verification Method (CVM) List', decCvmList) },
    dol: { name: 'Data Object List (PDOL / CDOL / DDOL / TDOL / UDOL)', decode: standalone('Data Object List', decDol) },
    afl: { name: 'Application File Locator (EMV 94)', decode: standalone('Application File Locator', decAfl) },
    'emv-track2': { name: 'Track 2 Equivalent Data (EMV 57)', decode: standalone('Track 2 Equivalent Data', decTrack2) },
    'emv-iad': { name: 'Issuer Application Data (EMV 9F10)', decode: standalone('Issuer Application Data', decIad) },
    'emv-pin-block': { name: 'EMV plaintext PIN block (VERIFY P2=80)', decode: function (bytes) { return U.field('Plaintext PIN block', bytes, null, { children: pinBlockFields(bytes) }); } },
  };

  // ---------------------------------------------------------------- module

  // Offline data authentication with stored CA public keys (emv-oda.js), run by dec-core.js after a trace
  // or TLV string is decoded when the caller passes opts.capk.
  let odaLib = null;
  function oda() {
    if (odaLib) return odaLib;
    if (typeof module === 'object' && module.exports && typeof require === 'function') {
      try { odaLib = require('./emv-oda.js'); } catch (e) { odaLib = null; }
    } else if (typeof self !== 'undefined' && self.EmvOda) odaLib = self.EmvOda;
    return odaLib;
  }

  // ---------------------------------------------------------------- AFL links (trace)
  // After a trace is decoded (dec-core.js calls linkTrace for every trace), each AFL record field gets
  // the READ RECORD exchange that read it, and each READ RECORD gets its AFL entry, as field links
  // ({ id, link: { to, label } }, see docs/DECODER-CONTRACT.md). Uses EmvOda.gatherTrace for the
  // per-application sessions (SELECT ... GPO ... READ RECORD).
  const AFL_SW = { '9000': 'OK', '6A83': 'record not found', '6A82': 'file not found', '6981': 'command incompatible with file structure', '6986': 'command not allowed' };
  function swText(sw) { return sw + (AFL_SW[sw] ? ' ' + AFL_SW[sw] : ''); }
  function exName(ex) { return 'exchange #' + ex.n; }
  function cmdHead(ex) {
    const b = ex.cmd && ex.cmd.bytes;
    if (!b || b.length < 4) return 'READ RECORD';
    return 'READ RECORD ' + hx(b[0]) + ' ' + hx(b[1]) + ' ' + hx(b[2]) + ' ' + hx(b[3]);
  }
  function exId(ex) {
    if (ex.cmdField && !ex.cmdField.id) ex.cmdField.id = 'exchange-' + ex.n;
    return ex.cmdField ? ex.cmdField.id : null;
  }
  function walkFields(list, fn) { for (const f of list || []) { if (!f || typeof f !== 'object') continue; if (fn(f) === false) return false; if (walkFields(f.children, fn) === false) return false; } }
  function findTagField(root, tag) { let r = null; walkFields([root], (f) => { if (f.tag === tag) { r = f; return false; } }); return r; }
  function recName(r) { return 'SFI ' + r.sfi + ' record ' + r.rec; }
  function addChild(f, c) { if (f) f.children = (f.children || []).concat([c]); }

  function linkTrace(info) {
    if (!info || info.kind !== 'trace') return;
    linkDirectories(info.exchanges || []);
    const O = oda();
    if (!O || !O.gatherTrace) return;
    const sessions = O.gatherTrace(info.exchanges || []);
    let sn = 0;
    for (const s of sessions) {
      // One group per GET PROCESSING OPTIONS with an AFL: the reads after it, up to the next GPO.
      const groups = [];
      if (s.aflEx && s.afl) groups.push({ ex: s.aflEx, afl: s.afl, reads: [] });
      for (const rd of s.reads) {
        if (!rd.aflEx || !rd.afl) continue;
        let g = groups.find((x) => x.ex === rd.aflEx);
        if (!g) { g = { ex: rd.aflEx, afl: rd.afl, reads: [] }; groups.unshift(g); }
        g.reads.push(rd);
      }
      groups.sort((a, b) => a.ex.n - b.ex.n);
      for (const g of groups) { sn++; linkSession(g, sn); }
    }
  }

  // Find the decoded AFL field in the GPO response; if no decoder made one (a kernel module that
  // rejects the response format), add a decode of the AFL bytes to the response.
  function aflFieldOf(ex, afl) {
    if (!ex.respField) return null;
    const f = findTagField(ex.respField, '94');
    if (f) return f;
    const g = Object.assign(U.field('Application File Locator (AFL)', null, null, { tag: '94' }), decAfl(afl));
    g.note = 'AFL ' + U.hex(afl) + ' from the GET PROCESSING OPTIONS response, decoded for the links to READ RECORD. ' + (g.note || '');
    addChild(ex.respField, g);
    return g;
  }

  function linkSession(g, sn) {
    const afl = g.afl;
    if (!afl.length || afl.length % 4) return; // decAfl already reports an invalid AFL
    const aflField = aflFieldOf(g.ex, afl);
    if (aflField && !aflField.id) aflField.id = 'afl-' + sn;
    // AFL records in AFL order, with their decoded fields when the AFL field was decoded by decAfl.
    const recs = [];
    const entries = [];
    if (afl.length % 4 === 0) {
      for (let i = 0; i < afl.length; i += 4) {
        const e = { entry: i / 4 + 1, sfi: afl[i] >> 3, first: afl[i + 1], last: afl[i + 2], oda: afl[i + 3] };
        entries.push(e);
        for (let rec = e.first; rec <= e.last && e.first > 0; rec++) {
          recs.push({ entry: e.entry, sfi: e.sfi, rec: rec, oda: rec < e.first + e.oda, e: e, reads: [], pos: recs.length, field: null });
        }
      }
    }
    if (aflField) {
      walkFields(aflField.children, (f) => {
        const m = f.aflRecord;
        if (!m) return;
        const r = recs.find((x) => x.entry === m.entry && x.rec === m.rec && !x.field);
        if (r) r.field = f;
      });
    }
    for (const r of recs) {
      if (!r.field) continue;
      r.field.id = 'afl-' + sn + '-e' + r.entry + '-r' + r.rec;
    }
    // Reads, in trace order (only SFI reads: P2 = SFI << 3 | 4).
    const extra = [];
    let maxPos = -1;
    for (const rd of g.reads) {
      if ((rd.p2 & 7) !== 4) continue;
      const r = recs.find((x) => x.sfi === rd.sfi && x.rec === rd.rec);
      exId(rd.ex);
      const cmdF = U.field('AFL', null, null);
      const sw = swText(rd.sw);
      if (r) {
        const first = !r.reads.length;
        r.reads.push(rd);
        const e = r.e;
        cmdF.value = 'entry ' + e.entry + ' (SFI ' + e.sfi + ', record' + (e.last !== e.first ? 's ' + e.first + '–' + e.last : ' ' + e.first) + '), record ' + r.rec +
          (r.oda ? ' is for offline data authentication' : ' is not for offline data authentication');
        const notes = ['Card answered ' + sw + '.'];
        if (!rd.ok) {
          cmdF.severity = 'warn';
          notes.push('The AFL lists this record but the card did not return it: the terminal terminates the transaction when a record in the AFL cannot be read (EMV Book 3 10.2).');
        }
        if (!first) notes.push('Read again (first read in ' + exName(r.reads[0].ex) + ').');
        else if (r.pos < maxPos) notes.push('Read out of AFL order: the AFL lists this record before records already read. Terminals normally read the records in AFL order; the static data for offline data authentication is concatenated in AFL order regardless (EMV Book 3 10.3).');
        if (first) maxPos = Math.max(maxPos, r.pos);
        cmdF.note = notes.join(' ');
        if (r.field) cmdF.link = { to: r.field.id, label: '→ AFL entry ' + e.entry + ' record ' + r.rec };
      } else {
        cmdF.value = 'not listed in the AFL';
        cmdF.note = 'Card answered ' + sw + '. The AFL from GET PROCESSING OPTIONS does not list SFI ' + rd.sfi + ' record ' + rd.rec + ' (EMV Book 3 10.2).';
        let x = extra.find((y) => y.sfi === rd.sfi && y.rec === rd.rec);
        if (!x) { x = { sfi: rd.sfi, rec: rd.rec, reads: [] }; extra.push(x); }
        x.reads.push(rd);
        if (aflField) cmdF.link = { to: 'afl-' + sn + '-x-' + rd.sfi + '-' + rd.rec, label: '→ AFL (not listed)' };
      }
      addChild(rd.ex.cmdField, cmdF);
      if (rd.ex.respField) addChild(rd.ex.respField, Object.assign({}, cmdF, cmdF.link ? { link: Object.assign({}, cmdF.link) } : {}));
    }
    if (!aflField) return;
    // AFL record fields: read in which exchange.
    const missing = [];
    for (const r of recs) {
      if (!r.field) continue;
      const odaText = aflOdaText(r.oda);
      const ok = r.reads.find((x) => x.ok);
      const shown = ok || r.reads[0];
      if (shown) {
        r.field.value = odaText + ' — ' + (ok ? 'read' : 'requested') + ' in ' + exName(shown.ex) + ' (' + cmdHead(shown.ex) + ', ' + swText(shown.sw) + ')';
        const others = r.reads.filter((x) => x !== shown).map((x) => exName(x.ex) + ' (' + x.sw + ')');
        if (others.length) r.field.note = 'Also read in ' + others.join(', ') + '.';
        if (!ok) { r.field.severity = 'warn'; r.field.note = (r.field.note ? r.field.note + ' ' : '') + 'The card did not return this record.'; missing.push(recName(r)); }
        const id = exId(shown.ex);
        if (id) r.field.link = { to: id, label: '→ ' + exName(shown.ex) };
      } else {
        r.field.value = odaText + ' — not read in this trace';
        r.field.severity = 'warn';
        r.field.note = 'Every record in the AFL is read with READ RECORD (EMV Book 3 10.2)' + (r.oda ? '; this one is also needed for offline data authentication.' : '.');
        missing.push(recName(r));
      }
    }
    const read = recs.length - missing.length;
    const odaCount = recs.filter((r) => r.oda).length;
    let value = aflSummary(entries.length, recs.length, odaCount) + '; ' + read + ' of ' + recs.length + ' read';
    if (missing.length) value += ', missing: ' + missing.join(', ');
    if (extra.length) {
      value += '; read but not in the AFL: ' + extra.map((x) => {
        const okRead = x.reads.find((y) => y.ok);
        return recName(x) + (okRead ? '' : ' (' + x.reads[0].sw + ')');
      }).join(', ');
    }
    aflField.value = value;
    if (missing.length && aflField.severity !== 'error') aflField.severity = 'warn';
    if (extra.length) {
      const g = U.field('Records read but not listed in the AFL', null, String(extra.length), {
        note: 'READ RECORD commands in this application for records the AFL does not list (for example a transaction log or proprietary data).',
        children: extra.map((x) => {
          const rd = x.reads.find((y) => y.ok) || x.reads[0];
          const f = U.field(recName(x), null, (rd.ok ? 'read' : 'requested') + ' in ' + exName(rd.ex) + ' (' + cmdHead(rd.ex) + ', ' + swText(rd.sw) + ')');
          f.id = 'afl-' + sn + '-x-' + x.sfi + '-' + x.rec;
          const id = exId(rd.ex);
          if (id) f.link = { to: id, label: '→ ' + exName(rd.ex) };
          if (x.reads.length > 1) f.note = 'Also read in ' + x.reads.filter((y) => y !== rd).map((y) => exName(y.ex)).join(', ') + '.';
          return f;
        }),
      });
      addChild(aflField, g);
    }
  }

  // ---------------------------------------------------------------- PPSE / PSE directory links (trace)
  // SELECT PPSE ('2PAY.SYS.DDF01') responses and the PSE records (SELECT '1PAY.SYS.DDF01', then READ
  // RECORD of the directory SFI from tag 88) list the applications (61 entries). Each entry gets the
  // SELECT by AID exchanges that selected it, each SELECT by AID the entry it matches, and the
  // directory a summary. Ids: ppse-D / pse-D on the directory (D counts the successful SELECT PPSE / PSE),
  // ppse-D-eK / pse-D-eK on entry K.
  const PPSE_HEX = '325041592E5359532E4444463031';
  const PSE_HEX = '315041592E5359532E4444463031';
  const SEL_SW = {
    '9000': 'OK', '6A82': 'file or application not found', '6283': 'selected file deactivated (application blocked)',
    '6A81': 'function not supported (card blocked)', '6A86': 'incorrect P1-P2', '6D00': 'INS not supported', '6E00': 'CLA not supported',
    '6A83': 'record not found',
  };
  function selSwText(sw) { return sw ? sw + (SEL_SW[sw] ? ' ' + SEL_SW[sw] : /^61/.test(sw) ? ' (more data, GET RESPONSE)' : '') : 'no response'; }
  function swOf(r) { return r && r.length >= 2 ? hx(r[r.length - 2]) + hx(r[r.length - 1]) : null; }
  function dataOf(r) { return r && r.length > 2 ? r.subarray(0, r.length - 2) : null; }
  function apduHead(ex, name) {
    const b = ex.cmd && ex.cmd.bytes;
    return b && b.length >= 4 ? name + ' ' + hx(b[0]) + ' ' + hx(b[1]) + ' ' + hx(b[2]) + ' ' + hx(b[3]) : name;
  }
  function tlvNodes(bytes) { if (!bytes || !bytes.length) return []; try { return Codec.decodeTlv(bytes); } catch (e) { return []; } }
  function findNodeHex(nodes, tag) {
    for (const n of nodes || []) {
      if (n.tag === tag) return n.value;
      const r = findNodeHex(n.children, tag);
      if (r != null) return r;
    }
    return null;
  }
  function tagFields(root, tag) { const r = []; walkFields(root ? [root] : [], (f) => { if (f.tag === tag) r.push(f); }); return r; }
  function entryInfoOf(f) {
    let e = null;
    if (typeof f.hex === 'string' && f.hex && /^[0-9A-Fa-f]*$/.test(f.hex) && f.hex.length % 2 === 0) e = dirEntryInfo(Codec.hexToBytes(f.hex));
    if (e) return e;
    // No parsable value: take the decoded children.
    const kid = (t) => (f.children || []).find((c) => c && c.tag === t);
    const h = (t) => { const c = kid(t); return c && typeof c.hex === 'string' ? c.hex.toUpperCase() : null; };
    const p = h('87');
    return { aid: h('4F'), ddf: h('9D'), label: h('50') ? U.ascii(Codec.hexToBytes(h('50'))) : null, pref: null,
      prio: p && p.length === 2 ? parseInt(p, 16) & 0x0F : null, confirm: !!(p && parseInt(p, 16) & 0x80), kernel: null, ext: h('9F29') };
  }
  function selShort(sel) {
    return apduHead(sel.ex, 'SELECT') + ', ' + selSwText(sel.sw) + (sel.fin !== sel.ex ? ' via GET RESPONSE in ' + exName(sel.fin) : '');
  }

  function linkDirectories(exchanges) {
    // Pass 1: SELECT by name (a GET RESPONSE continuation has the SELECT as its cmd) and READ RECORD, in order.
    const events = [];
    const byCmd = new Map();
    for (const ex of exchanges) {
      const c = ex.cmd;
      if (!c) continue;
      if (c.ins === 0xa4 && c.p1 === 0x04 && c.data && c.data.length) {
        let s = byCmd.get(c);
        if (!s) { s = { ex: ex, fin: ex, name: U.hex(c.data), next: (c.p2 & 0x03) === 0x02 }; byCmd.set(c, s); events.push({ sel: s }); }
        else s.fin = ex;
        s.sw = swOf(ex.resp);
        s.ok = s.sw === '9000';
      } else if (c.ins === 0xb2) events.push({ rr: ex });
    }
    const cnt = { PPSE: 0, PSE: 0 };
    let cur = null;
    const dirs = [];
    for (const ev of events) {
      if (ev.rr) {
        if (cur && cur.kind === 'PSE' && !cur.failed && !cur.closed && cur.sfi) {
          const ex = ev.rr;
          const c = ex.cmd;
          if ((c.p2 & 7) === 4 && c.p2 >> 3 === cur.sfi) readPseRecord(cur, ex);
        }
        continue;
      }
      const s = ev.sel;
      if (s.name === PPSE_HEX || s.name === PSE_HEX) {
        const kind = s.name === PPSE_HEX ? 'PPSE' : 'PSE';
        const d = { kind: kind, sel: s, k: s.ok ? ++cnt[kind] : 0, entries: [], records: [], sfi: null, failed: !s.ok, field: null, sels: [], closed: false };
        d.id = kind.toLowerCase() + '-' + d.k;
        dirs.push(d);
        cur = d;
        if (!s.ok) continue;
        const respField = s.fin.respField;
        if (kind === 'PPSE') {
          const fs = tagFields(respField, '61');
          fs.forEach((f) => addEntry(d, f, s.fin, null));
          d.field = findTagField(respField, 'BF0C');
          if (!d.field && respField) {
            d.field = U.field('PPSE directory', null, null);
            addChild(respField, d.field);
          }
        } else {
          const sfi = findNodeHex(tlvNodes(dataOf(s.fin.resp)), '88');
          d.sfi = sfi && sfi.length === 2 ? parseInt(sfi, 16) & 0x1F : null;
          if (respField) {
            d.field = U.field('PSE directory', null, null);
            addChild(respField, d.field);
          }
        }
        if (d.field) d.field.id = d.id;
        continue;
      }
      // SELECT by AID: match against the latest directory.
      if (!cur) continue;
      if (cur.kind === 'PSE') cur.closed = true; // records read after an application SELECT are application data
      linkSelect(cur, s);
    }
    for (const d of dirs) if (!d.failed) finishDirectory(d);
  }

  function addEntry(d, f, ex, rec) {
    const k = d.entries.length + 1;
    const e = { k: k, field: f, info: entryInfoOf(f), ex: ex, rec: rec, sels: [] };
    d.entries.push(e);
    f.id = d.id + '-e' + k;
    f.value = 'Entry ' + k + ': ' + dirEntryText(e.info);
    return e;
  }

  function readPseRecord(d, ex) {
    const sw = swOf(ex.resp);
    const r = { rec: ex.cmd.p1, ex: ex, sw: sw, entries: [] };
    d.records.push(r);
    if (sw === '9000' && ex.respField) {
      for (const f of tagFields(ex.respField, '61')) r.entries.push(addEntry(d, f, ex, r.rec));
    }
    const ok = sw === '9000';
    const f = U.field('PSE directory', null, ok ? 'record ' + r.rec + ' of the directory (SFI ' + d.sfi + '): ' + r.entries.length + ' entr' + (r.entries.length === 1 ? 'y' : 'ies') + (r.entries.length ? ' (' + r.entries.map((e) => 'entry ' + e.k).join(', ') + ')' : '')
      : 'record ' + r.rec + ' of the directory (SFI ' + d.sfi + '): ' + selSwText(sw), {
      note: sw === '6A83' ? 'Record not found: the end of the directory; the terminal stops reading the PSE records (EMV Book 1 12.3.2).' : 'The PSE from ' + exName(d.sel.ex) + ' names SFI ' + d.sfi + ' (88) for its directory records (EMV Book 1 12.3.2).',
      link: { to: d.id, label: '→ PSE directory' },
    });
    exId(ex);
    addChild(ex.cmdField, f);
    if (ex.respField) addChild(ex.respField, Object.assign({}, f, { link: Object.assign({}, f.link) }));
  }

  function linkSelect(d, s) {
    const name = s.name;
    let df = null;
    if (s.ok) df = findNodeHex(tlvNodes(dataOf(s.fin.resp)), '84');
    if (df) df = df.toUpperCase();
    const cands = d.entries.filter((e) => e.info.aid);
    let m = null;
    let how = null;
    let exhausted = null;
    const exact = cands.filter((e) => e.info.aid === name);
    const ext = cands.filter((e) => e.info.ext && e.info.aid + e.info.ext === name);
    const partial = cands.filter((e) => e.info.aid.length > name.length && e.info.aid.indexOf(name) === 0);
    if (exact.length) { m = exact[0]; how = 'exact'; }
    else if (ext.length) { m = ext[0]; how = 'ext'; }
    else if (partial.length) {
      how = 'partial';
      m = (df && partial.find((e) => e.info.aid === df)) || null;
      if (!m && s.next) {
        // SELECT NEXT: an entry with this name that the earlier selections (since the last first-occurrence
        // SELECT of the name) did not return. The card's order is its own.
        let i = d.sels.length - 1;
        while (i >= 0 && !(d.sels[i].s.name === name && !d.sels[i].s.next)) i--;
        const done = d.sels.slice(Math.max(i, 0)).filter((x) => x.s.name === name && x.e).map((x) => x.e);
        m = partial.find((e) => done.indexOf(e) < 0) || null;
        if (!m) exhausted = done;
      }
      if (!m && !s.next) m = partial[0];
    }
    d.sels.push({ s: s, e: m, how: how, exhausted: !!exhausted });
    if (m) m.sels.push({ s: s, how: how });
    exId(s.ex);
    const where = d.kind + ' in ' + exName(d.sel.ex);
    const notes = ['Card answered ' + selSwText(s.sw) + '.'];
    if (s.next) notes.push('SELECT NEXT (P2 = 02): the card returns the next application whose name starts with the selected name (EMV Book 1 12.3.3).');
    let f;
    if (d.failed) {
      f = U.field('Directory entry', null, 'no directory: SELECT ' + d.kind + ' in ' + exName(d.sel.ex) + ' failed (' + selSwText(d.sel.sw) + ')', {
        note: notes.concat(['Without a ' + d.kind + ' the terminal selects from its own list of AIDs (' + (d.kind === 'PSE' ? 'EMV Book 1 12.3.3' : 'contactless: EMV Contactless Book B 3.3.3, or a contact fallback') + ').']).join(' '),
        link: { to: exId(d.sel.ex), label: '→ ' + exName(d.sel.ex) },
      });
    } else if (m) {
      const kind = how === 'exact' ? '' : how === 'ext' ? ' (ADF Name + Extended Selection ' + m.info.ext + ')' : ' (partial name: the entry\'s AID ' + m.info.aid + ' starts with the selected name)';
      f = U.field('Directory entry', null, 'entry ' + m.k + ' of the ' + where + kind + ': ' + dirEntryText(m.info), {
        link: { to: m.field.id, label: '→ ' + d.kind + ' entry ' + m.k },
      });
      if (how === 'ext') notes.push('Entry Point appends the Extended Selection (9F29) to the ADF Name when the kernel supports it (EMV Contactless Book B 3.3.2.5).');
      if (df && df !== m.info.aid && how !== 'ext') { f.severity = 'warn'; notes.push('The card returned DF Name ' + df + ' (84), not the entry\'s ADF Name.'); }
      f.note = notes.join(' ');
    } else if (exhausted) {
      f = U.field('Directory entry', null, 'no further entry: the ' + d.kind + ' entries starting with ' + name + ' were already returned (' + exhausted.map((e) => 'entry ' + e.k).join(', ') + ')', {
        note: notes.concat([s.ok ? 'The card returned another application than the ' + d.kind + ' lists.' : 'The card answers 6A82 when no further application matches: the end of the partial-name loop.']).join(' '),
      });
      if (!s.ok) delete f.severity; else f.severity = 'warn';
      if (d.field) f.link = { to: d.id, label: '→ ' + d.kind + ' directory' };
    } else {
      f = U.field('Directory entry', null, 'not listed in the ' + where, {
        note: notes.concat([
          d.kind === 'PPSE' ? 'The AID is not in the PPSE: a selection from the terminal\'s own list (Entry Point builds the candidate list from the PPSE only, EMV Contactless Book B 3.3).'
            : 'The AID is not in the PSE directory: a selection from the terminal\'s list of AIDs (EMV Book 1 12.3.3).']).join(' '),
      });
      if (d.field) f.link = { to: d.id, label: '→ ' + d.kind + ' directory' };
    }
    addChild(s.ex.cmdField, f);
    if (s.fin.respField) addChild(s.fin.respField, Object.assign({}, f, f.link ? { link: Object.assign({}, f.link) } : {}));
  }

  function finishDirectory(d) {
    const selected = [];
    const failed = [];
    const notSel = [];
    for (const e of d.entries) {
      const ok = e.sels.find((x) => x.s.ok);
      const shown = ok || e.sels[0];
      const g = U.field('Selection', null, null);
      if (shown) {
        g.value = (ok ? 'selected' : 'SELECT failed') + ' in ' + exName(shown.s.ex) + ' (' + selShort(shown.s) + ')' + (shown.how === 'partial' ? ', by partial name ' + shown.s.name : shown.how === 'ext' ? ', with Extended Selection' : '');
        g.link = { to: exId(shown.s.ex), label: '→ ' + exName(shown.s.ex) };
        const others = e.sels.filter((x) => x !== shown).map((x) => exName(x.s.ex) + ' (' + (x.s.sw || 'no response') + ')');
        if (others.length) g.note = 'Also selected in ' + others.join(', ') + '.';
        if (ok) selected.push(e); else { g.severity = 'warn'; failed.push(e); }
      } else {
        g.value = 'not selected in this trace';
        notSel.push(e);
      }
      if (e.rec != null) g.note = ((g.note ? g.note + ' ' : '') + 'Listed in PSE record ' + e.rec + ' (' + exName(e.ex) + ').');
      addChild(e.field, g);
    }
    const n = d.entries.length;
    const ent = (list) => list.map((e) => 'entry ' + e.k + (e.info.aid ? ' (' + e.info.aid + ')' : '')).join(', ');
    let v = n + ' entr' + (n === 1 ? 'y' : 'ies');
    if (d.kind === 'PSE') v += ' in ' + d.records.filter((r) => r.sw === '9000').length + ' record' + (d.records.filter((r) => r.sw === '9000').length === 1 ? '' : 's') + (d.sfi ? ' of SFI ' + d.sfi : '');
    if (selected.length) v += '; selected: ' + ent(selected);
    if (failed.length) v += '; SELECT failed: ' + failed.map((e) => 'entry ' + e.k + ' (' + e.sels[0].s.sw + ')').join(', ');
    if (notSel.length) v += '; not selected: ' + notSel.map((e) => e.k).join(', ');
    const byPrio = d.entries.filter((e) => e.info.aid).slice().sort((a, b) => (a.info.prio || 16) - (b.info.prio || 16) || a.k - b.k);
    if (byPrio.length > 1) v += '; candidates by priority: ' + byPrio.map((e) => 'entry ' + e.k + ' (' + (e.info.prio ? 'priority ' + e.info.prio : 'no priority') + (e.info.confirm ? ', confirmation' : '') + ')').join(', ');
    const unlisted = d.sels.filter((x) => !x.e && !x.exhausted);
    if (unlisted.length) v += '; selected but not listed: ' + unlisted.map((x) => x.s.name + ' (' + exName(x.s.ex) + ')').join(', ');
    if (!d.field) return;
    d.field.value = v;
    const notes = [d.kind === 'PPSE'
      ? 'Entry Point builds the candidate list from the PPSE entries whose AID and kernel the terminal supports, and selects the highest priority (EMV Contactless Book B 3.3).'
      : 'The terminal reads the directory records of the PSE (SFI from 88) until record not found, and builds the candidate list from the entries whose AID it supports, in priority order (EMV Book 1 12.3.2).'];
    if (d.kind === 'PSE' && !d.sfi) notes.push('No SFI (88) in the PSE FCI.');
    d.field.note = notes.join(' ') + (d.field.note ? ' ' + d.field.note : '');
    if (d.kind === 'PSE') {
      // The PSE entries are in other exchanges: list them here, linked.
      d.field.children = (d.field.children || []).concat(d.entries.map((e) => U.field('Entry ' + e.k, null, dirEntryText(e.info) + ' — record ' + e.rec + ' in ' + exName(e.ex), {
        link: { to: e.field.id, label: '→ PSE entry ' + e.k },
      })));
    }
  }

  return {
    id: 'emv',
    annotate: function (info, opts) { const O = oda(); return O ? O.annotate(info, opts) : null; },
    linkTrace: linkTrace,
    tags: TAGS,
    commands: COMMANDS,
    statusWords: {
      '6283': 'Selected file deactivated (EMV: on SELECT, the selected application is blocked)',
      '6985': 'Conditions of use not satisfied (EMV GPO: use another application)',
      '6A81': 'Function not supported (EMV: on SELECT, card blocked or command not supported)',
      '6984': 'Referenced data invalidated (EMV VERIFY: PIN Try Limit exceeded)',
      '6983': 'Authentication method blocked (EMV VERIFY: PIN Try Limit exceeded)',
      '63CX': 'Verification failed, X tries remaining (EMV VERIFY: PIN tries remaining)',
      '6A83': 'Record not found (EMV READ RECORD: end of records)',
      '6A88': 'Referenced data not found (EMV GET DATA: data object not available)',
    },
    decoders: DECODERS,
    // exposed for reuse / tests
    helpers: {
      decTvr: decTvr, decAip: decAip, decCvmList: decCvmList, decAfl: decAfl, decDol: decDol, decTrack2: decTrack2,
      decTrack1: decTrack1, decIad: decIad, pinBlockFields: pinBlockFields, decIso8583Bitmap: decIso8583Bitmap,
      aidName: aidName, currencyText: currencyText, countryText: countryText, splitDolData: splitDolData,
      CURRENCIES: CURRENCIES, COUNTRIES: COUNTRIES, AIDS: AIDS,
    },
  };
});
