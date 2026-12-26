/*
 * EMV Certification Authority public keys (CAPKs) kept by the user, for the APDU / Card and TLV decoders.
 * Browser: window.CapkStore. Node: require('./capk-store.js').
 *
 * These are public keys: nothing secret is stored. In the browser the list lives in this browser's
 * localStorage under one key ('dfc.capks.v1'), on this device only, and only once the user adds a key;
 * when localStorage is not available an in-memory list is used instead.
 *
 * Key model (normalize() gives this shape; every hex value is uppercase, no spaces):
 *   { rid: 'A000000003',            5 bytes
 *     index: '92',                  CA Public Key Index, 1 byte
 *     type: 'rsa' | 'ecc',
 *     modulus, exponent,            RSA
 *     suite, curve, pub,            ECC: algorithm suite indicator ('10', '11', '80', ...), curve name and
 *                                   the public key point (04||X||Y, 02/03||X or the x-coordinate alone)
 *     hashAlg: '01',                hash algorithm indicator of the check sum (01 = SHA-1)
 *     checksum: '' | 40+ hex,       check sum given with the key (EMV Book 2 Tables 30 / 31)
 *     expiry: '' | 'YYYY-MM-DD',
 *     kind: '' | 'test' | 'live',
 *     label, notes }
 *
 * Pure functions: normalize, validate, checksum, parseExpiry, isExpired, parseImport, exportJson,
 * find (lookup in an array). createStore() wraps a storage object (localStorage-like) with a size cap and
 * change events; CapkStore.browser() is the shared store of the page.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory(require('./hashes.js'), require('./ecc.js'));
  else root.CapkStore = factory(root.CryptoHash, root.EccCrypto, root);
})(typeof self !== 'undefined' ? self : this, function (HashArg, EccArg, root) {
  'use strict';

  const STORAGE_KEY = 'dfc.capks.v1';
  const MAX_BYTES = 512 * 1024; // characters of the stored JSON
  const MAX_KEYS = 500;
  const Hash = () => HashArg || (root && root.CryptoHash);
  const Ecc = () => EccArg || (root && root.EccCrypto);

  // ECC suites for CA keys (EMV Book 2 B2.4.1 Table 48): curve and the hash used for signatures.
  const ECC_SUITES = {
    '10': { curve: 'P-256', hash: 'sha256', field: 32, name: 'EC-SDSA, SHA-256, P-256' },
    '11': { curve: 'P-521', hash: 'sha512', field: 66, name: 'EC-SDSA, SHA-512, P-521' },
    '12': { curve: 'P-256', hash: 'sha3-256', field: 32, name: 'EC-SDSA, SHA-3 256, P-256' },
    '13': { curve: 'P-521', hash: 'sha3-512', field: 66, name: 'EC-SDSA, SHA-3 512, P-521' },
    '80': { curve: 'SM2', hash: 'sm3', field: 32, name: 'SM2-DSA, SM3, SM2-P256' },
  };
  const HASH_IDS = { '01': 'sha1', '02': 'sha256', '03': 'sha512', '04': 'sha3-256', '05': 'sha3-512', '80': 'sm3' };

  // ---------- small helpers ----------
  function cleanHex(v) { return String(v == null ? '' : v).replace(/0x/gi, '').replace(/[\s:]/g, '').toUpperCase(); }
  const isHex = (s) => /^[0-9A-F]*$/.test(s) && s.length % 2 === 0;
  function hexToBytes(h) {
    const out = new Uint8Array(h.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
    return out;
  }
  function toHex(b) { let s = ''; for (let i = 0; i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16); return s.toUpperCase(); }
  function str(v, max) { const s = v == null ? '' : String(v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim(); return s.length > max ? s.slice(0, max) : s; }
  function pad2(n) { return (n < 10 ? '0' : '') + n; }
  function keyId(rid, index) { return cleanHex(rid) + '/' + cleanHex(index); }

  // Exponent given as hex ('03', '010001') or decimal ('3', '65537').
  function normExponent(v) {
    const s = String(v == null ? '' : v).trim();
    if (/^(3|65537)$/.test(s)) return s === '3' ? '03' : '010001';
    const h = cleanHex(s);
    if (h.length === 1) return '0' + h;
    return h;
  }

  // ---------- expiry ----------
  // Accepts YYMMDD, YYYYMMDD, YYYY-MM-DD, DD.MM.YYYY, DD/MM/YYYY, DD-MM-YYYY, MM/YY, MM/YYYY, YYMM;
  // 'N/A', '-', 'none' and blank mean no expiry. Returns 'YYYY-MM-DD', '' or null (not a date).
  function parseExpiry(v) {
    const s = String(v == null ? '' : v).trim();
    if (!s || /^(n\/?a|none|never|-+|unknown)$/i.test(s)) return '';
    let y, m, d, m2;
    if ((m2 = /^(\d{4})-(\d{1,2})-(\d{1,2})(?:T.*)?$/.exec(s))) { y = +m2[1]; m = +m2[2]; d = +m2[3]; }
    else if ((m2 = /^(\d{1,2})[./-](\d{1,2})[./-](\d{4})$/.exec(s))) { d = +m2[1]; m = +m2[2]; y = +m2[3]; }
    else if ((m2 = /^(\d{4})(\d{2})(\d{2})$/.exec(s))) { y = +m2[1]; m = +m2[2]; d = +m2[3]; }
    else if ((m2 = /^(\d{2})(\d{2})(\d{2})$/.exec(s))) { y = 2000 + +m2[1]; m = +m2[2]; d = +m2[3]; }
    else if ((m2 = /^(\d{1,2})\/(\d{2}|\d{4})$/.exec(s))) { m = +m2[1]; y = m2[2].length === 2 ? 2000 + +m2[2] : +m2[2]; d = 0; }
    else if ((m2 = /^(\d{2})(\d{2})$/.exec(s))) { y = 2000 + +m2[1]; m = +m2[2]; d = 0; }
    else return null;
    if (m < 1 || m > 12 || y < 1990 || y > 2200) return null;
    const last = new Date(Date.UTC(y, m, 0)).getUTCDate();
    if (d === 0) d = last; // month only: valid to its last day
    if (d < 1 || d > last) return null;
    return y + '-' + pad2(m) + '-' + pad2(d);
  }
  function todayIso(now) {
    const t = now instanceof Date ? now : new Date(now == null ? Date.now() : now);
    return t.getUTCFullYear() + '-' + pad2(t.getUTCMonth() + 1) + '-' + pad2(t.getUTCDate());
  }
  // Expired when the expiry day is before today (UTC).
  function isExpired(key, now) { return !!(key && key.expiry && key.expiry < todayIso(now)); }

  // ---------- normalize / validate ----------
  const ALIASES = {
    rid: ['rid', 'ridlist', 'registeredapplicationprovideridentifier', 'aid', 'rid_list'],
    index: ['index', 'ridindex', 'capkindex', 'capki', 'keyindex', 'idx', 'capkidx', 'caindex', 'pkindex', 'certificationauthoritypublickeyindex'],
    modulus: ['modulus', 'mod', 'n', 'capkmodulus', 'publickeymodulus'],
    exponent: ['exponent', 'exp', 'e', 'publicexponent', 'capkexponent'],
    checksum: ['checksum', 'sha1', 'sha-1', 'hash', 'checkvalue', 'capkchecksum', 'check', 'sha'],
    expiry: ['expiry', 'expires', 'expiration', 'expirationdate', 'expirydate', 'expdate', 'validto', 'valid_until', 'validuntil'],
    label: ['label', 'issuer', 'name', 'scheme', 'description', 'paymentsystem'],
    notes: ['notes', 'note', 'comment', 'comments'],
    type: ['type', 'algorithm', 'alg', 'keyalgorithm'],
    kind: ['kind', 'keytype', 'status', 'environment', 'env'],
    hashAlg: ['hashalg', 'hashalgorithm', 'hashalgorithmindicator', 'hashind'],
    suite: ['suite', 'algorithmsuite', 'suiteindicator', 'algorithmsuiteindicator'],
    curve: ['curve'],
    pub: ['pub', 'publickey', 'point', 'q', 'publicpoint'],
  };
  const ALIAS_OF = {};
  for (const k of Object.keys(ALIASES)) for (const a of ALIASES[k]) ALIAS_OF[a] = k;
  const normName = (k) => String(k).toLowerCase().replace(/[\s_\-.()]/g, '');

  function kindOf(v) {
    const s = String(v == null ? '' : v).trim().toLowerCase();
    if (/^(test|testing|dev|development|certification|cert|sandbox)$/.test(s)) return 'test';
    if (/^(live|production|prod)$/.test(s)) return 'live';
    return '';
  }

  // Normalize a loosely named object into the key model. Never throws; problems are reported by validate().
  function normalize(o) {
    const src = o && typeof o === 'object' ? o : {};
    const f = {};
    for (const k of Object.keys(src)) {
      const name = ALIAS_OF[normName(k)] || (ALIASES[k] ? k : null);
      if (name && f[name] === undefined && src[k] !== undefined && src[k] !== null) f[name] = src[k];
    }
    const k = {
      rid: cleanHex(f.rid),
      index: cleanHex(f.index),
      type: 'rsa',
      hashAlg: cleanHex(f.hashAlg) || '01',
      checksum: cleanHex(f.checksum),
      expiry: '',
      kind: kindOf(f.kind),
      label: str(f.label, 120),
      notes: str(f.notes, 500),
    };
    if (k.index.length === 1) k.index = '0' + k.index;
    if (k.rid.length > 10 && /^A0/.test(k.rid)) k.rid = k.rid.slice(0, 10); // an AID: its RID
    const t = String(f.type == null ? '' : f.type).toLowerCase();
    if (t === 'ecc' || t === 'ec' || f.suite !== undefined || f.curve !== undefined || f.pub !== undefined) k.type = 'ecc';
    if (k.type === 'rsa') {
      k.modulus = cleanHex(f.modulus);
      k.exponent = normExponent(f.exponent == null || f.exponent === '' ? '' : f.exponent);
    } else {
      k.suite = cleanHex(f.suite) || '10';
      const s = ECC_SUITES[k.suite];
      k.curve = s ? s.curve : str(f.curve, 20);
      k.pub = cleanHex(f.pub);
    }
    const e = parseExpiry(f.expiry);
    k.expiry = e || '';
    if (e === null) k.expiryInvalid = String(f.expiry);
    return k;
  }

  // Check sum input (Book 2 Table 30: RID || index || modulus || exponent; Table 31: RID || index || suite || X || Y).
  function checksumInput(k) {
    if (k.type === 'ecc') {
      const full = fullPoint(k);
      if (!full) return null;
      return hexToBytes(k.rid + k.index + k.suite + full.slice(2));
    }
    if (!isHex(k.rid + k.index + (k.modulus || '') + (k.exponent || ''))) return null;
    return hexToBytes(k.rid + k.index + k.modulus + k.exponent);
  }
  // Check sum with the given hash ('sha1' default, or a hash algorithm indicator '01', '02', ...).
  function checksum(key, alg) {
    const k = key && key.rid !== undefined && key.type ? key : normalize(key);
    const H = Hash();
    const input = checksumInput(k);
    if (!H || !input) return '';
    const id = HASH_IDS[alg] || alg || 'sha1';
    return toHex(H.digest(id, input));
  }
  // Uncompressed point (04||X||Y) of an ECC key, or null.
  function fullPoint(k) {
    const E = Ecc();
    if (!E || !k.pub || !ECC_SUITES[k.suite] || !isHex(k.pub)) return null;
    const r = E.decodePoint(ECC_SUITES[k.suite].curve, k.pub);
    if (!r || r.error || !r.valid) return null;
    return r.uncompressed || ('04' + r.x + r.y);
  }

  // { ok, errors[], warnings[], bits, checksum: { status: 'valid'|'mismatch'|'none'|'unknown', computed, alg }, expired }
  function validate(key, now) {
    const k = key && key.type ? key : normalize(key);
    const errors = [];
    const warnings = [];
    if (!/^[0-9A-F]{10}$/.test(k.rid)) errors.push('RID must be 5 bytes (10 hex digits)');
    else if (!/^A0/.test(k.rid)) warnings.push('RID does not start with A0 (registered RIDs do)');
    if (!/^[0-9A-F]{2}$/.test(k.index)) errors.push('CA Public Key Index must be 1 byte (2 hex digits)');
    let bits = 0;
    if (k.type === 'rsa') {
      if (!k.modulus) errors.push('Modulus is missing');
      else if (!isHex(k.modulus)) errors.push('Modulus is not hex (or has an odd number of digits)');
      else {
        const n = k.modulus.length / 2;
        bits = n * 8;
        if (/^00/.test(k.modulus)) warnings.push('Modulus starts with a 00 byte');
        if (n < 64 || n > 248) warnings.push('Modulus is ' + n + ' bytes; EMV CA keys are 64-248 bytes (512-1984 bits)');
        if (!/[13579BDF]$/.test(k.modulus)) warnings.push('Modulus is even (an RSA modulus is odd)');
      }
      if (!k.exponent) errors.push('Exponent is missing');
      else if (!isHex(k.exponent)) errors.push('Exponent is not hex');
      else if (k.exponent !== '03' && k.exponent !== '010001') warnings.push('EMV allows only the exponents 3 and 65537 (03 / 010001)');
    } else {
      const s = ECC_SUITES[k.suite];
      if (!s) errors.push('Unknown ECC algorithm suite ' + k.suite + ' (10, 11, 12, 13 or 80)');
      if (!k.pub) errors.push('ECC public key is missing');
      else if (s && !fullPoint(k)) errors.push('Public key is not a point on ' + s.curve + ' (give 04||X||Y, 02/03||X or X)');
      if (s) bits = s.field === 66 ? 521 : 256;
    }
    if (!/^[0-9A-F]{2}$/.test(k.hashAlg)) errors.push('Hash algorithm indicator must be 1 byte');
    if (k.expiryInvalid) errors.push('Expiry "' + k.expiryInvalid + '" is not a date (YYMMDD, YYYY-MM-DD or DD.MM.YYYY)');
    if (k.checksum && !isHex(k.checksum)) errors.push('Check sum is not hex');
    const cs = { status: 'none', computed: '', alg: '' };
    if (!errors.length) {
      if (k.type === 'rsa') {
        cs.alg = HASH_IDS[k.hashAlg] || 'sha1';
        cs.computed = checksum(k, cs.alg);
        if (k.checksum) cs.status = k.checksum === cs.computed ? 'valid' : 'mismatch';
      } else {
        // The ECC check sum hash is not fixed (Book 2 Table 31): try SHA-1, then the suite hash.
        const algs = ['sha1', ECC_SUITES[k.suite].hash, 'sha256'];
        cs.alg = 'sha1';
        cs.computed = checksum(k, 'sha1');
        if (k.checksum) {
          cs.status = 'mismatch';
          for (const a of algs) { const c = checksum(k, a); if (c === k.checksum) { cs.status = 'valid'; cs.alg = a; cs.computed = c; break; } }
        }
      }
      if (cs.status === 'mismatch') warnings.push('Check sum does not match the key (computed ' + cs.computed + ')');
    }
    return { ok: !errors.length, errors, warnings, bits, checksum: cs, expired: isExpired(k, now), key: k };
  }

  // A clean copy for storage / lookups (only model fields).
  function clean(k) {
    const o = { rid: k.rid, index: k.index, type: k.type };
    if (k.type === 'rsa') { o.modulus = k.modulus; o.exponent = k.exponent; } else { o.suite = k.suite; o.curve = k.curve; o.pub = k.pub; }
    o.hashAlg = k.hashAlg || '01';
    if (k.checksum) o.checksum = k.checksum;
    if (k.expiry) o.expiry = k.expiry;
    if (k.kind) o.kind = k.kind;
    if (k.label) o.label = k.label;
    if (k.notes) o.notes = k.notes;
    return o;
  }
  function find(list, rid, index) {
    const id = keyId(rid, index);
    return (list || []).find((k) => keyId(k.rid, k.index) === id) || null;
  }
  function exportJson(list) {
    return JSON.stringify({ format: 'dfc-capks', version: 1, note: 'EMV CA public keys (public data)', keys: (list || []).map(clean) }, null, 2);
  }

  // ---------- import ----------
  // Result: { format, keys: [{ key, line, validation }], report: [{ line, status: 'ok'|'skipped'|'error', reason, text }] }
  function parseImport(text, opts) {
    const s = String(text == null ? '' : text).replace(/^\uFEFF/, '');
    const t = s.trim();
    const out = { format: '', keys: [], report: [] };
    if (!t) { out.format = 'empty'; return out; }
    if (/^[[{]/.test(t)) {
      let j = null;
      try { j = JSON.parse(t); } catch (e) { out.report.push({ line: 1, status: 'error', reason: 'Not valid JSON: ' + e.message }); out.format = 'json'; return out; }
      out.format = 'json';
      const arr = Array.isArray(j) ? j : Array.isArray(j.keys) ? j.keys : Array.isArray(j.capks) ? j.capks : [j];
      arr.forEach((o, i) => addKey(out, normalize(o), i + 1, '', opts));
      return out;
    }
    if (/^</.test(t)) { out.format = 'xml'; parseXml(t, out, opts); return out; }
    const compact = t.replace(/\s+/g, '');
    if (/^[0-9A-Fa-f]+$/.test(compact) && compact.length % 2 === 0 && /9F06|9F22|DF02/i.test(compact) && !/[,\t|]/.test(t)) {
      out.format = 'tlv';
      parseTlvConfig(compact.toUpperCase(), out, opts);
      if (out.keys.length) return out;
      out.report.length = 0;
    }
    out.format = 'table';
    parseTable(s, out, opts);
    return out;
  }

  function addKey(out, k, line, raw, opts) {
    const v = validate(k, opts && opts.now);
    if (!v.ok) { out.report.push({ line, status: 'error', reason: v.errors.join('; '), text: cut(raw) }); return; }
    const dupe = out.keys.find((x) => keyId(x.key.rid, x.key.index) === keyId(k.rid, k.index));
    if (dupe) {
      out.report.push({ line, status: 'skipped', reason: 'Duplicate of line ' + dupe.line + ' (' + k.rid + ' / ' + k.index + '); the later one is kept', text: cut(raw) });
      out.keys.splice(out.keys.indexOf(dupe), 1);
    }
    out.keys.push({ key: clean(v.key), line, validation: { checksum: v.checksum, warnings: v.warnings, bits: v.bits, expired: v.expired } });
    out.report.push({ line, status: 'ok', reason: k.rid + ' / ' + k.index + (v.checksum.status === 'mismatch' ? ' (check sum mismatch)' : ''), text: cut(raw) });
  }
  const cut = (s) => { const x = String(s || '').replace(/\s+/g, ' ').trim(); return x.length > 80 ? x.slice(0, 79) + '…' : x; };

  // XML: <CAPK><RID>..</RID><Index>..</Index><Modulus>..</Modulus><Exponent>..</Exponent>...</CAPK>
  // (tag names in any case; also <Key>, <CAPublicKey>, <PublicKey> blocks). A small own parser: only
  // elements and text, entities &amp; &lt; &gt; &quot; &apos;, no DTDs.
  function parseXml(t, out, opts) {
    const blockRe = /<\s*(capk|key|capublickey|publickey|ca_public_key|cakey)\b[^>]*>([\s\S]*?)<\s*\/\s*\1\s*>/gi;
    let m, n = 0;
    while ((m = blockRe.exec(t))) {
      n++;
      const o = {};
      const attrs = /<[^>]*>/.exec(m[0])[0];
      let a;
      const attrRe = /([A-Za-z_][\w.-]*)\s*=\s*("([^"]*)"|'([^']*)')/g;
      while ((a = attrRe.exec(attrs))) o[a[1]] = unent(a[3] !== undefined ? a[3] : a[4]);
      const elRe = /<\s*([A-Za-z_][\w.-]*)\b[^>]*>([^<]*)<\s*\/\s*\1\s*>/g;
      let e;
      while ((e = elRe.exec(m[2]))) o[e[1]] = unent(e[2]).trim();
      const line = t.slice(0, m.index).split('\n').length;
      addKey(out, normalize(o), line, m[0], opts);
    }
    if (!n) out.report.push({ line: 1, status: 'error', reason: 'No <CAPK> (or <Key>) elements found' });
  }
  function unent(s) { return String(s).replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&'); }

  // Terminal configuration TLV (common EMV L2 convention): 9F06 RID (or AID), 9F22 index, DF05 expiry,
  // DF06 hash algorithm, DF07 public key algorithm, DF02 modulus, DF04 exponent, DF03 check sum.
  // Keys may be wrapped in a template; each 9F06 (or 9F22 after a complete key) starts a new key.
  function parseTlvConfig(h, out, opts) {
    const b = hexToBytes(h);
    const flat = [];
    (function walk(p, end, depth) {
      while (p < end) {
        if (b[p] === 0x00 || b[p] === 0xff) { p++; continue; }
        const t0 = p;
        let tag = b[p++];
        let tagHex = toHex([tag]);
        if ((tag & 0x1f) === 0x1f) { do { if (p >= end) return; tagHex += toHex([b[p]]); } while (b[p++] & 0x80); }
        if (p >= end) return;
        let len = b[p++];
        if (len & 0x80) { const nb = len & 0x7f; if (nb > 3 || p + nb > end) return; len = 0; for (let i = 0; i < nb; i++) len = len * 256 + b[p++]; }
        if (p + len > end) return;
        if ((parseInt(tagHex.slice(0, 2), 16) & 0x20) && depth < 4) walk(p, p + len, depth + 1);
        else flat.push({ tag: tagHex, value: toHex(b.subarray(p, p + len)), at: t0 });
        p += len;
      }
    })(0, b.length, 0);
    let cur = null;
    let n = 0;
    const flush = () => {
      if (!cur) return;
      n++;
      const exp = cur.DF05 ? (/^3\d{3,7}$/.test(cur.DF05) ? asciiOf(cur.DF05) : cur.DF05) : '';
      const k = normalize({ rid: cur['9F06'], index: cur['9F22'], modulus: cur.DF02, exponent: cur.DF04, checksum: cur.DF03, hashAlg: cur.DF06, expiry: exp });
      addKey(out, k, n, (cur['9F06'] || '') + ' ' + (cur['9F22'] || ''), opts);
      cur = null;
    };
    for (const e of flat) {
      if (e.tag === '9F06' || (e.tag === '9F22' && cur && cur['9F22'])) flush();
      if (!cur) cur = {};
      if (cur[e.tag] === undefined) cur[e.tag] = e.value;
    }
    flush();
  }
  function asciiOf(h) { let s = ''; for (let i = 0; i < h.length; i += 2) s += String.fromCharCode(parseInt(h.substr(i, 2), 16)); return s; }

  // ---- tables: EFTlab-style lists copied from a browser (tab separated), markdown / pipe tables, CSV,
  // "rid,index,modulus,exponent[,expiry][,checksum]" lines, or whitespace separated text.
  const HEADER_WORDS = /\b(rid|modulus|exponent|index|sha-?1|checksum|issuer|expires|key\s*length|key\s*type)\b/i;
  function splitCells(line) {
    const l = line.replace(/\r$/, '');
    if (l.indexOf('\t') !== -1) return l.split('\t').map((c) => c.trim());
    if (/^\s*\|/.test(l) || (l.match(/\|/g) || []).length >= 2) {
      let cells = l.split('|').map((c) => c.trim());
      if (/^\s*\|/.test(l)) cells = cells.slice(1);
      if (/\|\s*$/.test(l)) cells = cells.slice(0, -1);
      return cells;
    }
    if (/[,;]/.test(l)) return csvSplit(l, l.indexOf(',') !== -1 ? ',' : ';');
    return l.trim().split(/\s+/);
  }
  function csvSplit(l, sep) {
    const out = [];
    let cur = '', q = false;
    for (let i = 0; i < l.length; i++) {
      const c = l[i];
      if (q) {
        if (c === '"' && l[i + 1] === '"') { cur += '"'; i++; } else if (c === '"') q = false; else cur += c;
      } else if (c === '"') q = true;
      else if (c === sep) { out.push(cur.trim()); cur = ''; } else cur += c;
    }
    out.push(cur.trim());
    return out;
  }
  // Column name -> field, for header rows.
  function headerField(name) {
    const n = name.toLowerCase().replace(/[^a-z0-9]/g, '');
    if (!n) return null;
    if (/^(ridindex|index|idx|capki|capkindex|keyindex|caindex|pkindex)$/.test(n)) return 'index';
    if (/^(ridlist|rid|aid)$/.test(n)) return 'rid';
    if (/^(exponent|exp|e)$/.test(n)) return 'exponent';
    if (/^(modulus|mod|n|key)$/.test(n)) return 'modulus';
    if (/^(keylength|length|bits|size|keysize)$/.test(n)) return 'bits';
    if (/^(sha1|checksum|hash|sha|checkvalue)$/.test(n)) return 'checksum';
    if (/^(keytype|type|status|environment)$/.test(n)) return 'kind';
    if (/^(expires|expiry|expiration|expirydate|expirationdate|validto|expdate)$/.test(n)) return 'expiry';
    if (/^(issuer|name|scheme|label|description|paymentsystem)$/.test(n)) return 'label';
    if (/^(hashalg|hashalgorithm)$/.test(n)) return 'hashAlg';
    return null;
  }
  function isHeader(cells) {
    const named = cells.filter((c) => headerField(c)).length;
    return named >= 2 && cells.some((c) => /rid|modulus|exponent/i.test(c)) && !cells.some((c) => /^[0-9A-Fa-f]{40,}$/.test(c));
  }
  const RE = {
    rid: /^A0[0-9A-F]{8}$/,
    mod: /^[0-9A-F]{96,}$/,
    sha: /^[0-9A-F]{40}$/,
    hex2: /^[0-9A-F]{2}$/,
    exp: /^(03|010001|01|3|65537)$/,
    bits: /^\d{3,4}$/,
    date: /^(\d{1,2}[./-]\d{1,2}[./-]\d{4}|\d{4}-\d{2}-\d{2}|\d{6}|\d{8}|\d{1,2}\/\d{2,4})$/,
    na: /^(n\/?a|none|-+)$/i,
    kind: /^(live|test|production|prod|testing|certification)$/i,
  };
  // Fields of one data row by the shape of its cells (cells in order).
  function rowByShape(cells) {
    const r = { rest: [] };
    const cs = cells.map((c) => c.trim()).filter((c) => c !== '');
    const up = cs.map((c) => (/^[0-9A-Fa-f\s]+$/.test(c) && c.replace(/\s/g, '').length >= 40 ? c.replace(/\s/g, '') : c).toUpperCase());
    let modAt = -1, ridAt = -1;
    up.forEach((c, i) => { if (RE.mod.test(c) && (modAt < 0 || c.length > up[modAt].length)) modAt = i; });
    up.forEach((c, i) => { if (ridAt < 0 && i !== modAt && RE.rid.test(c)) ridAt = i; });
    if (modAt >= 0) r.modulus = up[modAt];
    if (ridAt >= 0) r.rid = up[ridAt];
    const small = [];
    up.forEach((c, i) => {
      if (i === modAt || i === ridAt) return;
      if (!r.checksum && RE.sha.test(c)) { r.checksum = c; return; }
      if (RE.kind.test(c)) { r.kind = cs[i]; return; }
      if (RE.na.test(c)) { r.expiry = ''; return; }
      if (/^\d{1,2}[./-]\d{1,2}[./-]\d{4}$|^\d{4}-\d{2}-\d{2}$/.test(c) && parseExpiry(c)) { r.expiry = c; return; }
      if (c === '010001' || c === '65537') { r.exponent = c; return; }
      if (RE.hex2.test(c) || c === '3') { small.push({ c, i }); return; }
      if (RE.bits.test(c) && +c >= 384 && +c <= 4096) { r.bits = +c; return; }
      if (/^\d{6}$|^\d{8}$/.test(c) && parseExpiry(c)) { r.expiry = c; return; }
      r.rest.push(cs[i]);
    });
    // Exponent and index are both short hex: tell them apart by value and position.
    if (r.exponent) { if (small[0]) r.index = small.shift().c; }
    else if (small.length >= 2) {
      const a = small[0], b = small[1];
      const afterMod = (x) => modAt >= 0 && x.i > modAt;
      if (afterMod(b) && !afterMod(a)) { r.index = a.c; r.exponent = b.c; }
      else if (afterMod(a) && !afterMod(b)) { r.index = b.c; r.exponent = a.c; }
      else if (!RE.exp.test(b.c) && RE.exp.test(a.c)) { r.exponent = a.c; r.index = b.c; }
      else if (!RE.exp.test(a.c) && RE.exp.test(b.c)) { r.index = a.c; r.exponent = b.c; }
      else if (ridAt >= 0 && b.i < ridAt) { r.exponent = a.c; r.index = b.c; } // EFTlab: Exponent, RID Index, RID
      else { r.index = a.c; r.exponent = b.c; }
      small.splice(0, 2);
    } else if (small.length === 1) {
      r.index = small.shift().c;
    }
    small.forEach((x) => r.rest.push(x.c));
    // Leftover text before the key data is the issuer / label.
    if (r.rest.length) r.label = r.rest.join(' ');
    return r;
  }
  function rowByHeader(cells, map) {
    if (cells.length !== map.length) return null;
    const r = { rest: [] };
    map.forEach((f, i) => { if (f && cells[i] !== '') r[f] = cells[i]; });
    const ok = r.rid && RE.rid.test(cleanHex(r.rid)) && r.modulus && RE.mod.test(cleanHex(r.modulus)) && r.index && RE.hex2.test(cleanHex(r.index)) && r.exponent;
    return ok ? r : null;
  }
  const complete = (r) => !!(r.rid && r.index && r.modulus && r.exponent);

  function parseTable(s, out, opts) {
    const lines = s.split('\n');
    let map = null;
    let buf = null; // { cells, line, raw } for a row split over several lines (newlines inside cells)
    const flushBuf = (why) => {
      if (buf) out.report.push({ line: buf.line, status: 'skipped', reason: why || 'Incomplete row (no RID, index, modulus and exponent found)', text: cut(buf.raw) });
      buf = null;
    };
    const emit = (r, line, raw) => {
      const k = normalize({ rid: r.rid, index: r.index, modulus: r.modulus, exponent: r.exponent, checksum: r.checksum, expiry: r.expiry,
        kind: r.kind, label: r.label, hashAlg: r.hashAlg });
      const mod = k.modulus || '';
      const before = out.report.length;
      addKey(out, k, line, raw, opts);
      if (r.bits && mod && out.report.length > before && out.report[out.report.length - 1].status === 'ok' && Number(r.bits) !== mod.length * 4) {
        const last = out.keys[out.keys.length - 1];
        last.validation.warnings.push('Key length column says ' + r.bits + ' bits, the modulus is ' + (mod.length * 4) + ' bits');
        out.report[out.report.length - 1].reason += ' (key length ' + r.bits + ' does not match the modulus, ' + (mod.length * 4) + ' bits)';
      }
    };
    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i];
      const ln = i + 1;
      if (!raw.trim()) continue;
      if (/^\s*\|?\s*:?-{3,}/.test(raw) && /^[\s|:\-]+$/.test(raw)) continue; // markdown separator
      if (/^\s*(#|\/\/)/.test(raw)) continue; // comment
      const cells = splitCells(raw);
      if (isHeader(cells)) {
        flushBuf();
        map = cells.map(headerField);
        out.report.push({ line: ln, status: 'skipped', reason: 'Header row', text: cut(raw) });
        continue;
      }
      const alone = (map && rowByHeader(cells, map)) || rowByShape(cells);
      if (complete(alone)) {
        flushBuf();
        emit(alone, ln, raw);
        continue;
      }
      // Part of a row split over lines: join with the pending part.
      if (buf && alone.rid && buf.r && buf.r.rid) flushBuf();
      if (!buf) buf = { cells: [], line: ln, raw: '' };
      buf.cells = buf.cells.concat(cells);
      buf.raw += (buf.raw ? ' ' : '') + raw;
      buf.r = rowByShape(buf.cells);
      if (complete(buf.r)) {
        const r = buf.r;
        // Trailing cells (check sum, key type, expiry) may still follow on the next line.
        const next = lines[i + 1];
        if (next !== undefined && next.trim() && !complete(rowByShape(splitCells(next))) && !isHeader(splitCells(next))) {
          const more = rowByShape(buf.cells.concat(splitCells(next)));
          if (complete(more) && !rowByShape(splitCells(next)).rid) { Object.assign(r, more); i++; buf.raw += ' ' + next; }
        }
        emit(r, buf.line, buf.raw);
        buf = null;
      } else if (buf.cells.length > 40 || ln - buf.line > 6) {
        flushBuf();
      }
    }
    flushBuf();
    if (!out.keys.length && !out.report.some((r) => r.status === 'error')) {
      out.report.push({ line: 0, status: 'error', reason: 'No keys found: expected JSON, XML, terminal TLV or rows with a RID, index, modulus and exponent' });
    }
  }

  // ---------- storage ----------
  // storage: { getItem, setItem, removeItem } (localStorage) or null for memory only.
  function createStore(options) {
    const o = options || {};
    const key = o.key || STORAGE_KEY;
    const maxBytes = o.maxBytes || MAX_BYTES;
    let storage = o.storage || null;
    let mem = [];
    let loadError = '';
    const listeners = [];
    function read() {
      if (!storage) return mem;
      let raw = null;
      try { raw = storage.getItem(key); } catch (e) { storage = null; loadError = 'Storage is not available; keys are kept in memory for this page only'; return mem; }
      if (!raw) return [];
      try {
        const j = JSON.parse(raw);
        const arr = Array.isArray(j) ? j : j && Array.isArray(j.keys) ? j.keys : [];
        return arr.map(normalize).filter((k) => validate(k).ok).map(clean);
      } catch (e) {
        loadError = 'The stored CA key list could not be read';
        return [];
      }
    }
    function write(list) {
      const json = JSON.stringify({ v: 1, keys: list.map(clean) });
      if (json.length > maxBytes) throw new Error('Too many keys: the list would be ' + Math.round(json.length / 1024) + ' KB (limit ' + Math.round(maxBytes / 1024) + ' KB)');
      if (list.length > MAX_KEYS) throw new Error('Too many keys (limit ' + MAX_KEYS + ')');
      if (!storage) { mem = list.map(clean); return; }
      try {
        if (!list.length) storage.removeItem(key);
        else storage.setItem(key, json);
      } catch (e) {
        throw new Error('Could not store the keys (localStorage is full or not available)');
      }
    }
    function emit(what) { for (const fn of listeners.slice()) { try { fn(what); } catch (e) { /* listeners must not break the store */ } } }
    const api = {
      key,
      get persistent() { return !!storage; },
      get loadError() { return loadError; },
      list() { return read().map((k) => Object.assign({}, k)); },
      count() { return read().length; },
      get(rid, index) { const k = find(read(), rid, index); return k ? Object.assign({}, k) : null; },
      // Key for the decoders: the stored key plus bits / expired / checksum status, or null.
      lookup(rid, index, now) {
        const k = find(read(), rid, index);
        if (!k) return null;
        const v = validate(k, now);
        return Object.assign({}, k, { bits: v.bits, expired: v.expired, checksumStatus: v.checksum.status });
      },
      // Add or replace one key (opts.replace false: error when it exists). Returns the validation.
      put(input, opts) {
        const v = validate(normalize(input));
        if (!v.ok) throw new Error(v.errors.join('; '));
        const list = read();
        const id = keyId(v.key.rid, v.key.index);
        const at = list.findIndex((k) => keyId(k.rid, k.index) === id);
        const prev = opts && opts.previous ? keyId(opts.previous.rid, opts.previous.index) : null;
        if (at >= 0 && !(opts && opts.replace) && prev !== id) throw new Error('A key ' + v.key.rid + ' / ' + v.key.index + ' is already stored');
        const next = list.filter((k) => keyId(k.rid, k.index) !== id && keyId(k.rid, k.index) !== prev);
        const pos = at >= 0 ? Math.min(at, next.length) : next.length;
        next.splice(pos, 0, clean(v.key));
        write(next);
        emit('put');
        return v;
      },
      // keys: model objects; opts.duplicates 'replace' | 'skip'. Returns { added, replaced, skipped }.
      putMany(keys, opts) {
        const mode = opts && opts.duplicates === 'skip' ? 'skip' : 'replace';
        const list = read();
        const r = { added: 0, replaced: 0, skipped: 0 };
        for (const input of keys || []) {
          const v = validate(normalize(input));
          if (!v.ok) { r.skipped++; continue; }
          const id = keyId(v.key.rid, v.key.index);
          const at = list.findIndex((k) => keyId(k.rid, k.index) === id);
          if (at >= 0) {
            if (mode === 'skip') { r.skipped++; continue; }
            list[at] = clean(v.key);
            r.replaced++;
          } else { list.push(clean(v.key)); r.added++; }
        }
        if (r.added || r.replaced) { write(list); emit('import'); }
        return r;
      },
      remove(rid, index) {
        const list = read();
        const next = list.filter((k) => keyId(k.rid, k.index) !== keyId(rid, index));
        if (next.length === list.length) return false;
        write(next);
        emit('remove');
        return true;
      },
      clear() {
        if (storage) { try { storage.removeItem(key); } catch (e) { /* nothing stored */ } }
        mem = [];
        emit('clear');
      },
      exportJson() { return exportJson(read()); },
      onChange(fn) { listeners.push(fn); return () => { const i = listeners.indexOf(fn); if (i >= 0) listeners.splice(i, 1); }; },
      // Another tab changed the list (storage event): tell the listeners.
      notify(what) { emit(what || 'external'); },
    };
    return api;
  }

  let shared = null;
  // The page's store: localStorage when it works, otherwise memory. Reading never writes.
  function browser() {
    if (shared) return shared;
    let storage = null;
    try {
      const ls = root && root.localStorage;
      if (ls) { ls.getItem(STORAGE_KEY); storage = ls; }
    } catch (e) { storage = null; }
    shared = createStore({ storage });
    if (root && typeof root.addEventListener === 'function') {
      root.addEventListener('storage', (e) => { if (e && e.key === STORAGE_KEY) shared.notify('external'); });
    }
    return shared;
  }

  return {
    STORAGE_KEY, MAX_BYTES, ECC_SUITES, HASH_IDS,
    normalize, validate, checksum, parseExpiry, isExpired, parseImport, exportJson, find, clean, keyId, fullPoint,
    createStore, browser,
  };
});
