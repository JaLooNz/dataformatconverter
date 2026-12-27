/*
 * EMV offline data authentication with stored CA public keys (for the APDU / Card and TLV decoders).
 * Browser: window.EmvOda. Node: require('./emv-oda.js').
 *
 * annotate(info) is called by dec-core.js (through the 'annotate' hook of dec-emv.js) after a trace or a
 * TLV string has been decoded, when the caller passed opts.capk = (rid, index) => key | null. It collects
 * the card data of each application in the trace (SELECT, GET PROCESSING OPTIONS, READ RECORD, INTERNAL
 * AUTHENTICATE, GENERATE AC), then:
 *   - recovers / verifies the Issuer Public Key Certificate (90) with the CA key (RSA: EMV Book 2 5.3 / 6.3;
 *     ECC: Book 2 12.3) and rebuilds the issuer key,
 *   - the ICC Public Key Certificate (9F46) and the ICC PIN Encipherment certificate (9F2D) with the issuer
 *     key (Book 2 6.4, 7.1, 12.4), with the static data to be authenticated when the records are in the trace,
 *   - Signed Static Application Data (93, Book 2 5.4),
 *   - Signed Dynamic Application Data (9F4B): DDA (INTERNAL AUTHENTICATE, Book 2 6.5), CDA (GENERATE AC,
 *     Book 2 6.6), fDDA (Kernel 3, dynamic signature in the GPO response or a record) and XDA (ECC, Book 2 12.5).
 * Results are added as child fields of the certificate / signature fields and as a summary root field.
 * Everything here is plain text: "Hash: valid", "Expired", never colour alone.
 *
 * Key model for opts.capk results: see capk-store.js (rid, index, type 'rsa' | 'ecc', modulus, exponent,
 * suite, pub, label, expiry, expired, checksumStatus).
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory(require('./codec.js'), require('./decode-util.js'), require('./rsa.js'), require('./ecc.js'), require('./hashes.js'));
  } else {
    root.EmvOda = factory(root.Codec, root.DecodeUtil, null, null, null, root);
  }
})(typeof self !== 'undefined' ? self : this, function (Codec, U, RsaArg, EccArg, HashArg, root) {
  'use strict';

  const Rsa = () => RsaArg || (root && root.RsaCrypto);
  const Ecc = () => EccArg || (root && root.EccCrypto);
  const Hash = () => HashArg || (root && root.CryptoHash);

  // ---------- bytes ----------
  function hex(b) { let s = ''; for (let i = 0; i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16); return s.toUpperCase(); }
  function fromHex(h) { const s = String(h || ''); const o = new Uint8Array(s.length >> 1); for (let i = 0; i < o.length; i++) o[i] = parseInt(s.substr(i * 2, 2), 16); return o; }
  function cat() {
    let n = 0;
    for (const p of arguments) n += p.length;
    const o = new Uint8Array(n);
    let k = 0;
    for (const p of arguments) { o.set(p, k); k += p.length; }
    return o;
  }
  function eq(a, b) { if (!a || !b || a.length !== b.length) return false; for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false; return true; }
  const H2 = (b) => (b < 16 ? '0' : '') + b.toString(16).toUpperCase();
  function digest(id, data) { return Hash().digest(id, data); }
  const HASH_ID = { 0x01: 'sha1', 0x02: 'sha256', 0x03: 'sha512', 0x04: 'sha3-256', 0x05: 'sha3-512', 0x80: 'sm3' };
  const HASH_NAME = { 0x01: 'SHA-1', 0x02: 'SHA-256', 0x03: 'SHA-512', 0x04: 'SHA-3 256', 0x05: 'SHA-3 512', 0x80: 'SM3' };
  const SIG_SUITES = {
    0x10: { curve: 'P-256', hash: 'sha256', field: 32, sig: 64, name: 'EC-SDSA, SHA-256, P-256' },
    0x11: { curve: 'P-521', hash: 'sha512', field: 66, sig: 130, name: 'EC-SDSA, SHA-512, P-521' },
    0x12: { curve: 'P-256', hash: 'sha3-256', field: 32, sig: 64, name: 'EC-SDSA, SHA-3 256, P-256' },
    0x13: { curve: 'P-521', hash: 'sha3-512', field: 66, sig: 130, name: 'EC-SDSA, SHA-3 512, P-521' },
    0x80: { curve: 'SM2', hash: 'sm3', field: 32, sig: 64, name: 'SM2-DSA, SM3, SM2-P256', sm2: true },
  };
  const ODE_SUITES = { 0x00: { curve: 'P-256', field: 32 }, 0x01: { curve: 'P-521', field: 66 }, 0x88: { curve: 'SM2', field: 32 } };

  // Exact BER-TLV walk keeping the raw encoding of each object (start / end), for hash inputs.
  function tlv(b, from, to, depth) {
    const out = [];
    let p = from || 0;
    const end = to === undefined ? b.length : to;
    while (p < end) {
      if (b[p] === 0x00 || b[p] === 0xff) { p++; continue; }
      const start = p;
      const first = b[p++];
      let tag = H2(first);
      if ((first & 0x1f) === 0x1f) {
        do { if (p >= end) return null; tag += H2(b[p]); } while (b[p++] & 0x80);
      }
      if (p >= end) return null;
      let len = b[p++];
      if (len & 0x80) {
        const nb = len & 0x7f;
        if (nb < 1 || nb > 3 || p + nb > end) return null;
        len = 0;
        for (let i = 0; i < nb; i++) len = len * 256 + b[p++];
      }
      if (p + len > end) return null;
      const node = { tag, start, vstart: p, end: p + len, value: b.subarray(p, p + len), raw: b.subarray(start, p + len) };
      if ((first & 0x20) && (depth || 0) < 6) node.children = tlv(b, p, p + len, (depth || 0) + 1) || undefined;
      out.push(node);
      p += len;
    }
    return out;
  }
  function eachNode(nodes, fn) { for (const n of nodes || []) { fn(n); if (n.children) eachNode(n.children, fn); } }
  function findNode(nodes, tag) { let r = null; eachNode(nodes, (n) => { if (!r && n.tag === tag) r = n; }); return r; }
  function tlvEncode(tag, value) {
    const t = fromHex(tag);
    const n = value.length;
    const l = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff];
    return cat(t, Uint8Array.from(l), value);
  }
  // DOL: [{ tag, len }]
  function parseDol(b) {
    const out = [];
    let p = 0;
    while (b && p < b.length) {
      const first = b[p++];
      let tag = H2(first);
      if ((first & 0x1f) === 0x1f) { do { if (p >= b.length) return out; tag += H2(b[p]); } while (b[p++] & 0x80); }
      if (p >= b.length) return out;
      out.push({ tag, len: b[p++] });
    }
    return out;
  }
  // Value of `tag` in DOL-related data, or null.
  function dolValue(dol, data, tag) {
    let p = 0;
    for (const d of dol) {
      if (d.tag === tag) return p + d.len <= data.length ? data.subarray(p, p + d.len) : null;
      p += d.len;
    }
    return null;
  }

  function cnDigits(b) { let s = ''; for (const x of b) s += H2(x); return s.replace(/F+$/, ''); }
  function bcd(b) { let s = ''; for (const x of b) s += H2(x); return s; }

  // ---------- data collection ----------
  function newSession() {
    return { aid: null, pool: {}, records: [], reads: [], aflEx: null, gpo: null, intAuth: [], genAc: [], pdolTlv: null, aipTlv: null, sdadElsewhere: [] };
  }
  function addPool(s, nodes, where) {
    eachNode(nodes, (n) => {
      if (n.children && n.children.length) return;
      if (!s.pool[n.tag]) s.pool[n.tag] = { value: n.value, raw: n.raw, where };
    });
  }
  const isPse = (aid) => /^(31|32)504159/.test(hex(aid)); // '1PAY' / '2PAY'

  // exchanges: [{ cmd, resp (bytes with SW), cmdField, respField, n }]
  function gatherTrace(exchanges) {
    const sessions = [];
    let s = newSession();
    const touched = () => s.aid || s.records.length || s.reads.length || Object.keys(s.pool).length;
    for (const ex of exchanges) {
      const cmd = ex.cmd;
      const r = ex.resp;
      if (!cmd || !r || r.length < 2) continue;
      const sw1 = r[r.length - 2];
      const data = r.subarray(0, r.length - 2);
      const okSw = sw1 === 0x90 || sw1 === 0x62 || sw1 === 0x63;
      if (cmd.ins === 0xa4 && cmd.p1 === 0x04 && !isPse(cmd.data)) {
        if (!okSw) continue;
        if (touched()) sessions.push(s);
        s = newSession();
        s.aid = cmd.data && cmd.data.length ? cmd.data : null;
        s.selectEx = ex;
      }
      // Every READ RECORD attempt, also the failed ones (6A83 ...), for the AFL links (dec-emv.js linkTrace).
      if (cmd.ins === 0xb2) s.reads.push({ sfi: cmd.p2 >> 3, rec: cmd.p1, p2: cmd.p2, sw: hex(r.subarray(r.length - 2)), ok: okSw && data.length > 0, ex, afl: s.afl || null, aflEx: s.aflEx });
      if (!okSw || !data.length) continue;
      const nodes = tlv(data) || [];
      const where = ex;
      if (cmd.ins === 0xa4 && !isPse(cmd.data)) {
        const df = findNode(nodes, '84');
        if (df && !s.aid) s.aid = df.value;
        const pdol = findNode(nodes, '9F38');
        if (pdol) s.pdolTlv = pdol.raw;
      }
      if (cmd.ins === 0xa8) {
        s.gpo = { ex, pdolData: cmd.data && cmd.data[0] === 0x83 && cmd.data.length >= 2 ? cmd.data.subarray(2, 2 + cmd.data[1]) : (cmd.data || new Uint8Array(0)) };
        if (nodes[0] && nodes[0].tag === '80' && nodes[0].value.length >= 2) {
          s.aip = nodes[0].value.subarray(0, 2);
          s.afl = nodes[0].value.subarray(2);
          s.aipTlv = tlvEncode('82', s.aip);
          s.aflEx = ex;
        } else {
          const aip = findNode(nodes, '82');
          const afl = findNode(nodes, '94');
          if (aip) { s.aip = aip.value; s.aipTlv = aip.raw; }
          if (afl) { s.afl = afl.value; s.aflEx = ex; }
          const sd = findNode(nodes, '9F4B');
          if (sd) s.sdadElsewhere.push({ ex, node: sd, kind: 'GET PROCESSING OPTIONS' });
        }
      }
      if (cmd.ins === 0xb2) {
        const sfi = cmd.p2 >> 3;
        s.records.push({ sfi, rec: cmd.p1, data, ex });
        const sd = findNode(nodes, '9F4B');
        if (sd) s.sdadElsewhere.push({ ex, node: sd, kind: 'READ RECORD' });
      }
      if (cmd.ins === 0x88) s.intAuth.push({ ex, ddolData: cmd.data || new Uint8Array(0), nodes, data });
      if (cmd.ins === 0xae) s.genAc.push({ ex, cdolData: cmd.data || new Uint8Array(0), p1: cmd.p1, nodes, data, nth: s.genAc.length + 1 });
      if (cmd.ins !== 0xae && cmd.ins !== 0x88) addPool(s, nodes, where);
      else addPool(s, nodes.filter((n) => n.tag !== '80'), where);
    }
    if (touched()) sessions.push(s);
    return sessions;
  }

  function gatherTlv(bytes) {
    const s = newSession();
    const nodes = tlv(bytes) || [];
    s.tlvOnly = true;
    addPool(s, nodes, null);
    const sd = findNode(nodes, '9F4B');
    if (sd) s.sdadElsewhere.push({ node: sd, kind: 'TLV' });
    const pdol = findNode(nodes, '9F38');
    if (pdol) s.pdolTlv = pdol.raw;
    const aid = s.pool['4F'] || s.pool['84'] || s.pool['9F06'];
    if (aid) s.aid = aid.value;
    const aip = s.pool['82'];
    if (aip) { s.aip = aip.value; s.aipTlv = aip.raw; }
    if (s.pool['94']) s.afl = s.pool['94'].value;
    return s;
  }

  // Static data to be authenticated (Book 3 10.3). mode 'rsa' (records + AIP value when 9F4A lists 82)
  // or 'xda' (records + AIP TLV + AID TLV + PDOL TLV). { data } or { missing: reason }.
  function staticData(s, mode) {
    if (s.tlvOnly) return { missing: 'the records read are not known in a TLV string (decode the whole trace in the APDU / Card tab)' };
    if (!s.afl) return { missing: 'no AFL (94) from GET PROCESSING OPTIONS in the trace' };
    if (s.afl.length % 4) return { missing: 'the AFL is not a multiple of 4 bytes' };
    const parts = [];
    const missing = [];
    let bad = '';
    for (let i = 0; i < s.afl.length; i += 4) {
      const sfi = s.afl[i] >> 3, first = s.afl[i + 1], oda = s.afl[i + 3];
      for (let rec = first; rec < first + oda; rec++) {
        const r = s.records.find((x) => x.sfi === sfi && x.rec === rec);
        if (!r) { missing.push('SFI ' + sfi + ' record ' + rec); continue; }
        if (r.data[0] !== 0x70) { bad = 'record SFI ' + sfi + ' / ' + rec + ' is not coded with tag 70, so ODA fails (Book 3 10.3)'; continue; }
        if (sfi <= 10) {
          const n = tlv(r.data);
          if (!n || !n[0]) { bad = 'record SFI ' + sfi + ' / ' + rec + ' is not valid TLV'; continue; }
          parts.push(n[0].value);
        } else parts.push(r.data);
      }
    }
    if (missing.length) return { missing: 'records flagged for ODA not in the trace: ' + missing.join(', ') };
    if (bad) return { missing: bad, fail: true };
    const rec = cat.apply(null, parts);
    const count = s.afl.length / 4;
    if (mode === 'xda') {
      if (!s.aipTlv) return { missing: 'no AIP (82) in the trace' };
      const aid = s.aid ? tlvEncode('9F06', s.aid) : null;
      if (!aid) return { missing: 'the selected AID is not known' };
      return { data: cat(rec, s.aipTlv, aid, s.pdolTlv || new Uint8Array(0)), what: 'records from ' + count + ' AFL entr' + (count === 1 ? 'y' : 'ies') + ' + AIP + AID' + (s.pdolTlv ? ' + PDOL' : '') };
    }
    const tl = s.pool['9F4A'];
    let extra = new Uint8Array(0);
    let what = 'records from ' + count + ' AFL entr' + (count === 1 ? 'y' : 'ies');
    if (tl) {
      // 9F4A is a tag list (no lengths): read the tags one by one.
      const list = [];
      let p = 0;
      const v = tl.value;
      while (p < v.length) { const f = v[p++]; let t = H2(f); if ((f & 0x1f) === 0x1f) { while (p < v.length) { t += H2(v[p]); if (!(v[p++] & 0x80)) break; } } list.push(t); }
      if (list.some((t) => t !== '82')) return { missing: 'the Static Data Authentication Tag List (9F4A) lists tags other than 82, so ODA fails (Book 2 5.4)', fail: true };
      if (list.length) {
        if (!s.aip) return { missing: '9F4A lists the AIP (82) but no AIP is in the trace' };
        extra = s.aip;
        what += ' + AIP (9F4A)';
      }
    }
    return { data: cat(rec, extra), what };
  }

  // ---------- dates ----------
  function nowParts(now) { const t = now instanceof Date ? now : new Date(now == null ? Date.now() : now); return { y: t.getUTCFullYear(), m: t.getUTCMonth() + 1, d: t.getUTCDate(), hm: t.getUTCHours() * 100 + t.getUTCMinutes() }; }
  // RSA certificate MMYY: valid to the last day of that month.
  function mmyyCheck(b, now) {
    const s = bcd(b);
    if (!/^(0[1-9]|1[0-2])\d{2}$/.test(s)) return { text: s + ' (not a valid MMYY date)', expired: null };
    const m = +s.slice(0, 2), yy = +s.slice(2);
    const y = yy < 50 ? 2000 + yy : 1900 + yy;
    const n = nowParts(now);
    const expired = y * 12 + m < n.y * 12 + n.m;
    return { text: s.slice(0, 2) + '/' + y + (expired ? ' (Expired)' : ' (not expired: valid to the end of the month)'), expired };
  }
  function ymdCheck(b, timeB, now) {
    const s = bcd(b);
    if (!/^\d{8}$/.test(s)) return { text: s + ' (not a valid YYYYMMDD date)', expired: null };
    const n = nowParts(now);
    const today = n.y * 10000 + n.m * 100 + n.d;
    const d = +s;
    let expired = d < today;
    let t = '';
    if (timeB) {
      const hm = bcd(timeB);
      t = ' ' + hm.slice(0, 2) + ':' + hm.slice(2) + ' UTC';
      if (d === today && /^\d{4}$/.test(hm)) expired = +hm <= n.hm;
    }
    return { text: s.slice(0, 4) + '-' + s.slice(4, 6) + '-' + s.slice(6) + t + (expired ? ' (Expired)' : ' (not expired)'), expired };
  }

  // ---------- field helpers ----------
  function F(name, value, extra) { return U.field(name, null, value, extra); }
  function sev(f, s) { if (s === 'error' || (s === 'warn' && f.severity !== 'error')) f.severity = s; return f; }
  function hashField(ok, computed, what) {
    if (ok === null) return F('Hash', 'not checked', { severity: 'warn', note: what });
    return ok ? F('Hash', 'valid', what ? { note: what } : undefined) : F('Hash', 'invalid', { severity: 'error', note: (what ? what + '. ' : '') + 'Computed ' + hex(computed) });
  }
  function keyRefText(k) { return k.rid + ' / ' + k.index; }
  function capkText(k) {
    const bits = k.type === 'rsa' ? (k.modulus.length * 4) + ' bits' : (k.suite && SIG_SUITES[parseInt(k.suite, 16)] ? SIG_SUITES[parseInt(k.suite, 16)].name : 'ECC');
    return keyRefText(k) + ' (' + bits + ')' + (k.label ? ', ' + k.label : '');
  }
  function capkField(k, rid, idx) {
    if (!k) return F('CA public key', 'CA public key ' + rid + ' / ' + idx + ' not stored — add it under CA keys', { severity: 'warn', note: 'The certificate layout is shown above; with the key it is recovered and checked.' });
    const f = F('CA public key', capkText(k));
    const notes = [];
    if (k.expired) { notes.push('Expired: the stored key expiry date ' + k.expiry + ' has passed'); sev(f, 'warn'); }
    if (k.checksumStatus === 'mismatch') { notes.push('The stored check sum does not match this key'); sev(f, 'warn'); }
    if (notes.length) f.note = notes.join('. ');
    return f;
  }

  // Generic RSA recovery: { x } or { error }.
  function rsaRecover(mod, exp, sig) {
    const R = Rsa();
    if (!R) return { error: 'RSA library not loaded' };
    if (sig.length !== mod.length) return { error: 'length ' + sig.length + ' bytes differs from the key modulus (' + mod.length + ' bytes)' };
    const raw = R.raw;
    const n = raw.os2ip(mod), e = raw.os2ip(exp), s = raw.os2ip(sig);
    if (s >= n) return { error: 'value is not below the modulus (wrong key)' };
    return { x: raw.i2osp(raw.modPow(s, e, n), mod.length) };
  }

  // ---------- RSA certificates ----------
  // kind: 'issuer' (format 02) | 'icc' (04) | 'pin' (04, 9F2D) ; signer { mod, exp, ref, bits }
  function rsaCert(kind, cert, signer, s, opts) {
    const out = { fields: [], ok: false };
    const fmt = kind === 'issuer' ? 0x02 : 0x04;
    const r = rsaRecover(signer.mod, signer.exp, cert);
    if (r.error) { out.fields.push(F('Recovery', 'failed: ' + r.error, { severity: 'error' })); out.summary = 'recovery failed (' + r.error + ')'; return out; }
    const x = r.x;
    const N = x.length;
    const idLen = kind === 'issuer' ? 4 : 10;
    const fixed = kind === 'issuer' ? 36 : 42;
    const kids = [];
    let p = 0;
    const take = (name, n, value, extra) => { const v = x.subarray(p, p + n); p += n; const f = U.field(name, v, typeof value === 'function' ? value(v) : value, extra); kids.push(f); return v; };
    const hdr = take('Recovered Data Header', 1, (v) => v[0] === 0x6a ? "'6A'" : H2(v[0]) + " (expected '6A')");
    const fm = take('Certificate Format', 1, (v) => v[0] === fmt ? "'" + H2(fmt) + "'" : H2(v[0]) + " (expected '" + H2(fmt) + "')");
    const ident = take(kind === 'issuer' ? 'Issuer Identifier' : 'Application PAN', idLen, (v) => cnDigits(v));
    const expB = take('Certificate Expiration Date', 2, (v) => bcd(v) + ' (MMYY)');
    take('Certificate Serial Number', 3);
    const ha = take('Hash Algorithm Indicator', 1, (v) => H2(v[0]) + (HASH_NAME[v[0]] ? ' (' + HASH_NAME[v[0]] + ')' : ' (unknown)'));
    const pka = take((kind === 'issuer' ? 'Issuer' : 'ICC') + ' Public Key Algorithm Indicator', 1, (v) => H2(v[0]) + (v[0] === 1 ? ' (RSA)' : ' (unknown)'));
    const kl = take((kind === 'issuer' ? 'Issuer' : 'ICC') + ' Public Key Length', 1, (v) => v[0] + ' bytes');
    const el = take((kind === 'issuer' ? 'Issuer' : 'ICC') + ' Public Key Exponent Length', 1, (v) => v[0] + ' byte(s)');
    const lead = take((kind === 'issuer' ? 'Issuer' : 'ICC') + ' Public Key or its leftmost digits', N - fixed, (v) => v.length + ' bytes');
    const hr = take('Hash Result', 20);
    const tr = take('Recovered Data Trailer', 1, (v) => v[0] === 0xbc ? "'BC'" : H2(v[0]) + " (expected 'BC')");
    const recF = U.field('Recovered data', x, 'Recovered with ' + signer.what + (signer.ref ? ' ' + signer.ref : '') + ' (' + (N * 8) + ' bits)', { children: kids });
    out.fields.push(recF);
    if (hdr[0] !== 0x6a || tr[0] !== 0xbc) {
      sev(recF, 'error');
      recF.value = 'Recovery with ' + signer.what + (signer.ref ? ' ' + signer.ref : '') + ' failed: header ' + H2(hdr[0]) + ', trailer ' + H2(tr[0]) + " (expected '6A' … 'BC'; wrong key or not this key's certificate)";
      out.summary = 'recovery failed (wrong key?)';
      return out;
    }
    const problems = [];
    if (fm[0] !== fmt) { problems.push('format ' + H2(fm[0])); out.fields.push(F('Certificate format', H2(fm[0]) + " is not '" + H2(fmt) + "'", { severity: 'error' })); }
    // Rebuild the public key.
    const nk = kl[0];
    const remTag = kind === 'issuer' ? '92' : kind === 'icc' ? '9F48' : '9F2F';
    const expTag = kind === 'issuer' ? '9F32' : kind === 'icc' ? '9F47' : '9F2E';
    const rem = s.pool[remTag] ? s.pool[remTag].value : null;
    const exp = s.pool[expTag] ? s.pool[expTag].value : null;
    let modulus = null;
    const room = N - fixed;
    let keyNote = '';
    if (nk <= room) {
      modulus = lead.subarray(0, nk);
      if (lead.subarray(nk).some((b) => b !== 0xbb)) keyNote = "padding after the key is not all 'BB'";
    } else if (rem && rem.length === nk - room) modulus = cat(lead, rem);
    else keyNote = rem ? 'remainder ' + remTag + ' is ' + rem.length + ' bytes, expected ' + (nk - room) : 'the key is ' + nk + ' bytes but only ' + room + ' fit in the certificate; the remainder (' + remTag + ') is not in the data';
    if (exp && el[0] !== exp.length) keyNote = (keyNote ? keyNote + '; ' : '') + 'exponent ' + expTag + ' is ' + exp.length + ' bytes, the certificate says ' + el[0];
    // Hash
    const hid = HASH_ID[ha[0]];
    let hashOk = null, computed = null, hashWhat = '';
    const needStatic = kind === 'icc';
    let st = null;
    if (needStatic) st = staticData(s, 'rsa');
    if (ha[0] !== 0x01) hashWhat = 'hash algorithm ' + H2(ha[0]) + ' is not used with RSA certificates (only 01, SHA-1)';
    else if (!exp) hashWhat = 'the exponent (' + expTag + ') is not in the data';
    else if (nk > room && !rem) hashWhat = 'the remainder (' + remTag + ') is not in the data';
    else if (needStatic && st.missing) hashWhat = 'static data not available, hash not checked: ' + st.missing;
    else {
      const input = cat(x.subarray(1, N - 21), nk > room ? rem : new Uint8Array(0), exp, needStatic ? st.data : new Uint8Array(0));
      computed = digest(hid, input);
      hashOk = eq(computed, hr);
      hashWhat = 'SHA-1 over the certificate data' + (nk > room ? ' + remainder ' + remTag : '') + ' + exponent ' + expTag + (needStatic ? ' + static data (' + st.what + ')' : kind === 'pin' ? ' (no static data for the PIN encipherment key, Book 2 7.1)' : '');
    }
    const hf = hashField(hashOk, computed, hashWhat);
    if (needStatic && st && st.fail) sev(hf, 'error');
    out.fields.push(hf);
    if (hashOk === false) problems.push('hash invalid');
    // Expiry
    const ex = mmyyCheck(expB, opts.now);
    out.fields.push(F('Certificate expiration', ex.text, ex.expired ? { severity: 'error' } : ex.expired === null ? { severity: 'warn' } : undefined));
    if (ex.expired) problems.push('expired');
    // Identity vs PAN
    const pan = s.pool['5A'] ? cnDigits(s.pool['5A'].value) : null;
    const id = cnDigits(ident);
    if (!pan) out.fields.push(F(kind === 'issuer' ? 'Issuer Identifier vs PAN' : 'PAN', 'not checked: no PAN (5A) in the data', { severity: 'info' }));
    else if (kind === 'issuer') {
      const ok = id.length >= 3 && id.length <= 8 && pan.indexOf(id) === 0;
      out.fields.push(F('Issuer Identifier vs PAN', ok ? 'matches (' + id + ')' : 'does not match: ' + id + ' vs PAN ' + pan.slice(0, 8) + '…', ok ? undefined : { severity: 'error' }));
      if (!ok) problems.push('issuer identifier');
    } else {
      const ok = id === pan;
      out.fields.push(F('Recovered PAN vs PAN (5A)', ok ? 'matches' : 'does not match', ok ? undefined : { severity: 'error' }));
      if (!ok) problems.push('PAN');
    }
    if (pka[0] !== 1) { problems.push('algorithm'); out.fields.push(F('Public key algorithm', H2(pka[0]) + ' is not RSA (01)', { severity: 'error' })); }
    if (modulus && exp) {
      const label = kind === 'issuer' ? 'Issuer public key' : kind === 'icc' ? 'ICC public key' : 'ICC PIN encipherment public key';
      out.key = { mod: modulus, exp, bits: modulus.length * 8, what: label.replace(/ public key$/, '') + ' key', ref: '(' + (modulus.length * 8) + ' bits)' };
      out.fields.push(U.field(label + ' modulus', modulus, (modulus.length * 8) + ' bits, exponent ' + hex(exp) + (nk > room ? ' (leftmost digits + remainder ' + remTag + ')' : ''), keyNote ? { note: keyNote, severity: 'warn' } : undefined));
    } else {
      out.fields.push(F('Public key', 'not rebuilt: ' + (keyNote || 'the exponent (' + expTag + ') is not in the data'), { severity: 'warn' }));
    }
    out.ok = !problems.length && hashOk === true;
    out.summary = 'recovered with ' + signer.what + (signer.ref ? ' ' + signer.ref : '') + ' (' + (N * 8) + ' bits); hash ' + (hashOk === null ? 'not checked' : hashOk ? 'valid' : 'invalid') + (ex.expired ? '; Expired' : '') + (problems.filter((x) => x !== 'hash invalid' && x !== 'expired').length ? '; ' + problems.filter((x) => x !== 'hash invalid' && x !== 'expired').join(', ') + ' check failed' : '');
    out.hashOk = hashOk;
    return out;
  }

  // ---------- ECC certificates ----------
  function eccVerify(suiteB, pub, msg, sig) {
    const E = Ecc();
    const st = SIG_SUITES[suiteB];
    if (!E) return { valid: null, reason: 'ECC library not loaded' };
    if (!st) return { valid: null, reason: 'unknown signature suite ' + H2(suiteB) };
    if (st.sm2) {
      const r = E.sm2Verify({ curve: 'SM2', pub: hex(pub), msg: hex(msg), sig: hex(sig) });
      return r.error ? { valid: null, reason: r.error } : { valid: !!r.valid, reason: r.reason, note: 'SM2-DSA checked with the GB/T 32918 default user ID 1234567812345678 (Book 2 does not set one)' };
    }
    const r = E.sdsaVerify({ curve: st.curve, hash: st.hash, variant: 'emv', pub: hex(pub), msg: hex(msg), sig: hex(sig) });
    return r.error ? { valid: null, reason: r.error } : { valid: !!r.valid, reason: r.reason };
  }
  function fullPointOf(curve, x) {
    const E = Ecc();
    const r = E && E.decodePoint(curve, hex(x));
    return r && !r.error && r.valid ? fromHex(r.uncompressed) : null;
  }
  function eccIssuer(cert, capk, rid, idx, s, opts) {
    const out = { fields: [], ok: false };
    const problems = [];
    const suite = SIG_SUITES[cert[7]];
    const caSuite = SIG_SUITES[parseInt(capk.suite, 16)];
    if (!suite) { out.fields.push(F('Issuer Public Key Algorithm Suite', H2(cert[7]) + ' is not a signature suite (Book 2 B2.4.1)', { severity: 'error' })); out.summary = 'unknown issuer suite'; return out; }
    if (!caSuite) { out.fields.push(F('CA key suite', 'unknown (' + capk.suite + ')', { severity: 'error' })); out.summary = 'unknown CA suite'; return out; }
    const L = 21 + suite.field;
    if (cert.length !== L + caSuite.sig) { out.fields.push(F('Length', cert.length + ' bytes, expected ' + (L + caSuite.sig) + ' (21 + issuer key ' + suite.field + ' + CA signature ' + caSuite.sig + ')', { severity: 'error' })); out.summary = 'length does not fit the CA key suite'; return out; }
    if (cert[1] !== 0) problems.push('encoding');
    const msg = cert.subarray(0, L);
    const sig = cert.subarray(L);
    const v = eccVerify(parseInt(capk.suite, 16), fromHex(capk.pub), msg, sig);
    out.fields.push(F('Signature', v.valid === null ? 'not checked: ' + v.reason : v.valid ? 'valid (' + caSuite.name + ', CA key ' + keyRefText(capk) + ')' : 'invalid', v.valid === false ? { severity: 'error', note: v.reason } : v.valid === null ? { severity: 'warn' } : v.note ? { note: v.note } : undefined));
    if (!v.valid) problems.push('signature');
    const ex = ymdCheck(cert.subarray(8, 12), null, opts.now);
    out.fields.push(F('Certificate expiration', ex.text, ex.expired ? { severity: 'error' } : undefined));
    if (ex.expired) problems.push('expired');
    const cRid = hex(cert.subarray(15, 20)), cIdx = H2(cert[20]);
    const ridOk = cRid === rid && cIdx === idx;
    out.fields.push(F('RID and CA key index in the certificate', cRid + ' / ' + cIdx + (ridOk ? ' (match)' : ' (do not match ' + rid + ' / ' + idx + ')'), ridOk ? undefined : { severity: 'error' }));
    if (!ridOk) problems.push('RID / index');
    const pan = s.pool['5A'] ? cnDigits(s.pool['5A'].value) : null;
    const id = cnDigits(cert.subarray(2, 7));
    if (pan) {
      const ok = id.length >= 3 && pan.indexOf(id) === 0;
      out.fields.push(F('Issuer Identifier vs PAN', ok ? 'matches (' + id + ')' : 'does not match: ' + id, ok ? undefined : { severity: 'error' }));
      if (!ok) problems.push('issuer identifier');
    } else out.fields.push(F('Issuer Identifier vs PAN', 'not checked: no PAN (5A) in the data'));
    const P = fullPointOf(suite.curve, cert.subarray(21, L));
    if (P) {
      out.key = { ecc: true, suite: cert[7], pub: P, what: 'issuer key', ref: '(' + suite.name + ')' };
      out.fields.push(U.field('Issuer public key (recovered point)', P, suite.curve + ', y from the x-coordinate (Point4x)'));
    } else { out.fields.push(F('Issuer public key', 'x-coordinate is not on ' + suite.curve, { severity: 'error' })); problems.push('key'); }
    out.ok = !problems.length;
    out.summary = 'signature ' + (v.valid === null ? 'not checked' : v.valid ? 'valid' : 'invalid') + ' with CA key ' + keyRefText(capk) + (ex.expired ? '; Expired' : '') + (problems.filter((x) => x !== 'signature' && x !== 'expired').length ? '; ' + problems.filter((x) => x !== 'signature' && x !== 'expired').join(', ') + ' check failed' : '');
    return out;
  }
  function eccIcc(cert, issuerKey, s, opts, ode) {
    const out = { fields: [], ok: false };
    const problems = [];
    const iss = SIG_SUITES[issuerKey.suite];
    const own = ode ? ODE_SUITES[cert[2]] : SIG_SUITES[cert[2]];
    const hl = { 0x01: 20, 0x02: 32, 0x03: 64, 0x04: 32, 0x05: 64, 0x80: 32 }[cert[16]];
    if (!own || !hl) { out.fields.push(F('Certificate', 'unknown suite or ICCD hash algorithm', { severity: 'error' })); out.summary = 'unknown suite'; return out; }
    const L = 17 + hl + own.field;
    if (cert.length !== L + iss.sig) { out.fields.push(F('Length', cert.length + ' bytes, expected ' + (L + iss.sig), { severity: 'error' })); out.summary = 'length does not fit the issuer key suite'; return out; }
    const v = eccVerify(issuerKey.suite, issuerKey.pub, cert.subarray(0, L), cert.subarray(L));
    out.fields.push(F('Signature', v.valid === null ? 'not checked: ' + v.reason : v.valid ? 'valid (' + iss.name + ', issuer key)' : 'invalid', v.valid === false ? { severity: 'error', note: v.reason } : v.valid === null ? { severity: 'warn' } : v.note ? { note: v.note } : undefined));
    if (!v.valid) problems.push('signature');
    const ex = ymdCheck(cert.subarray(3, 7), cert.subarray(7, 9), opts.now);
    out.fields.push(F('Certificate expiration', ex.text, ex.expired ? { severity: 'error' } : undefined));
    if (ex.expired) problems.push('expired');
    // ICCD hash
    let hashOk = null;
    const iccdHash = cert.subarray(17, 17 + hl);
    if (opts.kernel === '8') {
      out.fields.push(F('ICCD Hash', 'not checked: Kernel 8 builds the certified card data as EMV Book E describes', { severity: 'info' }));
    } else {
      const st = staticData(s, 'xda');
      if (st.missing) out.fields.push(F('ICCD Hash', 'not checked: static data not available (' + st.missing + ')', { severity: st.fail ? 'error' : 'warn' }));
      else {
        const c = digest(HASH_ID[cert[16]], st.data);
        hashOk = eq(c, iccdHash);
        out.fields.push(F('ICCD Hash', hashOk ? 'valid' : 'invalid', hashOk ? { note: HASH_NAME[cert[16]] + ' over ' + st.what } : { severity: 'error', note: HASH_NAME[cert[16]] + ' over ' + st.what + '. Computed ' + hex(c) }));
        if (!hashOk) problems.push('ICCD hash');
      }
    }
    const P = fullPointOf(own.curve, cert.subarray(17 + hl, L));
    if (P) {
      out.key = { ecc: true, suite: cert[2], pub: P, what: 'ICC key', ref: '(' + (own.name || own.curve) + ')' };
      out.fields.push(U.field(ode ? 'ICC public key for ODE (recovered point)' : 'ICC public key (recovered point)', P, own.curve + ', y from the x-coordinate (Point4x)'));
    } else { out.fields.push(F('ICC public key', 'x-coordinate is not on ' + own.curve, { severity: 'error' })); problems.push('key'); }
    out.ok = !problems.length;
    out.summary = 'signature ' + (v.valid === null ? 'not checked' : v.valid ? 'valid' : 'invalid') + ' with the issuer key; ICCD hash ' + (hashOk === null ? 'not checked' : hashOk ? 'valid' : 'invalid') + (ex.expired ? '; Expired' : '');
    return out;
  }

  // ---------- signed data ----------
  function ssad(sig, issuer, s) {
    const out = { fields: [] };
    const r = rsaRecover(issuer.mod, issuer.exp, sig);
    if (r.error) { out.fields.push(F('Recovery', 'failed: ' + r.error, { severity: 'error' })); out.summary = 'recovery failed'; return out; }
    const x = r.x, N = x.length;
    const kids = [
      U.field('Recovered Data Header', x.subarray(0, 1)), U.field('Signed Data Format', x.subarray(1, 2), x[1] === 3 ? "'03'" : H2(x[1]) + " (expected '03')"),
      U.field('Hash Algorithm Indicator', x.subarray(2, 3), HASH_NAME[x[2]] || 'unknown'), U.field('Data Authentication Code', x.subarray(3, 5)),
      U.field('Pad Pattern', x.subarray(5, N - 21), (N - 26) + ' bytes'), U.field('Hash Result', x.subarray(N - 21, N - 1)), U.field('Recovered Data Trailer', x.subarray(N - 1)),
    ];
    const recF = U.field('Recovered data', x, 'Recovered with the issuer key (' + (N * 8) + ' bits)', { children: kids });
    out.fields.push(recF);
    if (x[0] !== 0x6a || x[N - 1] !== 0xbc) { sev(recF, 'error'); recF.value = 'Recovery failed: header ' + H2(x[0]) + ', trailer ' + H2(x[N - 1]); out.summary = 'recovery failed'; return out; }
    out.fields.push(F('Data Authentication Code', hex(x.subarray(3, 5)), { note: 'Kept as 9F45 after SDA' }));
    const st = staticData(s, 'rsa');
    let ok = null, c = null, what;
    if (x[1] !== 3) out.fields.push(F('Signed Data Format', H2(x[1]) + " is not '03'", { severity: 'error' }));
    if (x[2] !== 1) what = 'hash algorithm ' + H2(x[2]) + ' is not SHA-1';
    else if (st.missing) what = 'static data not available, hash not checked: ' + st.missing;
    else { c = digest('sha1', cat(x.subarray(1, N - 21), st.data)); ok = eq(c, x.subarray(N - 21, N - 1)); what = 'SHA-1 over the signed data + static data (' + st.what + ')'; }
    const hf = hashField(ok, c, what);
    if (st.fail) sev(hf, 'error');
    out.fields.push(hf);
    out.ok = ok === true && x[1] === 3;
    out.summary = 'hash ' + (ok === null ? 'not checked' : ok ? 'valid' : 'invalid');
    return out;
  }

  // RSA Signed Dynamic Application Data. ctx: { kind: 'DDA'|'CDA'|'fDDA'|'TLV', input?: Uint8Array (terminal data
  // for the hash), inputWhat, missing?, cid?, ac?, tdhc?: { data } | { missing } }
  function sdad(sig, icc, c) {
    const out = { fields: [] };
    const r = rsaRecover(icc.mod, icc.exp, sig);
    if (r.error) { out.fields.push(F('Recovery', 'failed: ' + r.error, { severity: 'error' })); out.summary = 'recovery failed'; return out; }
    const x = r.x, N = x.length;
    const ldd = x[3];
    if (x[0] !== 0x6a || x[N - 1] !== 0xbc || 4 + ldd > N - 21) {
      out.fields.push(U.field('Recovered data', x, 'Recovery with the ICC key failed: header ' + H2(x[0]) + ', trailer ' + H2(x[N - 1]), { severity: 'error' }));
      out.summary = 'recovery failed';
      return out;
    }
    const dd = x.subarray(4, 4 + ldd);
    const ddKids = [];
    const dnl = dd[0];
    ddKids.push(U.field('ICC Dynamic Number Length', dd.subarray(0, 1), String(dnl)));
    ddKids.push(U.field('ICC Dynamic Number', dd.subarray(1, 1 + dnl)));
    const cdaLayout = ldd >= 1 + dnl + 29;
    let cid = null, ac = null, tdhc = null;
    if (cdaLayout && (c.kind === 'CDA' || c.kind === 'TLV')) {
      let p = 1 + dnl;
      cid = dd.subarray(p, p + 1); p += 1;
      ac = dd.subarray(p, p + 8); p += 8;
      tdhc = dd.subarray(p, p + 20); p += 20;
      ddKids.push(U.field('Cryptogram Information Data', cid), U.field('Application Cryptogram', ac, null, { note: 'A symmetric MAC made with the issuer\'s card key: it cannot be checked with CA public keys' }), U.field('Transaction Data Hash Code', tdhc));
      if (p < ldd) ddKids.push(U.field('Other dynamic data', dd.subarray(p)));
    } else if (1 + dnl < ldd) ddKids.push(U.field('Other dynamic data', dd.subarray(1 + dnl)));
    const kids = [
      U.field('Recovered Data Header', x.subarray(0, 1)), U.field('Signed Data Format', x.subarray(1, 2), x[1] === 5 ? "'05'" : H2(x[1]) + " (expected '05')"),
      U.field('Hash Algorithm Indicator', x.subarray(2, 3), HASH_NAME[x[2]] || 'unknown'), U.field('ICC Dynamic Data Length', x.subarray(3, 4), String(ldd)),
      U.field('ICC Dynamic Data', dd, null, { children: ddKids }), U.field('Pad Pattern', x.subarray(4 + ldd, N - 21), (N - 25 - ldd) + ' bytes'),
      U.field('Hash Result', x.subarray(N - 21, N - 1)), U.field('Recovered Data Trailer', x.subarray(N - 1)),
    ];
    out.fields.push(U.field('Recovered data', x, 'Recovered with the ICC key (' + (N * 8) + ' bits)', { children: kids }));
    out.fields.push(F('ICC Dynamic Number', hex(dd.subarray(1, 1 + dnl))));
    if (x[1] !== 5) out.fields.push(F('Signed Data Format', H2(x[1]) + " is not '05'", { severity: 'error' }));
    let ok = null, comp = null, what = c.inputWhat || '';
    if (x[2] !== 1) what = 'hash algorithm ' + H2(x[2]) + ' is not SHA-1';
    else if (c.missing) what = 'not checked: ' + c.missing;
    else if (c.input) { comp = digest('sha1', cat(x.subarray(1, N - 21), c.input)); ok = eq(comp, x.subarray(N - 21, N - 1)); }
    out.fields.push(hashField(ok, comp, what));
    let extraOk = true;
    if (cid) {
      if (c.cid) { const m = eq(cid, c.cid); out.fields.push(F('CID vs 9F27', m ? 'matches (' + hex(cid) + ')' : 'does not match: signed ' + hex(cid) + ', response ' + hex(c.cid), m ? undefined : { severity: 'error' })); if (!m) extraOk = false; }
      if (c.ac) { const m = eq(ac, c.ac); out.fields.push(F('Application Cryptogram vs 9F26', m ? 'matches' : 'does not match', m ? undefined : { severity: 'error' })); if (!m) extraOk = false; }
      else out.fields.push(F('Application Cryptogram', hex(ac), { note: 'From the signature (CDA puts the AC only here). It is a symmetric MAC: CA public keys cannot check it' }));
      if (c.tdhc) {
        if (c.tdhc.missing) out.fields.push(F('Transaction Data Hash Code', 'not checked: ' + c.tdhc.missing, { severity: 'warn' }));
        else {
          const t = digest('sha1', c.tdhc.data);
          const m = eq(t, tdhc);
          out.fields.push(F('Transaction Data Hash Code', m ? 'valid' : 'invalid', m ? { note: 'SHA-1 over ' + c.tdhc.what } : { severity: 'error', note: 'SHA-1 over ' + c.tdhc.what + '. Computed ' + hex(t) }));
          if (!m) extraOk = false;
        }
      }
    }
    out.ok = ok === true && extraOk;
    out.summary = (cid ? 'CDA' : c.kind) + ': hash ' + (ok === null ? 'not checked' : ok ? 'valid' : 'invalid') + (cid && c.tdhc && !c.tdhc.missing ? '; transaction data hash ' + (extraOk ? 'valid' : 'invalid') : '');
    return out;
  }

  // ---------- per-session analysis ----------
  function analyse(s, opts) {
    const res = { items: [], attach: [] }; // attach: [{ node (tlv node or null), tag, ex, fields }]
    const has = (t) => !!s.pool[t];
    const sdads = s.intAuth.length || s.genAc.some((g) => findNode(g.nodes, '9F4B') || (g.nodes[0] && g.nodes[0].tag === '80')) || s.sdadElsewhere.length;
    if (!has('8F') && !has('90') && !has('93') && !has('9F46') && !sdads) return null;
    const rid = s.aid && s.aid.length >= 5 ? hex(s.aid.subarray(0, 5)) : null;
    const idx = has('8F') ? hex(s.pool['8F'].value) : null;
    res.title = 'Application ' + (s.aid ? hex(s.aid) : '(AID not known)');
    let capk = null;
    const top = [];
    if (!rid) top.push(F('CA public key', 'not looked up: the AID (RID) is not in the data', { severity: 'warn' }));
    else if (!idx) top.push(F('CA public key', 'not looked up: no CA Public Key Index (8F) in the data', { severity: 'warn' }));
    else {
      try { capk = opts.capk(rid, idx) || null; } catch (e) { capk = null; }
      top.push(capkField(capk, rid, idx));
    }
    res.items.push(top[0]);
    const attach = (tag, where, fields, summary, name) => {
      res.attach.push({ tag, where, fields });
      res.items.push(F(name, summary, { severity: worst(fields) }));
    };
    let issuer = null;
    const cert90 = has('90') ? s.pool['90'].value : null;
    const isEccIssuer = !!(cert90 && cert90[0] === 0x12 && SIG_SUITES[cert90[7]] && (cert90.length === 21 + SIG_SUITES[cert90[7]].field + 64 || cert90.length === 21 + SIG_SUITES[cert90[7]].field + 130));
    if (cert90) {
      const fields = [];
      if (!capk) fields.push(top[0]);
      else if (isEccIssuer && capk.type !== 'ecc') fields.push(F('CA public key', 'The certificate is ECC but the stored key ' + keyRefText(capk) + ' is RSA', { severity: 'error' }));
      else if (!isEccIssuer && capk.type !== 'rsa') fields.push(F('CA public key', 'The certificate is RSA but the stored key ' + keyRefText(capk) + ' is ECC', { severity: 'error' }));
      let r = null;
      if (capk && !fields.length) {
        fields.push(capkField(capk, rid, idx));
        r = isEccIssuer ? eccIssuer(cert90, capk, rid, idx, s, opts)
          : rsaCert('issuer', cert90, { mod: fromHex(capk.modulus), exp: fromHex(capk.exponent), what: 'CA key', ref: keyRefText(capk) }, s, opts);
        fields.push.apply(fields, r.fields);
        if (r.key) issuer = r.key;
      }
      attach('90', s.pool['90'].where, fields, r ? (r.ok ? 'verified: ' : 'not verified: ') + r.summary : capk ? 'not checked' : 'not checked (CA key not stored)', 'Issuer Public Key Certificate (90)');
    }
    const needIssuer = (what) => F('Issuer public key', 'not available: ' + (cert90 ? (capk ? 'the issuer certificate did not give a usable key' : 'the CA key ' + (rid || '?') + ' / ' + (idx || '?') + ' is not stored') : 'no Issuer Public Key Certificate (90) in the data') + ', so the ' + what + ' cannot be checked', { severity: 'warn' });
    // SDA
    if (has('93')) {
      const fields = [];
      let r = null;
      if (!issuer) fields.push(needIssuer('signed static data'));
      else if (issuer.ecc) fields.push(F('Signed Static Application Data', 'SDA uses RSA keys; the issuer key is ECC', { severity: 'error' }));
      else { r = ssad(s.pool['93'].value, issuer, s); fields.push.apply(fields, r.fields); }
      attach('93', s.pool['93'].where, fields, r ? (r.ok ? 'verified: ' : 'not verified: ') + r.summary : 'not checked', 'Signed Static Application Data (93)');
    }
    // ICC certificates
    let icc = null;
    const iccCert = (tag, pin) => {
      const cert = s.pool[tag].value;
      const fields = [];
      let r = null;
      if (!issuer) fields.push(needIssuer('ICC certificate'));
      else if (issuer.ecc) {
        r = eccIcc(cert, issuer, s, opts, pin);
        fields.push.apply(fields, r.fields);
      } else {
        r = rsaCert(pin ? 'pin' : 'icc', cert, Object.assign({}, issuer, { what: 'issuer key', ref: '' }), s, opts);
        fields.push.apply(fields, r.fields);
      }
      attach(tag, s.pool[tag].where, fields, r ? (r.ok ? 'verified: ' : 'not verified: ') + r.summary : 'not checked', pin ? 'ICC PIN Encipherment / ODE Public Key Certificate (9F2D)' : 'ICC Public Key Certificate (9F46)');
      return r && r.key;
    };
    if (has('9F46')) icc = iccCert('9F46', false);
    if (has('9F2D')) iccCert('9F2D', true);
    const needIcc = () => F('ICC public key', 'not available: ' + (has('9F46') ? 'the ICC certificate could not be recovered' : 'no ICC Public Key Certificate (9F46) in the data') + ', so the signature cannot be checked', { severity: 'warn' });
    // Dynamic signatures
    const pdolDol = s.pool['9F38'] ? parseDol(s.pool['9F38'].value) : null;
    s.intAuth.forEach((ia) => {
      const node = ia.nodes[0] && ia.nodes[0].tag === '80' ? ia.nodes[0] : findNode(ia.nodes, '9F4B');
      if (!node) return;
      const fields = [];
      let r = null;
      if (!icc) fields.push(needIcc());
      else if (icc.ecc) fields.push(F('Signed Dynamic Application Data', 'DDA uses RSA keys; the ICC key is ECC', { severity: 'error' }));
      else {
        r = sdad(node.value, icc, { kind: 'DDA', input: ia.ddolData, inputWhat: 'SHA-1 over the signed data + the DDOL data sent in INTERNAL AUTHENTICATE (' + ia.ddolData.length + ' bytes)' });
        fields.push.apply(fields, r.fields);
      }
      attach('9F4B', ia.ex, fields, r ? (r.ok ? 'verified: ' : 'not verified: ') + r.summary : 'not checked', 'DDA signature (INTERNAL AUTHENTICATE, command ' + (ia.ex.n || '') + ')');
    });
    let cdol1Data = null;
    s.genAc.forEach((g) => {
      if (g.nth === 1) cdol1Data = g.cdolData;
      const tmpl = g.nodes[0] && g.nodes[0].tag === '77' ? g.nodes[0] : null;
      const node = tmpl ? findNode(tmpl.children || [], '9F4B') : null;
      if (!node) return;
      const fields = [];
      let r = null;
      const kids = (tmpl.children || []).filter((n) => n.tag !== '9F4B');
      const respTlv = cat.apply(null, kids.map((n) => n.raw));
      const xda = node.value[0] === 0x15 && (node.value.length === 65 || node.value.length === 131);
      const missingPdol = !s.gpo ? 'no GET PROCESSING OPTIONS command in the trace (PDOL data)' : null;
      const first = g.nth === 1;
      const missingCdol1 = !first && !cdol1Data ? 'the first GENERATE AC command is not in the trace (CDOL1 data)' : null;
      if (xda) {
        if (!icc) fields.push(needIcc());
        else if (!icc.ecc) fields.push(F('XDA signature', 'XDA uses ECC keys; the ICC key is RSA', { severity: 'error' }));
        else {
          const miss = first ? missingPdol : null;
          if (miss) fields.push(F('Signature', 'not checked: ' + miss, { severity: 'warn' }));
          else {
            const msg = first ? cat(Uint8Array.of(0x15), s.gpo.pdolData, g.cdolData, respTlv) : cat(Uint8Array.of(0x15), g.cdolData, respTlv);
            const v = eccVerify(icc.suite, icc.pub, msg, node.value.subarray(1));
            const f = F('Signature', v.valid === null ? 'not checked: ' + v.reason : v.valid ? 'valid' : 'invalid',
              { note: 'Over ' + (first ? "'15' + PDOL data + CDOL1 data" : "'15' + CDOL2 data") + ' + the response data objects except 9F4B (Book 2 Table 37)' + (v.note ? '. ' + v.note : ''), severity: v.valid ? undefined : v.valid === null ? 'warn' : 'error' });
            fields.push(f);
            r = { ok: !!v.valid, summary: 'XDA signature ' + (v.valid === null ? 'not checked' : v.valid ? 'valid' : 'invalid') };
          }
        }
        fields.push(F('Application Cryptogram', 'a symmetric MAC: it cannot be checked with CA public keys', { severity: 'info' }));
        attach('9F4B', g.ex, fields, r ? (r.ok ? 'verified: ' : 'not verified: ') + r.summary : 'not checked', 'XDA signature (GENERATE AC, command ' + (g.ex.n || '') + ')');
        return;
      }
      if (!icc) fields.push(needIcc());
      else if (icc.ecc) fields.push(F('Signed Dynamic Application Data', 'CDA uses RSA keys; the ICC key is ECC', { severity: 'error' }));
      else {
        const cdol = s.pool[first ? '8C' : '8D'];
        const un = cdol ? dolValue(parseDol(cdol.value), g.cdolData, '9F37') : null;
        const c = { kind: 'CDA', cid: findNode(kids, '9F27') && findNode(kids, '9F27').value, ac: findNode(kids, '9F26') && findNode(kids, '9F26').value };
        if (!cdol) c.missing = 'CDOL' + (first ? '1 (8C)' : '2 (8D)') + ' is not in the trace, so the Unpredictable Number in the GENERATE AC data cannot be located';
        else if (!un) c.missing = 'the CDOL has no Unpredictable Number (9F37)';
        else { c.input = un; c.inputWhat = 'SHA-1 over the signed data + the Unpredictable Number ' + hex(un) + ' (Book 2 6.6.2)'; }
        const miss = missingPdol || missingCdol1;
        if (miss) c.tdhc = { missing: miss };
        else {
          const parts = first ? [s.gpo.pdolData, g.cdolData, respTlv] : [s.gpo.pdolData, cdol1Data, g.cdolData, respTlv];
          c.tdhc = { data: cat.apply(null, parts), what: 'PDOL data + CDOL1 data' + (first ? '' : ' + CDOL2 data') + ' + the response data objects except 9F4B' };
        }
        r = sdad(node.value, icc, c);
        fields.push.apply(fields, r.fields);
      }
      attach('9F4B', g.ex, fields, r ? (r.ok ? 'verified: ' : 'not verified: ') + r.summary : 'not checked', 'CDA signature (GENERATE AC, command ' + (g.ex.n || '') + ')');
    });
    s.sdadElsewhere.forEach((e) => {
      const fields = [];
      let r = null;
      if (!icc) fields.push(needIcc());
      else if (icc.ecc) fields.push(F('Signed Dynamic Application Data', 'an RSA-style signature with an ECC ICC key', { severity: 'warn' }));
      else {
        const c = { kind: e.kind === 'TLV' ? 'TLV' : 'fDDA' };
        if (e.kind === 'TLV') {
          c.missing = 'the terminal data (DDOL / Unpredictable Number) is not in a TLV string';
          const cid = s.pool['9F27'], ac = s.pool['9F26'];
          if (cid) c.cid = cid.value;
          if (ac) c.ac = ac.value;
          c.tdhc = { missing: 'the PDOL / CDOL data is not in a TLV string' };
        } else {
          const cad = s.pool['9F69'];
          if (!cad) c.missing = 'signature in the ' + e.kind + ' response without Card Authentication Related Data (9F69): the terminal dynamic data is not known';
          else if (cad.value[0] !== 0x01) c.missing = 'fDDA version ' + H2(cad.value[0]) + ' (only version 01 is checked)';
          else if (!pdolDol || !s.gpo) c.missing = 'the PDOL (9F38) or the GET PROCESSING OPTIONS data is not in the trace';
          else {
            const pick = (t) => dolValue(pdolDol, s.gpo.pdolData, t);
            const un = pick('9F37'), amt = pick('9F02'), cur = pick('5F2A');
            if (!un || !amt || !cur) c.missing = 'the PDOL does not request 9F37, 9F02 and 5F2A';
            else { c.input = cat(un, amt, cur, cad.value); c.inputWhat = 'fDDA (Kernel 3): SHA-1 over the signed data + Unpredictable Number + Amount Authorised + Transaction Currency Code + Card Authentication Related Data (9F69)'; }
          }
        }
        r = sdad(e.node.value, icc, c);
        fields.push.apply(fields, r.fields);
      }
      attach('9F4B', e.ex || null, fields, r ? (r.ok ? 'verified: ' : 'not verified: ') + r.summary : 'not checked', 'Signed Dynamic Application Data (' + (e.kind === 'TLV' ? '9F4B' : e.kind + ' response') + ')');
    });
    return res;
  }
  function worst(fields) {
    let s;
    eachField(fields, (f) => { if (f.severity === 'error') s = 'error'; else if (f.severity === 'warn' && s !== 'error') s = 'warn'; }, true);
    return s;
  }
  function eachField(fields, fn, shallow) { for (const f of fields || []) { fn(f); if (!shallow && f.children) eachField(f.children, fn); } }

  // Find the decoded field with `tag` (first in tree order) under `root`.
  function findField(roots, tag) {
    let r = null;
    (function walk(list) { for (const f of list || []) { if (r) return; if (f && f.tag === tag) { r = f; return; } if (f && f.children) walk(f.children); } })(roots);
    return r;
  }
  function attachTo(field, fields, summary) {
    const g = U.field('Verification with CA public keys', null, summary, { children: fields });
    const w = worst(fields);
    if (w) g.severity = w;
    field.children = (field.children || []).concat([g]);
  }

  // info: { kind: 'trace', exchanges, fields } | { kind: 'tlv', bytes, fields }; opts: { capk, now, kernel }
  function annotate(info, opts) {
    const o = Object.assign({}, opts);
    if (typeof o.capk !== 'function' || !Rsa() || !Hash()) return null;
    const sessions = info.kind === 'tlv' ? [gatherTlv(info.bytes)] : gatherTrace(info.exchanges || []);
    const summary = [];
    for (const s of sessions) {
      let r;
      try { r = analyse(s, o); } catch (e) { r = { title: 'Application', items: [F('Error', 'Internal error: ' + e.message, { severity: 'error' })], attach: [] }; }
      if (!r) continue;
      // Each certificate / signature field gets its checks, with the step summary as the group value.
      r.attach.forEach((a, i) => {
        const roots = a.where && a.where.respField ? [a.where.respField] : info.fields;
        const f = findField(roots, a.tag);
        if (f) attachTo(f, a.fields, r.items[i + 1] ? r.items[i + 1].value : null);
      });
      const head = U.field(r.title, null, null, { children: r.items });
      const w = worst(r.items);
      if (w) head.severity = w;
      summary.push(head);
    }
    if (!summary.length) return null;
    const root = U.field('Offline data authentication (CA public keys)', null, summary.length + ' application' + (summary.length === 1 ? '' : 's'), {
      children: summary,
      note: 'Certificates and signatures checked with the CA public keys stored in this browser (CA keys button). Application cryptograms (9F26) are symmetric MACs and cannot be checked with public keys.',
    });
    const w = worst(summary);
    if (w) root.severity = w;
    return root;
  }

  return { annotate, gatherTrace, gatherTlv, staticData, tlv, parseDol, _internal: { rsaRecover, mmyyCheck, ymdCheck } };
});
