/*
 * Reader / driver log extraction for the APDU and TLV tabs.
 *
 * Reader logs mix card traffic with driver parameters, reader-to-host frames, TLV dumps and
 * free text:
 *
 *       pTxBuffer >> [ 00A4040007A000000003101000 ]
 *   IsoHandling (Timeout) [43]
 *       ppRxBuffer << [ 6F...9000 ]
 *       status << [ 0000 ]
 *           RF >> [ 920000 ]
 *   DATA APDU-CMD = [ 00A4... ]
 *   VALUE Priority = [ 1 / 01'h ]
 *       EMV record data [ 9F0206... ]
 *           +TLV [ 9F02 ]    [ 06 ][ 000000001000 ]
 *
 * Every "label >> [ hex ]", "label << [ hex ]", "label = [ hex ]", "label: [ hex ]" and
 * "label [ hex ]" line is a channel entry (the last well-formed one on the line when two outputs
 * were mixed). Hex may hold X mask nibbles. Channels are classified by label (card APDUs, ATS,
 * reader frames, driver parameters, TLV-bearing data, other); only card APDU channels are decoded
 * by default and the caller can include or exclude any channel. Everything else (free text,
 * timings, garbled lines) is skipped and counted.
 *
 *   extract(text)  -> { entries: [{ line, label, dir: 'C'|'R'|null, hex, error?, as?, note?,
 *                       responseTimeUs? }], channels: { label: { label, kind, count, firstLine } },
 *                       skippedText, totalLines }
 *   cardEntries(result, included)  entries for decodeTrace (mirrored lines merged, timeouts noted)
 *   tlvItems(result, included)     TLV-bearing items for the TLV tab
 *   decodeTlvItems(items, decoder, Masked)  decoded fields for the TLV tab
 *   summary(result, included, purpose, decodedCount)
 *
 * Browser: window.TraceLog. Node: require('./trace-log.js').
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.TraceLog = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const MAX_LINES = 200000;
  const LABEL_BACK = 96; // characters scanned back from a bracket for its label

  const KINDS = {
    apdu: 'Card APDUs',
    ats: 'ATS (answer to select)',
    data: 'TLV / data values',
    reader: 'Reader / host frames',
    param: 'Driver parameters',
    other: 'Other channels',
  };
  const KIND_ORDER = ['apdu', 'ats', 'data', 'reader', 'param', 'other'];

  function classify(label) {
    const l = String(label || '').trim();
    if (!l) return 'apdu';
    if (/^(?:p{0,2}|a|s)?(?:tx|rx)(?:buf(?:fer)?|data|frame)?$/i.test(l)) return 'apdu';
    if (/(?:tx|rx)(?:buf(?:fer)?)$/i.test(l)) return 'apdu';
    if (/^(?:c-?apdu|r-?apdu|apdu|cmd|command|rsp|resp|response|send|recv|receive)$/i.test(l)) return 'apdu';
    if (/^(?:data\s+)?(?:apdu|c-?apdu|r-?apdu)[\s\-_]*(?:cmd|command|rsp|resp|response)?$/i.test(l)) return 'apdu';
    if (/^p{0,2}ats$/i.test(l)) return 'ats';
    if (/^(?:host|rf|sam|uart|spi|i2c|usb|hci|ctrl|nfc)$/i.test(l)) return 'reader';
    if (/^status$/i.test(l) || /^(?:b|p|pp|w|dw|n|u|e)[A-Z][A-Za-z0-9_]*$/.test(l)) return 'param';
    if (/^[+>]TLV$/i.test(l) || /^(?:DATA|VALUE)\b/i.test(l) || /\b(?:record|discretionary|extra)\s+data$/i.test(l) || /\bTLV(?:\s+(?:output|data))?$/i.test(l)) return 'data';
    return 'other';
  }

  // Direction from the label of an "=" / ":" / bracket entry (DATA APDU-CMD, R-APDU, ...).
  function labelDir(label) {
    if (/(?:^|[\s\-_])(?:c-?apdu|cmd|command|req|request|tx\w*)$/i.test(label)) return 'C';
    if (/(?:^|[\s\-_])(?:r-?apdu|rsp|resp|response|rx\w*)$/i.test(label)) return 'R';
    return null;
  }

  const HEX_BODY = /^[0-9A-Fa-fXx][0-9A-Fa-fXx \t:]*$/;
  const DEC_HEX_BODY = /^\s*\d+\s*\/\s*([0-9A-Fa-f]+)'h\s*$/;
  // One label token: a word, a short [EP]-style tag, or a parenthesised remark "(from card)".
  const TOKEN_BACK = /(?:([A-Za-z_][\w.\-]*|[+>][A-Za-z]+)|(\[[A-Za-z][A-Za-z0-9]{0,5}\])|(\([^()[\]=<>]{0,40}\)))$/;

  // Hex inside [ ... ] (null when it is not hex).
  function bodyHex(body) {
    const t = body.trim();
    if (HEX_BODY.test(t)) return t.replace(/[ \t:]/g, '').toUpperCase();
    if (t.length > 40) return null;
    const m = DEC_HEX_BODY.exec(t);
    if (m) return m[1].toUpperCase();
    return null;
  }

  let labelStart = 0; // set by labelBefore: index where the label it returned starts

  // Label tokens before position `end` of `s` (multi-word unless single), or ''.
  function labelBefore(s, end, single, needWord) {
    let p = end;
    while (p > 0 && (s[p - 1] === ' ' || s[p - 1] === '\t')) p--;
    const words = [];
    const stop = Math.max(0, end - LABEL_BACK);
    let first = true;
    while (p > stop) {
      const m = TOKEN_BACK.exec(s.slice(stop, p));
      if (!m) break;
      if (first && needWord && !m[1]) return '';
      if (first && /^[+>]/.test(m[0]) && !single) return '';
      words.unshift(m[0]);
      p -= m[0].length;
      first = false;
      if (single) break;
      // tokens are separated by single spaces (runs of spaces mark a column gap in these logs)
      if (p > 0 && s[p - 1] === ' ' && !(p > 1 && s[p - 2] === ' ')) { p--; continue; }
      break;
    }
    if (!words.length) return '';
    // A label starts a line, follows a ']' or column gap; "x=14 [00]" inside a remark has none.
    const before = s.slice(Math.max(0, p - 1), p);
    if (before && !/[\s\]]/.test(before) && p > 0) return '';
    labelStart = p;
    return words.join(' ');
  }

  // The word before an arrow: "pTxBuffer >>", or a glued "...9F19RF <<" (fixGarbled splits it).
  function arrowLabel(s, end) {
    let p = end;
    while (p > 0 && (s[p - 1] === ' ' || s[p - 1] === '\t')) p--;
    const e = p;
    while (p > 0 && e - p < LABEL_BACK && /[\w.\-]/.test(s[p - 1])) p--;
    const w = s.slice(p, e);
    if (!w || !/[A-Za-z]/.test(w)) return '';
    labelStart = p;
    return w;
  }

  // The last well-formed entry on a line: { label, sep, hex, tlv? } or null.
  function parseLine(s) {
    if (s.indexOf('[') === -1) return null;
    // Positions of the next ']' to the right of each index (one pass from the right).
    const n = s.length;
    let best = null;
    let close = -1;
    let tlvEnds = null; // close-bracket index -> +TLV match, computed once per line
    if (s.indexOf('TLV') !== -1) {
      tlvEnds = Object.create(null);
      TLV_LINE.lastIndex = 0;
      let m;
      while ((m = TLV_LINE.exec(s))) tlvEnds[m.index + m[0].length - 1] = m;
    }
    for (let i = n - 1; i >= 0; i--) {
      const c = s.charCodeAt(i);
      if (c === 93) { close = i; continue; } // ]
      if (c !== 91 || close === -1) continue; // [
      if (best) break; // already have the right-most well-formed entry
      const tm = tlvEnds && tlvEnds[close];
      if (tm) { best = tlvEntry(tm); break; }
      const hex = bodyHex(s.slice(i + 1, close));
      if (hex === null) continue;
      // separator before the bracket
      let p = i;
      while (p > 0 && (s[p - 1] === ' ' || s[p - 1] === '\t')) p--;
      const two = s.slice(p - 2, p);
      let sep = '';
      let lab;
      if (two === '>>' || two === '<<' || two === '->' || two === '<-' || two === '=>' || two === '<=') {
        sep = two;
        lab = arrowLabel(s, p - 2);
      } else if (s[p - 1] === '=' || s[p - 1] === ':') {
        sep = s[p - 1];
        lab = labelBefore(s, p - 1, false, false);
        if (!lab) continue; // " = [ ... ]" continuation: handled by the caller
      } else {
        lab = labelBefore(s, i, false, true);
        if (!lab) continue;
      }
      best = { label: lab, sep: sep, hex: hex, at: lab ? labelStart : i };
    }
    return best;
  }

  // "+TLV [ 9F02 ]    [ 06 ][ 000000001000 ]" with `open`..`close` being one of its brackets.
  const TLV_LINE = /([+>]TLV)\s*\[\s*([0-9A-Fa-f]{2,8})\s*\]\s*\[\s*([0-9A-Fa-f]{1,6})\s*\]\[\s*([0-9A-Fa-fXx \t]*?)\s*\]/g;
  function tlvEntry(last) {
    const len = parseInt(last[3], 16);
    const val = last[4].replace(/[ \t]/g, '').toUpperCase();
    return { label: last[1].toUpperCase(), sep: '', hex: last[2].toUpperCase() + berLen(len) + val, at: last.index, tlv: true };
  }
  function h2(n) { return (n < 16 ? '0' : '') + n.toString(16).toUpperCase(); }
  function berLen(n) {
    if (n < 0x80) return h2(n);
    if (n < 0x100) return '81' + h2(n);
    return '82' + h2((n >> 8) & 0xff) + h2(n & 0xff);
  }

  const EXCH_TIME = /exchange\b[^\n]*\((\d+(?:\.\d+)?)\s*(ms|us|µs)\)\s*$/i;
  const LABEL_ONLY = /^\s*((?:DATA|VALUE)\b[^[\]=]{1,80}?)\s*$/;
  const CONT = /^\s*=\s*\[([^\]]*)\]\s*$/;

  // Returns { entries, channels, skippedText, totalLines }.
  function extract(text) {
    const lines = String(text == null ? '' : text).split(/\r?\n/);
    const entries = [];
    const channels = Object.create(null);
    let skippedText = 0;
    let pendingTime = null; // { us, line } from "...Exchange (N ms)"
    let lastLabelOnly = null; // "DATA Sending Outcome" waiting for its " = [ ... ]" line
    const n = Math.min(lines.length, MAX_LINES);
    for (let i = 0; i < n; i++) {
      const line = lines[i];
      if (!line.trim()) continue;
      let e = null;
      try { e = parseLine(line); } catch (err) { e = null; }
      if (!e && lastLabelOnly && lastLabelOnly.line === i - 1) {
        const c = CONT.exec(line);
        const hx = c ? bodyHex(c[1]) : null;
        if (hx) e = { label: lastLabelOnly.label, sep: '=', hex: hx, wrapped: true };
      }
      if (!e) {
        const t = line.length < 300 ? EXCH_TIME.exec(line) : null;
        if (t) pendingTime = { us: Math.round(parseFloat(t[1]) * (t[2] === 'ms' ? 1000 : 1)), line: i + 1 };
        const lo = LABEL_ONLY.exec(line);
        lastLabelOnly = lo ? { label: lo[1], line: i } : null;
        skippedText++;
        continue;
      }
      lastLabelOnly = null;
      const label = e.label || '(no label)';
      let ch = channels[label];
      if (!ch) ch = channels[label] = { label: label, kind: classify(e.label), count: 0, firstLine: i + 1 };
      ch.count++;
      if (ch.kind === 'data' && looksTlv(e.hex)) ch.tlv = (ch.tlv || 0) + 1;
      let dir = null;
      if (e.sep === '>>' || e.sep === '->' || e.sep === '=>') dir = 'C';
      else if (e.sep === '<<' || e.sep === '<-' || e.sep === '<=') dir = 'R';
      else dir = ch.kind === 'apdu' ? labelDir(label) : null;
      if (dir === 'C') ch.commands = (ch.commands || 0) + 1;
      const ent = { line: i + 1, label: label, dir: dir, hex: e.hex };
      if (e.hex.length % 2) ent.error = 'Odd number of hex digits';
      if (ch.kind === 'ats') ent.as = 'iso14443:ats';
      if (e.at > 0 && /[[\]=]/.test(line.slice(0, e.at))) ent.note = 'Line mixes several outputs; read the last entry on it';
      if (e.wrapped) ent.note = 'Value on the line after its label';
      if (dir === 'R' && ch.kind === 'apdu' && pendingTime && i + 1 - pendingTime.line <= 3) {
        ent.responseTimeUs = pendingTime.us;
        pendingTime = null;
      }
      entries.push(ent);
    }
    fixGarbled(entries, channels);
    return { entries: entries, channels: channels, skippedText: skippedText, totalLines: n };
  }

  // "phpalI14443p4_SeRF << [..]": two outputs glued; a known channel label that ends the
  // unknown one ("RF") takes the entry.
  function fixGarbled(entries, channels) {
    const known = Object.keys(channels).filter(function (k) { return channels[k].kind !== 'other' && channels[k].kind !== 'data' && channels[k].count >= 2 && k.length >= 2; });
    if (!known.length) return;
    Object.keys(channels).forEach(function (k) {
      if (channels[k].kind !== 'other') return;
      const tail = k.split(' ').pop();
      const to = known.find(function (c) { return c !== k && tail.length > c.length && tail.slice(-c.length) === c; });
      if (!to) return;
      entries.forEach(function (e) {
        if (e.label !== k) return;
        e.label = to;
        e.note = 'Garbled line (two outputs mixed); read as ' + to;
        channels[to].count++;
      });
      delete channels[k];
    });
  }

  // A labelled log: at least two well-formed entries in its first 5000 lines, and not a
  // plain "> 00A4..." trace.
  function isReaderLog(text) {
    const s = String(text == null ? '' : text);
    const lines = s.split(/\r?\n/);
    let hits = 0;
    for (let i = 0; i < lines.length && i < 5000; i++) {
      if (lines[i].indexOf('[') === -1) continue;
      let e = null;
      try { e = parseLine(lines[i]); } catch (err) { e = null; }
      if (e && ++hits >= 2) return true;
    }
    return false;
  }

  // The channels included by default. purpose 'apdu' (default): card APDU channels (if none,
  // everything but driver parameters and data). purpose 'tlv': card APDU channels and data
  // channels with BER-TLV values, except the +TLV breakdown lines (they repeat the record above).
  function defaultIncluded(channels, purpose) {
    const keys = Object.keys(channels);
    if (purpose === 'tlv') {
      // data channels holding TLV (scalars such as "VALUE Priority" and +TLV breakdown lines are left out)
      return keys.filter(function (k) {
        const c = channels[k];
        return (c.kind === 'data' && c.tlv > 0 && !/^[+>]TLV$/i.test(k)) || (c.kind === 'apdu' && (c.commands || 0) < c.count);
      });
    }
    const apdu = keys.filter(function (k) { return channels[k].kind === 'apdu'; });
    if (apdu.length) return apdu;
    return keys.filter(function (k) { return channels[k].kind !== 'param' && channels[k].kind !== 'data'; });
  }

  function isZeroHex(h) { return /^0*$/.test(h); }

  // Entries to hand to decodeTrace: included channels only; a command or response logged twice
  // (DATA APDU-CMD then pTxBuffer) is merged; a driver status after an unanswered command is
  // noted on it. Non-APDU channels decode via `as` so they do not disturb the pairing.
  function cardEntries(result, included) {
    const inc = new Set(included || defaultIncluded(result.channels));
    const out = [];
    let lastCmd = null; // the out entry of the last command
    let answered = true;
    let lastRsp = null;
    let merged = 0;
    result.entries.forEach(function (e) {
      const ch = result.channels[e.label];
      const kind = ch ? ch.kind : 'other';
      if (kind === 'param' && /^status$/i.test(e.label) && lastCmd && !answered && !isZeroHex(e.hex) && !lastCmd.statusNoted) {
        lastCmd.note = (lastCmd.note ? lastCmd.note + '. ' : '') + 'Driver status ' + e.hex + ' at line ' + e.line + ' and no response logged (the exchange probably failed or timed out)';
        lastCmd.statusNoted = true;
      }
      if (!inc.has(e.label)) return;
      const x = Object.assign({ channel: e.label }, e);
      if (kind === 'apdu' && !e.as && !e.error) {
        if (x.dir === 'C') {
          if (lastCmd && !answered && lastCmd.hex === x.hex && lastCmd.label !== x.label) {
            lastCmd.alsoLogged = (lastCmd.alsoLogged || []).concat(['line ' + x.line + ' (' + x.label + ')']);
            merged++;
            return;
          }
          lastCmd = x;
          answered = false;
          lastRsp = null;
        } else if (x.dir === 'R') {
          if (answered && lastRsp && lastRsp.hex === x.hex && lastRsp.label !== x.label) {
            lastRsp.alsoLogged = (lastRsp.alsoLogged || []).concat(['line ' + x.line + ' (' + x.label + ')']);
            if (x.responseTimeUs != null && lastRsp.responseTimeUs == null) lastRsp.responseTimeUs = x.responseTimeUs;
            merged++;
            return;
          }
          answered = true;
          lastRsp = x;
        }
      } else if (x.as === undefined && !x.error) {
        x.as = kind === 'reader' && /^rf$/i.test(e.label) ? 'iso14443:block' : 'auto';
      }
      out.push(x);
    });
    out.forEach(function (x) {
      if (x.alsoLogged) x.note = (x.note ? x.note + '. ' : '') + 'Also logged at ' + x.alsoLogged.join(', ');
      delete x.alsoLogged;
      delete x.statusNoted;
    });
    out.merged = merged;
    return out;
  }

  // TLV-bearing items for the TLV tab: data entries, APDU responses (SW stripped), and any
  // other included channel. Responses logged twice are merged.
  function tlvItems(result, included) {
    const inc = new Set(included || defaultIncluded(result.channels, 'tlv'));
    const out = [];
    let last = null;
    result.entries.forEach(function (e) {
      if (!inc.has(e.label) || e.error) return;
      const ch = result.channels[e.label];
      const kind = ch ? ch.kind : 'other';
      const it = { line: e.line, label: e.label, hex: e.hex, kind: kind };
      if (e.note) it.note = e.note;
      if (kind === 'apdu') {
        if (e.dir !== 'R') return;
        if (e.hex.length < 4) return;
        const sw = e.hex.slice(-4);
        if (/X/i.test(sw)) return;
        it.sw = sw;
        it.hex = e.hex.slice(0, -4);
        if (!it.hex) return;
        if (last && last.hex === it.hex && last.label !== it.label && last.kind === 'apdu') {
          last.note = (last.note ? last.note + '. ' : '') + 'Also logged at line ' + e.line + ' (' + e.label + ')';
          return;
        }
      }
      if (!it.hex) return;
      out.push(it);
      last = it;
    });
    return out;
  }

  // Strict BER-TLV check on bytes [start, end): every object complete, 00/FF padding allowed at
  // the end; with `needValue` at least one object must have a non-empty value.
  function cleanTlv(b, start, end, needValue) {
    let p = start;
    let n = 0;
    let filled = false;
    while (p < end) {
      if (n && (b[p] === 0x00 || b[p] === 0xff)) {
        let q = p;
        while (q < end && (b[q] === 0x00 || b[q] === 0xff)) q++;
        if (q === end) return !needValue || filled;
      }
      const t0 = b[p];
      if (t0 === 0x00 || t0 === 0xff) return false;
      let q = p + 1;
      if ((t0 & 0x1f) === 0x1f) {
        let k = 0;
        while (q < end && (b[q] & 0x80)) { q++; if (++k > 3) return false; }
        q++;
      }
      if (q >= end) return false;
      let len = b[q++];
      if (len === 0x80) return false;
      if (len > 0x80) {
        const k = len & 0x7f;
        if (k > 3 || q + k > end) return false;
        len = 0;
        for (let i = 0; i < k; i++) len = len * 256 + b[q++];
      }
      if (q + len > end) return false;
      if (t0 & 0x20 && len && !cleanTlv(b, q, q + len, false)) return false;
      if (len) filled = true;
      p = q + len;
      n++;
    }
    return n > 0 && (!needValue || filled);
  }

  function hexToBytes(h) {
    const out = new Uint8Array(h.length >> 1);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
    return out;
  }
  function bytesHex(b) { let s = ''; for (let i = 0; i < b.length; i++) s += h2(b[i]); return s; }

  // Where the TLV data starts: 0 if it parses cleanly, else the smallest header (<= 8 bytes)
  // whose skipping gives a clean parse, else -1.
  function tlvStart(bytes) {
    if (cleanTlv(bytes, 0, bytes.length, false)) return 0;
    for (let k = 1; k <= 8 && k < bytes.length - 1; k++) if (cleanTlv(bytes, k, bytes.length, true)) return k;
    return -1;
  }
  function looksTlv(hex) {
    if (!hex || hex.length % 2 || hex.length < 4) return false;
    return tlvStart(hexToBytes(hex.replace(/X/gi, '0'))) >= 0;
  }

  // Decoded fields for the TLV tab: one root per item ("Line 6 · DATA FINAL OUTCOME").
  // decoder: a dec-core instance (describeTlv); Masked: masked.js (optional).
  function decodeTlvItems(items, decoder, Masked) {
    const fields = [];
    let maskCount = [];
    items.forEach(function (it) {
      const name = 'Line ' + it.line + ' · ' + it.label;
      let hex = it.hex;
      let masks = [];
      if (/X/i.test(hex)) {
        if (Masked) {
          const r = Masked.unmaskTlv(hex);
          hex = r.hex;
          masks = r.masks;
        } else hex = hex.replace(/X/gi, '0');
      }
      if (hex.length % 2) {
        fields.push({ name: name, value: 'Odd number of hex digits', severity: 'error', note: it.hex });
        return;
      }
      const bytes = hexToBytes(hex);
      const start = tlvStart(bytes);
      const notes = [];
      if (it.note) notes.push(it.note);
      if (it.sw) notes.push('Response data; status word ' + it.sw + ' removed');
      let f;
      if (start < 0) {
        f = { name: name, hex: hex, value: 'Not BER-TLV (' + bytes.length + ' byte' + (bytes.length === 1 ? '' : 's') + ')', severity: 'warn' };
        notes.push('The value does not parse as BER-TLV, even after skipping a header of up to 8 bytes');
      } else {
        const body = bytes.subarray(start);
        let kids;
        try { kids = decoder ? decoder.describeTlv(body) : []; } catch (e) { kids = [{ name: 'TLV', severity: 'error', note: e.message }]; }
        if (start > 0) {
          kids = [{ name: 'Header (skipped)', hex: bytesHex(bytes.subarray(0, start)), value: start + ' byte' + (start === 1 ? '' : 's'), note: 'Not part of the TLV data' }].concat(kids);
          notes.push('Skipped a ' + start + '-byte header before the TLV data');
        }
        f = { name: name, hex: hex, value: bytes.length + ' byte' + (bytes.length === 1 ? '' : 's'), children: kids };
      }
      if (notes.length) f.note = notes.join('. ');
      if (masks.length && Masked) { Masked.markFields(f, masks); maskCount = maskCount.concat(masks); }
      fields.push(f);
    });
    if (maskCount.length && Masked) fields.unshift(Masked.notice(maskCount));
    return fields;
  }

  function plural(n, w) { return n + ' ' + w + (n === 1 ? '' : 's'); }

  // "Reader log: decoded N card APDUs from pTxBuffer, ppRxBuffer; skipped M lines (RF ×3, ...)"
  function summary(result, included, purpose, decodedCount, opts) {
    const o = opts || {};
    const inc = new Set(included);
    const keys = Object.keys(result.channels);
    const used = keys.filter(function (k) { return inc.has(k); });
    const skippedParts = [];
    let skipped = result.skippedText;
    let params = 0;
    let data = 0;
    keys.forEach(function (k) {
      const ch = result.channels[k];
      if (inc.has(k)) return;
      skipped += ch.count;
      if (ch.kind === 'param') params += ch.count;
      else if (ch.kind === 'data') data += ch.count;
      else skippedParts.push({ k: k, n: ch.count });
    });
    skippedParts.sort(function (a, b) { return b.n - a.n; });
    const parts = skippedParts.slice(0, 6).map(function (p) { return p.k + ' ×' + p.n; });
    const rest = skippedParts.slice(6).reduce(function (a, p) { return a + p.n; }, 0);
    if (rest) parts.push('other channels ×' + rest);
    if (data) parts.push('data values ×' + data);
    if (params) parts.push('driver parameters ×' + params);
    if (result.skippedText) parts.push('text ×' + result.skippedText);
    const what = purpose === 'tlv' ? plural(decodedCount, 'TLV value') : plural(decodedCount, 'card APDU');
    const src = o.source || 'Reader log';
    let s = src + ': decoded ' + what + (used.length ? ' from ' + used.join(', ') : '') +
      '; skipped ' + plural(skipped, 'line') + (parts.length ? ' (' + parts.join(', ') + ')' : '');
    if (o.merged) s += '; ' + plural(o.merged, 'repeated line') + ' merged';
    return s + '.';
  }

  // Channels grouped by kind for the checkbox list: [{ kind, title, channels: [ch] }].
  function groups(channels, kinds) {
    const titles = kinds || KINDS;
    const order = KIND_ORDER.concat(Object.keys(titles).filter(function (k) { return KIND_ORDER.indexOf(k) === -1; }));
    return order.map(function (k) {
      return {
        kind: k, title: titles[k] || KINDS[k] || k,
        channels: Object.keys(channels).filter(function (c) { return channels[c].kind === k; })
          .sort(function (a, b) { return channels[a].firstLine - channels[b].firstLine; })
          .map(function (c) { return channels[c]; }),
      };
    }).filter(function (g) { return g.channels.length; });
  }

  return {
    extract: extract, isReaderLog: isReaderLog, classify: classify, defaultIncluded: defaultIncluded, KINDS: KINDS,
    parseLine: parseLine, cardEntries: cardEntries, tlvItems: tlvItems, tlvStart: tlvStart, decodeTlvItems: decodeTlvItems,
    summary: summary, groups: groups,
  };
});
