/*
 * ISO/IEC 14443 frame-capture CSV extraction for the APDU tab.
 *
 * Contactless protocol analysers export one row per RF frame:
 *
 *   # Trace Case 2 Version: x.y.z ...
 *   number;direction (P,L,none);frame name;frame bytes;modulation type (A,B,F,V,none);starting time (µs);end time (µs)
 *   53;P;I-block;0200A4040007...CRC;A;295,770.6;296,716.4
 *
 * P = reader (PCD) to card, L = card (PICC) to reader, none = events such as a field Reset.
 * Frame bytes hold the whole frame: ISO 14443-4 PCB (+ CID / NAD when flagged), INF and the
 * trailing CRC (CRC_A for modulation A, CRC_B for B). Times use comma thousands separators.
 *
 * extract() rebuilds the APDU exchange: the INF of I-blocks becomes command / response APDUs,
 * chained blocks (chaining bit + R(ACK)) are joined, S(WTX) pairs are skipped and counted,
 * retransmissions after R(NAK) are not duplicated, and every CRC is verified. Polling
 * (REQA/WUPA/ATQA/HLTA/REQB/WUPB/Slot-MARKER, anticollision without activation) collapses into
 * one summary entry per burst. The result has the same shape as TraceLog.extract():
 * { entries, channels, skippedText, totalLines } plus sessions (split at Reset) and stats.
 *
 * Entries: { line, label, dir: 'C'|'R', hex, as?, note?, frames, tStartUs, tEndUs,
 *            responseTimeUs?, error }. `as` names the decoder ('iso14443:ats', ...); `as: null`
 * means "do not decode, show the note" (polling summaries, noise). APDU entries have no `as`.
 *
 * Browser: window.Trace14443. Node: require('./trace-14443.js'). Never throws; linear time.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.Trace14443 = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const MAX_LINES = 500000;
  const APDU = 'I-block APDU';

  const KINDS = {
    apdu: 'Card APDUs',
    ats: 'ATS / RATS',
    reader: 'Activation, polling and protocol frames',
    param: 'Parameters',
    other: 'Noise and other frames',
  };

  const CHANNEL_KIND = {
    'I-block APDU': 'apdu',
    ATS: 'ats',
    RATS: 'ats',
    Activation: 'reader',
    Polling: 'reader',
    Protocol: 'reader',
    Noise: 'other',
    'Other frames': 'other',
  };

  // ---------------------------------------------------------------- CRC

  function toBytes(b) {
    if (b instanceof Uint8Array) return b;
    if (typeof b === 'string') return hexToBytes(b.replace(/[^0-9A-Fa-f]/g, ''));
    return Uint8Array.from(b || []);
  }

  function crc16(bytes, init) {
    let c = init;
    for (let i = 0; i < bytes.length; i++) {
      c ^= bytes[i];
      for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0x8408 : c >>> 1;
    }
    return c & 0xffff;
  }

  // CRC_A (ISO/IEC 14443-3 Annex A): init 6363, no final XOR. Two bytes, LSB first.
  function crcA(bytes) {
    const c = crc16(toBytes(bytes), 0x6363);
    return [c & 0xff, c >> 8];
  }

  // CRC_B (Annex B): init FFFF, final ones' complement. Two bytes, LSB first.
  function crcB(bytes) {
    const c = ~crc16(toBytes(bytes), 0xffff) & 0xffff;
    return [c & 0xff, c >> 8];
  }

  function crcOk(bytes, typeB) {
    if (bytes.length < 3) return false;
    const c = (typeB ? crcB : crcA)(bytes.subarray(0, bytes.length - 2));
    return c[0] === bytes[bytes.length - 2] && c[1] === bytes[bytes.length - 1];
  }

  // ---------------------------------------------------------------- hex / numbers

  const HEXD = '0123456789ABCDEF';

  function hexToBytes(h) {
    const n = h.length >> 1;
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
    return out;
  }

  function bytesToHex(b, from, to) {
    let s = '';
    for (let i = from || 0, e = to == null ? b.length : to; i < e; i++) s += HEXD[b[i] >> 4] + HEXD[b[i] & 15];
    return s;
  }

  // "295,770.6" (comma thousands), also "295.770,6" and "295770.6". null when absent.
  function parseTime(s) {
    s = String(s == null ? '' : s).replace(/[\s\u00a0\u202f']/g, '');
    if (!s) return null;
    const lc = s.lastIndexOf(',');
    const ld = s.lastIndexOf('.');
    if (lc >= 0 && ld >= 0) {
      s = lc > ld ? s.replace(/\./g, '').replace(',', '.') : s.replace(/,/g, '');
    } else if (lc >= 0) {
      s = /^-?\d{1,3}(,\d{3})+$/.test(s) ? s.replace(/,/g, '') : s.replace(/,/g, '.');
    } else if (s.indexOf('.') !== ld) {
      s = s.replace(/\./g, ''); // several dots: thousands separators
    }
    const v = Number(s);
    return isFinite(v) ? v : null;
  }

  function round1(v) { return Math.round(v * 10) / 10; }

  // ---------------------------------------------------------------- rows

  const HEADER = /^number\s*;\s*direction/i;
  const ROW = /^\s*"?\d+"?\s*;\s*"?(?:P|L|none)"?\s*;[^;]*;\s*"?[0-9A-Fa-f \t:]*"?\s*;\s*"?(?:A|B|F|V|none)?"?\s*;/i;

  function unq(s) {
    s = String(s == null ? '' : s).trim();
    if (s.length >= 2 && s[0] === '"' && s[s.length - 1] === '"') s = s.slice(1, -1).trim();
    return s;
  }

  // Returns { rows, skippedText, header, comments, totalLines, truncated }.
  function parseRows(text) {
    const lines = String(text == null ? '' : text).split(/\r\n|\n|\r/);
    if (lines.length && lines[0].charCodeAt(0) === 0xfeff) lines[0] = lines[0].slice(1);
    const rows = [];
    let skippedText = 0;
    let header = false;
    let comments = 0;
    const n = Math.min(lines.length, MAX_LINES);
    for (let i = 0; i < n; i++) {
      const raw = lines[i];
      const t = raw.trim();
      if (!t) continue;
      if (t[0] === '#') { comments++; continue; }
      if (HEADER.test(t)) { header = true; continue; }
      const f = raw.split(';');
      if (f.length < 5) { skippedText++; continue; }
      const num = unq(f[0]);
      let dir = unq(f[1]);
      if (!/^\d+$/.test(num) || !/^(?:P|L|none)$/i.test(dir)) { skippedText++; continue; }
      dir = dir.toLowerCase() === 'none' ? 'none' : dir.toUpperCase();
      const hexRaw = unq(f[3]).replace(/[\s:]/g, '');
      let error = null;
      let hex = hexRaw.toUpperCase();
      if (!/^[0-9A-F]*$/.test(hex)) { error = 'Frame bytes are not hex'; hex = ''; }
      else if (hex.length % 2) error = 'Odd number of hex digits';
      rows.push({
        line: i + 1,
        number: Number(num),
        dir: dir,
        name: unq(f[2]),
        hex: hex,
        mod: unq(f[4]).toUpperCase(),
        tStartUs: parseTime(unq(f[5])),
        tEndUs: parseTime(unq(f[6])),
        error: error,
      });
    }
    return { rows: rows, skippedText: skippedText, header: header, comments: comments, totalLines: n, truncated: lines.length > MAX_LINES };
  }

  // Header row, or at least 3 rows with the frame layout in the first lines.
  function isFrameTrace(text) {
    const s = String(text == null ? '' : text);
    const head = s.slice(0, 200000).split(/\r\n|\n|\r/, 200);
    let hits = 0;
    for (let i = 0; i < head.length; i++) {
      let l = head[i];
      if (i === 0 && l.charCodeAt(0) === 0xfeff) l = l.slice(1);
      if (HEADER.test(l.trim())) return true;
      if (ROW.test(l) && ++hits >= 3) return true;
    }
    return false;
  }

  // ---------------------------------------------------------------- frame classification

  const POLL_NAME = /^(?:REQ[AB]|WUP[AB]|ATQ[AB]|HLT[AB]|Slot[- ]?MARKER|Answer to HLTB)$/i;
  const AC_NAME = /^ANTICOLLISION/i;
  const BLOCK_NAME = /^(?:I-block|R-block|S-block|S\()/i;

  function pcbType(p) {
    if ((p & 0xe2) === 0x02) return 'I';
    if ((p & 0xe6) === 0xa2) return 'R';
    if ((p & 0xc7) === 0xc2) return 'S';
    return null;
  }

  function addFrames(target, list) { for (let i = 0; i < list.length; i++) target.push(list[i]); }

  // ---------------------------------------------------------------- extract

  function emptyResult(err) {
    return { entries: [], channels: Object.create(null), skippedText: 0, totalLines: 0, sessions: [], stats: {}, error: err || null };
  }

  function extract(text) {
    try { return extractInner(text); } catch (e) { return emptyResult('Could not read the frame capture: ' + (e && e.message)); }
  }

  function extractInner(text) {
    const parsed = parseRows(text);
    const rows = parsed.rows;
    const entries = [];
    const channels = Object.create(null);
    const sessions = [];
    const stats = { frames: rows.length, wtx: 0, chained: 0, naks: 0, retransmissions: 0, crcErrors: 0, noise: 0, resets: 0, events: 0, pollingFrames: 0 };

    let session = null;
    let lastRowLine = 0;
    let poll = null; // open polling burst
    let acBuf = []; // anticollision rows not yet known to lead to activation
    let cmdChain = null; // reader command chain in progress
    let lastCmd = null; // { entry, hex, end, blockNo, crcBad } of the command awaiting a response
    let rsp = null; // card response chain in progress
    let lastRsp = null; // { entry, hex } last finished response
    let pending = []; // WTX / R-block frames waiting for the response
    let pendingWtx = 0;
    let nakSince = false; // reader sent R(NAK) since the last card I-block

    function channel(label) {
      let ch = channels[label];
      if (!ch) ch = channels[label] = { label: label, kind: CHANNEL_KIND[label] || 'other', count: 0, out: 0, in: 0, firstLine: 0 };
      return ch;
    }

    function emit(e) {
      if (e.label !== 'Polling' && e.label !== 'Noise') closePoll();
      const ch = channel(e.label);
      ch.count++;
      if (e.dir === 'C') ch.out++; else ch.in++;
      if (!ch.firstLine) ch.firstLine = e.line;
      if (e.label === APDU && session) session.apduCount++;
      entries.push(e);
      return e;
    }

    function make(row, label, extra) {
      const e = {
        line: row.line, label: label, dir: row.dir === 'L' ? 'R' : 'C', hex: row.hex,
        frames: [row.number], tStartUs: row.tStartUs, tEndUs: row.tEndUs, error: row.error || null,
      };
      if (extra) for (const k in extra) if (extra[k] !== undefined) e[k] = extra[k];
      return e;
    }

    function pollAdd(row) {
      if (!poll) {
        poll = { counts: Object.create(null), order: [], resets: 0, n: 0, crc: 0 };
        poll.entry = emit({ line: row.line, label: 'Polling', dir: 'C', hex: '', as: null, note: '', frames: [], tStartUs: row.tStartUs, tEndUs: row.tEndUs, error: null });
      }
      const nm = row.name || 'frame';
      if (!poll.counts[nm]) { poll.counts[nm] = 0; poll.order.push(nm); }
      poll.counts[nm]++;
      poll.n++;
      stats.pollingFrames++;
      poll.entry.frames.push(row.number);
      if (row.tEndUs != null) poll.entry.tEndUs = row.tEndUs;
      if (row.line < poll.entry.line) poll.entry.line = row.line;
    }

    function closePoll() {
      if (!poll) return;
      const p = poll;
      poll = null;
      const parts = p.order.map(function (k) { return k + ' ' + p.counts[k]; });
      let note = p.order.join('/') + ' \u00d7' + p.n + ' (' + parts.join(', ');
      if (p.resets) note += '; ' + p.resets + ' field reset' + (p.resets > 1 ? 's' : '');
      if (p.crc) note += '; ' + p.crc + ' CRC error' + (p.crc > 1 ? 's' : '');
      p.entry.note = note + ')';
      const ch = channels.Polling;
      if (ch) ch.frames = (ch.frames || 0) + p.n;
    }

    function foldAc() {
      for (let i = 0; i < acBuf.length; i++) pollAdd(acBuf[i]);
      acBuf = [];
    }

    function flushAc() {
      for (let i = 0; i < acBuf.length; i++) {
        const r = acBuf[i];
        if (r.dir === 'P') emit(make(r, 'Activation', { as: 'iso14443:iso14443-3a' }));
        else {
          const b = hexToBytes(r.hex);
          let note = 'UID CLn + BCC';
          if (b.length === 5) note += (b[0] ^ b[1] ^ b[2] ^ b[3]) === b[4] ? ' (BCC ok)' : ' (BCC error)';
          if (b[0] === 0x88) note += '; 88 = cascade tag';
          emit(make(r, 'Activation', { as: null, note: note }));
        }
      }
      acBuf = [];
    }

    function noise(row, why) {
      stats.noise++;
      emit(make(row, 'Noise', { as: null, note: why }));
    }

    function flushCmdChain(err) {
      if (!cmdChain) return;
      const c = cmdChain;
      cmdChain = null;
      const notes = ['chained: ' + c.parts.length + ' blocks joined'];
      if (c.crcBad) notes.push('CRC error');
      emit({ line: c.first.line, label: APDU, dir: 'C', hex: c.parts.join(''), note: notes.join('; '), frames: c.frames,
        tStartUs: c.first.tStartUs, tEndUs: c.last.tEndUs, error: err });
    }

    function flushRsp(err) {
      if (!rsp) return;
      const r = rsp;
      rsp = null;
      const notes = [];
      if (r.parts.length > 1) { notes.push('chained: ' + r.parts.length + ' blocks joined'); stats.chained++; }
      if (r.wtx) notes.push('WTX \u00d7' + r.wtx);
      if (r.retrans) notes.push('retransmitted after R(NAK)');
      if (r.crcBad) notes.push('CRC error');
      if (!lastCmd) notes.push('no preceding command');
      const e = { line: r.first.line, label: APDU, dir: 'R', hex: r.parts.join(''), note: notes.join('; ') || undefined,
        frames: r.frames, tStartUs: r.first.tStartUs, tEndUs: r.last.tEndUs, error: err || null };
      if (lastCmd && lastCmd.end != null && r.first.tStartUs != null) e.responseTimeUs = round1(r.first.tStartUs - lastCmd.end);
      if (e.note === undefined) delete e.note;
      emit(e);
      lastRsp = { entry: e, hex: r.lastHex };
      lastCmd = null;
    }

    function resetApduState(why) {
      flushRsp(why ? 'Chained response incomplete (' + why + ')' : 'Chained response incomplete');
      flushCmdChain(why ? 'Chained command incomplete (' + why + ')' : 'Chained command incomplete');
      lastCmd = null;
      lastRsp = null;
      pending = [];
      pendingWtx = 0;
      nakSince = false;
    }

    // Frames that belong to the exchange but carry no APDU data (WTX, R-blocks).
    function attach(row) {
      if (rsp) rsp.frames.push(row.number);
      else if (cmdChain) cmdChain.frames.push(row.number);
      else if (lastCmd) pending.push(row.number);
      else return false;
      return true;
    }

    function readerI(row, b, inf, ok, p) {
      const blockNo = p & 1;
      if (p & 0x10) {
        if (rsp) flushRsp('Chained response incomplete (new command)');
        if (!cmdChain) cmdChain = { parts: [], frames: [], first: row, last: row, crcBad: false, lastHex: null };
        if (cmdChain.lastHex === row.hex) { cmdChain.frames.push(row.number); cmdChain.last = row; stats.retransmissions++; return; }
        cmdChain.parts.push(inf);
        cmdChain.frames.push(row.number);
        cmdChain.last = row;
        cmdChain.lastHex = row.hex;
        if (!ok) cmdChain.crcBad = true;
        return;
      }
      // Retransmission of the last command (no response seen yet): merge, don't duplicate.
      if (!cmdChain && !rsp && lastCmd && (lastCmd.hex === row.hex || (lastCmd.crcBad && lastCmd.blockNo === blockNo))) {
        const e = lastCmd.entry;
        addFrames(e.frames, pending);
        pending = [];
        e.frames.push(row.number);
        e.tEndUs = row.tEndUs;
        if (lastCmd.hex !== row.hex) { e.hex = inf; e.note = 'retransmitted (first copy had a CRC error)'; if (!ok) e.note += '; CRC error'; }
        else e.note = e.note && e.note.indexOf('retransmitted') >= 0 ? e.note : (e.note ? e.note + '; ' : '') + 'retransmitted';
        lastCmd.hex = row.hex;
        lastCmd.end = row.tEndUs;
        lastCmd.crcBad = !ok;
        stats.retransmissions++;
        return;
      }
      if (rsp) flushRsp('Chained response incomplete (new command)');
      pending = [];
      pendingWtx = 0;
      let e;
      if (cmdChain) {
        const c = cmdChain;
        cmdChain = null;
        c.parts.push(inf);
        c.frames.push(row.number);
        if (!ok) c.crcBad = true;
        stats.chained++;
        const notes = ['chained: ' + c.parts.length + ' blocks joined'];
        if (c.crcBad) notes.push('CRC error');
        e = emit({ line: c.first.line, label: APDU, dir: 'C', hex: c.parts.join(''), note: notes.join('; '), frames: c.frames,
          tStartUs: c.first.tStartUs, tEndUs: row.tEndUs, error: row.error || null });
      } else {
        e = emit(make(row, APDU, { hex: inf, note: ok ? undefined : 'CRC error' }));
      }
      lastCmd = { entry: e, hex: row.hex, end: row.tEndUs, blockNo: blockNo, crcBad: !ok };
      lastRsp = null;
    }

    function cardI(row, b, inf, ok, p) {
      const blockNo = p & 1;
      // The card repeats its last block after an R(NAK): replace, don't append.
      if (nakSince && rsp && rsp.lastHex != null && (rsp.lastHex === row.hex || (rsp.lastBad && rsp.lastBlockNo === blockNo))) {
        rsp.parts[rsp.parts.length - 1] = inf;
        rsp.frames.push(row.number);
        rsp.last = row;
        rsp.lastHex = row.hex;
        rsp.lastBad = !ok;
        rsp.crcBad = !ok || rsp.crcBadEarlier;
        rsp.retrans++;
        stats.retransmissions++;
        nakSince = false;
        if (!(p & 0x10)) flushRsp(null);
        return;
      }
      if (nakSince && !rsp && !lastCmd && lastRsp && lastRsp.hex === row.hex) {
        lastRsp.entry.frames.push(row.number);
        if (!/retransmitted/.test(lastRsp.entry.note || '')) lastRsp.entry.note = (lastRsp.entry.note ? lastRsp.entry.note + '; ' : '') + 'retransmitted after R(NAK)';
        stats.retransmissions++;
        nakSince = false;
        return;
      }
      nakSince = false;
      if (cmdChain) flushCmdChain('Chained command interrupted by a card I-block');
      if (!rsp) {
        rsp = { parts: [], frames: pending, first: row, last: row, crcBad: false, crcBadEarlier: false, wtx: pendingWtx, retrans: 0, lastHex: null, lastBad: false, lastBlockNo: -1 };
        pending = [];
        pendingWtx = 0;
      }
      if (rsp.lastBad) rsp.crcBadEarlier = true;
      rsp.parts.push(inf);
      rsp.frames.push(row.number);
      rsp.last = row;
      rsp.lastHex = row.hex;
      rsp.lastBad = !ok;
      rsp.lastBlockNo = blockNo;
      if (!ok) rsp.crcBad = true;
      if (!(p & 0x10)) flushRsp(row.error || null);
    }

    function block(row, b) {
      if (b.length < 3) { noise(row, (row.name || 'frame') + ' too short for an ISO 14443-4 block (no CRC)'); return; }
      const typeB = row.mod === 'B';
      const ok = crcOk(b, typeB);
      if (!ok) stats.crcErrors++;
      const p = b[0];
      const t = pcbType(p);
      if (!t) { emit(make(row, 'Other frames', { as: null, note: (row.name || 'frame') + ': unknown PCB ' + bytesToHex(b, 0, 1) + (ok ? '' : '; CRC error') })); return; }
      let pos = 1;
      if (p & 0x08) pos++;
      if (t === 'I' && (p & 0x04)) pos++;
      const inf = bytesToHex(b, Math.min(pos, b.length - 2), b.length - 2);
      if (t === 'I') { if (row.dir === 'P') readerI(row, b, inf, ok, p); else cardI(row, b, inf, ok, p); return; }
      if (t === 'R') {
        if (row.dir === 'P' && (p & 0x10)) { stats.naks++; nakSince = true; }
        if (attach(row)) return;
        emit(make(row, 'Protocol', { as: 'iso14443:block', note: ok ? undefined : 'CRC error' }));
        return;
      }
      // S-block
      if ((p & 0x30) === 0x30) {
        if (row.dir === 'L') { stats.wtx++; if (rsp) rsp.wtx++; else pendingWtx++; }
        if (attach(row)) return;
      }
      if (row.dir === 'P' && (p & 0x30) === 0x00) resetApduState('DESELECT');
      emit(make(row, 'Protocol', { as: 'iso14443:block', note: ok ? undefined : 'CRC error' }));
    }

    function endSession(line) {
      if (!session) return;
      session.endLine = line;
      sessions.push(session);
      session = null;
    }

    for (let i = 0; i < rows.length; i++) {
      const row = rows[i];
      if (row.dir === 'none') {
        if (/reset/i.test(row.name)) {
          stats.resets++;
          if (acBuf.length) foldAc();
          resetApduState('field reset');
          if (poll) poll.resets++;
          endSession(row.line);
        } else stats.events++;
        continue;
      }
      if (!session) session = { index: sessions.length + 1, startLine: row.line, endLine: row.line, apduCount: 0, activated: false };
      lastRowLine = row.line;
      const name = row.name;
      if (row.error) { noise(row, (name || 'frame') + ': ' + row.error); continue; }
      if (!name) { noise(row, row.hex ? 'unnamed frame' : 'empty frame'); continue; }
      if (!row.hex) { noise(row, name + ': empty frame'); continue; }
      const b = hexToBytes(row.hex);
      const typeB = row.mod === 'B';
      if (POLL_NAME.test(name)) {
        if (acBuf.length) foldAc();
        // Short frames (REQA/WUPA) and ATQA carry no CRC; the rest do.
        pollAdd(row);
        if ((b.length >= 3 || typeB || /^HLT/i.test(name)) && !crcOk(b, typeB)) { stats.crcErrors++; poll.crc++; }
        continue;
      }
      if (AC_NAME.test(name)) { acBuf.push(row); continue; }
      if (/^SELECT$/i.test(name) || /^SAK$/i.test(name)) {
        flushAc();
        const ok = crcOk(b, false);
        if (!ok) stats.crcErrors++;
        const isSak = /^SAK$/i.test(name);
        if (isSak) session.activated = true;
        emit(make(row, 'Activation', { as: isSak ? 'iso14443:sak' : 'iso14443:iso14443-3a', note: ok ? undefined : 'CRC error' }));
        continue;
      }
      if (/^ATTRIB/i.test(name) || /answer to ATTRIB/i.test(name)) {
        flushAc();
        const ok = crcOk(b, true);
        if (!ok) stats.crcErrors++;
        if (row.dir === 'L') session.activated = true;
        emit(make(row, 'Activation', { as: 'iso14443:iso14443-3b', note: ok ? undefined : 'CRC error' }));
        continue;
      }
      if (/^RATS$/i.test(name) || /^ATS$/i.test(name)) {
        flushAc();
        const isRats = /^RATS$/i.test(name);
        if (isRats) resetApduState('RATS');
        const ok = crcOk(b, typeB);
        if (!ok) stats.crcErrors++;
        if (!isRats) session.activated = true;
        emit(make(row, isRats ? 'RATS' : 'ATS', { as: isRats ? 'iso14443:rats' : 'iso14443:ats', note: ok ? undefined : 'CRC error' }));
        continue;
      }
      if (/^PPS/i.test(name)) {
        const ok = crcOk(b, typeB);
        if (!ok) stats.crcErrors++;
        emit(make(row, 'Protocol', { as: 'iso14443:pps', note: ok ? undefined : 'CRC error' }));
        continue;
      }
      if (BLOCK_NAME.test(name)) { block(row, b); continue; }
      emit(make(row, 'Other frames', { as: null, note: name }));
    }

    if (acBuf.length) foldAc();
    flushRsp('Chained response incomplete (end of capture)');
    flushCmdChain('Chained command incomplete (end of capture)');
    closePoll();
    endSession(lastRowLine);

    return { entries: entries, channels: channels, skippedText: parsed.skippedText, totalLines: parsed.totalLines,
      truncated: parsed.truncated, sessions: sessions, stats: stats, error: null };
  }

  // Card APDUs by default; if there are none, every channel except noise.
  function defaultIncluded(channels) {
    const keys = Object.keys(channels || {});
    const apdu = keys.filter(function (k) { return channels[k].kind === 'apdu'; });
    if (apdu.length) return apdu;
    return keys.filter(function (k) { return channels[k].kind !== 'other'; });
  }

  return {
    isFrameTrace: isFrameTrace,
    extract: extract,
    parseRows: parseRows,
    parseTime: parseTime,
    crcA: crcA,
    crcB: crcB,
    defaultIncluded: defaultIncluded,
    KINDS: KINDS,
  };
});
