'use strict';
// Drag/drop/paste routing (public/drop.js route()): which tab a file opens in.
const test = require('node:test');
const assert = require('node:assert');
const path = require('path');

const Drop = require(path.join(__dirname, '..', 'public', 'drop.js'));
const Codec = require(path.join(__dirname, '..', 'public', 'lib', 'codec.js'));
const SC = require(path.join(__dirname, '..', 'public', 'lib', 'kaitai', 'structure-core.js'));

const enc = (s) => new TextEncoder().encode(s);
const hex = (h) => new Uint8Array(Buffer.from(h.replace(/\s+/g, ''), 'hex'));
const base = (extra) => Object.assign({ Codec, structureDetect: SC.detect }, extra || {});
const route = (u8, extra) => Drop.route(u8, base(extra));

const PNG = hex('89504E470D0A1A0A 0000000D49484452 00000001000000010806000000 1F15C489');
const ELF = (() => { const b = new Uint8Array(64); b.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]); return b; })();
const PEM = '-----BEGIN CERTIFICATE-----\nMAMCAQE=\n-----END CERTIFICATE-----\n';
const DER = hex('300D020101300806032A0304020105'); // SEQUENCE { INTEGER, SEQUENCE { OID, INTEGER } }
const asn1 = { looksLikeDer: (b) => b[0] === 0x30 };
const iso8583 = { looksLike: (b) => b.length > 4 && b[0] === 0x30 && b[1] === 0x32 && b[2] === 0x30 && b[3] === 0x30, mode: 'iso8583:iso8583' };

test('empty file opens in the hex editor', () => {
  assert.strictEqual(route(new Uint8Array(0)).tab, 'hexeditor');
});

test('JSON object / array text opens in the JSON tab', () => {
  const r = route(enc('{"a": [1, 2, {"b": null}]}\n'));
  assert.strictEqual(r.tab, 'json');
  assert.match(r.reason, /JSON/);
  assert.strictEqual(route(enc('\uFEFF[1,2,3]')).tab, 'json', 'BOM is ignored');
  assert.notStrictEqual(route(enc('{"a": ')).tab, 'json', 'invalid JSON is not routed to JSON');
  assert.notStrictEqual(route(enc('12345678')).tab, 'json', 'bare numbers are not JSON documents');
});

test('APDU trace text opens in the APDU tab in trace mode', () => {
  const r = route(enc('> 00A4040007A0000000031010\n< 6F108407A0000000031010A5055002414E9000\n'));
  assert.strictEqual(r.tab, 'apdu');
  assert.strictEqual(r.apduMode, 'trace');
  assert.match(r.apduText, /^> 00A4/);
});

test('the looksLikeTrace given by the page is used when present', () => {
  const r = route(enc('line one\nline two\n'), { looksLikeTrace: () => true });
  assert.strictEqual(r.tab, 'apdu');
});

test('PEM text and DER bytes open in the ASN.1 tab when it is available', () => {
  assert.strictEqual(route(enc(PEM), { asn1 }).tab, 'asn1');
  assert.strictEqual(route(DER, { asn1 }).tab, 'asn1');
  const throwing = { looksLikeDer: () => { throw new Error('boom'); } };
  assert.notStrictEqual(route(DER, { asn1: throwing }).tab, 'asn1', 'a failing detector is ignored');
});

test('without the ASN.1 tab, PEM goes to TLV (Base64 body) and DER to TLV or Structure', () => {
  const r = route(enc(PEM));
  assert.strictEqual(r.tab, 'tlv');
  assert.strictEqual(r.tlvFormat, 'base64');
  assert.strictEqual(r.tlvText, 'MAMCAQE=');
  assert.strictEqual(route(DER).tab, 'tlv', 'short DER parses as BER-TLV');
  const big = new Uint8Array(4 + 256);
  big.set([0x30, 0x82, 0x01, 0x00, 0x04, 0x82, 0x00, 0xfc]);
  assert.strictEqual(route(big).tab, 'structure', 'Kaitai asn1_der recognises a long-form SEQUENCE');
});

test('ISO 8583 bytes open in the APDU tab with the 8583 decoder', () => {
  const msg = enc('0200' + 'F23A000000000000' + '164111111111111111');
  const r = route(msg, { iso8583 });
  assert.strictEqual(r.tab, 'apdu');
  assert.strictEqual(r.apduMode, 'iso8583:iso8583');
  assert.strictEqual(r.apduText, Codec.bytesToHex(msg));
  // hex text whose bytes are an 8583 message
  const r2 = route(enc(Codec.bytesToHex(msg)), { iso8583 });
  assert.strictEqual(r2.tab, 'apdu');
  assert.match(r2.reason, /hex text/);
  // not routed when the module is missing
  assert.notStrictEqual(route(msg).tab, 'apdu');
});

test('binary formats with a known magic number open in the Structure tab', () => {
  const r = route(PNG);
  assert.strictEqual(r.tab, 'structure');
  assert.match(r.reason, /PNG/);
  assert.strictEqual(route(ELF).tab, 'structure');
  const zip = hex('504B0304 1400 0000 0800 0000 0000 00000000 00000000 00000000 0000 0000');
  assert.strictEqual(route(zip).tab, 'structure');
});

test('text that merely starts with a short magic ("BM", "MZ") stays text', () => {
  assert.strictEqual(route(enc('BM is a short magic but this is a sentence.')).tab, 'convert');
  assert.strictEqual(route(enc('MZ hello world')).tab, 'convert');
});

test('hex or Base64 text that decodes to BER-TLV opens in the TLV tab', () => {
  const tlvHex = '6F1A840E315041592E5359532E4444463031A5088801025F2D02656E';
  const r = route(enc(tlvHex + '\n'));
  assert.strictEqual(r.tab, 'tlv');
  assert.strictEqual(r.tlvFormat, 'hex');
  assert.strictEqual(r.tlvText, tlvHex);
  const b64 = Buffer.from(tlvHex, 'hex').toString('base64');
  const r2 = route(enc(b64));
  assert.strictEqual(r2.tab, 'tlv');
  assert.strictEqual(r2.tlvFormat, 'base64');
});

test('binary BER-TLV (constructed, fully parsed) opens in the TLV tab', () => {
  const r = route(hex('6F1A840E315041592E5359532E4444463031A5088801025F2D02656E'));
  assert.strictEqual(r.tab, 'tlv');
  assert.strictEqual(r.tlvFormat, 'hex');
});

test('hex text that is not TLV, and plain text, open in Convert', () => {
  assert.strictEqual(route(enc('00A4040007A0000000031010')).tab, 'convert');
  const r = route(enc('Hello, world.\nThis is a plain text file.\n'));
  assert.strictEqual(r.tab, 'convert');
  assert.strictEqual(typeof r.text, 'string');
});

test('random binary opens in the hex editor', () => {
  // deterministic "random" bytes that match no rule
  const b = new Uint8Array(4096);
  let x = 0x12345678;
  for (let i = 0; i < b.length; i++) { x = (x * 1103515245 + 12345) >>> 0; b[i] = x >>> 24; }
  b[0] = 0x00; b[1] = 0xff; b[2] = 0x13; b[3] = 0x37;
  const r = route(b);
  assert.strictEqual(r.tab, 'hexeditor');
  assert.strictEqual(r.text, null);
});

test('non-UTF-8 or NUL-containing data is not treated as text', () => {
  assert.strictEqual(Drop.asText(hex('48656C6C6F00')), null);
  assert.strictEqual(Drop.asText(hex('C328')), null);
  assert.strictEqual(Drop.asText(enc('caf\u00e9\ttab\r\n')), 'caf\u00e9\ttab\r\n');
});

test('rules run in order: JSON beats trace, trace beats TLV', () => {
  // A JSON array whose strings look like trace lines is still JSON.
  assert.strictEqual(route(enc('[\n"> 00A40400",\n"< 9000"\n]')).tab, 'json');
});

test('XML opens in the JSON / XML tab; traces starting with "<" do not', () => {
  const XmlText = require(path.join(__dirname, '..', 'public', 'lib', 'xml.js'));
  const x = { xml: XmlText };
  const r = route(enc('<?xml version="1.0"?>\n<root><a b="1"/></root>\n'), x);
  assert.strictEqual(r.tab, 'json');
  assert.match(r.reason, /well-formed XML/);
  assert.strictEqual(route(enc('<root/>'), x).tab, 'json');
  // a trace's response lines start with "<" too
  assert.strictEqual(route(enc('> 00A4040000\n< 9000\n'), x).tab, 'apdu');
  // not well-formed: only a *.xml name routes it (so the error is shown there)
  assert.notStrictEqual(route(enc('<a><b></a>'), x).tab, 'json');
  const bad = route(enc('<a><b></a>'), Object.assign({ name: 'broken.xml' }, x));
  assert.strictEqual(bad.tab, 'json');
  assert.match(bad.reason, /XML file \(not well-formed: /);
  assert.notStrictEqual(route(enc('<!DOCTYPE html><html><body><p>x</body></html>'), x).tab, 'json', 'HTML is not XML');
  // without the XML parser: an XML declaration or the file name decides
  assert.strictEqual(route(enc('<?xml version="1.0"?><a/>')).tab, 'json');
  assert.strictEqual(route(enc('<a/>'), { name: 'data.xml' }).tab, 'json');
});

test('works without optional dependencies (no Codec, no Structure)', () => {
  assert.strictEqual(Drop.route(enc('{"a":1}'), {}).tab, 'json');
  assert.strictEqual(Drop.route(PNG, {}).tab, 'hexeditor');
  assert.strictEqual(Drop.route(enc('just text'), {}).tab, 'convert');
});

test('archives open in the Archive tab when it is available; Structure otherwise', async () => {
  const Archive = require(path.join(__dirname, '..', 'public', 'lib', 'archive.js'));
  const zip = await Archive.create('zip', [{ name: 'a.txt', data: 'hello' }]);
  const tar = await Archive.create('tar', [{ name: 'a.txt', data: 'hello' }]);
  const tgz = await Archive.create('tar.gz', [{ name: 'a.txt', data: 'hello' }]);
  const gz = await Archive.create('gzip', [{ name: 'a.txt', data: 'hello' }]);
  const sz = hex('377ABCAF271C0004 00000000 0000000000000000 0000000000000000 00000000');
  for (const [b, what] of [[zip, /ZIP archive/], [tar, /TAR archive/], [tgz, /gzip archive/], [gz, /gzip archive/], [sz, /7z archive/]]) {
    const r = route(b, { archive: Archive });
    assert.strictEqual(r.tab, 'archive');
    assert.match(r.reason, what);
  }
  assert.strictEqual(route(zip).tab, 'structure', 'without the Archive tab, Kaitai still recognises ZIP');
  assert.strictEqual(route(gz).tab, 'structure');
  assert.strictEqual(route(enc('Plain text that mentions ustar and PK headers.\n'), { archive: Archive }).tab, 'convert', 'text is not an archive');
  assert.strictEqual(route(PNG, { archive: Archive }).tab, 'structure');
});
