'use strict';
// Outline models (public/lib/outline-model.js): trace phases, Field lists, JSON / XML trees, archive folders.
// All card data below is made up.
const test = require('node:test');
const assert = require('node:assert');
const OM = require('../public/lib/outline-model.js');
const Codec = require('../public/lib/codec.js');
const X = require('../public/lib/xml.js');
const Decoder = require('../public/lib/dec-core.js');

const MODS = ['dec-emv', 'dec-c8', 'dec-c2', 'dec-c3', 'dec-c4', 'dec-c5', 'dec-c6', 'dec-c7', 'dec-gp', 'dec-14443', 'dec-8583']
  .map((m) => require('../public/lib/' + m + '.js'));
const d = Decoder.create(MODS);

const AFL = '08010101' + '10010201';
const REC = '70059F08020002 9000';
const TRACE = [
  '> 00A404000E325041592E5359532E444446303100',
  '< 6F23840E325041592E5359532E4444463031A511BF0C0E610C4F07A00000000310108701019000',
  '> 00A4040007A000000003101000', '< 6F108407A0000000031010A5055003414243 9000',
  '> 80A8000002830000', '< 770E820218009408' + AFL + ' 9000',
  '> 00B2010C00', '< ' + REC, // #4 SFI 1 record 1
  '> 00B2011400', '< ' + REC, // #5 SFI 2 record 1
  '> 00B2021400', '< 6A83', //   #6 SFI 2 record 2: not found
  '> 80CA9F1700', '< 9F170103 9000',
  '> 0020008008241234FFFFFFFFFF', '< 9000',
  '> 80AE8000 1D 0000000010000000000000000826000000000008261901010000000000 00', '< 77129F2701809F360200019F2608AABBCCDDEEFF00119000',
  '> 80AE4000 02 0000 00', '< 6985',
].join('\n');

const labels = (nodes) => nodes.map((n) => n.label);
function find(nodes, pred) {
  for (const n of nodes || []) {
    if (pred(n)) return n;
    const r = find(n.children, pred);
    if (r) return r;
  }
  return null;
}

test('trace: phases in order, exchanges with SW, SFI groups, badges and targets', () => {
  const fields = d.decodeTrace(TRACE);
  const o = OM.fromTrace(fields);
  assert.deepStrictEqual(labels(o), [
    'PPSE: select the payment environment',
    'Application selection (SELECT AID)',
    'Get processing options (AIP / AFL)',
    'Read records',
    'Get data',
    'Cardholder verification (VERIFY)',
    'Generate application cryptogram',
  ]);
  assert.ok(o.every((g) => g.group && g.open));
  assert.deepStrictEqual(labels(o[0].children), ['#1 SELECT PPSE (2PAY.SYS.DDF01)']);
  assert.strictEqual(o[0].children[0].detail, '→ 9000');
  assert.strictEqual(o[0].children[0].target.id, 'exchange-1');
  assert.deepStrictEqual(labels(o[1].children), ['#2 SELECT AID A0000000031010']);
  // READ RECORDs grouped by SFI
  const read = o[3];
  assert.strictEqual(read.detail, '3 exchanges');
  assert.deepStrictEqual(labels(read.children), ['SFI 1', 'SFI 2']);
  assert.deepStrictEqual(labels(read.children[1].children), ['#5 READ RECORD SFI 2 rec 1', '#6 READ RECORD SFI 2 rec 2']);
  const failed = read.children[1].children[1];
  assert.strictEqual(failed.detail, '→ 6A83');
  assert.deepStrictEqual(failed.badge, { text: '6A83', kind: 'error' });
  assert.strictEqual(read.children[1].badge.kind, 'error');
  assert.strictEqual(read.badge.kind, 'error');
  // command / response children target the exchange fields
  assert.deepStrictEqual(labels(failed.children), ['Command', 'Response']);
  assert.strictEqual(failed.children[0].target.id, 'exchange-6');
  assert.strictEqual(failed.children[1].target.id, 'exchange-6-response');
  // key data elements under the response; templates opened
  const rr = read.children[0].children[0].children[1];
  assert.ok(find(rr.children, (n) => n.label.startsWith('9F08 ')), 'record data element');
  // GPO: AIP, AFL and the AFL records with links to their READ RECORD exchanges
  const gpo = o[2].children[0];
  assert.strictEqual(gpo.label, '#3 GET PROCESSING OPTIONS');
  const afl = find(gpo.children, (n) => n.label.startsWith('94 '));
  assert.ok(afl, 'AFL node');
  assert.ok(find(gpo.children, (n) => n.label.startsWith('82 ')), 'AIP node');
  const rec = find(afl.children, (n) => n.label === 'SFI 1 record 1');
  assert.ok(rec, 'AFL record node');
  assert.deepStrictEqual(rec.children[0].target, { id: 'exchange-4' });
  // PPSE entry (Application Template 61) with its AID
  const app = find(o[0].children, (n) => n.label.startsWith('61 '));
  assert.match(app.detail, /A0000000031010/);
  // GET DATA names the tag; VERIFY the PIN kind; GENERATE AC counts and names the cryptogram type
  assert.deepStrictEqual(labels(o[4].children), ['#7 GET DATA 9F17']);
  assert.deepStrictEqual(labels(o[5].children), ['#8 VERIFY (plaintext PIN)']);
  assert.deepStrictEqual(labels(o[6].children), ['#9 GENERATE AC 1 (ARQC)', '#10 GENERATE AC 2 (TC)']);
  assert.deepStrictEqual(o[6].children[1].badge, { text: '6985', kind: 'error' });
  assert.strictEqual(o[6].children[0].badge.kind, 'error', 'truncated cryptogram in GENERATE AC 1 is an error');
});

test('trace: non-APDU entries become setup / notes phases; missing responses are flagged', () => {
  const fields = [
    { name: 'ATR', value: '3B 8F', children: [] },
    { name: 'Command 1: SELECT', id: 'exchange-1', hex: '00A4040007A000000003101000', children: [] },
    { name: 'Response 1: no response', severity: 'warn' },
    { name: 'Offline data authentication', severity: 'error', children: [{ name: 'Signature', severity: 'error' }] },
  ];
  const o = OM.fromTrace(fields);
  assert.deepStrictEqual(labels(o), ['Card activation (ATR / contactless setup)', 'Application selection (SELECT AID)', 'Summary and notes']);
  assert.deepStrictEqual(o[1].children[0].badge, { text: 'no response', kind: 'warn' });
  assert.strictEqual(o[1].children[0].detail, '→ no response');
  assert.strictEqual(o[2].children[0].badge.kind, 'error');
  assert.strictEqual(o[0].children[0].target, fields[0]);
});

test('fields: generic outline and TLV (tag + name) outline', () => {
  const tlv = d.describeTlv(Codec.hexToBytes('6F1A840E315041592E5359532E4444463031A5088801025F2D02656E'));
  const o = OM.fromFields(tlv, { tagged: true });
  assert.deepStrictEqual(labels(o), ['6F File Control Information (FCI) Template']);
  assert.ok(o[0].open, 'a single root starts open');
  assert.deepStrictEqual(labels(o[0].children).map((l) => l.split(' ')[0]), ['84', 'A5']);
  assert.deepStrictEqual(labels(o[0].children[1].children).map((l) => l.split(' ')[0]), ['88', '5F2D']);
  assert.strictEqual(o[0].target, tlv[0]);
  const cmd = d.decodeCommand(Codec.hexToBytes('00A4040007A000000003101000'));
  const g = OM.fromFields([cmd]);
  assert.strictEqual(g.length, 1);
  assert.ok(labels(g[0].children).includes('CLA'));
  assert.deepStrictEqual(OM.fromFields([{ name: 'x', severity: 'warn' }])[0].badge, { text: 'warning', kind: 'warn' });
});

test('JSON: keys, types, counts, values, offsets, duplicates and big numbers', () => {
  const src = '{\n  "a": [1, "two", {"b": null}],\n  "n": 12345678901234567890,\n  "d": 1,\n  "d": true,\n  "": {}\n}';
  const r = OM.fromJson(src, Codec);
  assert.strictEqual(r.truncated, false);
  const root = r.nodes[0];
  assert.strictEqual(root.label, '(root)');
  assert.strictEqual(root.detail, 'object · 5 keys');
  assert.deepStrictEqual(root.target, { start: 0, end: src.length });
  assert.deepStrictEqual(labels(root.children), ['a', 'n', 'd', 'd', '""']);
  const a = root.children[0];
  assert.strictEqual(a.detail, 'array · 3 items');
  assert.deepStrictEqual(labels(a.children), ['[0]', '[1]', '[2]']);
  assert.deepStrictEqual(a.children.map((n) => n.detail), ['1', '"two"', 'object · 1 key']);
  assert.strictEqual(src.slice(a.target.start, a.target.end), '"a": [1, "two", {"b": null}]');
  assert.strictEqual(src.slice(a.children[1].target.start, a.children[1].target.end), '"two"');
  assert.strictEqual(root.children[1].badge.text, 'rounded by JavaScript');
  assert.strictEqual(root.children[1].detail, '12345678901234567890', 'digits kept');
  assert.strictEqual(root.children[2].badge.text, 'duplicate key: ignored');
  assert.strictEqual(root.children[3].badge, undefined, 'the last duplicate is the one JSON.parse keeps');
  assert.strictEqual(root.children[4].detail, 'object · 0 keys');
  assert.throws(() => OM.fromJson('{"a":1,}', Codec), (e) => e.line === 1);
  const scalar = OM.fromJson(' "x" ', Codec);
  assert.deepStrictEqual(scalar.nodes[0].target, { start: 1, end: 4 });
});

test('XML: elements, attributes, text, comments, CDATA with offsets', () => {
  const src = '<?xml version="1.0"?>\n<!DOCTYPE r>\n<r id="7"><!-- note --><k>v</k><e a="1"/><c><![CDATA[x<y]]></c><m>t<b/></m></r>';
  const r = OM.fromXml(X.parse(src));
  assert.deepStrictEqual(labels(r.nodes), ['<?xml?>', '<!DOCTYPE>', '<r>']);
  assert.strictEqual(r.nodes[1].badge.text, 'not processed');
  const root = r.nodes[2];
  assert.ok(root.open);
  assert.strictEqual(root.detail, '4 elements');
  assert.deepStrictEqual(labels(root.children), ['@id', '<!-- -->', '<k>', '<e>', '<c>', '<m>']);
  assert.strictEqual(root.children[0].detail, '7');
  assert.strictEqual(src.slice(root.children[0].target.start, root.children[0].target.end), 'id="7"');
  const k = root.children[2];
  assert.strictEqual(k.detail, 'v');
  assert.strictEqual(k.children, undefined, 'text-only element shows its text as the detail');
  assert.strictEqual(src.slice(k.target.start, k.target.end), '<k>v</k>');
  assert.deepStrictEqual(labels(root.children[3].children), ['@a']);
  assert.strictEqual(root.children[4].detail, 'x<y');
  assert.deepStrictEqual(labels(root.children[5].children), ['#text', '<b>']);
});

test('JSON and XML trees open the same way: the root and its first level; large documents stay compact', () => {
  const openMap = (nodes, depth = 0, out = []) => {
    for (const n of nodes) {
      if (n.children) { out.push(depth + ':' + n.label + ':' + (n.open ? 'open' : 'closed')); openMap(n.children, depth + 1, out); }
    }
    return out;
  };
  const j = OM.fromJson('{"terminal": {"id": "T1", "amounts": [1, 2], "x": {"y": {"z": 1}}}, "list": [1]}', Codec);
  assert.deepStrictEqual(openMap(j.nodes), ['0:(root):open', '1:terminal:open', '2:amounts:closed', '2:x:closed', '3:y:closed', '1:list:open']);
  const x = OM.fromXml(X.parse('<?xml version="1.0"?><cards><card id="1"><pan>4761</pan><exp><m>1</m></exp></card><list><i>1</i></list></cards>'));
  assert.deepStrictEqual(openMap(x.nodes), ['0:<cards>:open', '1:<card>:open', '2:<exp>:closed', '1:<list>:open']);
  // a large document: the root opens, first-level children that would push the tree over 400 rows stay closed
  const big = {};
  for (let i = 0; i < 5; i++) big['k' + i] = Array.from({ length: 150 }, (_, n) => n);
  const b = OM.fromJson(JSON.stringify(big), Codec);
  assert.ok(b.nodes[0].open);
  assert.deepStrictEqual(b.nodes[0].children.map((n) => !!n.open), [true, true, false, false, false]);
  const bx = OM.fromXml(X.parse('<r>' + Array.from({ length: 500 }, (_, n) => '<e><v>' + n + '</v><w/></e>').join('') + '</r>'));
  assert.ok(bx.nodes[0].open);
  assert.ok(bx.nodes[0].children.every((n) => !n.open), 'a root with 500 children keeps them closed');
});

test('archive: folder tree from paths, sorted, with nested archives', () => {
  const entries = [
    { index: 0, name: 'b.txt', size: 3 },
    { index: 1, name: 'dir/', dir: true },
    { index: 2, name: 'dir/sub/x10.bin', size: 10 },
    { index: 3, name: 'dir/sub/x9.bin', size: 9, encrypted: true },
    { index: 4, name: 'a/inner.zip', size: 100 },
    { index: 5, name: 'dir/bad.bin', size: 1, error: 'unsupported method' },
    { index: 6, name: './c.txt', size: 1 },
  ];
  const nested = new Map([[4, OM.fromArchive([{ index: 0, name: 'deep.txt', size: 1 }], { level: 1 })]]);
  const o = OM.fromArchive(entries, { level: 0, size: (n) => n + ' B', nested });
  assert.deepStrictEqual(labels(o), ['a/', 'dir/', 'b.txt', 'c.txt']);
  const dir = o[1];
  assert.deepStrictEqual(dir.target, { level: 0, index: 1 }, 'folder with its own entry');
  assert.strictEqual(dir.detail, '3 files');
  assert.deepStrictEqual(labels(dir.children), ['sub/', 'bad.bin']);
  assert.deepStrictEqual(labels(dir.children[0].children), ['x9.bin', 'x10.bin'], 'numeric order');
  assert.strictEqual(dir.children[0].children[0].badge.text, 'encrypted');
  assert.deepStrictEqual(dir.children[0].target, { level: 0, index: 3 }, 'folder without an entry: its first file');
  assert.strictEqual(dir.children[1].badge.kind, 'error');
  assert.strictEqual(dir.badge.kind, 'error');
  const inner = o[0].children[0];
  assert.strictEqual(inner.label, 'inner.zip');
  assert.strictEqual(inner.detail, '100 B');
  assert.ok(inner.open);
  assert.deepStrictEqual(inner.children.map((n) => [n.label, n.target]), [['deep.txt', { level: 1, index: 0 }]]);
});
