'use strict';
// Strict XML parser / formatter for the JSON / XML tab (public/lib/xml.js).
const test = require('node:test');
const assert = require('node:assert');
const X = require('../public/lib/xml.js');

test('parse: elements, attributes, text, comments, CDATA, PIs, declaration, offsets', () => {
  const src = '<?xml version="1.0" encoding="UTF-8"?>\n<!-- top -->\n<r a="1" b=\'x &amp; y\'>\n  <k>v &lt; w &#65;&#x42;</k>\n  <e/>\n  <![CDATA[<raw>]]>\n  <?pi data?>\n</r>\n';
  const d = X.parse(src);
  assert.deepStrictEqual(d.children.map((c) => c.type), ['decl', 'comment', 'element']);
  const r = d.children[2];
  assert.strictEqual(r.name, 'r');
  assert.deepStrictEqual(r.attrs.map((a) => [a.name, a.value]), [['a', '1'], ['b', 'x & y']]);
  assert.strictEqual(src.slice(r.attrs[1].start, r.attrs[1].end), "b='x &amp; y'");
  assert.strictEqual(src.slice(r.start, r.end), src.slice(src.indexOf('<r '), src.lastIndexOf('</r>') + 4));
  const k = r.children.find((c) => c.type === 'element');
  assert.strictEqual(k.children[0].value, 'v < w AB');
  assert.strictEqual(r.children.find((c) => c.type === 'cdata').value, '<raw>');
  assert.strictEqual(r.children.find((c) => c.type === 'pi').target, 'pi');
  assert.ok(r.children.find((c) => c.name === 'e').selfClosing);
});

test('errors carry line and column', () => {
  const cases = [
    ['<a><b></a>', /does not match <b>/, 1, 7],
    ['<a>\n  <b x=1/>\n</a>', /must be in quotes/, 2, 8],
    ['<a/><b/>', /Only one root element/, 1, 5],
    ['text<a/>', /Text before the root element/, 1, 1],
    ['<a/>tail', /Text after the end of the root element/, 1, 5],
    ['<a>&nbsp;</a>', /Undefined entity &nbsp;/, 1, 4],
    ['<a>& b</a>', /Unescaped "&"/, 1, 4],
    ['<a b="1" b="2"/>', /Duplicate attribute b/, 1, 10],
    ['<a b="<"/>', /"<" is not allowed in attribute values/, 1, 7],
    ['<a>x]]>y</a>', /"\]\]>" is not allowed in text/, 1, 5],
    ['<a><!-- x -- y --></a>', /"--" is not allowed/, 1, 11],
    ['<a>&#0;</a>', /not a valid XML character/, 1, 4],
    ['<a>', /<a> is not closed/, 1, 1],
    ['', /Empty input/, 1, 1],
    ['<a/><?xml version="1.0"?>', /must be at the very start/, 1, 5],
  ];
  for (const [src, re, line, column] of cases) {
    let err = null;
    try { X.parse(src); } catch (e) { err = e; }
    assert.ok(err instanceof SyntaxError, 'error for ' + JSON.stringify(src));
    assert.match(err.message, re, src);
    assert.deepStrictEqual([err.line, err.column], [line, column], src + ': ' + err.message);
  }
});

test('DOCTYPE is kept as text and never expanded', () => {
  const src = '<!DOCTYPE r [ <!ENTITY big "AAAAAAAAAA"> <!ENTITY b2 "&big;&big;&big;"> ]><r>&b2;</r>';
  const d = X.parse(src);
  assert.strictEqual(d.children[0].type, 'doctype');
  const r = d.children[1];
  assert.strictEqual(r.children[0].value, '&b2;', 'entity reference left as written');
  assert.ok(d.warnings.some((w) => /not processed/.test(w)));
  assert.ok(d.warnings.some((w) => /&b2;/.test(w)));
  assert.strictEqual(X.format(src).trim(), src.replace('><r>', '>\n<r>'));
});

test('format and minify keep content; mixed content and xml:space are copied', () => {
  const src = '<r a="1"><k>v</k>  <list><i n="1"/><i>two</i><!--c--></list><p>mixed <b>bold</b> text</p><q xml:space="preserve"> a  <b/> </q><empty>  </empty></r>';
  assert.strictEqual(X.format(src), [
    '<r a="1">',
    '  <k>v</k>',
    '  <list>',
    '    <i n="1"/>',
    '    <i>two</i>',
    '    <!--c-->',
    '  </list>',
    '  <p>mixed <b>bold</b> text</p>',
    '  <q xml:space="preserve"> a  <b/> </q>',
    '  <empty></empty>',
    '</r>',
    '',
  ].join('\n'));
  assert.ok(X.format(src, 'tab').includes('\n\t<k>v</k>'));
  assert.strictEqual(X.minify(X.format(src)), '<r a="1"><k>v</k><list><i n="1"/><i>two</i><!--c--></list><p>mixed <b>bold</b> text</p><q xml:space="preserve"> a  <b/> </q><empty></empty></r>');
  assert.strictEqual(X.format(X.format(src)), X.format(src), 'formatting is idempotent');
});

test('looksLikeXml and lineCol', () => {
  assert.ok(X.looksLikeXml('  <?xml version="1.0"?><a/>'));
  assert.ok(X.looksLikeXml('\uFEFF<root/>'));
  assert.ok(!X.looksLikeXml('< 9000'));
  assert.ok(!X.looksLikeXml('{"a":1}'));
  assert.deepStrictEqual(X.lineCol('ab\ncd', 4), { line: 2, column: 2 });
});
