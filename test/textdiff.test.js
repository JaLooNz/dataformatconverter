'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const TextDiff = require('../public/lib/textdiff.js');

const kinds = (r) => r.rows.map((x) => (x.ka || '_') + '/' + (x.kb || '_'));

// Rows must list every line of A and of B once, in order.
function checkRows(r) {
  let i = 0;
  let j = 0;
  for (const x of r.rows) {
    if (x.a >= 0) assert.equal(x.a, i++);
    if (x.b >= 0) assert.equal(x.b, j++);
    if (x.ka === 'eq') assert.equal(x.kb, 'eq');
    if (x.ka === 'chg') assert.equal(x.kb, 'chg');
  }
  assert.equal(i, r.a.lines.length);
  assert.equal(j, r.b.lines.length);
}

test('splitLines keeps line endings; eolStyle names them', () => {
  assert.deepEqual(TextDiff.splitLines('a\r\nb\nc\rd'), { lines: ['a', 'b', 'c', 'd'], eols: ['\r\n', '\n', '\r', ''] });
  assert.deepEqual(TextDiff.splitLines('a\n'), { lines: ['a'], eols: ['\n'] });
  assert.deepEqual(TextDiff.splitLines(''), { lines: [], eols: [] });
  assert.equal(TextDiff.eolStyle(['\r\n', '\r\n', '']), 'CRLF');
  assert.equal(TextDiff.eolStyle(['\n', '\r\n']), 'mixed');
  assert.equal(TextDiff.eolStyle(['']), 'none');
});

test('line diff: changed, added and removed lines, identical texts', () => {
  const r = TextDiff.diff('a\nb\nc\nd\n', 'a\nB\nc\nd\ne\n');
  checkRows(r);
  assert.deepEqual(kinds(r), ['eq/eq', 'chg/chg', 'eq/eq', 'eq/eq', '_/ins']);
  assert.equal(r.stats.changed, 1);
  assert.equal(r.stats.added, 1);
  assert.equal(r.stats.removed, 0);
  assert.equal(r.stats.differences, 2);
  assert.deepEqual(r.blocks.map((b) => b.kind), ['changed', 'added']);
  const d = TextDiff.diff('x\ny\nz', 'x\nz');
  assert.deepEqual(kinds(d), ['eq/eq', 'del/_', 'eq/eq']);
  assert.equal(d.stats.removed, 1);
  const same = TextDiff.diff('one\ntwo', 'one\ntwo');
  assert.equal(same.stats.identical, true);
  assert.equal(same.blocks.length, 0);
});

test('ignore options: line endings (default on), trailing / all white space, case', () => {
  assert.equal(TextDiff.diff('a\r\nb\r\n', 'a\nb').stats.identical, true);
  const eol = TextDiff.diff('a\r\nb\r\n', 'a\nb\n', { ignoreEol: false });
  assert.equal(eol.stats.changed, 2);
  assert.equal(eol.a.eol, 'CRLF');
  assert.equal(eol.b.eol, 'LF');
  assert.equal(TextDiff.diff('a  \nb', 'a\nb').stats.identical, false);
  assert.equal(TextDiff.diff('a  \nb', 'a\nb', { ignoreWhitespace: 'trailing' }).stats.identical, true);
  assert.equal(TextDiff.diff('f(a, b)', 'f( a,b )', { ignoreWhitespace: 'trailing' }).stats.identical, false);
  assert.equal(TextDiff.diff('f(a, b)', 'f( a,b )', { ignoreWhitespace: 'all' }).stats.identical, true);
  assert.equal(TextDiff.diff('Hello\nWORLD', 'hello\nworld').stats.changed, 2);
  assert.equal(TextDiff.diff('Hello\nWORLD', 'hello\nworld', { ignoreCase: true }).stats.identical, true);
});

test('word-level highlights of changed lines', () => {
  const h = TextDiff.inline('const total = price * 2;', 'const total = price * 3;');
  assert.deepEqual(h, { a: [[22, 23]], b: [[22, 23]] });
  const w = TextDiff.inline('the quick brown fox', 'the slow brown fox');
  assert.deepEqual(w.a, [[4, 9]]);
  assert.deepEqual(w.b, [[4, 8]]);
  // inserted word only on B's side
  const ins = TextDiff.inline('a b', 'a new b');
  assert.deepEqual(ins.a, []);
  assert.deepEqual(ins.b, [[2, 6]]);
  // adjacent changed words separated by white space are one highlight
  assert.deepEqual(TextDiff.inline('x one two y', 'x uno dos y').a, [[2, 9]]);
  // ignore case / white space apply inside lines too
  assert.deepEqual(TextDiff.inline('Foo bar', 'foo baz', { ignoreCase: true }).a, [[4, 7]]);
  assert.deepEqual(TextDiff.inline('a  b c', 'a b d', { ignoreWhitespace: 'all' }).a, [[5, 6]]);
});

test('moved blocks: detected, counted separately, paired rows, each line used once', () => {
  const a = 'one\ntwo\nthree\nfunction foo() {\n  return 1;\n}\nfour\nfive\nsix\nseven\n';
  const b = 'one\ntwo 2\nthree\nfour\nfive\nsix\nfunction foo() {\n  return 1;\n}\nseven\neight';
  const r = TextDiff.diff(a, b);
  checkRows(r);
  assert.deepEqual(r.moves, [{ aStart: 3, bStart: 6, len: 3 }]);
  assert.deepEqual(r.stats, { added: 1, removed: 0, changed: 1, moved: 3, movedBlocks: 1, differences: 4, identical: false });
  assert.deepEqual(r.blocks.map((x) => x.kind), ['changed', 'moved-out', 'moved-in', 'added']);
  assert.equal(r.aMove[4], 0);
  assert.equal(r.bMove[7], 0);
  assert.equal(r.aMove[0], -1);
  // without detection the block is plain removed / added lines
  const n = TextDiff.diff(a, b, { moves: false });
  assert.equal(n.stats.moved, 0);
  assert.equal(n.stats.removed, 3);
  assert.equal(n.stats.added, 4);
  // a moved block copied twice is matched once
  const common = 'c1\nc2\nc3\nc4\nc5\n';
  const twice = TextDiff.diff('alpha beta\ngamma delta\n' + common, common + 'alpha beta\ngamma delta\nalpha beta\ngamma delta\n');
  assert.equal(twice.stats.moved, 2);
  assert.equal(twice.stats.added, 2);
});

test('moved blocks: thresholds (2 lines with content, or one line of 20+ characters) and ignore options', () => {
  // one short line is not a move
  assert.equal(TextDiff.diff('x\nab\ny\nz\n', 'x\ny\nz\nab\n').moves.length, 0);
  // two blank-ish lines are not a move
  assert.equal(TextDiff.diff('x\n}\n}\ny\nz\n', 'x\ny\nz\n}\n}\n').moves.length, 0);
  // one long line is
  const long = 'this line is long enough to be a move';
  const r = TextDiff.diff('a\n' + long + '\nb\nc\n', 'a\nb\nc\n' + long + '\n');
  assert.equal(r.moves.length, 1);
  assert.equal(r.stats.moved, 1);
  // moved and re-indented: found when white space is ignored
  const A = 'p\nif (x) {\n  y();\n}\nq\nr\ns\nt\nu\n';
  const B = 'p\nq\nr\ns\nt\nu\n    if (x) {\n      y();\n    }\n';
  assert.equal(TextDiff.diff(A, B).moves.length, 0);
  assert.equal(TextDiff.diff(A, B, { ignoreWhitespace: 'all' }).stats.moved, 3);
});

test('unified diff: hunks with 3 lines of context, merged hunks, missing final newline, CRLF kept', () => {
  const a = Array.from({ length: 20 }, (_, i) => 'line ' + (i + 1)).join('\n') + '\n';
  const b = a.replace('line 2\n', 'line two\n').replace('line 18\n', '');
  const u = TextDiff.unified(TextDiff.diff(a, b), { nameA: 'a.txt', nameB: 'b.txt' });
  assert.equal(u, [
    '--- a.txt', '+++ b.txt',
    '@@ -1,5 +1,5 @@', ' line 1', '-line 2', '+line two', ' line 3', ' line 4', ' line 5',
    '@@ -15,6 +15,5 @@', ' line 15', ' line 16', ' line 17', '-line 18', ' line 19', ' line 20', '',
  ].join('\n'));
  // changes 6 lines apart share one hunk
  const c = a.replace('line 5\n', 'five\n').replace('line 11\n', 'eleven\n');
  const uc = TextDiff.unified(TextDiff.diff(a, c));
  assert.equal((uc.match(/^@@/gm) || []).length, 1);
  assert.match(uc, /^@@ -2,13 \+2,13 @@$/m);
  // no newline at the end, insertion into an empty file
  assert.equal(TextDiff.unified(TextDiff.diff('x\n', 'x\ny')), '--- A\n+++ B\n@@ -1 +1,2 @@\n x\n+y\n\\ No newline at end of file\n');
  assert.equal(TextDiff.unified(TextDiff.diff('', 'a\n')), '--- A\n+++ B\n@@ -0,0 +1 @@\n+a\n');
  assert.equal(TextDiff.unified(TextDiff.diff('same\n', 'same\n')), '');
  // CRLF lines keep their CR, so the diff applies to the original bytes
  assert.equal(TextDiff.unified(TextDiff.diff('a\r\nb\r\n', 'a\r\nc\r\n')), '--- A\n+++ B\n@@ -1,2 +1,2 @@\n a\r\n-b\r\n+c\r\n');
});

test('decode: UTF-8 with / without BOM, UTF-16 LE / BE BOM, invalid UTF-8', () => {
  const enc = new TextEncoder();
  assert.deepEqual(TextDiff.decode(enc.encode('héllo')), { text: 'héllo', encoding: 'UTF-8', bom: false, valid: true });
  assert.deepEqual(TextDiff.decode(Uint8Array.from([0xef, 0xbb, 0xbf, 0x61])), { text: 'a', encoding: 'UTF-8', bom: true, valid: true });
  assert.deepEqual(TextDiff.decode(Uint8Array.from([0xff, 0xfe, 0x41, 0, 0x0a, 0])), { text: 'A\n', encoding: 'UTF-16LE', bom: true, valid: true });
  assert.deepEqual(TextDiff.decode(Uint8Array.from([0xfe, 0xff, 0, 0x41])), { text: 'A', encoding: 'UTF-16BE', bom: true, valid: true });
  const bad = TextDiff.decode(Uint8Array.from([0x61, 0xc3, 0x28]));
  assert.equal(bad.valid, false);
  assert.equal(bad.text, 'a\ufffd(');
});

test('large texts: 50,000 lines with scattered edits and a moved block are fast', (t) => {
  const lines = [];
  for (let i = 0; i < 50000; i++) lines.push('row ' + i + ' value ' + ((i * 2654435761) >>> 0).toString(16));
  const b = lines.slice();
  for (let k = 0; k < 20; k++) b[k * 2400 + 7] += ' edited';
  const block = b.splice(10000, 30);
  b.splice(40000, 0, ...block);
  const t0 = Date.now();
  const r = TextDiff.diff(lines.join('\n'), b.join('\n'));
  const ms = Date.now() - t0;
  t.diagnostic('50k lines: ' + ms + ' ms');
  assert.ok(ms < 5000);
  checkRows(r);
  assert.equal(r.stats.changed, 20);
  assert.equal(r.stats.moved, 30);
  assert.equal(r.stats.movedBlocks, 1);
});

test('a moved block next to other changes stays one block (adjacent replace + delete ops form one change)', () => {
  const r = TextDiff.diff('one\ntwo words here\nthree\nfunction foo() {\n  return 1;\n}\nfour\nfive\n',
    'one\ntwo other words\nthree\nfour\nfive\nfunction foo() {\n  return 1;\n}\nsix');
  checkRows(r);
  const moved = r.blocks.filter((b) => b.move >= 0);
  assert.equal(moved.length, 2); // one per end
  assert.deepEqual(moved.map((b) => b.r1 - b.r0), [2, 2]);
  assert.equal(r.stats.added, 1);
});
