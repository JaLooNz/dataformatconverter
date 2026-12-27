/*
 * Small, strict XML 1.0 parser, formatter and minifier for the JSON / XML tab.
 * Browser: window.XmlText. Node: module.exports. No DOM, no network, no dependencies.
 *
 *   XmlText.parse(src) -> { type: 'document', children, start, end, warnings }
 *     Node types (start / end are UTF-16 offsets into src, end exclusive):
 *       element  { name, attrs: [{ name, raw, value, start, end }], children, start, end, openEnd,
 *                  selfClosing, closeStart }   (openEnd: just after the start tag's '>')
 *       text     { raw, value }   (value: references resolved; raw: the source text)
 *       cdata    { value }        comment { value }      pi { target, value }
 *       decl     { raw }          (the <?xml ...?> declaration)    doctype { raw }
 *     Throws a SyntaxError with .line, .column (1-based) and .offset for text that is not
 *     well-formed: unclosed or mismatched tags, duplicate attributes, unquoted attribute values,
 *     '<' in attribute values, more than one root element, text outside the root, ']]>' in text,
 *     undefined entities, invalid character references, ...
 *   XmlText.format(src, indent = 2) -> string   (re-indented; mixed content and xml:space="preserve"
 *     elements are copied as they are)
 *   XmlText.minify(src) -> string               (whitespace-only text between tags removed)
 *   XmlText.validate(src) -> true               (throws like parse)
 *   XmlText.looksLikeXml(text) -> boolean       (starts with '<' followed by a name, '?' or '!')
 *   XmlText.lineCol(src, offset) -> { line, column }
 *
 * Entities: only the five predefined ones (&amp; &lt; &gt; &quot; &apos;) and numeric character
 * references are resolved. A DOCTYPE is kept as text and never processed: its internal subset is
 * not read, and references to entities it may declare are left as written (with a warning).
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.XmlText = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const MAX_DEPTH = 1000;
  const PREDEFINED = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
  const NAME_START = /[A-Za-z_:\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u02FF\u0370-\u037D\u037F-\u1FFF\u200C\u200D\u2070-\u218F\u2C00-\u2FEF\u3001-\uD7FF\uF900-\uFDCF\uFDF0-\uFFFD\uD800-\uDBFF]/;
  const NAME_CHAR = /[-.0-9A-Za-z_:\u00B7\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u037D\u037F-\u1FFF\u200C\u200D\u203F\u2040\u2070-\u218F\u2C00-\u2FEF\u3001-\uD7FF\uF900-\uFDCF\uFDF0-\uFFFD\uD800-\uDFFF]/;

  function lineCol(src, offset) {
    let line = 1;
    let last = -1;
    const n = Math.min(offset, src.length);
    for (let i = 0; i < n; i++) if (src.charCodeAt(i) === 10) { line++; last = i; }
    return { line, column: n - last };
  }
  function fail(src, offset, msg) {
    const lc = lineCol(src, offset);
    const e = new SyntaxError(msg + ' at line ' + lc.line + ', column ' + lc.column);
    e.line = lc.line;
    e.column = lc.column;
    e.offset = offset;
    e.reason = msg;
    return e;
  }
  function describe(src, i) {
    if (i >= src.length) return 'end of input';
    const c = src[i];
    if (c === '\n') return 'a line break';
    if (/\s/.test(c)) return 'whitespace';
    return JSON.stringify(c);
  }
  const isWs = (c) => c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d;
  function validCodePoint(cp) {
    return cp === 0x9 || cp === 0xa || cp === 0xd || (cp >= 0x20 && cp <= 0xd7ff) || (cp >= 0xe000 && cp <= 0xfffd) || (cp >= 0x10000 && cp <= 0x10ffff);
  }

  function parse(input) {
    const src = String(input == null ? '' : input);
    const n = src.length;
    let i = 0;
    if (src.charCodeAt(0) === 0xfeff) i = 1;
    const doc = { type: 'document', children: [], start: 0, end: n, warnings: [] };
    const stack = [doc];
    let rootSeen = false;
    let hasDoctype = false;
    const unknownEntities = new Set();

    const top = () => stack[stack.length - 1];
    function readName(what) {
      const s = i;
      if (i >= n || !NAME_START.test(src[i])) throw fail(src, i, 'Expected ' + what + ', found ' + describe(src, i));
      i++;
      while (i < n && NAME_CHAR.test(src[i])) i++;
      return src.slice(s, i);
    }
    function skipWs() { while (i < n && isWs(src.charCodeAt(i))) i++; }
    // Resolve references in text or an attribute value (raw = source slice starting at offset `base`).
    function resolve(raw, base) {
      if (raw.indexOf('&') === -1) return raw;
      let out = '';
      let k = 0;
      for (;;) {
        const amp = raw.indexOf('&', k);
        if (amp === -1) { out += raw.slice(k); break; }
        out += raw.slice(k, amp);
        const semi = raw.indexOf(';', amp);
        const ref = semi === -1 ? null : raw.slice(amp + 1, semi);
        if (ref === null || !/^(#x[0-9A-Fa-f]+|#[0-9]+|[^\s&;<>"']+)$/.test(ref)) throw fail(src, base + amp, 'Unescaped "&" (write &amp; for a literal ampersand)');
        if (ref[0] === '#') {
          const cp = ref[1] === 'x' ? parseInt(ref.slice(2), 16) : parseInt(ref.slice(1), 10);
          if (!validCodePoint(cp)) throw fail(src, base + amp, 'Character reference &' + ref + '; is not a valid XML character');
          out += String.fromCodePoint(cp);
        } else if (Object.prototype.hasOwnProperty.call(PREDEFINED, ref)) {
          out += PREDEFINED[ref];
        } else {
          if (!NAME_START.test(ref[0])) throw fail(src, base + amp, 'Invalid entity reference &' + ref + ';');
          if (!hasDoctype) throw fail(src, base + amp, 'Undefined entity &' + ref + '; (only &amp; &lt; &gt; &quot; &apos; and character references are defined)');
          unknownEntities.add(ref);
          out += '&' + ref + ';';
        }
        k = semi + 1;
      }
      return out;
    }
    function add(node) {
      const t = top();
      if (t === doc && (node.type === 'text' || node.type === 'cdata')) {
        if (node.type === 'cdata' || /[^ \t\r\n]/.test(node.raw)) {
          throw fail(src, node.start + (node.type === 'text' ? node.raw.search(/[^ \t\r\n]/) : 0),
            rootSeen ? 'Text after the end of the root element' : 'Text before the root element');
        }
        return; // whitespace between top-level nodes
      }
      t.children.push(node);
    }

    while (i < n) {
      const c = src[i];
      if (c !== '<') {
        const s = i;
        let e = src.indexOf('<', i);
        if (e === -1) e = n;
        const raw = src.slice(s, e);
        const bad = raw.indexOf(']]>');
        if (bad !== -1) throw fail(src, s + bad, '"]]>" is not allowed in text');
        for (let k = 0; k < raw.length; k++) {
          const cc = raw.charCodeAt(k);
          if (cc < 0x20 && cc !== 9 && cc !== 10 && cc !== 13) throw fail(src, s + k, 'Control character U+' + cc.toString(16).toUpperCase().padStart(4, '0') + ' is not allowed in XML');
        }
        add({ type: 'text', raw, value: resolve(raw, s), start: s, end: e });
        i = e;
        continue;
      }
      const s = i;
      if (src.startsWith('<!--', i)) {
        const e = src.indexOf('-->', i + 4);
        if (e === -1) throw fail(src, s, 'Unterminated comment');
        const body = src.slice(i + 4, e);
        if (body.indexOf('--') !== -1 || body.endsWith('-')) throw fail(src, i + 4 + Math.max(0, body.indexOf('--')), '"--" is not allowed inside a comment');
        i = e + 3;
        const node = { type: 'comment', value: body, start: s, end: i };
        if (top() === doc) doc.children.push(node); else top().children.push(node);
        continue;
      }
      if (src.startsWith('<![CDATA[', i)) {
        if (top() === doc) throw fail(src, s, 'CDATA section outside the root element');
        const e = src.indexOf(']]>', i + 9);
        if (e === -1) throw fail(src, s, 'Unterminated CDATA section');
        i = e + 3;
        add({ type: 'cdata', value: src.slice(s + 9, e), start: s, end: i });
        continue;
      }
      if (src.startsWith('<!DOCTYPE', i)) {
        if (top() !== doc || rootSeen || hasDoctype) throw fail(src, s, 'DOCTYPE is only allowed once, before the root element');
        // Skip to the matching '>' (quoted strings, an internal subset [ ... ] and comments in it).
        let k = i + 9;
        let depth = 0;
        for (;;) {
          if (k >= n) throw fail(src, s, 'Unterminated DOCTYPE');
          const ch = src[k];
          if (ch === '"' || ch === "'") {
            const q = src.indexOf(ch, k + 1);
            if (q === -1) throw fail(src, k, 'Unterminated quoted string in DOCTYPE');
            k = q + 1;
            continue;
          }
          if (src.startsWith('<!--', k)) {
            const q = src.indexOf('-->', k + 4);
            if (q === -1) throw fail(src, k, 'Unterminated comment in DOCTYPE');
            k = q + 3;
            continue;
          }
          if (ch === '[') depth++;
          else if (ch === ']') depth--;
          else if (ch === '>' && depth <= 0) break;
          k++;
        }
        i = k + 1;
        hasDoctype = true;
        doc.children.push({ type: 'doctype', raw: src.slice(s, i), start: s, end: i });
        doc.warnings.push('The DOCTYPE is kept as text; its declarations (entities, defaults) are not processed.');
        continue;
      }
      if (src.startsWith('<!', i)) throw fail(src, s, 'Unknown markup declaration "<!" (expected <!-- comment -->, <![CDATA[ ]]> or <!DOCTYPE>)');
      if (src.startsWith('<?', i)) {
        i += 2;
        const target = readName('a processing instruction target');
        const e = src.indexOf('?>', i);
        if (e === -1) throw fail(src, s, 'Unterminated processing instruction');
        const body = src.slice(i, e);
        if (body && !isWs(body.charCodeAt(0))) throw fail(src, i, 'Expected whitespace after the processing instruction target');
        i = e + 2;
        if (target.toLowerCase() === 'xml') {
          if (target !== 'xml' || s !== (src.charCodeAt(0) === 0xfeff ? 1 : 0)) throw fail(src, s, 'The XML declaration <?xml ...?> must be at the very start of the document');
          if (!/^\s+version\s*=\s*("1\.[0-9]+"|'1\.[0-9]+')/.test(body)) throw fail(src, s, 'The XML declaration needs version="1.0"');
          doc.children.push({ type: 'decl', raw: src.slice(s, i), start: s, end: i });
        } else {
          const node = { type: 'pi', target, value: body.trim(), start: s, end: i };
          if (top() === doc) doc.children.push(node); else top().children.push(node);
        }
        continue;
      }
      if (src[i + 1] === '/') {
        i += 2;
        const name = readName('an element name after "</"');
        skipWs();
        if (src[i] !== '>') throw fail(src, i, 'Expected ">" to end the closing tag </' + name + '>, found ' + describe(src, i));
        i++;
        const t = top();
        if (t === doc) throw fail(src, s, 'Closing tag </' + name + '> without a matching start tag');
        if (t.name !== name) throw fail(src, s, 'Closing tag </' + name + '> does not match <' + t.name + '> (line ' + lineCol(src, t.start).line + ')');
        t.closeStart = s;
        t.end = i;
        stack.pop();
        continue;
      }
      // start tag
      i++;
      const name = readName('an element name after "<"');
      if (top() === doc) {
        if (rootSeen) throw fail(src, s, 'Only one root element is allowed; found another <' + name + '>');
        rootSeen = true;
      }
      const el = { type: 'element', name, attrs: [], children: [], start: s, end: -1, openEnd: -1, selfClosing: false, closeStart: -1 };
      const seen = new Set();
      for (;;) {
        const before = i;
        skipWs();
        if (src[i] === '>') { i++; break; }
        if (src.startsWith('/>', i)) { i += 2; el.selfClosing = true; break; }
        if (i >= n) throw fail(src, s, 'Unterminated start tag <' + name + '>');
        if (i === before) throw fail(src, i, 'Expected whitespace, ">" or "/>" in <' + name + '>, found ' + describe(src, i));
        const as = i;
        const an = readName('an attribute name or ">"');
        skipWs();
        if (src[i] !== '=') throw fail(src, i, 'Expected "=" after attribute ' + an + ', found ' + describe(src, i));
        i++;
        skipWs();
        const q = src[i];
        if (q !== '"' && q !== "'") throw fail(src, i, 'The value of attribute ' + an + ' must be in quotes, found ' + describe(src, i));
        const e = src.indexOf(q, i + 1);
        if (e === -1) throw fail(src, i, 'Unterminated value of attribute ' + an);
        const raw = src.slice(i + 1, e);
        const lt = raw.indexOf('<');
        if (lt !== -1) throw fail(src, i + 1 + lt, '"<" is not allowed in attribute values (write &lt;)');
        if (seen.has(an)) throw fail(src, as, 'Duplicate attribute ' + an + ' in <' + name + '>');
        seen.add(an);
        const value = resolve(raw, i + 1).replace(/[\t\n\r]/g, ' ');
        i = e + 1;
        el.attrs.push({ name: an, raw: src.slice(as, i), value, start: as, end: i });
      }
      el.openEnd = i;
      add(el);
      if (el.selfClosing) el.end = i;
      else {
        if (stack.length > MAX_DEPTH) throw fail(src, s, 'Elements are nested deeper than ' + MAX_DEPTH + ' levels');
        stack.push(el);
      }
    }
    if (stack.length > 1) {
      const t = top();
      throw fail(src, t.start, 'Element <' + t.name + '> is not closed (end of input)');
    }
    if (!rootSeen) throw fail(src, n, n ? 'No root element' : 'Empty input is not XML');
    if (unknownEntities.size) doc.warnings.push('Entities not expanded (declared in the DOCTYPE, if at all): ' + [...unknownEntities].slice(0, 10).map((x) => '&' + x + ';').join(' ') + '.');
    return doc;
  }

  function validate(src) { parse(src); return true; }

  function indentUnit(indent) {
    if (indent === undefined || indent === null) return '  ';
    if (indent === '\t' || indent === 'tab' || indent === '\\t') return '\t';
    if (typeof indent === 'number') return indent > 0 ? ' '.repeat(Math.min(10, Math.floor(indent))) : '';
    if (/^\d+$/.test(String(indent))) return ' '.repeat(Math.min(10, parseInt(indent, 10)));
    return String(indent).slice(0, 10);
  }

  const blank = (node) => node.type === 'text' && !/[^ \t\r\n]/.test(node.raw);
  function preserves(el) {
    return el.attrs.some((a) => a.name === 'xml:space' && a.value === 'preserve');
  }

  // Serialize with `unit` indentation ('' = minified).
  function serialize(src, unit) {
    const doc = parse(src);
    const out = [];
    const pretty = unit.length > 0;
    function startTag(el) {
      return '<' + el.name + el.attrs.map((a) => ' ' + a.raw).join('') + (el.selfClosing ? '/>' : '>');
    }
    function line(depth, text) {
      if (pretty && out.length) out.push('\n' + unit.repeat(depth));
      out.push(text);
    }
    function emit(node, depth) {
      if (node.type !== 'element') {
        if (blank(node)) return;
        line(depth, src.slice(node.start, node.end));
        return;
      }
      if (node.selfClosing) { line(depth, startTag(node)); return; }
      const kids = node.children;
      const mixed = kids.some((k) => (k.type === 'text' && !blank(k)) || k.type === 'cdata') && kids.some((k) => k.type === 'element' || k.type === 'comment' || k.type === 'pi');
      if (preserves(node) || mixed) {
        // copy the content as it is (whitespace in it is part of the data)
        line(depth, startTag(node) + src.slice(node.openEnd, node.closeStart) + '</' + node.name + '>');
        return;
      }
      const significant = kids.filter((k) => !blank(k));
      if (!significant.length) {
        // only whitespace (or nothing): keep it empty
        line(depth, startTag(node) + '</' + node.name + '>');
        return;
      }
      if (significant.every((k) => k.type === 'text' || k.type === 'cdata')) {
        line(depth, startTag(node) + src.slice(node.openEnd, node.closeStart) + '</' + node.name + '>');
        return;
      }
      line(depth, startTag(node));
      for (const k of significant) emit(k, depth + 1);
      line(depth, '</' + node.name + '>');
    }
    for (const k of doc.children) emit(k, 0);
    return out.join('') + (pretty ? '\n' : '');
  }

  function format(src, indent) { return serialize(src, indentUnit(indent === undefined ? 2 : indent) || '  '); }
  function minify(src) { return serialize(src, ''); }

  function looksLikeXml(text) {
    const t = String(text || '').replace(/^\uFEFF/, '').trimStart();
    return /^<[?!A-Za-z_:]/.test(t);
  }

  return { parse, validate, format, minify, looksLikeXml, lineCol };
});
