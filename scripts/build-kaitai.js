#!/usr/bin/env node
'use strict';
/*
 * Dev-time build script for the Structure tab (public/lib/kaitai/).
 *
 * Compiles selected .ksy specs from kaitai_struct_formats into JavaScript
 * parsers (debug mode, so every field records its start/end position) and
 * writes them, the format index, LICENSES.md and README.md into
 * public/lib/kaitai/. Use scripts/build-kaitai.sh, which installs the tools
 * into a temporary directory first.
 *
 * The Kaitai Struct compiler (GPL-3.0-or-later) is only *run* here; it is
 * never copied into this repository or the Docker image. The generated code
 * takes the license of the .ksy file it was generated from, and only .ksy
 * files with a permissive license are accepted (see ALLOWED_LICENSES).
 *
 * Usage:
 *   node scripts/build-kaitai.js --tools <dir with node_modules> --formats <kaitai_struct_formats checkout>
 */
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { execFileSync } = require('child_process');

function arg(name, def) {
  const i = process.argv.indexOf('--' + name);
  return i > 0 ? process.argv[i + 1] : def;
}
const TOOLS = path.resolve(arg('tools', '/tmp/kaitai-build'));
const FORMATS = path.resolve(arg('formats', path.join(TOOLS, 'kaitai_struct_formats')));
const OUT = path.resolve(arg('out', path.join(__dirname, '..', 'public', 'lib', 'kaitai')));
const NM = path.join(TOOLS, 'node_modules');

const compiler = require(path.join(NM, 'kaitai-struct-compiler'));
const YAML = require(path.join(NM, 'yaml'));
const RUNTIME_DIR = path.join(NM, 'kaitai-struct');
const RUNTIME_VERSION = JSON.parse(fs.readFileSync(path.join(RUNTIME_DIR, 'package.json'), 'utf8')).version;
const COMPILER_VERSION = compiler.version;
let FORMATS_COMMIT = 'unknown';
try { FORMATS_COMMIT = execFileSync('git', ['-C', FORMATS, 'rev-parse', 'HEAD']).toString().trim(); } catch (e) { /* not a git checkout */ }

const ALLOWED_LICENSES = ['CC0-1.0', 'MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'BSD-3-Clause-Attribution', 'ISC', 'Unlicense', 'Zlib'];

/*
 * Formats offered in the UI. magic: alternatives (any one matches); each
 * alternative is { offset, bytes (hex) } plus optional `and` (all must also
 * match). Formats without magic can still be chosen by hand or by extension.
 */
const M = (offset, bytes, and) => (and ? { offset, bytes, and } : { offset, bytes });
const asc = (s) => Buffer.from(s, 'latin1').toString('hex').toUpperCase();
const FORMAT_LIST = [
  // Images
  { ksy: 'image/png', cat: 'Image', magic: [M(0, '89504E470D0A1A0A')] },
  { ksy: 'image/gif', cat: 'Image', magic: [M(0, asc('GIF87a')), M(0, asc('GIF89a'))] },
  { ksy: 'image/jpeg', title: 'JPEG / JFIF image', cat: 'Image', magic: [M(0, 'FFD8FF')] },
  { ksy: 'image/bmp', title: 'BMP bitmap image', cat: 'Image', magic: [M(0, '424D')] },
  { ksy: 'image/ico', cat: 'Image', magic: [M(0, '00000100')] },
  { ksy: 'image/webp', cat: 'Image', magic: [M(0, asc('RIFF'), [M(8, asc('WEBP'))])] },
  { ksy: 'image/exif', cat: 'Image', title: 'TIFF / Exif', ext: ['tif', 'tiff', 'exif'], magic: [M(0, '49492A00'), M(0, '4D4D002A')] },
  { ksy: 'image/icc_4', cat: 'Image', magic: [M(36, asc('acsp'))] },
  { ksy: 'image/tga', title: 'TGA (Truevision TARGA) image', cat: 'Image', magic: [] },
  { ksy: 'image/pcx', title: 'PCX image', cat: 'Image', magic: [] },
  // Archives and compression
  { ksy: 'archive/zip', cat: 'Archive', ext: ['zip', 'jar', 'apk', 'docx', 'xlsx', 'pptx', 'odt', 'epub'], magic: [M(0, '504B0304'), M(0, '504B0506')] },
  { ksy: 'archive/gzip', title: 'gzip compressed file', cat: 'Archive', magic: [M(0, '1F8B08')] },
  { ksy: 'archive/rar', cat: 'Archive', magic: [M(0, '526172211A07')] },
  { ksy: 'archive/lzh', title: 'LHA / LZH archive', cat: 'Archive', magic: [M(2, asc('-lh')), M(2, asc('-lz'))] },
  { ksy: 'archive/xar', cat: 'Archive', magic: [M(0, asc('xar!'))] },
  { ksy: 'archive/android_img', cat: 'Archive', magic: [M(0, asc('ANDROID!'))] },
  { ksy: 'archive/rpm', cat: 'Archive', magic: [M(0, 'EDABEEDB')] },
  { ksy: 'archive/cpio_old_le', title: 'cpio archive (old binary, LE)', cat: 'Archive', magic: [M(0, 'C771')] },
  // Executables
  { ksy: 'executable/elf', cat: 'Executable', ext: ['so', 'o', 'elf', 'ko'], magic: [M(0, '7F454C46')] },
  { ksy: 'executable/microsoft_pe', title: 'Microsoft PE executable (EXE / DLL)', cat: 'Executable', ext: ['exe', 'dll', 'sys', 'efi', 'ocx', 'scr'], magic: [M(0, '4D5A')] },
  { ksy: 'executable/dos_mz', cat: 'Executable', magic: [M(0, '4D5A')] },
  { ksy: 'executable/mach_o', title: 'Mach-O executable', cat: 'Executable', ext: ['dylib', 'bundle'], magic: [M(0, 'FEEDFACE'), M(0, 'FEEDFACF'), M(0, 'CEFAEDFE'), M(0, 'CFFAEDFE')] },
  { ksy: 'executable/mach_o_fat', cat: 'Executable', magic: [M(0, 'CAFEBABE')] },
  { ksy: 'executable/java_class', title: 'Java class file', cat: 'Executable', magic: [M(0, 'CAFEBABE')] },
  { ksy: 'executable/dex', cat: 'Executable', magic: [M(0, '6465780A')] },
  { ksy: 'executable/swf', title: 'Adobe Flash SWF', cat: 'Executable', magic: [M(0, asc('FWS')), M(0, asc('CWS'))] },
  { ksy: 'executable/python_pyc_27', title: 'Python 2.7 bytecode (.pyc)', cat: 'Executable', magic: [M(0, '03F30D0A')] },
  { ksy: 'executable/uefi_te', cat: 'Executable', magic: [M(0, asc('VZ'))] },
  // Databases
  { ksy: 'database/sqlite3', cat: 'Database', ext: ['sqlite', 'sqlite3', 'db'], magic: [M(0, asc('SQLite format 3') + '00')] },
  { ksy: 'database/dbf', title: 'dBASE table (DBF)', cat: 'Database', magic: [] },
  { ksy: 'database/gettext_mo', cat: 'Database', magic: [M(0, 'DE120495'), M(0, '950412DE')] },
  // File systems and disk images
  { ksy: 'filesystem/mbr_partition_table', cat: 'File system', ext: ['img', 'mbr'], magic: [M(510, '55AA')] },
  { ksy: 'filesystem/gpt_partition_table', cat: 'File system', ext: ['img', 'gpt'], magic: [M(512, asc('EFI PART'))] },
  { ksy: 'filesystem/ext2', cat: 'File system', ext: ['ext2', 'ext3', 'ext4', 'img'], magic: [M(1080, '53EF')] },
  { ksy: 'filesystem/iso9660', cat: 'File system', magic: [M(0x8001, asc('CD001'))] },
  { ksy: 'filesystem/luks', cat: 'File system', magic: [M(0, asc('LUKS') + 'BABE')] },
  // Fonts
  { ksy: 'font/ttf', cat: 'Font', ext: ['ttf', 'otf'], magic: [M(0, '00010000'), M(0, asc('true')), M(0, asc('OTTO'))] },
  // Audio / video
  { ksy: 'media/wav', cat: 'Media', magic: [M(0, asc('RIFF'), [M(8, asc('WAVE'))])] },
  { ksy: 'media/avi', cat: 'Media', magic: [M(0, asc('RIFF'), [M(8, asc('AVI '))])] },
  { ksy: 'common/riff', cat: 'Media', title: 'RIFF container (generic)', ext: ['riff', 'rmi', 'ani'], magic: [M(0, asc('RIFF'))] },
  { ksy: 'media/quicktime_mov', cat: 'Media', title: 'MP4 / QuickTime (ISO BMFF)', ext: ['mp4', 'm4a', 'm4v', 'mov', '3gp', 'heic', 'avif'], magic: [M(4, asc('ftyp')), M(4, asc('moov')), M(4, asc('mdat')), M(4, asc('wide')), M(4, asc('free'))] },
  { ksy: 'media/ogg', cat: 'Media', ext: ['ogg', 'oga', 'ogv', 'opus'], magic: [M(0, asc('OggS'))] },
  { ksy: 'media/id3v2_4', cat: 'Media', magic: [M(0, asc('ID3') + '04')] },
  { ksy: 'media/id3v2_3', cat: 'Media', magic: [M(0, asc('ID3') + '03')] },
  { ksy: 'media/standard_midi_file', cat: 'Media', magic: [M(0, asc('MThd'))] },
  { ksy: 'media/vp8_duck_ivf', cat: 'Media', magic: [M(0, asc('DKIF'))] },
  { ksy: 'media/au', cat: 'Media', magic: [M(0, asc('.snd'))] },
  { ksy: 'media/stl', title: 'STL 3D model (binary)', cat: 'Media', magic: [] },
  // Network captures and packets
  { ksy: 'network/pcap', title: 'pcap packet capture', cat: 'Network', ext: ['pcap', 'cap'], magic: [M(0, 'D4C3B2A1'), M(0, 'A1B2C3D4')] },
  { ksy: 'network/microsoft_network_monitor_v2', title: 'Microsoft Network Monitor 2.x capture', cat: 'Network', magic: [M(0, asc('GMBU'))] },
  { ksy: 'network/ethernet_frame', cat: 'Network', magic: [] },
  { ksy: 'network/ipv4_packet', cat: 'Network', magic: [] },
  { ksy: 'network/ipv6_packet', cat: 'Network', magic: [] },
  { ksy: 'network/tcp_segment', cat: 'Network', magic: [] },
  { ksy: 'network/udp_datagram', cat: 'Network', magic: [] },
  { ksy: 'network/icmp_packet', cat: 'Network', magic: [] },
  { ksy: 'network/dns_packet', cat: 'Network', magic: [] },
  { ksy: 'network/rtp_packet', cat: 'Network', magic: [] },
  { ksy: 'network/tls_client_hello', title: 'TLS ClientHello (handshake body)', cat: 'Network', magic: [] },
  { ksy: 'network/bitcoin_transaction', cat: 'Network', magic: [] },
  // Serialization
  { ksy: 'serialization/asn1/asn1_der', title: 'ASN.1 DER', cat: 'Serialization', ext: ['der', 'cer', 'crt', 'p7b', 'p12'], magic: [M(0, '3082'), M(0, '3081')] },
  { ksy: 'serialization/microsoft_cfb', title: 'Microsoft Compound File (OLE / CFB)', cat: 'Serialization', ext: ['doc', 'xls', 'ppt', 'msi', 'msg'], magic: [M(0, 'D0CF11E0A1B11AE1')] },
  { ksy: 'serialization/bson', title: 'BSON document', cat: 'Serialization', magic: [] },
  { ksy: 'serialization/msgpack', cat: 'Serialization', magic: [] },
  { ksy: 'serialization/google_protobuf', cat: 'Serialization', ext: ['pb', 'bin'], magic: [] },
  // Security
  { ksy: 'security/ssh_public_key', cat: 'Security', magic: [] },
  { ksy: 'security/openpgp_message', cat: 'Security', magic: [] },
  // Hardware and firmware
  { ksy: 'hardware/edid', title: 'EDID display data', cat: 'Hardware / firmware', magic: [M(0, '00FFFFFFFFFFFF00')] },
  { ksy: 'hardware/dtb', cat: 'Hardware / firmware', magic: [M(0, 'D00DFEED')] },
  { ksy: 'firmware/uimage', cat: 'Hardware / firmware', magic: [M(0, '27051956')] },
  { ksy: 'firmware/uf2', cat: 'Hardware / firmware', magic: [M(0, '55463202', [M(4, '57515D9E')])] },
  // Windows
  { ksy: 'windows/windows_lnk_file', cat: 'Windows', magic: [M(0, '4C0000000114020000000000C000000000000046')] },
  { ksy: 'windows/regf', cat: 'Windows', magic: [M(0, asc('regf'))] },
  { ksy: 'windows/windows_minidump', cat: 'Windows', magic: [M(0, asc('MDMP'))] },
  // Other
  { ksy: 'ml/gguf', cat: 'Other', magic: [M(0, asc('GGUF'))] },
  { ksy: '3d/gltf_binary', cat: 'Other', magic: [M(0, asc('glTF'))] },
];

function camel(id) {
  return id.split('_').map((p) => p.charAt(0).toUpperCase() + p.slice(1)).join('');
}

const ksyCache = new Map(); // abs path -> { rel, spec, comments }
function loadKsy(abs) {
  if (!ksyCache.has(abs)) {
    const text = fs.readFileSync(abs, 'utf8');
    const spec = YAML.parse(text);
    ksyCache.set(abs, { rel: path.relative(FORMATS, abs).split(path.sep).join('/'), spec, text });
  }
  return ksyCache.get(abs);
}

// Explicit comment blocks in the .ksy that mention copyright / license.
function licenseComments(text) {
  const lines = text.split('\n');
  const out = [];
  let block = [];
  const flush = () => {
    if (block.length && /copyright|licen[cs]e|permission/i.test(block.join(' '))) out.push(...block, '');
    block = [];
  };
  for (const l of lines) {
    if (/^\s*#/.test(l)) block.push(l.replace(/^\s*#\s?/, ''));
    else flush();
  }
  flush();
  return out;
}

function findKsy(name, fromAbs) {
  if (name.startsWith('/')) name = name.slice(1);
  const candidates = [path.join(FORMATS, name + '.ksy')];
  if (fromAbs) candidates.unshift(path.join(path.dirname(fromAbs), name + '.ksy'));
  for (const c of candidates) if (fs.existsSync(c)) return c;
  // Relative import from a nested dependency: search by name.
  const base = path.basename(name) + '.ksy';
  const hits = [];
  (function walk(d) {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      if (e.name.startsWith('.') || e.name === '_build') continue;
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p); else if (e.name === base) hits.push(p);
    }
  })(FORMATS);
  if (hits.length === 1) return hits[0];
  throw new Error('cannot resolve import ' + name + ' (' + hits.length + ' candidates)');
}

async function compileOne(mainAbs) {
  const main = loadKsy(mainAbs);
  const used = new Set([mainAbs]);
  // The compiler does not say which file an import comes from; resolve
  // absolute imports from the repo root and relative ones next to the main
  // file, falling back to a unique name search.
  const importer = {
    importYaml(name, mode) {
      try {
        const abs = findKsy(name, mode === 'abs' ? null : mainAbs);
        used.add(abs);
        return Promise.resolve(loadKsy(abs).spec);
      } catch (e) { return Promise.reject(e); }
    },
  };
  const files = await compiler.compile('javascript', main.spec, importer, true);
  return { files, used: [...used] };
}

const HEADER_STRIP = /^\/\/ This is a generated file![^\n]*\n/;

function postProcess(code, info) {
  code = code.replace(HEADER_STRIP, '');
  // Node: load the runtime and sibling parsers relative to this directory.
  code = code.replace(/require\('kaitai-struct\/KaitaiStream'\)/g, "require('../KaitaiStream.js')");
  code = code.replace(/require\('\.\/(\w+)'\)/g, "require('./$1.js')");
  // Browser globals: keep parsers out of the window namespace.
  code = code.replace(/root\.(\w+) \|\| \(root\.\1 = \{\}\)/g, (m, n) => n === 'KaitaiStream' ? m : '(root.KaitaiParsers = root.KaitaiParsers || {}).' + n + ' || (root.KaitaiParsers.' + n + ' = {})');
  // AMD branch is unused here (no loader); drop it so the file has no
  // alternative module paths.
  code = code.replace(/  if \(typeof define === 'function' && define\.amd\) \{\n    define\([^\n]*\n  \} else if/, '  if');
  // Strip doc comments to keep the bundle small, but keep every block that
  // carries a copyright / license notice.
  code = code.replace(/^[ \t]*\/\*\*[\s\S]*?\*\/[ \t]*\n/gm, (block) => (/copyright|licen[cs]e|notice/i.test(block) ? block : ''));
  const header = [
    '// Generated by kaitai-struct-compiler ' + COMPILER_VERSION + ' (JavaScript, debug mode) from',
    '// ' + info.rel + ' in kaitai_struct_formats @ ' + FORMATS_COMMIT.slice(0, 12) + ':',
    '// ' + info.url,
    '// SPDX-License-Identifier: ' + info.license + '  (license of the source .ksy; see ../LICENSES.md)',
    '// Post-processed by scripts/build-kaitai.js: browser globals moved under',
    '// KaitaiParsers, require() paths made relative, doc comments stripped.',
  ];
  if (info.comments.length) {
    header.push('//', '// Notice from the source .ksy:');
    for (const l of info.comments) header.push(('// ' + l).trimEnd());
  }
  return header.join('\n') + '\n\n' + code;
}

function hexOk(h) { return /^([0-9A-F]{2})+$/.test(h); }

async function main() {
  const formatsOut = path.join(OUT, 'formats');
  fs.mkdirSync(formatsOut, { recursive: true });
  for (const f of fs.readdirSync(formatsOut)) fs.unlinkSync(path.join(formatsOut, f));

  // Runtime: copied verbatim with its license.
  fs.copyFileSync(path.join(RUNTIME_DIR, 'KaitaiStream.js'), path.join(OUT, 'KaitaiStream.js'));
  fs.copyFileSync(path.join(RUNTIME_DIR, 'LICENSE'), path.join(OUT, 'LICENSE-KaitaiStream.txt'));

  const written = new Map(); // file name -> { rel, license, url, bytes }
  const index = [];
  const skipped = [];
  for (const entry of FORMAT_LIST) {
    const abs = path.join(FORMATS, entry.ksy + '.ksy');
    let res;
    try {
      const k = loadKsy(abs);
      const lic = k.spec.meta && k.spec.meta.license;
      if (!ALLOWED_LICENSES.includes(lic)) throw new Error('license ' + (lic || 'missing') + ' is not on the allow list');
      res = await compileOne(abs);
      for (const u of res.used) {
        const l = loadKsy(u).spec.meta.license;
        if (!ALLOWED_LICENSES.includes(l)) throw new Error('dependency ' + loadKsy(u).rel + ' has license ' + (l || 'missing'));
      }
    } catch (e) {
      skipped.push({ ksy: entry.ksy, reason: String(e && e.message || e).split('\n')[0] });
      console.error('SKIP', entry.ksy, '-', skipped[skipped.length - 1].reason);
      continue;
    }
    const byClass = new Map();
    for (const u of res.used) byClass.set(camel(loadKsy(u).spec.meta.id) + '.js', loadKsy(u));
    const fileList = [];
    for (const [name, code] of Object.entries(res.files)) {
      const src = byClass.get(name);
      if (!src) throw new Error('no source .ksy for generated ' + name);
      const info = {
        rel: src.rel,
        license: src.spec.meta.license,
        url: 'https://github.com/kaitai-io/kaitai_struct_formats/blob/' + FORMATS_COMMIT + '/' + src.rel,
        comments: licenseComments(src.text),
      };
      const out = postProcess(code, info);
      new vm.Script(out, { filename: name }); // syntax check only
      // A dependency compiled via different importers may list its own
      // imports in another order; the code is otherwise identical, keep the first.
      if (!written.has(name)) {
        fs.writeFileSync(path.join(formatsOut, name), out);
        written.set(name, Object.assign({ code: out, bytes: Buffer.byteLength(out) }, info));
      }
      fileList.push(name);
    }
    const meta = loadKsy(abs).spec.meta;
    const mainFile = camel(meta.id) + '.js';
    fileList.sort((a, b) => (a === mainFile) - (b === mainFile)); // dependencies first
    const xref = meta.xref || {};
    const mime = [].concat(xref.mime || []);
    const ext = [...new Set([].concat(meta['file-extension'] || [], entry.ext || []).map(String))];
    for (const m of entry.magic) {
      for (const p of [m].concat(m.and || [])) if (!hexOk(p.bytes)) throw new Error('bad magic hex for ' + entry.ksy);
    }
    index.push({
      id: meta.id,
      title: entry.title || meta.title || meta.id,
      category: entry.cat,
      extensions: ext,
      mime: mime.length ? mime : undefined,
      license: meta.license,
      sourceUrl: 'https://github.com/kaitai-io/kaitai_struct_formats/blob/' + FORMATS_COMMIT + '/' + entry.ksy + '.ksy',
      className: camel(meta.id),
      files: fileList,
      magic: entry.magic,
    });
    console.log('ok  ', meta.id.padEnd(34), fileList.length + ' file(s)');
  }

  // Format index (data only; the logic lives in registry.js).
  const indexJs = [
    '// Generated by scripts/build-kaitai.js - do not edit. Format metadata for',
    '// registry.js. Source formats: https://github.com/kaitai-io/kaitai_struct_formats @ ' + FORMATS_COMMIT,
    "(function (root, data) {",
    "  if (typeof module === 'object' && module.exports) module.exports = data;",
    '  else root.KaitaiFormatIndex = data;',
    "})(typeof self !== 'undefined' ? self : this, " + JSON.stringify({
      compilerVersion: COMPILER_VERSION,
      runtimeVersion: RUNTIME_VERSION,
      formatsCommit: FORMATS_COMMIT,
      files: Object.fromEntries([...written].map(([n, w]) => [n, { source: w.rel, license: w.license, url: w.url }])),
      formats: index,
    }) + ');',
    '',
  ].join('\n');
  fs.writeFileSync(path.join(OUT, 'format-index.js'), indexJs);

  writeLicenses(written, index);
  writeReadme(index, skipped, written);
  const total = [...written.values()].reduce((s, w) => s + w.bytes, 0);
  console.log('\n' + index.length + ' formats, ' + written.size + ' generated files, ' + (total / 1024).toFixed(0) + ' KiB');
  if (skipped.length) console.log('skipped:', skipped);
}

const LICENSE_TEXTS = {
  'MIT': 'Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:\n\nThe above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.\n\nTHE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.',
  'BSD-2-Clause': 'Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:\n\n1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.\n2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.\n\nTHIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.',
  'BSD-3-Clause-Attribution': 'Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:\n\n1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.\n2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.\n3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.\n4. Redistributions of any form whatsoever must retain the following acknowledgment: \'This product includes software developed by the contributors of kaitai_struct_formats (https://github.com/kaitai-io/kaitai_struct_formats).\'\n\nTHIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.',
  'Unlicense': 'This is free and unencumbered software released into the public domain. Anyone is free to copy, modify, publish, use, compile, sell, or distribute this software, either in source code form or as a compiled binary, for any purpose, commercial or non-commercial, and by any means. See https://unlicense.org/ for the full text.',
  'CC0-1.0': 'The author(s) dedicated the work to the public domain under the Creative Commons CC0 1.0 Universal Public Domain Dedication: https://creativecommons.org/publicdomain/zero/1.0/legalcode',
  'Apache-2.0': 'Licensed under the Apache License, Version 2.0 (see LICENSE-KaitaiStream.txt in this directory for the full text, or https://www.apache.org/licenses/LICENSE-2.0).',
};

function writeLicenses(written, index) {
  const L = [];
  L.push('# Third-party files in public/lib/kaitai/', '');
  L.push('Generated by `scripts/build-kaitai.js`. Everything in this directory that is not listed under "Own code" comes from the [Kaitai Struct](https://kaitai.io/) project. Only permissively licensed parts are included; the Kaitai Struct compiler (GPL-3.0-or-later) was only used as a build tool and is not part of this repository.', '');
  L.push('## Runtime', '');
  L.push('| File | License | Source |', '| --- | --- | --- |');
  L.push('| `KaitaiStream.js` (unmodified, v' + RUNTIME_VERSION + ') | Apache-2.0 (full text: `LICENSE-KaitaiStream.txt`) | https://www.npmjs.com/package/kaitai-struct/v/' + RUNTIME_VERSION + ' (https://github.com/kaitai-io/kaitai_struct_javascript_runtime) |', '');
  L.push('`KaitaiStream.js` contains a TypeScript helper (tslib) under the 0BSD-style notice from Microsoft Corporation, kept in the file.', '');
  L.push('## Generated parsers (`formats/`)', '');
  L.push('Each file was generated with kaitai-struct-compiler ' + COMPILER_VERSION + ' from the listed `.ksy` specification in [kaitai_struct_formats](https://github.com/kaitai-io/kaitai_struct_formats) at commit `' + FORMATS_COMMIT + '`, and is distributed under the license of that specification (`meta/license`). Every file starts with a header naming its source and license; notices found in the source are kept.', '');
  L.push('| File | License | Source |', '| --- | --- | --- |');
  for (const [name, w] of [...written].sort()) L.push('| `formats/' + name + '` | ' + w.license + ' | [' + w.rel + '](' + w.url + ') |');
  L.push('');
  L.push('## Own code (MIT, same as the rest of this repository)', '');
  L.push('`registry.js`, `structure-core.js`, `structure-worker.js`, `inflate.js` and the generated `format-index.js`.', '');
  L.push('## License texts', '');
  const used = [...new Set([...written.values()].map((w) => w.license))].sort();
  for (const lic of used) {
    L.push('### ' + lic, '');
    const files = [...written].filter(([, w]) => w.license === lic).map(([n]) => '`' + n + '`');
    L.push('Applies to: ' + files.join(', '), '');
    if (/^(MIT|BSD)/.test(lic)) L.push('Copyright (c) the contributors of the respective `.ksy` file in kaitai_struct_formats (see the linked source and its git history).', '');
    L.push(LICENSE_TEXTS[lic] || '(see https://spdx.org/licenses/' + lic + '.html)', '');
  }
  L.push('### W3C notice (png)', '');
  L.push('`formats/Png.js` derives documentation from the W3C PNG specification; the W3C notice is kept at the top of that file.', '');
  fs.writeFileSync(path.join(OUT, 'LICENSES.md'), L.join('\n'));
}

function writeReadme(index, skipped, written) {
  const R = [];
  R.push('# Kaitai Struct parsers for the Structure tab', '');
  R.push('This directory holds everything the **Structure** tab needs to identify binary file formats and show them as a field tree with byte ranges, fully offline:', '');
  R.push('- `KaitaiStream.js` - the Kaitai Struct JavaScript runtime (Apache-2.0, unmodified).');
  R.push('- `formats/*.js` - parsers generated from [kaitai_struct_formats](https://github.com/kaitai-io/kaitai_struct_formats) in debug mode (each field records its start/end offset).');
  R.push('- `format-index.js` - generated metadata: id, title, category, extensions, MIME types, license, source URL, magic bytes and the files of each format.');
  R.push('- `registry.js` - `KaitaiFormats`: list formats, load a parser on demand (`<script>` from the same origin, or `importScripts` in the worker, or `require` in Node) and `parse()`.');
  R.push('- `structure-core.js` - `StructureCore.detect(bytes, {filename})` and `StructureCore.parse(id, bytes)` -> `{ fields, errors }` in the shared Field model.');
  R.push('- `structure-worker.js` - runs detection and parsing in a Web Worker so big or hostile files cannot freeze the page (the worker is terminated after a timeout).');
  R.push('- `inflate.js` - small zlib/deflate decoder (with an output size limit) used for `process: zlib` fields in the browser and in Node.', '');
  R.push('## Rebuilding', '');
  R.push('```sh', 'scripts/build-kaitai.sh            # installs the compiler into a temp dir, clones the formats, builds', '```', '');
  R.push('The script installs `kaitai-struct-compiler` and `yaml` into a temporary directory (never into this repository) and clones kaitai_struct_formats at the pinned commit, then runs `node scripts/build-kaitai.js`. To add a format, add it to `FORMAT_LIST` in `scripts/build-kaitai.js` (with magic bytes if it has any) and rebuild. Only `.ksy` files whose `meta/license` is on the allow list (and whose imports are too) are built; others are reported as skipped. Run `npm test` afterwards (`test/structure.test.js` checks that every generated file has a permissive license entry).', '');
  R.push('Built with kaitai-struct-compiler ' + COMPILER_VERSION + ', runtime ' + RUNTIME_VERSION + ', kaitai_struct_formats @ `' + FORMATS_COMMIT + '`.', '');
  R.push('## Formats (' + index.length + ')', '');
  R.push('| Id | Title | Category | Detected by | License |', '| --- | --- | --- | --- | --- |');
  for (const f of index) {
    const magic = f.magic.length ? f.magic.map((m) => [m].concat(m.and || []).map((p) => p.bytes + '@' + p.offset).join(' + ')).join(', ') : (f.extensions.length ? 'extension only' : 'manual');
    R.push('| `' + f.id + '` | ' + f.title + ' | ' + f.category + ' | ' + magic + ' | ' + f.license + ' |');
  }
  const deps = [...written.keys()].filter((n) => !index.some((f) => f.className + '.js' === n));
  if (deps.length) R.push('', 'Dependencies (imported by the formats above, not offered on their own): ' + deps.map((d) => '`' + d.replace(/\.js$/, '') + '`').join(', ') + '.');
  // Specs in kaitai_struct_formats that can never be included because of their license.
  const excluded = [];
  (function walk(d) {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      if (e.name.startsWith('.') || e.name === '_build') continue;
      const p = path.join(d, e.name);
      if (e.isDirectory()) { walk(p); continue; }
      if (!e.name.endsWith('.ksy')) continue;
      let lic;
      try { lic = loadKsy(p).spec.meta.license; } catch (err) { lic = undefined; }
      if (!ALLOWED_LICENSES.includes(lic)) excluded.push('`' + path.relative(FORMATS, p).split(path.sep).join('/') + '` (' + (lic || 'no license') + ')');
    }
  })(FORMATS);
  if (skipped.length || excluded.length) {
    R.push('', '## Not included', '');
    for (const s of skipped) R.push('- `' + s.ksy + '`: ' + s.reason);
    if (excluded.length) R.push('- Not permissively licensed: ' + excluded.sort().join(', ') + '.');
    R.push('- Other permissively licensed specs were left out to keep the set focused (games, niche firmware, ...); add them to `FORMAT_LIST` if needed.');
  }
  R.push('', '## Licensing', '');
  R.push('See [LICENSES.md](LICENSES.md). In short: the runtime is Apache-2.0; each generated parser carries the license of its `.ksy` source (CC0-1.0, MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause-Attribution or Unlicense); the compiler (GPL-3.0-or-later) is a build tool only and is not distributed. Formats with GPL, LGPL, GFDL, CC-BY-SA, WTFPL or missing licenses in kaitai_struct_formats are not built.', '');
  R.push('`wav` uses BSD-3-Clause-Attribution: redistributions must keep the acknowledgment given in LICENSES.md.', '');
  fs.writeFileSync(path.join(OUT, 'README.md'), R.join('\n'));
}

main().catch((e) => { console.error(e); process.exit(1); });
