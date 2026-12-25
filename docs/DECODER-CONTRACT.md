# Decoder module contract

The APDU / card-data decoder is split into one **core** plus several **domain modules**. Each lives in its own file under `public/lib/`, is plain ES2020 JavaScript with **no dependencies and no build step**, and works both in the browser (loaded with `<script>`) and in Node (`require`). Tests use `node:test` and live in `test/`.

Files:

| File | Owner | Global (browser) |
| --- | --- | --- |
| `public/lib/codec.js` | existing | `Codec` (hexToBytes, bytesToHex, decodeTlv, ...) |
| `public/lib/decode-util.js` | existing | `DecodeUtil` (field, bitmap, bitmapField, bcd, cn, ascii, uint, bcdDate, matchPattern) |
| `public/lib/dec-core.js` | ISO 7816 core agent | `Decoder` |
| `public/lib/dec-emv.js` | EMV agent | pushes onto `DecoderModules` |
| `public/lib/dec-gp.js` | GlobalPlatform agent | pushes onto `DecoderModules` |
| `public/lib/dec-14443.js` | ISO 14443 agent | pushes onto `DecoderModules` |

Read `public/lib/codec.js` and `public/lib/decode-util.js` first; use their helpers rather than re-implementing hex/BCD/bitmap code.

## UMD wrapper for a domain module

```js
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory(require('./codec.js'), require('./decode-util.js'));
  } else {
    (root.DecoderModules = root.DecoderModules || []).push(factory(root.Codec, root.DecodeUtil));
  }
})(typeof self !== 'undefined' ? self : this, function (Codec, U) {
  'use strict';
  return { id: 'emv', /* ... */ };
});
```

## Field model (output of every decoder)

```
Field {
  name: string            // "CLA", "P1", "Terminal Verification Results"
  tag?: string            // hex tag, for TLV data elements
  hex?: string            // raw bytes, uppercase hex, no spaces
  value?: string          // human readable value
  note?: string           // extra explanation / spec reference
  severity?: 'info' | 'warn' | 'error'
  bits?: BitRow[]         // from U.bitmap / U.bitmapField
  children?: Field[]
}
```

Use `U.field(name, bytes, value, extra)` and `U.bitmapField(name, bytes, spec)`. Never throw on malformed card data: return a field with `severity: 'error'` and a clear `note`, and keep decoding what you can.

## Domain module shape

```js
{
  id: 'emv' | 'gp' | 'iso14443',

  // Data element dictionary, keyed by uppercase hex tag.
  tags: {
    '9F33': {
      name: 'Terminal Capabilities',
      format: 'b',            // 'b' binary | 'n' BCD numeric | 'cn' compressed numeric | 'an' | 'ans' | 'date' (YYMMDD) | 'time' (HHMMSS)
      source?: 'EMV Book 3',  // short spec reference
      decode?: (bytes, ctx) => Partial<Field>   // value, note, bits, children; omit name/tag/hex (core adds them)
    },
  },

  // Tags whose meaning depends on the parent constructed tag (e.g. inside FCP '62' or GET STATUS 'E3').
  // contextTags[parentTag][tag] = tag definition as above. Checked before `tags`.
  contextTags: { 'E3': { '9F70': { name: 'Life Cycle State', decode } } },

  // Commands this module knows. Matching: ins equal, and cla class matches:
  //   'iso' = CLA b8 == 0 (interindustry), 'proprietary' = CLA b8 == 1, 'any'.
  // When several modules match, the core prefers the more specific cla class, then module order.
  commands: [
    {
      ins: 0xA8, cla: 'proprietary', name: 'GET PROCESSING OPTIONS', source: 'EMV Book 3 6.5.8',
      // Fields describing P1, P2 and the command data (core already adds CLA/INS/Lc/Le fields).
      decode?: (cmd, ctx) => Field[],
      // Fields describing the response data (not the SW). Return null to let the core fall back to generic TLV.
      decodeResponse?: (data, sw, cmd, ctx) => Field[] | null,
      // Optional, extra meaning for status words for this command, e.g. { '6985': 'Card blocked' }.
      statusWords?: { [swPattern]: string },
    },
  ],

  // Module-wide status word table. Keys are 4 hex digits; 'X' is a wildcard nibble ('63CX', '61XX').
  statusWords: { '6A82': 'File or application not found' },

  // Named stand-alone decoders, selectable from the UI by name, e.g. 'atqa', 'sak', 'ats', 'iso8583-bitmap'.
  decoders: {
    atqa: { name: 'ATQA (ISO 14443-3)', decode: (bytes, ctx) => Field,
            detect?: (bytes) => number /* 0..1 confidence for auto mode */ },
  },
}
```

`cmd` (parsed command passed to decode / decodeResponse):

```
{ bytes, cla, ins, p1, p2, lc, data: Uint8Array, le /* number|null, 256 / 65536 for 00 */, case: '1'|'2S'|'3S'|'4S'|'2E'|'3E'|'4E',
  insName, moduleId, secureMessaging: bool, logicalChannel: number }
```

`ctx` (passed to every decode function, built by the core):

```
{
  Codec, U,
  describeTlv(bytes, parentTag?) => Field[]     // BER-TLV decode + names + interpretation using every module; never throws
  lookupTag(tag, parentTag?) => tagDef | null
  describeElement(tag, valueBytes, parentTag?) => Field   // one data element by tag
  decodeCommand(bytes) => Field                  // full command APDU decode
  decodeResponse(bytes, cmd?) => Field           // full response APDU decode (data + SW)
  decodeAs(name, bytes) => Field                 // run a named decoder from any module
  command?: cmd                                  // set when decoding a response to a known command
}
```

In your own unit tests build a small stand-in `ctx` (or, if `dec-core.js` exists by then, `require('../public/lib/dec-core.js').create([yourModule])`), so you are not blocked on other agents.

## Core API (`dec-core.js`)

```js
const Decoder = require('./dec-core.js');      // browser: window.Decoder
const d = Decoder.create(modules);             // browser default: Decoder.create(self.DecoderModules)
d.decodeCommand(bytes)            -> Field
d.decodeResponse(bytes, cmd?)     -> Field
d.decodeTrace(text)               -> Field[]   // multi-line trace, pairs commands with responses
d.describeTlv(bytes, parentTag?)  -> Field[]
d.describeElement(tag, value)     -> Field
d.decodeAs(name, bytes)           -> Field
d.decodeAuto(bytes)               -> Field     // best guess
d.listDecoders()                  -> [{ id, name }]   // for the UI mode selector (includes core ones: 'command', 'response', 'tlv', 'atr', ...)
d.parseCommand(bytes)             -> cmd
```

## Rules

- Be accurate to the specifications (ISO/IEC 7816-3/-4, ISO/IEC 14443-3/-4, GlobalPlatform Card Spec 2.3.x, EMV 4.4 Books 1-4, EMV Contactless Books C-2/C-3). Where you are unsure of a meaning, say "RFU" or "proprietary" rather than invent one, and put the spec section in `source`/`note`.
- Uppercase hex everywhere. Tags as uppercase hex strings.
- Only edit the files you own plus your own `test/dec-<id>.test.js`. Don't touch `codec.js`, `decode-util.js`, `server.js` or anything in `public/` that isn't yours. If you need a helper in `decode-util.js`, put a local one in your module instead.
- `node --test test/*.test.js` must pass.
