# Decoder module contract

The APDU / card-data decoder is split into one **core** plus several **domain modules**. Each lives in its own file under `public/lib/`, is plain ES2020 JavaScript with **no dependencies and no build step**, and works both in the browser (loaded with `<script>`) and in Node (`require`). Tests use `node:test` and live in `test/`.

Files:

| File | Owner | Global (browser) |
| --- | --- | --- |
| `public/lib/codec.js` | existing | `Codec` (hexToBytes, bytesToHex, decodeTlv, ...) |
| `public/lib/decode-util.js` | existing | `DecodeUtil` (field, bitmap, bitmapField, bcd, cn, ascii, uint, bcdDate, matchPattern, shiftPos, stripPos) |
| `public/lib/dec-core.js` | ISO 7816 core agent | `Decoder` |
| `public/lib/dec-emv.js` | EMV agent | pushes onto `DecoderModules` |
| `public/lib/dec-gp.js` | GlobalPlatform agent | pushes onto `DecoderModules` |
| `public/lib/dec-14443.js` | ISO 14443 agent | pushes onto `DecoderModules` |
| `public/lib/dec-c8.js` | EMV Kernel 8 | pushes onto `DecoderModules` (after `dec-emv.js`, whose helpers it reuses) |
| `public/lib/emv-oda.js` | EMV agent | `EmvOda` (used by `dec-emv.js` `annotate`; needs `rsa.js`, `ecc.js`, `hashes.js`) |
| `public/lib/capk-store.js` | UI | `CapkStore` (stored CA public keys, import / export) |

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
  offset?: number         // optional explicit position: first byte, absolute within the decoded root
  length?: number         // optional explicit position: number of bytes
  id?: string             // optional link target: unique within one decode result (one rendered tree)
  link?: { to: string, label?: string }   // optional link to the field whose id is `to`
}
```

**Links.** A field may carry `id` (unique within the fields given to one `FieldTree.render`) and another field may point at it with `link: { to, label }`. `public/lib/fieldtree.js` renders the link as a small button in the field's row (visible text = `label` without a leading arrow, e.g. `→ exchange #5` shows "exchange #5"; accessible name "Go to exchange #5"). Activating it (click, or Enter on the focused tree item, which then carries `aria-keyshortcuts="Enter"`) expands the target's ancestors and selects, scrolls to and focuses the target, firing `onSelect` so its bytes are highlighted like any selection. The target row then shows a "Back" button, and Alt+Left on the tree goes back (a stack of 50). The buttons have `tabindex="-1"`, so the tree keeps its single Tab stop; tree items of fields with an id carry `data-field-id`. A link to an id that is not in the tree is shown as plain text "… (not in this view)". API: `t.byId(id)`, `t.follow(field)`, `t.back()`. Ids and links are plain data: only set them where the target is in the same result (a trace decode), never in a tag `decode` (it does not know where it ends up).

Ids assigned by the core in `decodeTrace`: `exchange-N` for command N's root field and `exchange-N-response` for its response. `dec-emv.js` adds, per application (SELECT) and GET PROCESSING OPTIONS: `afl-S` on the AFL field (`94`, format 1 or 2 / template 77; S counts the GPOs with an AFL in the trace), `afl-S-eE-rR` on the field of record R of AFL entry E, and `afl-S-x-SFI-R` on records read but not listed in the AFL. For the payment system directories: `ppse-D` on the directory of the D-th successful SELECT PPSE (`2PAY.SYS.DDF01`; the `BF0C` field of its FCI) and `ppse-D-eK` on its K-th entry (`61`); `pse-D` on the "PSE directory" field added to the D-th successful SELECT PSE (`1PAY.SYS.DDF01`) response and `pse-D-eK` on the K-th entry of its directory records (counted across the records in trace order).

**Byte positions.** The UI (`field-offsets.js`) finds each child's `hex` inside its parent's `hex` to compute byte offsets. That is unambiguous for children listed in order and contiguous, but can land on the wrong place when bytes repeat (e.g. a search string equal to P1-P2) or when a field's `hex` is not the input bytes (e.g. converted values). In those cases set `offset` and `length` explicitly: they are **absolute within the root field returned by the top-level call** (`decodeCommand`, `decodeAs`, ...; for a command the data field starts at 5, or 7 with extended length). Fields carrying both numbers are not searched; their children are still searched inside their `hex`, starting at `offset`.
Only decoders that know their absolute position may set them (command decoders, stand-alone decoders). A tag `decode` only sees the value bytes, so it must not set them. A decoder that embeds another decode's output must move the positions with `U.shiftPos(field, delta)` when it knows where the embedded bytes start, or remove them with `U.stripPos(field)` (both in `decode-util.js`).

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

  // Contactless kernel modules (dec-c2.js ... dec-c8.js): see "Kernel modules" below.
  kernel?: '3',                     // optional: the kernel this module is for (listed in the UI even without kernelTags)
  kernelName?: 'EMV Contactless Book C-3',   // optional: tooltip in the UI kernel select
  // Tags whose meaning depends on the kernel (e.g. AIP '82' in Kernel 8).
  // kernelTags[kernelId][tag] = tag definition. Used instead of `tags` when that kernel is in effect
  // (after contextTags). While the kernel is unknown the generic meaning is shown and the core adds a
  // note "In Kernel 8: <name> = <value> (<source>)." for each kernel-specific alternative.
  kernelTags?: { '8': { '82': { name: 'Application Interchange Profile', decode } } },
  // Kernel in effect, from trace context or data: return a kernel number as a string ('8', '2') or null.
  // Return a kernel only when confident; null lets the next module and then the core detector decide.
  // info = { history: cmd[] (entries carry the response bytes as non-enumerable `response` in traces),
  //          command: cmd | null, data: Uint8Array | null (response data without SW, or a TLV string) }
  detectKernel?: (info) => string | null,

  // Commands this module knows. Matching: ins equal, and cla class matches:
  //   'iso' = CLA b8 == 0 (interindustry), 'proprietary' = CLA b8 == 1, 'any'.
  // When several modules match, the core prefers the higher match() score (see below), then the more
  // specific cla class, then module order. The INS field note lists the other candidates ("Also: ...").
  commands: [
    {
      ins: 0xA8, cla: 'proprietary', name: 'GET PROCESSING OPTIONS', source: 'EMV Book 3 6.5.8',
      // Optional finer matching on the parsed command (P1/P2, data, trace history).
      //   false          -> this definition does not apply (it is not listed as an alternative)
      //   true / number  -> applies; the number is a specificity score (true = 1)
      //   anything else  -> applies with score 0 (same as having no match function); a throw counts as 0
      // The core ranks candidates by score, then CLA class specificity, then module order.
      match?: (cmd, ctx) => number | boolean,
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
  kernel: string | null                          // contactless kernel in effect ('8', '2', ...) or null when unknown / Generic
  kernelBasis: string | null                     // how it was found: 'option', 'module', 'ppse', 'rid' (heuristic), 'generic' or null
  history: cmd[]                                 // previous commands of a trace (parsed), most recent last; [] outside traces.
                                                 // Set for match(), decode() and decodeResponse(). Up to 64 entries.
}
```

`cmd.history` holds the same array (non-enumerable, so it is not serialised). `decodeTrace` fills it; callers can pass it with `parseCommand(bytes, { history })` / `decodeCommand(bytes, { history })`, where entries are parsed commands or command bytes / hex.

Examples of `match` in the modules: EMV `COMPUTE CRYPTOGRAPHIC CHECKSUM` only for 80 2A 8E 80 (other 80 2A go to GP SCP11 PSO); 80 CA GET DATA goes to GP for GP objects (0066, 00E0, 9F7F, ...), to EMV for EMV objects (9F36, 9F17, DFxx, BF0C, ...) and otherwise to the generic ISO GET DATA; GP `EXTERNAL AUTHENTICATE` scores highest right after an INITIALIZE UPDATE (`ctx.history`, GET RESPONSE skipped) or with CLA 84 + 16 data bytes; EMV `EXTERNAL AUTHENTICATE` applies to CLA 00 with P1 = P2 = 00 and 8-16 bytes of Issuer Authentication Data.

In your own unit tests build a small stand-in `ctx` (or, if `dec-core.js` exists by then, `require('../public/lib/dec-core.js').create([yourModule])`), so you are not blocked on other agents.

## Core API (`dec-core.js`)

```js
const Decoder = require('./dec-core.js');      // browser: window.Decoder
const d = Decoder.create(modules);             // browser default: Decoder.create(self.DecoderModules)
d.decodeCommand(bytes, opts?)    -> Field      // opts: { history: cmd[] | hex[] }
d.decodeResponse(bytes, cmd?)     -> Field
d.decodeTrace(text, opts?)        -> Field[]   // multi-line trace, pairs commands with responses
d.decodeTrace(entries, opts?)     -> Field[]   // pre-extracted log entries (see below)
d.describeTlv(bytes, parentTag?, opts?) -> Field[]   // opts.kernel: '8' | 'C-8' | '2' | 'generic' | 'auto' (default: detect from the data)
d.describeElement(tag, value, parentTag?, opts?) -> Field   // opts.kernel as describeTlv (no detection without it)
d.detectKernel({ history?, command?, data? }) -> string | null
d.detectKernelInfo({ history?, command?, data? }) -> { kernel, basis: 'module' | 'ppse' | 'rid' | null, by? }
d.kernels()                       -> [{ id: '8', name: 'C-8', module, title }]   // kernels the loaded modules define
d.decodeAs(name, bytes, opts?)    -> Field     // opts.kernel as describeTlv
d.decodeAuto(bytes, opts?)        -> Field     // best guess; opts.kernel as describeTlv
d.listDecoders()                  -> [{ id, name }]   // for the UI mode selector (includes core ones: 'command', 'response', 'tlv', 'atr', ...)
d.parseCommand(bytes, opts?)      -> cmd        // opts as decodeCommand; insName/moduleId use match() ranking
d.findCommands(cla, ins)          -> [{ moduleId, name, cla, score }]   // CLA/INS only
d.findCommands(cmdBytes, opts?)   -> [{ moduleId, name, cla, score }]   // ranked with match()
```

### CA public keys and the `annotate` hook

`decodeTrace(input, opts)` and `describeTlv(bytes, undefined, opts)` take `opts.capk = (rid, index) => key | null` (the key model of `public/lib/capk-store.js`: `{ rid, index, type: 'rsa' | 'ecc', modulus, exponent, suite, pub, label, expiry, expired, checksumStatus }`) and `opts.now` (a `Date`, for expiry checks; default today). With `opts.capk` the core calls every module's optional hook after the whole input is decoded:

```js
annotate(info, { capk, now, kernel }) -> Field | null
// info = { kind: 'trace', exchanges: [{ n, cmd, cmdField, resp /* bytes incl. SW */, respField }], fields }
//      | { kind: 'tlv', bytes, fields }
```

The hook may add child fields to `info.fields` (without byte positions) and returns a summary root field or null. A trace's summary goes first, a TLV string's last. `dec-emv.js` implements it with `public/lib/emv-oda.js` (offline data authentication: issuer / ICC certificates, SDA, DDA, CDA, fDDA, XDA). Without `opts.capk` nothing changes.

### The `linkTrace` hook

```js
linkTrace(info) -> void
// info = { kind: 'trace', exchanges: [{ n, cmd, cmdField, resp, respField }], fields }
```

Called by `decodeTrace` for every module that has it, always (no `opts.capk` needed), after the whole trace is decoded and before `annotate`. It may add child fields (without byte positions), change values / notes / severity of decoded fields and set `id` / `link` (see "Links"). A throw becomes an error field "Trace links". `dec-emv.js` uses it for the AFL and the PPSE / PSE directory (AFL sessions from `EmvOda.gatherTrace`, which also lists every READ RECORD attempt in `reads`):

- AFL field value: `4 entries, 7 records, 3 for ODA; 6 of 7 read, missing: SFI 3 record 1; read but not in the AFL: SFI 4 record 1`, `warn` when a record is missing. Each AFL entry has one child per record (`decAfl` makes them, also outside traces: "SFI 1 record 2" = "used for offline data authentication: yes"); in a trace their value adds "— read in exchange #N (READ RECORD 00 B2 02 0C, 9000 OK)" with a link to `exchange-N`, or "— not read in this trace" (`warn`). A child "Records read but not listed in the AFL" lists the others, linked to their exchange.
- Each READ RECORD command and response (SFI reads, P2 = SFI << 3 | 4) after a GPO with an AFL gets a child "AFL": "entry 2 (SFI 2, records 1–3), record 1 is for offline data authentication" with a link to that AFL record, or "not listed in the AFL"; the note gives the card's SW (a listed record that the card does not return is a `warn`), a re-read and a read out of AFL order.
- If no decoder produced a `94` field for the GPO response (a kernel module that rejects format 1), an AFL decode is added to the response for the links.

`dec-emv.js` also links the PPSE / PSE directory entries to the SELECT by AID exchanges (no `emv-oda.js` needed). A SELECT answered with 61XX counts with its GET RESPONSE continuation (the FCI is in the GET RESPONSE response; the links go to the SELECT command).

- Directory entry `61` (also outside traces, from the tag decoder): value `A0000000041010 (Mastercard Credit/Debit), "MASTERCARD", priority 1, cardholder confirmation required, Kernel 2 (Mastercard), extended selection 01` (AID 4F or DDF 9D, label 50, preferred name 9F12, priority indicator 87, kernel identifier 9F2A, extended selection 9F29); `warn` without 4F / 9D. In a trace the value starts with `Entry K: ` and the entry gets a child "Selection": "selected in exchange #N (SELECT 00 A4 04 00, 9000 OK)" (", by partial name …", ", with Extended Selection", " via GET RESPONSE in exchange #M") with a link to `exchange-N`, "SELECT failed in exchange #N (…, 6A82 file or application not found)" (`warn`), or "not selected in this trace"; the note lists further selections (and, for a PSE, the record the entry is in).
- Directory summary (the PPSE's `BF0C`, a "PPSE directory" child of the response when it has none, or the "PSE directory" child of the SELECT PSE response): `3 entries; selected: entry 1 (A0000000041010); SELECT failed: entry 2 (6A82); not selected: 3; candidates by priority: entry 1 (priority 1), entry 2 (priority 2), entry 3 (no priority); selected but not listed: A0000000250104 (exchange #4)`; a PSE adds `in 2 records of SFI 1` and one linked child per entry. Each READ RECORD of the PSE directory SFI (from `88`, until the first application SELECT) gets a child "PSE directory" ("record 1 of the directory (SFI 1): 2 entries (entry 1, entry 2)", or the SW, 6A83 = end of the directory) linked to `pse-D`.
- Each SELECT by AID after a directory (command and its final response) gets a child "Directory entry" for the latest directory: "entry K of the PPSE in exchange #1: …" linked to the entry, for an exact AID match, the ADF name + Extended Selection (9F29), or a partial name (the entry's AID starts with the selected name; SELECT NEXT, P2 = 02, takes an entry the earlier selections of that name did not return, or the DF name 84 the card returned); "no further entry: …" for a SELECT NEXT after all matching entries; "not listed in the PPSE / PSE in exchange #N" (a terminal-list selection) linked to the directory; "no directory: SELECT PPSE in exchange #N failed (6A82 …)" linked to that exchange. Selections count only for the directory before them: a new SELECT PPSE / PSE starts a new directory.

### Trace entries

`decodeTrace` also takes an array of entries, as produced by `TraceLog.cardEntries(TraceLog.extract(text), channels)` (reader / driver logs, `public/lib/trace-log.js`) or `Trace14443.extract(csv).entries` (frame captures):

```js
{ line, label, channel?, dir: 'C' | 'R' | null, hex, error?, as?, note?, responseTimeUs? }
```

Contactless kernel: `decodeCommand` / `parseCommand` / `decodeTrace` take `opts.kernel` (and `decodeResponse(bytes, cmd, opts)` a third argument); without it the kernel is detected (see "Kernel modules"). `decodeTrace` keeps each response on its history entry (non-enumerable `response`), so detection can use the PPSE Kernel Identifier (`9F2A`) of the selected AID.

### Kernel modules

A contactless kernel module (`dec-c2.js` ... `dec-c8.js`; `dec-c8.js` is the reference) is an ordinary module that also has `kernelTags` (and optionally `kernel`, `kernelName`, `detectKernel`). `dec-emv.js` keeps the generic EMV (contact, Book 3 / Book 4) meaning of every tag; a kernel module overrides only the tags its kernel codes differently, under `kernelTags[id]`, and adds its own kernel-only tags to `tags`.

- **Kernel in effect**, in order: `opts.kernel` (`'2'` ... `'8'`, `'C-3'`, `'Kernel 5'`, or `'generic'` = Generic EMV: no overrides and no notes); the enclosing decode (a response inherits its command's kernel); each module's `detectKernel(info)` in module order (a module answers only when confident, e.g. its own kernel-only data objects or commands); then the core detector.
- **Core detector** (all kernels): the PPSE directory entry (`61`) of the selected AID with a Kernel Identifier `9F2A` (international kernels, short ID 1-63); else, for an AID selected outside a contact PSE (`1PAY.SYS.DDF01`), the RID: `A000000004` → 2, `A000000003` → 3, `A000000025` → 4, `A000000065` → 5, `A000000152` → 6, `A000000333` → 7. The RID mapping is a heuristic (a card can carry another kernel's AID, and a contact trace does not use a contactless kernel), so a tag decoded with a kernel override found this way gets the note "the kernel was assumed from the RID of the selected AID (a heuristic …)". For a TLV string without a trace: a single kernel in `9F2A`, else a single RID in `4F` / `84`.
- **Kernel unknown**: the generic meaning, plus "In Kernel N: <name> = <value> (<source>)." for each loaded module that defines the tag under `kernelTags[N]`. Only loaded modules are listed.
- **UI**: the *Kernel* select of the APDU / Card and TLV tabs lists Auto, Generic EMV and `d.kernels()` (each kernel whose module is loaded), and passes the choice as `opts.kernel`.
- Commands: a kernel's commands use `match(cmd, ctx)` with `ctx.kernel` (see `dec-c8.js` `matchK8`: best in its kernel, an "Also:" alternative when unknown, excluded in another kernel).

- `dir: 'C'` / `'R'` entries are paired exactly like trace lines (61XX chaining, `ctx.history`). A command followed by another command gets a "Response N: no response" warning field instead of being paired with the later response; so does a command left open at the end.
- An entry with `as` is decoded with `decodeAs(as, bytes)` (`'auto'` = `decodeAuto`), as is one with no direction; neither affects the pairing. `as: null` means "do not decode": the entry is listed with its `note`.
- Every field from an entry gets a note starting with its source, `Line 412 · pTxBuffer.`, then the entry's `note` and, with `responseTimeUs`, "Card responded in 11 ms.". The entry is kept on the field as the non-enumerable `traceEntry`.
- `hex` may contain X mask nibbles. `opts.unmask(hex, 'command' | 'response' | 'auto') -> { hex, masks }` turns them into bytes (`Masked.unmask` from `public/lib/masked.js`), `opts.mark(field, masks)` marks the decoded fields (`Masked.markFields`: value prefixed "Masked: ", severity `warn`, note "Masked in the log (X); N of M bytes shown, padded for decoding"), and `opts.notice(masks)` gives a top-level warning field put first (`Masked.notice`). Text traces accept X nibbles too when `opts.unmask` is given. Without `unmask`, X is read as 0.

ATR (`decodeAs('atr', ...)`): TS = 3B direct; TS = 3F inverse convention, decoded as given when consistent (readers usually report converted bytes), otherwise the bytes after TS are converted (bit order reversed and complemented) if that gives a consistent ATR; TS = 03 is a raw inverse-convention stream and every byte is converted. When bytes were converted the root has `converted` (hex) and a "Converted ATR" child, and children carry explicit `offset`/`length` pointing at the input bytes.

## Rules

- Be accurate to the specifications (ISO/IEC 7816-3/-4, ISO/IEC 14443-3/-4, GlobalPlatform Card Spec 2.3.x, EMV 4.4 Books 1-4, EMV Contactless Books C-2 ... C-8). EMV data elements in `dec-emv.js` carry the Book 3 Annex A1 length rules; values outside them, or digits / characters that do not fit the format (n, cn, a, an, ans), give a `warn` with the rule in the note, never an error. Where you are unsure of a meaning, say "RFU" or "proprietary" rather than invent one, and put the spec section in `source`/`note`.
- Uppercase hex everywhere. Tags as uppercase hex strings.
- Only edit the files you own plus your own `test/dec-<id>.test.js`. Don't touch `codec.js`, `decode-util.js`, `server.js` or anything in `public/` that isn't yours. If you need a helper in `decode-util.js`, put a local one in your module instead.
- `node --test test/*.test.js` must pass.
