# Data Format Converter

**Offline data format converter, hex editor and EMV / APDU / TLV decoder that runs in your browser.** Self-hosted with one Docker command, no dependencies, and your data never leaves your machine.

Data format converter via web based applications that can be deployed via local containers, totally offline.

Paste hex, Base64, binary, text, JSON or XML, or drop in a file. The app converts it between formats, edits it as bytes, compares it, or decodes it field by field:

- **Smart card and payment data:** ISO 7816 APDU commands and responses, EMV contact and contactless traces (Books 1–4, A, B, Kernels C-2 to C-8), BER-TLV, GlobalPlatform, ISO 14443, ISO 8583 messages, and EMV offline data authentication with your own CA public keys.
- **Encodings and files:** hex, Base64, Base32, percent-encoding, UTF-8 / UTF-16 / EBCDIC text, line endings, gzip, CBOR, MessagePack, ASN.1 / X.509 certificates, ZIP / 7z / TAR archives and 76 binary file formats.
- **Test cryptography:** hashes (SHA-2, SHA-3, SM3), AES, TDES, SM4, CMAC and retail MAC, RSA, ECDSA, EC-SDSA and SM2, plus EMV cryptograms, session keys and PIN blocks.

New here? Read the **[user guide](docs/USER-GUIDE.md)**, a step-by-step tour of every tool with screenshots.

![APDU trace decoded field by field](docs/screenshots/apdu-trace.png)

## Contents

- [User guide](docs/USER-GUIDE.md)
- [Quick start](#quick-start)
- [What's in the app](#whats-in-the-app)
- [Conversions](#conversions)
- [Card and payment decoders](#card-and-payment-decoders)
- [Other decoders](#other-decoders)
- [Crypto](#crypto)
- [Archives](#archives)
- [Install as an app / offline](#install-as-an-app--offline)
- [Configuration](#configuration)
- [Security](#security)
- [API](#api)
- [Development](#development)
- [License](#license)

## Quick start

With Docker (images for linux/amd64 and linux/arm64):

```sh
docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/jaloonz/dataformatconverter:latest
# or from Docker Hub
docker run --rm -p 127.0.0.1:8080:8080 docker.io/jaloonz/dataformatconverter:latest
```

Then open http://localhost:8080.

Or with Node.js 22 or later (there are no npm dependencies):

```sh
npm start            # http://localhost:8080
```

Binding to `127.0.0.1` keeps the app private to your machine. Use `-p 8080:8080` to share it on your network.

## What's in the app

| Tab | What it does |
| --- | --- |
| **Convert** | Shows the same bytes as hex, Base64, binary, UTF-8 text and JSON. Also Base32, Base64url, percent-encoding, gzip / zlib / deflate and CBOR / MessagePack. Auto-detects the input format. |
| **Text** | Converts character encodings (UTF-8/16/32, ASCII, Latin-1, Latin-9, Windows-1252, CP437, EBCDIC 037 / 1047) with BOM handling, and detects and converts line endings (CRLF / LF / CR). Invalid bytes are listed with their offsets. |
| **Hex editor** | Overwrite and insert modes, undo/redo, range selection, copy as hex / C / Java / Python / Base64 / hexdump, checksums and hashes (CRC, Adler-32, MD5, SHA), and a data inspector (integers, floats, BCD, dates, GUID). |
| **Diff** | Binary diff (side-by-side hex) or text diff (side by side or unified, with changed words marked and a unified diff to copy). Both detect moved blocks. |
| **APDU / Card** | Decodes commands, responses, traces, reader logs and frame captures, bit by bit. See [Card and payment decoders](#card-and-payment-decoders). |
| **EMV crypto** | DES / TDES / AES, MACs and CMAC, KCVs, EMV key derivation, ARQC / ARPC, PIN blocks and CVV, for **test keys only**. Keys are never stored or sent. |
| **Crypto** | Hashes, encryption, MACs and signatures on typed data, the whole buffer, the hex editor selection or an offset and length, with the result usable as the buffer or written back over the range. See [Crypto](#crypto). For **test keys only**. |
| **TLV** | BER-TLV decoder with tag names, and an encoder that builds TLV from JSON. |
| **Structure** | Recognises file formats by their magic bytes and parses them with [Kaitai Struct](https://kaitai.io/) (76 formats: images, archives, executables, file systems, captures, fonts and more). |
| **Archive** | Opens ZIP (including ZIP64), 7z, TAR, TAR.GZ / TGZ and gzip: lists the entries, checks CRCs, extracts single files or everything, and browses archives nested inside archives. Creates ZIP, TAR, TAR.GZ, gzip and 7z from your files. |
| **ASN.1** | Certificates, keys, CSRs and CRLs in PEM, DER or BER, with a summary, fingerprints and DER warnings. |
| **JSON / XML** | Format, minify and validate JSON or XML (detected from the content), with a tree view that jumps to the text. JSON keeps big numbers and duplicate keys exactly as written; XML entities from a DOCTYPE are never expanded. |
| **Download** | Saves the bytes as a file (attachment) or opens them in a new tab (inline). Built in the browser by default; a server mode is also available. |

Across the app:

- **Outline and links:** the APDU / Card, TLV, JSON / XML, Archive, Structure and ASN.1 tabs have an outline panel (a drawer on phones) to jump around the decoded data; an APDU trace is grouped by phase (PPSE, SELECT, GPO, records by SFI, GENERATE AC, …) with warning badges. Decoded fields link to each other: AFL records to the READ RECORD that read them, PPSE / PSE entries to the SELECT of that AID, and back (Alt+Left). Right-click, long-press or Shift+F10 on a field for Copy value, Copy path and more.
- **Byte highlighting:** click a decoded field to highlight its bytes in the hex pane, or hover a byte to see its field.
- **Drop or paste a file anywhere:** the app reads it locally and opens it in the best-fitting tab.
- **History (off by default):** remembers your last 20 inputs in this browser only. EMV crypto and Download are never recorded.
- **Accessible:** keyboard-operable tabs, linkable `#tab` URLs, labelled controls, WCAG AA contrast in light and dark mode.

### Screenshots

| | |
| --- | --- |
| **Convert**: one input, every representation<br>![Convert](docs/screenshots/convert.png) | **Hex editor**: overwrite/insert modes, undo, paging<br>![Hex editor](docs/screenshots/hex-editor.png) |
| **APDU / Card**: bitmaps decoded bit by bit (TVR)<br>![TVR bitmap](docs/screenshots/apdu-bitmap.png) | **APDU / Card**: GlobalPlatform secure channel<br>![GlobalPlatform](docs/screenshots/apdu-globalplatform.png) |
| **TLV**: named tag tree, JSON round trip<br>![TLV](docs/screenshots/tlv.png) | **JSON**: lossless format/minify with warnings<br>![JSON](docs/screenshots/json.png) |
| **Structure**: Kaitai Struct file format parsing with byte highlighting<br>![Structure](docs/screenshots/structure-elf.png) | **Download**: inline or attachment<br>![Download](docs/screenshots/download.png) |
| **Text**: encodings and line endings<br>![Text](docs/screenshots/text.png) | **Diff**: text diff with a moved block<br>![Diff](docs/screenshots/diff-text.png) |

## Conversions

Rows are the input format and columns the output. ⇄ means both directions with nothing lost, → means one way only, and — means not applicable.

| From \ To | Hex | Binary | Base64 / Base64url | UTF-8 text | JSON (pretty / minified) | BER-TLV (tree) | File download |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Hex** | — | ⇄ | ⇄ | ⇄ | ⇄ ¹ | → decode | → |
| **Binary** (`0`/`1`, 8 bits per byte) | ⇄ | — | ⇄ | ⇄ | ⇄ ¹ | → decode | → |
| **Base64 / Base64url** | ⇄ | ⇄ | — | ⇄ | ⇄ ¹ | → decode | → |
| **UTF-8 text** | ⇄ | ⇄ | ⇄ | — | ⇄ ¹ | → decode | → |
| **JSON** | ⇄ | ⇄ | ⇄ | ⇄ | ⇄ (format ⇄ minify) | — | → |
| **TLV JSON structure** ² | → encode | → | → | — | — | ⇄ (tree → JSON → TLV) | → |
| **Kaitai Struct formats** (PNG, ZIP, ELF, PE, pcap, SQLite, …) | → (hex pane) | — | — | — | — | → decode into a structure tree | → |
| **Local file** (any type) | → | → | → | → | → ¹ | → decode | ⇄ (re-download) |

¹ Only when the bytes are valid UTF-8 JSON. JSON is reformatted from its tokens, so big numbers (`12345678901234567890`), `1.0`, escapes and duplicate keys are kept exactly. Duplicate keys and numbers JavaScript would round are reported.
² `[{"tag":"6F","children":[{"tag":"84","value":"A0000000031010"},{"tag":"50","text":"VISA"}]}]`; see [TLV encoder format](#tlv-encoder-format).

More encodings in the Convert tab (choose them as the input format, or in the **Encode as** pane for output):

| Encoding | Input (→ bytes) | Output (bytes →) | Notes |
| --- | --- | --- | --- |
| **Base32 / Base32hex** (RFC 4648 §6/§7) | ⇄ | ⇄ | Case-insensitive, padding optional |
| **Base64url** (RFC 4648 §5) | ⇄ | ⇄ | Unpadded output by default |
| **Percent-encoding** (RFC 3986) | ⇄ | ⇄ | Everything except `A-Z a-z 0-9 - . _ ~` becomes `%XX`; optional form encoding (`+` is a space) |
| **gzip / zlib / raw deflate** (RFC 1952 / 1950 / 1951) | → decompress | → compress | Header fields and checksums checked, concatenated members; output capped at 64 MiB |
| **CBOR** (RFC 8949) | → JSON view | JSON → CBOR | Tags as `{"tag": n, "value": …}`, byte strings as `"h'…'"`, bignums and 64-bit integers exact, indefinite lengths |
| **MessagePack** | → JSON view | JSON → MessagePack | Ext types as `{"ext": type, "data": "hex"}`, timestamps decoded, int64 / uint64 exact |

Input formats are detected automatically, or you can choose one by hand. When short input is ambiguous (for example `cafe` could be hex or text), the candidates are shown as buttons with confidences so you can pick one. Hex input may contain spaces, `:`, `,`, `-`, newlines and `0x` prefixes.

## Card and payment decoders

All decoding is one way (bytes to fields). Where a meaning is proprietary to a payment scheme or depends on the spec edition, it is labelled RFU or proprietary rather than guessed. Treat the output as an aid, not a certified reference.

### Smart card and contactless

| Area | Specification | What is decoded |
| --- | --- | --- |
| Command APDU | ISO/IEC 7816-4 | CLA (chaining, secure messaging, logical channels, proprietary class), INS names, P1/P2 per command, Lc/Le for every case including extended length |
| Response APDU | ISO/IEC 7816-4 | Every status word (`61XX`, `63CX`, `6CXX` with values), and response data in the context of its command |
| ATR | ISO/IEC 7816-3 | TS, T0, the TA/TB/TC/TD chain (Fi/Di, guard time, protocols, IFSC/BWI/CWI), historical bytes, TCK |
| File control | ISO/IEC 7816-4 | FCI `6F`, FCP `62`, FMD `64`, OIDs |
| Contactless frames | ISO/IEC 14443-3/-4 | ATQA, SAK, UID, REQA/WUPA/HLTA, anticollision/SELECT, RATS, ATS, PPS, I/R/S blocks with the inner APDU, Type B frames, CRC_A/CRC_B |

### Traces, logs and captures

| Input | What happens |
| --- | --- |
| APDU traces | Lines starting with `>`/`<`, `C-APDU`/`R-APDU` or `TX`/`RX`. Each response is decoded in the context of its command. |
| Reader / driver logs | Logs with `label >> [ hex ]`, `label = [ hex ]` or similar lines among other output. Only card APDUs (such as `pTxBuffer`/`ppRxBuffer`, `DATA APDU-CMD`/`-RSP`) are decoded, and repeated lines are merged. A timed-out exchange shows "no response". A summary lists what was skipped, with checkboxes to include any channel. The TLV tab decodes the TLV values in a log one by one. |
| Frame captures (CSV) | Contactless analyser exports (`number;direction;frame name;frame bytes;…`). CRCs are checked, APDUs taken from I-blocks, chained blocks joined, WTX skipped, polling collapsed and card response times shown. |
| Masked hex | Hex with `X` digits, such as `5A0854XXXXXXXX0010`, decodes with masked fields marked. A mask shorter than its declared length is padded so the rest still decodes. |

### EMV

The EMV decoders follow the EMV books in this order. Each kernel has its own module in `public/lib/`.

| Book | Module | What is decoded |
| --- | --- | --- |
| EMV 4.4 Book 1: Application Independent ICC to Terminal Interface | `dec-emv.js` | Application selection: PSE / PPSE directories, FCI templates, AIDs, Application Priority Indicator, language and code table |
| EMV 4.4 Book 2: Security and Key Management | `dec-emv.js` | RSA certificates and signatures (key size and recovered-data layout), ECC (XDA) certificates and signatures field by field, CA key index, exponents and remainders |
| EMV 4.4 Book 3: Application Specification | `dec-emv.js` | Every Annex A data element with length and format checks; AIP, AUC, TVR, TSI, CVM List and Results, CID, IAC/TAC bitmaps; AFL, DOLs, Track 1/2, IAD; all EMV commands (SELECT, READ RECORD, GPO, GENERATE AC, VERIFY, GET DATA, …); biometric templates |
| EMV 4.4 Book 4: Cardholder, Attendant and Acquirer Interface | `dec-emv.js` | Terminal Capabilities, Additional Terminal Capabilities, Terminal Type, Transaction Type, Account Type, Merchant Category Code, authorisation response codes |
| Contactless Book A: Architecture and General Requirements | `dec-emv.js` | TTQ, user interface messages and statuses |
| Contactless Book B: Entry Point | `dec-emv.js` | Kernel Identifier (9F2A) and Kernel Identifier-Terminal (96), POI Information (8B), Terminal Categories (9F3E), SDOL (9F3F), ASRPD, SEND POI INFORMATION |
| Contactless Book C-2: Kernel 2 (Mastercard) v2.12 | `dec-c2.js` | All Annex A data objects; Kernel Configuration, Outcome Parameter Set, Error Indication, UIRD, data storage objects; relay resistance, GPO, GET / PUT DATA, GENERATE AC with CDOL1 and DSDOL split. Objects of earlier versions are marked as such. |
| Contactless Book C-3: Kernel 3 (Visa) v2.12 | `dec-c3.js` | TTQ, CTQ, Form Factor Indicator, Card Authentication Related Data, offline spending amount, IAD, Integrated Data Storage; GPO and Extended GPO |
| Contactless Book C-4: Kernel 4 (American Express) v2.12 | `dec-c4.js` | Reader capabilities (9F6D, 9F6E), Terminal Type - Modified, Card Interface and Payment Capabilities, Mobile CVM; GPO and GENERATE AC |
| Contactless Book C-5: Kernel 5 (JCB) v2.12 | `dec-c5.js` | Terminal Interchange Profile, Terminal Compatibility Indicator, Issuer Update Parameter, Device Information, EMV and Legacy Mode; GPO and GENERATE AC |
| Contactless Book C-6: Kernel 6 (Discover) v2.12 | `dec-c6.js` | Card Processing Requirements, Contactless CVR, Data Storage directory and data store, offline balance; GPO, DATA / RESUME GPO, GET / PUT DATA and the other Kernel 6 commands |
| Contactless Book C-7: Kernel 7 (UnionPay) v2.11 | `dec-c7.js` | TTQ, CTQ, AIP, Card Authentication Related Data, offline balance, transaction log; GPO, GET DATA, READ RECORD of the log |
| Contactless Book C-8: Kernel 8 v1.2 | `dec-c8.js` | Kernel and Card Qualifiers, Card Key Data, Data Envelopes, Card TVR, Cardholder Verification Decision, Outcome Parameter Set; relay resistance, READ DATA / WRITE DATA, encrypted `DA` records, GENERATE AC |

**CA public keys and offline data authentication.** The *CA keys* button in the APDU / Card and TLV tabs opens a list of EMV CA public keys, kept in this browser's local storage (they are public keys; nothing is stored until you save one). Add keys one by one, or paste or load a list: tables copied from EFTlab's CA public key page (or similar), CSV, JSON, XML or terminal-configuration TLV, with a preview that checks each key's SHA-1 check sum and length. With a matching key (RID and CA index 8F), the decoders recover and check the issuer and ICC public key certificates (90, 9F46, 9F2D) and the signed data: SDA (93), DDA, CDA (the ICC dynamic number, CID, cryptogram and transaction data hash inside 9F4B), fDDA, and ECC / XDA certificates and signatures (EC-SDSA, SM2). Each check says valid, invalid, expired, or which data it still needs. The application cryptogram (9F26) is a symmetric MAC, so CA keys can't check it.

**Kernel-specific meanings.** Some tags mean different things in different kernels. The *Kernel* select in the APDU / Card and TLV tabs chooses which meaning to show (Auto, Generic EMV, or Kernels 2 to 8). On Auto, the app works out the kernel from, in order:

1. data or commands that only one kernel uses;
2. the PPSE Kernel Identifier of the selected application;
3. the AID's scheme prefix (RID). This is a guess, and the output says so.

When the kernel is still unknown, you see the generic meaning plus an "In Kernel N: …" note for each kernel that defines the tag.

### Other payment and security standards

| Area | Specification | What is decoded |
| --- | --- | --- |
| GlobalPlatform | GP Card Specification 2.3.1, Amendment D (SCP03) | INITIALIZE UPDATE (SCP01/02/03), EXTERNAL AUTHENTICATE, INSTALL, LOAD, DELETE, GET STATUS, SET STATUS, PUT KEY, STORE DATA, CPLC, Card Recognition Data |
| ISO 8583 messages | ISO 8583:1987 (and the 1993 tertiary bitmap) | Length header, TPDU, MTI, bitmaps and all 128 data elements in binary/BCD or ASCII; DE 55 as a full EMV tree |
| BER-TLV | ISO/IEC 8825-1 | Multi-byte tags, short / long / indefinite lengths, constructed tags, padding |

## Other decoders

| Area | Specification | What is decoded |
| --- | --- | --- |
| ASN.1, certificates and keys | ITU-T X.690, RFC 5280, 2986, 5208/5958, 8017, 5915, 5652, 7292 | Every BER/DER element, OIDs with names, encapsulated DER. X.509 certificates (names, validity with expiry check, key type and size, extensions, fingerprints), CSRs, private and public keys, CRLs, PKCS#7/CMS and PKCS#12 |
| File formats | Kaitai Struct format library | 76 formats, detected by magic bytes and parsed into named fields with byte ranges, in a Web Worker with time and size limits. See [public/lib/kaitai/README.md](public/lib/kaitai/README.md). |

### Crypto

All of it runs in the page in plain JavaScript, so it works offline and over plain HTTP. Keys stay in memory, are cleared when the page closes, and are never recorded by History. It isn't constant-time: use it for testing, not production keys.

| Area | Algorithms |
| --- | --- |
| Hashes | MD5, SHA-1, SHA-224/256/384/512, SHA-512/224, SHA-512/256, SHA3-224/256/384/512, SHAKE128/256, SM3, RIPEMD-160; HMAC, HKDF, PBKDF2 |
| Ciphers | AES-128/192/256, TDES (2 and 3 keys), DES, SM4 in ECB, CBC, CFB, CFB-8, OFB, CTR, plus GCM and CCM for AES and SM4; padding none, PKCS#7, ISO 9797-1 methods 1 and 2, X9.23, ISO 10126 |
| MACs (generate and verify) | CMAC (AES, TDES, DES, SM4), CBC-MAC (ISO 9797-1 alg. 1), retail MAC (ISO 9797-1 alg. 3), HMAC with any hash, GMAC (AES, SM4) |
| RSA (512 to 4096 bits) | Key generation, import and export (PKCS#1, PKCS#8, SPKI, JWK; PEM or DER); encryption raw, PKCS#1 v1.5, OAEP; signatures PKCS#1 v1.5, PSS, raw, ISO 9796-2 with message recovery (as in EMV certificates) |
| ECC | P-192, P-224, P-256, P-384, P-521, secp256k1, brainpoolP256r1/384r1/512r1, SM2. ECDSA (random or RFC 6979 nonce, DER or raw), EC-SDSA as in EMV Book 2 (and the ISO/IEC 14888-3 variants), SM2 signatures with user ID and SM2 encryption (C1C3C2, C1C2C3, DER), ECDH; keys in SEC1, PKCS#8, SPKI; public points converted between uncompressed, compressed and x-only |

### Archives

| Format | Open | Create | Notes |
| --- | --- | --- | --- |
| ZIP | ✓ | ✓ stored or deflate | ZIP64, UTF-8 and CP437 names, data descriptors, timestamps and unix modes. Encrypted entries and methods other than stored / deflate are listed but not extracted. |
| 7z | ✓ | ✓ LZMA or copy | Reads LZMA, LZMA2, Deflate, copy and the BCJ, BCJ2 and Delta filters, with compressed headers. PPMd, BZip2 and AES-encrypted archives are listed with a "not supported" note. |
| TAR | ✓ | ✓ | ustar, pax, GNU long names and v7, with header checksums checked. |
| gzip, TAR.GZ / TGZ | ✓ | ✓ | A tar inside a gzip file is listed as TAR.GZ. |

Output is capped at 256 MiB and 100,000 entries, so a decompression bomb is refused. Dropped archive files open in this tab.

## Install as an app / offline

The page is a Progressive Web App. After your first visit it keeps a copy of every file, so all tools work even with the container stopped. Browsers that support it offer to install it, for example *Install app* in Chrome or Edge, or *Add to Home Screen* on a phone.

- **Updates:** when a new release is available, the page shows *A new version is available* with a *Reload* button. The footer shows the running version.
- **Offline:** an *Offline* badge appears when there is no network. Server-mode downloads need the server; browser downloads still work.
- **Secure context needed:** offline mode and installing only work on `http://localhost` or HTTPS. From another device over plain HTTP (for example `http://192.168.1.10:8080`) the app works but can't be installed; put it behind an HTTPS reverse proxy for that.

How updates work: `server.js` builds a manifest (`/precache.json`) with the release version and the SHA-256 of every file, and stamps its build id into `sw.js`. Any changed file makes the browser install the new version. `/api/*` and `/healthz` are never cached.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `8080` | Port to listen on |
| `HOST` | `0.0.0.0` | Interface to bind |
| `MAX_BODY_BYTES` | `10485760` | Largest accepted download body (10 MiB) |
| `APP_VERSION` | `dev` | Release version shown in the page footer (set by the image build) |
| `PUBLIC_DIR` | `public/` | Folder the frontend is served from |

With Docker, pass them with `-e`:

```sh
docker run --rm -p 127.0.0.1:3000:3000 -e PORT=3000 -e MAX_BODY_BYTES=52428800 ghcr.io/jaloonz/dataformatconverter:latest
```

The container needs no network access and can run read-only:

```sh
docker run --rm -p 127.0.0.1:8080:8080 --read-only --cap-drop ALL --security-opt no-new-privileges ghcr.io/jaloonz/dataformatconverter:latest
```

## Security

- The page loads nothing from other origins and runs under a strict Content-Security-Policy (`script-src 'self'`, no inline code, `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'none'`).
- `/api/download` only accepts requests from the app's own page or from non-browser clients such as curl. Other websites get `403`. Downloads are always `application/octet-stream` with `nosniff` and a `sandbox` CSP, and filenames are cleaned of path separators, control characters and bidi overrides.
- Request bodies are capped (`413` when too large), slow clients time out, and the parsers run in linear time on crafted input.
- Nothing you enter is stored unless you turn on History. History keeps inputs only in this browser, never records EMV crypto keys, PINs or data, and deletes everything when turned off.
- Bind the container to `127.0.0.1` unless other devices should reach it.

## API

### `POST /api/download`

Returns the supplied data as `application/octet-stream`.

Parameters (query string, form field or JSON property):

| Name          | Values                                   | Default      |
| ------------- | ---------------------------------------- | ------------ |
| `filename`    | any name; path separators are stripped   | `data.bin`   |
| `disposition` | `attachment` or `inline`                 | `attachment` |
| `encoding`    | `base64`, `hex`, `binary`, `text`        | `base64`     |
| `data`        | the encoded data (form and JSON bodies)  |              |

The request body can be:

- `application/x-www-form-urlencoded` or `application/json` with the fields above, or
- any other content type, in which case the raw body bytes are returned as is.

Examples:

```sh
# Raw bytes in, file out
curl -X POST "http://localhost:8080/api/download?filename=out.bin&disposition=attachment" \
     -H "Content-Type: application/octet-stream" --data-binary @file.bin -OJ

# JSON body with hex data, shown inline
curl -X POST http://localhost:8080/api/download \
     -H "Content-Type: application/json" \
     -d '{"data":"48656C6C6F","encoding":"hex","filename":"hello.txt","disposition":"inline"}'
```

Errors return a JSON body such as `{"error":"Hex string has an odd number of digits"}` with status 400 (or 413 when the body is too large).

### `GET /healthz`

Returns `{"status":"ok"}`.

### TLV encoder format

The encoder takes an array of nodes. Each node has a hex `tag` and one of `value` (hex), `text` (UTF-8) or `children` (array of nodes):

```json
[
  { "tag": "6F", "children": [
    { "tag": "84", "text": "1PAY.SYS.DDF01" },
    { "tag": "A5", "children": [
      { "tag": "88", "value": "02" },
      { "tag": "5F2D", "text": "en" }
    ]}
  ]}
]
```

Lengths are encoded in definite form (short form below 128 bytes, long form above).

## Development

```sh
npm test                                     # unit and API tests (node:test)
npm ci && npx playwright install --with-deps chromium
npm run test:e2e                             # browser and accessibility tests
docker build -t dataformatconverter .        # build the image yourself
```

The `Dockerfile` has two stages: it runs the test suite on `node:22-alpine`, then copies only the app into a distroless Node.js 22 image that runs as a non-root user with no shell. The image has a health check on `/healthz`.

### Continuous integration

`.github/workflows/docker.yml` runs on every push and pull request:

1. **Tests:** unit tests, plus browser tests ([Playwright](https://playwright.dev/) with [axe-core](https://github.com/dequelabs/axe-core)) that open every tab and fail on any console error, CSP violation, outside request or serious accessibility issue.
2. **Scan:** [Trivy](https://trivy.dev/) scans the image; the build fails on fixable critical or high vulnerabilities. Results go to *Security → Code scanning*.
3. **Publish:** a multi-arch image is pushed to `ghcr.io/jaloonz/dataformatconverter` and [`docker.io/jaloonz/dataformatconverter`](https://hub.docker.com/r/jaloonz/dataformatconverter) (the Docker Hub push uses the `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` secrets and is skipped without them). Pull requests build but don't push.

Base images are pinned by digest, and [Renovate](https://docs.renovatebot.com/) (`renovate.json`) opens weekly pull requests to update them and the GitHub Actions versions.

### Releases

Releases are named by date (`yy.mm.dd`) and listed in [CHANGELOG.md](CHANGELOG.md). Every push to `main` that passes the pipeline:

- tags the image `latest`, the day's date (for example `26.12.26`) and `sha-<commit>`;
- creates the git tag and GitHub Release of that date, with the changelog section and an SPDX SBOM.

A later build on the same day replaces that day's release, tag and date image. Earlier days are never changed. Each image also carries SBOM and SLSA provenance attestations:

```sh
docker buildx imagetools inspect ghcr.io/jaloonz/dataformatconverter:26.12.26 --format '{{ json .SBOM }}'
docker buildx imagetools inspect ghcr.io/jaloonz/dataformatconverter:26.12.26 --format '{{ json .Provenance }}'
```

### Project layout

```
server.js            Node HTTP server (static files, /api/download, /healthz, sw.js and precache.json)
public/sw.js         Service worker (offline cache, updates); public/pwa.js registers it and shows the update banner
public/manifest.webmanifest  Web app manifest (icons in public/icons/)
tools/build-precache.js      Precache manifest generator (used by server.js and the image build)
public/index.html    UI
public/app.js        UI logic
public/lib/codec.js  Conversion, TLV and JSON functions (shared by browser and server)
public/lib/binenc.js       gzip / zlib / deflate, CBOR and MessagePack (Convert tab; inflate from lib/kaitai/inflate.js)
public/lib/decode-util.js  Field model and bitmap helpers for the card decoders
public/lib/dec-core.js     ISO 7816-3/-4 core: APDU parsing, status words, ATR, traces, module registry
public/lib/trace-log.js    Reader / driver log extraction (channels, card APDUs, TLV values)
public/lib/masked.js       Hex masked with X: unmasking with length repair, marking decoded fields
public/lib/dec-emv.js      EMV data elements, bitmaps and commands
public/lib/dec-c8.js       EMV Contactless Kernel 8 (Book C-8) data objects, kernel detection and commands
public/lib/dec-c2.js       EMV Contactless Kernel 2 (Book C-2, Mastercard) data objects, kernel detection and commands
public/lib/dec-c3.js       EMV Contactless Kernel 3 (Book C-3, Visa) data elements, kernel detection and commands
public/lib/dec-c4.js       EMV Contactless Kernel 4 (Book C-4, American Express) data objects, kernel detection and commands
public/lib/dec-c5.js       EMV Contactless Kernel 5 (Book C-5, JCB) data objects, kernel detection and commands
public/lib/dec-c6.js       EMV Contactless Kernel 6 (Book C-6, Discover) data objects, kernel detection and commands
public/lib/dec-c7.js       EMV Contactless Kernel 7 (Book C-7, UnionPay) data objects and commands
public/lib/dec-gp.js       GlobalPlatform commands and data objects
public/lib/dec-14443.js    ISO 14443-3/-4 frames and CRCs
public/lib/dec-8583.js     ISO 8583 messages (MTI, bitmaps, data elements, DE 55 EMV data)
public/lib/dec-asn1.js     ASN.1 BER/DER parser, PEM, X.509 / PKCS describer (ASN.1 tab: public/asn1.js)
public/lib/diff.js         Byte diff (Myers O(ND) with limits, positional mode, moved blocks) (Diff tab: public/diff.js)
public/lib/textdiff.js     Line diff, changed words, moved blocks, unified diff
public/lib/textenc.js      Character encodings and line endings (Text tab: public/text.js)
public/lib/hashes.js       Hash functions, HMAC, HKDF, PBKDF2
public/lib/symcrypto.js    AES, TDES, DES, SM4 modes and MACs
public/lib/rsa.js          RSA keys, encryption and signatures
public/lib/ecc.js          Elliptic curves: ECDSA, EC-SDSA, SM2, ECDH, point formats (Crypto tab: public/crypto.js)
public/lib/capk-store.js   EMV CA public key list (local storage, import formats); public/capk-ui.js is its dialog
public/lib/emv-oda.js      Offline data authentication: certificate recovery, SDA / DDA / CDA / XDA checks
public/lib/outline.js      Outline panel and context menu; public/lib/outline-model.js builds outlines (trace phases, JSON, XML, archives)
public/lib/xml.js          XML parser, formatter and validator (no entity expansion)
public/lib/archive.js      ZIP, TAR and gzip read / write (Archive tab: public/archive.js)
public/lib/sevenzip.js     7z reader and writer (LZMA / LZMA2 codec, BCJ / BCJ2 / Delta filters)
public/history.js          Optional recent inputs history (localStorage, off by default)
docs/DECODER-CONTRACT.md   How decoder modules plug into the core
public/style.css     Styles (light and dark)
Dockerfile           Multi-stage build (test, then distroless runtime)
.github/workflows/   CI: test, build, scan and push images to ghcr.io and Docker Hub
renovate.json        Renovate config (base image digests, GitHub Actions)
docs/screenshots/    Screenshots used in this README
test/                node:test unit and API tests
```

## License

[MIT](LICENSE). The bundled Kaitai Struct runtime is Apache-2.0, and each generated format parser keeps the license of its `.ksy` spec (CC0-1.0, MIT, BSD, Apache-2.0 or Unlicense). See [public/lib/kaitai/LICENSES.md](public/lib/kaitai/LICENSES.md).
