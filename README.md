# Data Format Converter

Data format converter via web based applications that can be deployed via local containers, totally offline.

A small web app with no dependencies for working with binary data. Paste hex, binary, Base64, Base32, percent-encoded, JSON or text (or gzip, CBOR and MessagePack bytes) and convert between formats. You can edit bytes in a hex editor, decode smart card APDUs and EMV / GlobalPlatform / ISO 7816 / ISO 14443 data elements bit by bit, decode and encode BER-TLV, format or minify JSON, and download the result as a file. The page loads nothing from the internet, and all conversion and decoding runs in your browser.

![APDU trace decoded field by field](docs/screenshots/apdu-trace.png)

## Screenshots

| | |
| --- | --- |
| **Convert**: one input, every representation<br>![Convert](docs/screenshots/convert.png) | **Hex editor**: overwrite/insert modes, undo, paging<br>![Hex editor](docs/screenshots/hex-editor.png) |
| **APDU / Card**: bitmaps decoded bit by bit (TVR)<br>![TVR bitmap](docs/screenshots/apdu-bitmap.png) | **APDU / Card**: GlobalPlatform secure channel<br>![GlobalPlatform](docs/screenshots/apdu-globalplatform.png) |
| **TLV**: named tag tree, JSON round trip<br>![TLV](docs/screenshots/tlv.png) | **JSON**: lossless format/minify with warnings<br>![JSON](docs/screenshots/json.png) |
| **Structure**: Kaitai Struct file format parsing with byte highlighting<br>![Structure](docs/screenshots/structure-elf.png) | **Download**: inline or attachment<br>![Download](docs/screenshots/download.png) |

## Supported formats

### Conversion table

Rows are the input format, columns the output. ⇄ means both directions (convert there and back with nothing lost), → means one way only, — means not applicable.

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
| **Base32 / Base32hex** (RFC 4648 §6/§7) | ⇄ | ⇄ | Case-insensitive decode, padding optional; output padding is a checkbox |
| **Base64url** (RFC 4648 §5) | ⇄ | ⇄ | Unpadded output by default; padded or unpadded input |
| **Percent-encoding** (RFC 3986) | ⇄ | ⇄ | Everything except `A-Z a-z 0-9 - . _ ~` becomes `%XX`; optional form encoding (`+` is a space); a bad `%XX` is reported with its position |
| **gzip / zlib / raw deflate** (RFC 1952 / 1950 / 1951) | → decompress (hex / Base64 input, or the loaded file) | → compress (`CompressionStream`, stored blocks as a fallback) | gzip FNAME / MTIME / OS and CRC32 + ISIZE checks, zlib Adler-32 check, concatenated members; output capped at 64 MiB (decompression bombs are refused) |
| **CBOR** (RFC 8949) | → JSON view | JSON → CBOR | View: tags as `{"tag": n, "value": …}`, byte strings as `"h'…'"`, bignums and 64-bit integers exact, `undefined` / simple values labelled, indefinite lengths; encoding uses the shortest float that round-trips |
| **MessagePack** | → JSON view | JSON → MessagePack | Ext types as `{"ext": type, "data": "hex"}`, timestamps (ext -1) decoded, bin as `"h'…'"`, int64 / uint64 exact |

Input formats are detected automatically, or you can choose one by hand. When short input is ambiguous (for example `cafe` could be hex or text), the candidates are shown as buttons with confidences so you can pick one. Hex input may contain spaces, `:`, `,`, `-`, newlines and `0x` prefixes.

### Card and protocol decoders (decode only →)

| Area | Specification | What is decoded |
| --- | --- | --- |
| Command APDU | ISO/IEC 7816-4 | CLA (chaining, secure messaging, logical channels 0-19, proprietary class), INS names, P1/P2 per command, Lc/Le for cases 1, 2S, 3S, 4S, 2E, 3E, 4E |
| Response APDU | ISO/IEC 7816-4 | Every status word (`61XX`, `63CX`, `6CXX` with values), response data by command |
| Traces | n/a | `>`/`<`, `C-APDU`/`R-APDU`, `TX`/`RX` lines; responses decoded in the context of their command |
| Reader / driver logs | n/a | Logs with `label >> [ hex ]`, `label = [ hex ]`, `label: [hex]` or `label [ hex ]` lines among other output: only the card APDUs (`pTxBuffer`/`ppRxBuffer`, `DATA APDU-CMD`/`-RSP`, …) are decoded, repeated lines merged, an exchange that timed out shows "no response"; a summary lists what was skipped (RF and host frames, driver parameters, text) and checkboxes include any channel (the ATS, RF frames, …). In the TLV tab the TLV-bearing values (`DATA …`, record data, response data without SW) are decoded one by one, skipping a short header when needed |
| Masked hex | n/a | Hex with X digits (`5A0854XXXXXXXX0010`): decoded as 0, with masks shorter than the declared length padded so the rest of a TLV / command / response still decodes; masked fields are marked |
| Contactless frame captures | ISO/IEC 14443-3/-4 | Analyser CSV exports (`number;direction (P,L,none);frame name;frame bytes;…`): CRC_A/CRC_B checked per frame, I-block INF extracted as APDUs, chained blocks joined, S(WTX) skipped and counted, R(NAK) retransmissions not duplicated, polling collapsed per burst, sessions split at field Reset, response times |
| ATR | ISO/IEC 7816-3 | TS, T0, TA/TB/TC/TD chain (Fi/Di, guard time, T=0/1/15, IFSC/BWI/CWI), historical bytes (compact-TLV), TCK |
| File control | ISO/IEC 7816-4 | FCI `6F`, FCP `62` (file descriptor, life cycle status), FMD `64`, OIDs |
| EMV data elements | EMV 4.4 Books 1-4, Contactless Books C-2/C-3 | All Book 3 Annex A tags with their Annex A length and format (n, cn, a, an, ans) checks; EMV 4.4 bitmaps for AIP (XDA), AUC, TVR (XDA, ECC, biometric), TSI, CVM Results, Terminal Capabilities (biometric, ECC ODE, XDA), Additional Terminal Capabilities, Biometric Terminal Capabilities (9F30), TTQ, CTQ, CID, IAC/TAC; CVM List with the biometric CVM codes, AFL, DOLs (with length notes), Track 1/2 (Luhn check, service code), Issuer Application Data (Visa / M/Chip); Account Type, Terminal Type, Transaction Type, Merchant Category Code, Issuer Code Table Index; RSA certificates and signatures (90, 9F46, 9F2D, 93, 9F4B: key size and the recovered-data layout of Book 2) and ECC (XDA) certificates and signatures decoded field by field; biometric templates (9F31, BF4A-BF4E, 7F60 with type and subtype) and VERIFY biometric / ECC qualifiers; amounts, dates, currency and country codes, AIDs. A *Kernel* select (Auto, Generic EMV, and each loaded C-2 ... C-8 module) in the APDU / Card and TLV tabs; Auto uses the kernel modules, then the PPSE Kernel Identifier of the selected AID, then (heuristic, noted) the AID's RID |
| EMV Contactless Entry Point | EMV Contactless Books A and B | Kernel Identifier (9F2A) and Kernel Identifier-Terminal (96), POI Information (8B) with Terminal Category / Transit Operator ID, Terminal Categories Supported List (9F3E), SDOL (9F3F), TTQ (9F66), ASRPD (9F0A); SEND POI INFORMATION (80 1A) with the SDOL data split using the PPSE response; user interface messages and statuses in UIRD (DF8116) |
| EMV Kernel 8 | EMV Contactless Book C-8 v1.2 | Kernel 8 data objects (9F81xx, 9F82xx, BF81xx, Kernel / Card Qualifier, Card Key Data, Data Envelopes 1-10); bitmaps for the Kernel 8 AIP, TVR / Card TVR / TACs, Terminal Capabilities, Terminal Risk Management Data, Card Capabilities Information, Kernel Configuration, Outcome Parameter Set; Error Indication, UIRD, Restart Indicator, message identifiers; commands GPO, EXCHANGE RELAY RESISTANCE DATA, READ RECORD (encrypted `DA` records), READ DATA, GENERATE AC, WRITE DATA. Tags coded differently in Kernel 8 use the kernel found in the trace or data (PPSE Kernel Identifier, Kernel 8 only objects or commands) or the one chosen (TLV tab *Kernel*, *EMV Kernel 8 (C-8) data* decoder); otherwise the generic meaning is shown with an "In Kernel 8: …" note |
| EMV Kernel 2 (Mastercard) | EMV Contactless Book C-2 v2.12 | Every Annex A data object with its length rule: Kernel 2 bitmaps for AIP (82), TVR / TACs / IACs, Terminal Capabilities and its parts (DF8117, DF8118, DF8119, DF811F), Terminal Risk Management Data (9F1D), Kernel Configuration (DF811B), Application Capabilities Information (9F5D), Outcome Parameter Set (DF8129), POS Cardholder Interaction Information (DF4B), data storage objects (DS ODS Info, DS ODS Info For Reader, DS Slot Availability / Management Control, DS Summary Status, IDS Status, DS AC Type, Pre- / Post-Gen AC Put Data Status); Error Indication (DF8115), UIRD (DF8116), Third Party Data (9F6E), DS ID, Phone Message Table, DSDOL, Merchant Custom Data, Data Envelopes, templates (Data Record, Discretionary Data, Tags To Write); objects of earlier Kernel 2 versions (mag-stripe, torn transactions, Mobile Support Indicator) marked as such; commands EXCHANGE RELAY RESISTANCE DATA, GPO, GET DATA / PUT DATA of Data Envelopes, GENERATE AC (CDOL1 and DSDOL data split, CDA, mandatory data checks); *EMV Kernel 2 (C-2) data* decoder |
| EMV Kernel 3 (Visa) | EMV Contactless Book C-3 v2.12 | Kernel 3 codings of TTQ (9F66), CTQ (9F6C), Card Authentication Related Data (9F69), Form Factor Indicator (9F6E), AIP, CID, AUC, TVR (unused, must be zero), IAD (byte 5 cryptogram type, Visa formats), Available Offline Spending Amount (9F5D), Program ID (9F5A), Customer Exclusive Data (9F7C), Issuer Script Results (9F5B), reader ARCs (Y1 / Z1 / Y3 / Z3); Integrated Data Storage Directory (D2) and IDS Record Update Template (BF60); GPO (PDOL split, Format 2 check, card transaction disposition, 6984 / 6985 / 6986) and EXTENDED GET PROCESSING OPTIONS (80 E0); *EMV Kernel 3 (C-3) data* decoder |
| EMV Kernel 4 (American Express) | EMV Contactless Book C-4 v2.12 | Kernel 4 bitmaps for AIP (82), TVR / IACs (Mobile CVM Try Limit exceeded), Contactless Reader Capabilities (9F6D), Terminal Type - Modified (9F35), Enhanced Contactless Reader Capabilities (9F6E), Card Interface and Payment Capabilities (9F70); Mobile CVM Results (9F71), Mobile CVM in the CVM List and CVM Results, Kernel 4 Authorisation Response Codes and Issuer Authentication Data (ARPC + ARC), membership data (9F5A / 9F5B), Application Dual Currency Code (9F50), Form Factor (9F67); GPO (Terminal Type - Modified vs 9F6E) and GENERATE AC (6984 Mobile CVM retry) with PDOL / CDOL split and mandatory data checks; Annex A length rules in the *EMV Kernel 4 (C-4) data* decoder; *C-4 TVR / TAC / IAC* decoder |
| EMV Kernel 5 (JCB) | EMV Contactless Book C-5 v2.12 | Kernel 5 bitmaps for AIP (82, EMV / Legacy Mode), TVR / IACs, Terminal Interchange Profile (9F53, and the static profile), Terminal Compatibility Indicator (9F52), Issuer Update Parameter (9F60), Device Information (9F6E), Cardholder Verification Status (9F50), Kernel 5 CVM Results (9F34); Partner Discretionary Data (9F7C), Offline Balance (9F5F), transit data (DF72 / DF73); GPO and first / second GENERATE AC with Format 1 (Legacy Mode) / Format 2 (EMV Mode) checks and mandatory data per cryptogram type, 6984 / 6986; Annex B length rules in the *EMV Kernel 5 (C-5) data* decoder; *Combination Options* and *static Terminal Interchange Profile* decoders |
| EMV Kernel 6 (Discover) | EMV Contactless Book C-6 v2.12 | Kernel 6 bitmaps for TTQ (9F66), Card Processing Requirements (9F71), Contactless CVR (9F53), CID and TVR; Card Feature Version / Descriptor (DF3A / DF3B), Card ID (DF3E), Data Storage Directory (DF3D, directory entries with integrity code check), Data Store (DF3F, transient / operator headers), Data Storage Update / Write Data Storage templates (BF10 / BF11), Extended Logging Data (DF3C), Offline Balance (D1), Program Identifier (DF70); commands GPO, DATA GPO and RESUME GPO (commit control P1), GET DATA (DF3D, D1), READ RECORD of Data Container records, PUT DATA (Data Store and issuer variants), UPDATE RECORD, APPLICATION BLOCK / UNBLOCK; GPO mandatory data check; *EMV Kernel 6 (C-6) data* and *Data Storage Write Results* decoders |
| EMV Kernel 7 (UnionPay) | EMV Contactless Book C-7 v2.11 | Kernel 7 bitmaps for TTQ (9F66), Card Transaction Qualifiers (9F6C), AIP (82) and DF61; Card Authentication Related Data (9F69, fDDA version), Available Offline Spending Amount (9F5D, offline balance), Partner Proprietary Data (9F7C), Product Identification Information (9F63); GPO with mandatory data per cryptogram type and AFL checks, GET DATA (9F5D, 9F4F, 9F36), READ RECORD of the transaction log split with the Log Format; *EMV Kernel 7 (C-7) data* decoder |
| EMV commands | EMV Book 3 §6.5 | SELECT, READ RECORD, GET PROCESSING OPTIONS (format 1/2), GENERATE AC (format 1/2), INTERNAL/EXTERNAL AUTHENTICATE, VERIFY (PIN block), GET DATA, PIN CHANGE/UNBLOCK, APPLICATION/CARD BLOCK, COMPUTE CRYPTOGRAPHIC CHECKSUM, EXCHANGE RELAY RESISTANCE DATA |
| GlobalPlatform | GP Card Specification 2.3.1, Amendment D (SCP03) | INITIALIZE UPDATE (SCP01/02/03 responses), EXTERNAL AUTHENTICATE security level, INSTALL (every variant), LOAD, DELETE, GET STATUS (TLV and legacy responses, life cycle states, privileges), SET STATUS, PUT KEY, STORE DATA (DGI), CPLC, Card Recognition Data, Key Information Template |
| Contactless | ISO/IEC 14443-3/-4 | ATQA, SAK, UID (manufacturer), REQA/WUPA/HLTA, ANTICOLLISION/SELECT (BCC), RATS, ATS (FSC, bit rates, FWT/SFGT), PPS, I/R/S blocks with the inner APDU, Type B REQB/ATQB/ATTRIB, CRC_A/CRC_B |
| File formats | Kaitai Struct format library | Auto-detected by magic bytes and parsed into named fields with byte ranges |
| Payments messaging | ISO 8583:1987 | Primary/secondary bitmaps to the list of data elements present |
| ISO 8583 messages | ISO 8583:1987 (1993 tertiary bitmap) | Whole messages: length header (none, 2-byte binary, 4 ASCII digits), TPDU, MTI (version, class, function, origin), bitmaps, all 128 data elements in binary/BCD or ASCII encoding (LLVAR/LLLVAR, odd-length padding); PAN (Luhn), processing code, amounts with the DE 49 currency exponent, dates, POS entry mode, Track 2, response code, card acceptor name/location, DE 54 additional amounts, DE 55 ICC data as a full EMV TLV tree, PIN block, MAC |
| BER-TLV | ISO/IEC 8825-1 | Multi-byte tags, short/long/indefinite lengths, constructed tags, 00 (or FF) padding |
| ASN.1 / certificates and keys | ITU-T X.690 (BER/DER), RFC 5280, RFC 2986, RFC 5208/5958, RFC 8017, RFC 5915, RFC 5652, RFC 7292 | ASN.1 tab: PEM (several blocks), Base64 or hex input; every BER/DER element with tag class and number, definite/indefinite lengths, encapsulated DER inside BIT/OCTET STRINGs, INTEGER (decimal), OID (dotted + name), strings, UTCTime/GeneralizedTime; DER rule warnings. X.509 certificates (issuer/subject DN, validity with expiry check, key type and size, basicConstraints, keyUsage, extKeyUsage, subjectAltName, SKI/AKI, AIA, CRL DP, policies; SHA-1/SHA-256 fingerprints), CSRs, PKCS#8 / PKCS#1 / SEC1 private keys, SubjectPublicKeyInfo, CRLs, PKCS#7/CMS and PKCS#12 containers |

Where a meaning is payment-scheme proprietary or edition-dependent, it is labelled RFU or proprietary instead of guessed. Treat the output as an aid, not a certified reference.

## Features

- **Convert**: auto-detects or lets you choose the input format and shows the same bytes as hex, Base64 (standard or URL-safe), binary, UTF-8 text and pretty-printed JSON. Also Base32 / Base32hex, Base64url, percent-encoding, gzip / zlib / deflate (decompress and compress) and CBOR / MessagePack (JSON view and encoding from JSON); see the table above. Large files (MBs) are shown as previews with "Show all" and full-size Copy.
- **Hex editor**: offset, hex and ASCII columns; overwrite and insert modes, undo/redo, go-to-offset, paging for large buffers. Edits flow back to the Convert tab.
- **Compare**: side-by-side byte diff of two inputs (hex, Base64, binary, text, a file or the buffer). Aligned mode (Myers diff, `public/lib/diff.js`) shows changed, inserted and deleted bytes with gaps; positional mode compares the same offsets. Synchronised, virtualised hex + ASCII panes handle several MB, with a summary, Next / Previous difference (n / p) and a clickable list of difference ranges. Very different inputs fall back to positional, and the summary says so.
- **APDU / Card**: the decoders above, with auto-detect (it lists the alternatives), a decoder picker, single data elements by tag, and built-in examples.
- **Structure**: identifies file formats by their magic bytes and parses them into a field tree using [Kaitai Struct](https://kaitai.io/) specs (76 formats: images, archives, executables, file systems, media, network captures, fonts and more). Parsing runs offline in a Web Worker with time and size limits. See [public/lib/kaitai/README.md](public/lib/kaitai/README.md) for the format list and licensing.
- **EMV crypto** (test keys only; computed in the browser, keys never stored or sent): DES / TDES / AES ECB and CBC, ISO 9797-1 padding 1 / 2, retail MAC and CBC-MAC (ISO 9797-1 alg. 3 / 1), AES and TDES CMAC, KCVs, key components (XOR) and parity, EMV ICC master key derivation (Book 2 options A and B), session keys (EMV common session key, Mastercard SKD), ARQC / TC / AAC with a CDOL1 data builder, ARPC methods 1 and 2, ISO 9564 PIN blocks (formats 0-4), Visa CVV / CVC. Each section shows its intermediate values and has an example (`public/lib/emv-crypto.js`, tested against FIPS 197, SP 800-38B, ISO 9797-1 and other published vectors).
- **ASN.1**: certificate, key, CSR and CRL viewer for PEM / DER / BER (`public/lib/dec-asn1.js`), with a summary line ("X.509 v3 certificate, RSA 2048, CN=example.com, expires …"), fingerprints, DER strictness warnings and a field tree linked to a hex pane. Malformed input is reported, not thrown; nesting depth and element count are capped.
- **Byte highlighting**: in the APDU / Card, TLV, Structure and ASN.1 tabs, clicking a decoded field highlights its bytes in a hex pane, and hovering a byte shows the field it belongs to.
- **TLV**: BER-TLV decoder with tag names and interpretation, and an encoder that builds TLV from a JSON structure.
- **JSON**: format (2 spaces, 4 spaces or tab), minify and validate, with line/column errors.
- **Download**: by default the file is built in the browser (Blob), so there's no size limit and nothing is uploaded. Use attachment to save it, or inline to open it in a new tab as a safe type (text, JSON, PDF, images, audio, video). Alternatively, the server mode posts the bytes to `/api/download`, which returns `application/octet-stream` with `Content-Disposition: inline` or `attachment`. That endpoint is also what curl and scripts use.
- **Hex editor tools**: select a byte range (Shift+click, drag, Shift+arrows), copy it as hex, a C/Java/Python array, Base64 or a hexdump, and paste hex. It also computes checksums and hashes (XOR/LRC, CRC-8/16/32/32C, CRC_A/CRC_B, Adler-32, MD5, SHA-1/256/384/512) and shows a data inspector (signed/unsigned integers and floats in little or big endian, BCD, dates, GUID).
- **Drop or paste a file anywhere**: drag a file onto any tab (or paste a copied file outside a text box) and it is read locally, sniffed (JSON, APDU trace or reader log, ASN.1/PEM, ISO 8583, known binary formats, BER-TLV hex/Base64, text) and opened in the best tab, with an "Open in" chooser to pick another.
- **Recent inputs (optional, off by default)**: the History button in the header can remember the inputs of the last 20 actions (Convert, Decode, Compare, Format, Parse, Encode, file loads into the hex editor) in this browser's localStorage, with Restore and Delete per entry and Clear history. Inputs over 256 KB are skipped; the EMV crypto and Download tabs are never recorded (`public/history.js`).
- **Accessibility**: keyboard-operable tabs (arrow keys, linkable `#tab` URLs), labelled controls, visible focus, WCAG AA contrast in light and dark mode.

## Run locally

Requires Node.js 22 or later. There are no npm dependencies.

```sh
npm start            # http://localhost:8080
PORT=3000 npm start  # different port
npm test             # unit and API tests
```

Environment variables:

| Variable         | Default    | Purpose                              |
| ---------------- | ---------- | ------------------------------------ |
| `PORT`           | `8080`     | Port to listen on                    |
| `HOST`           | `0.0.0.0`  | Interface to bind                    |
| `MAX_BODY_BYTES` | `10485760` | Largest accepted download body (10 MiB) |
| `APP_VERSION`    | `dev`      | Release version shown in the page footer (set by the image build) |
| `PUBLIC_DIR`     | `public/`  | Folder the frontend is served from |

## Run with Docker

Prebuilt images (linux/amd64 and linux/arm64) are published by GitHub Actions on every push to `main`, tagged `latest` and with the release date (`yy.mm.dd`):

```sh
docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/jaloonz/dataformatconverter:latest
# or from Docker Hub
docker run --rm -p 127.0.0.1:8080:8080 docker.io/jaloonz/dataformatconverter:latest
# open http://localhost:8080
```

Binding to `127.0.0.1` keeps the app private to your machine. Leave the address out (`-p 8080:8080`) to share it on your network. The container needs no network access at all, and runs read-only:

```sh
docker run --rm -p 127.0.0.1:8080:8080 --read-only --cap-drop ALL --security-opt no-new-privileges ghcr.io/jaloonz/dataformatconverter:latest
```

Build it yourself:

```sh
docker build -t dataformatconverter .
docker run --rm -p 127.0.0.1:8080:8080 dataformatconverter
```

The `Dockerfile` is multi-stage: the first stage runs the test suite on `node:22-alpine`, and the second copies only the app into a distroless Node.js 22 image that runs as a non-root user and has no shell or package manager. The image includes a health check on `/healthz`.

Use a different port, or raise the download size limit:

```sh
docker run --rm -p 127.0.0.1:3000:3000 -e PORT=3000 -e MAX_BODY_BYTES=52428800 dataformatconverter
```

## Install as an app / offline

The page is a Progressive Web App. After the first visit, a service worker (`public/sw.js`) keeps a copy of every app file, so the page opens and all tools work with no connection to the server. Browsers that support it offer to install it (for example *Install app* in Chrome or Edge's address bar, or *Add to Home Screen* on a phone). Only `Via the server` downloads need the server: while it is unreachable the Download tab says so, and `In the browser` downloads still work. An *Offline* badge shows when the device has no network.

Updates: `server.js` builds a precache manifest (`/precache.json`: the release version and the SHA-256 of every file it serves) and stamps its build id into `sw.js`, so any changed file makes the browser install the new version. When it is ready, the page shows *A new version is available* with a *Reload* button; until then the installed version keeps running. The footer shows the running version. `sw.js`, `precache.json`, `manifest.webmanifest` and the other files are sent with `Cache-Control: no-cache`, and `/api/*` and `/healthz` always go to the server and are never cached.

Service workers only run in a secure context: `http://localhost` / `http://127.0.0.1` (as in the Docker examples above) or HTTPS. Opened over plain HTTP from another device (for example `http://192.168.1.10:8080` on a LAN), the app works but can't be installed or used offline; put it behind an HTTPS reverse proxy for that.

## Continuous integration

`.github/workflows/docker.yml` runs the unit tests and, in parallel, browser and accessibility tests (`test/e2e`, [Playwright](https://playwright.dev/) on Chromium with [axe-core](https://github.com/dequelabs/axe-core)). The browser tests open every tab, exercise each tool, check downloads and the cross-site `403`, and fail on any console error, CSP violation, request to another origin, or serious / critical accessibility violation in light or dark mode; on failure the HTML report is uploaded as the `playwright-report` artifact. Playwright and axe are dev dependencies only: the app and the image still have no npm dependencies. To run them locally:

```sh
npm ci && npx playwright install --with-deps chromium
npm run test:e2e
```

When both pass, the workflow builds a multi-arch image and pushes it to:

- **GitHub Container Registry**: `ghcr.io/jaloonz/dataformatconverter`. This uses the built-in `GITHUB_TOKEN`, so no setup is needed.
- **Docker Hub**: [`docker.io/jaloonz/dataformatconverter`](https://hub.docker.com/r/jaloonz/dataformatconverter). This uses the repository secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` (a Docker Hub access token). If they are removed, this push is skipped and the ghcr.io push still runs. The Docker Hub description is updated from this README on each push to `main`.

Each build is also scanned with [Trivy](https://trivy.dev/): results go to the repository's *Security → Code scanning* page, and the build fails on fixable critical or high vulnerabilities. Base images are pinned by digest, and [Renovate](https://docs.renovatebot.com/) (`renovate.json`) opens weekly pull requests to refresh those digests and the GitHub Actions versions.

Tags: `latest` (default branch), `sha-<commit>`, and `1.2.3` / `1.2` for `v1.2.3` git tags. Pull requests build the image but don't push it.

## Releases

Releases are named by date, `yy.mm.dd`, and listed in [CHANGELOG.md](CHANGELOG.md). Every push to `main` that passes the pipeline publishes the image as `latest` and as that day's date tag (for example `26.12.25`), plus `sha-<commit>`. The pipeline then creates the git tag and the GitHub Release of the same name, with the changelog section and an SPDX SBOM. A later release on the same day replaces that day's release: the tag, the GitHub Release and the date image tag all move to the newer commit. Earlier days are never changed. Every published image carries SBOM and SLSA provenance attestations:

```sh
docker pull ghcr.io/jaloonz/dataformatconverter:26.12.25
docker pull docker.io/jaloonz/dataformatconverter:26.12.25
docker buildx imagetools inspect ghcr.io/jaloonz/dataformatconverter:26.12.25 --format '{{ json .SBOM }}'
docker buildx imagetools inspect ghcr.io/jaloonz/dataformatconverter:26.12.25 --format '{{ json .Provenance }}'
```

## Security

- The page loads nothing from other origins and runs under a strict Content-Security-Policy (`script-src 'self'`, no inline code, `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'none'`).
- `/api/download` only accepts requests from the app's own page (`Sec-Fetch-Site: same-origin`) or from non-browser clients such as curl. Other websites get `403`, so they can't push files to you through the app or tie up the server. Downloads are always `application/octet-stream` with `nosniff` and a `sandbox` CSP. Filenames are stripped of path separators, control characters and bidi overrides.
- Request bodies are capped (`MAX_BODY_BYTES`, `413` when exceeded), slow clients time out, and parsers run in linear time on crafted input.
- None of your input data is stored in the browser unless you turn on History (off by default). Then recent inputs are kept only in this browser's localStorage on this device and never sent anywhere; EMV crypto keys, PINs and data are never recorded (enforced by a deny-list in `public/history.js`), and turning History off deletes everything it stored.
- Bind the container to `127.0.0.1` (as in the examples above) unless you want other devices on your network to reach it.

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

## TLV encoder format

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

## Project layout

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
public/lib/diff.js         Byte diff (Myers O(ND) with limits, positional mode) (Compare tab: public/diff.js)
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
