# Data Format Converter

A small, dependency-free web app for working with binary data. Paste hex, binary, Base64, JSON or text and convert between formats, edit bytes in a hex editor, decode and encode BER-TLV, format or minify JSON, and download the result as a file.

## Features

- **Convert**: auto-detects or lets you choose the input format (hex, binary, Base64, JSON, UTF-8 text) and shows the same bytes as hex, Base64 (standard or URL-safe), binary, UTF-8 text and pretty-printed JSON. You can also load a local file.
- **Hex editor**: offset, hex and ASCII columns; click a byte and type to overwrite, arrow keys to move, Insert/Delete to add or remove bytes, go-to-offset, and paging for large buffers.
- **APDU / Card**: decodes smart card and contactless data field by field, with tag names, bitmaps broken down bit by bit, and spec references:
  - **ISO/IEC 7816-4** command APDUs (CLA, INS, P1/P2, all short and extended Lc/Le cases), response APDUs with the full status word table, FCI/FCP/FMD templates, and ISO/IEC 7816-3 ATRs with historical bytes.
  - **Traces**: paste `>` command and `<` response lines (also `C-APDU:`/`R-APDU:`, `TX:`/`RX:`); each response is decoded in the context of its command, including GET RESPONSE after `61XX`.
  - **EMV** (Books 1-4 and contactless kernels): the Annex A data elements, with bitmaps for AIP, AUC, TVR, TSI, CVM List/Results, Terminal Capabilities, Additional Terminal Capabilities, TTQ, CTQ, CID and more. It also decodes AFL, DOLs, Track 1/2, Issuer Application Data, the GPO/GENERATE AC/INTERNAL AUTHENTICATE response formats, PIN blocks, currency and country codes, and AIDs.
  - **GlobalPlatform**: INITIALIZE UPDATE (SCP02/SCP03), EXTERNAL AUTHENTICATE security levels, INSTALL, LOAD, DELETE, GET STATUS (with E3 responses, life cycle states and privileges), SET STATUS, PUT KEY, STORE DATA (DGI), CPLC, Card Recognition Data and the Key Information Template.
  - **ISO/IEC 14443**: ATQA, SAK, UID, RATS, ATS, PPS, I/R/S blocks (the APDU inside an I-block is decoded too), Type A/B frames, ATQB and ATTRIB, with CRC_A/CRC_B checks.
  - **ISO 8583** primary/secondary bitmaps.

  Auto-detect picks the most likely interpretation and lists alternatives; you can also choose a decoder or decode a single data element by tag. A list of examples is built in.
- **TLV**: BER-TLV decoder (multi-byte tags, long-form and indefinite lengths, constructed tags, optional 00/FF padding skip) shown as a tree, and an encoder that builds TLV from a JSON structure. A decoded tree can be turned back into JSON for editing and re-encoding.
- **JSON**: format (2 spaces, 4 spaces or tab), minify and validate.
- **Download**: sends the current bytes to the server, which returns them as `application/octet-stream` with `Content-Disposition: inline` or `attachment`.

Everything except the download runs in the browser. Pasted card data never leaves the page.

The decoders follow the published specifications as closely as possible. Where a meaning is payment-scheme proprietary or edition-dependent, it is labelled RFU or proprietary instead of guessed. Treat the output as an aid, not a certified reference.

## Run locally

Requires Node.js 18 or later. There are no npm dependencies.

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

## Run with Docker

The `Dockerfile` is multi-stage: the first stage runs the test suite on `node:22-alpine`, and the second copies only the app into a distroless Node.js 22 image that runs as a non-root user and has no shell or package manager. The image includes a health check on `/healthz`.

```sh
docker build -t data-format-converter .
docker run --rm -p 8080:8080 data-format-converter
# open http://localhost:8080
```

Use a different port, or raise the download size limit:

```sh
docker run --rm -p 3000:3000 -e PORT=3000 -e MAX_BODY_BYTES=52428800 data-format-converter
```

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
server.js            Node HTTP server (static files, /api/download, /healthz)
public/index.html    UI
public/app.js        UI logic
public/lib/codec.js  Conversion, TLV and JSON functions (shared by browser and server)
public/lib/decode-util.js  Field model and bitmap helpers for the card decoders
public/lib/dec-core.js     ISO 7816-3/-4 core: APDU parsing, status words, ATR, traces, module registry
public/lib/dec-emv.js      EMV data elements, bitmaps and commands
public/lib/dec-gp.js       GlobalPlatform commands and data objects
public/lib/dec-14443.js    ISO 14443-3/-4 frames and CRCs
docs/DECODER-CONTRACT.md   How decoder modules plug into the core
public/style.css     Styles (light and dark)
Dockerfile           Multi-stage build (test, then distroless runtime)
test/                node:test unit and API tests
```

## License

MIT
