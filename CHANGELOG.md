# Changelog

All notable changes to this project are recorded here. Releases are named by build date as `yy.mm.dd` (Asia/Singapore time). Every push to `main` publishes images tagged with that date and `latest`, and the pipeline creates the git tag and GitHub Release of the same name with the newest section below. A later release on the same day replaces that day's release, tag and image tag.

## [26.12.25] - 2026-12-25

First versioned release. Everything runs in the browser; the server only serves the page and the optional download endpoint.

### Converters and editors
- Convert between text, hex, binary, Base64, Base64url, Base32, Base32hex and percent-encoding, with format auto-detection.
- gzip, zlib and raw deflate decode (with header and checksum details) and encode; CBOR and MessagePack to and from JSON.
- Hex editor with insert and overwrite modes, undo, range selection, checksums, hashes and a data inspector.
- Compare tab: side-by-side byte diff with changed, inserted and deleted bytes marked.
- JSON formatter, minifier and validator that keeps numbers and duplicate keys exactly as written.
- Download as `application/octet-stream` (or another safe type) inline or as an attachment, in the browser or through the server.
- Drop or paste a file on any tab; it opens in the best-fitting tab.
- Install as an app (PWA) that works offline when served from localhost or HTTPS; an installed copy shows a banner and reloads into each new release.
- Optional history of recent inputs, off by default, kept only in this browser's local storage, with a clear button. The EMV crypto and Download tabs are never recorded.

### Decoders
- APDU / card data: ISO 7816-4, ISO 14443, GlobalPlatform and EMV commands, responses and traces, TLV data elements and bitmap fields.
- Raw reader logs and contactless frame captures (CSV) in the APDU and TLV tabs: only card APDUs and TLV values are decoded, with a summary of skipped lines and channel checkboxes to include more. I-blocks are unwrapped, chained frames joined, polling collapsed and card response times shown.
- Masked values (X) are decoded and marked, including masks shorter than the declared length.
- EMV Contactless Kernel 8 (Book C-8 v1.2): its data objects, bit layouts and commands. Tags that Kernel 8 codes differently (AIP, TVR, Terminal Capabilities, Terminal Risk Management Data) follow the kernel detected in the trace or data, or chosen in the TLV tab; otherwise an "In Kernel 8" note gives the alternative.
- ISO 8583 messages: headers, TPDU, MTI, bitmaps, all 128 data elements, and DE 55 as an EMV tree.
- BER-TLV decoder and encoder.
- EMV Contactless Book B (Entry Point): Kernel Identifier-Terminal (96), POI Information (8B), Terminal Categories Supported List (9F3E), SDOL (9F3F) and the SEND POI INFORMATION command; Book A user interface messages and statuses in User Interface Request Data (DF8116).
- ASN.1 / DER: certificates, CSRs, CRLs and keys, with fingerprints and expiry warnings.
- Structure tab: 76 binary formats through Kaitai Struct, parsed in a Web Worker.
- Every decoded field is linked to its bytes in the hex view.

### EMV crypto helpers (test keys only)
- DES, TDES and AES; ISO 9797-1 MAC algorithms 1 and 3; AES and TDES CMAC; key check values; ICC master key and session key derivation; ARQC / ARPC; ISO 9564 PIN blocks; CVV.
- Keys are never stored or sent anywhere.
- DES, AES, CMAC, KCV and CVV results match published test vectors. EMV key derivation and TDES ARQC/ARPC are cross-checked against an independent implementation, not official EMV test vectors. **The AES variant of ARQC/ARPC has not been verified against any test vectors.**

### Packaging and CI
- Distroless, non-root Node.js 22 image (Debian 13) for linux/amd64 and linux/arm64, pinned by digest, with a health check.
- Unit tests, Playwright browser tests and an axe accessibility scan on every build; Trivy image scan that fails on fixable critical or high issues.
- Images published to ghcr.io (and Docker Hub when its secrets are set) with SBOM and SLSA provenance attestations; Renovate configuration for dependency updates.
