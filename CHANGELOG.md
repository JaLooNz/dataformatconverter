# Changelog

All notable changes to this project are recorded here. Releases are named by build date as `yy.mm.dd` (Asia/Singapore time). Every push to `main` publishes images tagged with that date and `latest`, and the pipeline creates the git tag and GitHub Release of the same name with the newest section below. A later release on the same day replaces that day's release, tag and image tag.

## [26.12.25] - 2026-12-25

First versioned release. Everything runs in the browser; the server only serves the page and the optional download endpoint.

### Converters and editors
- Convert between text, hex, binary, Base64, Base64url, Base32, Base32hex and percent-encoding, with format auto-detection.
- gzip, zlib and raw deflate decode (with header and checksum details) and encode; CBOR and MessagePack to and from JSON.
- Hex editor with insert and overwrite modes, undo, range selection, checksums, hashes and a data inspector.
- Diff tab (was Compare): binary diff with changed, inserted and deleted bytes marked, and a text diff (side by side or unified, changed words marked, ignore white space / case / line endings, copy as a unified diff). Both detect moved blocks.
- Fixes: archive names wrap only at folder separators; JSON and XML trees open alike; RSA / ECC Verify shows the checked signature (raw and DER); the chosen example stays selected (with Reload); the binary diff counts moved bytes once.
- User guide (docs/USER-GUIDE.md) with screenshots of every tool; Docker Hub overview page (docs/DOCKERHUB.md) linking to the README and the guide; clearer page title, description and keywords.
- Outline panel for navigation in the APDU / Card, TLV, JSON / XML, Archive, Structure and ASN.1 tabs (traces grouped by phase), plus a context menu on decoded fields; links between AFL records and their READ RECORD exchanges and between PPSE / PSE entries and their SELECTs, with Back.
- JSON tab is now JSON / XML: XML format, minify, validate and tree view.
- EMV CA public keys kept in this browser (add, edit, import from EFTlab-style tables, CSV, JSON, XML or terminal TLV, export), used by the APDU / Card and TLV tabs to recover and check issuer and ICC certificates and SDA, DDA, CDA, fDDA and XDA signatures.
- Crypto tab: hashes (SHA-1/2/3, SHAKE, SM3, MD5, RIPEMD-160), AES / TDES / DES / SM4 in ECB, CBC, CFB, OFB, CTR, GCM and CCM, MACs (CMAC, CBC-MAC, retail MAC, HMAC, GMAC) with verify, RSA (PKCS#1 v1.5, OAEP, PSS, ISO 9796-2 recovery, key generation), ECC up to P-521 plus Brainpool, secp256k1 and SM2 (ECDSA, EMV EC-SDSA, SM2 sign and encrypt, ECDH, point compression), on typed data, the whole buffer, the hex editor selection or an offset and length.
- Archive tab: open ZIP (ZIP64), 7z (LZMA, LZMA2, Deflate, BCJ, BCJ2, Delta), TAR (ustar, pax, GNU) and gzip / TAR.GZ, check CRCs, extract entries or everything as a ZIP, browse nested archives; create ZIP, TAR, TAR.GZ, gzip and 7z (LZMA or copy) in the browser.
- Text tab: character encoding conversion (UTF-8, UTF-16 and UTF-32 LE/BE, US-ASCII, ISO-8859-1, ISO-8859-15, Windows-1252, CP437, EBCDIC IBM037 and IBM1047) with BOM detection and handling, invalid byte offsets and unrepresentable characters reported; line ending detection and conversion (CRLF, LF, CR).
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
- EMV Contactless Kernels 2 (Mastercard, Book C-2 v2.12) and 3 (Visa, Book C-3 v2.12): every Kernel 2 data object with its length rule and bit layout (AIP, TVR, Terminal Capabilities, Terminal Risk Management Data, Kernel Configuration, Outcome Parameter Set, Error Indication, UIRD, data storage objects, Third Party Data), the Kernel 3 codings of TTQ, CTQ, Card Authentication Related Data, Form Factor Indicator, IAD and Integrated Data Storage, and the commands of each kernel (Kernel 2 GET / PUT DATA, GENERATE AC with the CDOL1 / DSDOL split; Kernel 3 GPO and EXTENDED GET PROCESSING OPTIONS).
- EMV Contactless Kernels 4 (American Express, Book C-4 v2.12) and 5 (JCB, Book C-5 v2.12): their data elements with Annex length rules and kernel-specific codings (Kernel 4: AIP, TVR, 9F6D, Terminal Type - Modified, 9F6E, 9F70, Mobile CVM Results and Mobile CVM; Kernel 5: AIP with EMV / Legacy Mode, TVR, Terminal Interchange Profile, Terminal Compatibility Indicator, Issuer Update Parameter, Device Information, Cardholder Verification Status, Partner Discretionary Data, Combination Options), and the GPO / GENERATE AC checks of each kernel.
- EMV Contactless Kernels 6 (Discover, Book C-6 v2.12) and 7 (UnionPay, Book C-7 v2.11): their data objects and kernel-specific codings (TTQ, CPR, Contactless CVR, CTQ, AIP, Card Authentication Related Data, offline balance, Data Storage directory and containers), DATA GPO / RESUME GPO and the other Kernel 6 commands, Kernel 7 GPO checks and transaction log records.
- EMV 4.4 Books 1-4 data elements: every Book 3 Annex A tag (now with the biometric templates and Biometric Terminal Capabilities), Annex A length and format checks as warnings, EMV 4.4 bit meanings (XDA, ECC and biometric bits in AIP, TVR and Terminal Capabilities; biometric CVM codes; VERIFY qualifiers), Account Type / MCC / Terminal Type enumerations, DOL length notes, and RSA / ECC certificate and signature layouts (Book 2). Kernel selection for every contactless kernel module: a *Kernel* select (Auto, Generic EMV, loaded C-2 ... C-8) in the APDU / Card and TLV tabs; Auto detects the kernel from the kernel modules, the PPSE Kernel Identifier or, as a noted heuristic, the AID's RID.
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
