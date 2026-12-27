# Data Format Converter

**Offline data format converter, hex editor and EMV / APDU / TLV decoder that runs in your browser.** One container, no dependencies, and your data never leaves your machine.

![APDU trace decoded field by field](https://raw.githubusercontent.com/JaLooNz/dataformatconverter/main/docs/screenshots/apdu-trace.png)

## Quick start

```sh
docker run --rm -p 127.0.0.1:8080:8080 jaloonz/dataformatconverter:latest
```

Open http://localhost:8080. Everything runs in the browser, works offline once loaded, and can be installed as an app.

Locked down, with no network access needed:

```sh
docker run --rm -p 127.0.0.1:8080:8080 --read-only --cap-drop ALL --security-opt no-new-privileges jaloonz/dataformatconverter:latest
```

## What it does

- **Convert:** hex, Base64, Base64url, Base32, binary, percent-encoding, UTF-8 / UTF-16 / UTF-32 / Windows-1252 / EBCDIC text and line endings, gzip / zlib, CBOR, MessagePack.
- **Edit and compare:** hex editor with checksums, hashes and a data inspector; binary and text diff with moved-block detection.
- **Decode smart card and payment data:** ISO 7816 APDUs and traces, reader logs and frame captures, EMV Books 1–4, A, B and Kernels C-2 to C-8, BER-TLV, GlobalPlatform, ISO 14443, ISO 8583. EMV offline data authentication (SDA, DDA, CDA, XDA) with CA public keys you import.
- **Files:** ZIP, 7z, TAR and gzip archives; ASN.1 / X.509 certificates, keys and CSRs; JSON and XML; 76 binary file formats.
- **Test cryptography:** SHA-2, SHA-3, SM3 and other hashes; AES, TDES, SM4; CMAC, retail MAC, HMAC; RSA (PKCS#1, OAEP, PSS, ISO 9796-2); ECDSA, EC-SDSA and SM2 up to P-521; EMV cryptograms, session keys, PIN blocks.

## Documentation

- [README](https://github.com/JaLooNz/dataformatconverter#readme): features, configuration, security and API.
- [User guide](https://github.com/JaLooNz/dataformatconverter/blob/main/docs/USER-GUIDE.md): a step-by-step tour of every tool, with screenshots.
- [Changelog](https://github.com/JaLooNz/dataformatconverter/blob/main/CHANGELOG.md) and [releases](https://github.com/JaLooNz/dataformatconverter/releases).

## Tags

- `latest`: the newest build of `main`.
- `yy.mm.dd` (for example `26.12.27`): the release of that day.
- `sha-<commit>`: a specific commit.

Images are multi-arch (linux/amd64, linux/arm64), distroless, run as a non-root user, and carry SBOM and SLSA provenance attestations. Also published as `ghcr.io/jaloonz/dataformatconverter`.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `8080` | Port to listen on |
| `HOST` | `0.0.0.0` | Interface to bind |
| `MAX_BODY_BYTES` | `10485760` | Largest accepted download body |

Source and issues: [github.com/JaLooNz/dataformatconverter](https://github.com/JaLooNz/dataformatconverter). Licence: MIT.
