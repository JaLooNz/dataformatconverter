# Data Format Converter: user guide

This guide shows you how to use each tool in Data Format Converter, step by step. You do not need to be a developer to follow it.

## Contents

- [What it is](#what-it-is)
- [Getting started](#getting-started)
- [Finding your way](#finding-your-way)
- [Convert](#convert)
- [Text](#text)
- [Hex editor](#hex-editor)
- [Diff](#diff)
- [APDU / Card](#apdu--card)
- [EMV crypto](#emv-crypto)
- [Crypto](#crypto)
- [TLV](#tlv)
- [Structure](#structure)
- [Archive](#archive)
- [ASN.1](#asn1)
- [JSON / XML](#json--xml)
- [Download](#download)
- [Tips and keyboard shortcuts](#tips-and-keyboard-shortcuts)
- [Privacy and security](#privacy-and-security)
- [Troubleshooting](#troubleshooting)
- [FAQ](#faq)

## What it is

Data Format Converter is a set of tools for looking at and changing data. It can:

- convert between hex, Base64, binary, text and other encodings,
- edit bytes in a hex editor,
- compare two files or texts,
- decode smart card and payment card traffic (APDUs, EMV, TLV),
- run test cryptography (hashes, ciphers, MACs, RSA, ECC, EMV cryptograms),
- open certificates, keys, archives and many file formats.

It runs in your web browser. All the work happens on your own computer: your data is never sent to a server. After the first visit it also works offline.

All the data in this guide is made up, including the card data, keys and AIDs. RID `A000000999` is not assigned to any card scheme.

## Getting started

You can run the app in two ways. Both serve the page at http://localhost:8080.

**With Docker**

1. Install Docker.
2. Run this command:

   ```sh
   docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/jaloonz/dataformatconverter:latest
   ```

3. Open http://localhost:8080 in your browser.

**With Node.js** (version 22 or later)

1. Download or clone the project.
2. In the project folder, run `npm start`.
3. Open http://localhost:8080 in your browser.

The app has no other dependencies. See the [README](../README.md) for more ways to run it.

**Install it as an app and use it offline**

The page is a Progressive Web App. After your first visit, the browser keeps a copy of every file.

1. Open the app once at `http://localhost:8080` (or over HTTPS).
2. In Chrome or Edge, choose **Install app** in the address bar or menu. On a phone, choose **Add to Home Screen**.
3. You can now start it like any other app, even when the server is stopped. An **Offline** badge shows in the header when there is no connection.

When a new version is available, a banner says "A new version is available". Click **Reload** to use it.

## Finding your way

**Tabs.** The tools are tabs across the top of the page: Convert, Text, Hex editor, Diff, APDU / Card, EMV crypto, Crypto, TLV, Structure, Archive, ASN.1, JSON / XML and Download. Click a tab to open it. The address bar shows the tab (for example `#apdu`), so you can bookmark a tab.

**The working buffer.** Most tabs share one set of bytes, called the *buffer*. The Convert tab and the hex editor always show it. Buttons named **Use buffer** or **Use Convert input** take those bytes into another tab. Buttons named **Use as buffer** put a result into the buffer.

**Drag and drop.** Drop a file anywhere on the page. The app reads it in the browser and opens it in the tab that fits best. A bar then says what it did and offers **Open in:** buttons for other tabs. Click **Dismiss** to close the bar. You can also paste a file from the clipboard (outside the text boxes).

![A dropped trace file opened in the APDU / Card tab, with the "Open in" buttons](guide/drop-open-in.png)

**The Outline panel.** Tabs that show a decoded tree (APDU / Card, TLV, Structure, Archive, ASN.1 and JSON / XML) have an **Outline** (or **Tree**) panel on the left. It gives a short overview of the data, for example one line per command in a card trace.

1. Click a line in the outline to jump to that part of the tree.
2. Type in **Filter** to show only lines that contain your text.
3. Click the small triangles to open or close groups.

**The context menu.** Right-click a field in a decoded tree (or press **Shift+F10** or the Menu key on it). The menu offers:

- **Show in outline**: highlight the field in the Outline panel.
- **Copy value**: copy the value of the field.
- **Copy path**: copy the path of the field, from the top of the tree.
- **Collapse siblings**: close the other fields at the same level.

![The context menu of a decoded field](guide/apdu-context-menu.png)

**Links between fields.** Some fields link to another part of the data. For example, an AFL record links to the READ RECORD command that read it. Click the **→** link to go there. A **← Back** button then appears on the target. Click it, or press **Alt+Left**, to go back.

**Bytes pane.** Next to most trees there is a hex view of the bytes. Hover a byte to see which field it belongs to. Click a field or a byte to select it. Clear **show bytes** to hide the raw bytes inside the tree.

**History (off by default).** The **History** button in the top right corner opens *Recent inputs*. It is off until you tick **Remember recent inputs on this device**. When on, it keeps your last 20 inputs in this browser only. The EMV crypto, Crypto and Download tabs are never recorded. Untick the box, or click **Clear history**, to delete everything stored.

![The History dialog, off by default](guide/history-dialog.png)

## Convert

Use this tab to turn data from one encoding into another, for example hex into text or Base64.

**How to convert data**

1. Paste your data into the big input box, or click **Load file**.
2. Leave **Input format** on **Auto-detect**, or pick the format yourself (Text, Percent-encoding, Hex, Binary, Base64, Base64url, Base32, Base32hex, gzip, zlib, Raw deflate, JSON, CBOR or MessagePack).
3. Click **Convert**. The detected format shows next to the buttons.
4. Read the result in the **Hex**, **Base64**, **Binary**, **Text (UTF-8)** and **JSON** boxes. Click **Copy** above a box to copy it.
5. To get another encoding, choose it in **Output format** under **Encode as** (for example Base32, gzip or CBOR).
6. Click **Clear** to start again.

Tips:

- Untick **spaced** to get hex without spaces. Tick **URL-safe** for URL-safe Base64.
- If the input could be more than one format, small buttons let you pick the right one.

![Hex converted to text, Base64, binary and Base32](guide/convert-hex-to-text.png)

## Text

Use this tab to check and change line endings (CRLF, LF, CR) and character encodings (UTF-8, UTF-16, Windows-1252, EBCDIC and more).

**How to convert a text file to UTF-8 with LF line endings**

1. Click **Load file**, or paste text. For bytes, choose **Hex bytes** or **Base64 bytes** in **Input is**.
2. Leave **Source encoding** on **Auto-detect**, or pick the encoding.
3. Choose the **Target encoding**, for example **UTF-8**.
4. Choose the **Line endings**, for example **LF (Unix, \n)**.
5. Click **Convert**.
6. Read the **Input** report: it names the detected encoding and counts the line endings. Invalid bytes are listed with their offsets.
7. Click **Download** to save the result, or **Use as buffer** to use it in other tabs.

Other options: **Byte order mark** (keep, add or remove), **Characters the target cannot represent** (replace with `?` or report an error) and **NEL (U+0085, EBCDIC NL) is a line break**.

![Windows-1252 text with CRLF line endings converted to UTF-8 with LF](guide/text-encoding-line-endings.png)

## Hex editor

Use this tab to look at and change single bytes.

**How to edit bytes**

1. Load data in the Convert tab, or drop a file on the page. The hex editor shows the same buffer.
2. Click a byte in the hex column (or a character in the ASCII column) and type.
3. By default the editor is in *overwrite* mode: typing replaces bytes. Click **Insert mode: off** (or press the Insert key) to insert bytes instead.
4. Use **Insert byte**, **Delete byte** and **Append 00** to change the length.
5. Use **Undo** and **Redo** (Ctrl+Z and Ctrl+Y) to step back and forward.
6. Type an offset in **Go to offset** (for example `0x40`) to jump there.

**How to select and copy bytes**

1. Drag across bytes, or Shift+click, or use Shift+arrow keys. **Select all** (Ctrl+A) selects everything.
2. Choose a format in **Copy as**, then click **Copy** (or press Ctrl+C).
3. To paste hex, click **Paste hex**, type the bytes and click **Paste at cursor** (or press Ctrl+V in the editor).
4. Click **Clear selection** (or press Escape) when you are done. While bytes are selected, **Delete byte** becomes **Delete selection**.

The **Data inspector** on the right shows the bytes at the cursor as numbers, floats, binary, BCD and characters, in little-endian and big-endian. Open **Checksums & hashes** for CRCs and hashes of the selection or of the whole buffer.

![The hex editor with six bytes selected and the data inspector](guide/hex-editor-selection.png)

## Diff

Use this tab to compare two pieces of data: bytes (binary) or lines of text.

**How to compare two binary files**

1. Leave **Diff as** on **Binary (bytes, hex view)**.
2. Paste data into **A (original)** and **B (changed)**, or click **Load file** or **Use buffer** on each side.
3. Leave **Mode** on **Aligned (finds insertions and deletions)**. Choose **Positional (same offsets)** to compare byte by byte at the same offsets.
4. Keep **Detect moved blocks** ticked to find runs of 8 or more bytes that moved.
5. Click **Compare**.
6. Read the summary line, for example "3 differences: 1 changed, 1 inserted, 0 deleted, 1 moved (8 bytes, ⇅)". The bytes of a moved block count only as moved, not also as deleted and inserted, and each moved block is one difference. Changed bytes have a wavy underline, inserted bytes are boxed, deleted bytes are struck through and moved blocks have a dashed box with ⇅ in the margin.
7. Click **Next difference** and **Previous difference** (or press **n** and **p**) to step through the rows of the **Differences** list. Click a row to jump to it. A moved block has two rows, one where it was deleted from A and one where it was inserted in B. Click its "moved from / to" button to jump to the other end.

Each pane shows its own offsets. Gaps keep the A and B rows lined up, so the A and B offsets on the same row can differ.

Click **Swap A and B** to swap the two sides.

![Binary diff with a moved 8-byte block, a changed byte and an inserted byte](guide/diff-binary-moved.png)

**How to compare two texts**

1. Choose **Diff as** **Text (lines)**.
2. Paste or load the two texts and click **Compare**.
3. Choose **View**: **Side by side** or **Unified**.
4. Set **Ignore white space**, **Ignore case** and **Ignore line endings (CRLF / LF)** as needed.
5. Changed words in a changed line are marked. Moved lines show ⇅ and a button such as "moved to B lines 7–8" that jumps to the other place.
6. Click **Copy unified diff** to copy a standard unified diff.

![Text diff side by side, with changed words and a moved block](guide/diff-text-side-by-side.png)

## APDU / Card

Use this tab to decode smart card traffic: single commands and responses, whole traces, reader logs, ATRs, ISO 14443 frames, EMV data elements and ISO 8583 messages.

**How to decode a single command or response**

1. Paste the hex into the box, for example `00A404000E325041592E5359532E444446303100`.
2. Leave **Decode as** on **Auto-detect**, or pick a decoder.
3. Click **Decode** (or press Ctrl+Enter).
4. Read the tree. Each field shows its name, its meaning, its bytes and the standard it comes from. Tick **show unset bits** to see every bit of a bitmap.

Use **Example** to load a ready-made example. The example's name stays in the box while it is loaded. When you change the input, the box goes back to **Choose...**. Click **Reload** to load the chosen example again. **Use Convert input** takes the text from the Convert tab.

**How to decode a trace**

A trace is a list of lines: `>` for a command and `<` for a response.

1. Paste the trace, or choose **Example** › **EMV contactless trace (PPSE, SELECT, GPO, GENERATE AC)**.
2. Click **Decode**.
3. Use the **Outline** to move between the steps: PPSE, application selection, get processing options, read records and generate application cryptogram. Warnings and problems show as labels.

![A decoded EMV contactless trace with the Outline panel](guide/apdu-trace-outline.png)

**How to decode a reader or driver log**

Logs from readers and drivers mix card traffic with other lines. The app finds the card APDUs and skips the rest.

1. Paste the log, or choose **Example** › **Reader log (driver + RF noise)**.
2. Click **Decode**.
3. Under **Log channels**, tick the channels you want to decode. By default only the card APDUs are ticked. The summary below says what was decoded and skipped.

![Log channels and summary for a reader log](guide/apdu-reader-log-channels.png)

**Masked hex.** Card data is often masked with `X`, for example `5A08XXXXXXXX00001234`. The app decodes each `X` as 0 and marks the masked fields. Try **Example** › **Masked response APDU (X, mask shorter than the length)**.

**Kernel.** Some EMV tags mean different things in different contactless kernels. **Kernel** **Auto** detects the kernel from the trace. You can also choose **Generic EMV** or a kernel from **C-2** to **C-8**.

**AFL and PPSE links**

In a trace, the AFL (Application File Locator) from GET PROCESSING OPTIONS is decoded entry by entry. Each record links to the READ RECORD command that read it, and the AFL summary says which records were not read. In the same way, each PPSE directory entry links to the SELECT that selected it.

1. Decode a trace with a GET PROCESSING OPTIONS response and READ RECORD commands.
2. Open the **AFL** field and an **AFL entry**.
3. Click **→ exchange #4** on a record to jump to the command.
4. On the target, click **← Back** (or press **Alt+Left**) to return.
5. A READ RECORD command also has an **AFL** field that links back to its AFL record.

![An AFL record linked to its READ RECORD exchange, with the Back button](guide/apdu-afl-links.png)

**CA public keys and offline data authentication**

With EMV CA public keys stored in the browser, the app recovers the issuer and ICC certificates in a trace and checks the SDA, DDA, CDA and XDA signatures. The keys are public keys. They are stored in this browser's local storage, only when you add or import one.

*Try it with the built-in example*

1. Choose **Example** › **EMV offline data authentication with a made-up CA key (SDA, DDA, CDA certificates and signatures)**.
2. A note says that the example's made-up CA key (A000000999 / 92) is not stored. Click **Add the example's test CA key**.
3. The **Offline data authentication (CA public keys)** section at the top of the tree now says "verified" for each certificate and signature.

*Import keys from a list (for example a table from EFTlab)*

1. Click **CA keys (0)**. The **EMV CA public keys** dialog opens. The number shows how many keys are stored.
2. Open **Import keys**.
3. Paste the key list into **Key list**, or click **Open file…**. You can paste a table copied from a web page such as EFTlab's CA public key list (tab separated, markdown or CSV), simple lines like `A000000999,92,<modulus>,03`, JSON, XML or terminal TLV.
4. Click **Preview import**. Nothing is stored yet. The preview lists each line as OK, skipped, or with a check sum mismatch.
5. If some keys are already stored, choose **Replace them** or **Keep the stored ones (skip)**.
6. Click **Save keys** (the button shows the number, for example **Save 2 keys**). Click **Cancel** to stop.

*Add, export or delete keys*

- Open **Add a key**, fill in **RID**, **Index**, **Exponent** and **Modulus** (or choose **ECC** and fill in the public key), and click **Save key**.
- Each stored key has **Edit** and **Delete** buttons.
- **Export JSON** saves all stored keys to a file.
- **Clear all**, then **Yes, delete all stored keys**, removes them all.

![Importing two made-up CA keys from an EFTlab-style table](guide/capk-import-preview.png)

![Certificates and signatures verified with the stored made-up CA key](guide/apdu-oda-verified.png)

Use only test keys you trust. Do not rely on keys copied from unknown sources.

## EMV crypto

Use this tab to compute EMV test values with test keys: block ciphers, MACs, KCVs, key derivation, ARQC / ARPC, PIN blocks and CVV.

The keys stay in the fields on the page. They are not stored, sent or logged. Click **Clear keys** to empty every key and every result.

**How to compute and check an ARQC**

1. Open **ARQC / ARPC**.
2. Click **Example** to fill in a test session key and typical transaction data. Or fill in **Session key** and **Transaction data (CDOL1 data block)** yourself.
3. If you have TLV data, paste it into **TLV for "Build data"** and click **Build data**. The app joins the values in CDOL1 order.
4. Click **Compute ARQC**. The result shows in **Cryptogram**.
5. To check an ARQC, paste it into **ARQC to verify** and click **Compute ARQC** again. **Verification** says **Match** or not.
6. Choose the **ARPC method**, fill in the **Authorisation response code (ARC)**, and click **Compute ARPC**.
7. Open **Intermediate values** to see each step.

The other sections work the same way: open the section, fill in the fields (or click **Example**), and click the button. Each section explains what it does at the top.

![ARQC computed and verified, with intermediate values](guide/emv-crypto-arqc.png)

## Crypto

Use this tab for general test cryptography: hashes, symmetric ciphers, MACs, RSA and ECC (including EC-SDSA and SM2).

Keys, data and results stay in memory on this page. They are not stored, sent or logged, and History never records this tab. Click **Clear keys** to empty every key and result.

**Choose the input data**

All operations use the **Input data** box at the top.

- **Typed data**: type the data and choose its **Format** (Hex, Text (UTF-8) or Base64).
- **Working buffer**: use the bytes from the Convert tab or hex editor. Then choose a **Range**:
  - **Whole buffer**: all bytes.
  - **Hex editor selection**: only the bytes you selected in the hex editor.
  - **Offset and length**: type an **Offset** and a **Length**. Choose **Numbers in** **Hex** or **Decimal**. Leave the length empty to go to the end of the buffer.

The line under the box shows exactly which bytes are used.

**How to hash part of a file**

1. Load the file in the Convert tab (or drop it on the page).
2. In Crypto, choose **Working buffer** and **Offset and length**.
3. Type the offset and length.
4. Open **Hash**, choose an **Algorithm** (for example SHA-256, SHA-3, SM3 or "All algorithms") and click **Hash**.
5. Click **Copy**, **Use as buffer**, or **Replace range in buffer** to use the digest.

![Hash of a range of the buffer, given by offset and length](guide/crypto-buffer-range-hash.png)

**How to encrypt or decrypt**

1. Open **Encrypt / decrypt (AES, DES, TDES, SM4)**.
2. Choose the algorithm and the mode (ECB, CBC, CFB, OFB, CTR, GCM or CCM), and fill in the key and IV.
3. Click **Encrypt** or **Decrypt**.

**How to check a MAC**

1. Open **MAC generate / verify**.
2. Choose the MAC type (CMAC, CBC-MAC, Retail MAC, HMAC or GMAC) and fill in the key.
3. Click **Generate MAC** to compute it.
4. To check a MAC, paste it into **Expected MAC (for Verify)** and click **Verify MAC**. The result says **Valid** or **Invalid**. A shorter expected MAC is compared with the start of the computed one.

**How to use RSA**

1. Open **RSA key**. Choose a **Key size** and click **Generate key pair**, or paste a key. Click **Show key details** to see it, or **Export** to save it as PEM or DER.
2. Open **RSA encrypt / decrypt** and click **Encrypt** or **Decrypt**.
3. Open **RSA sign / verify** and click **Sign** or **Verify**. After **Verify**, the **Signature** output shows the signature that was checked, so you can copy it or use it as the buffer.

**How to sign with ECC (ECDSA, EC-SDSA or SM2)**

1. Open **ECC key**. Choose a curve (for example **P-256**, or **SM2** for SM2) and click **Generate key pair**. You can also **Import** a key, or use **Public key from private**.
2. Open **ECDSA / EC-SDSA (EMV) / SM2 sign and verify**.
3. Choose the **Scheme**: **ECDSA**, **EC-SDSA (Schnorr; EMV)** or **SM2 (SM3 hash)**. For EC-SDSA, choose the **EC-SDSA variant** (EMV or ISO/IEC 14888-3).
4. Click **Sign**. The signature fills the **Signature** box.
5. Click **Verify**. The result says **Valid: the signature is correct** or **Invalid**. The **Signature** output shows the signature that was checked. For ECDSA and SM2, it is also shown as **raw r || s** and as **DER**, whichever form you pasted.

Other ECC sections: **EC public key: compress / decompress**, **SM2 encrypt / decrypt** and **ECDH shared secret**.

![EC-SDSA (EMV variant) on P-256: signed and verified](guide/crypto-ec-sdsa-sign-verify.png)

## TLV

Use this tab to decode and build BER-TLV data, such as EMV records and templates.

**How to decode TLV**

1. Paste hex or Base64 into the **Decode** box, or choose an **Example**. As on the APDU / Card tab, the example stays selected until you change the input, and **Reload** loads it again.
2. Leave **skip 00/FF padding** and **name and interpret tags** ticked to get EMV tag names and meanings.
3. Click **Decode**.
4. Read the tree, the Outline and the bytes pane below.

**How to build TLV from JSON**

1. Write the structure as JSON in the **Encode** box. Each node has a `tag` and one of `value` (hex), `text` (UTF-8) or `children`.
2. Click **Encode**. The result shows in **Encoded hex**.
3. Tip: click **Decoded tree to JSON** to turn the decoded data into JSON, change it, then click **Encode**.

The TLV tab can also read reader logs and masked hex, and it uses the same **Kernel** setting and **CA keys** as the APDU / Card tab.

![An FCI template decoded, turned into JSON and encoded again](guide/tlv-decode-encode.png)

## Structure

Use this tab to see the inner structure of a binary file, such as a PNG image, a ZIP file or an executable. It uses Kaitai Struct format descriptions.

**How to parse a file**

1. Click **Load file**, or drop a file on the page. The tab uses the current buffer.
2. Leave **Format** on **Auto-detect**. The app finds the format from its signature and shows how sure it is, for example "PNG (Portable Network Graphics) file 99%". You can also pick a format.
3. Click **Parse** if it did not run by itself.
4. Read the fields in the tree. Each field has a byte range in the bytes pane.

![A small PNG file parsed into its fields](guide/structure-png.png)

## Archive

Use this tab to open, test, extract and create archives: ZIP, 7z, TAR, gzip and TAR.GZ.

**How to open an archive and extract files**

1. Under **Open an archive**, click **Load file** (or **Use buffer**, or drop the file on the page).
2. The list shows each entry with its size, ratio, date, method and check. Entries in folders are indented, and long paths wrap after a `/`.
3. Type in **Filter** to find entries by name.
4. Click **Test all** to decompress every entry and check its CRC32.
5. For one entry, click **Download**, **Hex editor** (opens it in the hex editor) or **Open in...** (choose another tab).
6. Click **Extract all as ZIP** to download all files as one ZIP.
7. Click **Close** when you are done.

![A ZIP archive opened and tested](guide/archive-open-list.png)

**How to open an archive inside an archive**

1. Entries that are archives themselves have a **Browse** button. Click it.
2. The path above the list (for example `test-bundle.zip › inner-configs.zip`) shows where you are. Click a part of the path to go back.

![A nested ZIP opened with Browse](guide/archive-nested.png)

**How to create an archive**

1. Under **Create an archive**, click **Add files**. You can also type a name in **Buffer file name** and click **Add buffer as file**.
2. Rename files in the list if you like. Names can contain folders, for example `a/b.txt`. Click **Remove** to take a file out.
3. Choose a **Format**: ZIP (deflate), ZIP (stored), TAR, TAR.GZ or GZIP (one file).
4. Check the **File name**.
5. Click **Create & download**, or **Create & use as buffer** to use the archive in other tabs.

![Two files ready to be put into a TAR.GZ archive](guide/archive-create.png)

Encrypted entries and some compression methods (such as bzip2 or LZMA inside ZIP) are listed but cannot be extracted.

## ASN.1

Use this tab to read certificates, keys, certificate requests (CSRs), CRLs and other ASN.1 (BER / DER / PEM) data.

**How to decode a certificate**

1. Paste the PEM text (`-----BEGIN CERTIFICATE-----` …), or DER as Base64 or hex. You can also click **Load file**, **Use buffer**, or choose an **Example**.
2. Click **Decode** (or press Ctrl+Enter).
3. Read the summary line: type, key, subject, and expiry date. SHA-256 and SHA-1 fingerprints show below it.
4. Read the tree. Common OIDs have names, and dates show how many days are left.
5. If the PEM text has more than one block, choose it in **PEM block**.

Problems, such as broken DER rules or expired dates, are listed above the tree.

![A self-signed example certificate decoded](guide/asn1-certificate.png)

## JSON / XML

Use this tab to format, minify and check JSON or XML, and to browse it as a tree. The app detects JSON or XML from the text.

**How to format and browse JSON or XML**

1. Paste the text into the big box.
2. Choose an **Indent** (2 spaces, 4 spaces or Tab).
3. Click **Format** to pretty-print it, or **Minify** to remove white space.
4. Click **Validate** to check it. Errors show below the box.
5. Use the **Tree** panel on the left. JSON and XML trees open the same way: the root and its first level are expanded, and deeper levels are collapsed. In a large document, first-level items with many children also start collapsed. Click an item to select it in the text.
6. Click **Copy** to copy the text.

JSON numbers keep their exact digits, and duplicate keys are flagged.

![Formatted JSON with the tree; choosing "amounts" selects it in the text](guide/json-format-tree.png)

![Formatted XML with its tree](guide/xml-format-tree.png)

## Download

Use this tab to save the current buffer as a file.

**How to save the buffer**

1. Type a **Filename**.
2. Choose **Content-Disposition**: **attachment (save file)** or **inline (open in browser)**. For inline, choose a type in **Open as**.
3. Under **Where the file is built**, leave **In the browser** selected. The data then never leaves the page. **Via the server** sends the bytes to the app's own server, which sends them back as a download.
4. Click **Download**.

![The Download tab](guide/download.png)

## Tips and keyboard shortcuts

| Key | Where | What it does |
| --- | --- | --- |
| Ctrl+Enter | Text boxes in most tabs | Runs the main action (Convert, Decode, Compare) |
| n / p | Diff | Next / previous difference (outside the text boxes) |
| Alt+Left | Decoded trees | Go back after following a link |
| Enter | Decoded trees | Follow the link of the focused field |
| Shift+F10 or Menu key | Decoded trees | Open the context menu |
| Arrow keys | Decoded trees and outlines | Move, open and close items |
| Insert | Hex editor | Switch insert / overwrite mode |
| Ctrl+Z / Ctrl+Y | Hex editor | Undo / redo |
| Ctrl+A / Escape | Hex editor | Select all / clear the selection |
| Ctrl+C / Ctrl+V | Hex editor | Copy the selection / paste hex |
| Alt+Left / Alt+Right | Hex editor | Switch between the hex and ASCII column |
| Ctrl+Home / Ctrl+End | Hex editor | Jump to the start / end |
| Enter | EMV crypto fields | Runs the section's main action |

More tips:

- Each tab has **Example** data where it makes sense. It is a quick way to learn what a tool does.
- Buttons named **Use buffer** and **Use as buffer** move data between tabs.
- Buttons named **Copy** copy to the clipboard.

## Privacy and security

- **Your data stays on your computer.** Everything runs in the browser. The only exception is **Via the server** in the Download tab, and the server is the one you started.
- **Local storage is used for two things only**, and only on this device:
  - **History**, when you turn it on (it is off by default).
  - **EMV CA public keys**, when you add or import them. These are public keys, not secrets.
- **Keys in EMV crypto and Crypto are never stored.** They stay in the page until you click **Clear keys** or close the tab.
- **Use test keys only.** These tools are for testing and learning. Do not paste real production keys, real PINs or real card numbers.
- **The app does not load anything from other websites.** It works offline once installed.

## Troubleshooting

**I cannot install the app, or it does not work offline.**
Installing and offline mode need a *secure context*: `http://localhost` or HTTPS. If you open the app from another device over plain HTTP (for example `http://192.168.1.10:8080`), it works but cannot be installed. Put it behind an HTTPS reverse proxy, or open it on the same machine as `localhost`.

**The output text box shows LF line endings, even though I chose CRLF.**
Browsers always store line breaks in text boxes as LF. This is normal. The hex output, **Copy**, **Use as buffer** and **Download** carry the line endings you chose. Check the **Output bytes (hex)** box to see them (`0D 0A` is CRLF).

**A big file does not show in the text box.**
Large inputs are capped so the page stays fast. For example, a big buffer is not shown in the Convert input box, and the app says so in a note under the box. The data is still loaded; other tabs can use it. Files over 64 MiB are not opened by drag and drop. Archives stop decompressing at 256 MiB in total. Very large JSON or XML trees show only the first part, and the tree says so.

**A certificate says "CA public key … not stored".**
The trace needs a CA public key that is not in this browser. Click **CA keys** and add or import the key, then decode again.

**"Via the server" does not work.**
It needs a connection to the server. When you are offline, use **In the browser** instead.

**My history is gone.**
History is off by default. Turning it off deletes everything stored. Clearing the browser's site data also deletes it, and the stored CA keys too.

## FAQ

**Does the app send my data anywhere?**
No. All decoding, converting and crypto runs in your browser.

**Do I need an internet connection?**
Only to get the app the first time. After that it works offline, as long as you opened it on `localhost` or over HTTPS.

**Can I use real card data or real keys?**
Please do not. The app is meant for test data and test keys. Mask card numbers with `X` if you need to share a trace; the app can still decode it.

**Where do I get CA public keys?**
Your card scheme or test tool supplier provides test CA keys. You can paste a table from a public list such as EFTlab's CA public key list into **Import keys**. Check where the keys come from before you trust a result.

**Can I keep my settings and inputs between visits?**
Turn on **History** to keep recent inputs. CA keys are kept once you save them. Nothing else is stored.

**Which browsers are supported?**
Use a current desktop or mobile browser. The automated tests run in Chromium (Chrome and Edge). Installing as an app works best in Chrome and Edge.

**Can I script it?**
The server has one API, `POST /api/download`. Open **API usage** in the Download tab for examples. Everything else happens in the page.
