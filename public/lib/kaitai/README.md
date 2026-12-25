# Kaitai Struct parsers for the Structure tab

This directory holds everything the **Structure** tab needs to identify binary file formats and show them as a field tree with byte ranges, fully offline:

- `KaitaiStream.js` - the Kaitai Struct JavaScript runtime (Apache-2.0, unmodified).
- `formats/*.js` - parsers generated from [kaitai_struct_formats](https://github.com/kaitai-io/kaitai_struct_formats) in debug mode (each field records its start/end offset).
- `format-index.js` - generated metadata: id, title, category, extensions, MIME types, license, source URL, magic bytes and the files of each format.
- `registry.js` - `KaitaiFormats`: list formats, load a parser on demand (`<script>` from the same origin, or `importScripts` in the worker, or `require` in Node) and `parse()`.
- `structure-core.js` - `StructureCore.detect(bytes, {filename})` and `StructureCore.parse(id, bytes)` -> `{ fields, errors }` in the shared Field model.
- `structure-worker.js` - runs detection and parsing in a Web Worker so big or hostile files cannot freeze the page (the worker is terminated after a timeout).
- `inflate.js` - small zlib/deflate decoder (with an output size limit) used for `process: zlib` fields in the browser and in Node.

## Rebuilding

```sh
scripts/build-kaitai.sh            # installs the compiler into a temp dir, clones the formats, builds
```

The script installs `kaitai-struct-compiler` and `yaml` into a temporary directory (never into this repository) and clones kaitai_struct_formats at the pinned commit, then runs `node scripts/build-kaitai.js`. To add a format, add it to `FORMAT_LIST` in `scripts/build-kaitai.js` (with magic bytes if it has any) and rebuild. Only `.ksy` files whose `meta/license` is on the allow list (and whose imports are too) are built; others are reported as skipped. Run `npm test` afterwards (`test/structure.test.js` checks that every generated file has a permissive license entry).

Built with kaitai-struct-compiler 0.11.0, runtime 0.11.0, kaitai_struct_formats @ `41667e5bf0ba10a454e20f2f059aa1750f4c9a7f`.

## Formats (76)

| Id | Title | Category | Detected by | License |
| --- | --- | --- | --- | --- |
| `png` | PNG (Portable Network Graphics) file | Image | 89504E470D0A1A0A@0 | CC0-1.0 |
| `gif` | GIF (Graphics Interchange Format) image file | Image | 474946383761@0, 474946383961@0 | CC0-1.0 |
| `jpeg` | JPEG / JFIF image | Image | FFD8FF@0 | CC0-1.0 |
| `bmp` | BMP bitmap image | Image | 424D@0 | CC0-1.0 |
| `ico` | Microsoft Windows icon file | Image | 00000100@0 | CC0-1.0 |
| `webp` | WebP | Image | 52494646@0 + 57454250@8 | CC0-1.0 |
| `exif` | TIFF / Exif | Image | 49492A00@0, 4D4D002A@0 | CC0-1.0 |
| `icc_4` | ICC profile, version 4 | Image | 61637370@36 | CC0-1.0 |
| `tga` | TGA (Truevision TARGA) image | Image | extension only | CC0-1.0 |
| `pcx` | PCX image | Image | extension only | CC0-1.0 |
| `zip` | ZIP archive file | Archive | 504B0304@0, 504B0506@0 | CC0-1.0 |
| `gzip` | gzip compressed file | Archive | 1F8B08@0 | CC0-1.0 |
| `rar` | RAR (Roshall ARchiver) archive files | Archive | 526172211A07@0 | CC0-1.0 |
| `lzh` | LHA / LZH archive | Archive | 2D6C68@2, 2D6C7A@2 | CC0-1.0 |
| `xar` | XAR (eXtensible ARchive) | Archive | 78617221@0 | CC0-1.0 |
| `android_img` | Android Boot Image | Archive | 414E44524F494421@0 | CC0-1.0 |
| `rpm` | RPM package file | Archive | EDABEEDB@0 | CC0-1.0 |
| `cpio_old_le` | cpio archive (old binary, LE) | Archive | C771@0 | CC0-1.0 |
| `elf` | Executable and Linkable Format | Executable | 7F454C46@0 | CC0-1.0 |
| `microsoft_pe` | Microsoft PE executable (EXE / DLL) | Executable | 4D5A@0 | CC0-1.0 |
| `dos_mz` | DOS MZ executable | Executable | 4D5A@0 | CC0-1.0 |
| `mach_o` | Mach-O executable | Executable | FEEDFACE@0, FEEDFACF@0, CEFAEDFE@0, CFFAEDFE@0 | MIT |
| `mach_o_fat` | macOS Mach-O multiarch ("fat") binary | Executable | CAFEBABE@0 | CC0-1.0 |
| `java_class` | Java class file | Executable | CAFEBABE@0 | CC0-1.0 |
| `dex` | Android Dalvik VM executable (dex) | Executable | 6465780A@0 | Apache-2.0 |
| `swf` | Adobe Flash SWF | Executable | 465753@0, 435753@0 | CC0-1.0 |
| `python_pyc_27` | Python 2.7 bytecode (.pyc) | Executable | 03F30D0A@0 | CC0-1.0 |
| `uefi_te` | TE (Terse Executable) file | Executable | 565A@0 | CC0-1.0 |
| `sqlite3` | SQLite3 database file | Database | 53514C69746520666F726D6174203300@0 | CC0-1.0 |
| `dbf` | dBASE table (DBF) | Database | extension only | CC0-1.0 |
| `gettext_mo` | gettext binary database | Database | DE120495@0, 950412DE@0 | BSD-2-Clause |
| `mbr_partition_table` | MBR (Master Boot Record) partition table | File system | 55AA@510 | CC0-1.0 |
| `gpt_partition_table` | GPT (GUID) partition table | File system | 4546492050415254@512 | CC0-1.0 |
| `ext2` | ext2 filesystem | File system | 53EF@1080 | CC0-1.0 |
| `iso9660` | ISO9660 CD filesystem | File system | 4344303031@32769 | CC0-1.0 |
| `luks` | Linux Unified Key Setup | File system | 4C554B53BABE@0 | CC0-1.0 |
| `ttf` | TrueType Font File | Font | 00010000@0, 74727565@0, 4F54544F@0 | MIT |
| `wav` | Microsoft WAVE audio file | Media | 52494646@0 + 57415645@8 | BSD-3-Clause-Attribution |
| `avi` | Microsoft AVI file | Media | 52494646@0 + 41564920@8 | CC0-1.0 |
| `riff` | RIFF container (generic) | Media | 52494646@0 | CC0-1.0 |
| `quicktime_mov` | MP4 / QuickTime (ISO BMFF) | Media | 66747970@4, 6D6F6F76@4, 6D646174@4, 77696465@4, 66726565@4 | CC0-1.0 |
| `ogg` | Ogg media container file | Media | 4F676753@0 | CC0-1.0 |
| `id3v2_4` | ID3v2.4 tag for .mp3 files | Media | 49443304@0 | CC0-1.0 |
| `id3v2_3` | ID3v2.3 tag for .mp3 files | Media | 49443303@0 | CC0-1.0 |
| `standard_midi_file` | Standard MIDI file | Media | 4D546864@0 | CC0-1.0 |
| `vp8_duck_ivf` | Duck IVF (container format for VP8) | Media | 444B4946@0 | CC0-1.0 |
| `au` | AU audio format | Media | 2E736E64@0 | CC0-1.0 |
| `stl` | STL 3D model (binary) | Media | extension only | CC0-1.0 |
| `pcap` | pcap packet capture | Network | D4C3B2A1@0, A1B2C3D4@0 | CC0-1.0 |
| `microsoft_network_monitor_v2` | Microsoft Network Monitor 2.x capture | Network | 474D4255@0 | CC0-1.0 |
| `ethernet_frame` | Ethernet frame (layer 2, IEEE 802.3) | Network | manual | CC0-1.0 |
| `ipv4_packet` | IPv4 network packet | Network | manual | CC0-1.0 |
| `ipv6_packet` | IPv6 network packet | Network | manual | CC0-1.0 |
| `tcp_segment` | TCP (Transmission Control Protocol) segment | Network | manual | CC0-1.0 |
| `udp_datagram` | UDP (User Datagram Protocol) datagram | Network | manual | CC0-1.0 |
| `icmp_packet` | ICMP network packet | Network | manual | CC0-1.0 |
| `dns_packet` | DNS (Domain Name Service) packet | Network | manual | CC0-1.0 |
| `rtp_packet` | RTP (Real-time Transport Protocol) | Network | manual | Unlicense |
| `tls_client_hello` | TLS ClientHello (handshake body) | Network | manual | MIT |
| `bitcoin_transaction` | Bitcoin Transaction | Network | manual | MIT |
| `asn1_der` | ASN.1 DER | Serialization | 3082@0, 3081@0 | CC0-1.0 |
| `microsoft_cfb` | Microsoft Compound File (OLE / CFB) | Serialization | D0CF11E0A1B11AE1@0 | CC0-1.0 |
| `bson` | BSON document | Serialization | extension only | CC0-1.0 |
| `msgpack` | MessagePack (msgpack) serialization format | Serialization | manual | CC0-1.0 |
| `google_protobuf` | Google Protocol Buffers (protobuf) | Serialization | extension only | MIT |
| `ssh_public_key` | SSH public key | Security | manual | CC0-1.0 |
| `openpgp_message` | OpenPGP message | Security | extension only | MIT |
| `edid` | EDID display data | Hardware / firmware | 00FFFFFFFFFFFF00@0 | CC0-1.0 |
| `dtb` | Flattened Devicetree Format | Hardware / firmware | D00DFEED@0 | CC0-1.0 |
| `uimage` | U-Boot Image wrapper | Hardware / firmware | 27051956@0 | CC0-1.0 |
| `uf2` | UF2 (USB Flashing Format) | Hardware / firmware | 55463202@0 + 57515D9E@4 | CC0-1.0 |
| `windows_lnk_file` | Windows shell link file | Windows | 4C0000000114020000000000C000000000000046@0 | CC0-1.0 |
| `regf` | Windows registry database | Windows | 72656766@0 | CC0-1.0 |
| `windows_minidump` | Windows MiniDump | Windows | 4D444D50@0 | CC0-1.0 |
| `gguf` | GGUF (GGML Universal File) | Other | 47475546@0 | CC0-1.0 |
| `gltf_binary` | GL Transmission Format, binary container | Other | 676C5446@0 | MIT |

Dependencies (imported by the formats above, not offered on their own): `DosDatetime`, `VlqBase128Le`, `VlqBase128Be`, `ProtocolBody`, `PacketPpi`, `WindowsSystemtime`, `WindowsShellItems`.

## Not included

- Not permissively licensed: `filesystem/lvm2.ksy` (GFDL-1.3-or-later), `filesystem/ubifs.ksy` (GPL-2.0-only), `filesystem/vdi.ksy` (GPL-3.0-or-later), `firmware/broadcom_trx.ksy` (GPL-2.0-or-later), `firmware/ines.ksy` (WTFPL), `game/renderware_binary_stream.ksy` (no license), `image/pif.ksy` (LGPL-2.1), `scientific/nt_mdt/nt_mdt.ksy` (GPL-3.0-or-later).
- Other permissively licensed specs were left out to keep the set focused (games, niche firmware, ...); add them to `FORMAT_LIST` if needed.

## Licensing

See [LICENSES.md](LICENSES.md). In short: the runtime is Apache-2.0; each generated parser carries the license of its `.ksy` source (CC0-1.0, MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause-Attribution or Unlicense); the compiler (GPL-3.0-or-later) is a build tool only and is not distributed. Formats with GPL, LGPL, GFDL, CC-BY-SA, WTFPL or missing licenses in kaitai_struct_formats are not built.

`wav` uses BSD-3-Clause-Attribution: redistributions must keep the acknowledgment given in LICENSES.md.
