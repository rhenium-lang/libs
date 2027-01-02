# Rhenium Libraries (`rhenium-lang/libs`)

Statically verified, zero-`unsafe`, `--no-abort-alloc` codec, media, crypto, networking, and parsing libraries written in pure Rhenium. Each library compiles to a native static archive (`.a`), binary `.rhi` module interfaces, drop-in C ABI headers (`.h`), and offline-verifiable kernel-only `.rhcert` proof certificates (`domain_step=0`, 100% elementary kernel-checked witnesses) with `--verify-translation` and zero Rhenium runtime dependencies (43 of 45 libraries and `zlib` v2 / `png.filters` also have zero heap-allocator dependencies; `zlib.deflate` v1 and `png.codec` use fallible `--no-abort-alloc` runtime arrays backed by `calloc`/`free`).

All **45 standalone libraries (74 modules, 117,462 kernel-only proof obligations, `domain_step=0`)** are continuously built, certified, and tested on both `x86_64` and `aarch64`.

---

## Library Index

### Compression, Archives & Binary Delta (6 libraries, 13 modules)

| Library | Modules | Description | Verified Obligations |
| --- | --- | --- | ---: |
| [`zlib/`](zlib/README.md) | `zlib.checksum`, `zlib.inflate`, `zlib.deflate`, `zlib.inflate_v2`, `zlib.deflate_v2` | RFC 1950/1951 Zlib & Deflate (v1 bit-exact `zlib 1.2.11` port + v2 workspace-reusing 2-engine SIMD Inflate v2 with adaptive 12-bit compound root & 64 KiB incremental AVX2 Adler-32, and 4-hop 64-bit hash-chain Deflate v2 with L0 stored, L1–3 fast, L4–7 lazy + specialized L6 core, L8–9 bounded 4 KiB DP) with `--checked-exports` | 11,890 (442 + 1,146 + 1,592 + 4,392 + 4,318) |
| [`lz4/`](lz4/README.md) | `lz4.block`, `lz4.frame` | High-speed SWAR/SIMD LZ4 block codec, LZ4 Frame v1.6.4 codec, and xxHash32 with caller-provided 16 KiB workspace and `--checked-exports` | 1,789 (1,440 + 349) |
| [`snappy/`](snappy/README.md) | `snappy.codec` | Standalone pure-Rhenium Snappy raw block & Framing Format codec with 16 KiB caller `u16` hash workspace, Castagnoli CRC-32C masked chunk checksums, strict canonical varint & overlapping RLE copy verification, and `--checked-exports` | 1,107 |
| [`bdelta/`](bdelta/README.md) | `bdelta.range`, `bdelta.codec` | Zero-allocation `BDLT` v1 binary delta codec (`Identical`, `Append`, `InPlaceXor`, `General`, `Auto`), `BDC1` buffer container, and Q11 adaptive binary range + LZMA-lite entropy coder composing `hash.xxh64` and `lz4.block` with `--checked-exports` | 5,466 (2,209 + 3,257) |
| [`archive/`](archive/README.md) | `archive.gzip`, `archive.tar` | RFC 1952 multi-member Gzip over `zlib.*` (FEXTRA/FNAME/FCOMMENT/FHCRC + strict CRC-32/ISIZE) and streaming POSIX `ustar`/PAX/GNU Tar reader/writer with Tar-Slip path & link sanitizer and `--checked-exports` | 1,604 (265 + 1,339) |
| [`zip/`](zip/README.md) | `zip.reader` | Hardened zero-allocation PKWARE ZIP archive validator & authenticated Stored/Deflate extractor over `zlib.inflate_v2`/`zlib.checksum` with unambiguous EOCD, CD↔LFH parity, Zip-Slip/symlink, duplicate-name, and overlapping-LFH zip-bomb defenses plus `--checked-exports` | 1,392 |

### Image Codecs (6 libraries, 9 modules)

| Library | Modules | Description | Verified Obligations |
| --- | --- | --- | ---: |
| [`png/`](png/README.md) | `png.filters`, `png.codec` | ISO 15948 / RFC 2083 PNG encoder & decoder (all 15 color/depth modes, 12-bit `sBIT=12`, PLTE/tRNS, 7-pass Adam7, AVX2 adaptive filters) with `--checked-exports` | 2,476 (1,255 + 1,221) |
| [`jpeg/`](jpeg/README.md) | `jpeg.codec` | Zero-allocation freestanding (`nm -u` empty) SIMD ITU-T T.81 / JFIF JPEG codec supporting Baseline (`SOF0`), Extended Sequential (`SOF1`, 8- & 12-bit), Progressive (`SOF2`, 8- & 12-bit), Arithmetic (`SOF9`/`SOF10` + `DAC`), CMYK/YCCK 4-component, row-band streaming (`JpegStreamDecoder`), 8-bit decode bit-exact (`MaxDiff = 0`) with `libjpeg-turbo` `JDCT_ISLOW`, and AVX2 Baseline RGB24 encoding, with `--checked-exports` | 12,304 |
| [`webp/`](webp/README.md) | `webp.vp8l`, `webp.vp8`, `webp.codec` | SIMD-accelerated RFC 9649 lossless `VP8L` decoder & 4096-entry hash-table encoder (**statically proved immune to CVE-2023-4863** via pre-allocation Kraft-sum completeness & 2-level table-bounds proofs), SIMD RFC 6386 lossy `VP8 ` keyframe decoder & closed-loop encoder, streaming prefix probe, and zero-alloc `RIFF/WEBP` + `VP8X` + `ALPH` + animated WebP (`ANIM`/`ANMF`) container codec with `--checked-exports` | 12,812 (4,860 + 6,320 + 1,632) |
| [`qoi/`](qoi/README.md) | `qoi.codec` | Zero-allocation, freestanding (`nm -u` empty) lossless QOI v1.0 RGB/RGBA encoder & decoder implementing all 6 opcodes with strict bounds and end-marker validation plus `--checked-exports` | 348 |
| [`gif/`](gif/README.md) | `gif.decoder` | Zero-allocation GIF87a/89a multi-frame decoder with caller-owned verified 2..12-bit LZW dictionary, 4-pass interlacing, RGBA8888 disposal `0..3` compositing, anti-LZW-bomb caps, and `--checked-exports` | 891 |
| [`bmp/`](bmp/README.md) | `bmp.decoder` | Zero-allocation CVE-hardened Windows BMP v1/v3/v4/v5 decoder (1/4/8/16/24/32-bit, `BI_RGB`, `BI_BITFIELDS`, `BI_ALPHABITFIELDS`, `BI_RLE8`, bottom-up & top-down) with `--checked-exports` | 622 |

### Audio Containers & Codecs (5 libraries, 7 modules)

| Library | Modules | Description | Verified Obligations |
| --- | --- | --- | ---: |
| [`wav/`](wav/README.md) | `wav.codec` | Zero-allocation, freestanding (`nm -u` empty) RIFF/WAVE PCM/IEEE-float/Extensible reader, zero-`libm` PCM16/PCM24/F32 sample codec, and atomic writer with `--checked-exports` | 469 |
| [`flac/`](flac/README.md) | `flac.meta`, `flac.decoder`, `flac.encoder` | Zero-allocation, freestanding (`nm -u` empty) RFC 9639 FLAC metadata validator, SIMD-accelerated bit-exact lossless decoder (`CONSTANT`/`VERBATIM`/`FIXED 0..4`/`LPC 1..32`, `RICE`/`RICE2` + escape, wasted bits, 4..32-bit, all stereo modes, O(1)-RAM `FlacStreamDecoder`), and adaptive L0..8 encoder (`flac.encoder` with RFC 1321 MD5 signatures and O(1)-RAM `FlacStreamEncoder`) with `--checked-exports` | 7,099 (425 + 4,524 + 2,150) |
| [`mp3/`](mp3/README.md) | `mp3.decoder` | Zero-allocation, freestanding (`nm -u` empty) SIMD-accelerated ISO/IEC 11172-3 / 13818-3 MPEG-1/2/2.5 Layer III decoder (ID3v2/v1, Xing/VBRI/LAME, CRC-16, bounds-proved bit reservoir, 64-bit Huffman decode across all 32 ISO tables with runtime-dispatched BMI2 & AVX2+FMA DSP plus portable 128-bit SSE2/NEON fallback, zero-`libm` requantization, MS/IS stereo, 36/12-pt IMDCT & 32-band DCT-II/QMF F32 & fused PCM16 — 1.64×–1.88× `libmpg123` AVX throughput on `x86_64`, see [`mp3/README.md`](mp3/README.md#benchmark-results-single-threaded-x86_64), plus incremental `Mp3StreamDecoder`) with `--checked-exports` | 7,670 |
| [`ogg/`](ogg/README.md) | `ogg.stream` | Zero-allocation, freestanding (`nm -u` empty) RFC 3533 Ogg one-shot (`OggDemuxer`) & arbitrary-chunk streaming (`OggStreamDemuxer`) container demuxers, atomic page writer, unreflected `0x04c11db7` CRC-32, and stream header inspectors (`OpusHead`/`OpusTags`, Vorbis I, Ogg FLAC 1.0) with `--checked-exports` | 1,014 |
| [`vorbis/`](vorbis/README.md) | `vorbis.decoder` | Zero-allocation, zero-`libm` SIMD-accelerated Xiph Ogg Vorbis I audio decoder over `ogg.stream` (1..8 channels, complete Floor 0 Bark-scale LSP & Floor 1, Residue 0/1/2, SIMD polar coupling, precomputed-twiddle SIMD Radix-4/2 FFT-IMDCT, Appendix A.2 granule trimming & chaining, plus incremental `VorbisStreamDecoder`) with `--checked-exports` | 5,983 |

### Cryptography, PKI & Hashing (3 libraries, 12 modules)

| Library | Modules | Description | Verified Obligations |
| --- | --- | --- | ---: |
| [`crypto/`](crypto/README.md) | `crypto.chacha20_poly1305`, `crypto.sha256`, `crypto.blake3`, `crypto.sha512`, `crypto.aes_gcm`, `crypto.x25519`, `crypto.ed25519` | Constant-time `secret`-typed RFC 8439 ChaCha20-Poly1305 (runtime-dispatched AVX-512 / AVX-512VL / AVX2 ChaCha20 & radix-$2^{26}$ Poly1305 with 8 KiB pipelined `seal`, fused small-message `seal`, and portable 128-bit SSE2/NEON ChaCha20 + scalar radix-$2^{64}$ Poly1305 fallback), FIPS 180-4 SHA-256 (runtime-dispatched 2-block SIMD schedule + BMI2 `rorx`) & SHA-384/512 + RFC 4231 HMAC + RFC 5869 HKDF, SIMD BLAKE3, table-free bitsliced AES-128/256-GCM, RFC 7748 X25519, and RFC 8032 strict Ed25519 with `--checked-exports` | 8,506 (2,385 + 1,143 + 2,123 + 885 + 1,245 + 310 + 415) |
| [`asn1/`](asn1/README.md) | `asn1.der`, `asn1.x509` | Strict ITU-T X.690 DER cursor parser and RFC 5280 X.509v3 certificate inspector (zero-alloc spans, inner/outer alg-ID match, duplicate extension rejection, BasicConstraints, KeyUsage, SAN, UTC/GeneralizedTime epoch parsing) with `--checked-exports` | 1,608 (923 + 685) |
| [`hash/`](hash/README.md) | `hash.crc32c`, `hash.xxh64`, `hash.siphash` | Slice-by-8 RFC 3720 CRC-32C (Castagnoli), streaming + one-shot xxHash64, and `secret`-typed constant-time SipHash-2-4 & SipHash-1-3 keyed PRF with `--checked-exports` | 502 (63 + 201 + 238) |

### Data Formats & Serialization (8 libraries, 10 modules)

| Library | Modules | Description | Verified Obligations |
| --- | --- | --- | ---: |
| [`json/`](json/README.md) | `json.string`, `json.number`, `json.codec` | Zero-allocation RFC 8259 SIMD flat-tape JSON parser (compile-time-dispatched 64-byte AVX2+PCLMUL structural indexing, 3-table `vpshufb` UTF-8 validation, speculative 32-byte unescaping, and portable 16-byte SIMD) and validating SIMD serializer with exact `i64`/`u64`/float classification, strict or Unicode D93b `U+FFFD` escaping, and `--checked-exports` | 5,784 (1,223 + 317 + 4,244) |
| [`json_pull/`](json_pull/README.md) | `json.pull` | Zero-allocation RFC 8259 SIMD streaming JSON pull parser with integrated `decimal.f64` decoding, NDJSON scanner, RFC 7946 GeoJSON bbox extractor, and `--checked-exports` | 1,893 |
| [`cbor/`](cbor/README.md) | `cbor.codec` | Zero-allocation RFC 8949 CBOR streaming pull decoder & encoder across all 8 major types with pure-integer binary16/binary32→binary64 decoding, strict RFC 3629 UTF-8, RFC 8949 §4.2.1 deterministic/canonical sorted-unique map keys, RFC 8742 sequences, and iterative bounded-depth skipping | 553 |
| [`protobuf/`](protobuf/README.md) | `protobuf.wire` | Zero-allocation Protocol Buffers v2/v3 wire-format streaming reader, writer, and exact wire-size calculator with strict <=10-byte overflow/overlong varint validation, ZigZag, fixed32/64, RFC 3629 UTF-8 strings, bounded submessages, packed helpers, and non-recursive bounded-depth `skip_field` | 630 |
| [`msgpack/`](msgpack/README.md) | `msgpack.codec` | Zero-allocation MessagePack streaming pull decoder, validator, skipper, Timestamp ext `-1` (32/64/96-bit) helpers, and minimal-width canonical writer with optional strict RFC 3629 UTF-8 & canonical validation and `--checked-exports` | 1,259 |
| [`toml/`](toml/README.md) | `toml.pull` | Zero-allocation TOML v1.0.0 streaming pull parser, validator, value skipper, and string unescaper with integrated `decimal.f64` IEEE-754 float decoding, strict RFC 3629 UTF-8, and `--checked-exports` | 1,787 |
| [`csv/`](csv/README.md) | `csv.pull` | Zero-allocation RFC 4180 SIMD CSV pull parser (`CsvReader`), strict `unescape_field`, and atomic escaping `CsvWriter` with `--checked-exports` | 361 |
| [`ini/`](ini/README.md) | `ini.parser` | Zero-allocation, freestanding (`nm -u` empty) streaming INI / `.env` / gitconfig-style pull parser, validator, value unescaper, and atomic escaping writer with `--checked-exports` | 1,429 |

### Networking & Web Protocols (6 libraries, 6 modules)

| Library | Modules | Description | Verified Obligations |
| --- | --- | --- | ---: |
| [`net/`](net/README.md) | `net.packet` | Zero-allocation Ethernet/802.1Q/802.1ad QinQ, ARP, IPv4, IPv6 (+ bounded extension-header walker), TCP, UDP, ICMPv4/v6 packet parser & builder and RFC 1071/1624 Internet checksum library with `--checked-exports` | 1,366 |
| [`dns/`](dns/README.md) | `dns.wire` | RFC 1035 + EDNS0 (RFC 6891) DNS wire parser & encoder with `decreases`-proved compression-pointer loop immunity, RFC 1035 §5.1 anti-spoofing name escaping, and strict `A`/`AAAA`/`CNAME`/`NS`/`PTR`/`MX`/`TXT`/`SOA`/`SRV`/`OPT` RDATA decoders with `--checked-exports` | 1,014 |
| [`http1/`](http1/README.md) | `http1.parser` | Smuggling-proof RFC 9110 / RFC 9112 HTTP/1.1 streaming request/response & header cursor parser and chunked transfer-encoding decoder (`CL.TE`/`TE.CL`/`TE.TE`, dual-CL, obs-fold, bare CR/LF, RFC 3986 IPv4-embedded IPv6 Host & CVE-2023-39326 hardened) with `--checked-exports` | 1,407 |
| [`hpack/`](hpack/README.md) | `hpack.codec` | Zero-allocation RFC 7541 HTTP/2 HPACK header decoder & encoder with caller-owned dynamic table arena, 61-entry static table, canonical 256-state Huffman codec, HPACK-bomb budgets, and `--checked-exports` | 1,049 |
| [`websocket/`](websocket/README.md) | `websocket.frame` | Zero-allocation RFC 6455 WebSocket frame parser & canonical encoder, portable 16-byte SIMD XOR masker, streaming RFC 3629 UTF-8 validator, Autobahn Close payload validator, and fragmentation state machine with `--checked-exports` | 466 |
| [`uri/`](uri/README.md) | `uri.rfc3986` | Strict RFC 3986 URI & URI-reference zero-alloc span parser, strict atomic IPv4 & IPv6 (`::` + embedded IPv4) parsers, §5.2.4 `remove_dot_segments`, and percent-coding with `--checked-exports` | 714 |

### Text, Encodings, Numbers & Identifiers (8 libraries, 10 modules)

| Library | Modules | Description | Verified Obligations |
| --- | --- | --- | ---: |
| [`decimal/`](decimal/README.md) | `decimal.f64` | IEEE-754 binary64 decimal parser (`strtod` & RFC 8259 strict JSON modes) with SIMD/SWAR mantissa scanner, 128-bit Eisel-Lemire fast path, exact 768-digit fallback, and `--checked-exports` | 1,039 |
| [`utf8/`](utf8/README.md) | `utf8.simd` | SIMD RFC 3629 UTF-8 validator (AVX2 + portable 16-byte SIMD, exact error offset), single-pass continuation-masked codepoint counter, verified `Utf8Iter`, and SIMD UTF-8 ↔ UTF-16LE/BE transcoders with `--checked-exports` | 761 |
| [`regex/`](regex/README.md) | `regex.nfa` | Guaranteed linear-time $O(n \cdot m)$ ReDoS-proof Thompson NFA / PikeVM regex compiler & engine in caller-owned workspace with up to 8 capture groups, greedy/lazy `{m,n}`, and `--checked-exports` | 1,454 |
| [`base/`](base/README.md) | `base.base64`, `base.hex`, `base.percent` | Strict RFC 4648 Base64 (Standard/URL, padded/unpadded) & Hex codecs with portable 16-byte SIMD and constant-time `secret`-typed APIs, plus RFC 3986 Percent-Encoding (unreserved & query modes) with `--checked-exports` | 1,065 (675 + 207 + 183) |
| [`bech32/`](bech32/README.md) | `bech32.codec` | Zero-allocation BIP-173 Bech32, BIP-350 Bech32m (SegWit v0..v16), RFC 4648 Base32/Base32hex/Crockford Base32, and Bitcoin Base58/Base58Check (delegating double-SHA256 to `crypto.sha256`) codecs with `--checked-exports` | 1,298 |
| [`time/`](time/README.md) | `time.rfc3339` | Overflow-free proleptic Gregorian calendar (`-999,999..+999,999`), strict RFC 3339 / ISO-8601 nanosecond timestamp parser & formatter, and strict RFC 9110 §5.6.7 IMF-fixdate HTTP-date parser & formatter with `--checked-exports` | 1,026 |
| [`uuid/`](uuid/README.md) | `uuid.rfc9562` | Zero-allocation, freestanding (`nm -u` empty) RFC 9562 UUID (v1/v4/v5 standalone SHA-1/v6/v7/v8 + Nil/Max) and ULID (strict/forgiving Crockford Base32) parser, formatter, deterministic builder, and lossless 128-bit converter with `--checked-exports` | 1,193 |
| [`semver/`](semver/README.md) | `semver.v2` | Zero-allocation, freestanding (`nm -u` empty) strict SemVer 2.0.0 BNF parser, exact §11 precedence comparator, atomic formatter, and overflow-free streaming npm-style version-requirement matcher with `--checked-exports` | 764 |

### Binary Formats & Data Structures (3 libraries, 7 modules)

| Library | Modules | Description | Verified Obligations |
| --- | --- | --- | ---: |
| [`elf/`](elf/README.md) | `elf.parser` | Hardened zero-allocation ELF32 & ELF64 (LE/BE) binary inspector with System V gABI extended numbering (`SHN_XINDEX`/`PN_XNUM`/`SHT_SYMTAB_SHNDX`), bounds-proved program/section/symbol/dynamic/relocation iterators, and safe `SHT_STRTAB` lookup with `--checked-exports` | 604 |
| [`wasm_bin/`](wasm_bin/README.md) | `wasm_bin.parser` | Zero-allocation, freestanding (`nm -u` empty) WebAssembly Core 2.0 (+ EH `Tag`/`exnref`, extended const exprs, multi-memory) single-pass structural binary validator and streaming section/item/locals iterators with `--checked-exports` | 1,585 |
| [`collections/`](collections/README.md) | `collections.ring`, `collections.bitset`, `collections.bloom`, `collections.heap`, `collections.lru` | Zero-allocation, freestanding (`nm -u` empty) caller-buffer ring buffers (`u8`/`u64`), `ctz64`/`popcnt64` bitset, Lemire-reduced Bloom filter, binary min/max heaps, and SipHash-2-4 intrusive LRU cache with `--checked-exports` | 1,409 (278 + 298 + 253 + 159 + 421) |

Looking for a C++ `JsonValue` DOM wrapper? `Rhenium::JsonValue` in [`rhenium-lang/rhenium`](https://github.com/rhenium-lang/rhenium/blob/main/src/Json.cpp) shares the same C ABI as [`json/`](json/README.md).

---

## Using Libraries with `-I`

Rhenium uses explicit directory-based module search paths (`-I`) rather than an implicit package manager. Build a library's `.rhi` interfaces and static archive, then pass `-I <path/to/ifaces>` when compiling downstream Rhenium code:

```bash
# 1. Build and certify all libraries
make lib

# 2. Import verified codec modules in your own Rhenium program
rheniumc app.rhn -O2 --no-abort-alloc \
    -I decimal/ifaces -I lz4/ifaces -I zlib/ifaces -I json_pull/ifaces \
    json_pull/build/librhenium_json_pull.a decimal/build/librhenium_decimal.a \
    lz4/build/librhenium_lz4.a zlib/build/librhenium_zlib.a \
    -o app
```

To call the libraries from C or C++, include the generated headers from `<lib>/build/*.h` and link `<lib>/build/librhenium_<lib>.a`.

### C ABI Validation & Limits

All C-exported `rhn_*` entry points validate buffer sizes, metadata, and bounds at runtime rather than relying on unchecked C preconditions. Callers remain responsible for passing valid non-overlapping pointers matching their supplied lengths per the generated C header `noalias` contracts:

- **Zlib (`zlib/`):** Compression inputs are capped at **256 MiB** (`268,435,456` B); compressed and decompressed slices (v1 and v2) are capped at **512 MiB** (`536,870,912` B), guaranteeing round-trip closure for every valid 256 MiB encoder output. Checksum C wrappers (`rhn_crc32`, `rhn_adler32`) process arbitrarily large buffers in 512 MiB chunks. Compression levels `> 9` clamp to `9`.
- **LZ4 (`lz4/`):** Block and frame compression inputs are capped at **256 MiB** (`268,435,456` B). Block decoding enforces strict end-of-block rules (`LASTLITERALS = 5` and `MFLIMIT = 12` after any match) matching `LZ4_decompress_safe`; frame decoding supports a single normal LZ4 Frame v1.6.4 stream with optional leading skippable frames, independent or linked blocks, and block/content checksums.
- **Snappy (`snappy/`):** Uncompressed block and frame inputs/outputs are capped at **256 MiB** (`268,435,456` B) and compressed slices at **512 MiB** (`536,870,912` B), guaranteeing round-trip closure across the full 256 MiB input range. Raw block decoding strictly rejects overlong/overflowing varints (a deliberate canonical-encoding hardening over upstream `libsnappy`), `offset == 0`, `offset > out_pos`, and trailing data; framing enforces the 64 KiB per-chunk uncompressed limit, masked Castagnoli CRC-32C on every data chunk, skippable/padding chunks (`0x80..0xFE`), and strict rejection of reserved unskippable chunks (`0x02..0x7F`). On any nonzero error return, `*out_written` is `0` and destination buffer contents are unspecified. All `export c` entrypoints ship with `--checked-exports` boundary wrappers and zero external symbols (`nm -u` empty).
- **BDelta (`bdelta/`):** Zero heap allocation and zero `libm` or heap-allocator symbols (only compiler-emitted freestanding `memcpy`/`memset`, composing certified `hash.xxh64` and `lz4.block`). Delta inputs are capped at **256 MiB** (`268,435,456` B) and patch/`BDC1`/range payloads at **512 MiB** (`536,870,912` B) for round-trip closure. Uses caller-owned reusable `u32` workspaces with O(1) `epoch` clearing, authenticates `XXH64` base/target digests, supports `Identical`/`Append`/`InPlaceXor`/`General`/`Auto` modes across `None`/`LZ4`/`Range` (`LZMA-lite` + stream-split) codecs with scalar/AVX2 bit-exact parity, and ships with `--checked-exports` boundary wrappers.
- **Archive (`archive/`):** Gzip compression inputs are capped at **256 MiB** and compressed/decompressed streams at **512 MiB** (reusing caller-owned `zlib` workspaces); Tar archives are capped at **512 MiB** with PAX/GNU extended headers capped at **1 MiB**. Per-entry Tar-Slip checks reject `..`, leading `/`, trailing `/` or `/.` on links, `\`, drive prefixes, NUL bytes, and single-entry symlink escapes; extractors should combine with `rhn_tar_path_traverses_prefix` or `O_NOFOLLOW` / `openat2(RESOLVE_BENEATH)` against multi-entry symlink chains.
- **ZIP (`zip/`):** Single-disk 32-bit PKWARE ZIP reader over `zlib.inflate_v2` & `zlib.checksum` (`512 MiB` hard cap; default `ZipLimits` of `64 MiB`/entry, `256 MiB` total, `100:1` ratio, `4,096` entries, and `ZIP_FLAG_REQUIRE_SAFE_PATHS`). Enforces unique exact-closing EOCD, CD↔LFH cross-validation, Zip-Slip/symlink/duplicate-name/gap/overlap rejection, authenticated CRC-32 extraction (24 KiB caller workspace for Deflate), and `--checked-exports` boundary wrappers.
- **PNG (`png/`):** Decoded pixel and filtered scanline buffers are capped at **32 MiB** (`33,554,432` B) and dimensions at `16384 × 16384`; compressed PNG slices are capped at **64 MiB** (`67,108,864` B). `filter_mode >= 5` selects adaptive minimum-SAD filtering.
- **JPEG (`jpeg/`):** Zero external symbols (`nm -u` empty), zero trap instructions, and `<= 32 KiB` static call-graph stack budget. Dimensions capped at `16,384 × 16,384` (`width × height × 4 <= 64 MiB`), input streams at `128 MiB`, progressive coefficient buffers at `67,108,864` `i16` elements (`128 MiB`), and 16-bit pixel output at `67,108,864` `u16` elements (`128 MiB`). Uses a caller-owned `107,260`-byte `JpegWorkspace` (plus caller `i16[]` buffer for `SOF2`/`SOF10`/multi-scan) and a `184`-byte `JpegStreamDecoder` for O(width) output-RAM strip decoding. Supports 8-bit and 12-bit precision (12-bit on `SOF1`/`SOF2`/`SOF9`/`SOF10`), CMYK/YCCK 4-component, Arithmetic (`SOF9`/`SOF10` + `DAC`), Kraft-validated canonical DHTs, non-zero 8/16-bit DQTs with per-component scan latching, ITU-T T.81 §G.1.1-G.1.2 scan coverage, atomic encoder buffer sizing, and `--checked-exports` boundary wrappers.
- **WebP (`webp/`):** Enforces strict dimension (`<= 16,384 × 16,384`, `16,383 × 16,383` for lossy `VP8 `), pixel (**16,777,216** px / **64 MiB** RGBA8888), compressed stream (**128 MiB**), and caller-owned scratch (**256 MiB** / `67,108,864` `u32` words) limits with zero heap allocation (`--no-abort-alloc`). `webp.vp8l` statically validates canonical Huffman Kraft-sum completeness and exact 2-level table bounds before writing any slot (statically eliminating CVE-2023-4863), `webp.vp8` decodes and encodes RFC 6386 keyframes with SIMD loop filters, and `webp.codec` provides streaming prefix probing, still decode/encode (lossless & lossy), `VP8X` + `ALPH` alpha compositing, and zero-alloc animated WebP (`ANIM`/`ANMF`) playback. All `export c` entrypoints ship with `--checked-exports` boundary wrappers.
- **QOI (`qoi/`), GIF (`gif/`), BMP (`bmp/`):** Enforce strict dimension (`<= 16,384 × 16,384`) and RGBA pixel-buffer (**64 MiB**) limits with zero heap allocation. `qoi.codec` (`nm -u` empty) enforces exact end-marker and run-overrun checks; `gif.decoder` houses a caller-owned 4096-entry LZW dictionary with input-bounded code iteration and consecutive-clear spin-bomb rejection; `bmp.decoder` rejects `INT32_MIN` height negation, negative widths, stride overflows, top-down RLE8, OOB palettes, and truncated RLE8 streams lacking EOB.
- **WAV (`wav/`):** Zero external symbols (`nm -u` empty), zero trap instructions, and `<= 4 KiB` call-graph stack budget; encoded container buffers capped at **256 MiB** (`268,435,456` B). Enforces strict RIFF/WAVE `block_align`/`byte_rate` invariants (`<= 4,096` chunks, `1..64` ch, `1..15,360,000` Hz), pure-integer zero-`libm` PCM↔float32 codecs, atomic WAV writing, and `--checked-exports` boundary wrappers.
- **FLAC (`flac/`):** Zero external symbols (`nm -u` empty), zero trap instructions, and `<= 4 KiB` call-graph stack budgets across all 3 modules (`flac.meta`, `flac.decoder`, `flac.encoder`); contiguous `FlacDecoder` streams and the `FlacStreamDecoder` staging buffer are capped at **256 MiB**, `1..8` channels, `4..32` bits per sample (`*_i16` handles `4..16`-bit), up to `65,535` samples/frame; adaptive L0..8 encoder supports 8/16/24-bit PCM, `1..8` channels, `1..655,350` Hz, and RFC 1321 MD5 audio signatures, alongside O(1)-RAM streaming pull/push APIs (`FlacStreamDecoder`, `FlacStreamEncoder`). Enforces RFC 9639 metadata & frame CRC-8/CRC-16 verification, constant blocking strategy, contiguous frame/sample numbers, `total_samples` EOF match, zeroed output on error, and `--checked-exports` boundary wrappers.
- **MP3 (`mp3/`):** Zero external symbols (`nm -u` empty), zero trap instructions, and `<= 4 KiB` call-graph stack budgets in caller-owned `Mp3Decoder` / `Mp3StreamDecoder` workspaces; one-shot buffers capped at **256 MiB**, incremental `Mp3StreamDecoder` supports unbounded chunk-fed streams (`1..2` channels, standard bitrates `8..320` kbps, `8,000..48,000` Hz). Enforces strict ID3v2 synchsafe/flag checks, ISO CRC-16, reservoir underflow & stale-state clearing, 2-frame sync confirmation on streaming resync, `ERR_FORMAT_CHANGED` on mid-stream format changes, zeroed output on error, and `--checked-exports` boundary wrappers.
- **Ogg (`ogg/`):** Zero external symbols (`nm -u` empty), zero trap instructions, and `<= 4 KiB` call-graph stack budget; one-shot `OggDemuxer` buffers capped at **256 MiB** (`268,435,456` B, `<= 9,942,054` pages), while incremental `OggStreamDemuxer` supports unbounded chunk-fed streams. Enforces RFC 3533 page structure, CRC-32 (`0x04c11db7`), `BOS`/`EOS`/`CONTINUED` transitions, wrapping 32-bit sequence numbers, multi-page spanning reassembly, page-boundary truncation (`ERR_TRUNCATED`) vs missing serial (`ERR_STREAM_NOT_FOUND`), RFC 7845 `OpusHead`/`OpusTags`, Vorbis I headers, Ogg FLAC 1.0 mapping headers, and `--checked-exports` boundary wrappers.
- **Vorbis (`vorbis/`):** Caller-owned `VorbisDecoder` / `VorbisStreamDecoder` workspaces with zero heap allocation, zero `libm`/libc symbols (only `ogg.stream`), zero traps, and `<= 4 KiB` call-graph stack budget; single packets capped at **16 MiB**, one-shot Ogg streams at **256 MiB** (whole-file output buffers require up to `blocksize_1 / 2` frames × `channels` of headroom before trimming), and chunk-streaming `VorbisStreamDecoder` supports unbounded streams. Supports 1..8 channels (Vorbis I §4.3.9 channel order), complete Floor 0 (zero-`libm` Bark-scale LSP) and Floor 1, Residue 0/1/2, Errata 20150226 single-entry codebooks, §4.3.1 undecodable-packet discard, Appendix A.2 granule trimming, chained streams (`ERR_CHAINED_STREAM`), and `--checked-exports` boundary wrappers.
- **Crypto (`crypto/`):** Single-call slices are capped at **256 MiB** (`268,435,456` B); streaming `Sha256State` enforces the FIPS 180-4 $< 2^{61}$-byte limit, `Sha512State`/`Sha384State` enforce the $< 2^{125}$-byte limit, and `Blake3Hasher` enforces the strict BLAKE3 $< 2^{64}$-byte ($2^{64}-1$) limit on a stack-only 54-CV stack. ChaCha20 rejects 32-bit block-counter wraps, HKDF enforces `<= 255 * HashLen`, AES-GCM rejects empty nonces and fail-closed zeroizes plaintext on error, X25519 rejects all-zero low-order shared secrets (`-4`), and Ed25519 enforces strict canonical verification (`S < L`, `y < p`, no `-0`, non-small-order `A`/`R`). All `export c` entrypoints ship with `--checked-exports` boundary wrappers.
- **ASN.1 / X.509 (`asn1/`):** DER input buffers are capped at **16 MiB** (`16,777,216` B); certificates support up to **64** unique extensions. `der_read_tlv` enforces X.690 universal primitive/constructed rules and rejects tag `0` EOC; typed DER readers roll back `cur.pos` atomically on failure; `x509_parse_cert` enforces exact inner/outer `AlgorithmIdentifier` equality, rejects duplicate extensions and non-canonical `DEFAULT` encodings, and zeroes outputs on error.
- **Hash (`hash/`):** `rhn_crc32c`, `rhn_xxh64`, `rhn_xxh64_update`, and `rhn_siphash_update` process arbitrarily large buffers in 256 MiB internal chunks; one-shot `rhn_siphash*` calls are capped at **256 MiB** (`268,435,456` B). `SipHashState` keys and words carry `secret` constant-time types and are zeroized on finalization or validation failure.
- **Decimal (`decimal/`):** Prefix parsers returning consumed byte length; exact exponent cancellation holds up to `10^11`-digit tokens. In strict JSON mode, syntactically valid overflowing literals (such as `1e400`) decode to `±inf` with `ERR_OK` per RFC 8259 §6. All `export c` entrypoints ship with `--checked-exports` boundary wrappers.
- **JSON (`json/`):** Zero heap allocation and zero runtime `cpuid`; inputs capped at **64 MiB** (`67,108,864` B), flat tapes at **16,777,216** `JsonToken`s, serialized outputs at **256 MiB** (`268,435,456` B), and container nesting at **64 levels** (`max_depth == 0` defaults to `64`, values `> 64` clamp to `64`). Compile-time-dispatched AVX2+PCLMUL parsing replays the portable parser on any error to guarantee byte-exact error codes and `error_offset`. Validating serialization enforces canonical token fields, dual-provenance bounds (`SRC_INPUT`/`SRC_POOL`), container structure, RFC 8259 float grammar, and strict or Unicode D93b `U+FFFD` UTF-8 handling, with `--checked-exports` boundary wrappers.
- **JSON Pull (`json_pull/`):** Caller-owned 32-byte `JsonCursor` (on x86-64 C ABI), 64-level nesting limit, strict RFC 3629 UTF-8 and paired-surrogate validation, RFC 7946 structural key whitelisting with RFC 8259 §8.3 escaped-key decoding in GeoJSON bbox extraction, sticky error states, and `--checked-exports` boundary wrappers.
- **CBOR (`cbor/`):** Inputs are capped at **256 MiB** and container/tag nesting at **64 levels**. `CBOR_FLAG_DETERMINISTIC` / `CBOR_FLAG_CANONICAL` enforces full RFC 8949 §4.2.1 (minimal ints/lengths/tags, no indefinite items, shortest IEEE-754 floats + canonical `0xf97e00` NaN, and strictly sorted unique bytewise-lexicographic map keys).
- **Protobuf (`protobuf/`):** Messages are capped at **256 MiB** and submessage/group nesting at **64 levels**. Rejects >10-byte and 64-bit-overflowing varints unconditionally, rejects overlong varints and legacy groups (`3`/`4`) by default (opt-in `PB_FLAG_ALLOW_OVERLONG_VARINT`, `PB_FLAG_ALLOW_GROUPS`), and follows Protobuf spec 32-bit/bool conversions by default (opt-in `PB_FLAG_STRICT_SCALARS`).
- **MessagePack (`msgpack/`):** Single-buffer inputs are capped at **512 MiB** (`536,870,912` B), nesting depth at 64 levels on a caller-owned non-recursive stack, and every container header enforces cumulative remaining-byte OOM-trap bounds (`2 * count` in 64-bit arithmetic for maps). Reserved `0xC1` is strictly rejected; optional flags enforce RFC 3629 UTF-8, canonical minimal-width tags, trailing-data control, and Timestamp ext `-1` (`nsec <= 999_999_999`). All `export c` entrypoints ship with `--checked-exports` boundary wrappers.
- **TOML (`toml/`):** Caller-owned 32-byte `TomlCursor` (on x86-64 C ABI) with a bit-packed 64-level container stack (`MAX_DEPTH = 64`), single-buffer cap of **256 MiB** (`268,435,456` B), strict RFC 3629 UTF-8 and LF/CRLF enforcement (bare CR rejected), `decimal.f64` float decoding, sticky error states, and `--checked-exports` boundary wrappers.
- **CSV (`csv/`):** Caller-owned `CsvReader` / `CsvWriter` over slices up to **256 MiB**, sticky error states, strict rejection of malformed quotes/CR/LF and unexpected buffer mutation past EOF, and atomic `CsvWriter` buffer-size checks.
- **INI / `.env` (`ini/`):** Zero external symbols (`nm -u` empty), caller-owned 24-byte `IniCursor` / 16-byte `IniWriter` (on x86-64 C ABI), single-buffer cap of **256 MiB** (`268,435,456` B), strict NUL and bare-CR rejection, configurable inline comments / subsections / `.env` `export` / multiline quotes / UTF-8 BOM, atomic escaping writer, and `--checked-exports` boundary wrappers.
- **Net (`net/`):** Packet buffers are capped at **16 MiB** (`16,777,216` B) and standalone RFC 1071 checksum buffers at **256 MiB** (`268,435,456` B). Enforces max 2 stacked VLAN tags, max 16 IPv6 extension headers (Hop-by-Hop at index 0 only, nested Fragment / Ping-of-Death overflow rejection), strict IPv4 `IHL >= 5` and `total_len >= IHL*4`, TCP `data_offset >= 5` with TLV option framing validation (`len >= 2`), mandatory IPv6 UDP non-zero checksums, zeroed outputs on error, atomic capacity checks in builders, and `--checked-exports` boundary wrappers.
- **DNS (`dns/`):** DNS wire packets are capped at **65,535** bytes (`MAX_DNS_MSG_LEN`). Name decoding enforces max 63-byte labels, max 255-byte expanded wire names, max 128 backward-only pointer hops (`ptr < jump_limit && ptr < cur`), and unambiguous RFC 1035 §5.1 escaping (worst-case `DNS_MAX_ESCAPED_NAME = 1,004` B). `OPT` pseudo-RRs are restricted to a single root-owned record in the Additional section.
- **HTTP/1.1 (`http1/`):** Single-call buffers are capped at **16 MiB** (`16,777,216` B). Whole-head parsers reject overflowing `out_headers` arrays (`HTTP_ERR_TOO_MANY_HEADERS`) rather than silently truncating; `HttpHeaderCursor` validates `active`/`version_minor`; `HttpChunkDecoder` enforces a 16-hex-digit chunk-size cap, cumulative 8 KiB chunk-extension budget, 16 KiB trailer budget, forbidden framing trailer rejection, and sticky error states.
- **HPACK (`hpack/`):** Caller-owned dynamic table arena up to **1 MiB** (`32,768` entries), single-header cap of **16 MiB** (`64 MiB` wire/Huffman cap), default 64 KiB HPACK-bomb decoded budget, max 32 leading size updates per block, strict canonical prefix integers and RFC 7541 Appendix B Huffman padding, fatal table poisoning on protocol errors (RFC 9113 §10.5.1), atomic encoder capacity checks, and `--checked-exports` boundary wrappers.
- **WebSocket (`websocket/`):** Single-call slice cap of **256 MiB** (`268,435,456` B); enforces strict RFC 6455 §5.2 opcodes, canonical minimal-length encodings, control-frame invariants (`FIN=1`, `len <= 125`), role-based masking, strict RFC 6455 §7.4.1 / Autobahn Close codes, streaming 9-state RFC 3629 UTF-8 validation across fragments, sticky error states in `WsMessageState`, atomic encoder capacity checks, and `--checked-exports` boundary wrappers.
- **URI (`uri/`):** Inputs are capped at **256 MiB**; non-empty ports are bounded to `0..=65535`; `parse_ipv4` and `parse_ipv6` are atomic on failure; `remove_dot_segments` guarantees sufficient scratch capacity when `dst.len >= src.len`.
- **UTF-8 (`utf8/`):** Validation, codepoint counting, and `Utf8Iter` accept arbitrarily large slices; UTF-8 → UTF-16 transcoders cap UTF-8 inputs at **256 MiB** (`268,435,456` B) and UTF-16 → UTF-8 accepts up to **512 MiB** (`536,870,912` B) for round-trip closure. Rejects overlong forms, UTF-16 surrogates (`U+D800..U+DFFF`), values `> U+10FFFF`, and unpaired surrogates.
- **Regex (`regex/`):** Caller-owned `RegexProg` (512 states, 64 byte classes, group 0 + 8 captures, nesting depth 32, `MAX_REPEAT = 256`) and reusable `RegexWork` (inputs up to **256 MiB**). Zero backtracking; strict $O(n \cdot m)$ worst-case execution.
- **Base (`base/`):** Raw inputs are capped at **256 MiB** (`268,435,456` B), with full round-trip closure on encoded inputs (`357,913,944` B Base64, `512 MiB` Hex, `768 MiB` Percent). Base64 strictly enforces RFC 4648 §3.5 canonical zero pad bits; `*_secret` APIs run in compile-time-verified constant time and zeroize `dst` on every error path.
- **Bech32 / Base32 / Base58Check (`bech32/`):** BIP-173/350 Bech32/Bech32m (`90`-char default, up to `4,096`-char extended), RFC 4648 Base32/Base32hex/Crockford (`1 MiB` raw / `1,677,728` B encoded closure), and Bitcoin Base58/Base58Check (`1,024` B raw / `1,400` B encoded DoS-resistant cap, delegating double-SHA256 to `crypto.sha256`). Full-buffer error atomicity and `--checked-exports` boundary wrappers.
- **Time (`time/`):** Proleptic Gregorian civil math covers `-999,999..+999,999` (`[-365,961,662, +364,522,971]` Unix days) with zero overflow. RFC 3339 enforces 4-digit years (`0000..=9999`), `1..=9` fractional digits when `.` is present, strict leap-year Feb 29 validation, `-23:59..=+23:59` offsets (preserving `-00:00` metadata), and POSIX `00..=59` seconds by default with opt-in `parse_rfc3339_allow_leap_second` (strictly `23:59` UTC on the last day of a UTC calendar month). RFC 9110 §5.6.7 IMF-fixdate enforces exact 29-byte case-sensitive `GMT` syntax (`00:00:00..=23:59:59`, rejecting obsolete RFC 850/`asctime`) and calendar weekday consistency; all formatters check buffer capacity atomically before writing and ship with `--checked-exports` boundary wrappers.
- **UUID & ULID (`uuid/`):** Zero external symbols (`nm -u` empty) even with standalone FIPS 180-4 SHA-1 for UUIDv5 (`name.len <= 256 MiB`); supports canonical, simple, braced, and `urn:uuid:` parsing, deterministic v1/v4/v5/v6/v7/v8 + ULID builders (zero hidden RNG/clock calls), strict and forgiving Crockford Base32 ULIDs with 128-bit overflow rejection, atomic formatter capacity checks, and `--checked-exports` boundary wrappers.
- **SemVer (`semver/`):** Zero external symbols (`nm -u` empty); caps version strings at **4 KiB** (`4,096` B) and requirement expressions at **16 KiB** (`16,384` B) to bound worst-case matching without allocation; implements strict SemVer 2.0.0 BNF parsing, overflow-free §11 precedence and `u64::MAX` range matching (`^`, `~`, `*`/`x`, comparators, hyphen ranges, `||`, per-clause pre-release opt-in), atomic formatting, and `--checked-exports` boundary wrappers.
- **ELF (`elf/`):** Supports arbitrarily sized ELF32 and ELF64 buffers (LE & BE) with zero heap allocation and zero undefined object symbols (`nm -u` empty). Enforces overflow-free `mul_wide_u64` table bounds, strict `p_offset + p_filesz <= file.len` on active segments (ignoring undefined fields on `PT_NULL`), `SHT_NOBITS` file-read rejection, System V gABI `SHT_STRTAB` validation, $O(\text{shnum} \cdot (\text{name.len}+1))$ section lookup, MIPS64/SPARC64 ELF64 relocation layouts, and `--checked-exports` boundary wrappers.
- **WebAssembly Binary (`wasm_bin/`):** Zero external symbols (`nm -u` empty) single-pass $O(n)$ structural validator (`WASM_FLAG_DEFAULT` and `WASM_FLAG_STRICT_CORE_2`) with bounded LEB128 (`<= 5`/`<= 10` bytes), strict RFC 3629 UTF-8 names, canonical section ordering, checked `u32` locals-sum bounds, cross-section index validation, streaming section/payload iterators, and `--checked-exports` boundary wrappers.
- **Collections (`collections/`):** Caller-owned zero-allocation data structures with `nm -u` empty and `<= 4 KiB` call-graph stack budgets: `ByteRing` / bitset / Bloom filter capped at **256 MiB** (`268,435,456` bytes/bits), `U64Ring` / binary heaps at `33,554,432` elements, and intrusive SipHash-2-4 `LruCache` at `1,048,576` slots / `4,194,304` buckets with automatic in-place tombstone rehashing, fail-closed corruption detection, and `--checked-exports` boundary wrappers.

---

## Build, Verify, and Test

Prerequisites: `rheniumc`, `rhenium-verify-cert`, GNU Make, a C compiler (`cc`/`clang`/`gcc`), `ar`, and the optional system libraries/tools below for running differential C test suites and benchmarks (none of these are vendored in the repository or linked into any Rhenium library archive):

| External Test / Benchmark Tool | License | Used By |
| --- | --- | --- |
| **zlib** (`-lz`, `<zlib.h>`) | `Zlib` | Differential cross-verification and benchmarking in `zlib/test/test_zlib.c`, `zlib/test/test_zlib_v2.c`, `png/test/test_png_vs_libpng.c`, and `png/bench/bench_png.c` |
| **libdeflate** (`-ldeflate`, `<libdeflate.h>`, opt-in `-DWITH_LIBDEFLATE`) | `MIT` | Optional differential cross-verification in `zlib/test/test_zlib_v2.c` |
| **libpng** (`-lpng`, `<png.h>`) | `libpng-2.0` | Differential cross-verification and benchmarking in `png/test/test_png_vs_libpng.c` and `png/bench/bench_png.c` |
| **OpenSSL (`libcrypto`)** (`-lcrypto`) | `Apache-2.0` | Optional differential cross-verification and benchmarking in `crypto/test/test_crypto*.c`, `crypto/bench/bench_crypto.c`, and `asn1/test/test_asn1.c` |
| **libjpeg / libjpeg-turbo** (`-ljpeg` / `libjpeg.so.62`) | `IJG` / `BSD-3-Clause` / `Zlib` | Differential cross-verification and encoder interop testing in `jpeg/test/test_jpeg.c` |
| **libwebp & libwebpdemux** (`libwebp.so.7`, `libwebpdemux.so.2` via `dlopen`) | `BSD-3-Clause` | Optional still & animated WebP differential cross-verification and benchmarking in `webp/test/test_webp.c` and `webp/bench/bench_webp.c` |
| **Snappy** (`libsnappy.so.1` via `dlopen`) | `BSD-3-Clause` | Optional differential cross-verification in `snappy/test/test_snappy.c` |
| **FFmpeg** (`ffmpeg` CLI) | `LGPL-2.1-or-later` / `GPL-2.0-or-later` | Optional reference bitstream generation and differential audio/image testing in `ogg/test/test_ogg.c`, `vorbis/test/test_vorbis.c`, `flac/test/test_flac.c`, `mp3/test/test_mp3.c`, `webp/test/test_webp.c`, and `jpeg/test/test_jpeg.c` |

```bash
# Build static archives, .rhi interfaces, C headers, and verify all 74 kernel-only .rhcert certificates
make lib

# Run full differential, round-trip, and adversarial test suites across all 45 libraries
make check
```

Override toolchain paths inline if `rheniumc` is not on `PATH`:

```bash
make check RHENIUM_ROOT=/path/to/rhenium CC=clang
```

For reproducible same-LLVM head-to-head benchmarks against `fast_float`, `liblz4`, `libdeflate`, `simdjson`, and `zlib` (with SHA-256 parity gates, compressed-size deltas, and paired whole-block bootstrap 95% CIs), see [`rhenium-lang/benchmarks/codecs`](https://github.com/rhenium-lang/benchmarks/tree/main/codecs).

---

## Provenance & Licensing

### Language & Runtime Footprint

All **45 libraries (74 modules, 117,462 kernel-only proof obligations, `domain_step=0`)** are written in pure Rhenium with zero `unsafe` blocks and zero external C/C++ codec runtime dependencies. **43 of 45 libraries** (plus `zlib` v2 and `png.filters`) have zero heap-allocator dependencies; `zlib.deflate` v1 and `png.codec` use fallible `--no-abort-alloc` runtime arrays backed by `calloc`/`free`.

### Licensing & Attribution

Original Rhenium code in this repository is dual-licensed under **Apache-2.0 OR MIT** (`Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors`; see [LICENSE-APACHE](LICENSE-APACHE) and [LICENSE-MIT](LICENSE-MIT)). Ported code, reference tables, and published algorithms are attributed in the `.rhn` headers; license notices and references are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md):

- **Direct ports, lineage & adapted reference tables:**
  - `zlib/zlib_deflate.rhn` (v1) — altered Rhenium port of `zlib 1.2.11` (`deflate.c` / `trees.c`, Zlib License).
  - `bdelta/` (`bdelta_codec.rhn`, `bdelta_range.rhn`) — verified pure-Rhenium port of Stanislav Pidhorskyi's modified C++ `bdelta` carrying lineage from Joseph Adams' original 2011 MIT-licensed `bdelta`.
  - `jpeg/jpeg_codec.rhn` — 13-bit fixed-point Loeffler IDCT/FDCT, colorspace precedence, fancy upsampling, and Huffman/arithmetic decoding conventions following the Independent JPEG Group (`jidctint.c`/`jfdctint.c`/`jdarith.c`, IJG License; `libjpeg-turbo` 3.1.0 [`jpeg/README.ijg`](jpeg/README.ijg) included unmodified) and `libjpeg-turbo` (BSD-3-Clause / Zlib).
  - `ogg/ogg_stream.rhn`, `vorbis/vorbis_decoder.rhn`, `flac/` — RFC 3533 / Vorbis I / RFC 9639 implementations preserving Xiph.Org Foundation `libogg`, `libvorbis` (including `FLOOR1_fromdB_LOOKUP`), and `libFLAC` notices (BSD-3-Clause).
  - `webp/` — RFC 6386 normative VP8 tables (`webp_vp8.rhn`, Google Inc. BSD-3-Clause per RFC 6386 §20.26 & IETF Trust Revised BSD License) and RFC 9649 VP8L / container (`webp_vp8l.rhn`, `webp_codec.rhn`, IETF Trust Revised BSD License & Google Inc. `libwebp` BSD-3-Clause).
  - `hpack/hpack_codec.rhn` — RFC 7541 Appendix A static header table and Appendix B Huffman code table (IETF Trust Revised BSD License).
  - `mp3/mp3_decoder.rhn` — compact ISO/IEC 11172-3 / 13818-3 Layer III tables and transforms adapted from `minimp3` (CC0-1.0).
- **Algorithm- & specification-reference attributions:**
  - `zlib` inflate v1/v2 & deflate v2 (`libdeflate`, MIT + `zlib`, Zlib); `decimal` (`fast_float`, Apache-2.0 / MIT); `json` & `json_pull` (`simdjson`, Apache-2.0 / MIT); `lz4` & `hash/xxh64` (Yann Collet `lz4`/`xxHash`, BSD-2-Clause); `png` (`libpng`, `libpng-2.0`); `snappy` (Google `snappy`, BSD-3-Clause); `qoi` (Dominic Szablewski `qoi`, MIT); `regex` (Google/Russ Cox `RE2` & Thompson NFA, BSD-3-Clause); `crypto` (BLAKE3, CC0-1.0 / Apache-2.0; Daniel J. Bernstein Curve25519/Ed25519/ChaCha20/Poly1305); `hash/siphash` & `collections/lru` (SipHash by Aumasson & Bernstein); `base/base64` (Muła, Klomp & Lemire `fastbase64`, BSD-2-Clause); and `time/time_rfc3339` (Howard Hinnant civil-calendar algorithms, Public Domain / MIT).
- **Test vectors:**
  - `crypto/test/blake3_official_vectors.h` (BLAKE3 official test vectors, `CC0-1.0 OR Apache-2.0`) and `bech32/test/test_bech32.c` (BIP-173 / BIP-350 `BSD-2-Clause` and Bitcoin Core Base58 `MIT` test vectors).
- **Public-specification modules:**
  - Remaining modules implement public IETF RFC, ISO/IEC, ITU-T, NIST FIPS/SP, W3C, System V gABI, PKWARE APPNOTE, BIP-173/350, SemVer, TOML, MessagePack, GIF/BMP/WAV, and CSV/INI standards, differentially cross-verified against system reference binaries in test suites.

All preserved upstream licenses (`Zlib`, `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `IJG`, `libpng-2.0`, `CC0-1.0`) are permissive, compatible with `Apache-2.0 OR MIT`, and documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

### Vendoring Individual Libraries

If you copy one or more library folders into another repository instead of consuming the full `rhenium-lang/libs` tree, keep the root license and notice files alongside the copied directories so all relative `../THIRD_PARTY_NOTICES.md` references remain valid:

```text
vendor/rhenium-libs/
  LICENSE-APACHE
  LICENSE-MIT
  THIRD_PARTY_NOTICES.md
  <lib>/
```

- **Sibling dependencies:** Copy any sibling library folder imported by the library you vendor — `archive/`, `png/`, and `zip/` import `zlib/`; `vorbis/` imports `ogg/`; `bdelta/` imports `hash/` and `lz4/`; `bech32/` imports `crypto/`; and `json_pull/` and `toml/` import `decimal/`.
- **IJG notice for `jpeg/`:** Keep `jpeg/README.ijg` unmodified alongside `jpeg/jpeg_codec.rhn` when vendoring `jpeg/`.
- **Binary distributions:** When distributing compiled executables or archives built from libraries with upstream notices, reproduce the applicable copyright notices and license conditions from [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) (and the IJG acknowledgment for `jpeg/`) in your product documentation.
