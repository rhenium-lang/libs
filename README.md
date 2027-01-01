# Rhenium Libraries (`rhenium-lang/libs`)

Statically verified, zero-`unsafe`, `--no-abort-alloc` codec and parsing libraries written in pure Rhenium. Each library compiles to a native static archive (`.a`), binary `.rhi` module interfaces, drop-in C ABI headers (`.h`), and offline-verifiable `.rhcert` v5 proof certificates certified under `--minimal-tcb` (`domain_step=0`, 100% elementary kernel-checked witnesses) and `--verify-translation`, with zero Rhenium runtime or heap-allocator dependencies.

## Library Index

| Library | Modules | Description | `--minimal-tcb` Obligations |
| --- | --- | --- | ---: |
| [`decimal/`](decimal/README.md) | `decimal.f64` | IEEE-754 binary64 decimal parser (`strtod` & RFC 8259 strict JSON modes) with 16-byte SIMD mantissa scanner, 128-bit Eisel-Lemire fast path, and exact 768-digit fallback | 905 |
| [`lz4/`](lz4/README.md) | `lz4.block`, `lz4.frame` | Strict LZ4 block codec, LZ4 Frame v1.6.4 codec, and xxHash32 with caller-provided 16 KiB workspace | 1,165 (874 + 291) |
| [`zlib/`](zlib/README.md) | `zlib.checksum`, `zlib.inflate`, `zlib.deflate`, `zlib.inflate_v2`, `zlib.deflate_v2` | RFC 1950/1951 Zlib & Deflate (v1 bit-exact `zlib 1.2.11` port + v2 high-speed workspace-reusing Inflate v2 & Deflate v2 with L0 stored, L1–3 fast, L4–7 lazy, L8–9 bounded 4 KiB DP) | 6,829 (442 + 1,146 + 1,592 + 1,338 + 2,311) |
| [`png/`](png/README.md) | `png.filters`, `png.codec` | ISO 15948 / RFC 2083 PNG encoder & decoder (all 15 color/depth modes, 12-bit `sBIT=12`, PLTE/tRNS, 7-pass Adam7, AVX2 adaptive filters) | 2,476 |
| [`json_pull/`](json_pull/README.md) | `json.pull` | Zero-allocation RFC 8259 SIMD streaming JSON pull parser with integrated `decimal.f64` decoding, NDJSON scanner, and RFC 7946 GeoJSON bbox extractor | 850 |
| [`crypto/`](crypto/README.md) | `crypto.chacha20_poly1305`, `crypto.sha256`, `crypto.blake3`, `crypto.sha512`, `crypto.aes_gcm`, `crypto.x25519`, `crypto.ed25519` | Constant-time `secret`-typed RFC 8439 ChaCha20-Poly1305, FIPS 180-4 SHA-256/384/512 + RFC 4231 HMAC + RFC 5869 HKDF, SIMD BLAKE3, table-free bitsliced AES-128/256-GCM, RFC 7748 X25519, and RFC 8032 strict Ed25519 with `--checked-exports` | 6,813 (1,356 + 479 + 2,123 + 885 + 1,245 + 310 + 415) |
| [`base/`](base/README.md) | `base.base64`, `base.hex`, `base.percent` | Strict RFC 4648 Base64 (Standard/URL, padded/unpadded) & Hex codecs with portable 16-byte SIMD and constant-time `secret`-typed APIs, plus RFC 3986 Percent-Encoding (unreserved & query modes) with `--checked-exports` | 1,065 (675 + 207 + 183) |
| [`cbor/`](cbor/README.md) | `cbor.codec` | Zero-allocation RFC 8949 CBOR streaming pull decoder & encoder across all 8 major types with pure-integer binary16/binary32→binary64 decoding, strict RFC 3629 UTF-8, RFC 8949 §4.2.1 deterministic/canonical sorted-unique map keys, RFC 8742 sequences, and iterative bounded-depth skipping | 553 |
| [`protobuf/`](protobuf/README.md) | `protobuf.wire` | Zero-allocation Protocol Buffers v2/v3 wire-format streaming reader, writer, and exact wire-size calculator with strict <=10-byte overflow/overlong varint validation, ZigZag, fixed32/64, RFC 3629 UTF-8 strings, bounded submessages, packed helpers, and non-recursive bounded-depth `skip_field` | 630 |
| [`asn1/`](asn1/README.md) | `asn1.der`, `asn1.x509` | Strict ITU-T X.690 DER cursor parser and RFC 5280 X.509v3 certificate inspector (zero-alloc spans, inner/outer alg-ID match, duplicate extension rejection, BasicConstraints, KeyUsage, SAN, UTC/GeneralizedTime epoch parsing) with `--checked-exports` | 1,608 (923 + 685) |
| [`http1/`](http1/README.md) | `http1.parser` | Smuggling-proof RFC 9110 / RFC 9112 HTTP/1.1 streaming request/response & header cursor parser and chunked transfer-encoding decoder (`CL.TE`/`TE.CL`/`TE.TE`, dual-CL, obs-fold, bare CR/LF, Host/target-form & CVE-2023-39326 hardened) with `--checked-exports` | 1,360 |
| [`dns/`](dns/README.md) | `dns.wire` | RFC 1035 + EDNS0 (RFC 6891) DNS wire parser & encoder with `decreases`-proved compression-pointer loop immunity, RFC 1035 §5.1 anti-spoofing name escaping, and strict `A`/`AAAA`/`CNAME`/`NS`/`PTR`/`MX`/`TXT`/`SOA`/`SRV`/`OPT` RDATA decoders with `--checked-exports` | 1,014 |
| [`utf8/`](utf8/README.md) | `utf8.simd` | SIMD RFC 3629 UTF-8 validator (AVX2 + portable 16-byte SIMD, exact error offset), single-pass continuation-masked codepoint counter, verified `Utf8Iter`, and SIMD UTF-8 ↔ UTF-16LE/BE transcoders with `--checked-exports` | 761 |
| [`uri/`](uri/README.md) | `uri.rfc3986` | Strict RFC 3986 URI & URI-reference zero-alloc span parser, strict atomic IPv4 & IPv6 (`::` + embedded IPv4) parsers, §5.2.4 `remove_dot_segments`, and percent-coding with `--checked-exports` | 714 |
| [`regex/`](regex/README.md) | `regex.nfa` | Guaranteed linear-time $O(n \cdot m)$ ReDoS-proof Thompson NFA / PikeVM regex compiler & engine in caller-owned workspace with up to 8 capture groups, greedy/lazy `{m,n}`, and `--checked-exports` | 1,454 |
| [`csv/`](csv/README.md) | `csv.pull` | Zero-allocation RFC 4180 SIMD CSV pull parser (`CsvReader`), strict `unescape_field`, and atomic escaping `CsvWriter` with `--checked-exports` | 358 |
| [`hash/`](hash/README.md) | `hash.crc32c`, `hash.xxh64`, `hash.siphash` | Slice-by-8 RFC 3720 CRC-32C (Castagnoli), streaming + one-shot xxHash64, and `secret`-typed constant-time SipHash-2-4 & SipHash-1-3 keyed PRF with `--checked-exports` | 502 (63 + 201 + 238) |
| [`archive/`](archive/README.md) | `archive.gzip`, `archive.tar` | RFC 1952 multi-member Gzip over `zlib.*` (FEXTRA/FNAME/FCOMMENT/FHCRC + strict CRC-32/ISIZE) and streaming POSIX `ustar`/PAX/GNU Tar reader/writer with Tar-Slip path & link sanitizer | 1,604 (265 + 1,339) |
| [`image/`](image/README.md) | `image.qoi`, `image.gif`, `image.bmp` | Lossless QOI v1.0 encoder/decoder, GIF87a/89a multi-frame decoder with verified 2..12-bit LZW & disposal 0..3, and CVE-hardened Windows BMP v1/v3/v4/v5 (1/4/8/16/24/32-bit, BITFIELDS, RLE8) | 1,856 (348 + 886 + 622) |
| [`snappy/`](snappy/README.md) | `snappy.codec` | Clean-room Snappy raw block & Framing Format codec with 16 KiB caller `u16` hash workspace, Castagnoli CRC-32C masked chunk checksums, strict canonical varint & overlapping RLE copy verification, and `--checked-exports` | 1,107 |
| [`msgpack/`](msgpack/README.md) | `msgpack.codec` | Zero-allocation MessagePack streaming pull decoder, validator, skipper, Timestamp ext `-1` (32/64/96-bit) helpers, and minimal-width canonical writer with optional strict RFC 3629 UTF-8 & canonical validation and `--checked-exports` | 1,259 |
| [`elf/`](elf/README.md) | `elf.parser` | Hardened zero-allocation ELF32 & ELF64 (LE/BE) binary inspector with System V gABI extended numbering (`SHN_XINDEX`/`PN_XNUM`/`SHT_SYMTAB_SHNDX`), bounds-proved program/section/symbol/dynamic/relocation iterators, and safe `SHT_STRTAB` lookup with `--checked-exports` | 604 |
| [`time/`](time/README.md) | `time.rfc3339` | Overflow-free proleptic Gregorian calendar (`-999,999..+999,999`), strict RFC 3339 / ISO-8601 nanosecond timestamp parser & formatter, and strict RFC 9110 §5.6.7 IMF-fixdate HTTP-date parser & formatter with `--checked-exports` | 1,026 |
| [`net/`](net/README.md) | `net.packet` | Zero-allocation Ethernet/802.1Q/802.1ad QinQ, ARP, IPv4, IPv6 (+ bounded extension-header walker), TCP, UDP, ICMPv4/v6 packet parser & builder and RFC 1071/1624 Internet checksum library with `--checked-exports` | 1,366 |
| [`toml/`](toml/README.md) | `toml.pull` | Zero-allocation TOML v1.0.0 streaming pull parser, validator, value skipper, and string unescaper with integrated `decimal.f64` IEEE-754 float decoding, strict RFC 3629 UTF-8, and `--checked-exports` | 1,787 |
| [`collections/`](collections/README.md) | `collections.ring`, `collections.bitset`, `collections.bloom`, `collections.heap`, `collections.lru` | Zero-allocation, freestanding (`nm -u` empty) caller-buffer ring buffers (`u8`/`u64`), `ctz64`/`popcnt64` bitset, Lemire-reduced Bloom filter, binary min/max heaps, and SipHash-2-4 intrusive LRU cache with `--checked-exports` | 1,409 (278 + 298 + 253 + 159 + 421) |
| [`websocket/`](websocket/README.md) | `websocket.frame` | Zero-allocation RFC 6455 WebSocket frame parser & canonical encoder, portable 16-byte SIMD XOR masker, streaming RFC 3629 UTF-8 validator, Autobahn Close payload validator, and fragmentation state machine with `--checked-exports` | 466 |
| [`uuid/`](uuid/README.md) | `uuid.rfc9562` | Zero-allocation, freestanding (`nm -u` empty) RFC 9562 UUID (v1/v4/v5 standalone SHA-1/v6/v7/v8 + Nil/Max) and ULID (strict/forgiving Crockford Base32) parser, formatter, deterministic builder, and lossless 128-bit converter with `--checked-exports` | 1,193 |
| [`wasm_bin/`](wasm_bin/README.md) | `wasm_bin.parser` | Zero-allocation, freestanding (`nm -u` empty) WebAssembly Core 2.0 (+ EH `Tag`/`exnref`, extended const exprs, multi-memory) single-pass structural binary validator and streaming section/item/locals iterators with `--checked-exports` | 1,585 |

Looking for DOM-style JSON? The verified RFC 8259 DOM JSON library (`json.string`, `json.number`, `json.codec`, plus `Rhenium::JsonValue`) ships in [`rhenium-lang/rhenium/libs/json`](https://github.com/rhenium-lang/rhenium/tree/main/libs/json).

---

## Using Libraries with `-I`

Rhenium uses explicit directory-based module search paths (`-I`) rather than an implicit package manager. Build a library's `.rhi` interfaces and static archive, then pass `-I <path/to/ifaces>` when compiling downstream Rhenium code:

```bash
# 1. Build and certify all libraries under --minimal-tcb
make lib

# 2. Import verified codec modules in your own Rhenium program
rheniumc app.rhn -O2 --no-abort-alloc --minimal-tcb \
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
- **Decimal (`decimal/`):** Prefix parsers returning consumed byte length; exact exponent cancellation holds up to `10^11`-digit tokens. In strict JSON mode, syntactically valid overflowing literals (such as `1e400`) decode to `±inf` with `ERR_OK` per RFC 8259 §6.
- **JSON Pull (`json_pull/`):** Caller-owned 32-byte `JsonCursor` (on x86-64 C ABI), 64-level nesting limit, strict RFC 3629 UTF-8 and paired-surrogate validation, RFC 7946 structural key whitelisting with RFC 8259 §8.3 escaped-key decoding in GeoJSON bbox extraction, and sticky error states.
- **PNG (`png/`):** Decoded pixel and filtered scanline buffers are capped at **32 MiB** (`33,554,432` B) and dimensions at `16384 × 16384`; compressed PNG slices are capped at **64 MiB** (`67,108,864` B). `filter_mode >= 5` selects adaptive minimum-SAD filtering.
- **Crypto (`crypto/`):** Single-call slices are capped at **256 MiB** (`268,435,456` B); streaming `Sha256State` enforces the FIPS 180-4 $< 2^{61}$-byte limit, `Sha512State`/`Sha384State` enforce the $< 2^{125}$-byte limit, and `Blake3Hasher` enforces the strict BLAKE3 $< 2^{64}$-byte ($2^{64}-1$) limit on a stack-only 54-CV stack. ChaCha20 rejects 32-bit block-counter wraps, HKDF enforces `<= 255 * HashLen`, AES-GCM rejects empty nonces and fail-closed zeroizes plaintext on error, X25519 rejects all-zero low-order shared secrets (`-4`), and Ed25519 enforces strict canonical verification (`S < L`, `y < p`, no `-0`, non-small-order `A`/`R`). All `export c` entrypoints ship with `--checked-exports` boundary wrappers.
- **Base (`base/`):** Raw inputs are capped at **256 MiB** (`268,435,456` B), with full round-trip closure on encoded inputs (`357,913,944` B Base64, `512 MiB` Hex, `768 MiB` Percent). Base64 strictly enforces RFC 4648 §3.5 canonical zero pad bits; `*_secret` APIs run in compile-time-verified constant time and zeroize `dst` on every error path.
- **CBOR (`cbor/`):** Inputs are capped at **256 MiB** and container/tag nesting at **64 levels**. `CBOR_FLAG_DETERMINISTIC` / `CBOR_FLAG_CANONICAL` enforces full RFC 8949 §4.2.1 (minimal ints/lengths/tags, no indefinite items, shortest IEEE-754 floats + canonical `0xf97e00` NaN, and strictly sorted unique bytewise-lexicographic map keys).
- **Protobuf (`protobuf/`):** Messages are capped at **256 MiB** and submessage/group nesting at **64 levels**. Rejects >10-byte and 64-bit-overflowing varints unconditionally, rejects overlong varints and legacy groups (`3`/`4`) by default (opt-in `PB_FLAG_ALLOW_OVERLONG_VARINT`, `PB_FLAG_ALLOW_GROUPS`), and follows Protobuf spec 32-bit/bool conversions by default (opt-in `PB_FLAG_STRICT_SCALARS`).
- **ASN.1 / X.509 (`asn1/`):** DER input buffers are capped at **16 MiB** (`16,777,216` B); certificates support up to **64** unique extensions. `der_read_tlv` enforces X.690 universal primitive/constructed rules and rejects tag `0` EOC; typed DER readers roll back `cur.pos` atomically on failure; `x509_parse_cert` enforces exact inner/outer `AlgorithmIdentifier` equality, rejects duplicate extensions and non-canonical `DEFAULT` encodings, and zeroes outputs on error.
- **HTTP/1.1 (`http1/`):** Single-call buffers are capped at **16 MiB** (`16,777,216` B). Whole-head parsers reject overflowing `out_headers` arrays (`HTTP_ERR_TOO_MANY_HEADERS`) rather than silently truncating; `HttpHeaderCursor` validates `active`/`version_minor`; `HttpChunkDecoder` enforces a 16-hex-digit chunk-size cap, cumulative 8 KiB chunk-extension budget, 16 KiB trailer budget, forbidden framing trailer rejection, and sticky error states.
- **DNS (`dns/`):** DNS wire packets are capped at **65,535** bytes (`MAX_DNS_MSG_LEN`). Name decoding enforces max 63-byte labels, max 255-byte expanded wire names, max 128 backward-only pointer hops (`ptr < jump_limit && ptr < cur`), and unambiguous RFC 1035 §5.1 escaping (worst-case `DNS_MAX_ESCAPED_NAME = 1,004` B). `OPT` pseudo-RRs are restricted to a single root-owned record in the Additional section.
- **UTF-8 (`utf8/`):** Validation, codepoint counting, and `Utf8Iter` accept arbitrarily large slices; UTF-8 → UTF-16 transcoders cap UTF-8 inputs at **256 MiB** (`268,435,456` B) and UTF-16 → UTF-8 accepts up to **512 MiB** (`536,870,912` B) for round-trip closure. Rejects overlong forms, UTF-16 surrogates (`U+D800..U+DFFF`), values `> U+10FFFF`, and unpaired surrogates.
- **URI (`uri/`):** Inputs are capped at **256 MiB**; non-empty ports are bounded to `0..=65535`; `parse_ipv4` and `parse_ipv6` are atomic on failure; `remove_dot_segments` guarantees sufficient scratch capacity when `dst.len >= src.len`.
- **Regex (`regex/`):** Caller-owned `RegexProg` (512 states, 64 byte classes, group 0 + 8 captures, nesting depth 32, `MAX_REPEAT = 256`) and reusable `RegexWork` (inputs up to **256 MiB**). Zero backtracking; strict $O(n \cdot m)$ worst-case execution.
- **CSV (`csv/`):** Caller-owned `CsvReader` / `CsvWriter` over slices up to **256 MiB**, sticky error states, strict rejection of malformed quotes/CR/LF and unexpected buffer mutation past EOF, and atomic `CsvWriter` buffer-size checks.
- **Hash (`hash/`):** `rhn_crc32c`, `rhn_xxh64`, `rhn_xxh64_update`, and `rhn_siphash_update` process arbitrarily large buffers in 256 MiB internal chunks; one-shot `rhn_siphash*` calls are capped at **256 MiB** (`268,435,456` B). `SipHashState` keys and words carry `secret` constant-time types and are zeroized on finalization or validation failure.
- **Archive (`archive/`):** Gzip compression inputs are capped at **256 MiB** and compressed/decompressed streams at **512 MiB** (reusing caller-owned `zlib` workspaces); Tar archives are capped at **512 MiB** with PAX/GNU extended headers capped at **1 MiB**. Per-entry Tar-Slip checks reject `..`, leading `/`, trailing `/` or `/.` on links, `\`, drive prefixes, NUL bytes, and single-entry symlink escapes; extractors should combine with `rhn_tar_path_traverses_prefix` or `O_NOFOLLOW` / `openat2(RESOLVE_BENEATH)` against multi-entry symlink chains.
- **Image (`image/`):** QOI, GIF, and BMP enforce strict dimension (`<= 16384 × 16384`) and RGBA pixel-buffer (**64 MiB**) limits. `GifDecoder` houses a caller-owned 4096-entry LZW dictionary with input-bounded code iteration and consecutive-clear spin-bomb rejection; BMP rejects `INT32_MIN` height negation, negative widths, stride overflows, top-down RLE8, OOB palettes, and truncated RLE8 streams lacking EOB.
- **Snappy (`snappy/`):** Uncompressed block and frame inputs/outputs are capped at **256 MiB** (`268,435,456` B) and compressed slices at **512 MiB** (`536,870,912` B), guaranteeing round-trip closure across the full 256 MiB input range. Raw block decoding strictly rejects overlong/overflowing varints (a deliberate canonical-encoding hardening over upstream `libsnappy`), `offset == 0`, `offset > out_pos`, and trailing data; framing enforces the 64 KiB per-chunk uncompressed limit, masked Castagnoli CRC-32C on every data chunk, skippable/padding chunks (`0x80..0xFE`), and strict rejection of reserved unskippable chunks (`0x02..0x7F`). On any nonzero error return, `*out_written` is `0` and destination buffer contents are unspecified. All `export c` entrypoints ship with `--checked-exports` boundary wrappers and zero external symbols (`nm -u` empty).
- **MessagePack (`msgpack/`):** Single-buffer inputs are capped at **512 MiB** (`536,870,912` B), nesting depth at 64 levels on a caller-owned non-recursive stack, and every container header enforces cumulative remaining-byte OOM-trap bounds (`2 * count` in 64-bit arithmetic for maps). Reserved `0xC1` is strictly rejected; optional flags enforce RFC 3629 UTF-8, canonical minimal-width tags, trailing-data control, and Timestamp ext `-1` (`nsec <= 999_999_999`). All `export c` entrypoints ship with `--checked-exports` boundary wrappers.
- **ELF (`elf/`):** Supports arbitrarily sized ELF32 and ELF64 buffers (LE & BE) with zero heap allocation and zero undefined object symbols (`nm -u` empty). Enforces overflow-free `mul_wide_u64` table bounds, strict `p_offset + p_filesz <= file.len` on active segments (ignoring undefined fields on `PT_NULL`), `SHT_NOBITS` file-read rejection, System V gABI `SHT_STRTAB` validation, $O(\text{shnum} \cdot (\text{name.len}+1))$ section lookup, MIPS64/SPARC64 ELF64 relocation layouts, and `--checked-exports` boundary wrappers.
- **Time (`time/`):** Proleptic Gregorian civil math covers `-999,999..+999,999` (`[-365,961,662, +364,522,971]` Unix days) with zero overflow. RFC 3339 enforces 4-digit years (`0000..=9999`), `1..=9` fractional digits when `.` is present, strict leap-year Feb 29 validation, `-23:59..=+23:59` offsets (preserving `-00:00` metadata), and POSIX `00..=59` seconds by default with opt-in `parse_rfc3339_allow_leap_second` (strictly `23:59` UTC on the last day of a UTC calendar month). RFC 9110 §5.6.7 IMF-fixdate enforces exact 29-byte case-sensitive `GMT` syntax (`00:00:00..=23:59:59`, rejecting obsolete RFC 850/`asctime`) and calendar weekday consistency; all formatters check buffer capacity atomically before writing and ship with `--checked-exports` boundary wrappers.
- **Net (`net/`):** Packet buffers are capped at **16 MiB** (`16,777,216` B) and standalone RFC 1071 checksum buffers at **256 MiB** (`268,435,456` B). Enforces max 2 stacked VLAN tags, max 16 IPv6 extension headers (Hop-by-Hop at index 0 only, nested Fragment / Ping-of-Death overflow rejection), strict IPv4 `IHL >= 5` and `total_len >= IHL*4`, TCP `data_offset >= 5` with TLV option framing validation (`len >= 2`), mandatory IPv6 UDP non-zero checksums, zeroed outputs on error, atomic capacity checks in builders, and `--checked-exports` boundary wrappers.
- **TOML (`toml/`):** Caller-owned 32-byte `TomlCursor` (on x86-64 C ABI) with a bit-packed 64-level container stack (`MAX_DEPTH = 64`), single-buffer cap of **256 MiB** (`268,435,456` B), strict RFC 3629 UTF-8 and LF/CRLF enforcement (bare CR rejected), `decimal.f64` float decoding, sticky error states, and `--checked-exports` boundary wrappers.
- **Collections (`collections/`):** Caller-owned zero-allocation data structures with `nm -u` empty and `<= 4 KiB` call-graph stack budgets: `ByteRing` / bitset / Bloom filter capped at **256 MiB** (`268,435,456` bytes/bits), `U64Ring` / binary heaps at `33,554,432` elements, and intrusive SipHash-2-4 `LruCache` at `1,048,576` slots / `4,194,304` buckets with automatic in-place tombstone rehashing, fail-closed corruption detection, and `--checked-exports` boundary wrappers.
- **WebSocket (`websocket/`):** Single-call slice cap of **256 MiB** (`268,435,456` B); enforces strict RFC 6455 §5.2 opcodes, canonical minimal-length encodings, control-frame invariants (`FIN=1`, `len <= 125`), role-based masking, strict RFC 6455 §7.4.1 / Autobahn Close codes, streaming 9-state RFC 3629 UTF-8 validation across fragments, sticky error states in `WsMessageState`, atomic encoder capacity checks, and `--checked-exports` boundary wrappers.
- **UUID & ULID (`uuid/`):** Zero external symbols (`nm -u` empty) even with standalone FIPS 180-4 SHA-1 for UUIDv5 (`name.len <= 256 MiB`); supports canonical, simple, braced, and `urn:uuid:` parsing, deterministic v1/v4/v5/v6/v7/v8 + ULID builders (zero hidden RNG/clock calls), strict and forgiving Crockford Base32 ULIDs with 128-bit overflow rejection, atomic formatter capacity checks, and `--checked-exports` boundary wrappers.
- **WebAssembly Binary (`wasm_bin/`):** Zero external symbols (`nm -u` empty) single-pass $O(n)$ structural validator (`WASM_FLAG_DEFAULT` and `WASM_FLAG_STRICT_CORE_2`) with bounded LEB128 (`<= 5`/`<= 10` bytes), strict RFC 3629 UTF-8 names, canonical section ordering, checked `u32` locals-sum bounds, cross-section index validation, streaming section/payload iterators, and `--checked-exports` boundary wrappers.

---

## Build, Verify, and Test

Prerequisites: `rheniumc`, `rhenium-verify-cert`, GNU Make, a C compiler (`cc`/`clang`/`gcc`), `ar`, and system `zlib-devel` + `libpng-devel` + OpenSSL (`libssl-dev`/`openssl`) for differential C test suites.

```bash
# Build static archives, .rhi interfaces, C headers, and verify all 53 --minimal-tcb .rhcert v5 certificates
make lib

# Run full differential, round-trip, and adversarial test suites across all 29 libraries
make check
```

Override toolchain paths inline if `rheniumc` is not on `PATH`:

```bash
make check RHENIUM_ROOT=/path/to/rhenium CC=clang
```

For reproducible same-LLVM head-to-head benchmarks against `fast_float`, `liblz4`, `libdeflate`, `simdjson`, and `zlib` (with SHA-256 parity gates, compressed-size deltas, and paired whole-block bootstrap 95% CIs), see [`rhenium-lang/benchmarks/codecs`](https://github.com/rhenium-lang/benchmarks/tree/main/codecs).

---

## License & Attribution

Original Rhenium code in this repository is dual-licensed under:

- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))
- **MIT License** ([LICENSE-MIT](LICENSE-MIT))

at your option. `zlib/zlib_deflate.rhn` (v1) is an altered Rhenium port derived from upstream `zlib 1.2.11` (`deflate.c` and `trees.c`) and retains the upstream zlib copyright and altered-source notice. All other modules (`decimal`, `lz4`, `zlib_inflate_v2`, `zlib_deflate_v2`, `json_pull`, `png`, `crypto`, `base`, `cbor`, `protobuf`, `asn1`, `http1`, `dns`, `utf8`, `uri`, `regex`, `csv`, `hash`, `archive`, `image`, `snappy`, `msgpack`, `elf`, `time`, `net`, `toml`, `collections`, `websocket`, `uuid`, `wasm_bin`) are clean-room `Apache-2.0 OR MIT` implementations. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for full notices.
