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
| [`crypto/`](crypto/README.md) | `crypto.chacha20_poly1305`, `crypto.sha256`, `crypto.blake3` | Constant-time `secret`-typed RFC 8439 ChaCha20-Poly1305 AEAD, FIPS 180-4 SHA-256 + RFC 4231 HMAC-SHA256, and SIMD Merkle-tree BLAKE3 (hash, keyed MAC, KDF, seekable XOF) with `--checked-exports` | 3,958 (1,356 + 479 + 2,123) |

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
- **Crypto (`crypto/`):** Single-call slices are capped at **256 MiB** (`268,435,456` B); streaming `Sha256State` enforces the FIPS 180-4 $< 2^{61}$-byte limit and `Blake3Hasher` enforces the strict BLAKE3 $< 2^{64}$-byte ($2^{64}-1$) limit on a stack-only 54-CV stack. ChaCha20 rejects any `(init_counter, len)` pair that would wrap the 32-bit block counter. All `export c` entrypoints validate state invariants and ship with `--checked-exports` boundary wrappers.

---

## Build, Verify, and Test

Prerequisites: `rheniumc`, `rhenium-verify-cert`, GNU Make, a C compiler (`cc`/`clang`/`gcc`), `ar`, and system `zlib-devel` + `libpng-devel` (for differential C test suites).

```bash
# Build static archives, .rhi interfaces, C headers, and verify all --minimal-tcb .rhcert v5 certificates
make lib

# Run full differential, round-trip, and adversarial test suites across all 6 libraries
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

at your option. `zlib/zlib_deflate.rhn` (v1) is an altered Rhenium port derived from upstream `zlib 1.2.11` (`deflate.c` and `trees.c`) and retains the upstream zlib copyright and altered-source notice. All other modules (`decimal`, `lz4`, `zlib_inflate_v2`, `zlib_deflate_v2`, `json_pull`, `png`, `crypto`) are clean-room `Apache-2.0 OR MIT` implementations. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for full notices.
