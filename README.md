# Rhenium Libraries (`rhenium-lang/libs`)

Production-ready, statically verified libraries written in zero-`unsafe`, `--no-abort-alloc` Rhenium. Each library compiles to a native static archive, binary `.rhi` module interfaces, C ABI headers, and offline-verifiable `.rhcert` v5 proof certificates with zero third-party C/C++ codec dependencies (linking only standard C runtime allocation and memory primitives).

## Library Index

| Library | Modules | Description | Proof Obligations (`.rhcert` v5) |
| --- | --- | --- | --- |
| [`zlib/`](zlib/README.md) | `zlib.checksum`, `zlib.inflate`, `zlib.deflate` | RFC 1950/1951 Zlib & Deflate codec with runtime-dispatched CLMUL/PMULL CRC-32, AVX2 Adler-32, and SIMD match extension | 3,150 verified |
| [`png/`](png/README.md) | `png.filters`, `png.codec` | ISO 15948 / RFC 2083 PNG encoder & decoder (all 15 color/depth modes, 12-bit `sBIT=12`, PLTE/tRNS, 7-pass Adam7, AVX2 adaptive filters) | 2,476 verified |

Looking for JSON? The verified RFC 8259 JSON library (`json.string`, `json.number`, `json.codec`, plus `Rhenium::JsonValue`) ships directly in the main compiler repository at [`rhenium-lang/rhenium/libs/json`](https://github.com/rhenium-lang/rhenium/tree/main/libs/json) because it powers `rhenium-lsp` and `rhenium-doc`.

---

## Using Libraries with `-I`

Rhenium uses explicit directory-based module search paths (`-I`) rather than an implicit package manager. Build a library's `.rhi` interfaces and static archive, then pass `-I <path/to/ifaces>` when compiling downstream Rhenium code:

```bash
# 1. Build and certify zlib/ and png/
make lib

# 2. Import zlib.* and png.* in your own Rhenium program
rheniumc app.rhn -O2 --no-abort-alloc \
    -I zlib/ifaces -I png/ifaces \
    png/build/librhenium_png.a zlib/build/librhenium_zlib.a \
    -o app
```

To call the libraries from C or C++, include the generated headers from `zlib/build/*.h` and `png/build/*.h` and link `librhenium_png.a` and `librhenium_zlib.a`.

### C ABI Validation & Limits

All C-exported `rhn_*` entry points enforce size, dimension, and metadata validation at runtime rather than relying on unchecked C preconditions (callers remain responsible for passing valid non-overlapping pointers matching their supplied lengths per the generated C header `noalias` contracts):

- **Size limits:** PNG decoded pixel buffers and filtered scanline buffers are capped at **32 MiB** (`33,554,432` B) and dimensions at `16384 × 16384`; compressed PNG/Zlib input and output slices are capped at **64 MiB** (`67,108,864` B); Zlib compression inputs are capped at **32 MiB** (`33,554,432` B). Checksum C wrappers (`rhn_crc32`, `rhn_adler32`) process arbitrarily large buffers in 64 MiB chunks.
- **Parameter normalization:** Compression levels `> 9` clamp to `9`; PNG `filter_mode >= 5` selects adaptive minimum-SAD filtering.
- **Optional decode outputs:** `rhn_png_probe` populates only `out_meta` (when `>= 14` `uint32_t` entries are provided). `rhn_png_decode` populates `out_meta` (`>= 14` `uint32_t` entries), `out_palette` (`>= 3 * palette_entries` bytes), and `out_trns` (`>= trns_len` bytes) whenever sufficient capacity is provided and skips any omitted or undersized optional buffer.

---

## Build, Verify, Test, and Benchmark

Prerequisites: `rheniumc`, `rhenium-verify-cert`, GNU Make, a C compiler (`cc`/`clang`/`gcc`), `ar`, and system `zlib-devel` + `libpng-devel` (for the differential C test and benchmark harnesses only).

```bash
# Build static archives, .rhi interfaces, C headers, and verify all 5 .rhcert v5 certificates
make lib

# Run full cross-verification suites against system zlib (L0..9 exact parity) and libpng + cross-arch digest test
make check

# Run the SIMD-accelerated Rhenium vs. system C libpng/zlib throughput & size benchmark
make bench
```

Override toolchain paths inline if `rheniumc` is not on `PATH`:

```bash
make check RHENIUM_ROOT=/path/to/rhenium CC=clang
# or explicitly:
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert CC=clang
```

---

## Summary of Measured Performance

The libraries in this repository are tuned for production throughput using portable Rhenium SIMD and runtime CPU dispatch (`cpu_has("pclmul")`, `cpu_has("pmull")`, `cpu_has("avx2")`) inside a single `--mcpu=generic` binary.

Measured on Linux x86-64 (Intel Xeon Silver 4110 @ 2.10 GHz, 3 warmup + 15 alternating iterations, median, synthetic workloads, end-to-end one-shot API costs) comparing **SIMD-accelerated Rhenium** (`rheniumc 0.1.0`, LLVM 21.1 backend, `-O2 -g --mcpu=generic --no-abort-alloc --verify-translation`) against **installed system C packages** (`libpng-2:1.6.37-17.el9.x86_64`, Build ID `64e83598...`, scalar read-filter dispatch; and `zlib-1.2.11-41.el9.x86_64`, Build ID `bbfe130d...`, scalar checksum/match kernels):

| Synthetic Workload | Rhenium SIMD | System C (`libpng` / `zlib`) | Compressed Size & Ratio | Parity |
| --- | --- | --- | --- | --- |
| CRC-32 (4.00 MiB RGBA) | 13,608.3 MiB/s | 987.5 MiB/s | — | Exact `u32` match |
| Adler-32 (4.00 MiB RGBA) | 10,818.2 MiB/s | 2,298.0 MiB/s | — | Exact `u32` match |
| Zlib L6 Encode (4.00 MiB RGBA) | 19.5 MiB/s | 17.9 MiB/s | 2,210,332 B (52.70%) | SHA-256 identical |
| Zlib L6 Decode (4.00 MiB RGBA) | 173.2 MiB/s | 134.3 MiB/s | — | Byte-exact |
| PNG 1024×1024 Photo-like RGBA8 L1+Sub Encode (Path A) | 79.7 MiB/s | 59.9 MiB/s | 1,166,692 B (27.82%) | SHA-256 identical |
| PNG 1024×1024 Photo-like RGBA8 L6+Adaptive Encode (Path A) | 9.9 MiB/s | 9.0 MiB/s | 945,653 B (22.55%) | SHA-256 identical |
| PNG 1024×1024 Photo-like RGBA8 L6+Adaptive Encode (Path B) | 20.3 MiB/s | — | 985,054 B (23.49%, +39,401 B) | Decodes identically |
| PNG 1024×1024 Photo-like RGBA8 L6+Adaptive Decode | 294.4 MiB/s | 146.7 MiB/s | — | Byte-exact |
| PNG 1024×1024 UI-like Alpha RGBA8 L6+Adaptive Encode (Path A) | 60.5 MiB/s | 33.9 MiB/s | 916,294 B (21.85%) | SHA-256 identical |
| PNG 1024×1024 UI-like Alpha RGBA8 L6+Adaptive Decode | 456.7 MiB/s | 200.0 MiB/s | — | Byte-exact |

> **Looking for scalar-vs-scalar benchmarks?** Because `zlib/` and `png/` intentionally use hardware CLMUL and AVX2 dispatch against stock system `zlib`/`libpng` packages, these numbers measure the production SIMD library rather than scalar compiler parity. See [`rhenium-lang/benchmarks`](https://github.com/rhenium-lang/benchmarks) for a bitstream-compatible pure-scalar `zlib 1.2.11` port benchmarked against C `zlib 1.2.11` with zero explicit SIMD or CPU dispatch.

See [`zlib/README.md`](zlib/README.md) and [`png/README.md`](png/README.md) for module APIs, verification counts, and full benchmark tables.

---

## License & Attribution

Original Rhenium code in this repository is dual-licensed under:

- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))
- **MIT License** ([LICENSE-MIT](LICENSE-MIT))

at your option. `zlib/zlib_deflate.rhn` is an altered Rhenium port derived from upstream `zlib 1.2.11` (`deflate.c` and `trees.c`) and additionally retains the upstream zlib copyright and altered-source notice. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for full notices.
