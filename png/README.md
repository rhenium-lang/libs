# `png` — Verified Pure-Rhenium ISO 15948 PNG Library

A 2-module, zero-`unsafe`, `--no-abort-alloc` ISO 15948 / RFC 2083 PNG encoder and decoder written in statically verified Rhenium on top of [`../zlib`](../zlib/README.md) via `-I ../zlib/ifaces`.

## Modules

| File | Module | Verified Obligations | Summary |
| --- | --- | --- | --- |
| `png_filters.rhn` | `png.filters` | 1,255 verified | All 5 PNG scanline filters (`None`, `Sub`, `Up`, `Average`, `Paeth`) for `bpp` in `1..=8`, with AVX2 `u8x32` (`vmin`/`vavg`/`vsad`) adaptive minimum-SAD scoring and Up unfiltering dispatched via `cpu_has("avx2")` (100% bit-exact to `libpng`) |
| `png_codec.rhn` | `png.codec` | 1,221 verified | Full ISO 15948 PNG encoder/decoder: all 15 `(color_type, bit_depth)` pairs, 12-bit `sBIT=12` helpers, `PLTE`/`tRNS`, 7-pass Adam7 interlacing, row-fused L1-hot Adler-32, exact 8 KiB IDAT framing in Path A, optional single-IDAT fast mode (`--cfg fast_encode` / `rhn_png_encode_fast`), and per-chunk CRC-32 + ordering validation (`IHDR`, `sBIT`, `gAMA`, `PLTE`, `tRNS`, consecutive `IDAT`, `IEND`, unknown critical chunk rejection) |

Total across `png.*`: **2,476/2,476** proof obligations (**5,656/5,656** combined with the v1 `zlib.*` modules it imports; **14,366/14,366** including `zlib` v2), all certified in kernel-only `.rhcert` files verified offline by `rhenium-verify-cert`.

## Build, Verify, Test, and Benchmark

```bash
# Build ../zlib and librhenium_png.a, emit .rhi/.h/.rhcert, verify zlib and png .rhcert certificates
make lib

# Run libpng cross-verification suite (113 bidirectional + multi-IDAT + probe + 21 adversarial classes)
# + 188 self-contained cross-arch parity cases
make test

# Run SIMD-accelerated Rhenium vs. system C libpng/zlib benchmark (reports throughput + size)
make bench
```

Pass `--target aarch64-unknown-linux-gnu` to cross-compile all 5 modules to ARM64 NEON + PMULL objects from the same source (verified locally to emit valid ELF64 AArch64 relocatables). `test/test_png_cross_arch.c` has zero third-party codec dependencies (standard C runtime only) and prints a deterministic digest (`PNG_CROSS_ARCH_CASES=188 DIGEST=9030bf4b72a7ad18`; set `EXPECTED_DIGEST=9030bf4b72a7ad18` to assert it).

## Verified Test Coverage

- **`test/test_png_vs_libpng.c` (113 bidirectional cases + 1 multi-IDAT shared-decoder case + `rhn_png_probe` + 21 adversarial classes):**
  - All 15 ISO 15948 `(color_type, bit_depth)` combinations × (non-interlaced + Adam7) + `PLTE` + `tRNS` (palette/tRNS/sBIT verified in both directions)
  - All 4 12-bit `sBIT=12` modes (`Gray`, `GA`, `RGB`, `RGBA`) × (non-interlaced + Adam7)
  - All 5 scanline filters (`None`, `Sub`, `Up`, `Average`, `Paeth`) bidirectionally verified
  - 60-case Adam7 pass-boundary torture matrix (`1×1` through `13×11` across sub-byte and multi-byte formats)
  - Multi-IDAT (17-byte micro-chunks) + `gAMA`/`tEXt` ancillary chunks + multi-IDAT `rhn_png_probe` raw-byte verification (256×256 RGBA8 returns `262,144` B, not the 8 KiB first-IDAT chunk size)
  - 21 adversarial/malformed PNG classes (bad signature, bad CRC, zero/overflow `IHDR` bombs on decode & probe, invalid color/depth, unknown critical chunks, non-consecutive `IDAT`, missing/oversized `PLTE`, out-of-range palette indices, forbidden `tRNS`, duplicate `IEND`/trailing bytes, invalid chunk tags, duplicate `gAMA` / `gAMA`-after-`PLTE` per RFC 2083 §4.2.3 / `gAMA`-after-`IDAT`, strict 12-bit validation, and every single-byte truncation prefix)
- **`test/test_png_cross_arch.c` (188 cases):** Zero-third-party-codec checksum, Zlib, PNG probe, and PNG encode/decode matrix producing deterministic digest `9030bf4b72a7ad18`.

## Verified Benchmark Results (Throughput & Compressed Size)

**Host:** Linux x86-64, Intel Xeon Silver 4110 @ 2.10 GHz (single-threaded execution).
**Rhenium:** `rheniumc 0.1.0` (LLVM 21.1 backend), `-O2 -g --mcpu=generic --no-abort-alloc --verify-translation` (runtime AVX2 + CLMUL dispatch).
**System C baseline:** `libpng-2:1.6.37-17.el9.x86_64` (ELF Build ID `64e83598761be06c417b0652b0219dafdab330cc`, scalar read-filter dispatch) and `zlib-1.2.11-41.el9.x86_64` (ELF Build ID `bbfe130d201e36d9bd08bcfac1e05e7ae2bec96c`, scalar checksum and match-search kernels); harness compiled with `clang 21.1.3 -O2`.
**Methodology:** Deterministic synthetic workloads, end-to-end one-shot API calls (including per-call state setup/teardown for both libraries). Before timing each workload, every encoded stream (including Path B fast modes and 12-bit RGB) is decoded and verified against the input by both Rhenium and `libpng`, followed by 3 warmup + 15 alternating timed iterations per operation reporting median and lower order-statistic p95 (`sorted[floor((n - 1) * 0.95)]`, 14th of 15 sorted samples).

> **Baseline note:** This benchmark compares **SIMD-accelerated Rhenium** against **stock host `libpng`/`zlib` packages**. For a bitstream-compatible pure-scalar `zlib 1.2.11` comparison with zero explicit SIMD or CPU dispatch, see [`rhenium-lang/benchmarks`](https://github.com/rhenium-lang/benchmarks).

### Checksums (4.00 MiB Synthetic Photo-Like RGBA Buffer)

| Kernel | Rhenium SIMD (`--mcpu=generic` dispatch) | System C `zlib 1.2.11` | Parity |
| --- | --- | --- | --- |
| CRC-32 | 13,608.3 MiB/s (p95 0.31 ms) | 987.5 MiB/s (p95 4.60 ms) | Exact `u32` match |
| Adler-32 | 10,818.2 MiB/s (p95 0.38 ms) | 2,298.0 MiB/s (p95 1.89 ms) | Exact `u32` match |

### Standalone Zlib (4.00 MiB Synthetic Photo-Like RGBA Payload)

| Operation | Rhenium SIMD | System C `zlib 1.2.11` | Compressed Size (% of Raw) | Parity |
| --- | --- | --- | --- | --- |
| L1 Encode | 39.8 MiB/s (100.6 ms, p95 101.9 ms) | 34.0 MiB/s (117.7 ms, p95 121.1 ms) | 2,319,054 B (55.29%) | SHA-256 identical |
| L1 Decode | 177.8 MiB/s (22.5 ms, p95 22.5 ms) | 135.0 MiB/s (29.6 ms, p95 29.7 ms) | — | Byte-exact |
| L6 Encode | 19.5 MiB/s (205.4 ms, p95 205.9 ms) | 17.9 MiB/s (223.4 ms, p95 223.6 ms) | 2,210,332 B (52.70%) | SHA-256 identical |
| L6 Decode | 173.2 MiB/s (23.1 ms, p95 23.4 ms) | 134.3 MiB/s (29.8 ms, p95 30.7 ms) | — | Byte-exact |

### Full PNG Workloads (1024×1024 Synthetic Images, End-to-End API)

| Synthetic Workload | Rhenium SIMD | System C `libpng 1.6.37` | Compressed Size (% of Raw) | Parity |
| --- | --- | --- | --- | --- |
| Photo-like RGBA8 (4 MiB) Encode L1+Sub (Path A) | 79.7 MiB/s (50.2 ms) | 59.9 MiB/s (66.8 ms) | 1,166,692 B (27.82%) | SHA-256 identical |
| Photo-like RGBA8 (4 MiB) Encode L1+Sub (Path B fast) | 82.2 MiB/s (48.6 ms) | — | 1,164,917 B (27.77%, −1,775 B) | Decodes identically |
| Photo-like RGBA8 (4 MiB) Decode L1+Sub | 267.3 MiB/s (15.0 ms) | 160.4 MiB/s (24.9 ms) | — | Byte-exact |
| Photo-like RGBA8 (4 MiB) Encode L6+Adaptive (Path A) | 9.9 MiB/s (404.0 ms) | 9.0 MiB/s (443.9 ms) | 945,653 B (22.55%) | SHA-256 identical |
| Photo-like RGBA8 (4 MiB) Encode L6+Adaptive (Path B fast) | 20.3 MiB/s (196.9 ms) | — | 985,054 B (23.49%, +39,401 B) | Decodes identically |
| Photo-like RGBA8 (4 MiB) Decode L6+Adaptive | 294.4 MiB/s (13.6 ms) | 146.7 MiB/s (27.3 ms) | — | Byte-exact |
| UI-like Alpha RGBA8 (4 MiB) Encode L6+Adaptive (Path A) | 60.5 MiB/s (66.2 ms) | 33.9 MiB/s (117.9 ms) | 916,294 B (21.85%) | SHA-256 identical |
| UI-like Alpha RGBA8 (4 MiB) Decode L6+Adaptive | 456.7 MiB/s (8.8 ms) | 200.0 MiB/s (20.0 ms) | — | Byte-exact |
| 12-bit RGB `sBIT=12` (6 MiB wire) Encode L1+Sub | 42.8 MiB/s (140.2 ms) | — | 2,557,516 B (40.65%) | Lossless 12-bit (`rhn` + `libpng` verified) |
| 12-bit RGB `sBIT=12` (6 MiB wire) Decode | 149.7 MiB/s (40.1 ms) | — | — | Lossless 12-bit |
| Gray8 (1 MiB) Encode L1+Sub (Path A) | 57.6 MiB/s (17.4 ms) | 45.3 MiB/s (22.1 ms) | 421,817 B (40.23%) | SHA-256 identical |
| Gray8 (1 MiB) Encode L1+Sub (Path B fast) | 56.0 MiB/s (17.8 ms) | — | 421,060 B (40.16%, −757 B) | Decodes identically |
| Gray8 (1 MiB) Decode L1+Sub | 151.0 MiB/s (6.6 ms) | 89.1 MiB/s (11.2 ms) | — | Byte-exact |

Path A (default) emits 8 KiB IDAT chunks with the `zlib 1.2.11` deflate bitstream and is verified SHA-256 byte-identical to `libpng 1.6.37` / `zlib 1.2.11` on all four 1024×1024 L1/L6 benchmark fixtures above (images where `libpng` selects a smaller zlib window header or edge settings such as level 0 stored-block framing can differ in framing bytes while decoding identically). Path B (`--cfg fast_encode` or `rhn_png_encode_fast`) trades strict byte-identity for single-IDAT framing and shorter hash-chain search at L6 (e.g., 2.05× faster on Photo-like L6+Adaptive with a +4.17% / +39,401 B file-size increase, while remaining RFC 2083 compliant).

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option. See [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) for upstream copyright and license notices.
