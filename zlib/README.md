# `zlib` — Verified Pure-Rhenium Zlib & Deflate Library (v1 & v2)

A 5-module, zero-`unsafe`, `--no-abort-alloc` RFC 1950 (Zlib) and RFC 1951 (Deflate) implementation in statically verified Rhenium with runtime CPU dispatch (`pclmul`, `pmull`, `avx2`) inside a single `--mcpu=generic` binary.

## Modules

| File | Module | `--minimal-tcb` Obligations | Summary |
| --- | --- | ---: | --- |
| `zlib_checksum.rhn` | `zlib.checksum` | 442 | 4-way 128-bit CLMUL IEEE CRC-32 (`pclmul`/`pmull`, slice-by-8 fallback) and AVX2 `u8x32` Adler-32 (16-lane portable fallback); 512 MiB slice cap |
| `zlib_inflate.rhn` | `zlib.inflate` | 1,146 | v1 RFC 1950/1951 Inflate with 11-bit primary Huffman LUT, 64-bit refill, deferred Adler-32 for PNG fusion; 512 MiB slice cap |
| `zlib_deflate.rhn` | `zlib.deflate` | 1,592 | v1 altered Rhenium port of `zlib 1.2.11` producing byte-exact output across levels 0–9 (`Z_DEFAULT_STRATEGY` & `Z_FILTERED`); 256 MiB input / 512 MiB output cap |
| `zlib_inflate_v2.rhn` | `zlib.inflate_v2` | 1,338 | Verified pure-Rhenium v2 Inflate: predecoded 32-bit fused LUTs (11-bit litlen + 9-bit dist + subtables), branchless 64-bit refill, 16B/32B SIMD copy, fixed-table caching across consecutive `BTYPE=1` blocks, `zlib`/`libdeflate`-compatible degenerate 1-bit Huffman handling, reusable 24 KiB workspace (`u32[6144]`), 512 MiB slice cap |
| `zlib_deflate_v2.rhn` | `zlib.deflate_v2` | 2,311 | Verified pure-Rhenium v2 Deflate: L0 stored, L1–3 fast 1-probe hash, L4–7 lazy hash-chain matcher (default L6), L8–9 bounded 4 KiB heuristic DP; length-limited canonical Huffman encoder with post-repair Kraft completeness check (stored fallback if violated), exact stored/static/dynamic bit-cost selection, reusable 768 KiB workspace (`u32[196_608]`), 256 MiB raw input cap |

Total: **6,829/6,829** elementary proof obligations certified in `.rhcert` v5 files and verified offline by `rhenium-verify-cert --minimal-tcb` (`domain_step=0`, `const=0`).

## Build and Test

```bash
# Build librhenium_zlib.a, .rhi interfaces, C headers, and verify all 5 --minimal-tcb .rhcert proofs
make lib

# Run full cross-verification suites:
#   - test_zlib: v1 L0..9 byte-exact zlib 1.2.11 parity + adversarial torture
#   - test_zlib_v2: v2 L0/L1/L6/L9 round-trip against system zlib, degenerate 1-bit trees,
#     20,000 consecutive empty fixed blocks, 256 MiB L0 round-trip, exact stored-block selection,
#     and 2,000+ fuzzed/corrupt inputs
make test
```

## C ABI Entry Points

Generated headers (`build/zlib_*.h`) export C functions validating buffer sizes and metadata at runtime (callers must pass valid non-overlapping pointers matching supplied lengths):

### Checksums & v1 (`zlib 1.2.11`-compatible)
- `rhn_crc32(data, len)` / `rhn_adler32(data, len)` — arbitrarily large buffers processed in 512 MiB chunks
- `rhn_zlib_compress_bound(src_len)` — conservative compressed buffer bound (`0` if `src_len > 256 MiB`)
- `rhn_zlib_compress(src, src_len, dst, dst_len, level)` — v1 Zlib encode (`src_len <= 256 MiB`, `dst_len <= 512 MiB`)
- `rhn_zlib_compress_strategy` / `rhn_zlib_compress_fast` — strategy & fast-preset v1 wrappers
- `rhn_zlib_decompress(src, src_len, dst, dst_len)` — strict RFC 1950 v1 decode (`src_len, dst_len <= 512 MiB`)

### v2 (Reusable Caller-Owned Workspaces)
- `rhn_zlib_v2_inflate_workspace_u32_len(0)` — returns `6144` (`24 KiB`)
- `rhn_zlib_v2_deflate_workspace_u32_len(0)` — returns `196608` (`768 KiB`)
- `rhn_zlib_v2_compress_bound(src_len)` — conservative bound (`0` if `src_len > 256 MiB`)
- `rhn_zlib_v2_compress_ws(src, src_len, dst, dst_len, level, ws, ws_len)` / `rhn_deflate_v2_compress_ws(...)`
- `rhn_zlib_v2_decompress_ws(src, src_len, dst, dst_len, ws, ws_len)` / `rhn_deflate_v2_decompress_ws(...)` / `rhn_zlib_v2_decompress(...)` (`src_len, dst_len <= 512 MiB`; preset dictionaries return `-2` (`ERR_UNSUPPORTED_DICT`), trailing bytes after the Adler-32 trailer return `-1` (`ERR_INVALID_HEADER`))

## Attribution & Licensing

Original Rhenium code is dual-licensed under `Apache-2.0 OR MIT` (`Copyright (c) 2026 Stanislav Pidhorskyi <stpidhorskyi@gmail.com>`).

- `zlib_deflate.rhn` (v1) is an altered source port derived from upstream `zlib 1.2.11` (`deflate.c` and `trees.c`) by Jean-loup Gailly and Mark Adler (`(Apache-2.0 OR MIT) AND Zlib`) and retains the verbatim zlib copyright and license notice inline and in [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).
- `zlib_inflate.rhn`, `zlib_inflate_v2.rhn`, and `zlib_deflate_v2.rhn` implement RFC 1950/1951 using predecoded Huffman LUT and fast deflate techniques inspired by Eric Biggers' `libdeflate` (MIT) and `zlib` conventions (`(Apache-2.0 OR MIT) AND MIT AND Zlib`), with both upstream notices preserved defensively in [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).
- `zlib_checksum.rhn` implements IEEE 802.3 CRC-32 and RFC 1950 Adler-32 (`Apache-2.0 OR MIT`).
