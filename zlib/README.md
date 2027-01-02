# `zlib` — Verified Pure-Rhenium Zlib & Deflate Library (v1 & v2)

A 5-module, zero-`unsafe`, `--no-abort-alloc` RFC 1950 (Zlib) and RFC 1951 (Deflate) implementation in statically verified Rhenium. `zlib_checksum` uses runtime CPU dispatch (`pclmul`, `pmull`, `avx2`); `zlib_inflate_v2` and `zlib_deflate_v2` use compile-time `target_has("avx2")` dispatch with zero-global baseline SSE2/portable fallbacks (100% thread-safe with disjoint caller workspaces).

## Modules

| File | Module | Verified Obligations | Summary |
| --- | --- | ---: | --- |
| `zlib_checksum.rhn` | `zlib.checksum` | 442 | 4-way 128-bit CLMUL IEEE CRC-32 (`pclmul`/`pmull`, slice-by-8 fallback) and AVX2 `u8x32` Adler-32 (16-lane portable fallback); 512 MiB slice cap |
| `zlib_inflate.rhn` | `zlib.inflate` | 1,146 | v1 RFC 1950/1951 Inflate with 11-bit primary Huffman LUT, 64-bit refill, deferred Adler-32 for PNG fusion; 512 MiB slice cap |
| `zlib_deflate.rhn` | `zlib.deflate` | 1,592 | v1 altered Rhenium port of `zlib 1.2.11` producing byte-exact output across levels 0–9 (`Z_DEFAULT_STRATEGY` & `Z_FILTERED`); 256 MiB input / 512 MiB output cap |
| `zlib_inflate_v2.rhn` | `zlib.inflate_v2` | 3,008 | Verified v2 Inflate: canonical doubling 11-bit litlen + 9-bit dist LUTs (with RFC 1950 `CINFO` window enforcement baked in), principled O(1) per-block code-length-mass 3-engine dispatcher (`ENG_CLEAN` fall-through 4-lit peel + branchless 32B `vpshufb` pattern-widening match copy; `ENG_BRL_LD` single-lookup 11-bit fused len+dist; `ENG_SUP3` 1..3-literal multi-symbol fusion), 64B/iter AVX2 Adler-32 (`target_has("avx2")` with zero-global 32B/iter baseline SSE2/portable fallback), fixed-table caching across consecutive `BTYPE=1` blocks, `zlib`/`libdeflate`-compatible degenerate 1-bit Huffman handling, reusable 24 KiB workspace (`u32[6144]`), 512 MiB slice cap |
| `zlib_deflate_v2.rhn` | `zlib.deflate_v2` | 4,031 | Verified v2 Deflate: L0 stored, L1–3 fast 1-probe hash, L4–7 `4K x 16` ZERO-STF shift-insert SIMD-tagged buckets (64 B/bucket, single cache line when 64B-aligned) + 16-bit exact-tagged `16K` 3-byte hash + 1-instruction saturating-sub 32 KiB rebase + cost-aware lazy-1 + entropy-drift block splitting (default L6), L8–9 bounded 4 KiB heuristic DP; 64-bit branchless `store_le64` sequence emitter, 64B/iter AVX2 Adler-32 (`target_has("avx2")` with zero-global 32B/iter baseline SSE2/portable fallback), length-limited canonical Huffman encoder with post-repair Kraft completeness check (stored fallback if violated), exact stored/static/dynamic bit-cost selection, reusable 768 KiB workspace (`u32[196_608]`), 256 MiB raw input cap |

Total across all 5 library modules (`zlib_checksum`, v1 `zlib_inflate`, v1 `zlib_deflate`, `zlib_inflate_v2`, `zlib_deflate_v2`): **10,219/10,219** elementary proof obligations certified in kernel-only `.rhcert` files and verified offline by `rhenium-verify-cert` (`domain_step=0`, `const=0`). *(Verified offline on `x86-64-v3`, baseline `x86-64`, and `aarch64`.)*

> **Compiler note:** `zlib_inflate_v2.rhn` and `zlib_deflate_v2.rhn` use Rhenium's portable SIMD intrinsics (`vshuffle`, `vselect`, `vsub_sat`, `vmovemask`, `vmask_from_bits`, `vdot_u8_i8`, `vdot_i16`, `vhsum_wide`, `vpshufb`, `simd_mismatch_u8x32`) and compile-time `target_has("avx2")` dispatch from `rhenium-lang/rhenium` `main`.

## Build and Test

```bash
# Build librhenium_zlib.a, .rhi interfaces, C headers, and verify all 5 kernel-only .rhcert proofs
make lib

# Run full cross-verification suites:
#   - test_zlib: v1 L0..9 byte-exact zlib 1.2.11 parity + adversarial torture
#   - test_zlib_v2: v2 L0..9 round-trip against system zlib, degenerate 1-bit trees,
#     20,000 consecutive empty fixed blocks, 256 MiB L0 round-trip, exact stored-block selection,
#     RFC 1951 HDIST=30..32 + RFC 1950 CINFO window enforcement, 2,990-stream match-copy matrix,
#     deterministic 3-engine inflate fixtures (ENG_CLEAN/ENG_BRL_LD/ENG_SUP3 with workspace LUT
#     observation, lit2>=128 guard, CINFO=0 256/257, dist=32768, and exact+padded tail copies),
#     Adler-32 NMAX=5504 boundary stress tests, 220 KiB L0..9 multi-rebase tests, and 2,000+ fuzz inputs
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
- `rhn_zlib_v2_decompress_ws(src, src_len, dst, dst_len, ws, ws_len)` / `rhn_deflate_v2_decompress_ws(...)` / `rhn_zlib_v2_decompress(...)` (`src_len, dst_len <= 512 MiB`; preset dictionaries return `-2` (`ERR_UNSUPPORTED_DICT`), trailing bytes after the Adler-32 trailer return `-1` (`ERR_INVALID_HEADER`); when `dst_len` exceeds the decoded output length, wide match copies and speculative literal stores may overwrite up to 40 bytes past the returned length while remaining strictly proved inside `[dst, dst + dst_len)`; concurrent calls with disjoint buffers and disjoint workspaces are 100% data-race-free with zero mutable global state)

## Attribution & Licensing

Original Rhenium code is dual-licensed under `Apache-2.0 OR MIT` (`Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors`).

- `zlib_deflate.rhn` (v1) is an altered source port derived from upstream `zlib 1.2.11` (`deflate.c` and `trees.c`) by Jean-loup Gailly and Mark Adler (`(Apache-2.0 OR MIT) AND Zlib`) and retains the verbatim zlib copyright and license notice inline and in [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).
- `zlib_inflate_v2.rhn` and `zlib_deflate_v2.rhn` (`(Apache-2.0 OR MIT) AND MIT AND Zlib`) draw on established DEFLATE/Zlib algorithmic designs from `libdeflate` (Eric Biggers / Google LLC, MIT License) and `zlib` (Jean-loup Gailly and Mark Adler, zlib License), preserving both verbatim upstream copyright and license notices inline (reproduced below) and in [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md). `zlib_inflate.rhn` (`(Apache-2.0 OR MIT) AND MIT AND Zlib`) carries an attribution header referencing [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).
- `zlib_checksum.rhn` implements IEEE 802.3 CRC-32 and RFC 1950 Adler-32 (`Apache-2.0 OR MIT`).

### `libdeflate` (MIT License)

```text
Copyright 2016 Eric Biggers
Copyright 2024 Google LLC

Permission is hereby granted, free of charge, to any person
obtaining a copy of this software and associated documentation files
(the "Software"), to deal in the Software without restriction,
including without limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of the Software,
and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### `zlib` (zlib License)

```text
Copyright (C) 1995-2017 Jean-loup Gailly and Mark Adler

This software is provided 'as-is', without any express or implied
warranty.  In no event will the authors be held liable for any damages
arising from the use of this software.

Permission is granted to anyone to use this software for any purpose,
including commercial applications, and to alter it and redistribute it
freely, subject to the following restrictions:

1. The origin of this software must not be misrepresented; you must not
   claim that you wrote the original software. If you use this software
   in a product, an acknowledgment in the product documentation would be
   appreciated but is not required.
2. Altered source versions must be plainly marked as such, and must not be
   misrepresented as being the original software.
3. This notice may not be removed or altered from any source distribution.

Jean-loup Gailly        Mark Adler
jloup@gzip.org          madler@alumni.caltech.edu
```
