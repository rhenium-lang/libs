# `zlib` — Verified Pure-Rhenium Zlib & Deflate Library (v1 & v2)

A 5-module, zero-`unsafe`, `--no-abort-alloc` RFC 1950 (Zlib) and RFC 1951 (Deflate) library written in statically verified Rhenium. `zlib_checksum` uses runtime CPU dispatch (`pclmul`, `pmull`, `avx2`); `zlib_inflate_v2` and `zlib_deflate_v2` use compile-time `target_has("avx2")` dispatch with zero-global baseline SSE2/portable fallbacks (100% thread-safe with disjoint caller workspaces).

## Modules

| File | Module | Verified Obligations | Summary |
| --- | --- | ---: | --- |
| `zlib_checksum.rhn` | `zlib.checksum` | 442 | 4-way 128-bit CLMUL IEEE CRC-32 (`pclmul`/`pmull`, slice-by-8 fallback) and AVX2 `u8x32` Adler-32 (16-lane portable fallback); 512 MiB slice cap |
| `zlib_inflate.rhn` | `zlib.inflate` | 1,146 | v1 RFC 1950/1951 Inflate with 11-bit primary Huffman LUT, 64-bit refill, deferred Adler-32 for PNG fusion; 512 MiB slice cap |
| `zlib_deflate.rhn` | `zlib.deflate` | 1,592 | v1 altered Rhenium port of `zlib 1.2.11` producing byte-exact output across levels 0–9 (`Z_DEFAULT_STRATEGY` & `Z_FILTERED`); 256 MiB input / 512 MiB output cap |
| `zlib_inflate_v2.rhn` | `zlib.inflate_v2` | 4,392 | Verified v2 Inflate: canonical doubling 32-bit predecoded Huffman LUTs (with RFC 1950 `CINFO` window enforcement baked in) and O(1) per-block 2-engine dispatch: `ENG_COMPOUND12` (adaptive 3-tier `0`/`11`/`12`-bit compound root cap with 2-literal `store_le16` and fused 1-literal+length entries, 8-bit distance root, checked `<32 KiB` / unchecked `>=32 KiB` fastloop split, 48B SIMD match copy + `vpshufb`/SSE2 short-distance copy) and `ENG_BRL_LD` (single-lookup 11-bit fused length+distance + 9-bit distance root); 64 KiB incremental AVX2 Adler-32 (`target_has("avx2")` with 32B/iter baseline SSE2/portable fallback), fixed-table caching across consecutive `BTYPE=1` blocks, degenerate 1-bit Huffman handling, reusable 24 KiB workspace (`u32[6144]`), 512 MiB slice cap |
| `zlib_deflate_v2.rhn` | `zlib.deflate_v2` | 4,318 | Verified v2 Deflate: L0 stored, L1–3 fast 1-probe 64K 4-byte hash, L4–7 4-hop 64-bit hash-chain matchfinder (`32K` 3-byte hash + `64K` 4-byte hash heads + `32K x 4-hop` `u64` links, AVX2 saturating-sub 32 KiB rebase, adaptive minimum match length, 1-step lazy evaluation, specialized L6 core, entropy-drift block splitting over 16K buffered sequences), L8–9 bounded 4 KiB heuristic DP; 8-bit radix-sort and linear-time length-limited canonical Huffman encoder with post-repair Kraft completeness check (stored fallback if violated), exact stored/static/dynamic bit-cost selection, 64-bit `store_le64` sequence emitter (`fast4` 4-literal-per-word fast path when `max_lit_b <= 12`), 64B/iter AVX2 Adler-32 (32B/iter baseline SSE2/portable fallback), reusable 768 KiB workspace (`u32[196_608]`), 256 MiB raw input cap |

Total across all 5 library modules (`zlib_checksum`, v1 `zlib_inflate`, v1 `zlib_deflate`, `zlib_inflate_v2`, `zlib_deflate_v2`): **11,890/11,890** elementary proof obligations certified in kernel-only `.rhcert` files and verified offline by `rhenium-verify-cert` (`domain_step=0`, `const=0`, 0 prover-trusted steps) across `x86-64-v3`, baseline `x86-64`, and `aarch64`.

> **Toolchain requirement:** `zlib_inflate_v2.rhn` and `zlib_deflate_v2.rhn` use Rhenium's portable SIMD intrinsics (`vload`, `vload_bytes`, `vstore`, `vcast`, `vbitcast`, `vwiden_lo`, `vwiden_hi`, `vsub_sat`, `vdot_i16`, `vhsum_wide`, `simd_mismatch_u8x32`) and AVX2 `vpshufb` under compile-time `target_has("avx2")` dispatch. `zlib_inflate_v2.rhn` additionally uses the `bzhi32(val, n)` built-in intrinsic (clearing bits `>= k` where `k = n & 0xFF`, returning `val & ((1u32 << k) - 1)` for `k < 32` and `val` unchanged for `k >= 32`; lowered to BMI2 `bzhi` on `x86-64-v3` and portable shift-masking on baseline `x86-64` and `aarch64`). Compiling `zlib_inflate_v2.rhn` requires a `rheniumc` toolchain with `bzhi32` support (`rhenium-lang/rhenium` `main`, e.g. `5037ee9` or newer; earlier snapshots such as `54c1652` reject `bzhi32` with `unknown function 'bzhi32'`).

## Build and Test

```bash
# Build librhenium_zlib.a, .rhi interfaces, C headers, and verify all 5 kernel-only .rhcert proofs
make lib

# Run full cross-verification suites:
#   - test_zlib: v1 L0..9 byte-exact zlib 1.2.11 parity + adversarial torture
#   - test_zlib_v2: v2 L0..9 round-trip against system zlib, degenerate 1-bit trees,
#     20,000 consecutive empty fixed blocks, 256 MiB L0 round-trip, exact stored-block selection,
#     RFC 1951 HDIST=30..32 + RFC 1950 CINFO window enforcement, 2,990-stream match-copy matrix,
#     deterministic 2-engine inflate fixtures (ENG_COMPOUND12 adaptive 0/11/12-bit tiers +
#     ENG_BRL_LD with workspace LUT observation, RLE syms 16/17/18 + malformed header rejection,
#     15-bit subtable & rep16_tail d=1..15, 12-bit preload bitcnt=31/32 & dist-subtable <40
#     refill boundary, CINFO=0 256/257, dist=32768, exact+padded tail copies), Adler-32 NMAX=5504
#     & 64 KiB incremental chunking tests, Huffman 3-pass radix-sort / Kraft depth-limit repair +
#     L6 fast4 / litrun>=16384 && pos-block_start>=262144 block-boundary / tight-dst guard tests,
#     220 KiB L0..9 multi-rebase tests, and 2,000+ fuzz inputs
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
- `rhn_zlib_v2_compress_ws(src, src_len, dst, dst_len, level, ws, ws_len)` / `rhn_deflate_v2_compress_ws(...)` (`src_len <= 256 MiB`, `dst_len <= 512 MiB`; when `dst_len` exceeds the returned compressed length, 64-bit `store_le64` bit-buffer flushes may overwrite up to 8 bytes past the returned length while remaining strictly proved inside `[dst, dst + dst_len)`)
- `rhn_zlib_v2_decompress_ws(src, src_len, dst, dst_len, ws, ws_len)` / `rhn_deflate_v2_decompress_ws(...)` / `rhn_zlib_v2_decompress(...)` (`src_len, dst_len <= 512 MiB`; preset dictionaries return `-2` (`ERR_UNSUPPORTED_DICT`), trailing bytes after the Adler-32 trailer return `-1` (`ERR_INVALID_HEADER`); when `dst_len` exceeds the decoded output length, wide 48-byte SIMD match copies and speculative literal stores may overwrite up to 48 bytes past the returned length while remaining strictly proved inside `[dst, dst + dst_len)`; concurrent calls with disjoint buffers and disjoint workspaces are 100% data-race-free with zero mutable global state)

## Attribution & Licensing

Original Rhenium code is dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option (`Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors`).

- `zlib_deflate.rhn` (v1) is an altered source port derived from upstream `zlib 1.2.11` (`deflate.c` and `trees.c`) by Jean-loup Gailly and Mark Adler (`(Apache-2.0 OR MIT) AND Zlib`) and retains the verbatim zlib copyright and license notice inline and in [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).
- `zlib_inflate.rhn`, `zlib_inflate_v2.rhn`, and `zlib_deflate_v2.rhn` (`(Apache-2.0 OR MIT) AND MIT AND Zlib`) draw on established DEFLATE/Zlib algorithmic designs from `libdeflate` (Eric Biggers / Google LLC, MIT License) and `zlib` (Jean-loup Gailly and Mark Adler, zlib License), and retain both verbatim upstream copyright and permission notices inline and in [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) (reproduced below).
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
