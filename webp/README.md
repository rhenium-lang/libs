# `webp` — Verified Pure-Rhenium RFC 9649 & RFC 6386 WebP Library

A 3-module, standalone pure-Rhenium, zero-`unsafe`, zero-heap-allocation (`--no-abort-alloc`) WebP library covering **both** lossless (`VP8L`, RFC 9649) and lossy (`VP8 `, RFC 6386) still images, plus extended `VP8X` containers and `ALPH` alpha planes.

## Modules

| File | Module | `--minimal-tcb` Obligations (`.rhcert` v5) | Summary |
| --- | --- | --- | --- |
| `webp_vp8l.rhn` | `webp.vp8l` | 3,151 verified (`domain_step=0`) | Complete RFC 9649 lossless `VP8L` decoder & encoder: all 4 spatial transforms (Predictor modes `0..13`, Cross-Color, Subtract-Green, Color-Indexing with 1/2/4/8-bit pixel unpacking), meta-prefix Huffman images (with table-pool reclamation for unreferenced groups), 1..11-bit color cache, LZ77 + 120-entry 2D distance map, headerless `ALPH` sub-image decoding, and a deterministic Subtract-Green + LZ77 + length-limited canonical Huffman encoder |
| `webp_vp8.rhn` | `webp.vp8` | 2,733 verified (`domain_step=0`) | Complete RFC 6386 lossy `VP8 ` keyframe/intra decoder: boolean arithmetic coder, multi-partition DCT streams (`1`/`2`/`4`/`8` partitions), segmentation, 16×16/8×8/4×4 intra prediction (all 10 4×4 modes with Section 12.3 border rules), inverse 4×4 WHT & 4×4 IDCT, Simple and Normal Section 15 in-loop deblocking filters, and BT.601 YUV420→RGBA with 9:3:3:1 bilinear chroma upsampling |
| `webp_codec.rhn` | `webp.codec` | 578 verified (`domain_step=0`) | Unified `RIFF/WEBP` container parser, probe, decoder, and lossless encoder: handles simple `VP8L` / `VP8 ` and extended `VP8X` (`ICCP`/`EXIF`/`XMP `/unknown chunk skipping, `ANIM`/`ANMF` rejection with `ERR_UNSUPPORTED_ANIM`, and raw or `VP8L`-compressed `ALPH` alpha decoding with all 4 Section 2.7.2 inverse filters) |

Total across `webp.*`: **6,462 / 6,462** elementary proof obligations (**`domain_step=0`**, kernel-only verification with 0 prover-trusted steps), compiled with `-O2 --mcpu=generic --no-abort-alloc --minimal-tcb --verify-translation --checked-exports` and **zero `ud2`/`int3` runtime traps**.

## Why CVE-2023-4863 Cannot Happen Here

> **CVE-2023-4863** (CVSS 8.8, actively exploited in the wild in 2023) was a heap buffer overflow in `libwebp`'s VP8L two-level canonical Huffman table builder (`BuildHuffmanTable`): an attacker-crafted **deep incomplete** code-length tree with lengths `9..15` passed per-length over-subscription checks and wrote second-level subtables past the fixed 5-tree group buffer (`kTableSize`, 2,954 entries for an 8-bit root) *before* the completeness check detected the invalid tree.
>
> In `webp_vp8l.rhn`, that entire vulnerability class is **eliminated statically** by a three-stage verified pipeline inside `build_huffman_table` ([`webp_vp8l.rhn:706-769`](webp_vp8l.rhn)) backed by **3,151 / 3,151** elementary `--minimal-tcb` proof obligations (`domain_step=0`, zero `unsafe`, zero heap allocation):
>
> 1. **Pre-Allocation Kraft-Sum Completeness (`huff_validate_kraft`, `webp_vp8l.rhn:418-516`):** Before any lookup table slot is measured or written, `huff_validate_kraft` enforces `count[len] <= left << 1` at every bit length `1..15` *and* exact canonical completeness (`left == 0` for `>= 2` symbols), immediately rejecting over-subscribed, deep incomplete, under-subscribed, and all-zero trees with `ERR_INVALID_HUFFMAN (-6)`. The 19-symbol code-length-of-code-lengths tree enforces the same strict check in `build_cl_huff_table`.
> 2. **Exact Two-Level Sizing & Capacity Check Before Write (`huff_measure_subtables`, `webp_vp8l.rhn:519-588`, checked at `build_huffman_table`, `webp_vp8l.rhn:753`):** Computes the exact 2nd-level subtable width for every root entry (`sub_bits_req[0..255]`) and sums `total_needed <= 33_024`, then verifies `total_needed <= scratch.len - pool_pos` against the caller-owned `scratch` arena before writing a single word.
> 3. **Statically Proved In-Bounds Table Writes (`huff_fill_table`, `webp_vp8l.rhn:591-697`):** Every 1st-level (`scratch[tbl_base + usize(slot)]`) and 2nd-level (`scratch[tbl_base + rel_off + usize(slot)]`) write is statically proved in-bounds by the elementary Farkas/interval kernel (`domain_step=0`, zero runtime traps, zero heap allocations).
>
> Verified empirically in `test/test_webp.c` (`test_cve_2023_4863_oversubscribed_huffman`) with `PROT_NONE` guard pages (and verified under Clang `-fsanitize=address,undefined`) on both the exact deep-incomplete 280-symbol 2nd-level overflow trigger (`5:2, 8:2, 9:3, 10:108, 13:107, 14:3, 15:55`, 718 vs 654 slots in `libwebp 1.2.0`), over-subscribed 280-symbol and 11-bit color-cache 2,328-symbol meta-Huffman trees, over-subscribed CL trees, and bombs embedded inside `VP8X` + `ALPH` lossless alpha chunks.

## Caller-Owned Memory Model & Limits

All three modules operate exclusively on caller-supplied buffers (`--no-abort-alloc`):

- **Image & buffer caps:** Maximum dimensions `16,384 × 16,384` (`16,383 × 16,383` for lossy `VP8 `), capped at **16,777,216 pixels** (`64 MiB` RGBA8888, e.g., `4096 × 4096`), **128 MiB** compressed stream size, and **128 MiB** (`33,554,432` `u32` words) scratch arena.
- **Scratch sizing:** Query the recommended starting scratch length with `rhn_webp_scratch_u32_len(width, height)` (covers both `VP8L` and `VP8 `, including `ALPH`). For lossy `VP8 `, this size is always exact; for pathological lossless `VP8L` streams with unusually high meta-Huffman group counts, callers may retry with a larger `scratch` buffer up to `MAX_SCRATCH_U32` if `ERR_SCRATCH_TOO_SMALL (-9)` is returned.
- **Lossless encode sizing:** Query the worst-case lossless output size with `rhn_webp_max_encoded_size(width, height)` (valid across the entire 16,777,216-pixel cap, including `4096 × 4096`).
- **Checked C ABI:** Every exported `rhn_*` function has a companion `*_checked` wrapper (`--checked-exports`) that validates non-null pointers and `noalias` non-overlap at the FFI boundary.

```c
#include "webp_codec.h"

WebpInfo info;
if (rhn_webp_probe(data, data_len, &info) == 0) {
    size_t rgba_len = (size_t)info.width * (size_t)info.height * 4u;
    size_t scratch_len = rhn_webp_scratch_u32_len(info.width, info.height);
    /* allocate rgba[rgba_len] and scratch[scratch_len] */
    size_t written = 0;
    int32_t rc = rhn_webp_decode_rgba(data, data_len, rgba, rgba_len,
                                      scratch, scratch_len, &info, &written);
}
```

## Build, Verify, and Test

```bash
# Build librhenium_webp.a, emit .rhi/.h/.rhcert, verify all 3 proof certificates (--minimal-tcb)
make lib

# Run native Rhenium client check + full C/differential/CVE-2023-4863/guard-page suite
make check

# Run with Clang AddressSanitizer + UndefinedBehaviorSanitizer
make check CC=clang CFLAGS="-O2 -g -fsanitize=address,undefined -Wall -Wextra -Werror"
```

## Verified Test Coverage (`test/test_webp.c` & `test/pos_webp_clients.rhn`)

- **`test_cve_2023_4863_oversubscribed_huffman`:** Exact deep-incomplete CVE-2023-4863 280-symbol 2nd-level overflow tree, over-subscribed 280-symbol and 11-bit color-cache 2,328-symbol meta-Huffman trees, over-subscribed CL trees, shallow under-subscribed / all-zero / repeat-overflow trees, bombs embedded inside `VP8X` + `ALPH(comp=1)`, plus a valid 15-bit deep canonical tree — all placed flush against `PROT_NONE` guard pages.
- **Lossless `VP8L` Differential & Round-Trip Suite:** 100% bit-exact RGBA parity against `libwebp.so.7` (`WebPDecodeRGBA`) across `ffmpeg -c:v libwebp -lossless 1 -compression_level 0|6` and `WebPEncodeLosslessRGBA` covering `1×1` through `512×384`, 1/2/4/8-bit color-indexing pixel bundling, all 4 spatial transforms, color cache, meta-prefix Huffman, unsorted and duplicate 2-symbol simple codes, Fibonacci-weighted depth-limited encoder trees, `4096×4096` max-encoded-size closure, and encoder round-trips decoded by both Rhenium and `libwebp.so.7`.
- **Lossy `VP8 ` + `VP8X` + `ALPH` Differential Suite:** Verified against `libwebp.so.7` across `ffmpeg -c:v libwebp -lossless 0` (`quality 30/60/75/95`, `photo`/`drawing`/`text` presets, opaque & `yuva420p` alpha), `libvpx` profiles `0`/`1`/`2` (Normal LF, Simple LF, no LF, 8 DCT partitions, sharpness `5`), and `VP8X` containers carrying `ICCP`/`EXIF`/`XMP `/unknown odd-padded chunks plus all 4 `ALPH` inverse filters (`None`, `Horizontal`, `Vertical`, `Gradient`) under both raw and `VP8L` compression (`<= 1` LSB RGB parity, `0` LSB bit-exact alpha parity).
- **Adversarial & `PROT_NONE` Guard-Page Suite:** 50+ malformed RIFF/`VP8X`/`VP8L`/`VP8 `/`ALPH` classes, reserved-bit tolerance per RFC 9649 §2.7/§2.7.2, direct raw-payload every-byte prefix truncation inside `VP8L`, `VP8 `, and `VP8X+ALPH+VP8 ` against `PROT_NONE` guard pages, and `--checked-exports` NULL/overlap boundary tests.
- **Native Rhenium Composition (`test/pos_webp_clients.rhn`):** Composes `webp.vp8l`, `webp.vp8`, and `webp.codec` contracts directly under `--check --minimal-tcb`.

## License & Provenance

Original Rhenium code is dual-licensed under **Apache-2.0 OR MIT** (`Copyright (c) 2026 Stanislav Pidhorskyi <stpidhorskyi@gmail.com>`), with overall effective SPDX `(Apache-2.0 OR MIT) AND BSD-3-Clause`.

- `webp_vp8.rhn` implements IETF RFC 6386 (*VP8 Data Format and Decoding Guide*, November 2011) and incorporates RFC 6386's normative VP8 probability, dequantization, and zigzag tables (`Copyright (c) 2011 IETF Trust and Google Inc.`, Revised BSD License per RFC 6386 §20.26).
- `webp_vp8l.rhn` and `webp_codec.rhn` implement IETF RFC 9649 (*WebP Image Format*, including the §3.4.1 120-entry 2D distance map and spatial/alpha transform specifications) and defensively preserve the Google Inc. `libwebp` BSD-3-Clause notice. See [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) for full notices.
