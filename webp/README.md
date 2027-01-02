# `webp` — Verified Standalone Pure-Rhenium RFC 9649 & RFC 6386 WebP Library

A 3-module, standalone pure-Rhenium, zero-`unsafe`, zero-heap-allocation (`--no-abort-alloc`) WebP library covering lossless (`VP8L`, RFC 9649) and lossy (`VP8 `, RFC 6386) decoding and encoding, extended `VP8X` + `ALPH` containers, streaming prefix probing, and animated WebP (`ANIM` + `ANMF`) decoding — accelerated with AVX2 and portable 128-bit SIMD while preserving static CVE-2023-4863 immunity.

## Modules

| File | Module | Verified Obligations | Summary |
| --- | --- | --- | --- |
| `webp_vp8l.rhn` | `webp.vp8l` | 4,860 verified (`domain_step=0`) | Complete RFC 9649 lossless `VP8L` decoder & encoder: AVX2 and portable 128-bit SIMD Subtract-Green, Cross-Color, and Predictor (`0..4`, `8..9`, with branchless SWAR modes `5..7`, `10..13`), specialized 1/2/4/8-bit Color-Indexing unpackers, branchless 64-bit bit-buffer refills, zero-division tile-cached meta-prefix Huffman decoding (with table-pool reclamation for unreferenced groups), 1..11-bit color cache, SIMD LZ77 + 120-entry 2D distance map, headerless `ALPH` sub-image decoding, and a fast 4096-entry hash-table Subtract-Green + LZ77 + length-limited canonical Huffman encoder |
| `webp_vp8.rhn` | `webp.vp8` | 6,320 verified (`domain_step=0`) | Complete RFC 6386 lossy `VP8 ` keyframe/intra decoder & encoder: 64-bit buffered boolean arithmetic decoder, multi-partition DCT streams (`1`/`2`/`4`/`8` partitions), segmentation, SIMD 16×16/8×8 and packed 4×4 intra prediction (all 10 Section 12.3 modes), SIMD inverse 4×4 WHT & 4×4 IDCT with DC-only fast path, inlined AVX2/SSE2 Section 15 Normal & Simple in-loop deblocking filters, 16-pixel AVX2 BT.601 YUV420→RGBA fancy 9:3:3:1 upsampling, plus a closed-loop RFC 6386 lossy `VP8 ` keyframe encoder (`vp8_encode_rgba`, quality `0..100`) |
| `webp_codec.rhn` | `webp.codec` | 1,632 verified (`domain_step=0`) | Unified `RIFF/WEBP` container parser, streaming prefix probe (`webp_probe`), still decoder (`webp_decode_rgba`), zero-alloc animated WebP iterator (`webp_anim_init` / `webp_anim_next_frame` / `webp_anim_reset` for `VP8X` + `ANIM` + `ANMF` sub-rects, alpha blending, overwrite, and disposal), AVX2 `ALPH` alpha merging & filtering (all 4 RFC 9649 §2.7.1.2 inverse filters), and both lossless (`webp_encode_lossless_rgba`) and lossy (`webp_encode_lossy_rgba`, emitting `VP8 ` or `VP8X`+`ALPH`+`VP8 `) encoders |

Total across `webp.*`: **12,812 / 12,812** elementary proof obligations (**`domain_step=0`**, kernel-only verification with 0 prover-trusted steps), compiled with `-O2 --mcpu=generic --no-abort-alloc --verify-translation --checked-exports` and **zero `ud2`/`int3` runtime traps**.

## Why CVE-2023-4863 Cannot Happen Here

> **CVE-2023-4863** (CVSS 8.8, actively exploited in the wild in 2023) was a heap buffer overflow in `libwebp`'s VP8L two-level canonical Huffman table builder (`BuildHuffmanTable`): an attacker-crafted **deep incomplete** code-length tree with lengths `9..15` passed per-length over-subscription checks and wrote second-level subtables past the fixed 5-tree group buffer (`kTableSize`, 2,954 entries for an 8-bit root) *before* the completeness check detected the invalid tree.
>
> In `webp_vp8l.rhn`, that entire vulnerability class is **eliminated statically** by a three-stage verified pipeline inside `build_huffman_table` ([`webp_vp8l.rhn:791-860`](webp_vp8l.rhn#L791-L860)) backed by **4,860 / 4,860** elementary kernel-only proof obligations (`domain_step=0`, zero `unsafe`, zero heap allocation):
>
> 1. **Pre-Allocation Kraft-Sum Completeness (`huff_validate_kraft`, `webp_vp8l.rhn:501-599`):** Before any lookup table slot is measured or written, `huff_validate_kraft` enforces `count[len] <= left << 1` at every bit length `1..15` *and* exact canonical completeness (`left == 0` for `>= 2` symbols), immediately rejecting over-subscribed, deep incomplete, under-subscribed, and all-zero trees with `ERR_INVALID_HUFFMAN (-6)`. The 19-symbol code-length-of-code-lengths tree enforces the same strict check in `build_cl_huff_table`.
> 2. **Exact Two-Level Sizing & Capacity Check Before Write (`huff_measure_subtables`, `webp_vp8l.rhn:602-671`, checked at `build_huffman_table`, `webp_vp8l.rhn:844`):** Computes the exact 2nd-level subtable width for every root entry (`sub_bits_req[0..255]`) and sums `total_needed <= 33_024`, then verifies `total_needed <= scratch.len - pool_pos` against the caller-owned `scratch` arena before writing a single word.
> 3. **Statically Proved In-Bounds Table Writes (`huff_fill_table`, `webp_vp8l.rhn:674-780`):** Every 1st-level (`scratch[tbl_base + usize(slot)]`) and 2nd-level (`scratch[tbl_base + rel_off + usize(slot)]`) write is statically proved in-bounds by the elementary Farkas/interval kernel (`domain_step=0`, zero runtime traps, zero heap allocations).
>
> Verified empirically in `test/test_webp.c` (`test_cve_2023_4863_oversubscribed_huffman`) with `PROT_NONE` guard pages (and verified under Clang `-fsanitize=address,undefined -fno-sanitize-recover=all` with `detect_leaks=1`) on the exact deep-incomplete 280-symbol 2nd-level overflow trigger (`5:2, 8:2, 9:3, 10:108, 13:107, 14:3, 15:55`, 718 vs 654 slots in `libwebp 1.2.0`), over-subscribed 280-symbol and 11-bit color-cache 2,328-symbol meta-Huffman trees, over-subscribed CL trees, and bombs embedded inside `VP8X` + `ALPH` lossless alpha chunks.

## Caller-Owned Memory Model & APIs

All three modules operate exclusively on caller-supplied buffers (`--no-abort-alloc`):

- **Image & buffer caps:** Maximum dimensions `16,384 × 16,384` (`16,383 × 16,383` for lossy `VP8 `), capped at **16,777,216 pixels** (`64 MiB` RGBA8888, e.g., `4096 × 4096`), **128 MiB** compressed stream size, and **256 MiB** (`67,108,864` `u32` words) scratch arena (covering full `4096 × 4096` still and animated `VP8 `+`ALPH`/`VP8L` canvases).
- **Streaming prefix probe:** `rhn_webp_probe` inspects both complete files (validating `ANIM` + `ANMF` framing for animated `VP8X` and setting `info.has_animation = 1`, `info.format = FORMAT_ANIM`) and minimal prefix buffers (`>= 25` bytes for `VP8L`, `>= 30` bytes for `VP8 ` or `VP8X`; non-animated `VP8X` prefixes report `info.format = FORMAT_UNKNOWN` until the inner `VP8 `/`VP8L` chunk is available).
- **Still decode (`rhn_webp_decode_rgba`):** Query starting scratch size with `rhn_webp_scratch_u32_len(width, height)` (exact for lossy `VP8 `; for pathological lossless `VP8L` streams with unusually high meta-Huffman group counts, callers may retry with a larger `scratch` buffer up to `MAX_SCRATCH_U32` if `ERR_SCRATCH_TOO_SMALL (-9)` is returned; for animated streams, `rhn_webp_decode_rgba` returns `ERR_UNSUPPORTED_ANIM (-10)` so callers switch to `rhn_webp_anim_init`).
- **Animated WebP decode (`rhn_webp_anim_init` / `rhn_webp_anim_next_frame` / `rhn_webp_anim_reset`):** Zero-allocation caller-owned frame iterator compositing directly onto caller's RGBA canvas (`canvas_width * canvas_height * 4` bytes) with scratch sized via `rhn_webp_anim_scratch_u32_len(canvas_w, canvas_h)`. Handles mixed `VP8L` and `VP8 `+`ALPH` frames, sub-rectangles, non-premultiplied SrcOver alpha blending, exact direct copy on clean/disposed regions, overwrite blending, disposal to background, loop count, and single-frame fallback, leaving `canvas_rgba` unmodified if a frame fails to decode.
- **Lossless & lossy encoding:**
  - `rhn_webp_encode_lossless_rgba` (`rhn_webp_max_encoded_size(w, h)`)
  - `rhn_webp_encode_lossy_rgba` (`rhn_webp_max_lossy_encoded_size(w, h)`, `rhn_webp_lossy_scratch_u32_len(w, h)`, quality `0..100`, automatically emits `VP8 ` when opaque or `VP8X`+`ALPH`+`VP8 ` when translucent)
  - Direct raw `VP8 ` bitstream encoder `rhn_vp8_encode_rgba`
- **Checked C ABI:** Every exported `rhn_*` function has a companion `*_checked` wrapper (`--checked-exports`) that validates non-null pointers and `noalias` non-overlap at the FFI boundary.

```c
#include "webp_codec.h"

/* Single-frame decode */
WebpInfo info;
if (rhn_webp_probe(data, data_len, &info) == 0 && !info.has_animation) {
    size_t rgba_len = (size_t)info.width * (size_t)info.height * 4u;
    size_t scratch_len = rhn_webp_scratch_u32_len(info.width, info.height);
    /* allocate rgba[rgba_len] and scratch[scratch_len] */
    size_t written = 0;
    int32_t rc = rhn_webp_decode_rgba(data, data_len, rgba, rgba_len,
                                      scratch, scratch_len, &info, &written);
}

/* Zero-alloc animated WebP playback */
WebpAnimDecoder dec;
if (rhn_webp_anim_init(data, data_len, &dec) == 0) {
    size_t canvas_len = (size_t)dec.info.canvas_width * (size_t)dec.info.canvas_height * 4u;
    size_t scratch_len = rhn_webp_anim_scratch_u32_len(dec.info.canvas_width, dec.info.canvas_height);
    /* allocate canvas[canvas_len] and scratch[scratch_len] */
    WebpFrameInfo fi;
    bool has_frame = false;
    while (rhn_webp_anim_next_frame(data, data_len, &dec, canvas, canvas_len,
                                    scratch, scratch_len, &fi, &has_frame) == 0 && has_frame) {
        /* present canvas for fi.duration_ms milliseconds */
    }
}
```

## Build, Verify, and Test

```bash
# Build librhenium_webp.a, emit .rhi/.h/.rhcert, and verify all 3 .rhcert certificates
make lib

# Run native Rhenium client check + full C/differential/CVE-2023-4863/guard-page suite
make check

# Run with Clang AddressSanitizer + UndefinedBehaviorSanitizer
ASAN_OPTIONS=detect_leaks=1 make check CC=clang CFLAGS="-O2 -g -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror"
```

## Verified Test Coverage (`test/test_webp.c` & `test/pos_webp_clients.rhn`)

- **`test_cve_2023_4863_oversubscribed_huffman`:** Exact deep-incomplete CVE-2023-4863 280-symbol 2nd-level overflow tree, over-subscribed 280-symbol and 11-bit color-cache 2,328-symbol meta-Huffman trees, over-subscribed CL trees, shallow under-subscribed / all-zero / repeat-overflow trees, bombs embedded inside `VP8X` + `ALPH(comp=1)`, plus a valid 15-bit deep canonical tree — all placed flush against `PROT_NONE` guard pages.
- **Lossless `VP8L` Differential & Round-Trip Suite:** 100% bit-exact RGBA parity (`dRGB=0, dA=0`) against `libwebp.so.7` (`WebPDecodeRGBA`) across `ffmpeg -c:v libwebp -lossless 1 -compression_level 0|6` and `WebPEncodeLosslessRGBA` covering `1×1` through `512×384`, 1/2/4/8-bit color-indexing pixel bundling, all 4 spatial transforms (including explicit floor-averaging predictor modes 8 & 9), color cache, meta-prefix Huffman, unsorted and duplicate 2-symbol simple codes, Fibonacci-weighted depth-limited encoder trees, `4096×4096` max-encoded-size closure, and encoder round-trips decoded by both Rhenium and `libwebp.so.7`.
- **Lossy `VP8 ` + `VP8X` + `ALPH` Differential Suite:** Verified against `libwebp.so.7` across `ffmpeg -c:v libwebp -lossless 0` (`quality 30/60/75/95`, `photo`/`drawing`/`text` presets, opaque & `yuva420p` alpha), `libvpx` profiles `0`/`1`/`2` (Normal LF, Simple LF, no LF, 8 DCT partitions, sharpness `5`), explicit all-ZERO-token-to-position-15 context propagation, and `VP8X` containers carrying `ICCP`/`EXIF`/`XMP `/unknown odd-padded chunks plus all 4 `ALPH` inverse filters (`None`, `Horizontal`, `Vertical`, `Gradient`) under both raw and `VP8L` compression (`<= 1` LSB RGB parity, `0` LSB bit-exact alpha parity).
- **Lossy `VP8 ` Keyframe Encoder Differential & PSNR Suite:** Encodes `1×1` through `512×384` (opaque `VP8 ` and translucent `VP8X`+`ALPH`+`VP8 ` across Q0/Q50/Q75/Q90/Q100, photo/gradient/edges/noise), verified by decoding every output with both `libwebp.so.7` (`WebPDecodeRGBA`) and `rhn_webp_decode_rgba` (`dRGB <= 1`, `dA = 0`, ~39–47 dB PSNR on natural/smooth imagery at Q75–Q100).
- **Animated WebP (`ANIM` + `ANMF`) Differential Suite:** Verified frame-by-frame against `libwebpdemux.so.2` (`WebPAnimDecoderGetNext`) on real `ffmpeg -c:v libwebp_anim` streams (both lossless and lossy+alpha), synthetic 5-frame mixed `VP8L`+`VP8 `+`ALPH` streams, disposed keyframe & disposed sub-rectangle translucent blending, non-disposed transparent blending, bit-exact loop rewind (`webp_anim_reset`), large `4096×4096` canvas scratch sizing, single-frame fallback, `ANMF`-before-`ANIM` rejection, untouched canvas on frame error, and malformed `ANMF` sub-rect rejection (`dRGB=0, dA=0` on lossless animations; `dRGB <= 1, dA=0` on lossy+alpha animations).
- **Streaming Prefix Probe & Adversarial `PROT_NONE` Guard-Page Suite:** 25-byte `VP8L` and 30-byte `VP8 `/`VP8X` minimal-prefix probes flush against `PROT_NONE` guard pages, 50+ malformed RIFF/`VP8X`/`VP8L`/`VP8 `/`ALPH` classes, every-byte raw-payload prefix truncation against `PROT_NONE` guard pages, and `--checked-exports` NULL/overlap boundary checks.
- **Native Rhenium Composition (`test/pos_webp_clients.rhn`):** Composes lossless, lossy encode/decode, animated iterator, and probe contracts under `rheniumc --check`.

## Attribution & Licensing

Original Rhenium code is dual-licensed under **Apache-2.0 OR MIT** (`Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors`), with overall effective SPDX `(Apache-2.0 OR MIT) AND BSD-3-Clause`.

- **RFC 6386 / VP8 Tables & Reference Algorithms (`webp_vp8.rhn`):** Quantization/dequantization tables, default coefficient probabilities and update probabilities, zig-zag order, and transform/filter specifications follow IETF RFC 6386 and Google's `libwebp` reference conventions (`Copyright (c) 2010, 2011, Google Inc.`, BSD-3-Clause per RFC 6386 §20.26; RFC 6386 code components `Copyright (c) 2011 IETF Trust and the persons identified as the document authors`, Revised BSD License).
- **RFC 9649 / WebP Lossless & Container Conventions (`webp_vp8l.rhn`, `webp_codec.rhn`):** The 120-entry 2D LZ77 distance map (RFC 9649 §3.6.2.2.1), spatial transform definitions, `ALPH` filter conventions (RFC 9649 §2.7.1.2), and `ANIM`/`ANMF` non-premultiplied compositing follow IETF RFC 9649 (`Copyright (c) 2024 IETF Trust and the persons identified as authors of the code`, Revised BSD License) and Google's `libwebp` / `libwebpdemux` reference specification (`Copyright (c) 2010, 2011, Google Inc.`, BSD-3-Clause). See [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) for full license texts.
