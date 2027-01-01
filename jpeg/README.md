# Verified ITU-T T.81 / JFIF JPEG Codec (`jpeg`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation ITU-T T.81 / JFIF JPEG decoder (Baseline `SOF0`, Extended Sequential `SOF1`, Progressive `SOF2`) and Baseline RGB24 encoder (`jpeg.codec`) written in statically verified Rhenium. Memory, bounds, arithmetic, aliasing, and loop-termination safety are certified under `--minimal-tcb --no-abort-alloc --verify-translation --checked-exports` (**4,708/4,708** elementary kernel-checked obligations: `2,364` interval + `2,344` Farkas, `domain_step=0`, empty `nm -u`, zero trap instructions, clean C++20 headers, `<= 32 KiB` static call-graph stack budget).

## Features (`jpeg.codec` — `jpeg_codec.rhn`)

- **Header Inspector (`jpeg_probe` / `rhn_jpeg_probe`):**
  - Parses `SOI`, `APP0..15` (including JFIF `APP0` and Adobe `APP14`), `COM`, `DQT` (8-bit and 16-bit), `DHT` (full Kraft-inequality and symbol-count validation), `DRI`, and `SOF0` / `SOF1` / `SOF2` up to the first `SOS`.
  - Extracts `(width, height, restart_interval, components, subsampling, is_progressive, sof_marker, precision, colorspace)` with strict dimension (`1..16,384`) and pixel-buffer (`<= 64 MiB`) limits, rejecting zero/overflow dimensions, unsupported SOFs (`SOF3`, `SOF5..15`, `DAC`, `DHP`, `EXP`), duplicate SOFs, invalid component counts/IDs, and truncated segments.
  - Matches `libjpeg` colorspace precedence for 3-component images: JFIF `APP0` (`YCbCr`) takes precedence over Adobe `APP14` (`transform=0` -> `RGB`, `transform=1` -> `YCbCr`), which takes precedence over `'R','G','B'` component IDs.
- **Zero-Allocation Baseline (`SOF0`), Extended (`SOF1`), and Progressive (`SOF2`) Decoder (`jpeg_decode_rgb`, `jpeg_decode_rgba`, `jpeg_decode_rgb_ex`, `jpeg_decode_rgba_ex`):**
  - Uses a caller-owned, reusable `JpegWorkspace` (`13,488` bytes, zero padding) and — for Progressive `SOF2` or multi-scan sequential streams — a caller-supplied `i16[]` coefficient buffer sized via `jpeg_progressive_workspace_i16_len(width, height, components)` (an empty `NULL, 0` slice is accepted for single-scan interleaved Baseline/Sequential streams).
  - Supports 8-bit (`Pq=0`) and 16-bit (`Pq=1`) `DQT` tables with per-component DQT latching on each component's first scan (supporting late DQT definitions and inter-scan DQT redefinition), 1..16-bit canonical `DHT` with a 9-bit fast LUT + slow canonical fallback, SWAR 8-byte fast bit-buffer refill, `0xFF 0x00` byte-stuffing, `DRI` + `RST0..RST7` predictor/EOBRUN resync, and all 4 Progressive scan modes (DC first/refine, AC first/refine with sign-magnitude refinement, `EOBRUN`, and ITU-T T.81 §A.2.2 non-interleaved block traversal).
  - Enforces ITU-T T.81 §G.1.1-G.1.2 scan coverage: rejects AC scans before a component's initial DC scan, rejects duplicate sequential/first-progressive scans, and verifies every component received its required scans before rendering.
  - Portable 128-bit (`i32x4`) and runtime-dispatched AVX2 (`i32x8`) integer Loeffler 8×8 IDCT in exact column-first -> row-second order (bit-exact `MaxDiff = 0` to `libjpeg-turbo` `JDCT_ISLOW`) + vectorized BT.601 YCbCr -> RGB/RGBA conversion.
  - Supports `4:4:4` (`1×1`, `1×2`, and `2×1` equal-ratio MCUs such as `ffmpeg` `yuvj444p`), `4:2:2` (`2×1+1×1+1×1` and `2×2+1×2+1×2` such as `ffmpeg` `yuvj422p`), `4:2:0`, `4:4:0`, 1-component grayscale, and 3-component RGB, with zero-extra-memory in-place fancy triangle chroma upsampling (`JPEG_FLAG_FANCY_UPSAMPLE = 0`, AVX2-vectorized for 4:2:0) or single-pass SIMD box upsampling (`JPEG_FLAG_BOX_UPSAMPLE = 1`).
- **Baseline JFIF RGB24 Encoder (`jpeg_encode_rgb`, `jpeg_max_encoded_size`):**
  - Encodes tightly-packed RGB24 images (`quality 1..100`, `SUBSAMPLE_444` or `SUBSAMPLE_420`) with single-pass RGB -> YCbCr conversion/downsampling, SIMD 8×8 Loeffler FDCT (`i32x8` AVX2 + `i32x4` portable), Annex K quantization and Huffman tables, JFIF 1.01 `APP0` header, `0xFF 0x00` stuffing, and `EOI`.
  - Buffer sizing is atomic: if `dst` is too small for the exact encoded output, returns `ERR_OUTPUT_TOO_SMALL (-10)` with `out_written = 0` without modifying `dst`.

## Strictness, Limits & `--checked-exports` Contract

- Maximum dimensions: `16,384 × 16,384` with `width × height × 4 <= 64 MiB` (`67,108,864` B); input JPEG streams capped at `128 MiB` (`134,217,728` B); progressive coefficient buffers capped at `67,108,864` `i16` elements (`128 MiB`).
- Strict decoding policy: rejects missing `EOI`, unexpected markers inside entropy scans, out-of-sequence or missing `RST` markers, zero quantizers, over-subscribed Huffman tables (Kraft sum `> 1` or symbol count `> 256`), duplicate/missing component scans, progressive AC-before-DC scans, and > 4,096 markers or > 256 scans. On decode error, `out_written` is set to `0` and `info` is zeroed, though `dst` may have been partially written.
- All `export c` entry points ship with `--checked-exports` `*_checked` wrappers validating non-null pointers, alignment, and `noalias` non-overlap. Callers must verify both `status == RHENIUM_CHECKED_OK` and `*out_result == 0`.
- For very narrow subsampled images (`chroma width <= 2`, i.e., `w <= 4` in `4:2:0`/`4:2:2`), `JPEG_FLAG_FANCY_UPSAMPLE` applies the triangle filter directly (with edge replication) rather than switching to box upsampling.

## Verified Benchmark Results (1920×1080 Q85, Single-Threaded)

**Host:** Linux x86-64, Intel Xeon Silver 4110 @ 2.10 GHz (pinned to Socket 0 via `taskset -c 0-7`).
**Rhenium:** `rheniumc` (`-O2 --mcpu=generic --no-abort-alloc --minimal-tcb --verify-translation --checked-exports`, runtime AVX2 dispatch).
**System C baseline:** Host `/usr/lib64/libjpeg.so.62` (`libjpeg-turbo 2.0.90`, `JDCT_ISLOW`, `do_block_smoothing=0`, hand-written AVX2 assembly).
**Methodology:** Deterministic 1920×1080 synthetic photographic gradient/wave/noise RGB24 image, 15 alternating timed iterations (11 for encode) reporting median throughput and maximum per-channel pixel difference across all 6,220,800 decoded RGB bytes.

| Workload (1920×1080 Q85) | `jpeg.codec` (Rhenium SIMD) | `libjpeg-turbo 2.0.90` | Ratio | Max Pixel Diff | Stream Size |
| --- | --- | --- | --- | --- | --- |
| Baseline 4:2:0 Decode (box) | 79.6 MP/s | 173.4 MP/s | 0.46× | 0 (bit-exact) | 218.3 KiB |
| Baseline 4:2:0 Decode (fancy) | 62.9 MP/s | 215.0 MP/s | 0.29× | 0 (bit-exact) | 218.3 KiB |
| Baseline 4:4:4 Decode | 62.9 MP/s | 101.7 MP/s | 0.62× | 0 (bit-exact) | 321.2 KiB |
| Progressive 4:2:0 Decode (fancy) | 35.2 MP/s | 66.5 MP/s | 0.53× | 0 (bit-exact) | 185.1 KiB |
| Baseline 4:2:0 Encode | 23.2 MP/s | 218.5 MP/s | 0.11× | — | 219.5 vs 218.3 KiB |

## Build, Certify & Test

Requires GNU Make 4.3+ (grouped targets `&:`). Differential tests dynamically load `libjpeg.so.62` at runtime (no `libjpeg-devel` headers required) and also verify `ffmpeg`-generated MJPEG streams.

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License & Attribution

Original Rhenium code is dual-licensed under `Apache-2.0 OR MIT` (`Copyright (c) 2026 Stanislav Pidhorskyi <stpidhorskyi@gmail.com>`), with overall effective SPDX `(Apache-2.0 OR MIT) AND IJG AND BSD-3-Clause AND Zlib`.

This software is based in part on the work of the Independent JPEG Group: the 13-bit fixed-point Loeffler 8×8 integer IDCT/FDCT scaling constants and butterfly structure (`idct_1d_4`/`idct_1d_8_avx2`, `fdct_1d_4`/`fdct_1d_8_avx2`) follow IJG's `jidctint.c` / `jfdctint.c` reference formulation, and `libjpeg-turbo` BSD-3-Clause / Zlib notices are preserved defensively alongside ITU-T T.81 Annex K standard tables. See [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) for full notices.
