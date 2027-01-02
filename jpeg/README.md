# Verified ITU-T T.81 / JFIF JPEG Codec (`jpeg`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation ITU-T T.81 / JFIF JPEG codec (`jpeg.codec`) supporting Baseline (`SOF0`), Extended Sequential (`SOF1`, 8-bit and 12-bit), Progressive (`SOF2`, 8-bit and 12-bit), and Arithmetic-Coded (`SOF9` Sequential and `SOF10` Progressive with `DAC`) decoding, incremental O(width) output-RAM row-band streaming (`JpegStreamDecoder`), and Baseline JFIF RGB24 encoding. Memory, bounds, arithmetic, aliasing, and loop-termination safety are certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, **12,304/12,304** elementary kernel-checked obligations: `6,572` interval + `5,732` Farkas, `domain_step=0`, empty `nm -u`, zero trap instructions, clean C++20 headers, `<= 32 KiB` static call-graph stack budget).

## Features (`jpeg.codec` — `jpeg_codec.rhn`)

- **Header Inspector (`jpeg_probe` / `rhn_jpeg_probe`):**
  - Parses `SOI`, `APP0..15` (including JFIF `APP0` and Adobe `APP14`), `COM`, `DQT` (8-bit and 16-bit), `DHT` (full Kraft-inequality and symbol-count validation), `DAC` (ITU-T T.81 arithmetic conditioning tables: DC `L <= U <= 15`, AC `1 <= Kx <= 63`), `DRI`, and `SOF0` / `SOF1` / `SOF2` / `SOF9` / `SOF10` up to the first `SOS`.
  - Extracts `(width, height, restart_interval, components, subsampling, is_progressive, sof_marker, precision, colorspace)` with strict dimension (`1..16,384`) and pixel-buffer (`<= 64 MiB`) limits, rejecting zero/overflow dimensions, 12-bit Baseline `SOF0`, unsupported SOFs (`SOF3`, `SOF5..7`, `SOF11`, `SOF13..15`, `DHP`, `EXP`), duplicate SOFs, invalid component counts/IDs, malformed `DAC`/`DQT`/`DHT` segments, and truncated markers.
  - Matches `libjpeg` colorspace precedence: JFIF `APP0` (`YCbCr`) takes precedence over Adobe `APP14` (`transform=0` -> `RGB`, `transform=1` -> `YCbCr`), which takes precedence over `'R','G','B'` component IDs. For 4-component streams, Adobe `APP14` selects `CMYK` (`transform=0`, or absent) or `YCCK` (`transform=2`); as a deliberate strictness rule, invalid 4-component `transform=1` is rejected rather than accepted with a warning.
- **Full-Frame 8-Bit & 16-Bit Decoder (`jpeg_decode_rgb[_ex]`, `jpeg_decode_rgba[_ex]`, `jpeg_decode_rgb16[_ex]`, `jpeg_decode_rgba16[_ex]`):**
  - Uses a caller-owned, reusable `JpegWorkspace` (`107,260` bytes, zero padding) and — for Progressive (`SOF2`/`SOF10`) or multi-scan sequential streams — a caller-supplied `i16[]` coefficient buffer sized via `jpeg_progressive_workspace_i16_len(width, height, components)` (an empty `NULL, 0` slice is accepted for single-scan interleaved Baseline/Sequential streams).
  - **Subsampling & Colorspace Modes:** Supports grayscale (`GRAY`) and 3-component `4:4:4`, `4:2:2`, `4:2:0`, and `4:4:0` (including equal-ratio component factors such as `2×2` and `ffmpeg` `yuvj422p`/`yuvj444p` layouts), with `JPEG_FLAG_FANCY_UPSAMPLE = 0` (default) or `JPEG_FLAG_BOX_UPSAMPLE = 1` via the `*_ex` entry points.
  - **Huffman & Arithmetic Entropy Coding:** 10-bit fused Huffman fast LUT with canonical fallback, 64-bit bit-buffer refill, `0xFF 0x00` byte-stuffing, `DRI` + `RST0..RST7` predictor/EOBRUN/statistics resync, all 4 Progressive scan modes, and a complete ITU-T T.81 Annex D QM-coder (`SOF9` Sequential and `SOF10` Progressive + custom `DAC` conditioning tables).
  - **CMYK & YCCK 4-Component Decode:** Decodes 4-component `4:4:4:4`, `4:2:2:4`, `4:2:0:4`, and `4:4:0:4` CMYK and YCCK streams across `SOF0`/`SOF1`/`SOF2`/`SOF9`/`SOF10` to RGB24/RGBA32 (or RGB16/RGBA16) using Adobe inverted-CMYK conversion (`R = (C * K + 127) / 255`) with single-pass L1-resident fancy `4:2:0:4` upsampling and box upsampling (`4:2:2:4` and `4:4:0:4` always use box upsampling).
  - **12-Bit Extended Precision & 16-Bit Output API (`SOF1`/`SOF2`/`SOF9`/`SOF10`, `precision == 12`):** Full 12-bit DQT (`Pq=1`), 12-bit Huffman/QM-coder, and 12-bit integer Loeffler IDCT decoding to 16-bit RGB/RGBA (`u16[]`, monotonically scaled to `[0..65535]` via `(v12 << 4) | (v12 >> 8)` by default or raw `[0..4095]` with `JPEG_FLAG_NATIVE_12BIT = 2`) as well as downscaled 8-bit RGB/RGBA (`v12 >> 4`). All 12-bit decode paths and the 16-bit output API (`jpeg_decode_rgb16[_ex]`, `jpeg_decode_rgba16[_ex]`) use box chroma upsampling (`JPEG_FLAG_BOX_UPSAMPLE`); calling the 16-bit API on 8-bit JPEGs expands box-upsampled 8-bit output bit-exact via `v8 * 257`.
  - **SIMD IDCT & Color Pipeline:** Portable 128-bit and runtime-dispatched AVX2 integer Loeffler 8×8 IDCT with DC-only and sparse-4×4 fast paths (bit-exact `MaxDiff = 0` to `libjpeg-turbo` `JDCT_ISLOW`), single-pass fancy `9:3:3:1` and box chroma upsampling, and vectorized BT.601 YCbCr -> RGB24/RGBA32 packing.
  - Enforces ITU-T T.81 §G.1.1-G.1.2 scan coverage: rejects AC scans before a component's initial DC scan, rejects duplicate sequential/first-progressive scans, latches per-component DQT tables on first scan, and verifies every component received its required scans before rendering.
- **Incremental Row-Band Streaming Decoder (`JpegStreamDecoder`: `jpeg_stream_init`, `jpeg_stream_max_strip_rows`, `jpeg_stream_next_mcu_row`):**
  - Caller-driven incremental API (`JpegStreamDecoder`, `184` bytes, zero padding) decoding single-scan `SOF0`, `SOF1`, and `SOF9` streams (all subsamplings `GRAY`, `4:4:4`, `4:2:2`, `4:2:0`, `4:4:0`, 3-comp and 4-comp CMYK/YCCK, 8-bit and 12-bit, RGB24 and RGBA32, fancy and box upsampling, `DRI`/`RST`) one MCU row strip at a time with `O(width)` output RAM (the compressed input slice remains in caller memory).
  - Caller allocates a strip buffer of `info.width * jpeg_stream_max_strip_rows(dec) * out_stride` bytes (up to `16` rows for box/4:4:4/4:2:2/gray/12-bit, or up to `17` rows for deferred 1-pass fancy `4:2:0`/`4:4:0`). Concatenated strips are bit-exact (`memcmp == 0`) with full-frame decode. `ERR_OUTPUT_TOO_SMALL` leaves decoder state intact for retry; decode or init failures enter a sticky error state returning `ERR_INVALID_ARG` on subsequent calls, while clean `EOI` completion returns `ERR_OK` with `out_rows == 0`.
- **Baseline JFIF RGB24 Encoder (`jpeg_encode_rgb`, `jpeg_max_encoded_size`):**
  - Encodes tightly-packed RGB24 images (`quality 1..100`, `SUBSAMPLE_444` or `SUBSAMPLE_420`) with unified fixed-point RGB24 -> YCbCr conversion (AVX2 and portable scalar produce byte-identical streams), 8×8 Loeffler FDCT, reciprocal-multiply quantization with sparse AC scanning, 64-bit `0xFF` stuffing bit-writer, standard Annex K tables, JFIF 1.01 `APP0`, and `EOI`.
  - Buffer sizing is atomic: if `dst` is too small for the exact encoded output, returns `ERR_OUTPUT_TOO_SMALL (-10)` with `out_written = 0` without modifying `dst`.

## Strictness, Limits & `--checked-exports` Contract

- Maximum dimensions: `16,384 × 16,384` with `width × height × 4 <= 64 MiB` (`67,108,864` B); input JPEG streams capped at `128 MiB` (`134,217,728` B); progressive coefficient buffers capped at `67,108,864` `i16` elements (`128 MiB`); 16-bit pixel output capped at `67,108,864` `u16` elements (`128 MiB`).
- Strict decoding policy: rejects missing `EOI`, unexpected markers inside Huffman entropy scans, out-of-sequence or missing `RST` markers, zero quantizers, over-subscribed Huffman tables (Kraft sum `> 1` or symbol count `> 256`), malformed `DAC` parameters (`L > U`, `Kx == 0`, `Kx > 63`), duplicate/missing component scans, progressive AC-before-DC scans, and > 4,096 header markers (> 64 trailing markers before `EOI`) or > 256 scans. Per ITU-T T.81 §D.1.8, truncated arithmetic scan data immediately followed by a valid `EOI` marker zero-pads remaining entropy bytes just like `libjpeg`. On full-frame decode error, `out_written` is set to `0` and `info` is zeroed, though `dst` may have been partially written.
- All `export c` entry points ship with `--checked-exports` `*_checked` wrappers validating non-null pointers, alignment, and `noalias` non-overlap. Callers must verify both `status == RHENIUM_CHECKED_OK` and `*out_result == 0`.
- For very narrow subsampled images (`chroma width <= 2`, i.e., `w <= 4` in `4:2:0`/`4:2:2`), `JPEG_FLAG_FANCY_UPSAMPLE` applies the triangle filter directly (with edge replication) rather than switching to box upsampling.

## Verification

- **Static Proof Certificate:** Certified by `rhenium-verify-cert` with **12,304/12,304** kernel-only elementary obligations (`6,572` interval + `5,732` Farkas, `domain_step=0`, 0 prover-trusted steps), `--no-abort-alloc`, `--verify-translation`, and `--checked-exports`.
- **Binary & ABI Invariants:** Empty `nm -u` (zero undefined external symbols), zero trap instructions (`ud2`/`int3`/`brk`/`udf`), static call-graph stack budget `<= 32 KiB`, clean C++20 header compilation (`-Wall -Wextra -Werror`), and native Rhenium client contract composition.
- **Test Suites (`make check`):** Runs all 10 C test suites in `test/test_jpeg.c` (1: `libjpeg` differential Baseline/Extended/Multi-Scan/Progressive, 2: encoder interop & atomic sizing, 3/3b: 81 malformed payloads & ITU-T T.81 conformance regressions, 4: `PROT_NONE` guard-page truncation/output checks, 5: `--checked-exports` boundary contracts, 6: `ffmpeg` Baseline differential, 7: CMYK/YCCK 4-component, 8: 12-bit Extended & 16-bit API, 9: Arithmetic `SOF9`/`SOF10` + `DAC`, 10: row-band `JpegStreamDecoder`). On targets with runtime AVX2 dispatch (`x86_64`), `make check` runs both the AVX2 path (`test_jpeg`) and the portable 128-bit/scalar path (`test-portable`); on targets without AVX2 dispatch (such as `aarch64`), `test_jpeg` exercises the portable path directly.

## Benchmark Results (1920×1080 Q85, Single-Threaded)

**Host:** Linux x86-64, Intel Xeon Silver 4110 @ 2.10 GHz (pinned to Core 0 via `taskset -c 0`).
**Rhenium:** `rheniumc` (`-O2 --mcpu=generic --no-abort-alloc --verify-translation --checked-exports`, runtime AVX2 dispatch).
**System C baseline:** Host `libjpeg.so.62` (`libjpeg-turbo 2.0.90`, `JDCT_ISLOW`, `do_block_smoothing=0`, hand-written AVX2 assembly).
**Methodology:** Deterministic 1920×1080 synthetic RGB24 image (smooth gradients, high-frequency waves, and deterministic texture noise), 15 alternating timed iterations reporting median throughput and maximum per-channel pixel difference across all 6,220,800 decoded RGB bytes.

| Workload (1920×1080 Q85) | `jpeg.codec` (Rhenium AVX2) | `libjpeg-turbo 2.0.90` | Ratio | Max Pixel Diff | Stream Size |
| --- | --- | --- | --- | --- | --- |
| Baseline 4:2:0 Decode (box) | 210.0 MP/s (9.87 ms) | 215.1 MP/s (9.64 ms) | 0.98× | 0 (bit-exact) | 288.7 KiB |
| Baseline 4:2:0 Decode (fancy) | 166.2 MP/s (12.48 ms) | 200.4 MP/s (10.35 ms) | 0.83× | 0 (bit-exact) | 288.7 KiB |
| Baseline 4:4:4 Decode | 127.5 MP/s (16.26 ms) | 126.7 MP/s (16.36 ms) | 1.01× | 0 (bit-exact) | 434.1 KiB |
| Progressive 4:2:0 Decode (fancy) | 69.6 MP/s (29.80 ms) | 86.2 MP/s (24.05 ms) | 0.81× | 0 (bit-exact) | 237.3 KiB |
| Baseline 4:2:0 Encode | 153.1 MP/s (13.54 ms) | 207.1 MP/s (10.01 ms) | 0.74× | — | 289.9 vs 288.7 KiB |
| Baseline 4:4:4 Encode | 100.1 MP/s (20.72 ms) | 117.0 MP/s (17.73 ms) | 0.86× | — | 434.0 vs 434.1 KiB |

## Build, Certify & Test

Requires GNU Make 4.3+ (grouped targets `&:`). Differential tests automatically use system `<jpeglib.h>` (`-ljpeg`) when installed, or fall back to dynamically loading `libjpeg.so.62` at runtime, and also cross-check against `ffmpeg`.

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License & Attribution

Original Rhenium code is dual-licensed under `Apache-2.0 OR MIT` (`Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors`), with overall SPDX expression `(Apache-2.0 OR MIT) AND IJG AND BSD-3-Clause AND Zlib`.

- **Independent JPEG Group (IJG):** This software is based in part on the work of the Independent JPEG Group; the 13-bit fixed-point Loeffler 8×8 integer IDCT/FDCT scaling constants and butterfly structure, colorspace precedence, fancy upsampling, and Huffman/arithmetic decoding conventions follow IJG's `jidctint.c` / `jfdctint.c` / `jdarith.c` reference formulation alongside ITU-T T.81 Annex D/K standard tables. The [`README.ijg`](README.ijg) distributed with `libjpeg-turbo` 3.1.0 (which preserves IJG's copyright and no-warranty notice unaltered) is included unmodified.
- **`libjpeg-turbo`:** SIMD IDCT/FDCT, YCbCr conversion, upsampling, and entropy decoding optimizations follow `libjpeg-turbo` (`BSD-3-Clause` / `Zlib`, Copyright (C) 2009-2024 D. R. Commander and contributors). See [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) for full license texts.
