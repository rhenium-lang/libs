# Verified ISO/IEC 11172-3 / 13818-3 MP3 Audio Decoder (`mp3`)

Zero-`unsafe`, zero-allocation MPEG-1, MPEG-2, and MPEG-2.5 Layer III (MP3) audio decoder in verified Rhenium (`mp3.decoder`). Memory, bounds, arithmetic, aliasing, and loop-termination safety are statically certified with kernel-only proof certificates (`--no-abort-alloc --verify-translation --checked-exports`, **7,670/7,670** elementary kernel-checked obligations, `domain_step=0`, zero external libc/libm/runtime symbols in `librhenium_mp3.a`, zero trap instructions, `<= 4 KiB` call-graph stack budget), with full-accuracy differential conformance verified against `ffmpeg` (`libmp3lame` vs `mp3float`) across 19 MPEG-1/2/2.5 streams (14 real encodes plus 5 crafted MPEG-2 mixed-block, intensity-stereo, and `count1` boundary fixtures; worst RMS `< 6e-7`, correlation `1.00000000`), adversarial malformed inputs + fuzz mutations, and `PROT_NONE` guard-page prefix-truncation boundary tests.

## Module

### `mp3.decoder` (`mp3_decoder.rhn`)
- **Tag & Frame Framing (`rhn_mp3_skip_id3v2`, `rhn_mp3_detect_id3v1`, `rhn_mp3_crc16`, `rhn_mp3_parse_frame_header`):**
  - Strictly skips leading ID3v2.2 / ID3v2.3 / ID3v2.4 tags with synchsafe integer checks, reserved-flag validation, ID3v2.4 10-byte footer handling, and a 16-tag chain cap.
  - Detects trailing 128-byte ID3v1 `"TAG"` blocks and leading Xing / Info / VBRI metadata frames (including LAME encoder delay and padding fields).
  - Validates 11-bit frame sync, MPEG-1 / MPEG-2 / MPEG-2.5 Layer III headers (standard bitrates `8..320` kbps, sample rates `8,000..48,000` Hz, Mono / Stereo / Joint Stereo / Dual Channel), and ISO/IEC 11172-3 CRC-16 (`0x8005`, init `0xFFFF`).
- **Streaming & One-Shot Decoder API (`rhn_mp3_decoder_init`, `rhn_mp3_decode_frame_f32`, `rhn_mp3_decode_frame_pcm16`, `rhn_mp3_decode_stream_f32`, `rhn_mp3_decode_stream_pcm16`, `rhn_mp3_stream_init`, `rhn_mp3_stream_feed`, `rhn_mp3_stream_set_eof`, `rhn_mp3_stream_decode_frame_f32`, `rhn_mp3_stream_decode_frame_pcm16`):**
  - Caller-owned `Mp3Decoder` state struct holds the `511 B` bit reservoir, IMDCT overlap buffers, 32-band QMF polyphase synthesis FIFO, and per-frame scratch workspace — zero heap allocation and `<= 4 KiB` call-graph stack.
  - Caller-owned `Mp3StreamDecoder` supports arbitrarily long chunk-fed streams (down to 1-byte chunks) with fixed 8 KiB sliding staging buffer, incremental multi-chunk ID3v2 skipping, garbage-chunk resync with 2-frame sync confirmation, bit-reservoir recovery, trailing ID3v1 / zero-padding handling, and clean EOF flush.
  - Complete Layer III pipeline with runtime-dispatched AVX2+FMA (`f32x8`) DSP and BMI2 Huffman kernels plus portable 128-bit SSE2/NEON (`f32x4`) fallback: strictly bounds-proved bit reservoir (`main_data_begin` underflow protection, cleared on CRC/side-info/Huffman rejection, and cleared together with synthesis history on partial-frame rejection to prevent stale-state bleed), MPEG-1 & MPEG-2/2.5 side info and scalefactors (`scfsi` granule reuse, `subblock_gain`, ISO 13818-3 `preflag` & mixed-block region boundaries), branchless 64-bit MSB (`load_be64`) bitstream refill for Huffman decode across all 32 ISO tables (12-bit direct lookup for tables `24..31`, 2-level tables for `1..23`, 6-bit direct `count1` quad lookup requiring complete 4-sample quads, rejecting visited forbidden tables `4`/`14` and bitstream overruns), zero-`libm` `x^(4/3)` requantization with a 528-entry direct table and `2^(-i/4)` gain table, Mid-Side and Intensity Stereo (MPEG-1 and MPEG-2/2.5, preserving independent short-window boundaries on mixed blocks), short-block reordering, SIMD alias-reduction butterflies, 8-band/4-band 36-pt & 12-pt IMDCT with zero-subband skip + windowing + overlap-add, and SIMD 32-band DCT-II + polyphase QMF synthesis outputting interleaved `float` (nominal `[-1.0, +1.0]`, unclamped, matching `ffmpeg mp3float`) or fused IEEE-754 SIMD `int16_t` (clamped `[-32768, 32767]`, zero `libm`, assuming default IEEE-754 round-to-nearest-even rounding mode).
  - One-shot stream APIs reject mid-file zero runs while accepting clean trailing zero padding, and all stream APIs zero any partial PCM written to caller buffers before returning an error.

## Scope, Limits & `--checked-exports` Contract

- Strict Layer III framing: free-format streams (bitrate index `0`) are unsupported (`ERR_INVALID_SYNC`). One-shot `rhn_mp3_decode_stream_*` APIs decode contiguous frame sequences without skipping arbitrary non-ID3 junk bytes, while incremental `Mp3StreamDecoder` supports resyncing past garbage chunks (requiring 2-frame sync confirmation) and silently skips frames whose `main_data_begin` cannot yet be satisfied by the bit reservoir after a resync or stream start.
- Both one-shot and streaming APIs enforce consistent sample rate and channel count across frames (`ERR_FORMAT_CHANGED` on mid-stream format switches).
- One-shot input MP3 buffers are bounded at **256 MiB** (`268,435,456` B, up to `16,777,216` frames), while incremental `Mp3StreamDecoder` supports arbitrarily long chunk-fed streams (`1..2` channels, up to `1,152` samples per channel per frame / `2,304` interleaved samples for stereo).
- All `export c` entry points ship with `--checked-exports` `*_checked` boundary wrappers validating non-null pointers, alignment, and `noalias` non-overlap. Callers must check `status == RHENIUM_CHECKED_OK` on every wrapper, and on status-returning functions also check `*out_result == 0` (or `1` for `ERR_EOF`, `2` for `ERR_NEED_MORE_DATA`; void initializers have no `out_result`, and `rhn_mp3_crc16_checked` writes the 16-bit CRC).

## Benchmark Results (Single-Threaded, `x86_64`)

**Host:** Linux `x86_64`, Intel Xeon Silver 4110 @ 2.10 GHz (single-threaded, pinned to Core 0 via `taskset -c 0`).
**Rhenium:** `rheniumc` (`-O2 --mcpu=generic --no-abort-alloc --verify-translation --checked-exports`, runtime-dispatched AVX2+FMA DSP and BMI2 Huffman kernels).
**System baseline:** Host `libmpg123.so.0` (`mpg123 1.32.9`, auto-selected hand-written `AVX` assembly decoder — the highest x86-64 decoder shipped in `libmpg123`).
**Methodology:** Whole-file decode of ~15 s stereo streams (exact encoded frame duration) across 3 interleaved rounds × 11 iterations reporting median wall time, real-time multiplier, throughput ratio vs `libmpg123`, and RMS error vs `ffmpeg mp3float` (Pearson correlation `1.0000000000` and max `pcm16` diff `0` vs `f32` round-to-even on all three streams).

| 15 s Stereo Stream | Output | `mp3.decoder` (Rhenium AVX2+FMA+BMI2) | `libmpg123 1.32.9` (AVX) | Throughput Ratio | Accuracy vs `ffmpeg mp3float` |
| --- | --- | ---: | ---: | ---: | ---: |
| `44.1 kHz 128 kbps CBR` | `f32` | 7.90 ms (1,904× RT) | 14.10 ms | 1.78× | RMS `1.89e-7` |
| `44.1 kHz 128 kbps CBR` | `pcm16` | 8.26 ms (1,821× RT) | 14.20 ms | 1.72× | `0` diff vs `f32` |
| `48 kHz VBR -q:a 2` | `f32` | 10.84 ms (1,386× RT) | 20.34 ms | 1.88× | RMS `2.45e-7` |
| `48 kHz VBR -q:a 2` | `pcm16` | 11.24 ms (1,336× RT) | 20.39 ms | 1.81× | `0` diff vs `f32` |
| `44.1 kHz 320 kbps CBR` | `f32` | 11.34 ms (1,327× RT) | 19.12 ms | 1.69× | RMS `1.95e-7` |
| `44.1 kHz 320 kbps CBR` | `pcm16` | 11.69 ms (1,287× RT) | 19.16 ms | 1.64× | `0` diff vs `f32` |

## Build, Certify & Test

Requires GNU Make 4.3+ (grouped targets `&:`).

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License & Attribution

Original Rhenium code is dual-licensed under `Apache-2.0 OR MIT` (`Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors`), with effective SPDX expression `(Apache-2.0 OR MIT) AND CC0-1.0`.

Compact ISO/IEC 11172-3 / 13818-3 Layer III Huffman lookup tables, scalefactor band width tables, factored Lee IMDCT36/12 transforms, and 32-band polyphase QMF synthesis coefficients in `mp3_decoder.rhn` are adapted from [`minimp3`](https://github.com/lieff/minimp3) (dedicated to the public domain under [CC0-1.0 Universal](https://creativecommons.org/publicdomain/zero/1.0/)).
