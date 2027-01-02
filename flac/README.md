# Verified RFC 9639 FLAC Lossless Audio Codec (`flac`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation RFC 9639 FLAC container validator, SIMD-accelerated lossless audio decoder with O(1)-RAM streaming pull API (`flac.meta`, `flac.decoder`), and adaptive lossless audio encoder with RFC 1321 MD5 signatures and O(1)-RAM streaming push API (`flac.encoder`). Memory, bounds, arithmetic, aliasing, and loop-termination safety are statically certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, `7,099/7,099` elementary obligations across 3 modules, `domain_step=0`, zero external libc/libm/runtime symbols in `librhenium_flac.a`, zero trap instructions, `<= 4 KiB` call-graph stack budget).

## Modules

### `flac.meta` (`flac_meta.rhn`)
- **Metadata Container Iterator & Validators (`rhn_flac_meta_init`, `rhn_flac_meta_next`, `rhn_flac_validate_container`, `rhn_flac_validate_padding`, `rhn_flac_parse_application_id`, `rhn_flac_validate_seektable`, `rhn_flac_parse_seekpoint`, `rhn_flac_parse_vorbis_comment_header`, `rhn_flac_parse_picture_header`, `rhn_flac_validate_cuesheet`):**
  - Verifies `"fLaC"` magic, mandatory first 34-byte `STREAMINFO`, rejects duplicate `STREAMINFO` and forbidden type `127`, bounds metadata block count to `4,096`, enforces single-instance limits on `SEEKTABLE`, `VORBIS_COMMENT`, and `PICTURE` types 1 and 2, and validates `PADDING`, `APPLICATION`, `SEEKTABLE`, `VORBIS_COMMENT`, `CUESHEET`, and `PICTURE` payloads.
- **RFC 9639 §9.1 Frame Header & Slice-by-8 Checksums (`rhn_flac_parse_frame_header`, `rhn_flac_parse_frame_header_with_streaminfo`, `rhn_flac_crc8`, `rhn_flac_crc16`, `rhn_flac_crc16_update`, `rhn_flac_verify_frame_crc16`):**
  - Verifies 15-bit sync (`0x7FFC`), blocking strategy, block-size / sample-rate / channel-assignment / sample-size tables (including 8/16-bit uncommon fields and §9.1.6 rejecting block size 65536), canonical 1..7-byte UTF-8 frame/sample numbers, `STREAMINFO` consistency, LUT CRC-8 (poly `0x07`), and slice-by-8 CRC-16 (poly `0x8005`).

### `flac.decoder` (`flac_decoder.rhn`)
- **In-Memory Frame & One-Shot Decoder API (`rhn_flac_decoder_init`, `rhn_flac_decode_next_frame_i32`, `rhn_flac_decode_next_frame_i16`, `rhn_flac_decode_all_i32`, `rhn_flac_decode_all_i16`):**
  - Caller-owned `FlacDecoder` state struct with zero heap allocation and sticky fatal error handling (`ERR_OUTPUT_TOO_SMALL` and `ERR_UNSUPPORTED_DEPTH` remain non-sticky so callers may retry).
  - Enforces RFC 9639 stream integrity across frames: constant blocking strategy (fixed vs. variable), contiguous frame/sample numbering, non-overflowing `total_samples`, and exact `decoded_samples == total_samples` verification at EOF whenever `STREAMINFO.total_samples != 0`.
- **O(1)-RAM Chunked Streaming Pull Decoder (`FlacStreamDecoder`: `rhn_flac_stream_decoder_init`, `rhn_flac_stream_decoder_push`, `rhn_flac_stream_decoder_decode_frame_i32`, `rhn_flac_stream_decoder_decode_frame_i16`):**
  - Accepts arbitrary input byte chunks (from 1 byte to multi-megabyte buffers) into a caller-owned fixed staging buffer, skips arbitrarily large non-`STREAMINFO` metadata blocks directly in O(1) RAM, and decodes one frame at a time with `ERR_NEED_MORE_INPUT` (2, non-sticky) backpressure.
  - Note on optional metadata validation: `FlacDecoder` validates optional `SEEKTABLE`, `CUESHEET`, `VORBIS_COMMENT`, and `PICTURE` payloads via `flac.meta`, while `FlacStreamDecoder` validates `STREAMINFO` and `PADDING` (zero-byte check) and streams past other optional metadata blocks in O(1) RAM.
- **SIMD-Accelerated RFC 9639 §9.2 Subframe Decoding:**
  - Single-load 64-bit MSB bit-buffer refill, `clz64` unary + branchless zigzag Rice/Rice2 decoding, unrolled FIXED (orders `0..4`), L1-norm-proved exact 32-bit AVX2/BMI2 `i32x4`/`i32x8` LPC and AVX2 `i64x4` wide LPC (orders `1..32`), and vectorized `i32x8`/`i32x4` stereo decorrelation (`INDEPENDENT`, `LEFT_SIDE`, `RIGHT_SIDE`, `MID_SIDE`) with runtime `cpu_has("avx2,bmi2")` dispatch and portable fallback.
  - Verifies zero-padding alignment bits and full frame CRC-16 before returning PCM samples; caller output is zeroed on any mid-frame or CRC-16 failure.

### `flac.encoder` (`flac_encoder.rhn`)
- **One-Shot & O(1)-RAM Streaming Push Encoder API (`FlacEncodeConfig`, `FlacStreamEncoder`: `rhn_flac_encode_all_i32`, `rhn_flac_encode_all_i16`, `rhn_flac_stream_encoder_init`, `rhn_flac_stream_encoder_push_i32`, `rhn_flac_stream_encoder_push_i16`, `rhn_flac_stream_encoder_finish`):**
  - Emits valid `"fLaC"` + 34-byte `STREAMINFO` (exact `min/max_block_size`, `min/max_frame_size`, `sample_rate`, `channels`, `bits_per_sample`, `total_samples`, and RFC 1321 MD5 audio signature over raw unencoded PCM).
  - Supports 8-bit, 16-bit, and 24-bit PCM across `1..8` channels and `1..655350 Hz` (`8..192 kHz` standard rates + uncommon rates).
  - Adaptive subframe coding across compression levels `0..8`: `CONSTANT`, `VERBATIM`, wasted-bits detection, `FIXED` (orders `0..4`), and full `LPC` (orders `1..12` via pure-Rhenium Tukey(0.5)/Hann windowing, ring-buffered autocorrelation, Levinson-Durbin recursion, and error-feedback quantization with zero `libm`).
  - Adaptive stereo decorrelation evaluating `INDEPENDENT`, `LEFT_SIDE`, `RIGHT_SIDE`, and `MID_SIDE` per frame at compression levels `1, 2, 4..8` (independent stereo at levels `0` and `3`, matching standard `libFLAC` presets), plus optimal partitioned `RICE` (`0..14`) / `RICE2` (`0..30`) coding across partition orders `0..6` with exact unencoded escape fallback, header CRC-8, and frame CRC-16.
  - Note on `FlacStreamEncoder` backpressure: callers must always advance their input slice by `in_consumed` even when `ERR_OUTPUT_TOO_SMALL` is returned, because the completed block remains staged in `pcm_buf` and has already been absorbed into the running MD5.

## Scope, Limits & `--checked-exports` Contract

- Audio-only FLAC streams: `STREAMINFO.sample_rate == 0` (reserved for non-audio data in RFC 9639 §8.2) is rejected with `ERR_INVALID_HEADER`.
- MD5 handling: `flac.encoder` computes and writes the RFC 1321 MD5 audio signature into `STREAMINFO`; `FlacDecoder` and `FlacStreamDecoder` parse and expose `STREAMINFO`'s MD5 bytes via `md5_hi`/`md5_lo` for optional caller verification while verifying frame CRC-8/CRC-16 and sample counts during decode.
- Contiguous in-memory `FlacDecoder` streams are bounded at **256 MiB** (`268,435,456` B); `FlacStreamDecoder` caps its fixed caller-owned staging buffer at `64 B..=256 MiB` and streams past optional metadata blocks (each up to RFC 9639's 24-bit `16,777,215`-byte block limit, up to `4,096` blocks) in O(1) RAM. Both decoders support up to `65,535` samples per frame, `1..8` channels, and `4..32` bits per sample (`*_i16` variants support `4..16`-bit streams and return `ERR_UNSUPPORTED_DEPTH` for wider depths).
- Encoder streams support 8/16/24-bit PCM, `1..8` channels, configurable block sizes `16..16,384` (or `0` for level-based defaults `1,152` / `4,096`), and compression levels `0..8`.
- All `export c` entry points ship with `--checked-exports` `*_checked` boundary wrappers validating non-null pointers, alignment, and `noalias` non-overlap. Callers must check both `status == RHENIUM_CHECKED_OK` and `*out_result == 0` (or `1` for `ERR_EOF` / `ERR_END_OF_METADATA`, `2` for `ERR_NEED_MORE_INPUT`).

## Build, Certify & Test

Requires GNU Make 4.3+ (grouped targets `&:`).

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License & Attribution

Original Rhenium code is dual-licensed under `Apache-2.0 OR MIT` (`Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors`), with overall effective SPDX `(Apache-2.0 OR MIT) AND BSD-3-Clause`. Implements IETF RFC 9639 (*Free Lossless Audio Codec (FLAC)*) and preserves the Xiph.Org Foundation `libFLAC` BSD-3-Clause notice below and in [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md):

```text
Copyright (C) 2000-2009  Josh Coalson
Copyright (C) 2011-2025  Xiph.Org Foundation

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:

- Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.

- Redistributions in binary form must reproduce the above copyright
notice, this list of conditions and the following disclaimer in the
documentation and/or other materials provided with the distribution.

- Neither the name of the Xiph.org Foundation nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR
CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```
