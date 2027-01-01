# Verified RFC 9639 FLAC Lossless Audio Decoder (`flac`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation RFC 9639 FLAC container validator and bit-exact lossless audio decoder in verified Rhenium (`flac.meta` and `flac.decoder`). Memory, bounds, arithmetic, aliasing, and loop-termination safety are statically certified under `--minimal-tcb --no-abort-alloc --verify-translation --checked-exports` (`domain_step=0`, zero external libc/libm/runtime symbols in `librhenium_flac.a`, zero trap instructions, `<= 4 KiB` call-graph stack budget), with 100% bit-exact sample-for-sample conformance verified against `ffmpeg -c:a flac` across compression levels 0, 5, and 8, 8/16/24-bit depths, 1/2/6 channels, 32-bit FIXED/LPC/VERBATIM & variable-blocksize streams, adversarial CVE payloads, and `PROT_NONE` guard-page truncation tests.

## Modules

### `flac.meta` (`flac_meta.rhn`)
- **Metadata Container Iterator & Validators (`rhn_flac_meta_init`, `rhn_flac_meta_next`, `rhn_flac_validate_container`, `rhn_flac_validate_padding`, `rhn_flac_parse_application_id`, `rhn_flac_validate_seektable`, `rhn_flac_parse_seekpoint`, `rhn_flac_parse_vorbis_comment_header`, `rhn_flac_parse_picture_header`, `rhn_flac_validate_cuesheet`):**
  - Verifies `"fLaC"` magic, mandatory first 34-byte `STREAMINFO`, rejects duplicate `STREAMINFO` and forbidden type `127`, bounds metadata block count to `4,096`, enforces single-instance limits on `SEEKTABLE`, `VORBIS_COMMENT`, and `PICTURE` types 1 and 2, and validates `PADDING`, `APPLICATION`, `SEEKTABLE`, `VORBIS_COMMENT`, `CUESHEET`, and `PICTURE` payloads.
- **RFC 9639 §9.1 Frame Header & Checksums (`rhn_flac_parse_frame_header`, `rhn_flac_parse_frame_header_with_streaminfo`, `rhn_flac_crc8`, `rhn_flac_crc16`, `rhn_flac_verify_frame_crc16`):**
  - Verifies 15-bit sync (`0x7FFC`), blocking strategy, block-size / sample-rate / channel-assignment / sample-size tables (including 8/16-bit uncommon fields and §9.1.6 rejecting block size 65536), canonical 1..7-byte UTF-8 frame/sample numbers, `STREAMINFO` consistency, header CRC-8 (poly `0x07`), and frame CRC-16 (poly `0x8005`).

### `flac.decoder` (`flac_decoder.rhn`)
- **Streaming & One-Shot Decoder API (`rhn_flac_decoder_init`, `rhn_flac_decode_next_frame_i32`, `rhn_flac_decode_next_frame_i16`, `rhn_flac_decode_all_i32`, `rhn_flac_decode_all_i16`):**
  - Caller-owned `FlacDecoder` state struct with zero heap allocation and sticky fatal error handling (`ERR_OUTPUT_TOO_SMALL` and `ERR_UNSUPPORTED_DEPTH` remain non-sticky so callers may retry).
  - Enforces RFC 9639 stream integrity across frames: constant blocking strategy (fixed vs. variable), contiguous frame/sample numbering, non-overflowing `total_samples`, and exact `decoded_samples == total_samples` verification at EOF whenever `STREAMINFO.total_samples != 0`.
- **Complete RFC 9639 §9.2 Subframe Decoding:**
  - Supports `CONSTANT`, `VERBATIM`, `FIXED` (orders `0..4`), and `LPC` (orders `1..32`, `qlp_prec` `1..15`, non-negative `qlp_shift` `0..15`, overflow-proved `i64` dot-product accumulator).
  - Decodes `RICE` (4-bit) and `RICE2` (5-bit) unary+binary residual partitions and unencoded escape partitions (including `raw_bps == 0` zero partitions), enforcing `(block_size >> partition_order) > predictor_order` (RFC 9639 §9.2.7) and signed residual range `[-2^31 + 1, 2^31 - 1]` (RFC 9639 §9.2.7.3).
  - Applies wasted-bits-per-sample left shifts and exact channel decorrelation for Independent (`1..8` channels), Left-Side (`8`), Right-Side (`9`), and Mid-Side (`10`), preserving full 33-bit side precision for 32-bit stereo streams without auxiliary heap or large stack buffers.
  - Enforces zero-padding alignment bits before the trailing CRC-16 and verifies full frame CRC-16 via `flac.meta` before returning PCM samples; caller output is zeroed on any mid-frame or CRC-16 failure.

## Scope, Limits & `--checked-exports` Contract

- Audio-only FLAC streams: `STREAMINFO.sample_rate == 0` (reserved for non-audio data in RFC 9639 §8.2) is rejected with `ERR_INVALID_HEADER`.
- `STREAMINFO` MD5 digest bytes are parsed and exposed via `FlacDecoder.md5_hi` / `FlacDecoder.md5_lo` for optional caller verification; `flac.decoder` itself verifies frame CRC-8/CRC-16 and sample counts without bundling an MD5 implementation.
- Input FLAC streams are bounded at **256 MiB** (`268,435,456` B), up to `65,535` samples per frame, `1..8` channels, and `4..32` bits per sample (`rhn_flac_decode_*_i32` supports `4..32`-bit streams; `rhn_flac_decode_*_i16` supports `4..16`-bit streams and returns `ERR_UNSUPPORTED_DEPTH` for wider depths).
- All `export c` entry points ship with `--checked-exports` `*_checked` boundary wrappers validating non-null pointers, alignment, and `noalias` non-overlap. Callers must check both `status == RHENIUM_CHECKED_OK` and `*out_result == 0` (or `1` for `ERR_EOF` / `ERR_END_OF_METADATA`).

## Build, Certify & Test

Requires GNU Make 4.3+ (grouped targets `&:`).

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License & Attribution

Original Rhenium code is dual-licensed under `Apache-2.0 OR MIT` (`Copyright (c) 2026 Stanislav Pidhorskyi <stpidhorskyi@gmail.com>`), with overall effective SPDX `(Apache-2.0 OR MIT) AND BSD-3-Clause`. Implements IETF RFC 9639 (*Free Lossless Audio Codec (FLAC)*) and defensively preserves the Xiph.Org Foundation `libFLAC` BSD-3-Clause notice in [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).
