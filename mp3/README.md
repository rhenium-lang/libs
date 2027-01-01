# Verified ISO/IEC 11172-3 / 13818-3 MP3 Audio Decoder (`mp3`)

Zero-`unsafe`, zero-allocation MPEG-1, MPEG-2, and MPEG-2.5 Layer III (MP3) audio decoder in verified Rhenium (`mp3.decoder`). Memory, bounds, arithmetic, aliasing, and loop-termination safety are statically certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, `domain_step=0`, zero external libc/libm/runtime symbols in `librhenium_mp3.a`, zero trap instructions, `<= 4 KiB` call-graph stack budget), with full-accuracy differential conformance verified against `ffmpeg` (`libmp3lame` vs `mp3float`) across 16 MPEG-1/2/2.5 streams (including crafted MPEG-2 mixed-block and intensity-stereo fixtures; RMS `< 8.8e-6`, correlation `1.00000000`), adversarial CVE payloads + fuzz mutations, and `PROT_NONE` guard-page prefix-truncation boundary tests.

## Module

### `mp3.decoder` (`mp3_decoder.rhn`)
- **Tag & Frame Framing (`rhn_mp3_skip_id3v2`, `rhn_mp3_detect_id3v1`, `rhn_mp3_crc16`, `rhn_mp3_parse_frame_header`):**
  - Strictly skips leading ID3v2.2 / ID3v2.3 / ID3v2.4 tags with synchsafe integer checks, reserved-flag validation, ID3v2.4 10-byte footer handling, and a 16-tag chain cap.
  - Detects trailing 128-byte ID3v1 `"TAG"` blocks and leading Xing / Info / VBRI metadata frames (including LAME encoder delay and padding fields).
  - Validates 11-bit frame sync, MPEG-1 / MPEG-2 / MPEG-2.5 Layer III headers (standard bitrates `8..320` kbps, sample rates `8,000..48,000` Hz, Mono / Stereo / Joint Stereo / Dual Channel), and ISO/IEC 11172-3 CRC-16 (`0x8005`, init `0xFFFF`).
- **Streaming & One-Shot Decoder API (`rhn_mp3_decoder_init`, `rhn_mp3_decode_frame_f32`, `rhn_mp3_decode_frame_pcm16`, `rhn_mp3_decode_stream_f32`, `rhn_mp3_decode_stream_pcm16`):**
  - Caller-owned `Mp3Decoder` state struct holds the `511 B` bit reservoir, IMDCT overlap buffers, 32-band QMF polyphase synthesis FIFO, and per-frame scratch workspace — zero heap allocation and `<= 4 KiB` call-graph stack.
  - Complete Layer III pipeline: strictly bounds-proved bit reservoir (`main_data_begin` underflow protection, cleared on CRC/side-info/Huffman rejection to prevent stale-byte desynchronization), MPEG-1 & MPEG-2/2.5 side info and scalefactors (`scfsi` granule reuse, `subblock_gain`, ISO 13818-3 `preflag` & mixed-block region boundaries), all 32 ISO Huffman tables + atomic `count1` quad decoding (rejecting forbidden tables `4`/`14` and bitstream overruns), zero-`libm` `x^(4/3)` requantization, Mid-Side and Intensity Stereo (MPEG-1 and MPEG-2/2.5), short-block reordering, alias-reduction butterflies, fast 36-pt / 12-pt IMDCT + windowing + overlap-add, and 32-band polyphase QMF synthesis outputting interleaved `float` (nominal `[-1.0, +1.0]`, unclamped, matching `ffmpeg mp3float`) or `int16_t` (clamped `[-32768, 32767]`, pure-integer IEEE-754 rounding without `libm`).
  - Stream APIs enforce consistent sample rate and channel count across frames (`ERR_FORMAT_CHANGED` on mid-stream format switches), reject mid-file zero runs while accepting clean trailing zero padding, and zero any partial PCM written to caller buffers before returning an error.

## Scope, Limits & `--checked-exports` Contract

- Strict Layer III framing: free-format streams (bitrate index `0`) are unsupported (`ERR_INVALID_SYNC`), and stream APIs decode contiguous frame sequences without skipping arbitrary non-ID3 junk bytes (callers needing lossy resync can drive `rhn_mp3_parse_frame_header` + `rhn_mp3_decode_frame_*` directly).
- Input MP3 streams are bounded at **256 MiB** (`268,435,456` B), `1..2` channels, up to `1,152` samples per channel per frame (`2,304` interleaved samples for stereo), and up to `16,777,216` frames per stream.
- All `export c` entry points ship with `--checked-exports` `*_checked` boundary wrappers validating non-null pointers, alignment, and `noalias` non-overlap. Callers must check both `status == RHENIUM_CHECKED_OK` and `*out_result == 0`.

## Build, Certify & Test

Requires GNU Make 4.3+ (grouped targets `&:`).

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License & Attribution

Original Rhenium code is dual-licensed under `Apache-2.0 OR MIT` (`Copyright (c) 2026 Stanislav Pidhorskyi <stpidhorskyi@gmail.com>`), with effective SPDX expression `(Apache-2.0 OR MIT) AND CC0-1.0`.

Compact ISO/IEC 11172-3 / 13818-3 Layer III Huffman lookup tables, scalefactor band width tables, factored Lee IMDCT36/12 transforms, and 32-band polyphase QMF synthesis coefficients in `mp3_decoder.rhn` are adapted from [`minimp3`](https://github.com/lieff/minimp3) (dedicated to the public domain under [CC0-1.0 Universal](https://creativecommons.org/publicdomain/zero/1.0/)).
