# Verified Ogg Vorbis I Audio Decoder (`vorbis`)

Pure-Rhenium, zero-`unsafe`, zero-allocation, zero-`libm` Xiph Ogg Vorbis I 1.0 audio decoder (`vorbis.decoder`), importing `ogg.stream` (`../ogg/ifaces`) for RFC 3533 container demuxing and header inspection.

Memory, bounds, arithmetic, aliasing, and loop-termination safety are statically certified with kernel-only proof certificates (`--no-abort-alloc --verify-translation --checked-exports`, **5,983/5,983** elementary kernel-checked obligations, `domain_step=0`, zero libc/libm/runtime undefined symbols, zero trap instructions, `<= 4,096 B` call-graph stack budget). Differential conformance is verified against `ffmpeg` (`libvorbis` / `vorbis`) across mono, stereo, and 5.1 surround streams, 44.1 kHz and 48 kHz sample rates, qualities `-q:a 1..8`, sharp short/long block transitions, and legacy Vorbis I §6.2 Floor 0 LSP streams (exact frame-count parity, RMS error `< 4e-8` on Floor 1 and relative RMS `< 2e-6` on Floor 0, correlation `1.00000000`).

## Module: `vorbis.decoder` (`vorbis_decoder.rhn`)

### Header Pipeline (`vorbis_init`, `vorbis_decode_header`, `vorbis_get_info`)
- **Identification (`\x01vorbis`):** enforces version `0`, `1..8` channels, nonzero sample rate, `blocksize_0 <= blocksize_1` in `{64, 128, 256, 512, 1024, 2048, 4096, 8192}`, and framing flag.
- **Comment (`\x03vorbis`):** strictly enforces vendor/comment string bounds and trailing framing bit.
- **Setup (`\x05vorbis`):**
  - **Codebooks (`1..256`):** sparse, dense, and ordered length lists; exact Vorbis I §3.2.1 prefix-tree construction into a fixed 65,536-node trie with both marker-table and exact `u64` Kraft-sum rejection of oversubscribed and undersubscribed trees; Errata 20150226 single-entry length-1 acceptance of both `0` and `1` bits; adaptive 1..9-bit direct Huffman lookup LUTs (`huff_lut[65536]`); `lookup_type` `0`, `1`, and `2` VQ unpacking with division-free pre-expanded flat VQ (`vq_flat[131072]`) and overflow-clamped `float32_unpack`.
  - **Time-Domain Transforms:** verifies all entries are `0`.
  - **Floor 0 (§6.2 Bark-Scale LSP, `1..64`):** complete setup parsing (`order`, `rate`, `bark_map_size`, `amplitude_bits`, `amplitude_offset`, `number_of_books`, and validated `book_list`), packet amplitude + VQ LSP decoding (`seq_p` cumulative handling), and pure-Rhenium zero-`libm` Bark-scale `atan`/`cos`/`sqrt`/`exp` §6.2.3 LSP floor curve synthesis.
  - **Floor 1 (`1..64`):** partition classes, subclasses, master/subclass codebook bounds, hard `<= 65` `x_list` cap, strict `x_list` uniqueness (preventing `render_point`/`render_line` division-by-zero), and precomputed neighbors and sorted indices.
  - **Residues (`1..64`):** Formats `0`, `1`, and `2` with `begin <= end`, `1 <= part_size <= 65536`, `classifications <= 64`, `classifications^classbook_dim <= entries` (§8.6.1), scalar classbook (`1 <= dim <= 64`), and VQ stage books (`dim <= part_size`; 0-used-entry stage books are skipped cleanly at decode time).
  - **Mappings (`1..64`) & Modes (`1..64`):** submap muxing, polar coupling pairs enforcing `magnitude != angle` and in-range channels, reserved zero bits, `windowtype == 0`, `transformtype == 0`, and trailing framing bit.

### Audio Synthesis, SIMD Acceleration & Streaming APIs
- **Packet API (`vorbis_decode_packet_f32`, `vorbis_decode_packet_pcm16`):**
  - Fast 64-bit LSB bit-reader (`load_le64` refill), adaptive direct Huffman LUTs, flat division-free VQ decode, Floor 0 LSP / Floor 1 piecewise-linear synthesis + `FLOOR1_fromdB_LOOKUP`, Residue 0/1/2 VQ decoding (with SIMD Residue 2 stereo de-interleave), branchless SIMD (`f32x8` AVX2+FMA / `f32x4` SSE2/NEON) inverse polar stereo coupling, precomputed-twiddle SIMD Radix-4/Radix-2 Float32 FFT-IMDCT (all power-of-2 block sizes `64..8192`, zero `libm`), SIMD Vorbis slope windowing, SIMD stereo overlap-add + interleave, and bit-identical IEEE-754 SIMD F32-to-PCM16 (`vnarrow_sat`).
  - Multi-channel output follows native Xiph Vorbis I §4.3.9 channel ordering (for 6 channels / 5.1: `FL, FC, FR, RL, RR, LFE`).
  - Output buffer length is validated atomically before mutating overlap state.
- **One-Shot Ogg Stream API (`vorbis_decode_ogg_f32`, `vorbis_decode_ogg_pcm16`):**
  - Demuxes Ogg pages via `ogg.stream.OggDemuxer` into caller-provided `pkt_scratch`, decodes all three headers and audio packets (up to `16,777,216` packets; returns `ERR_INPUT_TOO_LARGE` rather than truncating if exceeded), and discards undecodable mid-stream audio packets per Vorbis I §4.3.1.
  - Applies Vorbis I Appendix A.2 granule trimming: positive initial granule offsets, negative-start leading sample discard on non-EOS first audio pages, nil (0-segment) EOS page granule fallback, and clamping of backdated EOS granules to at most the final packet's frame count.
  - Signals chained Ogg bitstreams via `ERR_CHAINED_STREAM` (`+1`) with `out_info.bytes_consumed` pointing at the exact start of the next link so callers can decode links with differing sample rates or channel counts.
- **Incremental Chunk-Streaming API (`VorbisStreamDecoder`):**
  - `vorbis_stream_init`, `vorbis_stream_feed`, `vorbis_stream_set_eof`, `vorbis_stream_get_info`, `vorbis_stream_next_pcm_f32`, and `vorbis_stream_next_pcm_pcm16`.
  - Decodes arbitrarily long (live radio / multi-hour) Ogg Vorbis streams fed in arbitrary small byte chunks (tested down to 1-byte, 17-byte, 256-byte, and 4 KiB chunks) with zero heap allocation, matching one-shot `vorbis_decode_ogg_f32` / `_pcm16` bit-for-bit on the same CPU ISA across Appendix A.2 negative-start/positive-start trims (including long >130-packet first audio pages), nil-EOS trims, multiplexed streams with trailing non-BOS pages, and multi-link chained streams (`ERR_CHAINED_STREAM = 1`, `ERR_NEED_MORE_DATA = 2`, `ERR_EOF = 3`). Note: AVX2+FMA and SSE2/NEON float32 paths may differ in the lowest mantissa bit due to FMA rounding; scalar and SIMD PCM16 conversion use identical IEEE-754 round-to-nearest-even semantics.

## Workspace & C ABI Contract

- `VorbisDecoder` (~2.25 MiB) and `VorbisStreamDecoder` (~3.31 MiB) are caller-owned workspace structs holding setup tables, Huffman trie/LUT pools, flat VQ pools, precomputed slope windows & FFT-IMDCT plans, overlap-add buffers, and (for `VorbisStreamDecoder`) the `OggStreamDemuxer` fixed 64 KiB page staging buffer and 1 MiB pending PCM ring. Allocate them statically or on the heap in C; `vorbis.decoder` performs zero heap allocations and keeps its call-graph stack within `<= 4,096 B`.
- Individual packets are capped at **16 MiB** (`16,777,216` B); one-shot Ogg streams are capped at **256 MiB** (`268,435,456` B, and whole-file output buffers require up to `blocksize_1 / 2` — at most `4,096` — frames × `channels` of headroom before granule trimming); chunk-streaming `VorbisStreamDecoder` supports unbounded stream lengths.
- All `export c` functions (`rhn_vorbis_*` and `rhn_vorbis_stream_*`) ship with `--checked-exports` `*_checked` wrappers checking non-null pointers, alignment, and `noalias` non-overlap. Callers must check both `status == RHENIUM_CHECKED_OK` and `*out_result == 0` (or `1` for `ERR_CHAINED_STREAM`, `2` for `ERR_NEED_MORE_DATA`, `3` for `ERR_EOF`).

## Build, Certify & Test

Requires GNU Make 4.3+ (grouped targets `&:`) and sibling `../ogg`.

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## Licensing & Xiph.Org Foundation BSD-3-Clause Notice

This Rhenium implementation is dual-licensed under `Apache-2.0 OR MIT` (`Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors`), with SPDX expression `(Apache-2.0 OR MIT) AND BSD-3-Clause`.

The decoding algorithms and the 256-entry `FLOOR1_fromdB_LOOKUP` table follow the Xiph.Org Foundation Vorbis I Specification and BSD-3-Clause `libvorbis` reference:

```text
Copyright (c) 2002-2020 Xiph.org Foundation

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
A PARTICULAR PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION
OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```
