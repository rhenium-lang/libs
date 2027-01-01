# Verified Ogg Vorbis I Audio Decoder (`vorbis`)

Zero-`unsafe`, zero-allocation, zero-`libm` Xiph Ogg Vorbis I 1.0 audio decoder (`vorbis.decoder`), importing `ogg.stream` (`../ogg/ifaces`) for RFC 3533 container demuxing and header inspection.

Memory, bounds, arithmetic, aliasing, and loop-termination safety are statically certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, **3,223/3,223** elementary kernel-checked obligations, `domain_step=0`, zero libc/libm/runtime undefined symbols, zero trap instructions, `<= 4,096 B` call-graph stack budget). Differential conformance is verified against `ffmpeg` (`libvorbis` / `vorbis`) across mono, stereo, and 5.1 surround streams, 44.1 kHz and 48 kHz sample rates, qualities `-q:a 1..8`, and sharp short/long block transitions (exact frame-count parity, RMS error `< 4e-8`, correlation `1.00000000`).

## Module: `vorbis.decoder` (`vorbis_decoder.rhn`)

### Header Pipeline (`vorbis_init`, `vorbis_decode_header`, `vorbis_get_info`)
- **Identification (`\x01vorbis`):** enforces version `0`, `1..8` channels, nonzero sample rate, `blocksize_0 <= blocksize_1` in `{64, 128, 256, 512, 1024, 2048, 4096, 8192}`, and framing flag.
- **Comment (`\x03vorbis`):** strictly enforces vendor/comment string bounds and trailing framing bit.
- **Setup (`\x05vorbis`):**
  - **Codebooks (`1..256`):** sparse, dense, and ordered length lists; exact Vorbis I §3.2.1 prefix-tree construction into a fixed 65,536-node trie with both marker-table and exact `u64` Kraft-sum rejection of oversubscribed and undersubscribed trees; Errata 20150226 single-entry length-1 acceptance of both `0` and `1` bits; `lookup_type` `0`, `1` (implicit integer lattice root, computed on the fly), and `2` (explicit value list) with upper-exponent-clamped `float32_unpack` (preventing non-finite `float32` output).
  - **Time-Domain Transforms:** verifies all entries are `0`.
  - **Floor 1 (`1..64`):** partition classes, subclasses, master/subclass codebook bounds, hard `<= 65` `x_list` cap, strict `x_list` uniqueness (preventing `render_point`/`render_line` division-by-zero), and precomputed neighbors and sorted indices. (Legacy Floor 0 is rejected with `ERR_UNSUPPORTED_FORMAT`.)
  - **Residues (`1..64`):** Formats `0`, `1`, and `2` with `begin <= end`, `1 <= part_size <= 65536`, `classifications <= 64`, `classifications^classbook_dim <= entries` (§8.6.1), scalar classbook (`1 <= dim <= 64`), and VQ stage books (`dim <= part_size`; 0-used-entry stage books are skipped cleanly at decode time).
  - **Mappings (`1..64`) & Modes (`1..64`):** submap muxing, polar coupling pairs enforcing `magnitude != angle` and in-range channels, reserved zero bits, `windowtype == 0`, `transformtype == 0`, and trailing framing bit.

### Audio Synthesis & Ogg Stream Decoding
- **Packet API (`vorbis_decode_packet_f32`, `vorbis_decode_packet_pcm16`):**
  - Mode & short/long window selection, Floor 1 piecewise-linear synthesis + `FLOOR1_fromdB_LOOKUP`, Residue 0/1/2 VQ decoding (with spec-compliant EOP truncation handling), reverse-order inverse polar channel coupling, Floor × Residue dot product, pure-Rhenium `float64` O(N log N) radix-2 FFT-IMDCT (power-of-2 `64..8192`, zero `libm`), precomputed Vorbis slope windowing, overlap-add, and pure-integer IEEE-754 F32-to-PCM16 rounding.
  - Multi-channel output follows native Xiph Vorbis I §4.3.9 channel ordering (for 6 channels / 5.1: `FL, FC, FR, RL, RR, LFE`).
  - Output buffer length is validated atomically before mutating overlap state.
- **Full Ogg Stream API (`vorbis_decode_ogg_f32`, `vorbis_decode_ogg_pcm16`):**
  - Demuxes Ogg pages via `ogg.stream.OggDemuxer` into caller-provided `pkt_scratch`, decodes all three headers and audio packets (up to `16,777,216` packets; returns `ERR_INPUT_TOO_LARGE` rather than truncating if exceeded), and discards undecodable mid-stream audio packets per Vorbis I §4.3.1.
  - Applies Vorbis I Appendix A.2 granule trimming: positive initial granule offsets, negative-start leading sample discard on non-EOS first audio pages, nil (0-segment) EOS page granule fallback, and `libvorbis`-style clamping of backdated EOS granules to at most the final packet's frame count.
  - Signals chained Ogg bitstreams via `ERR_CHAINED_STREAM` (`+1`) with `out_info.bytes_consumed` pointing at the exact start of the next link so callers can decode links with differing sample rates or channel counts.

## Workspace & C ABI Contract

- `VorbisDecoder` is a caller-owned workspace struct (~1.45 MiB) holding setup tables, the 65,536-node Huffman trie pool, 65,536-float VQ pool, precomputed slope windows, overlap-add buffers, and FFT/synthesis scratch buffers. Allocate it statically or on the heap in C (`malloc(sizeof(VorbisDecoder))`); `vorbis.decoder` performs zero heap allocations and keeps its call-graph stack within `<= 4,096 B`.
- Individual packets are capped at **16 MiB** (`16,777,216` B); Ogg streams are capped at **256 MiB** (`268,435,456` B).
- Whole-file decode output buffers require up to `blocksize_1 / 2` (at most `4,096`) frames × `channels` of headroom above the final trimmed granule count to accommodate untrimmed leading/EOS packets before trimming.
- All `export c` functions (`rhn_vorbis_*`) ship with `--checked-exports` `*_checked` wrappers checking non-null pointers, alignment, and `noalias` non-overlap. Callers must check both `status == RHENIUM_CHECKED_OK` and `*out_result == 0` (or `1` for `ERR_CHAINED_STREAM`).

## Build, Certify & Test

Requires GNU Make 4.3+ (grouped targets `&:`) and sibling `../ogg`.

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## Licensing & Xiph.Org Foundation BSD-3-Clause Notice

This Rhenium implementation is dual-licensed under `Apache-2.0 OR MIT` (`Copyright (c) 2026 Stanislav Pidhorskyi <stpidhorskyi@gmail.com>`).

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
