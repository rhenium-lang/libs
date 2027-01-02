# Verified RFC 3533 Ogg Container Library (`ogg`)

Zero-`unsafe`, zero-allocation RFC 3533 Ogg container demuxer, atomic page writer, RFC 3533 CRC-32 checksum engine, and stream header inspector for Opus (RFC 7845), Vorbis I, and Ogg FLAC (`ogg.stream`).

Memory, bounds, arithmetic, aliasing, and loop-termination safety are statically certified with kernel-only proof certificates (`--no-abort-alloc --verify-translation --checked-exports`, **1,014/1,014** elementary kernel-checked obligations, `domain_step=0`, empty `nm -u`, zero trap instructions, `<= 4,096 B` call-graph stack budget).

## Module: `ogg.stream` (`ogg_stream.rhn`)

### Page Framing & RFC 3533 CRC-32
- `ogg_crc32` / `ogg_crc32_update`: unreflected MSB-first CRC-32 (`0x04c11db7`, init `0`, no final XOR), total over any byte slice length.
- `ogg_read_page`: validates the `OggS` capture pattern, structure version `0`, reserved header flag bits (`0xF8 == 0`), lacing segment table bounds, payload length (`<= 65,025` B, total page `<= 65,307` B), and page CRC-32 (with bytes `22..25` zeroed).
- `ogg_calc_page_size`, `ogg_write_page`, `ogg_write_page_segments`: validate flags (including rejecting `BOS | CONTINUED`), lacing constraints, and destination capacity atomically before writing, and embed the computed RFC 3533 CRC-32. When `terminate_packet == 0`, `ogg_write_page` requires `payload.len % 255 == 0` (leaving packets open with `255`-byte segments, or emitting a 0-segment nil page when `payload.len == 0`).

### Packet Demuxers (`OggDemuxer` & `OggStreamDemuxer`)
- `ogg_demux_init` / `ogg_demux_init_serial` / `ogg_demux_next_packet`: one-shot demuxer over a complete in-memory buffer locking onto the first BOS page (or explicit `target_serial`), handling multi-packet pages, nil EOS pages, and arbitrary multi-page spanning packets (`255`-byte continuation segments).
- `ogg_stream_init` / `ogg_stream_init_serial` / `ogg_stream_feed` / `ogg_stream_set_eof` / `ogg_stream_next_packet` / `ogg_stream_reset_for_chain` / `ogg_stream_has_buffered_data` / `ogg_stream_advance_to_next_bos`: zero-allocation arbitrary-chunk incremental demuxer (`OggStreamDemuxer`, fixed 64 KiB page staging buffer) decoding unlimited live, multiplexed, or concatenated/chained streams fed in tiny chunks (down to 1 byte at a time) with `ERR_NEED_MORE_DATA` (`2`) flow control and bit-exact parity with one-shot demuxing.

### Stream Header Inspectors
- `ogg_identify_packet`: detects `OpusHead`, `\x01vorbis`, and `\x7fFLAC` BOS packets.
- `ogg_parse_opus_head` / `ogg_parse_opus_tags`: validates RFC 7845 §5.1 `OpusHead` (version major `0`, nonzero channel count, mapping families `0`, `1`, `2`, and `255`; RFC 8486 mapping family `3` demixing matrices and reserved families return `ERR_UNSUPPORTED_STREAM`) and §5.2 `OpusTags` comment lists.
- `ogg_parse_vorbis_packet_type`, `ogg_parse_vorbis_ident`, `ogg_parse_vorbis_comment`: validates Xiph Vorbis I identification (`\x01vorbis`, `version == 0`, `blocksize_0 <= blocksize_1` in `64..8192`, framing bit) and comment (`\x03vorbis`, bounded comments + framing bit) headers.
- `ogg_parse_flac_mapping_header`: validates Xiph Ogg FLAC 1.0 mapping headers (`\x7fFLAC`, version `1.0`, `fLaC` + embedded 34-byte `STREAMINFO`).

## C ABI Limits & `--checked-exports` Contract

- One-shot `OggDemuxer` input buffers are capped at **256 MiB** (`268,435,456` B, covering up to `9,942,054` pages), while incremental `OggStreamDemuxer` supports unbounded chunk-fed streams; `ogg_crc32` and `ogg_crc32_update` are total over any length.
- All `export c` entry points (`rhn_ogg_*`) include `--checked-exports` `*_checked` wrappers checking non-null pointers, alignment, and `noalias` non-overlap. Callers must inspect both `status == RHENIUM_CHECKED_OK` and `*out_result == 0` (or `1` for `ERR_END_OF_STREAM`, `2` for `ERR_NEED_MORE_DATA`).

## Build, Certify & Test

Requires GNU Make 4.3+ (grouped targets `&:`).

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## Licensing & Xiph.Org Foundation BSD-3-Clause Notice

This Rhenium implementation is dual-licensed under `Apache-2.0 OR MIT` (`Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors`), with SPDX expression `(Apache-2.0 OR MIT) AND BSD-3-Clause`.

The framing rules and checksum algorithm implement IETF RFC 3533 (Ogg Encapsulation Format Version 0) and IETF RFC 7845 (Ogg Encapsulation for the Opus Audio Codec), following the Xiph.Org Foundation BSD-3-Clause `libogg` reference:

```text
Copyright (c) 2002, Xiph.org Foundation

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
