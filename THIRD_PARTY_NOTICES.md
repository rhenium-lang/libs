# Third-Party Notices

Original Rhenium code in `rhenium-lang/libs` is dual-licensed under Apache-2.0 OR MIT (see [LICENSE-APACHE](LICENSE-APACHE) and [LICENSE-MIT](LICENSE-MIT)).

The DEFLATE encoder module (`zlib/zlib_deflate.rhn`) is a translated and modified adaptation derived from upstream **zlib 1.2.11** (`deflate.c` and `trees.c`), and retains the upstream zlib license notice and altered-source attribution below.

---

## Derived Source Attributions

### zlib 1.2.11 (`zlib/zlib_deflate.rhn`)

- **Upstream project:** [https://www.zlib.net/](https://www.zlib.net/)
- **Upstream version:** 1.2.11 (January 15, 2017)
- **Altered-source notice:** `zlib/zlib_deflate.rhn` is an altered Rhenium port of zlib 1.2.11's `deflate.c` (hash-chain LZ77 matcher and level configuration table) and `trees.c` (Huffman tree construction, bit-length limiting, and block flushing), rewritten in statically verified Rhenium with explicit SIMD match extension, optional `--cfg fast_encode` presets, and static safety proofs. It is **not** the original C `zlib` software.
- **License:** zlib License (verbatim notice below, preserved unaltered per clause 3):

```text
Copyright (C) 1995-2017 Jean-loup Gailly and Mark Adler

This software is provided 'as-is', without any express or implied
warranty.  In no event will the authors be held liable for any damages
arising from the use of this software.

Permission is granted to anyone to use this software for any purpose,
including commercial applications, and to alter it and redistribute it
freely, subject to the following restrictions:

1. The origin of this software must not be misrepresented; you must not
   claim that you wrote the original software. If you use this software
   in a product, an acknowledgment in the product documentation would be
   appreciated but is not required.
2. Altered source versions must be plainly marked as such, and must not be
   misrepresented as being the original software.
3. This notice may not be removed or altered from any source distribution.

Jean-loup Gailly        Mark Adler
jloup@gzip.org          madler@alumni.caltech.edu
```

*(Note: `zlib/zlib_checksum.rhn`, `zlib/zlib_inflate.rhn`, `png/png_filters.rhn`, `png/png_codec.rhn`, `crypto/*.rhn`, `webp/*.rhn`, `jpeg/jpeg_codec.rhn`, and `bdelta/*.rhn` are clean-room Rhenium implementations of the public ISO 3309, RFC 1950, RFC 1951, ISO 15948 / RFC 2083, RFC 8439, FIPS 180-4, RFC 2104 / RFC 4231, BLAKE3, RFC 9649, RFC 6386, ITU-T T.81 / JFIF, and `BDLT`/`BDC1` specifications.)*

### Xiph.Org Foundation `libogg` & `libvorbis` Specification / Reference (`ogg/ogg_stream.rhn`, `vorbis/vorbis_decoder.rhn`)

- **Upstream project:** [https://xiph.org/vorbis/](https://xiph.org/vorbis/) (`libogg` / `libvorbis`)
- **Attribution notice:** `ogg/ogg_stream.rhn` and `vorbis/vorbis_decoder.rhn` are pure-Rhenium zero-allocation implementations following the Xiph.Org Foundation RFC 3533 / Vorbis I specifications and BSD-3-Clause `libogg`/`libvorbis` reference algorithms, including the 256-entry `FLOOR1_fromdB_LOOKUP` table.
- **License:** BSD-3-Clause:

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

### minimp3 (`mp3/mp3_decoder.rhn`)

- **Upstream project:** [https://github.com/lieff/minimp3](https://github.com/lieff/minimp3)
- **Usage:** Compact ISO/IEC 11172-3 / 13818-3 Layer III Huffman lookup tables, scalefactor band width tables, factored Lee IMDCT36/12 transforms, and 32-band polyphase QMF synthesis filterbank coefficients in `mp3/mp3_decoder.rhn` are adapted from `minimp3` and rewritten in statically verified zero-`unsafe` Rhenium (with ISO 13818-3 fixes for MPEG-2/2.5 mixed-block region boundaries and intensity-stereo right-channel `preflag`).
- **License:** CC0-1.0 Universal (Public Domain Dedication, <https://creativecommons.org/publicdomain/zero/1.0/>).

---

## Test Vector Data Attributions

### Official BLAKE3 Test Vectors (`crypto/test/blake3_official_vectors.h`)

- **Upstream project:** [https://github.com/BLAKE3-team/BLAKE3](https://github.com/BLAKE3-team/BLAKE3) (`test_vectors/test_vectors.json`)
- **Usage:** Static test-vector header compiled only into the `crypto/test/test_crypto.c` verification suite (not linked into `librhenium_crypto.a`).
- **License:** Dual-licensed under CC0-1.0 OR Apache-2.0 (`SPDX-License-Identifier: CC0-1.0 OR Apache-2.0`).

---

## External Test & Benchmark Dependencies (Not Vendored)

The library modules themselves have **zero external third-party C/C++ codec dependencies** (compiled objects link only standard C runtime allocation and memory primitives). The optional differential test and benchmark harnesses link against system-installed reference libraries:

| Component | License | Usage |
| --- | --- | --- |
| **zlib** (`-lz`, `<zlib.h>`) | zlib License | Differential cross-verification and benchmarking in `zlib/test/test_zlib.c`, `png/test/test_png_vs_libpng.c`, and `png/bench/bench_png.c` |
| **libpng** (`-lpng`, `<png.h>`) | libpng License (libpng-2.0) | Differential cross-verification and benchmarking in `png/test/test_png_vs_libpng.c` and `png/bench/bench_png.c` |
| **OpenSSL (`libcrypto`)** (`-lcrypto`, `<openssl/evp.h>`, `<openssl/hmac.h>`, `<openssl/x509.h>`) | Apache-2.0 | Optional differential cross-verification and benchmarking in `crypto/test/test_crypto*.c`, `crypto/bench/bench_crypto.c`, and `asn1/test/test_asn1.c` |
| **libjpeg / libjpeg-turbo** (`-ljpeg` / `libjpeg.so.62`) | IJG / BSD-3-Clause / zlib | Differential cross-verification and encoder interop testing in `jpeg/test/test_jpeg.c` |
| **libwebp** (`libwebp.so.7` via `dlopen`) | BSD-3-Clause | Optional differential cross-verification in `webp/test/test_webp.c` |
| **FFmpeg** (`ffmpeg` CLI) | LGPL-2.1+ / GPL-2.0+ | Optional reference bitstream generation and differential audio/image testing in `ogg/test/test_ogg.c`, `vorbis/test/test_vorbis.c`, `flac/test/test_flac.c`, `mp3/test/test_mp3.c`, `webp/test/test_webp.c`, and `jpeg/test/test_jpeg.c` |
