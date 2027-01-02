# Third-Party Notices

Original Rhenium code in `rhenium-lang/libs` is dual-licensed under **Apache-2.0 OR MIT** (`Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors`; see [LICENSE-APACHE](LICENSE-APACHE) and [LICENSE-MIT](LICENSE-MIT)).

Where modules in `rhenium-lang/libs` port upstream code, adapt fixed-point routines or specification tables, or draw from the algorithms, data structures, or designs of permissive upstream reference implementations, the corresponding upstream copyright and license notices are preserved below and referenced inline in the `.rhn` source files. All upstream licenses collected here (`Zlib`, `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `IJG`, `libpng-2.0`, `CC0-1.0`) are permissive and compatible with `Apache-2.0 OR MIT`.

---

## Direct Ports, Lineage & Adapted Reference Tables

### 1. zlib 1.2.11 (`zlib/zlib_deflate.rhn`, `zlib/zlib_inflate.rhn`, `zlib/zlib_inflate_v2.rhn`, `zlib/zlib_deflate_v2.rhn`)

- **Upstream project:** [https://www.zlib.net/](https://www.zlib.net/)
- **Upstream version:** 1.2.11 (January 15, 2017)
- **Effective SPDX:** `(Apache-2.0 OR MIT) AND Zlib` (`zlib_deflate.rhn`); `(Apache-2.0 OR MIT) AND MIT AND Zlib` (`zlib_inflate.rhn`, `zlib_inflate_v2.rhn`, `zlib_deflate_v2.rhn`)
- **Altered-source notice:** `zlib/zlib_deflate.rhn` is an altered Rhenium port of zlib 1.2.11's `deflate.c` (hash-chain LZ77 matcher and level configuration table) and `trees.c` (Huffman tree construction, bit-length limiting, and block flushing), rewritten in statically verified Rhenium with explicit SIMD match extension, optional `--cfg fast_encode` presets, and static safety proofs. It is **not** the original C `zlib` software. `zlib_inflate_v2.rhn` and `zlib_deflate_v2.rhn` also retain the zlib notice inline alongside `libdeflate`, while `zlib_inflate.rhn` carries an attribution pointer to this file.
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

### 2. Joseph Adams `bdelta` (`bdelta/bdelta_codec.rhn`, `bdelta/bdelta_range.rhn`)

- **Upstream lineage:** Original 2011 MIT-licensed `bdelta` by Joseph Adams
- **Effective SPDX:** `(Apache-2.0 OR MIT) AND MIT`
- **Provenance notice:** `bdelta/bdelta_codec.rhn` and `bdelta/bdelta_range.rhn` are a verified pure-Rhenium port of Stanislav Pidhorskyi's modified C++ `bdelta` library (`BDLT` v1 / `BDC1` / Q11 adaptive binary range + LZMA-lite codec), carrying lineage from Joseph Adams' original 2011 MIT-licensed `bdelta`.
- **License:** MIT License (verbatim notice preserved below and inline in `bdelta/*.rhn`):

```text
Copyright (C) 2011 Joseph Adams <joeyadams3.14159@gmail.com>

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

### 3. Independent JPEG Group `libjpeg` & `libjpeg-turbo` (`jpeg/jpeg_codec.rhn`)

- **Upstream projects:** [https://www.ijg.org/](https://www.ijg.org/) (`libjpeg`) and [https://libjpeg-turbo.org/](https://libjpeg-turbo.org/) (`libjpeg-turbo`)
- **Effective SPDX:** `(Apache-2.0 OR MIT) AND IJG AND BSD-3-Clause AND Zlib`
- **Attribution notice:** This software is based in part on the work of the Independent JPEG Group. The 13-bit fixed-point Loeffler 8×8 integer IDCT/FDCT scaling constants, butterfly structure, column-first pass order, colorspace precedence (including CMYK/YCCK), fancy triangle chroma upsampling, and Huffman/arithmetic decoding conventions in `jpeg/jpeg_codec.rhn` follow IJG's `jidctint.c` / `jfdctint.c` / `jdarith.c` and `libjpeg-turbo` reference formulations alongside ITU-T T.81 Annex D/K tables. Per IJG Condition (1), the [`README.ijg`](jpeg/README.ijg) distributed with `libjpeg-turbo` 3.1.0 (which preserves IJG's copyright and no-warranty notice unaltered) is included unmodified.
- **Licenses:**

#### Independent JPEG Group (IJG) License

```text
The authors make NO WARRANTY or representation, either express or implied,
with respect to this software, its quality, accuracy, merchantability, or
fitness for a particular purpose.  This software is provided "AS IS", and you,
its user, assume the entire risk as to its quality and accuracy.

This software is copyright (C) 1991-2020, Thomas G. Lane, Guido Vollbeding.
All Rights Reserved except as specified below.

Permission is hereby granted to use, copy, modify, and distribute this
software (or portions thereof) for any purpose, without fee, subject to these
conditions:
(1) If any part of the source code for this software is distributed, then this
README file must be included, with this copyright and no-warranty notice
unaltered; and any additions, deletions, or changes to the original files
must be clearly indicated in accompanying documentation.
(2) If only executable code is distributed, then the accompanying
documentation must state that "this software is based in part on the work of
the Independent JPEG Group".
(3) Permission for use of this software is granted only if the user accepts
full responsibility for any undesirable consequences; the authors accept
NO LIABILITY for damages of any kind.

These conditions apply to any software derived from or based on the IJG code,
not just to the unmodified library.  If you use our work, you ought to
acknowledge us.

Permission is NOT granted for the use of any IJG author's name or company name
in advertising or publicity relating to this software or products derived from
it.  This software may be referred to only as "the Independent JPEG Group's
software".

We specifically permit and encourage the use of this software as the basis of
commercial products, provided that all warranty or liability claims are
assumed by the product vendor.
```

#### `libjpeg-turbo` Modified (3-Clause) BSD License

```text
Copyright (C) 2009-2024 D. R. Commander.  All Rights Reserved.
Copyright (C) 2015 Viktor Szathmáry.  All Rights Reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

- Redistributions of source code must retain the above copyright notice,
  this list of conditions and the following disclaimer.
- Redistributions in binary form must reproduce the above copyright notice,
  this list of conditions and the following disclaimer in the documentation
  and/or other materials provided with the distribution.
- Neither the name of the libjpeg-turbo Project nor the names of its
  contributors may be used to endorse or promote products derived from this
  software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS",
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED.  IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS BE
LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.
```

#### `libjpeg-turbo` SIMD Extensions (zlib License)

```text
Copyright (C) 1999-2006, MIYASAKA Masaru.
Copyright (C) 2009-2024, D. R. Commander.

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
```

### 4. Xiph.Org Foundation `libogg`, `libvorbis` & `libFLAC` (`ogg/ogg_stream.rhn`, `vorbis/vorbis_decoder.rhn`, `flac/flac_meta.rhn`, `flac/flac_decoder.rhn`, `flac/flac_encoder.rhn`)

- **Upstream projects:** [https://xiph.org/ogg/](https://xiph.org/ogg/), [https://xiph.org/vorbis/](https://xiph.org/vorbis/), [https://xiph.org/flac/](https://xiph.org/flac/)
- **Effective SPDX:** `(Apache-2.0 OR MIT) AND BSD-3-Clause`
- **Attribution notice:** `ogg/ogg_stream.rhn`, `vorbis/vorbis_decoder.rhn`, `flac/flac_meta.rhn`, `flac/flac_decoder.rhn`, and `flac/flac_encoder.rhn` implement IETF RFC 3533 (Ogg), Vorbis I, and IETF RFC 9639 (FLAC) following the Xiph.Org Foundation `libogg`, `libvorbis` (including the 256-entry `FLOOR1_fromdB_LOOKUP` table), and `libFLAC` reference implementations. Each upstream notice is reproduced verbatim below:

#### `libogg` (`ogg/ogg_stream.rhn` — BSD-3-Clause)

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

#### `libvorbis` (`vorbis/vorbis_decoder.rhn` — BSD-3-Clause)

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

#### `libFLAC` (`flac/flac_meta.rhn`, `flac/flac_decoder.rhn`, `flac/flac_encoder.rhn` — BSD-3-Clause)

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

- Neither the name of the Xiph.Org Foundation nor the names of its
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

### 5. Google Inc. `libwebp` & IETF RFC 6386 / RFC 9649 (`webp/webp_vp8.rhn`, `webp/webp_vp8l.rhn`, `webp/webp_codec.rhn`)

- **Upstream project & specifications:** [https://chromium.googlesource.com/webm/libwebp](https://chromium.googlesource.com/webm/libwebp), [IETF RFC 6386](https://www.rfc-editor.org/rfc/rfc6386) (*VP8 Data Format and Decoding Guide*, November 2011, §20.26), and [IETF RFC 9649](https://www.rfc-editor.org/rfc/rfc9649) (*WebP Image Format*)
- **Effective SPDX:** `(Apache-2.0 OR MIT) AND BSD-3-Clause`
- **Attribution notice:** `webp/webp_vp8.rhn` incorporates the normative VP8 probability, dequantization, zigzag, and coefficient-band tables from RFC 6386 for lossy keyframe decoding and encoding; `webp/webp_vp8l.rhn` and `webp/webp_codec.rhn` implement RFC 9649 (including the §3.6.2.2.1 120-entry 2D distance map, spatial/alpha transforms, `RIFF/WEBP` container, and `ANIM`/`ANMF` non-premultiplied compositing following `libwebp`/`libwebpdemux`). Both Google Inc.'s `libwebp` / RFC 6386 §20.26 BSD-3-Clause notice and the IETF Trust RFC 6386 code-component Revised BSD License notice are reproduced below:

#### Google Inc. `libwebp` & IETF RFC 6386 §20.26 (BSD-3-Clause)

```text
Copyright (c) 2010, 2011, Google Inc.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:

  * Redistributions of source code must retain the above copyright
    notice, this list of conditions and the following disclaimer.

  * Redistributions in binary form must reproduce the above copyright
    notice, this list of conditions and the following disclaimer in
    the documentation and/or other materials provided with the
    distribution.

  * Neither the name of Google nor the names of its contributors may
    be used to endorse or promote products derived from this software
    without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

#### IETF RFC 6386 Code Components (Revised BSD License)

```text
Copyright (c) 2011 IETF Trust and the persons identified as the
document authors.  All rights reserved.

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:

- Redistributions of source code must retain the above copyright notice, this
  list of conditions and the following disclaimer.
- Redistributions in binary form must reproduce the above copyright notice, this
  list of conditions and the following disclaimer in the documentation and/or
  other materials provided with the distribution.
- Neither the name of Internet Society, IETF or IETF Trust, nor the names of
  specific contributors, may be used to endorse or promote products derived from
  this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

#### IETF RFC 9649 Code Components (`webp/webp_vp8l.rhn`, `webp/webp_codec.rhn` — Revised BSD License)

```text
Copyright (c) 2024 IETF Trust and the persons identified as authors of
the code.  All rights reserved.

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:

- Redistributions of source code must retain the above copyright notice, this
  list of conditions and the following disclaimer.
- Redistributions in binary form must reproduce the above copyright notice, this
  list of conditions and the following disclaimer in the documentation and/or
  other materials provided with the distribution.
- Neither the name of Internet Society, IETF or IETF Trust, nor the names of
  specific contributors, may be used to endorse or promote products derived from
  this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### 6. IETF RFC 7541 HPACK Code Components (`hpack/hpack_codec.rhn`)

- **Specification:** [IETF RFC 7541](https://www.rfc-editor.org/rfc/rfc7541) (*HPACK: Header Compression for HTTP/2*, May 2015, Appendix A Static Table & Appendix B Huffman Code)
- **Effective SPDX:** `(Apache-2.0 OR MIT) AND BSD-3-Clause`
- **Attribution notice:** `hpack/hpack_codec.rhn` embeds the 61-entry RFC 7541 Appendix A static header table and 256-symbol Appendix B canonical Huffman code table under the IETF Trust Legal Provisions Revised BSD License (referred to as "Simplified BSD License" in RFC 7541's boilerplate):

```text
Copyright (c) 2015 IETF Trust and the persons identified as authors of
the code.  All rights reserved.

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:

- Redistributions of source code must retain the above copyright notice, this
  list of conditions and the following disclaimer.
- Redistributions in binary form must reproduce the above copyright notice, this
  list of conditions and the following disclaimer in the documentation and/or
  other materials provided with the distribution.
- Neither the name of Internet Society, IETF or IETF Trust, nor the names of
  specific contributors, may be used to endorse or promote products derived from
  this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### 7. `minimp3` (`mp3/mp3_decoder.rhn`)

- **Upstream project:** [https://github.com/lieff/minimp3](https://github.com/lieff/minimp3)
- **Effective SPDX:** `(Apache-2.0 OR MIT) AND CC0-1.0`
- **Attribution notice:** Compact ISO/IEC 11172-3 / 13818-3 Layer III Huffman lookup tables, scalefactor band width tables, factored Lee IMDCT36/12 transforms, and 32-band polyphase QMF synthesis filterbank coefficients in `mp3/mp3_decoder.rhn` are adapted from `minimp3` and rewritten in statically verified zero-`unsafe` Rhenium (with ISO 13818-3 fixes for MPEG-2/2.5 mixed-block region boundaries and intensity-stereo right-channel `preflag`).
- **License:** CC0-1.0 Universal (Public Domain Dedication, <https://creativecommons.org/publicdomain/zero/1.0/>).

---

## Algorithm & Specification Reference Notices

The following libraries implement public specifications or published algorithms whose designs correspond to permissive upstream reference implementations. Their upstream copyright and license notices are preserved below.

### 8. Eric Biggers `libdeflate` (`zlib/zlib_inflate.rhn`, `zlib/zlib_inflate_v2.rhn`, `zlib/zlib_deflate_v2.rhn`)

- **Upstream project:** [https://github.com/ebiggers/libdeflate](https://github.com/ebiggers/libdeflate)
- **Effective SPDX:** `(Apache-2.0 OR MIT) AND MIT AND Zlib`
- **Attribution notice:** Predecoded primary/subtable Huffman lookup table dispatch, branchless bitbuffer refill, degenerate 1-bit tree handling, and fast deflate matcher/encoder techniques in `zlib_inflate.rhn`, `zlib_inflate_v2.rhn`, and `zlib_deflate_v2.rhn` draw from Eric Biggers' `libdeflate`.
- **License:** MIT License:

```text
Copyright 2016 Eric Biggers
Copyright 2024 Google LLC

Permission is hereby granted, free of charge, to any person
obtaining a copy of this software and associated documentation
files (the "Software"), to deal in the Software without
restriction, including without limitation the rights to use,
copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the
Software is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES
OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT
HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
OTHER DEALINGS IN THE SOFTWARE.
```

### 9. Daniel Lemire & Contributors `fast_float` (`decimal/decimal_f64.rhn`)

- **Upstream project & papers:** [https://github.com/fastfloat/fast_float](https://github.com/fastfloat/fast_float); Daniel Lemire, *"Number Parsing at a Gigabyte per Second"*, Software: Practice and Experience 51(8), 2021; William D. Clinger, *"How to Read Floating Point Numbers Accurately"*, PLDI 1990.
- **Effective SPDX:** `Apache-2.0 OR MIT`
- **Attribution notice:** The Eisel-Lemire 128-bit power-of-5 fast path, power-of-5 table design, and exact multi-precision fallback in `decimal/decimal_f64.rhn` draw from `fast_float` and Daniel Lemire's published algorithm.
- **License:** Upstream `fast_float` is multi-licensed (Apache-2.0 / MIT / BSL-1.0); attributed here under Apache-2.0 (see [LICENSE-APACHE](LICENSE-APACHE)) and MIT:

```text
Copyright (c) 2021 The fast_float authors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### 10. Daniel Lemire, Geoff Langdale & Contributors `simdjson` (`json/codec.rhn`, `json/string.rhn`, `json/number.rhn`, `json_pull/json_pull.rhn`)

- **Upstream project & papers:** [https://github.com/simdjson/simdjson](https://github.com/simdjson/simdjson); Geoff Langdale & Daniel Lemire, *"Parsing Gigabytes of JSON per Second"*, VLDB Journal 2019; John Keiser & Daniel Lemire, *"Validating UTF-8 In Less Than One Instruction Per Byte"*, 2020.
- **Effective SPDX:** `Apache-2.0 OR MIT`
- **Attribution notice:** Two-stage 64-byte AVX2+PCLMUL structural-tape indexing and 3-table `vpshufb` UTF-8 validation in `json/codec.rhn` and `json_pull/json_pull.rhn`, speculative 32-byte SIMD string scanning and unescaping in `json/codec.rhn` and `json/string.rhn`, and SWAR 8-byte decimal digit parsing in `json/codec.rhn` and `json/number.rhn` follow algorithms from `simdjson`.
- **License:** Dual-licensed under Apache-2.0 (see [LICENSE-APACHE](LICENSE-APACHE)) or MIT:

```text
Copyright 2018-2024 The simdjson authors (Daniel Lemire, Geoff Langdale, John Keiser, and contributors)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### 11. Yann Collet `lz4` & `xxHash` (`lz4/lz4_block.rhn`, `lz4/lz4_frame.rhn`, `hash/xxh64.rhn`)

- **Upstream projects:** [https://github.com/lz4/lz4](https://github.com/lz4/lz4) and [https://github.com/Cyan4973/xxHash](https://github.com/Cyan4973/xxHash)
- **Effective SPDX:** `(Apache-2.0 OR MIT) AND BSD-2-Clause`
- **Attribution notice:** `lz4/lz4_block.rhn`, `lz4/lz4_frame.rhn`, and `hash/xxh64.rhn` implement Yann Collet's LZ4 Block/Frame v1.6.4 and xxHash32/xxHash64 specifications and fast hash/match techniques.

#### `lz4` (`lz4/lz4_block.rhn`, `lz4/lz4_frame.rhn` — BSD-2-Clause)

```text
Copyright (c) 2011-2020, Yann Collet
All rights reserved.

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:

* Redistributions of source code must retain the above copyright notice, this
  list of conditions and the following disclaimer.

* Redistributions in binary form must reproduce the above copyright notice, this
  list of conditions and the following disclaimer in the documentation and/or
  other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

#### `xxHash` (`hash/xxh64.rhn`, `lz4/lz4_frame.rhn` — BSD-2-Clause)

```text
Copyright (c) 2012-2021 Yann Collet
All rights reserved.

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:

* Redistributions of source code must retain the above copyright notice, this
  list of conditions and the following disclaimer.

* Redistributions in binary form must reproduce the above copyright notice, this
  list of conditions and the following disclaimer in the documentation and/or
  other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### 12. PNG Reference Library `libpng` (`png/png_filters.rhn`, `png/png_codec.rhn`)

- **Upstream project:** [http://www.libpng.org/pub/png/libpng.html](http://www.libpng.org/pub/png/libpng.html)
- **Effective SPDX:** `(Apache-2.0 OR MIT) AND libpng-2.0`
- **Attribution notice:** `png/png_filters.rhn` and `png/png_codec.rhn` implement ISO 15948 / RFC 2083 PNG encoding and decoding with `libpng`-compatible minimum-SAD adaptive filter selection and 8192-byte IDAT chunk framing conventions.
- **License:** PNG Reference Library License version 2 (`libpng-2.0`):

```text
PNG Reference Library License version 2
---------------------------------------

 * Copyright (c) 1995-2024 The PNG Reference Library Authors.
 * Copyright (c) 2018-2024 Cosmin Truta.
 * Copyright (c) 2000-2002, 2004, 2006-2018 Glenn Randers-Pehrson.
 * Copyright (c) 1996-1997 Andreas Dilger.
 * Copyright (c) 1995-1996 Guy Eric Schalnat, Group 42, Inc.

The software is supplied "as is", without warranty of any kind,
express or implied, including, without limitation, the warranties
of merchantability, fitness for a particular purpose, title, and
non-infringement.  In no event shall the Copyright owners, or
anyone distributing the software, be liable for any damages or
other liability, whether in contract, tort or otherwise, arising
from, out of, or in connection with the software, or the use or
other dealings in the software, even if advised of the possibility
of such damage.

Permission is hereby granted to use, copy, modify, and distribute
this software, or portions hereof, for any purpose, without fee,
subject to the following restrictions:

 1. The origin of this software must not be misrepresented; you
    must not claim that you wrote the original software.  If you
    use this software in a product, an acknowledgment in the product
    documentation would be appreciated, but is not required.

 2. Altered source versions must be plainly marked as such, and must
    not be misrepresented as being the original software.

 3. This Copyright notice may not be removed or altered from any
    source or altered source distribution.
```

### 13. Google Inc. `snappy` (`snappy/snappy_codec.rhn`)

- **Upstream project:** [https://github.com/google/snappy](https://github.com/google/snappy)
- **Effective SPDX:** `(Apache-2.0 OR MIT) AND BSD-3-Clause`
- **Attribution notice:** `snappy/snappy_codec.rhn` implements Google's Snappy block and framing format (`format_description.txt` / `framing_format.txt`) and hash-table compression algorithm.
- **License:** BSD-3-Clause:

```text
Copyright 2011, Google Inc.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

    * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
    * Neither the name of Google Inc. nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### 14. Dominic Szablewski `qoi` (`qoi/qoi.rhn`)

- **Upstream project:** [https://github.com/phoboslab/qoi](https://github.com/phoboslab/qoi)
- **Effective SPDX:** `(Apache-2.0 OR MIT) AND MIT`
- **Attribution notice:** `qoi/qoi.rhn` implements Dominic Szablewski's QOI (Quite OK Image) v1.0 format specification and encoding/decoding algorithm.
- **License:** MIT License:

```text
Copyright (c) 2021, Dominic Szablewski - https://phoboslab.org

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### 15. Google / Russ Cox `RE2` & Thompson NFA (`regex/regex_nfa.rhn`)

- **Upstream project & literature:** [https://github.com/google/re2](https://github.com/google/re2); Ken Thompson, *"Regular Expression Search Algorithm"*, CACM 1968; Russ Cox, *"Regular Expression Matching: the Virtual Machine Approach"*, 2009.
- **Effective SPDX:** `(Apache-2.0 OR MIT) AND BSD-3-Clause`
- **Attribution notice:** `regex/regex_nfa.rhn` implements a linear-time Thompson NFA / PikeVM regex engine drawing on Ken Thompson (1968) and Russ Cox / Google `RE2`.
- **License:** BSD-3-Clause:

```text
Copyright (c) 2009 The RE2 Authors. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google Inc. nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### 16. Cryptography & Keyed Hashing (`crypto/*`, `hash/siphash.rhn`, `collections/lru.rhn`)

- **BLAKE3 (`crypto/blake3.rhn` & `crypto/test/blake3_official_vectors.h`):**
  - **Upstream project:** [https://github.com/BLAKE3-team/BLAKE3](https://github.com/BLAKE3-team/BLAKE3) (Jack O'Connor, Jean-Philippe Aumasson, Samuel Neves, Zooko Wilcox-O'Hearn).
  - **Effective SPDX:** `(Apache-2.0 OR MIT) AND (CC0-1.0 OR Apache-2.0)` (`crypto/blake3.rhn`); `CC0-1.0 OR Apache-2.0` (`crypto/test/blake3_official_vectors.h`, compiled only into `crypto/test/test_crypto.c`, not linked into `librhenium_crypto.a`).
  - **License:** Dual-licensed under CC0-1.0 Universal (<https://creativecommons.org/publicdomain/zero/1.0/>) OR Apache-2.0 (see [LICENSE-APACHE](LICENSE-APACHE)).
- **Curve25519 / X25519, Ed25519, ChaCha20, Poly1305 (`crypto/x25519.rhn`, `crypto/ed25519.rhn`, `crypto/chacha20_poly1305.rhn`):**
  - **Authors & specifications:** Daniel J. Bernstein (Curve25519, ChaCha20, Poly1305; and with Niels Duif, Tanja Lange, Peter Schwabe, Bo-Yin Yang for Ed25519); IETF RFC 7748, RFC 8032, and RFC 8439.
  - **License:** Upstream reference algorithms/implementations (SUPERCOP/Ref10/NaCl) are placed in the Public Domain.
- **SipHash (`hash/siphash.rhn`, `collections/lru.rhn`):**
  - **Specification & reference:** [https://github.com/veorq/SipHash](https://github.com/veorq/SipHash) (Jean-Philippe Aumasson & Daniel J. Bernstein, 2012; reference C implementation dedicated under CC0-1.0).
  - **Effective SPDX:** `Apache-2.0 OR MIT`.
- **Bitsliced AES-GCM (`crypto/aes_gcm.rhn`):**
  - **Standards & papers:** NIST FIPS 197 & SP 800-38D; tower-field GF(((2^2)^2)^2) algebraic S-box formulation following Canright (CHES 2005), Boyar & Peralta (2010), and Käsper & Schwabe (CHES 2009).

### 17. Wojciech Muła, Alfred Klomp & Daniel Lemire `fastbase64` (`base/base64.rhn`)

- **Upstream project & paper:** [https://github.com/lemire/fastbase64](https://github.com/lemire/fastbase64) / [https://github.com/aklomp/base64](https://github.com/aklomp/base64); Wojciech Muła & Daniel Lemire, *"Faster Base64 Encoding and Decoding using AVX2 Instructions"*, ACM TWEB 2018.
- **Effective SPDX:** `(Apache-2.0 OR MIT) AND BSD-2-Clause`
- **Attribution notice:** Portable 16-byte SIMD Base64 lane-reordering encode/decode paths in `base/base64.rhn` draw from Wojciech Muła & Daniel Lemire's SIMD Base64 algorithm.
- **License:** BSD-2-Clause:

```text
Copyright (c) 2015-2016, Wojciech Muła, Alfred Klomp,  Daniel Lemire
(Unless otherwise stated in the source code)
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

1. Redistributions of source code must retain the above copyright
   notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### 18. Howard Hinnant Civil-Calendar Algorithms (`time/time_rfc3339.rhn`)

- **Upstream reference:** Howard Hinnant, [`chrono`-Compatible Low-Level Date Algorithms](https://howardhinnant.github.io/date_algorithms.html) (`days_from_civil` / `civil_from_days`).
- **Effective SPDX:** `(Apache-2.0 OR MIT) AND MIT`
- **Attribution notice:** Proleptic Gregorian civil-calendar conversions in `time/time_rfc3339.rhn` draw from Howard Hinnant's published civil-calendar decomposition (placed in the public domain and also distributed under the MIT License in Howard Hinnant's `date` library):

```text
Copyright (c) 2015-2021 Howard Hinnant

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

*(Note: `collections/bloom.rhn` also references Daniel Lemire's published fast range reduction algorithm, "Fast Random Integer Generation in an Interval", ACM TOMACS 2019.)*

---

## Test Vector Attributions

The test suites below embed official specification or reference test vectors. These files are compiled only into test binaries and are never linked into any library archive (`.a`).

### 19. BIP-173 & BIP-350 Test Vectors (`bech32/test/test_bech32.c`)

- **Specifications:** [BIP-173](https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki) (*Base32 address format for native v0-16 witness outputs*, Pieter Wuille & Greg Maxwell, 2017) and [BIP-350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki) (*Bech32m format for v1+ witness addresses*, Pieter Wuille, 2020)
- **Effective SPDX (`bech32/test/test_bech32.c`):** `(Apache-2.0 OR MIT) AND BSD-2-Clause AND MIT`
- **License:** BSD-2-Clause:

#### BIP-173

```text
Copyright (c) 2017 Pieter Wuille, Greg Maxwell

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

#### BIP-350

```text
Copyright (c) 2020 Pieter Wuille

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### 20. Bitcoin Core Base58 Test Vectors (`bech32/test/test_bech32.c`)

- **Upstream project:** [https://github.com/bitcoin/bitcoin](https://github.com/bitcoin/bitcoin) (`src/test/data/base58_encode_decode.json`)
- **License:** MIT License:

```text
The MIT License (MIT)

Copyright (c) 2009-2027 The Bitcoin Core developers
Copyright (c) 2009-2027 Bitcoin Developers

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```
