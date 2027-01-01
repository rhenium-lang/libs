# Verified Binary Delta & Q11 Range Codec (`bdelta.range`, `bdelta.codec`)

Zero-`unsafe`, zero-allocation binary delta (`BDLT` v1) codec, standalone buffer (`BDC1`) compressor, and Q11 adaptive binary range + LZMA-lite entropy coder written in Rhenium and certified under `--minimal-tcb --no-abort-alloc --verify-translation --checked-exports` (`domain_step=0`).

## Modules & Composed Stack

- **`bdelta.range` (`bdelta_range.rhn`):**
  - Q11 (`PROB_TOTAL = 2048`) adaptive binary range encoder/decoder with normal (`MOVE_BITS = 5`), fast (`FAST_ADAPTATION`, shift 4), and sparse (`SPARSE_CONTEXT`, plateau-breaking) probability updates, canonical shortest-prefix carry termination (1..4 tail bytes), bit-tree and reverse bit-tree coders, and Exp-Golomb length coders.
  - Pure integer Q8 bit-cost transition LUT (16,384 entries, zero `libm` / zero floating-point) driving a lazy-evaluated LZMA-lite compressor/decompressor with caller-owned epoch-reused hash chains (`lzma_compress_ws`, `lzma_decompress`, supporting inputs and outputs up to `512 MiB`).
- **`bdelta.codec` (`bdelta_codec.rhn`):**
  - Composes certified `hash.xxh64` (`../hash`), `lz4.block` (`../lz4`), and `bdelta.range` end-to-end.
  - Exact 40-byte `BDLT` v1 header (`inspect_header`, `write_header`) carrying base/target sizes and `XXH64` integrity digests.
  - All delta strategies: `Identical`, `Append` (`encode_known_append`), `InPlaceXor` (runtime-dispatched AVX2 / 64-bit scalar XOR + zero-run RLE), `General` (hash-chain `COPY`/`ADD` with SIMD match extension), `Raw`, and `Auto` selection.
  - Flat wire encoding (`None`, `Lz4`), stream-split + 4-lane alignment-shuffled XOR wire encoding (`Range+Split` and composable `prepare_split_payload` / `prepare_known_append_split` / `decode_delta_payload` for external outer codecs), and direct syntax-aware Q11 range coders (`GeneralRange` and `XorRange` with MTF repeat lengths, sparse zero-byte contexts, per-lane XOR bit-trees, and order-1 literal bit-trees).
  - Standalone `BDC1` container (`compress_buffer`, `decompress_buffer`) supporting `None`, `Lz4`, and `Range` with automatic uncompressed fallback when a payload does not shrink.
  - Bounded caps: up to `256 MiB` (`MAX_INPUT_SIZE`) base/target/buffer inputs and up to `512 MiB` (`MAX_PATCH_SIZE`) patch and intermediate delta payloads.

## Verification Scope (What Is and Is Not Formally Proved)

- **Formally proved by the `--minimal-tcb` elementary kernel (`domain_step=0`):**
  - Memory safety (every slice, array, hash table, and SIMD vector access statically in bounds), shift-width safety, zero unintended integer overflow/underflow, zero division by zero, loop termination across every encoder, decoder, and range-coder loop, range-coder normalization invariants (`range >= 2^24`, bounded lookahead), and declared output bounds (`out_written <= dst.len`).
- **Translation validation & symbol isolation:**
  - Built with `--verify-translation` and `--checked-exports`.
  - `make verify` replays both `.rhcert` v5 certificates against `rhenium-verify-cert --minimal-tcb` and enforces via `nm -u` that `bdelta_range.o` imports only freestanding `memset`/`memcpy` and `bdelta_codec.o` imports only certified `hash.xxh64`, `lz4.block`, `bdelta.range`, and freestanding `memcpy`/`memset`.
- **Tested (not formally proved to a specification):**
  - Wire-format equivalence to `BDLT` v1 / `BDC1` (including pinned reference golden vectors), Scalar vs AVX2 bit-exact parity, round-trip correctness across all modes and entropy codecs, adversarial corruption/truncation rejection, `PROT_NONE` guard-page truncation safety, and `--checked-exports` NULL/overlap enforcement in `test/test_bdelta.c`.

## C ABI Status Codes & `--checked-exports` Contract

Prefer the `<sym>_checked(..., int32_t *out_result)` wrappers when calling from untrusted or dynamically sized C/C++ buffers: `*_checked` validates non-null pointers, non-overlapping `noalias` buffers, alignment, and preconditions before entering the codec body.

- **Workspace & `epoch` contract:** `epoch` is an in/out state word paired with the caller-owned `u32` workspace `ws`. Initialize `*epoch = 0` for a fresh (or reallocated) `ws`, and pass the same `*epoch` across subsequent calls reusing `ws` to skip zeroing the 160 KiB LZMA-lite hash tables in $O(1)$.
- **Non-aliasing contract:** Input, scratch, workspace, and output buffers must not overlap.

### `bdelta.codec` Status Codes (`bdelta_codec.h`)

| Code | Constant | Meaning |
| ---: | --- | --- |
| `0` | `STATUS_OK` | Operation succeeded. |
| `-1` | `STATUS_INVALID_PATCH` | Malformed `BDLT`/`BDC1` header, corrupt op/varint/stream, or invalid bounds. |
| `-2` | `STATUS_BASE_MISMATCH` | `old_data` size or `XXH64` digest does not match header. |
| `-3` | `STATUS_TARGET_CORRUPT` | Reconstructed output `XXH64` digest does not match header. |
| `-4` | `STATUS_OUTPUT_TOO_LARGE` | Declared output or input exceeds `max_output_bytes` or codec caps (`256 MiB` input / `512 MiB` patch). |
| `-5` | `STATUS_COMPRESSION_FAILED` | Entropy stream (LZ4, Q11 range, or LZMA-lite) failed validation or truncated. |
| `-6` | `STATUS_BUFFER_TOO_SMALL` | Caller scratch or output buffer is smaller than required. |
| `-7` | `STATUS_WORKSPACE_TOO_SMALL` | Caller `u32` workspace is smaller than `rhn_bdelta_workspace_u32_len(...)`. |
| `-8` | `STATUS_UNSUPPORTED_CODEC` | Codec ID is reserved for an external outer compressor (`ENTROPY_EXTERNAL = 2`) or unknown. |

### `bdelta.range` Status Codes (`bdelta_range.h`)

| Code | Constant | Meaning |
| ---: | --- | --- |
| `0` | `ERR_OK` | Operation succeeded. |
| `-1` | `ERR_INVALID_ARG` | Invalid argument. |
| `-2` | `ERR_OUTPUT_TOO_SMALL` | Caller destination buffer is too small. |
| `-3` | `ERR_CORRUPT` | Malformed or truncated range-coded / LZMA-lite stream. |
| `-4` | `ERR_WORKSPACE_TOO_SMALL` | Caller `u32` workspace is smaller than `rhn_bdelta_rc_lzma_ws_len(...)`. |
| `-5` | `ERR_INPUT_TOO_LARGE` | Input or expected output exceeds `512 MiB`. |

## Build, Certify & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

C/C++ consumers linking `bdelta/build/librhenium_bdelta.a` must also link `lz4/build/librhenium_lz4.a` and `hash/build/librhenium_hash.a`.

## License & Provenance

Original Rhenium additions are dual-licensed under `Apache-2.0 OR MIT` (`Copyright (c) 2026 Stanislav Pidhorskyi <stpidhorskyi@gmail.com>`), with overall effective license `(Apache-2.0 OR MIT) AND MIT`. This library is a verified pure-Rhenium port of Stanislav Pidhorskyi's modified C++ `bdelta` library carrying lineage from Joseph Adams' original 2011 MIT-licensed `bdelta`. See repository root `LICENSE-APACHE`, `LICENSE-MIT`, and [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).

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
