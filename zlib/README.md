# `zlib` — Verified Pure-Rhenium Zlib & Deflate Library

A 3-module, zero-`unsafe`, `--no-abort-alloc` RFC 1950 (Zlib) and RFC 1951 (Deflate) implementation in statically verified Rhenium with runtime CPU dispatch (`pclmul`, `pmull`, `avx2`) inside a single `--mcpu=generic` binary.

## Modules

| File | Module | Obligations (`.rhcert` v5) | Summary |
| --- | --- | --- | --- |
| `zlib_checksum.rhn` | `zlib.checksum` | 442 verified | 4-way 128-bit CLMUL IEEE CRC-32 (`target_feature("pclmul")` on x86-64, `target_feature("pmull")` on AArch64, slice-by-8 fallback) and AVX2 `u8x32` (`vsad`/`vdot_u8_i8`/`vdot_i16`) Adler-32 with 16-lane portable fallback |
| `zlib_inflate.rhn` | `zlib.inflate` | 1,146 verified | RFC 1950/1951 Inflate with 11-bit primary Huffman LUT, 64-bit refill, 2-literal + 8-byte overrun copy fast loop, strict Kraft-inequality tree validation, and deferred Adler-32 support for PNG fusion |
| `zlib_deflate.rhn` | `zlib.deflate` | 1,562 verified | Altered Rhenium port of `zlib 1.2.11` (`deflate.c` + `trees.c`) accelerated with `load_le64`/`ctz64`, AVX2 `u8x32`+`vmovemask` match compare, `simd_mismatch_u8x16`, `bitreverse32`, and `store_le32`. Produces byte-exact output to `zlib 1.2.11` across levels 0–9 (`Z_DEFAULT_STRATEGY` and `Z_FILTERED`) in default mode; `--cfg fast_encode` enables single-threaded fast presets |

Total: **3,150/3,150** proof obligations certified in `.rhcert` v5 files and verified offline by `rhenium-verify-cert`.

## Build and Test

```bash
# Build librhenium_zlib.a, .rhi interfaces, C headers, and verify all 3 .rhcert proofs
make lib

# Run differential cross-verification against system zlib:
#   - All levels 0..9 x {Z_DEFAULT_STRATEGY, Z_FILTERED} byte-for-byte parity on all 13 payload classes
#   - System zlib (L0/1/6/9 x all 5 strategies) -> Rhenium inflate
#   - Adler-32 NMAX=5552 boundaries, source/mixed/incompressible payloads, and adversarial stream torture
make test
```

Pass `--cfg fast_encode` in `RHN_FLAGS` to compile the tuned fast deflate preset as the default path (or call `zlib_compress_fast` / `rhn_zlib_compress_fast` explicitly).

## C ABI Entry Points

Generated headers (`build/zlib_checksum.h`, `build/zlib_inflate.h`, `build/zlib_deflate.h`) export C functions that validate buffer lengths at runtime (callers must pass valid non-overlapping pointers matching supplied lengths):

- `rhn_crc32(data, len)` — IEEE CRC-32 over arbitrarily large byte buffers (processed in 64 MiB chunks)
- `rhn_adler32(data, len)` — RFC 1950 Adler-32 over arbitrarily large byte buffers (processed in 64 MiB chunks)
- `rhn_zlib_compress_bound(src_len)` — conservative compressed output buffer size (`0` if `src_len > 32 MiB`)
- `rhn_zlib_compress(src, src_len, dst, dst_len, level)` — Zlib encode (`Z_DEFAULT_STRATEGY`; `src_len <= 32 MiB`, `dst_len <= 64 MiB`, `level > 9` clamped to `9`)
- `rhn_zlib_compress_strategy(src, src_len, dst, dst_len, level, strategy)` — Zlib encode (`0=DEFAULT`, `1=FILTERED`)
- `rhn_zlib_compress_fast(src, src_len, dst, dst_len, level, strategy)` — tuned fast single-threaded Zlib encode
- `rhn_zlib_decompress(src, src_len, dst, dst_len)` — strict RFC 1950 Zlib decode with header FCHECK and Adler-32 verification (`src_len, dst_len <= 64 MiB`)

## Attribution

`zlib_deflate.rhn` is an altered source port derived from upstream `zlib 1.2.11` (`deflate.c` and `trees.c`) by Jean-loup Gailly and Mark Adler and retains the verbatim zlib copyright and license notice in its header and in [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).
