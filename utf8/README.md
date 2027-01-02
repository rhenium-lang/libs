# Verified SIMD RFC 3629 UTF-8 Validator & UTF-16 Transcoder (`utf8.simd`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation RFC 3629 UTF-8 validation, codepoint iteration, SIMD continuation-masked codepoint counting, and UTF-8 ↔ UTF-16LE/BE transcoding library written in Rhenium and certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, `domain_step=0`, empty `nm -u`).

## Features

- **High-speed SIMD RFC 3629 UTF-8 validator:**
  - 128-byte AVX2 (runtime-dispatched via `cpu_has("avx2")`) and 64-byte portable 16-byte SIMD ASCII fast paths.
  - Vectorized 32-byte AVX2 and 16-byte portable SIMD multi-byte validation rejecting overlong 2/3/4-byte forms, UTF-16 surrogates (`U+D800..U+DFFF`), scalar values above `U+10FFFF`, stray continuation bytes, invalid lead bytes (`0xC0..0xC1`, `0xF5..0xFF`), and truncated tails.
  - `rhn_utf8_is_valid`, `rhn_utf8_validate`, `rhn_utf8_validate_simd16`, `rhn_utf8_count_codepoints`, and `rhn_utf8_iter_next` accept arbitrarily large buffers without a 256 MiB cap.
  - Exact failing-sequence offset reporting (`out_err_offset` equals the length of the maximal valid UTF-8 prefix `src[0..out_err_offset]`).
- **Single-pass validated codepoint counter (`rhn_utf8_count_codepoints`):**
  - Fuses SIMD continuation-byte masking (`vmovemask` + `popcnt32`) into the RFC 3629 validator pass.
- **Verified codepoint iterator & encoder:**
  - Zero-alloc `Utf8Iter` (`rhn_utf8_iter_init`, `rhn_utf8_iter_next`) and `rhn_utf8_encode_one`.
- **UTF-8 ↔ UTF-16LE / UTF-16BE transcoders:**
  - 16-byte SIMD ASCII widen/narrow fast paths (`vwiden_lo`/`vwiden_hi`, `vnarrow_trunc`, `vpshufb` byte swap) with exact Astral-plane surrogate-pair encode/decode and strict rejection of unpaired surrogates and odd-byte UTF-16 inputs.
  - UTF-8 inputs up to 256 MiB (`268,435,456` B) transcode to UTF-16 outputs up to 512 MiB (`536,870,912` B), and UTF-16 → UTF-8 accepts inputs up to 512 MiB for full round-trip closure.

## C ABI Status Codes

| Code | Constant | Meaning |
| ---: | --- | --- |
| `1` | `ERR_EOF` | `rhn_utf8_iter_next` reached end of input. |
| `0` | `ERR_OK` | Operation succeeded. |
| `-1` | `ERR_TOO_SHORT` | Truncated UTF-8 sequence or trailing odd UTF-16 byte at EOF. |
| `-2` | `ERR_OVERLONG` | Overlong 2/3/4-byte UTF-8 encoding (`C0..C1`, `E0 80..9F`, `F0 80..8F`). |
| `-3` | `ERR_SURROGATE` | UTF-16 surrogate codepoint (`U+D800..U+DFFF`) in UTF-8 or `encode_one`. |
| `-4` | `ERR_TOO_LARGE` | Codepoint `> U+10FFFF` (`F4 90..BF`, `F5..FF`). |
| `-5` | `ERR_INVALID_CONTINUATION` | Stray continuation byte (`80..BF`) or non-continuation tail byte. |
| `-6` | `ERR_UNPAIRED_SURROGATE` | Unpaired high or low surrogate in UTF-16 input. |
| `-7` | `ERR_BUFFER_TOO_SMALL` | Caller output buffer `dst` too small. |
| `-8` | `ERR_INVALID_CODEPOINT` | Scalar value `> 0x10FFFF` passed to `encode_one`. |
| `-9` | `ERR_INVALID_ARG` | Invalid iterator offset or slice length exceeding transcoder cap. |

Every `export c` symbol ships with a `<sym>_checked` wrapper (`--checked-exports`); check both `status == RHENIUM_CHECKED_OK` and the underlying result.

## Build & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option.
