# Verified MessagePack Streaming Codec (`msgpack.codec`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation MessagePack Specification streaming pull decoder, validator, skipper, and minimal-width canonical encoder written in pure Rhenium and certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, **1,259/1,259** elementary kernel-verified proof obligations, `domain_step=0`, `const=0`).

## Specification Coverage

- **All 256 format bytes (`0x00..0xFF`):** `nil` (`0xC0`), `false`/`true` (`0xC2`/`0xC3`), positive fixint (`0x00..0x7F`), negative fixint (`0xE0..0xFF`), `uint8/16/32/64` (`0xCC..0xCF`), `int8/16/32/64` (`0xD0..0xD3`), IEEE-754 `float32`/`float64` (`0xCA`/`0xCB`, bit-exact via `vbitcast` preserving `-0.0`, `±inf`, subnormals, and NaN payloads), `fixstr`/`str8/16/32` (`0xA0..0xBF`, `0xD9..0xDB`), `bin8/16/32` (`0xC4..0xC6`), `fixarray`/`array16/32` (`0x90..0x9F`, `0xDC`/`0xDD`), `fixmap`/`map16/32` (`0x80..0x8F`, `0xDE`/`0xDF`), and `fixext1/2/4/8/16`/`ext8/16/32` (`0xD4..0xD8`, `0xC7..0xC9`).
- **Reserved byte rejection:** `0xC1` is unconditionally rejected with sticky `ERR_RESERVED_TAG` (`3`).
- **Timestamp extension (`ext_type == -1`):** Full 32-bit (`fixext4`), 64-bit (`fixext8`), and 96-bit (`ext8(12)`) decoding (`decode_timestamp` / `decode_timestamp_event` / `rhn_msgpack_decode_timestamp`) and minimal-width canonical encoding (`write_timestamp` / `rhn_msgpack_write_timestamp`), enforcing `nsec <= 999_999_999` and exact spec payload lengths (`4`, `8`, or `12`).

## Architecture, Bounds & Security Guarantees

- **Zero heap allocation & non-recursive stack:** `MsgPackDecoder` is caller-owned on the stack with a fixed 64-level container stack (`u64[64] stack_rem`, bit-packed `u64 map_bits`, sticky `err`). Nesting beyond 64 levels fails closed with `ERR_DEPTH_LIMIT` (`4`).
- **OOM-trap & amplification rejection:** Every container header validates that `child_items` (`count` for arrays, `2 * u64(count)` for maps — overflow-free in 64-bit arithmetic) plus all remaining pending items in enclosing frames does not exceed the remaining input byte length (`src.len - next_pos`). Inflated `array32`/`map32`/`str32`/`bin32`/`ext32` headers (such as `DD FF FF FF FF` or `DF FF FF FF FF`) are rejected immediately with `ERR_UNEXPECTED_EOF` (`2`) before emitting `EV_ARRAY_BEGIN`/`EV_MAP_BEGIN`. Note that this bounds declared counts by input bytes (not caller-side DOM object sizes); applications building in-memory DOMs from large untrusted inputs should still apply application-specific element caps.
- **Single-buffer cap:** Input slices are capped at **512 MiB** (`MAX_INPUT_SIZE = 536_870_912` bytes).
- **Zero-copy spans:** `EV_STR`, `EV_BIN`, and `EV_EXT` report `[span_start, span_start + span_len)` slices directly into the caller's input buffer without copying.
- **Integer normalization:** All non-negative integers `[0, 2^64-1]` decode as `EV_UINT` (`u64_val`; also mirrored in `i64_val` when `<= INT64_MAX`, and `i64_val == 0` when `> INT64_MAX` — callers should read `u64_val` for `EV_UINT` and `i64_val` for `EV_INT`). All negative integers `[-2^63, -1]` decode as `EV_INT` (`i64_val`). The exact wire format byte (`0x00..0xFF`) is preserved in `ev.tag`.
- **Error offsets:** On failure, `dec.pos` and `out_stats.error_offset` point to the leading format byte of the offending token (or the start of trailing bytes on `ERR_TRAILING_DATA`).
- **Validation flags (`FLAG_*`):**
  - `FLAG_STRICT_UTF8` (`1`): Strict RFC 3629 UTF-8 validation on every `fixstr`/`str8/16/32` payload using a 16-byte SIMD ASCII fast path (rejects overlongs, UTF-16 surrogates `U+D800..U+DFFF`, code points `> U+10FFFF`, lone continuations, and truncated sequences; permits ASCII control characters including NUL per RFC 3629).
  - `FLAG_CANONICAL` (`2`): Enforces minimal-width wire encoding across all integers (non-negative in unsigned family, negative in signed family), strings, binaries, arrays, maps, and extensions (`fixext1/2/4/8/16` over `ext8`). Float32 (`0xCA`) and Float64 (`0xCB`) remain distinct wire precisions per spec. Duplicate or unsorted map keys are permitted per the MessagePack specification (do not rely on `FLAG_CANONICAL` alone as a unique cryptographic canonicalization of maps). Non-minimal timestamps also require `FLAG_STRICT_TIMESTAMP`.
  - `FLAG_ALLOW_TRAILING` (`4`): Stops cleanly with `ERR_EOF` after one complete root value leaving `dec.pos` at the next byte. For multi-object streams, check `dec.pos < len` before calling `rhn_msgpack_decoder_next_root(&dec)` (calling `next_root` at `dec.pos == len` will yield `ERR_UNEXPECTED_EOF` on the next pull). Empty input always returns `ERR_UNEXPECTED_EOF`.
  - `FLAG_STRICT_TIMESTAMP` (`8`): Enforces the MessagePack Timestamp extension specification on every `ext_type == -1` value (`fixext4`, `fixext8`, or `ext8` of length `12`, with `nsec <= 999_999_999`); combined with `FLAG_CANONICAL`, also requires minimal 32/64/96-bit timestamp width.
- **Validation precedence:** Header/payload truncation (`ERR_UNEXPECTED_EOF`) and reserved byte (`ERR_RESERVED_TAG`) → container depth limit (`ERR_DEPTH_LIMIT`) → container child-count bounds (`ERR_UNEXPECTED_EOF`) → wire-tag canonical width (`ERR_NON_CANONICAL`) → string UTF-8 (`ERR_INVALID_UTF8`) or timestamp payload validity (`ERR_INVALID_TIMESTAMP`, then canonical timestamp width `ERR_NON_CANONICAL`) → trailing data (`ERR_TRAILING_DATA`).
- **Atomic sticky-failure canonical encoder (`MsgPackWriter`):** Always emits minimal-width canonical wire tags for scalars, strings, binaries, headers, and timestamps (`write_ext`, `write_ext_header`, and `write_raw_bytes` emit caller-supplied payloads without inspecting contents). On valid writer state (`w.pos <= w.cap`), any failure (`ERR_BUFFER_TOO_SMALL`, `ERR_INVALID_UTF8`, `ERR_INVALID_TIMESTAMP`, or `w.cap != dst.len`) sets sticky `w.err` without modifying `dst` or `w.pos`. If a C caller corrupts `w.pos > w.cap`, writes fail closed by resetting `w.pos = 0` and preserving any prior sticky error (or setting `ERR_INVALID_ARG`).

## C ABI & `--checked-exports` Wrappers

Every `export c` symbol (`rhn_msgpack_*`) ships with a `<sym>_checked` defensive boundary wrapper generated by `--checked-exports`, validating null pointers, slice overlap, alignment, and size overflow before invoking the proved kernel:

- **`uint32_t`-returning functions** (`rhn_msgpack_*_checked(..., uint32_t *out_result)`): check `status == RHENIUM_CHECKED_OK` first, then inspect `rc` (`ERR_OK` for success; `ERR_EOF` for clean end of a pull loop).
- **`bool`-returning `rhn_msgpack_validate_utf8_checked(..., bool *out_result)`**: check `status == RHENIUM_CHECKED_OK && valid` (`true` means valid UTF-8, `false` means invalid).
- **`void`-returning `rhn_msgpack_writer_init_checked(w, cap)`**: check `status == RHENIUM_CHECKED_OK`.

## Error Codes

| Code | Constant | Meaning |
| ---: | --- | --- |
| `0` | `ERR_OK` | Success |
| `1` | `ERR_EOF` | Clean end of MessagePack value |
| `2` | `ERR_UNEXPECTED_EOF` | Truncated input or container count exceeds remaining bytes |
| `3` | `ERR_RESERVED_TAG` | Forbidden `0xC1` byte encountered |
| `4` | `ERR_DEPTH_LIMIT` | Nesting depth exceeds `MAX_DEPTH` (`64`) |
| `5` | `ERR_INVALID_UTF8` | Invalid RFC 3629 UTF-8 in `str` (`FLAG_STRICT_UTF8` or `write_str_utf8`) |
| `6` | `ERR_NON_CANONICAL` | Non-minimal wire width (`FLAG_CANONICAL`) |
| `7` | `ERR_TRAILING_DATA` | Unconsumed bytes after root value (`!FLAG_ALLOW_TRAILING`) |
| `8` | `ERR_INVALID_TIMESTAMP` | Timestamp `ext -1` not valid `fixext4`/`fixext8`/`ext8(12)` or `nsec > 999_999_999` |
| `9` | `ERR_BUFFER_TOO_SMALL` | Output buffer exhausted in `MsgPackWriter` (sticky) |
| `10` | `ERR_INVALID_ARG` | Invalid argument, unknown flag bits, payload `> 2^32-1`, `src.len > 512 MiB`, or invalid decoder/writer state |

## Build, Certify & Test

Requires a Rhenium toolchain supporting kernel-only `.rhcert` proofs, `--no-abort-alloc`, `--verify-translation`, and `--checked-exports`:

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option.
