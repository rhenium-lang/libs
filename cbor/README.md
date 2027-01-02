# Verified RFC 8949 CBOR Streaming Codec (`cbor.codec`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation RFC 8949 CBOR streaming pull decoder (`CborCursor`) and streaming encoder (`CborWriter`) written in pure Rhenium and certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, `domain_step=0`).

## Architecture & Format Contract

- **All 8 CBOR major types (0–7):**
  - Major 0 (`EV_UINT`): full `0 .. 2^64 - 1` unsigned integers.
  - Major 1 (`EV_NEGINT`): full `-2^64 .. -1` negative integers represented canonically by argument `n` (mathematical value `-1 - n`), plus overflow-checked `rhn_cbor_negint_to_i64`.
  - Major 2 (`EV_BYTES`) & Major 3 (`EV_TEXT`): definite and indefinite-length (`0x5f`/`0x7f`) zero-copy byte/text slices with strict RFC 3629 UTF-8 validation (16-byte SIMD ASCII fast path) on every text string and chunk.
  - Major 4 (`EV_ARRAY_*`) & Major 5 (`EV_MAP_*`): definite and indefinite-length containers with bounded nesting depth (`MAX_DEPTH = 64`), impossible-length early rejection, and odd-item indefinite map break rejection.
  - Major 6 (`EV_TAG`): semantic tags tracked on the bounded 64-level stack so chained tags respect `MAX_DEPTH` and dangling tags at EOF/break are rejected.
  - Major 7 (`EV_BOOL`, `EV_NULL`, `EV_UNDEFINED`, `EV_SIMPLE`, `EV_FLOAT`): rejects illegal 2-byte simple values `0xF8 0x00..0x1F` per RFC 8949 §3.3, and decodes IEEE-754 binary16, binary32, and binary64 floats with exact binary16→binary64 bit conversion (including all subnormals, `-0.0`, `±Inf`, and NaN).
- **Strict RFC 8949 §4.2.1 Deterministic / Canonical Mode:**
  - `CBOR_FLAG_PREFERRED = 1`: rejects non-minimal integer/length/tag encodings, rejects indefinite-length items, and enforces shortest IEEE-754 float serialization plus canonical binary16 NaN (`0xf97e00`). Also enforced by `CborWriter` when initialized with `CBOR_FLAG_PREFERRED`.
  - `CBOR_FLAG_SORTED_KEYS = 2`: enforces unique strictly increasing bytewise-lexicographic map keys across both scalar and nested/tagged compound keys with zero heap allocation (keys are compared by encoded byte representations; use with `CBOR_FLAG_PREFERRED` for full §4.2.1 uniqueness).
  - `CBOR_FLAG_DETERMINISTIC = 3` (`CBOR_FLAG_CANONICAL = 3`): full RFC 8949 §4.2.1 (`CBOR_FLAG_PREFERRED | CBOR_FLAG_SORTED_KEYS`). Tag-specific canonicalization rules (e.g. RFC 8949 §3.4.3 bignum leading-zero stripping) remain the caller's semantic layer responsibility.
  - `CBOR_FLAG_SEQUENCE = 4`: enables RFC 8742 CBOR Sequences (including empty 0-item sequences).
- **Host-FP-mode independence & non-recursive skipping:** Both binary16→binary64 (`rhn_cbor_f16_bits_to_f64_bits`) and binary32→binary64 (`rhn_cbor_f32_bits_to_f64_bits`) conversions use pure integer bit-math, making subnormal decoding immune to host MXCSR DAZ/FTZ modes (`-ffast-math`). Iterative `rhn_cbor_skip_value` is non-destructive at container END/EOF (returning `ERR_NO_VALUE` without poisoning `cur.err`), and error events report `EV_ERROR` (`19`, distinct from `EV_EOF`).
- **Freestanding symbols (`nm -u`):** Zero Rhenium runtime symbols; only standard LLVM stack zero-init `memset` on local `CborCursor` in `cbor_validate`.

## Build, Certify & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option.
