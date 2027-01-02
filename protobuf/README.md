# Verified Protocol Buffers v2/v3 Binary Wire Codec (`protobuf.wire`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation Google Protocol Buffers v2/v3 binary wire-format streaming decoder (`PbReader`), encoder (`PbWriter`), and exact wire-size calculation suite written in pure Rhenium and certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, `domain_step=0`, zero undefined external symbols `nm -u`).

## Architecture & Format Contract

- **Strict varint validation (`u64`/`i64`/`u32`/`i32`/`bool`):**
  - Enforces the `<= 10`-byte limit and rejects 64-bit overflows (`byte[9] > 0x01`) unconditionally.
  - Rejects non-canonical overlong varints (e.g., `0x80 0x00`) by default (`PB_FLAG_STRICT = 0`), with opt-in `PB_FLAG_ALLOW_OVERLONG_VARINT = 2` for lenient proto2 compatibility.
  - Follows official Protobuf wire spec conversions by default (truncating 32-bit varints to low 32 bits, treating any non-zero `bool` as `true`), with opt-in `PB_FLAG_STRICT_SCALARS = 4` to reject out-of-range `int32`/`uint32`/`sint32` (`ERR_INT32_OVERFLOW`) and `bool > 1` (`ERR_INVALID_BOOL`).
  - `rhn_pb_skip_field(src, len, &r, field_number, wire_type)` matches `(field_number, wire_type)` order everywhere and validates `field_number` in `1..2^29-1` for all wire types; `rhn_pb_reader_eof` returns `true` only on clean `r.err == ERR_OK && r.pos == r.end`.
- **Full wire-type coverage:**
  - Wire type `0` (`PB_WIRE_VARINT`): `uint64`, `int64`, `uint32`, `int32`, `bool`, and overflow-free ZigZag `sint32`/`sint64`.
  - Wire type `1` (`PB_WIRE_I64`) & `5` (`PB_WIRE_I32`): little-endian `fixed64`/`sfixed64`/`double` and `fixed32`/`sfixed32`/`float`.
  - Wire type `2` (`PB_WIRE_LEN`): zero-copy bounded `bytes` spans, strict RFC 3629 UTF-8 validated `string` spans (16-byte SIMD ASCII fast path), strictly bounded nested submessage `PbReader` views (`PB_MAX_DEPTH = 64`), and bulk/streaming packed repeated field helpers (`u64`, `sint64`, `i32`, `fixed32`, `fixed64`).
  - Non-recursive bounded-depth `rhn_pb_skip_field`: always rejects invalid wire types `6` and `7`, rejects legacy groups (`3`/`4`) in default proto3 strict mode, and iteratively validates/skips matched nested groups up to depth 64 when `PB_FLAG_ALLOW_GROUPS = 1` is set.
- **Exact wire-size calculation helpers:** `rhn_pb_size_*` computes exact byte lengths for tags, varints, scalars, length-delimited fields/submessages, and packed repeated arrays so callers can pre-size exact buffers and serialize in one forward pass with zero reallocations.

## Build, Certify & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option.
