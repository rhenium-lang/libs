# Verified RFC 9562 UUID & ULID Codec (`uuid.rfc9562`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation RFC 9562 UUID (v1/v4/v5/v6/v7/v8 + Nil/Max; v3 parse/inspect only) and ULID codec written in pure Rhenium, with memory, bounds, arithmetic-overflow, and termination safety certified under `--minimal-tcb --no-abort-alloc --verify-translation --checked-exports` (**1,193/1,193** elementary proof obligations: `interval=935, farkas=256, rup=2, const=0, domain_step=0`; `nm -u` empty).

## Features & Contracts

- **Strict RFC 9562 UUID parsing & formatting:**
  - `parse_uuid_canonical`: strict 36-byte hyphenated hex (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, case-insensitive).
  - `parse_uuid`: accepts all 4 standard unambiguous formats — 36-byte canonical hyphenated, 32-byte simple hex, 38-byte `{...}` braced (with canonical hyphenated interior), and 45-byte case-insensitive `urn:uuid:...` (RFC 8141 §3.1 + RFC 9562 §4) — rejecting leading/trailing whitespace, mismatched delimiters, and non-hex bytes.
  - Formatters (`format_uuid_lower`, `format_uuid_upper`, `format_uuid_simple`, `format_uuid_urn`) perform atomic buffer-capacity checks: if `dst.len` is too small, `out_len` is set to `0` and `dst` is left untouched.
- **Binary inspection, comparison, namespaces & deterministic builders:**
  - `uuid_version` (`0..=15`, raw high nibble of byte 6), `uuid_variant` (`0=NCS`, `1=RFC9562`, `2=Microsoft`, `3=Future` per RFC 9562 §4.1), `uuid_is_nil`, `uuid_is_max`, and unsigned big-endian lexicographic `uuid_cmp` (`-1`/`0`/`+1`).
  - Well-known RFC 9562 §6.6 namespace UUIDs (`NS_DNS`, `NS_URL`, `NS_OID`, `NS_X500`).
  - Builders from caller-provided inputs (zero hidden OS RNG or clock calls; UUIDv3 MD5 construction is intentionally omitted, though v3 UUIDs parse and inspect normally):
    - `uuid_build_v1` / `uuid_build_v6`: 60-bit Gregorian 100ns timestamp (`<= 2^60 - 1`), 14-bit `clock_seq` (`<= 16383`), and 6-byte `node`, rejecting overflowing inputs with `ERR_OVERFLOW`; paired with `uuid_v1_v6_timestamp_100ns`.
    - `uuid_build_v4`: stamps version `4` and RFC 9562 variant `10b` onto 16 caller-supplied random bytes.
    - `uuid_build_v5`: standalone zero-dependency FIPS 180-4 SHA-1 over `ns16 || name` (`name.len <= 256 MiB`), truncated to 16 bytes with version `5` and RFC 9562 variant `10b`.
    - `uuid_build_v7`: 48-bit Unix millisecond timestamp (`<= 2^48 - 1`) + 10 random bytes, paired with strict `uuid_v7_timestamp_ms` (validating RFC 9562 variant and version 7).
    - `uuid_build_v8`: stamps version `8` and RFC 9562 variant `10b` onto 16 custom bytes, preserving the remaining 122 custom bits.
- **ULID codec & lossless 128-bit UUID ↔ ULID conversion:**
  - `parse_ulid` (strict Crockford Base32 alphabet, case-insensitive, rejecting `I`/`L`/`O`/`U` and hyphens) and `parse_ulid_forgiving` (`I`/`i`/`L`/`l` → `1`, `O`/`o` → `0`, still rejecting `U`/`u` and hyphens). Both validate syntax across all 26 characters first (`ERR_INVALID_SYNTAX`), then reject 128-bit overflow (`c[0] > '7'`, i.e., decoded value `> 7`, beyond `7ZZZZZZZZZZZZZZZZZZZZZZZZZ`) with `ERR_OVERFLOW`.
  - `format_ulid`: canonical 26-byte uppercase Crockford Base32 encoder with atomic capacity checking.
  - `ulid_build` / `ulid_timestamp_ms`: 48-bit Unix ms + 80 random bits.
  - `uuid_str_to_ulid_str` / `ulid_str_to_uuid_str`: lossless 128-bit conversion preserving all 128 bits and byte-lexicographic sort order across UUID and ULID text representations.

## Verification Scope (What Is and Is Not Formally Proved)

- **Formally proved by the `--minimal-tcb` elementary kernel (`1,193/1,193` obligations, `domain_step=0`):**
  - Memory safety (every array and slice access is statically in bounds), shift-width safety, zero unintended integer overflow/underflow, zero division by zero, loop termination, and declared range/bound postconditions (`out_len <= dst.len`, `version <= 15`, `variant <= 3`, `timestamp_ms <= 2^48 - 1`, `ts_100ns <= 2^60 - 1`, `cmp in -1..=1`).
- **Translation validation & remaining trusted base:**
  - Built with `--verify-translation` (formal translation validation where supported, bounded differential validation on looped kernels such as SHA-1/UUIDv5 and parsers). The compiler frontend/IR lowering, machine codegen, C wrapper glue, and linking remain in the trusted base; standalone `make verify` replays the emitted `.rhcert` against the minimal kernel and enforces empty `nm -u`, but does not re-link the certificate to `.o`/`.a`.
- **Not formally proved (verified by exhaustive and differential tests in `test/test_uuid.c`):**
  - Functional equivalence to FIPS 180-4 SHA-1, exact RFC 9562 / ULID bit layouts and version/variant stamping, parse/format round-trip bijection, total comparison ordering, and error-path zeroing / untouched-`dst` postconditions.
  - `test/test_uuid.c` tests official RFC 9562 §6.6 and Appendix A/B.1 vectors (v1, v3 parse, v4, v5, v6, v7, v8, Nil, Max), SHA-1 block/padding boundaries up to the exact 256 MiB `MAX_NAME_LEN` limit (plus `MAX_NAME_LEN + 1` rejection) cross-checked against Python's `hashlib.sha1`/`uuid.uuid5`, exhaustive per-position 256-byte parser mutations across all 4 UUID string formats, all 256 byte-8 variant values, all 256 Crockford strict/forgiving byte values with exact decoded-value checks, 5,000 lossless 128-bit UUID ↔ ULID round-trips verifying sort-order sign agreement across all 4,999 pairs (monotonic UUIDv7 and random), and all 27 `--checked-exports` wrappers.

## Usage & Security Notes

- **Prefer `*_checked` wrappers for C/C++ callers:** Use the `<sym>_checked` entrypoints by default. Unchecked `rhn_*` entrypoints require disjoint (`noalias`) input and output buffers — passing overlapping slices (including in-place v4/v8 stamping or `rand10` aliased inside `out`) violates `noalias` and is undefined behavior on unchecked calls (`*_checked` explicitly rejects slice-slice and scalar-slice overlap with `RHENIUM_CHECKED_ERR_OVERLAP`).
- **Entropy & node IDs:** `uuid_build_v4`, `uuid_build_v7`, and `ulid_build` are pure deterministic transformers — callers must supply cryptographically secure random bytes from a CSPRNG. When using random 48-bit node IDs for UUIDv1 or UUIDv6, set the multicast bit (`node[0] |= 0x01`) per RFC 9562 §6.10.
- **Comparison timing:** `uuid_cmp` / `rhn_uuid_cmp` exits on the first differing byte and is **not** constant-time; do not use it to compare secret bearer tokens.
- **ULID ↔ UUID semantics:** `ulid_str_to_uuid_str` preserves all 128 bits losslessly; an arbitrary ULID does not reserve RFC 9562 version/variant bits, so the resulting UUID string may not carry a valid RFC 9562 version or variant unless the underlying 128 bits were constructed as a UUID (e.g., UUIDv7).
- **Forgiving ULID syntax:** `parse_ulid_forgiving` maps `I`/`i`/`L`/`l` → `1` and `O`/`o` → `0`, still rejects `U`/`u`, and intentionally rejects hyphens and whitespace (ULID inputs must be exactly 26 bytes).

## C ABI Status Codes & `--checked-exports` Contract

Scalar query functions (`rhn_uuid_version`, `rhn_uuid_variant`, `rhn_uuid_is_nil`, `rhn_uuid_is_max`) return a non-negative value on success or `-1` (`ERR_INVALID_ARG`) on wrong slice length. All other `rhn_*` functions return `0` (`ERR_OK`) or a negative error code, zeroing fixed-size output buffers (`out_uuid`/`out16` when length is 16) and scalar `out_*` parameters on error, while leaving variable-length formatting buffers (`dst`) untouched on error.

| Code | Constant | Meaning |
| ---: | --- | --- |
| `0` | `ERR_OK` | Operation succeeded. |
| `-1` | `ERR_INVALID_ARG` | Wrong fixed slice length (e.g., `!= 16`, `!= 10`, `!= 6`), `name.len > 256 MiB`, or invalid namespace `kind > 3`. |
| `-2` | `ERR_INVALID_SYNTAX` | Malformed UUID or ULID length, delimiter, prefix, or non-alphabet character. |
| `-3` | `ERR_INVALID_VERSION` | UUID version does not match extractor requirement (v7 for `v7_timestamp_ms`, v1/v6 for `v1_v6_timestamp_100ns`). |
| `-4` | `ERR_INVALID_VARIANT` | UUID variant is not RFC 9562 (`10xx`). |
| `-5` | `ERR_OVERFLOW` | Timestamp exceeds 48-bit (`> 2^48 - 1`) or 60-bit (`> 2^60 - 1`) limit, `clock_seq > 16383`, or ULID first decoded symbol `> 7`. |
| `-6` | `ERR_BUFFER_TOO_SMALL` | Caller output buffer `dst` is smaller than required (`26` ULID, `32` simple, `36` canonical, `45` URN). |

Every `export c` entrypoint ships with a `<sym>_checked(..., int32_t *out_result)` wrapper returning `rhenium_checked_status_t` (`0 = OK`, `1 = NULL_POINTER`, `2 = OVERLAP`, `3 = PRECONDITION`, `4 = REFINEMENT`, `5 = SIZE_OVERFLOW`, `6 = MISALIGNED`). Always verify both `st == RHENIUM_CHECKED_OK` and `rc == 0` (or `rc >= 0` for scalar queries); when `st != RHENIUM_CHECKED_OK`, the kernel is not called and outputs are not written.

## Build, Certify & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under `Apache-2.0 OR MIT` (`Copyright (c) 2026 Stanislav Pidhorskyi <stpidhorskyi@gmail.com>`). See repository root `LICENSE-APACHE` and `LICENSE-MIT`.
