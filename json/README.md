# Verified SIMD Flat-Tape JSON Parser & Validating Serializer (`json.string`, `json.number`, `json.codec`)

Statically verified, zero-`unsafe`, zero-allocation RFC 8259 flat-tape JSON parser and validating serializer written in pure Rhenium (dual-licensed `Apache-2.0 OR MIT`), certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, **5,784/5,784** elementary proof obligations across `json.string` [1,223], `json.number` [317], and `json.codec` [4,244], `domain_step=0`, `const=0`, zero runtime traps, and zero mutable global state).

`json/` implements the exact C ABI (`JsonToken`, `JsonParseInfo`, `JsonWriteInfo`, `rhn_json_parse`, `rhn_json_serialize`, `rhn_json_parse_checked`, `rhn_json_serialize_checked`, and `rhenium_json_constants.h`) used by `Rhenium::JsonValue` in `rhenium-lang/rhenium`, with compile-time-dispatched AVX2+PCLMUL and portable 16-byte SIMD engines for both parsing and validating serialization.

## Architecture

- **Zero heap allocation & zero recursion:** Both `rhn_json_parse` and `rhn_json_serialize` operate strictly over caller-provided buffers (`JsonToken[]`, `str_pool`, `output`) with a fixed 64-level iterative container stack and exact 0-capacity / short-capacity measurement-and-retry sizing.
- **Dual provenance tape (`SRC_INPUT` / `SRC_POOL`):** Clean unescaped strings and floating-point lexemes reference the original input slice directly (`SRC_INPUT = 0`, zero bytes committed to `str_pool`); only strings containing escapes decode into `str_pool` (`SRC_POOL = 1`). Exact integers decode inline into `TOK_INT` (`i64`) or `TOK_UINT` (`u64 > INT64_MAX`), with oversized integers falling back to `TOK_FLOAT`.
- **Two-stage 64-byte AVX2(+PCLMUL) parser (`target_has("avx2")`):**
  - Dispatched purely at compile time via `target_has("avx2")` (zero runtime `cpuid`, zero mutable globals, zero SSSE3/AVX/AVX2 instructions emitted on baseline `--mcpu=x86-64` or `--target=aarch64-linux-gnu`). Uses hardware `clmul_u64` when `target_has("pclmul")` is available and a branchless 6-step Kogge-Stone prefix-XOR otherwise.
  - **Stage 1 (`index_chunk_avx2`):** Computes odd-bits backslash-escape parity carry, quote parity, a 2-nibble `vpshufb` 3-property classifier (control characters, whitespace, structural operators), branchless non-ASCII block queueing with batched 3-table `vpshufb` RFC 3629 UTF-8 validation (`utf8_check_batch_avx2`), batched escape and paired-surrogate validation (`validate_escapes_batch_avx2`), a 64-byte long-string skipper, and `ctz64` + `blsr` structural offset extraction (lowering to BMI1 `tzcnt` + `blsr` on BMI1 targets such as `--mcpu=x86-64-v3`).
  - **Stage 2 (`walk_tape_avx2`):** Emits the 24-byte flat `JsonToken` tape with 4-token `"key": val,` and fused `}, {` transitions, a 40-byte SWAR numeric-pair ring emitter, SWAR 8-byte decimal integer parsing, and single-pass speculative 32-byte AVX2 string unescaping into `str_pool`.
  - **Exact error parity:** On any structural, UTF-8, escape, surrogate, number, or depth error in the AVX2 path, `rhn_json_parse` replays the portable parser so the status code, `error_offset`, `token_count`, `string_bytes`, and `max_depth_seen` match byte-for-byte.
- **Portable 16-byte SIMD parser (`x86-64` SSE2 & `aarch64` NEON):** Uses 16-byte `vload` + `vmovemask` + `ctz32` whitespace and string scanning alongside SWAR 8-byte digit scanning.
- **SIMD validating serializer (`rhn_json_serialize`):** Re-validates every token's tag, provenance bounds, structural nesting, container counts/indices, RFC 8259 float grammar, and UTF-8 bytes before emitting compact JSON. Accelerates string escaping with 32-byte AVX2 (`target_has("avx2")`), 16-byte portable SIMD, 8-byte SWAR clean-ASCII checks, inline RFC 3629 multi-byte UTF-8 copying, fast 2-digit-table integer formatting, and a validating 40-byte SWAR coordinate-pair fast path. Supports both strict UTF-8 rejection (`RHN_JSON_WRITE_STRICT_UTF8 = 0`) and Unicode 16.0 Chapter 3 D93b maximal-subpart `U+FFFD` replacement (`RHN_JSON_WRITE_REPLACE_INVALID_UTF8 = 1`).

## Contracts & Limits

- **Static resource limits (`rhenium_json_constants.h`):**
  - `RHN_JSON_MAX_DEPTH = 64` (`max_depth == 0` defaults to `64`; values `> 64` clamp to `64`)
  - `RHN_JSON_MAX_INPUT_BYTES = 67,108,864` (64 MiB)
  - `RHN_JSON_MAX_TOKENS = 16,777,216` (16M tokens)
  - `RHN_JSON_MAX_OUTPUT_BYTES = 268,435,456` (256 MiB)
- **Strict RFC 8259 & Unicode policy:** Only space (`0x20`), tab (`0x09`), LF (`0x0A`), and CR (`0x0D`) are accepted as whitespace; UTF-8 BOMs, raw control bytes `0x00..0x1F` inside strings, invalid UTF-8 sequences, and unpaired UTF-16 surrogates (`\uD800`..`\uDFFF`) are rejected with exact `error_offset`.
- **Sizing & error priority:** On insufficient caller buffer capacity in a syntactically valid document, `rhn_json_parse` finishes validating the full input and returns `RHN_JSON_ERR_BUF_TOO_SMALL` with exact `token_count` and `string_bytes`. Any syntax or UTF-8 error encountered later in the document takes precedence over `RHN_JSON_ERR_BUF_TOO_SMALL`.
- **Speculative SIMD buffer writes:** Both `rhn_json_parse` and `rhn_json_serialize` stay strictly within caller-provided buffer capacities (`str_pool.len`, `output.len`), though speculative 16-byte and 32-byte SIMD writes may touch unused capacity bytes past `string_bytes` or `bytes_written` within the supplied buffer.
- **Checked C ABI wrappers:** `rhn_json_parse_checked` and `rhn_json_serialize_checked` validate non-null pointers and slice invariants at the C boundary before invoking the core routines.

## Attribution

Two-stage 64-byte AVX2+PCLMUL structural-tape indexing, 3-table `vpshufb` UTF-8 validation, SWAR 8-byte decimal digit parsing, and speculative 32-byte SIMD string unescaping follow algorithms from [`simdjson`](https://github.com/simdjson/simdjson) (Copyright (c) Daniel Lemire, Geoff Langdale, and contributors, `Apache-2.0 OR MIT`). See [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).

## Build & Test

```bash
# Build static archive, .rhi interfaces, rhenium_json.h, and verify all 3 kernel-only .rhcert proofs
# (defaults to --mcpu=generic for portable 16-byte SIMD)
make lib RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert

# Enable the compile-time-dispatched AVX2 (or AVX2+PCLMUL) path on x86-64
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert \
    RHN_FLAGS="-O3 --mcpu=x86-64-v3 --no-abort-alloc --verify-translation --checked-exports"
# Use --mcpu=haswell (or --mcpu=native on an AVX2+PCLMUL host) to enable hardware clmul_u64.
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option. See [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) for upstream copyright and license notices.
