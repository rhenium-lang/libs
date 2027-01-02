# Verified Decimal-to-`float64` Parser (`decimal.f64`)

Standalone pure-Rhenium (`Apache-2.0 OR MIT`), zero-`unsafe`, zero-allocation IEEE-754 binary64 decimal parser written in Rhenium.

## Verification Scope & Guarantees

- **Formal safety certificate (`--no-abort-alloc --verify-translation`):** Proves memory safety, slice bounds, integer-overflow freedom, and absence of runtime traps across **1039/1039** elementary proof obligations (`interval=526`, `farkas=513`, `domain_step=0`, `const=0`, `float=0`). Both `--mcpu=x86-64-v3` and `--mcpu=x86-64` verify the same target-independent IR (`ir_hash`), while target ISA compliance (strict baseline SSE2 with zero AVX/SSSE3/BMI2/CPUID on `--mcpu=x86-64`) is enforced by object-file disassembly inspection.
- **IEEE-754 binary64 rounding exactness:** Established by the Clinger / 128-bit Eisel-Lemire / 768-digit exact fallback rounding bounds and differential testing against `glibc strtod` (requires the default IEEE-754 round-to-nearest-even mode, `FE_TONEAREST`, because the short Clinger path executes a hardware `f64` division).

## Architecture

- **Single-source compile-time ISA dispatch (`target_has("avx2")`):**
  - On `x86-64-v3` (AVX2/SSSE3/BMI2), a single 16-byte SIMD load classifies digits and `.`, compacts the mantissa via `vpshufb`, and reduces 16 decimal digits via `vdot_u8_i8` (`vpmaddubsw`) + `vdot_i16` (`vpmaddwd`).
  - On baseline `x86-64` (strict SSE2, zero runtime CPUID and zero SSSE3/AVX/BMI2 instructions), dot-aware SSE2 `pmullw` + `pmaddwd` coefficient tables (`kSseCoeffs`) perform the same single-pass 16-byte reduction without `pshufb`.
- **Unified leaf hot path with sibling tail-calls:**
  - **16..18-byte single-dot express lane:** Detects 15-digit single-dot spans in one bitmask test, folds bytes 16..17 via SWAR `load_le16`, and finishes normal decimals with a single 64×64→64 high-multiply (`eisel_lemire_normal_1mul`), tail-calling `parse_f64_el_refine`, `parse_f64_with_exp`, or `parse_f64_long_zero` only when needed.
  - **Short mantissa Clinger fast path (`<= 15` bytes):** Resolves exact binary64 mantissas (`sig < 2^53`, `-15 <= exp10 <= 0`) via a single hardware `float64(i64(sig)) / kPow10F64[-exp10]` division.
  - **SWAR exponent parser & SIMD long-decimal skipper:** Parses 1..3-digit exponents branchlessly via `load_le32` + `ctz32`, and skips excess digits past 19 significant digits at 32 bytes/iter (AVX2) or 16 bytes/iter (SSE2), exiting via single-multiply truncated Eisel-Lemire (`eisel_lemire_trunc_fast`).
- **Exact 128-bit Eisel-Lemire & zero-allocation fallback:**
  - Full 128-bit `kPow5Hi:kPow5Lo` refinement (`mul_wide_u64` + `umulh_u64` + `addc_u64`) resolves exact products (`lo == 0` with non-halfway bits) without spurious fallback while routing exact halfway ties, subnormals, and 768-digit boundaries to a fixed-size stack decimal buffer (`u8[800]`).
  - Tracks digit displacement (`±10^11`) and explicit exponent (`±10^12`) in `i64` before combining, avoiding premature saturation on extreme leading- or trailing-zero inputs (such as `0.` + 1,000,000 zeros + `1e1000000` == `0.1`).

## C ABI & Contract

```c
uint32_t rhn_decimal_parse_f64(const uint8_t *src_ptr, size_t src_len,
                               double *out_val, size_t *out_consumed);
uint32_t rhn_decimal_parse_f64_json(const uint8_t *src_ptr, size_t src_len,
                                    double *out_val, size_t *out_consumed);
```

- Both functions are **prefix parsers** returning the number of bytes consumed in `*out_consumed` (and setting `*out_val = 0.0`, `*out_consumed = 0` on `ERR_INVALID`). Callers requiring whole-buffer parsing must check `*out_consumed == src_len`.
- Unlike `strtod`, `rhn_decimal_parse_f64` does not skip leading whitespace and does not parse hexadecimal floats (`0x...`) or `nan(...)` payloads.
- In strict RFC 8259 JSON mode (`rhn_decimal_parse_f64_json`), leading `+`, leading zeros (`01`), leading/trailing dots (`.5`, `5.`), incomplete exponents (`1e+`), and `inf`/`nan` are rejected. Syntactically valid JSON numbers that overflow binary64 (such as `1e400`) return `ERR_OK` with IEEE-754 `±inf` (an implementation-defined range policy permitted by RFC 8259 §6); callers requiring finite-only values should check `isfinite(*out_val)`.

## Build & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option. See [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) for upstream copyright and license notices.
