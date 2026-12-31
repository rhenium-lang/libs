# Verified Decimal-to-`float64` Parser (`decimal.f64`)

Clean-room, zero-`unsafe`, zero-allocation IEEE-754 binary64 decimal parser written in Rhenium and certified under `--minimal-tcb --no-abort-alloc --verify-translation` (**666/666** elementary proof obligations, `domain_step=0`).

## Architecture

- **16-byte SIMD mantissa scanner:** Uses `vload`, `vpshufb`, `vdot_u8_i8`, and `vdot_i16` to parse 1-to-16-fractional-digit decimals (such as geographic coordinates and JSON floats) in a single 16-byte vector load, with 8-digit SWAR and 16-byte SIMD skipping for long decimals.
- **128-bit Eisel-Lemire fast path:** Resolves general exponents (`[-342, 308]`) via 128-bit normalized `5^q` products (`clz64`, `mul_wide_u64`, `umulh_u64`), including a two-sided interval exit (`b1 == b2`) for truncated `>19`-digit decimals.
- **Exact zero-allocation fallback:** Resolves subnormals, 768-digit halfway ties, and extreme boundaries via a fixed-size stack decimal buffer (`u8[800]`).
- **Exact long-token exponent cancellation:** Tracks digit displacement (`±10^11`) and explicit exponent (`±10^12`) in `i64` before combining, avoiding premature saturation on extreme leading- or trailing-zero inputs (such as `0.` + 1,000,000 zeros + `1e1000000` == `0.1`).

## C ABI & Contract

```c
uint32_t rhn_decimal_parse_f64(const uint8_t *src_ptr, size_t src_len,
                               double *out_val, size_t *out_consumed);
uint32_t rhn_decimal_parse_f64_json(const uint8_t *src_ptr, size_t src_len,
                                    double *out_val, size_t *out_consumed);
```

- Both functions are **prefix parsers** returning the number of bytes consumed in `*out_consumed`. Callers requiring whole-buffer parsing must check `*out_consumed == src_len`.
- In strict RFC 8259 JSON mode (`rhn_decimal_parse_f64_json`), leading `+`, leading zeros (`01`), leading/trailing dots (`.5`, `5.`), and `inf`/`nan` are rejected. Syntactically valid JSON numbers that overflow binary64 (such as `1e400`) return `ERR_OK` with IEEE-754 `±inf` per RFC 8259 §6; callers requiring finite-only values should check `isfinite(*out_val)`.

## Build & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```
