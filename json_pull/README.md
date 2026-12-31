# Verified SIMD Streaming JSON Pull Parser (`json.pull`)

Clean-room, zero-`unsafe`, zero-allocation RFC 8259 streaming pull parser written in Rhenium, decoding numbers directly to IEEE-754 `float64` via `libs/decimal` (`decimal.f64`) and certified under `--minimal-tcb --no-abort-alloc --verify-translation` (**532/532** elementary proof obligations, `domain_step=0`).

## Architecture & Contract

- **Zero heap allocation:** Uses a caller-owned 32-byte `JsonCursor` (on x86-64 C ABI) with a bit-packed 64-level container stack (`u64 container_bits`) and sticky error state (`pull_next` continues returning the recorded error after any failure).
- **SIMD hot scanners:** 16-byte `vload` + `vmovemask` + `ctz32` whitespace skipping and zero-copy raw-span ASCII string scanning with inline RFC 3629 UTF-8 and RFC 8259 escape/paired-surrogate validation (unmatched escaped surrogates are rejected per RFC 8259 §8.2; nesting depth capped at 64).
- **Integrated `decimal.f64`:** Decodes JSON numbers directly to IEEE-754 `float64` without re-scanning (valid overflowing numbers such as `1e400` decode to `±inf` per RFC 8259 §6).
- **Streaming consumers:** Exports step-by-step `rhn_json_pull_next`, whole-document `rhn_json_pull_scan_doc`, newline-delimited `rhn_json_pull_scan_ndjson`, and geometry-aware RFC 7946 GeoJSON bounding-box extraction `rhn_json_pull_canada_bbox` (whitelists RFC 7946 structural keys `features`, `geometry`, `geometries`, `coordinates` including RFC 8259 §8.3 escaped keys, skips all foreign member subtrees such as `properties`/`metadata` and 3rd+ altitude ordinates, and returns zeroed bounds on empty geometries). Callers of `rhn_json_pull_next` must pull through `ERR_EOF` to enforce trailing-token rejection.

## Build & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```
