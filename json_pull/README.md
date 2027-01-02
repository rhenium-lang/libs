# Verified SIMD Streaming JSON Pull Parser (`json.pull`)

Verified, zero-`unsafe`, zero-allocation RFC 8259 streaming pull parser written in Rhenium (dual-licensed `Apache-2.0 OR MIT`), decoding numbers directly to IEEE-754 `float64` via [`../decimal`](../decimal/README.md) (`decimal.f64`) and certified with kernel-only proofs (`--no-abort-alloc --verify-translation`, **1,893/1,893** elementary proof obligations, `domain_step=0`, `const=0`, 0 runtime traps).

## Architecture

- **Zero heap allocation:** Uses a caller-owned 32-byte `JsonCursor` (x86-64 C ABI) with a bit-packed 64-level container stack (`u64 container_bits`) and sticky error state (`pull_next` continues returning the recorded error after any failure).
- **Two-stage 64-byte AVX2+PCLMUL structural-tape engine (`scan_document`):**
  - Dispatches dynamically via `cpu_has("avx2,pclmul,bmi1,bmi2,popcnt")` to a 64-byte-per-step AVX2+PCLMUL+BMI1+POPCNT engine. Deploying on hosts without AVX2 requires compiling with a compatible baseline target such as `--mcpu=x86-64` (an `--mcpu=x86-64-v3` build uses AVX2 instructions in its baseline codegen). On any failure in the AVX2 path, `scan_document` replays `scan_document_portable` so error codes and byte offsets match `pull_next` exactly.
  - **Stage 1 (`index_chunk_avx2`):** Computes backslash-escape parity carry, carry-less quote parity (`clmul_u64`), a 2-nibble `vpshufb` 3-property classifier (control bytes, whitespace, structural operators), branchless non-ASCII block queueing with batched AVX2 RFC 3629 UTF-8 validation (`utf8_check_batch_avx2`), batched AVX2 escape and surrogate-pair validation (`validate_escapes_batch_avx2`), an inline 1-`vpmovmskb`/64B overlapping-load long-string skipper handling printable ASCII and `\n`/`\r`, and 8 unconditional BMI1 `tzcnt`+`blsr` extraction slots followed by a conditional 4-slot unrolled block and overflow loop.
  - **Stage 2 (`walk_tape_avx2`):** Consumes chunked structural offsets directly with a bit-packed container stack, specialized 4-token `"key": val,` and fused `}, {` array-of-objects fast paths, SWAR 1–18 digit integer decoding, and a 40-byte fixed-width GeoJSON coordinate-ring fast path (`mulxq`/SWAR) with exact `decimal.f64` fallback.
- **Portable SIMD pull cursor (`pull_next`):** 16-byte `vload` + `vmovemask` + `ctz32` whitespace skipping and zero-copy raw-span ASCII string scanning with inline RFC 3629 UTF-8 and escape/paired-surrogate validation.

## Contracts & Policies

- **Floating-point environment:** Callers must invoke the C ABI in the standard IEEE-754 default floating-point environment (`FE_TONEAREST`, normal subnormal handling without FTZ/DAZ).
- **Unicode & nesting policy:** As a stricter library policy beyond RFC 8259 §8.2's ABNF grammar, unmatched escaped UTF-16 surrogates (`\uD800`..`\uDFFF`) are rejected. Container nesting depth is capped at 64 levels.
- **Numeric parsing & `decimal.f64` limits:** Numbers delegate to [`../decimal`](../decimal/README.md) (`decimal.f64`), inheriting its `10^11` digit-displacement saturation limit documented in [`../README.md`](../README.md). As a library policy, valid finite numbers overflowing binary64 (such as `1e400`) decode to `±inf`.
- **Error reporting (`scan_document` / `scan_ndjson`):** Error codes and `stats.error_offset` are library-defined policies matching `pull_next` byte-for-byte. On any error return (`rc != ERR_OK`), all counter and accumulator fields in `JsonScanStats` are zeroed and `stats.error_offset` records the exact failing byte offset. Callers of `rhn_json_pull_next` must pull through `ERR_EOF` to enforce trailing-token rejection.
- **NDJSON dialect (`rhn_json_pull_scan_ndjson`):** Splits input on `\n` (trailing `\r` and JSON whitespace inside lines are accepted by the JSON parser), silently skips empty or whitespace-only lines, permits an unterminated final record, accumulates counters and `f64_sum` left-to-right across lines (XORing `f64_bits_xor`), and stops on the first invalid line with document-relative `stats.error_offset` and zeroed counters.
- **GeoJSON bounding box (`rhn_json_pull_canada_bbox`):** Computes planar 2D `[min_lon, max_lon, min_lat, max_lat]` extrema and left-to-right `coord_sum` assuming valid GeoJSON geometry structure. It whitelists RFC 7946 structural keys (`features`, `geometry`, `geometries`, `coordinates`, including RFC 8259 §8.3 escaped keys), skips foreign member subtrees (`properties`, `metadata`, etc.) and 3rd+ altitude ordinates, and returns zeroed bounds on empty geometries; it does not perform full GeoJSON schema validation or compute minimal antimeridian-spanning boxes (RFC 7946 §5.2).
- **Attribution:** Two-stage 64-byte AVX2+PCLMUL structural-tape indexing and 3-table `vpshufb` UTF-8 validation draw on the algorithms published by Daniel Lemire, Geoff Langdale, and John Keiser in [`simdjson`](https://github.com/simdjson/simdjson) (`Apache-2.0 OR MIT`); see [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).

## Build & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option. See [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) for upstream copyright and license notices.
