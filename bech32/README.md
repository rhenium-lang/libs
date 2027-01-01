# Verified Bech32 / Bech32m, Base32 & Base58Check Codecs (`bech32.codec`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation checksummed address and binary-to-text codecs written in pure Rhenium — implementing **BIP-173 Bech32**, **BIP-350 Bech32m** (including **SegWit v0..v16**), **RFC 4648 Base32 / Base32hex / Crockford Base32**, and **Bitcoin Base58 / Base58Check** (delegating double-SHA256 to the certified constant-time `crypto.sha256` module) — certified under `--minimal-tcb --no-abort-alloc --verify-translation --checked-exports` (`domain_step=0`, no libc dependency beyond compiler-emitted freestanding `memcpy`/`memset`).

## Features & Contracts

- **BIP-173 Bech32 & BIP-350 Bech32m (`bech32_encode`, `bech32_decode`, `convert_bits`, `bech32_encode_segwit`, `bech32_decode_segwit`):**
  - Exact polymod checksum distinguishing `BECH32_VARIANT_BECH32` (`1`, const `1`) vs `BECH32_VARIANT_BECH32M` (`2`, const `0x2bc830a3`).
  - Strict HRP validation (`1..=83` bytes of ASCII `33..=126`, rejecting mixed case across the entire string), last-`'1'` separator discovery, syntax validation checked before checksum verification, and configurable `max_len` (`BECH32_DEFAULT_MAX_LEN = 90` for BIP-173/350, up to `BECH32_EXTENDED_MAX_LEN = 4,096` for BOLT11/Nostr/Age). BIP-173's 4-error detection guarantee applies up to 90 characters; the underlying BCH code has period 1,023, so extended strings longer than 1,023 characters lose detection for certain 2-symbol error pairs spaced 1,023 symbols apart.
  - General `convert_bits` (`1..=8` ↔ `1..=8` bits) with strict BIP-173 padding checks (rejecting excess `>= from_bits` trailing zero bits or any non-zero trailing pad bits with `ERR_INVALID_PADDING`).
  - SegWit address codec enforcing BIP-173 Bech32 for witness v0 (exact `20` or `32` bytes) and BIP-350 Bech32m for witness v1..v16 (`2..=40` bytes) under the 90-character limit.
- **RFC 4648 Base32 / Base32hex & Crockford Base32 (`base32_encoded_len`, `base32_encode`, `base32_decode`):**
  - Supports `BASE32_STD` (`0`), `BASE32_HEX` (`1`), and `BASE32_CROCKFORD` (`2`), with orthogonal flags: `BASE32_FLAG_PADDED` (`1`, rejected for Crockford), `BASE32_FLAG_IGNORE_CASE` (`2`, decode), and `BASE32_FLAG_FORGIVING` (`4`, Crockford decode).
  - Crockford Base32 uses RFC 4648 left-aligned byte packing (not right-aligned integer packing), rejects hyphens, check symbols, and `U`/`u`, and is case-sensitive by default: `BASE32_FLAG_FORGIVING` alone maps uppercase `I`/`L` → `1` and `O` → `0`; combine with `BASE32_FLAG_IGNORE_CASE` to also map lowercase `i`/`l`/`o`.
  - Strict RFC 4648 §3.5 canonical decode rejecting invalid lengths mod 8 (`1`, `3`, `6`), misplaced/invalid `'='` pad counts, non-alphabet chars (`ERR_INVALID_SYNTAX`), and non-zero trailing pad bits (`ERR_INVALID_PADDING`).
  - Bounded caps with encode → decode round-trip closure: `MAX_BASE32_RAW_LEN = 1,048,576` B (1 MiB) encodes within `MAX_BASE32_ENC_LEN = 1,677,728` B and decodes back cleanly (unpadded encoded inputs at `MAX_BASE32_ENC_LEN` decode up to `1,048,580` B when `dst` is sized accordingly).
- **Bitcoin Base58 & Base58Check (`base58_encode`, `base58_decode`, `base58check_encode`, `base58check_decode`):**
  - Bitcoin alphabet (`123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`) with exact leading `0x00` ↔ `'1'` preservation using a fixed 1,408-byte stack scratch buffer (zero heap allocation).
  - DoS-resistant caps bounding quadratic $O(n^2)$ base conversion: `MAX_BASE58_RAW_LEN = 1,024` B encodes within `MAX_BASE58_ENC_LEN = 1,400` B (worst case `1,024 × 0xFF` is `1,399` chars) and decodes back cleanly; `MAX_BASE58CHECK_PAYLOAD_LEN = 1,020` B (`+ 4` checksum bytes = `1,024` B). Arbitrary `1,400`-char encoded inputs (such as `1,400 × 'z'` → `1,026` B or `1,400 × '1'` → `1,400` B) decode safely when `dst` is sized accordingly or return `ERR_BUFFER_TOO_SMALL`.
  - Base58Check delegates double-SHA256 (`SHA-256(SHA-256(payload))[0..4]`) to the certified constant-time `crypto.sha256` module (links `librhenium_crypto.a`).

## Side-Channel & Secret-Handling Scope

Only the underlying `crypto.sha256` module is constant-time. The Bech32, Base32, and Base58/Base58Check codecs use data-dependent branches, loop lengths, and table lookups, and do not explicitly wipe stack scratch buffers. Callers encoding or decoding secret material (such as Bitcoin WIF private keys, Nostr `nsec`, or age identities) should not rely on these codecs for side-channel resistance or secret zeroization.

## Verification Scope (What Is and Is Not Formally Proved)

- **Formally proved by the `--minimal-tcb` elementary kernel (`1,298 / 1,298` obligations, `domain_step=0`):**
  - Memory safety (every array and slice access statically in bounds), shift-width safety, zero unintended integer overflow/underflow, zero division by zero, loop termination across all codecs and scratch loops, and declared output bounds (`out_len <= dst.len`, `out_variant <= 2`, `out_witver <= 16`).
- **Translation validation & remaining trusted base:**
  - Built with `--verify-translation` (formal translation validation where supported, bounded differential validation on looped kernels). The compiler frontend/IR lowering, machine codegen, C wrapper glue, and linking remain in the trusted base; standalone `make verify` replays `.rhcert` against the minimal kernel and enforces via `nm -u` that `bech32_codec.o` depends on no external symbols other than `__rhn_6crypto6sha256__sha256` and compiler-emitted freestanding `memcpy`/`memset` (which freestanding targets must supply), but does not re-link the certificate to `.o`/`.a`.
- **Not formally proved (tested by official spec vectors, bit-stream oracles, and corruption/atomicity sweeps in `test/test_bech32.c`):**
  - Mathematical equivalence to BIP-173/BIP-350 polymod & SegWit, RFC 4648 Base32/Base32hex/Crockford bit packing, Bitcoin Base58 arithmetic, and error-path output atomicity.

## C ABI Status Codes & `--checked-exports` Contract

All `rhn_*` functions validate inputs and buffer capacities **before** writing output buffers (`dst`, `hrp_dst`, `data_dst`, `out_prog`): on any codec error returned by `rhn_*`, output buffers remain untouched and scalar `out_*` parameters are zeroed. Prefer the `<sym>_checked(..., int32_t *out_result)` wrappers by default; input and output buffers must not overlap (`*_checked` rejects NULL, overlap, misalignment, or contract violations before entering the codec body, returning a non-zero `rhenium_checked_status_t` and leaving both output buffers and `out_*` scalars unchanged; overlap is undefined behavior on unchecked `rhn_*` calls).

| Code | Constant | Meaning |
| ---: | --- | --- |
| `0` | `ERR_OK` | Operation succeeded. |
| `-1` | `ERR_INVALID_ARG` | Invalid variant, flags, bit width, or `max_len`; invalid `expected_hrp` in `bech32_decode_segwit`; out-of-range symbol in `convert_bits`/`bech32_encode`; invalid SegWit version/program length on encode; or input exceeding Base32/Base58/`convert_bits` size caps. |
| `-2` | `ERR_INVALID_SYNTAX` | Malformed Bech32/Bech32m input (including exceeding `max_len` or data cap), malformed HRP, missing separator, mixed case, invalid alphabet or padding syntax, Base58Check `< 4` decoded bytes, or SegWit decode HRP/version/program-length mismatch. |
| `-3` | `ERR_INVALID_CHECKSUM` | Bech32/Bech32m polymod mismatch, SegWit v0/v1+ variant mismatch, or Base58Check double-SHA256 checksum mismatch. |
| `-4` | `ERR_INVALID_PADDING` | Non-zero trailing pad bits (or excess `>= from_bits` zero bits in `convert_bits`). |
| `-5` | `ERR_BUFFER_TOO_SMALL` | Caller output buffer is smaller than required (`dst` untouched, scalar `out_*` zeroed). |

## Build, Certify & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

C/C++ consumers linking `bech32/build/librhenium_bech32.a` must also link `crypto/build/librhenium_crypto.a` for `crypto.sha256`.

## License

Dual-licensed under `Apache-2.0 OR MIT` (`Copyright (c) 2026 Stanislav Pidhorskyi <stpidhorskyi@gmail.com>`). See repository root `LICENSE-APACHE` and `LICENSE-MIT`.
