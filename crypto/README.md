# Verified Constant-Time Cryptography (`crypto.*`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation cryptographic primitives written in Rhenium using the compile-time `secret` constant-time type system and certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, `domain_step=0`, `const=0`, zero trap instructions).

## Modules

- **`crypto.chacha20_poly1305` (`chacha20_poly1305.rhn`):**
  - Full RFC 8439 ChaCha20 stream cipher, Poly1305 MAC (one-shot and streaming `Poly1305State`), and ChaCha20-Poly1305 AEAD (`seal` and verify-then-decrypt `open`).
  - Portable 4-block interleaved 128-bit SIMD (`secret u32x4` with zero shuffles in the 10 double-rounds and `vzip`/`vshuffle` 4x4 transpose) compiling natively to SSE2 on x86-64 and NEON on AArch64, with runtime `cpu_has` dispatch to 8-block 256-bit AVX-512VL / AVX2 (`u32x8`) for messages >= 512 bytes. On baseline `--mcpu=generic` and AVX-512 target builds (`!target_has("avx2") || target_has("avx512f")`), runtime `cpu_has("avx512f,avx512vl")` upgrades bulk ChaCha20 (>= 1024 bytes) to 16-block 512-bit AVX-512 (`u32x16`); AVX2-baseline non-AVX-512 builds (such as `--mcpu=x86-64-v3`) select the 256-bit AVX-512VL kernels to avoid 512-bit vector splitting.
  - Vectorized bulk Poly1305 via runtime `cpu_has` dispatch to 2x4-way AVX-512VL (`u64x4`) or 4-way AVX2 radix-$2^{26}$ kernels (>= 256 bytes), upgrading to 2x8-way 512-bit AVX-512 (`u64x8`, >= 512 bytes) on `--mcpu=generic` and AVX-512 target builds; short inputs, tails, and portable targets use constant-time radix-$2^{64}$ (`mul_wide_u64`, `addc_u64`, `ct_select`).
  - When `cpu_has("avx2")` is available, AEAD `seal` uses a fused 2-block (`u32x8`) OTP + payload path for 1..64-byte messages (using AVX-512VL when available) and an 8 KiB ChaCha20 + Poly1305 pipeline with precomputed key powers and zero stack bounce buffer for messages >= 512 bytes; portable builds retain 4 KiB chunks.
  - Strict 32-bit block-counter overflow rejection (`ERR_COUNTER_OVERFLOW = -3`), constant-time 16-byte tag verification (`ct_select` barrier), and full output zeroization on authentication failure.
- **`crypto.sha256` (`sha256.rhn`):**
  - Full FIPS 180-4 SHA-256 (one-shot `rhn_sha256` and streaming `Sha256State`) and RFC 2104 / RFC 4231 HMAC-SHA256 (one-shot, streaming `HmacSha256State`, and constant-time `rhn_hmac_sha256_verify`).
  - Runtime `cpu_has("avx2,bmi1,bmi2")` dispatch to a compact 2-block interleaved SIMD message schedule (`u32x8`, upgrading to AVX-512VL when `cpu_has("avx512f,avx512vl")` is also available) paired with BMI2 `rorx` 8-round scalar compression for multi-block inputs, plus a BMI2 `rorx` fast path for short one-shot inputs (< 128 bytes); portable targets use a rolling 16-word scalar engine.
  - Enforces the FIPS 180-4 $< 2^{64}$-bit ($< 2^{61}$-byte) message-length limit with sticky `ERR_MSG_TOO_LONG = -3` and validates streaming state integrity and post-finalization lifecycle on every C ABI call.
- **`crypto.blake3` (`blake3.rhn`):**
  - Full BLAKE3 specification: standard hash, keyed MAC with `secret` 32-byte key (`rhn_blake3_keyed_hash`, constant-time `rhn_blake3_keyed_verify`), key derivation (`derive_key`), and seekable arbitrary-length XOF (`rhn_blake3_finalize_seek`).
  - Stack-only streaming `Blake3Hasher` with 54-CV Merkle stack (`secret u32[432]`, supporting streams strictly below $2^{64}$ bytes, i.e., $0 \le \ell \le 2^{64}-1$, with zero heap allocation) plus lean single-chunk (`<= 1024` B) one-shot fast paths.
  - Portable 4-chunk parallel 128-bit SIMD (`secret u32x4`) with runtime `cpu_has` dispatch to 8-chunk AVX2 (`u32x8`) and 16-chunk AVX-512 (`u32x16`, `avx512f,avx512vl`).
- **`crypto.sha512` (`sha512.rhn`):**
  - Full FIPS 180-4 SHA-512 and SHA-384 (one-shot and streaming `Sha512State` / `Sha384State` with proved overflow-free 128-bit bit-length tracking enforcing $< 2^{125}$ bytes via sticky `ERR_MSG_TOO_LONG = -3`).
  - Full RFC 2104 / RFC 4231 HMAC-SHA512 and HMAC-SHA384 (one-shot, streaming `HmacSha512State` / `HmacSha384State`, and constant-time `rhn_hmac_sha512_verify` / `rhn_hmac_sha384_verify`).
  - Full RFC 5869 HKDF-SHA256 (importing `crypto.sha256`) and HKDF-SHA512 (`extract`, `expand`, and one-shot `hkdf_*`), statically enforcing `out_okm.len <= 255 * HashLen` (`8160` B / `16320` B) and keeping IKM, PRK, and OKM `secret` end-to-end.
- **`crypto.aes_gcm` (`aes_gcm.rhn`):**
  - NIST FIPS 197 + SP 800-38D AES-128-GCM and AES-256-GCM (`seal`, verify-then-decrypt `open`, plus single-block `aes128_encrypt_block` / `aes256_encrypt_block`).
  - **100% table-free, bitsliced AES (`secret`-typed):** zero S-box lookup tables or T-tables indexed by secret data. SubBytes uses an algebraic $\mathrm{GF}(((2^2)^2)^2)$ tower-field circuit operating across 8 blocks in parallel (`secret u64x2`, SSE2/NEON) or 4 blocks (`secret u64`).
  - **Table-free Karatsuba $\mathrm{GF}(2^{128})$ GHASH:** runtime `cpu_has("pclmul")` (x86-64 `pclmulqdq`) and `cpu_has("pmull")` (AArch64 `pmull`) dispatch via `clmul_u64x2`, with a `ct_select`-barriered portable 64×64→128 carry-less multiply fallback (selectable at compile time via `-D FORCE_PORTABLE_GHASH` for testing).
  - Supports both standard 96-bit (12-byte) nonces and arbitrary non-empty nonces via SP 800-38D §7.1 GHASH $J_0$ derivation, with exact $\mathrm{inc}_{32}$ counter wrapping and fail-closed `plaintext` zeroization on authentication failure or invalid-argument errors.
- **`crypto.x25519` (`x25519.rhn`):**
  - RFC 7748 X25519 Diffie-Hellman (`rhn_x25519`, `rhn_x25519_basepoint`) and exported constant-time 5-limb radix-$2^{51}$ $\mathrm{GF}(2^{255}-19)$ arithmetic (`Fe25519`).
  - Constant-time Montgomery ladder using `ct_select`-barriered `fe_cswap`, RFC 7748 scalar clamping, incoming $u$-coordinate MSB masking, canonical $\bmod p$ finalization, and RFC 7748 §6.1 all-zero low-order shared secret rejection (`ERR_LOW_ORDER = -4`).
- **`crypto.ed25519` (`ed25519.rhn`):**
  - RFC 8032 Ed25519 keypair derivation (`rhn_ed25519_public_key`, `rhn_ed25519_keypair`), deterministic signing (`rhn_ed25519_sign`), and strict verification (`rhn_ed25519_verify`), built on `crypto.sha512` and `crypto.x25519`.
  - Extended twisted Edwards coordinates $(X : Y : Z : T)$ with complete unified addition, constant-time 4-bit fixed-window scalar multiplication (`ct_select` table scan, zero secret indexing), and constant-time $\bmod L$ scalar arithmetic.
  - `ed25519_sign` derives $(s, \text{prefix}, A)$ directly from the 32-byte `secret` seed to prevent mismatched-public-key misuse.
  - Strict verification enforces canonical $0 \le S < L$, canonical point encodings ($0 \le y < p$, no negative-zero $x = 0 \land \text{sign} = 1$) for both `pk` and `R`, rejects small-order public keys ($[8]A = \mathcal{O}$) and small-order $R$ ($[8]R = \mathcal{O}$), and checks the non-cofactored equation $[S]B = R + [k]A$.

## C ABI Error Codes & Two-Level `--checked-exports` Contract

Every raw `rhn_*` C entrypoint returning `int32_t` uses a uniform status convention:

| Code | Constant | Meaning |
| ---: | --- | --- |
| `0` | `ERR_OK` | Operation succeeded (and MAC/AEAD tag or Ed25519 signature verified where applicable). |
| `-1` | `ERR_INVALID_ARG` | Invalid slice length (e.g., key/nonce/tag/signature size, empty GCM nonce, HKDF OKM $> 255 \times \text{HashLen}$, PRK $< \text{HashLen}$, or $> 256$ MiB per call), corrupted/uninitialized/zeroized streaming state, or use-after-final on a consumed state. |
| `-2` | `ERR_AUTH_FAILED` | Constant-time tag/MAC mismatch (`rhn_chacha20_poly1305_open`, `rhn_aes128_gcm_open`, `rhn_aes256_gcm_open`, `rhn_poly1305_verify`, `rhn_hmac_sha256_verify`, `rhn_hmac_sha384_verify`, `rhn_hmac_sha512_verify`, `rhn_blake3_keyed_verify`) or invalid/non-canonical/small-order Ed25519 signature/key (`rhn_ed25519_verify`). In AEAD `open`, `plaintext` is fully zeroed before returning `-2`. |
| `-3` | `ERR_COUNTER_OVERFLOW` / `ERR_MSG_TOO_LONG` | 32-bit ChaCha20 block counter overflow, FIPS 180-4 $\ge 2^{61}$-byte SHA-256/HMAC limit, $\ge 2^{125}$-byte SHA-512/SHA-384/HMAC limit, BLAKE3 $\ge 2^{64}$-byte stream limit, or XOF `seek_offset + out_len > UINT64_MAX` wrap guard. |
| `-4` | `ERR_LOW_ORDER` | RFC 7748 §6.1 all-zero X25519 shared secret produced by a low-order peer public key (`rhn_x25519`). |

### Using `--checked-exports` Wrappers Safely

Every `export c` symbol ships with a `<sym>_checked` boundary wrapper generated by `--checked-exports`. Notice the **two-level return contract**:

1. The wrapper's return value (`rhenium_checked_status_t`) reports **boundary validation only**: `RHENIUM_CHECKED_OK` (`0`), `RHENIUM_CHECKED_ERR_NULL_POINTER` (`1`), `RHENIUM_CHECKED_ERR_OVERLAP` (`2`), `RHENIUM_CHECKED_ERR_PRECONDITION` (`3`), `RHENIUM_CHECKED_ERR_REFINEMENT` (`4`), `RHENIUM_CHECKED_ERR_SIZE_OVERFLOW` (`5`), or `RHENIUM_CHECKED_ERR_MISALIGNED` (`6`).
2. For functions returning `int32_t`, the cryptographic result (`0`, `-1`, `-2`, `-3`, `-4`) is written to the final `int32_t *out_result` parameter **only when the wrapper returns `RHENIUM_CHECKED_OK`**. Callers MUST check **both** `status == RHENIUM_CHECKED_OK` **and** `rc == 0`:

```c
int32_t rc = -1;
rhenium_checked_status_t st = rhn_aes256_gcm_open_checked(
    key, 32, nonce, 12, aad, aad_len,
    ciphertext, len, tag, 16, plaintext, len,
    &rc
);
if (st != RHENIUM_CHECKED_OK || rc != 0) {
    // Reject: either C boundary check failed (st != 0) or tag/args failed (rc != 0).
}
```

## Security & Operational Notes

- **Compile-time `secret` enforcement:** All key material, plaintexts, hash/AEAD states, field limbs, and private scalars carry `secret`. Secret-dependent branches, memory/table indices, shifts, divisions (`/` and `%`), and implicit `secret` $\to$ public conversions are rejected at compile time (verified by 11 `test/neg_*.rhn` fixtures plus positive control `test/pos_secret_ct.rhn`).
- **Nonce and one-time-key uniqueness (critical):**
  - Never reuse a `(key, nonce)` pair under the same key with ChaCha20, ChaCha20-Poly1305, AES-128-GCM, or AES-256-GCM.
  - For AES-GCM, prefer 96-bit (12-byte) nonces and follow NIST SP 800-38D §8 invocation limits (at most $2^{32}$ encryptions per key with random 96-bit nonces; shorter nonces reduce collision bounds).
  - Standalone Poly1305 (`rhn_poly1305_*`) is a **one-time authenticator** (RFC 8439 §2.5): each 32-byte key MUST be fresh, unpredictable, and never reused across messages.
- **Non-overlapping buffers (no in-place AEAD):** Raw `rhn_*` and `*_checked` functions carry `noalias` contracts; input and output slices (e.g., `plaintext` and `ciphertext`) must not overlap.
- **Streaming state lifecycle:**
  - `rhn_poly1305_final`, `rhn_sha256_final`, `rhn_hmac_sha256_final`, `rhn_sha512_final`, `rhn_sha384_final`, `rhn_hmac_sha512_final`, and `rhn_hmac_sha384_final` scrub the state and mark it inactive (`active = 0` / `state_status = 0`); subsequent `update` or `final` calls without re-initialization return `-1` (`ERR_INVALID_ARG`). `rhn_sha512_final` / `rhn_sha384_final` / `rhn_hmac_sha512_final` / `rhn_hmac_sha384_final` also zero valid-length output buffers when returning `-1` or `-3`.
  - `rhn_blake3_finalize` and `rhn_blake3_finalize_seek` are non-mutating per the BLAKE3 specification; callers should call `rhn_blake3_zeroize` when finished with keyed/secret hashers.
- **Zeroization boundary & `-O2`/`-O3` DSE:** Escaping wipes (`rhn_*_zeroize`, `*_final` state scrubbing, and AEAD `open` failure plaintext zeroization) operate on caller-owned buffers and are preserved in optimized machine code. Internal non-escaping stack temporaries are wiped in source as defense-in-depth, though LLVM dead-store elimination removes dead stores to local stack frames until a volatile zeroize intrinsic is exposed by the compiler.
- **Object external symbols (`nm -u`):** All 7 object files have zero Rhenium runtime symbols (`__rhn_rt*`, `calloc`, `free`, `abort`). `chacha20_poly1305.o`, `sha256.o`, and `x25519.o` have empty `nm -u`. `blake3.o`, `sha512.o`, and `aes_gcm.o` emit only `U memset` (LLVM aggregate stack zero-initialization), and `ed25519.o` emits `U memset` and `U memcpy` (LLVM aggregate struct lowering); cross-module calls (`sha512.o` → `sha256.o`, `ed25519.o` → `sha512.o`/`x25519.o`) resolve internally within `librhenium_crypto.a`.

## Build, Certify & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
make test-portable RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
make bench RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

`make test-portable` builds and verifies the library with `-D FORCE_PORTABLE_CRYPTO`, disabling x86 runtime SIMD dispatch in `crypto.chacha20_poly1305` and `crypto.sha256` so the portable code paths are exercised on hosts with AVX2/AVX-512.

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option. See [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) for upstream copyright and license notices.
