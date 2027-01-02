# Verified Base64, Hex, and Percent-Encoding (`base.base64`, `base.hex`, `base.percent`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation RFC 4648 (Base64 & Base16/Hex) and RFC 3986 (Percent-Encoding) codecs written in pure Rhenium and certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, `domain_step=0`, zero undefined external symbols `nm -u`).

## Modules

- **`base.base64` (`base64.rhn`):**
  - Full RFC 4648 Base64 across all four profiles: Standard padded (`B64_STD = 0`), Standard unpadded (`B64_STD_NO_PAD = 1`), URL-safe padded (`B64_URL = 2`), and URL-safe unpadded (`B64_URL_NO_PAD = 3`).
  - Strict canonical RFC 4648 §3.5 decoding: rejects non-alphabet bytes, whitespace, misplaced or malformed `=` padding, invalid lengths, and any non-zero trailing pad bits.
  - Portable 16-byte SIMD (`u8x16` / `u32x4`) branchless encode (12→16) and decode (16→12) loops with exact output sizing helpers (`rhn_base64_encoded_len`, `rhn_base64_decoded_max_len`, `rhn_base64_decoded_exact_len`).
  - Constant-time `secret`-typed encode/decode APIs (`rhn_base64_encode_secret`, `rhn_base64_decode_secret`) statically checked by Rhenium's `secret` type system (zero table lookups, zero secret branches/indices/shifts/divisions, full output zeroization on failure).
- **`base.hex` (`hex.rhn`):**
  - RFC 4648 §8 Base16/Hex lowercase and uppercase encoding with 16-byte SIMD (`u8x16`) nibble expansion, strict case-insensitive decoding with 16-byte SIMD packing, exact sizing helpers (`rhn_hex_encoded_len`, `rhn_hex_decoded_len`), and constant-time `secret`-typed encode/decode (`rhn_hex_encode_secret`, `rhn_hex_decode_secret`).
- **`base.percent` (`percent.rhn`):**
  - RFC 3986 §2.3 strict unreserved mode (`PERCENT_UNRESERVED = 0`, passing `ALPHA / DIGIT / "-" / "." / "_" / "~"` literally and emitting uppercase `%HH`) and form-query mode (`PERCENT_QUERY = 1`, mapping space `0x20` ↔ `+`).
  - Strict `%HH` decoding rejecting truncated (`%`, `%A`) and non-hex (`%GG`) escapes, with 16-byte SIMD ASCII pass-through and exact pre-sizing helpers (`rhn_percent_encoded_len`, `rhn_percent_decoded_len`).

## C ABI Error Codes & Limits

- Raw inputs are capped at **256 MiB** (`268,435,456` B); encoded inputs guarantee full round-trip closure (`357,913,944` B for Base64, `512 MiB` for Hex, `768 MiB` for Percent).
- Every `export c` entrypoint ships with a `--checked-exports` `<sym>_checked` boundary wrapper validating null pointers, slice overlap (`noalias`), and preconditions.

## Build, Certify & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option. See [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) for upstream copyright and license notices.
