# `bmp` — Verified Hardened Windows BMP v1/v3/v4/v5 Decoder

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation (`--no-abort-alloc`) hardened Windows BMP v1/v3/v4/v5 decoder written in pure Rhenium and certified with kernel-only proofs (`--verify-translation --checked-exports`, `domain_step=0`, freestanding `memset` only).

## Features

- Supports DIB v1/v3/v4/v5 headers, 1/4/8/16/24/32-bit pixels, `BI_RGB`, `BI_RLE8`, `BI_BITFIELDS`, `BI_ALPHABITFIELDS`, and both bottom-up and top-down scanlines.
- Hardened against `INT32_MIN` height negation UB, 32-bit row-stride integer overflow, out-of-bounds `clr_used` / palette indices, non-contiguous/overlapping masks, RLE8 out-of-bounds runs/deltas, and `--checked-exports` boundary wrappers.

## Build, Certify & Test

```bash
make lib RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option.
