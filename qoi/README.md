# `qoi` — Verified QOI (Quite OK Image v1.0) Lossless Encoder & Decoder

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation (`--no-abort-alloc`) QOI v1.0 lossless RGB/RGBA encoder and decoder written in pure Rhenium and certified with kernel-only proofs (`--verify-translation --checked-exports`, `domain_step=0`, empty `nm -u`, zero trap instructions).

## Features

- Complete QOI v1.0 lossless RGB (`channels = 3`) and RGBA (`channels = 4`) encoder and decoder implementing all 6 chunk opcodes (`QOI_OP_RGB`, `QOI_OP_RGBA`, `QOI_OP_INDEX`, `QOI_OP_DIFF`, `QOI_OP_LUMA`, `QOI_OP_RUN`).
- Strict header/dimension/overflow checks (`<= 16,384 × 16,384`, `<= 64 MiB` raw pixels), run-length overrun rejection, exact 8-byte end-marker validation with zero trailing garbage, and `--checked-exports` boundary wrappers.

## Build, Certify & Test

```bash
make lib RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option. See [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) for upstream copyright and license notices.
