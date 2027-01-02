# `gif` — Verified GIF87a / GIF89a Multi-Frame Decoder with Verified LZW

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation (`--no-abort-alloc`) hardened GIF87a/GIF89a multi-frame decoder written in pure Rhenium and certified with kernel-only proofs (`--verify-translation --checked-exports`, `domain_step=0`, freestanding `memset` only).

## Features

- Logical Screen Descriptor, Global & Local Color Tables, Graphic Control Extension (disposal `0..3`, transparency, frame delay), Comment / Application (`NETSCAPE2.0` / `ANIMEXTS1.0` loop count) extensions.
- **Verified variable-width LZW decompression** (2..12-bit codes, Clear, EOI, KwKwK, deferred clears at 4096 entries) using a caller-owned 4096-entry dictionary workspace inside `GifDecoder` with proved table/stack bounds, cycle-free chain unwinding, anti-LZW-bomb output & code-count limits, 4-pass interlacing, RGBA8888 compositing, and `--checked-exports` boundary wrappers.

## Build, Certify & Test

```bash
make lib RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option.
