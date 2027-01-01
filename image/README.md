# Verified Image Codecs (`image.qoi`, `image.gif`, `image.bmp`)

Clean-room, zero-`unsafe`, zero-allocation (`--no-abort-alloc`) hardened image codecs written in pure Rhenium and certified under `--minimal-tcb --verify-translation --checked-exports` (`domain_step=0`, zero Rhenium runtime or heap dependencies; `qoi.o` has empty `nm -u`, and `gif.o`/`bmp.o` reference only compiler-emitted freestanding `memset`).

## Modules

- **`image.qoi` (`qoi.rhn`):**
  - Complete QOI v1.0 lossless RGB & RGBA encoder and decoder implementing all 6 chunk opcodes (`QOI_OP_RGB`, `QOI_OP_RGBA`, `QOI_OP_INDEX`, `QOI_OP_DIFF`, `QOI_OP_LUMA`, `QOI_OP_RUN`).
  - Strict header/dimension/overflow checks (`<= 16384 x 16384`, `<= 64 MiB` pixels), run-length overrun rejection, and exact 8-byte end-marker validation.
- **`image.gif` (`gif.rhn`):**
  - Full GIF87a / GIF89a multi-frame decoder: Logical Screen Descriptor, Global & Local Color Tables, Graphic Control Extension (disposal `0..3`, transparency, frame delay), Comment / Application (`NETSCAPE2.0` / `ANIMEXTS1.0` loop count) extensions.
  - **Verified variable-width LZW decompression** (2..12-bit codes, Clear, EOI, KwKwK, deferred clears at 4096 entries) using a caller-owned 4096-entry dictionary workspace inside `GifDecoder` with proved table/stack bounds, cycle-free chain unwinding, anti-LZW-bomb output & code-count limits, 4-pass interlacing, and RGBA8888 compositing.
- **`image.bmp` (`bmp.rhn`):**
  - Hardened Windows BMP v1/v3/v4/v5 decoder supporting 1/4/8/16/24/32-bit pixels, `BI_RGB`, `BI_RLE8`, `BI_BITFIELDS`, and `BI_ALPHABITFIELDS`, both top-down and bottom-up scanlines.
  - Hardened against `INT32_MIN` height negation UB, 32-bit row-stride integer overflow, out-of-bounds `clr_used` / palette indices, non-contiguous/overlapping masks, and RLE8 out-of-bounds runs/deltas.

## Build, Certify & Test

```bash
make lib RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```
