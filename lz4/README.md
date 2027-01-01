# Verified LZ4 Block & Frame Codec (`lz4.block`, `lz4.frame`)

Clean-room, zero-`unsafe`, zero-allocation LZ4 block codec, LZ4 Frame v1.6.4 codec, and xxHash32 written in Rhenium and certified under `--minimal-tcb --no-abort-alloc --verify-translation` (**874 + 291 = 1,165/1,165** elementary proof obligations, `domain_step=0`).

## Architecture & Format Contract

- **Static memory-safety proofs:** Eliminates offset wraparound, out-of-bounds match copies, `0xFF` length-extension overflows, and truncated/corrupt frame reads with zero compiler-inserted traps and zero heap allocations.
- **Zero heap allocation:** Uses a 16 KiB L1-resident hash table (`u32[4096]`) via either a caller-provided workspace (`rhn_lz4_compress_block_ws`, `rhn_lz4_frame_compress_ws`) or stack storage.
- **Strict LZ4 block end-of-block rules (matching `LZ4_decompress_safe`):** Consistently across both the SIMD fast loop and exact tail loop, `decompress_block` rejects empty input (`0x00` encodes 0 bytes), rejects blocks ending immediately in a match, requires both `LASTLITERALS >= 5` final literals and `MFLIMIT >= 12` bytes from the last match start to block end whenever any match occurred, and distinguishes `ERR_TRUNCATED` (`-2`) from `ERR_OUTPUT_TOO_SMALL` (`-1`) even when the destination buffer is smaller than an incomplete extended length.
- **LZ4 Frame v1.6.4 profile:** Supports a single normal frame (up to 256 MiB raw input) with optional leading skippable frames, independent or linked blocks (`64 KiB`–`4 MiB`), block checksums, content checksums (xxHash32), and content size verification. Preset dictionaries (`dictID`), trailing skippable frames, and concatenated multi-frame streams are explicitly rejected.

## Build & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```
