# Verified LZ4 Block & Frame Codec (`lz4.block`, `lz4.frame`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation LZ4 block codec, LZ4 Frame v1.6.4 codec, and xxHash32 written in Rhenium and certified with kernel-only proofs (`--no-abort-alloc --verify-translation`, **1,440 + 349 = 1,789/1,789** elementary proof obligations, `domain_step=0`, `const=0`).

## Architecture & Format Contract

- **Static memory-safety proofs:** Eliminates offset wraparound, out-of-bounds match copies, `0xFF` length-extension overflows, and truncated/corrupt frame reads with zero compiler-inserted traps (`0` `ud2`/`int3`), zero Rhenium runtime symbols, and zero heap allocations.
- **Block compressor (`lz4.block`):** Uses a stack-resident 16 KiB `u16[8192]` wrapped-offset hash table with 5-byte `sqrt(2)` hashing (`word * 0x6a09e667f3000000 >> 51`), adaptive skip stepping (`miss = 14`, `step = miss >> 3`), backward match extension, `load_le64` XOR + `ctz64` forward extension, and inline fast sequence emission (`<= 269 B` literals, `<= 273 B` matches) using `u8x16` wild copies. The workspace-taking entry points (`rhn_lz4_compress_block_ws`, `rhn_lz4_frame_compress_ws`) preserve ABI compatibility and validate `ws.len >= 4096`.
- **Block decompressor (`lz4.block`):** Uses a two-phase 340B/580B-margin SIMD (`u8x16`) fast loop: `decompress_fast_pre64k` for `op < 65536` and `decompress_fast_post64k` for `op >= 65536`, where `op >= 65536` statically proves `offset <= cur_op` for every 16-bit offset. Inline paths handle 1-byte extended literals (`<= 269 B`), 1-byte extended matches (`<= 273 B`), and short offsets (`1..15` via 8-byte copies and branchless packed-multiplier expansion), with cold out-of-line multi-byte extensions and an exact tail loop.
- **Strict LZ4 block end-of-block rules:** Consistently across fast and tail loops, `decompress_block` rejects empty input (`0x00` encodes 0 bytes), rejects `offset == 0`, rejects blocks ending immediately in a match, requires both `LASTLITERALS >= 5` final literals and `MFLIMIT >= 12` bytes from the last match start to block end whenever any match occurred, and prioritizes `ERR_TRUNCATED` (`-2`) over `ERR_OUTPUT_TOO_SMALL` (`-1`) on truncated extended literal lengths.
- **LZ4 Frame v1.6.4 & xxHash32 (`lz4.frame`):** Supports a single normal frame (up to 256 MiB raw input) with optional leading skippable frames (`0x184D2A50..5F`), independent or linked blocks (`64 KiB`–`4 MiB`), block checksums, content checksums (2×-unrolled hybrid 2-scalar / 2-SIMD `u64x2` `xxh32_stripes` with zero-carry-buffer streaming), and content size verification. Preset dictionaries (`dictID`), trailing skippable frames, and concatenated multi-frame streams are explicitly rejected.

## Build & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option. See [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) for upstream copyright and license notices.
