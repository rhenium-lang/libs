# Verified Snappy Block & Framing Codec (`snappy.codec`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation Snappy raw block compressor/decompressor/validator, Snappy Framing Format codec, and Castagnoli CRC-32C library written in pure Rhenium and certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, **1,107/1,107** elementary kernel-checked obligations, `domain_step=0`, empty `nm -u`, zero trap instructions, `< 4 KiB` call-graph stack budget).

## Architecture & Format Contract

- **Snappy Raw Block Format (`format_description.txt`):**
  - **Strict canonical varint header:** Reads and writes little-endian 32-bit uncompressed length varints (`0 .. 2^32 - 1`), strictly rejecting truncated headers (`ERR_TRUNCATED`), >32-bit overflow (`>= 6` bytes or 5th byte `>= 0x10`, `ERR_VARINT_OVERFLOW`), and overlong multi-byte varints ending in `0x00` (`ERR_OVERLONG_VARINT`). Rejecting overlong varints is a deliberate canonical-encoding hardening deviation from upstream `libsnappy`'s permissive `Parse32WithLimit`; canonical Snappy encoders (including upstream `libsnappy` and this library) always emit minimal varints.
  - **Complete tag decoding & validation:** Supports short literals (`1..60` bytes) plus 1/2/3/4-byte little-endian extended literal lengths (overflow-safe even for `0xFFFFFFFF` raw length fields; non-minimal literal length encodings are accepted per the spec), `COPY_1` (11-bit offset `1..2047`, length `4..11`), `COPY_2` (16-bit offset `1..65535`, length `1..64`), and `COPY_4` (32-bit offset `1..2^32 - 1`, length `1..64`).
  - **Proved zero-OOB overlapping RLE copy:** Strictly rejects `offset == 0` and `offset > out_pos` (`ERR_INVALID_OFFSET`), rejects trailing bytes after reaching `uncompressed_length` (`ERR_TRAILING_DATA`), rejects premature EOF (`ERR_TRUNCATED`), accelerates `offset >= 16`, `offset >= 8`, and RLE `offset = 1, 2, 4` when buffer slack within `uncompressed_length` allows (never writing past `uncompressed_length`), and falls back to a proved byte-by-byte overlapping copy for arbitrary offsets and exact tails.
  - **Fast caller-workspace hash-table encoder:** Compresses in 64 KiB fragments using a caller-provided 16 KiB L1-resident `u16[8192]` hash table (`rhn_snappy_workspace_u16_len() == 8192`) with 64-bit `load_le64` + `ctz64` match extension, backward match extension, and incompressible skip acceleration. Output never exceeds the official `rhn_snappy_max_compressed_length(n) = 32 + n + n / 6` bound (capped at `MAX_BLOCK_SIZE = 256 MiB`, returning `0` when `n > MAX_BLOCK_SIZE`).
  - **Zero-allocation validator:** `rhn_snappy_validate_compressed_block` validates any raw Snappy block up to `MAX_BLOCK_SIZE` (256 MiB) without allocating or writing an output buffer, matching `rhn_snappy_decompress_block` length and format checks. `rhn_snappy_uncompressed_length` is a header-only varint reader supporting the full 32-bit `0 .. 2^32 - 1` range.
- **Snappy Framing Format (`framing_format.txt`):**
  - **Stream identifier (`0xFF`):** Requires leading `0xFF 0x06 0x00 0x00 "sNaPpY"` and accepts repeated mid-stream `0xFF` stream identifiers (concatenated framed streams), strictly rejecting malformed headers (`ERR_INVALID_MAGIC`).
  - **Data chunks (`0x00` compressed & `0x01` uncompressed):** Enforces the 64 KiB per-chunk uncompressed limit (`FRAME_MAX_CHUNK_UNCOMPRESSED = 65536`, rejecting oversized chunks with `ERR_CHUNK_TOO_LARGE`), caps total decoded output at `MAX_BLOCK_SIZE` (256 MiB, `ERR_INPUT_TOO_LARGE`), and verifies the Snappy masked Castagnoli CRC-32C checksum (`rotr32(crc32c, 15) + 0xa282ead8`) on every data chunk (`ERR_CHECKSUM_MISMATCH`). The encoder automatically falls back to `0x01` uncompressed chunks whenever a compressed chunk is not strictly smaller than raw data, guaranteeing output fits within `rhn_snappy_frame_compress_bound(n)` (which returns `0` when `n > MAX_BLOCK_SIZE`).
  - **Skippable, padding, and unskippable chunks:** Skips reserved skippable (`0x80..0xFD`) and padding (`0xFE`) chunks after bounds verification, and strictly rejects reserved unskippable chunks (`0x02..0x7F`) with `ERR_UNSKIPPABLE_CHUNK`.
- **Freestanding symbols (`nm -u`):** Completely empty (`make check` verifies `nm -u build/snappy_codec.o` produces zero undefined symbols — zero Rhenium runtime symbols and zero libc `memcpy`/`memset` dependencies).

## C ABI Error Codes, Limits & Partial-Write Semantics

All `rhn_snappy_*` entry points validate lengths and workspace bounds at runtime and ship with `--checked-exports` `*_checked` boundary wrappers validating non-null pointers, alignment, and `noalias` non-overlap.

- **Size limits:** Uncompressed inputs and decoded outputs are capped at **256 MiB** (`MAX_BLOCK_SIZE = 268,435,456` B) and compressed inputs at **512 MiB** (`MAX_COMPRESSED_SIZE = 536,870,912` B), guaranteeing round-trip closure across the full 256 MiB input range. Destination buffers larger than 256 MiB (e.g., pre-allocated arenas) are permitted; limits are enforced on declared/accumulated payload lengths.
- **Bounds helpers:** `rhn_snappy_max_compressed_length(n)` and `rhn_snappy_frame_compress_bound(n)` return `0` if `n > MAX_BLOCK_SIZE`.
- **Partial-write contract on error:** On any nonzero error return from `rhn_snappy_compress_block`, `rhn_snappy_decompress_block`, `rhn_snappy_frame_compress`, or `rhn_snappy_frame_decompress`, `*out_written` is set to `0` and the contents of `dst` are **unspecified** (e.g., earlier chunks or an unverified chunk that failed its CRC-32C check may have been written to `dst`) and **must not be read or trusted** by the caller.
- **Untrusted varint lengths:** `rhn_snappy_uncompressed_length` parses up to `2^32 - 1` from a 5-byte header without reading the block body; callers allocating buffers from untrusted inputs should bound allocations (e.g., against `MAX_BLOCK_SIZE` or application limits) or run `rhn_snappy_validate_compressed_block` first.

| Code | Constant | Meaning |
| ---: | --- | --- |
| `0` | `ERR_OK` | Operation succeeded. |
| `-1` | `ERR_OUTPUT_TOO_SMALL` | Destination buffer too small for output. |
| `-2` | `ERR_TRUNCATED` | Unexpected end of input before completing header, chunk, or declared uncompressed length. |
| `-3` | `ERR_CORRUPT` | Structural block/chunk corruption (e.g., element exceeds declared length or chunk length too short for CRC/header). |
| `-4` | `ERR_VARINT_OVERFLOW` | Uncompressed-length varint exceeds 32-bit unsigned range (`> 2^32 - 1` or `>= 6` bytes). |
| `-5` | `ERR_OVERLONG_VARINT` | Non-canonical multi-byte varint ending in `0x00`. |
| `-6` | `ERR_INVALID_OFFSET` | Copy tag has `offset == 0` or `offset > out_pos`. |
| `-7` | `ERR_INPUT_TOO_LARGE` | Uncompressed payload exceeds `MAX_BLOCK_SIZE` (256 MiB) or compressed input exceeds `MAX_COMPRESSED_SIZE` (512 MiB). |
| `-8` | `ERR_WORKSPACE_TOO_SMALL` | Caller `u16[]` workspace has fewer than `8192` entries (`16 KiB`). |
| `-9` | `ERR_INVALID_MAGIC` | Missing or malformed `0xFF` `sNaPpY` stream identifier chunk. |
| `-10` | `ERR_CHECKSUM_MISMATCH` | Masked CRC-32C checksum mismatch on a framing data chunk. |
| `-11` | `ERR_UNSKIPPABLE_CHUNK` | Reserved unskippable chunk type (`0x02..0x7F`). |
| `-12` | `ERR_CHUNK_TOO_LARGE` | Framing data chunk exceeds 64 KiB uncompressed limit. |
| `-13` | `ERR_TRAILING_DATA` | Trailing input bytes remain after reaching declared uncompressed length. |

When calling `*_checked` wrappers, callers must check **both** `status == RHENIUM_CHECKED_OK` and `*out_result == 0`.

## Build, Certify & Test

Requires GNU Make 4.3+ (grouped targets `&:`).

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

If system `libsnappy.so.1` is present at runtime, `test_snappy` automatically runs bidirectional differential verification against `libsnappy` in addition to golden byte-level spec vectors, mutation fuzzing, and 60+ adversarial tests.

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option. See [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) for upstream copyright and license notices.
