# Verified PKWARE ZIP Archive Validator & Extractor (`zip.reader`)

Zero-`unsafe`, zero-allocation PKWARE ZIP archive reader, structural validator, and authenticated extractor written in Rhenium on top of `zlib.inflate_v2` and `zlib.checksum` (`-I ../zlib/ifaces`). Certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, **1,392/1,392** elementary obligations, `domain_step=0`; `nm -u` imports only `zlib.checksum.crc32`, `zlib.inflate_v2.deflate_decompress_v2_ws`, `memcpy`, and `memset`).

## Security Properties

- **Unambiguous EOCD Locator (`zip_open`):** Scans the full trailing `<= 65,557` bytes for `0x06054b50`, requiring a unique exact-closing EOCD (`eocd_offset + 22 + comment_len == file.len`) with zero `PK\x05\x06` signatures inside the archive comment. Enforces exact Central Directory adjacency (`cd_offset + cd_size == eocd_offset`) and rejects trailing garbage, multi-disk archives (`ERR_UNSUPPORTED_MULTIDISK`), and ZIP64 archives (`ERR_UNSUPPORTED_ZIP64`, including ZIP64 EOCD locators and `0x0001` extra headers).
- **CD ↔ Local File Header Cross-Validation (`ZipEntryIter`):** Every Central Directory header (`0x02014b50`) is cross-validated against its Local File Header (`0x04034b50`) — enforcing exact byte-for-byte filename equality, `version_needed`, compression method, critical GP flag parity, strict TLV extra-field parsing (rejecting malformed TLVs, ZIP64 `0x0001`, Info-ZIP Unicode Path/Comment overrides `0x7075`/`0x6375`, and Unix symlink/device extras `0x000d`/`0x756e`), strict RFC 3629 UTF-8 (bit 11), and CRC-32/size parity (or exact 16-byte signed / 12-byte unsigned Data Descriptor verification when bit 3 is set on Deflate entries). Directory entries ending in `/` must have zero uncompressed size.
- **Zip-Slip & Symlink Defense (`zip_is_safe_path`, `zip_entry_is_safe_path`, `zip_entry_is_symlink`):** Rejects empty names, leading `/`, `.` and `..` components, empty `//` components, backslashes `\`, colons `:` (Windows drive letters and Alternate Data Streams), ASCII control characters (`< 0x20`, `0x7f`), trailing spaces or dots on any component, and non-regular/non-directory Unix file modes (symlinks, devices, FIFOs, sockets). Enforced by default in `zip_default_limits()` (`ZIP_FLAG_REQUIRE_SAFE_PATHS`).
- **Duplicate-Name, Contiguity, Overlap & Zip-Bomb Protection (`zip_validate_archive`, `zip_find_entry`):**
  - Rejects duplicate filenames across entries (`ERR_DUPLICATE_NAME`) in both `zip_validate_archive` and `zip_find_entry`, and rejects prepended data or orphan Local File Headers (`total_span_bytes != cd_offset` -> `ERR_UNREFERENCED_DATA`; opt out with `ZIP_FLAG_ALLOW_GAPS`).
  - Defeats overlapping-LFH zip bombs (`zbsm.zip`) via an $O(n)$ monotonic fast path, an $O(n)$ pigeonhole span-sum check, and an $O(1)$-per-entry pairwise interval + duplicate check capped at 4,096 entries with a deterministic comparison budget.
  - Configurable `ZipLimits` (`max_uncompressed_size`, `max_total_uncompressed`, `max_compression_ratio`, `max_entries`, `flags`, `pad0 == 0`). Zero numeric fields default fail-safe to `64 MiB` per entry, `256 MiB` total, `100:1` ratio, and `4,096` entries (hard cap `512 MiB` matching `zlib.inflate_v2`).
  - `out_arc.valid` is `1` after `zip_open` and `2` after full `zip_validate_archive`.
- **Authenticated Extraction (`zip_extract_entry`):** Re-authenticates `ZipEntry` fields directly against the Central Directory header and Local File Header in `file`, extracts Stored (`0`) or Deflate (`8`, using a caller-supplied 24 KiB `u32[6144]` workspace), enforces exact `uncompressed_size`, exact Deflate `compressed_size` consumption, and exact IEEE CRC-32, and zeroes both `out_written` and `dst[0..uncomp]` on any extraction error.

## Validation Scope

- Supports single-disk 32-bit PKWARE ZIP archives with Stored (`0`) and Deflate (`8`) entries, optional comments, well-formed extra fields, UTF-8 names (bit 11), and Data Descriptors on Deflate entries (bit 3, 16-byte signed or 12-byte unsigned, including Info-ZIP streaming archives).
- Rejects multi-disk archives, ZIP64 archives, encrypted/masked entries (GP bits 0, 6, 13 or WinZip AES method 99), unsupported or reserved GP flag bits, Stored entries with bit 3 Data Descriptors, and compression methods other than Stored (`0`) and Deflate (`8`).
- `zip_validate_archive` validates archive structure, CD ↔ LFH parity, duplicates, contiguity, overlaps, and limits without decompressing payloads; payload bytes and CRC-32 are authenticated during `zip_extract_entry`.

## Error Codes, Policy Flags & C/C++ ABI Contract

Include the companion constants header `zip_defs.h` alongside the compiler-generated `build/zip_reader.h` (`ZIP_ERR_*`, `ZIP_FLAG_*`, `ZIP_METHOD_*`, `ZIP_GP_FLAG_*`).

Policy flags (`ZipLimits.flags`, combine with bitwise OR):

- `ZIP_FLAG_DEFAULT` (`0`): permissive path/gap mode (size, ratio, entry-count, duplicate, and overlap limits remain active).
- `ZIP_FLAG_REQUIRE_SAFE_PATHS` (`1`): reject unsafe paths and symlinks/special Unix modes (`ERR_UNSAFE_PATH`). Enabled by `rhn_zip_default_limits()`.
- `ZIP_FLAG_STRICT_MONOTONIC` (`2`): require strictly monotonic non-overlapping LFH offsets.
- `ZIP_FLAG_DISABLE_RATIO_CHECK` (`4`): disable compression-ratio checks while keeping byte limits active.
- `ZIP_FLAG_ALLOW_GAPS` (`8`): permit prepended data (e.g., self-extracting prefix) or gaps between non-overlapping entries.

| Code | Rhenium Constant | C Macro (`zip_defs.h`) | Meaning |
| ---: | --- | --- | --- |
| `0` | `ERR_OK` | `ZIP_ERR_OK` | Operation succeeded. |
| `1` | `ERR_EOF` | `ZIP_ERR_EOF` | Central Directory iterator finished with exact byte closure. |
| `2` | `ERR_TRUNCATED` | `ZIP_ERR_TRUNCATED` | Unexpected end of archive, EOCD, or Central Directory entry. |
| `3` | `ERR_INVALID_EOCD` | `ZIP_ERR_INVALID_EOCD` | Missing/ambiguous EOCD, `PK\x05\x06` in comment, or trailing garbage. |
| `4` | `ERR_UNSUPPORTED_MULTIDISK` | `ZIP_ERR_UNSUPPORTED_MULTIDISK` | Multi-disk archive rejected. |
| `5` | `ERR_UNSUPPORTED_ZIP64` | `ZIP_ERR_UNSUPPORTED_ZIP64` | ZIP64 sentinel, locator, or `0x0001` extra field rejected. |
| `6` | `ERR_INVALID_CD` | `ZIP_ERR_INVALID_CD` | Out-of-bounds/non-adjacent CD, bad signature, malformed extra TLV, trailing CD bytes, or directory with payload. |
| `7` | `ERR_INVALID_LFH` | `ZIP_ERR_INVALID_LFH` | Out-of-bounds/invalid Local File Header (`0x04034b50`) or malformed LFH extra TLV. |
| `8` | `ERR_CD_LFH_MISMATCH` | `ZIP_ERR_CD_LFH_MISMATCH` | CD vs. LFH mismatch (name, version, method, flags, size, CRC) or Unicode override extra (`0x7075`/`0x6375`). |
| `9` | `ERR_UNSUPPORTED_ENCRYPTION` | `ZIP_ERR_UNSUPPORTED_ENCRYPTION` | Encrypted or masked entry (GP bits 0, 6, 13 or AES method 99) rejected. |
| `10` | `ERR_UNSUPPORTED_METHOD` | `ZIP_ERR_UNSUPPORTED_METHOD` | Unsupported compression method or unsupported/reserved GP flag bit. |
| `11` | `ERR_INVALID_DATA_DESC` | `ZIP_ERR_INVALID_DATA_DESC` | Missing, truncated, mismatched, or Stored-entry Data Descriptor (bit 3). |
| `12` | `ERR_DEFLATE_ERROR` | `ZIP_ERR_DEFLATE_ERROR` | Corrupted or under-sized RFC 1951 Deflate bitstream. |
| `13` | `ERR_SIZE_MISMATCH` | `ZIP_ERR_SIZE_MISMATCH` | Stored/Deflate byte count mismatch or unconsumed compressed bytes. |
| `14` | `ERR_CRC32_MISMATCH` | `ZIP_ERR_CRC32_MISMATCH` | Extracted payload IEEE CRC-32 did not match header CRC-32. |
| `15` | `ERR_OUTPUT_TOO_SMALL` | `ZIP_ERR_OUTPUT_TOO_SMALL` | Caller output buffer `dst` smaller than `entry.uncompressed_size`. |
| `16` | `ERR_WORKSPACE_TOO_SMALL` | `ZIP_ERR_WORKSPACE_TOO_SMALL` | Caller `ws` smaller than `6144` `u32` words (24 KiB) for Deflate. |
| `17` | `ERR_BOMB_LIMIT_EXCEEDED` | `ZIP_ERR_BOMB_LIMIT_EXCEEDED` | Exceeded entry size, total size, ratio, entry count, or comparison budget. |
| `18` | `ERR_OVERLAPPING_ENTRIES` | `ZIP_ERR_OVERLAPPING_ENTRIES` | Overlapping entry spans or disallowed out-of-order entries. |
| `19` | `ERR_UNSAFE_PATH` | `ZIP_ERR_UNSAFE_PATH` | Unsafe path, symlink/special Unix mode, or Unix symlink extra (`0x000d`/`0x756e`). |
| `20` | `ERR_INVALID_STATE` | `ZIP_ERR_INVALID_STATE` | Uninitialized, inactive (post-error), or tampered caller state. |
| `21` | `ERR_INVALID_FLAGS` | `ZIP_ERR_INVALID_FLAGS` | Unknown/reserved bit in `ZipLimits.flags` or non-zero `ZipLimits.pad0`. |
| `22` | `ERR_INVALID_UTF8` | `ZIP_ERR_INVALID_UTF8` | Invalid RFC 3629 UTF-8 in filename or comment when bit 11 is set. |
| `23` | `ERR_NOT_FOUND` | `ZIP_ERR_NOT_FOUND` | `zip_find_entry` did not find a matching filename. |
| `24` | `ERR_DUPLICATE_NAME` | `ZIP_ERR_DUPLICATE_NAME` | Archive contains duplicate filenames across Central Directory entries. |
| `25` | `ERR_UNREFERENCED_DATA` | `ZIP_ERR_UNREFERENCED_DATA` | Prepended data or unreferenced gap between entries (`total_span_bytes != cd_offset`). |

**Aliasing & `--checked-exports` contract:** All pointer arguments passed to `rhn_zip_*` must be disjoint, properly aligned, non-null, and backed by an immutable archive buffer during the call. Every `export c` symbol ships with a `<sym>_checked` wrapper; check **both** `status == RHENIUM_CHECKED_OK` and `rc == ZIP_ERR_OK`:

```c
#include "zip_defs.h"
#include "zip_reader.h"

ZipLimits lim;
rhn_zip_default_limits(&lim); /* enables ZIP_FLAG_REQUIRE_SAFE_PATHS */

ZipArchive arc;
ZipValidationSummary summary;
uint32_t rc = 0;
rhenium_checked_status_t st = rhn_zip_validate_archive_checked(buf, len, &lim, &arc, &summary, &rc);
if (st != RHENIUM_CHECKED_OK || rc != ZIP_ERR_OK) {
    // Reject archive.
}
```

## Build, Certify & Test

Requires GNU Make 4.3+, `nm` in `PATH`, and the sibling `../zlib` library (built automatically via `zlib-deps`).

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
# Optional real-world .zip samples:
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert \
           ZIP_SAMPLES="/path/to/a.zip /path/to/b.zip"
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option.
