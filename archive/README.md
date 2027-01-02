# Verified Gzip & POSIX Tar Archives (`archive.gzip`, `archive.tar`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation (`--no-abort-alloc`) RFC 1952 Gzip and POSIX `ustar`/PAX/GNU Tar codecs with Tar-Slip/Zip-Slip path sanitization, certified with kernel-only proofs (`--verify-translation --checked-exports`, `domain_step=0`, zero Rhenium runtime or heap dependencies; `tar.o` references only compiler-emitted freestanding `memcpy`/`memset`, and `gzip.o` references only `memcpy` plus verified `zlib.*`).

## Modules

- **`archive.gzip` (`gzip.rhn`):**
  - Clean RFC 1952 wrapper importing verified `zlib.deflate_v2`, `zlib.inflate_v2`, and `zlib.checksum` (`-I ../zlib/ifaces`).
  - Full single-member and concatenated **multi-member gzip** decompression, optional `FEXTRA`/`FNAME`/`FCOMMENT`/`FHCRC` parsing & CRC-16 validation, strict reserved-flag rejection, and per-member CRC-32 + ISIZE trailer validation.
  - Zero-copy header parser (`rhn_gzip_parse_header`) and standard/extended compressors (`rhn_gzip_compress_ws`, `rhn_gzip_compress_ex_ws`).
- **`archive.tar` (`tar.rhn`):**
  - Zero-allocation streaming `TarReader` and `TarWriter` for POSIX `ustar`, PAX (`'x'` / `'X'` / `'g'`), and GNU (`'L'` / `'K'`) archives.
  - Enforces dual unsigned + signed header checksum verification, strict octal + GNU base-256 numeric decoding (rejecting negative/overflowing sizes; clamping negative pre-1970 timestamps/IDs), strict POSIX non-data typeflag handling (`'1'`..`'6'` skip zero data blocks), automatic PAX emission for `uid`/`gid`/`mtime` exceeding ustar octal limits, and mandatory 1024-byte zero end-of-archive markers.
  - Hardened **per-entry lexical Tar-Slip / Zip-Slip path & link sanitizer** (`rhn_tar_validate_path`, `rhn_tar_validate_link_target`, `rhn_tar_validate_entry_paths`) rejecting `..` path traversal, leading `/`, trailing `/` or `/.` on links, `\`, Windows drive prefixes (`C:`), embedded NUL bytes, split `prefix`/`name` traversal, and single-entry symlink targets lexically escaping above extraction root, plus `rhn_tar_path_traverses_prefix` for stateful prior-symlink prefix blocking. Extractors must still use `O_NOFOLLOW` / `openat2(RESOLVE_BENEATH)` or prior-symlink prefix checks to defend against multi-entry symlink chains (`d -> .`, `d/e -> ..`, `d/e/evil`).

## Build, Certify & Test

```bash
make lib RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option.
