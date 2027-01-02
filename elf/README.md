# Verified ELF32 & ELF64 Binary Inspector (`elf.parser`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation ELF32 & ELF64 (little-endian and big-endian) binary inspector written in Rhenium and certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, **604/604** elementary proof obligations, `domain_step=0`, zero undefined external symbols in `nm -u`).

## Features

- **ELF32 & ELF64, Little- & Big-Endian (`ELFCLASS32`/`64`, `ELFDATA2LSB`/`2MSB`):**
  - Parses and validates `e_ident` (`EI_MAG`, class, endianness, `EV_CURRENT`, OS/ABI), `e_type`, `e_machine`, `e_version`, `e_entry`, `e_phoff`/`e_phentsize`/`e_phnum`, `e_shoff`/`e_shentsize`/`e_shnum`, and `e_shstrndx`.
  - Full System V gABI extended numbering: `e_shnum == 0 && e_shoff != 0` (`shdr[0].sh_size`), `e_phnum == PN_XNUM` (`shdr[0].sh_info`), `e_shstrndx == SHN_XINDEX` (`shdr[0].sh_link`), and `SHT_SYMTAB_SHNDX` (`sym_resolve_shndx`, disambiguating `ELF_SHNDX_UNDEF`, real section indices `ELF_SHNDX_SECTION < shnum`, and reserved `ELF_SHNDX_SPECIAL` indices such as `SHN_ABS`/`SHN_COMMON`).
  - Overflow-free `mul_wide_u64` and non-wrapping subtraction checks prove both the Program Header Table and Section Header Table lie strictly within `file.len`.
- **Bounds-Proved Program Header Iterator (`ElfPhdrIter` & `get_phdr`):**
  - Normalizes ELF32/ELF64 program header field layouts (including the differing `p_flags` offsets) into `ElfPhdr`.
  - Ignores undefined fields on `PT_NULL` entries per gABI (rejecting `PT_NULL` in `phdr_data_span`), and enforces strict non-wrapping `p_offset + p_filesz <= file.len` on every active entry plus `p_filesz <= p_memsz` and virtual-address non-wrap (up to exact $2^{32}$ / $2^{64}$ address-space boundary) on `PT_LOAD` and `PT_TLS`.
- **Bounds-Proved Section Header Iterator & Safe String-Table Lookup (`ElfShdrIter`, `strtab_lookup`, `find_section_by_name`):**
  - Enforces strict non-wrapping `sh_offset + sh_size <= file.len` on every file-backed section while cleanly distinguishing `SHT_NOBITS` (e.g., `.bss` larger than the on-disk file) and `SHT_NULL`, and rejecting file-data reads against `SHT_NOBITS` / `SHT_NULL`.
  - Enforces System V gABI `SHT_STRTAB` validation: empty (`sh_size == 0`) string tables are permitted (index `0` yields `""`, non-zero indices return `ERR_OUT_OF_BOUNDS`), while non-empty string tables require leading and trailing NUL terminators.
  - `find_section_by_name` compares section names in place in $O(\text{shnum} \cdot (\text{name.len} + 1))$ time, eliminating quadratic-scan DoS on hostile ELF files where many sections alias one large string.
- **Symbol Table (`SHT_SYMTAB` / `SHT_DYNSYM`), Dynamic Section (`PT_DYNAMIC` / `SHT_DYNAMIC`), and Relocation (`SHT_REL` / `SHT_RELA`) Iterators:**
  - Strict entry-size validation (`sh_entsize >= min_ent` and `sh_size % sh_entsize == 0` for non-empty tables; empty `sh_size == 0` tables cleanly permit `sh_entsize == 0`) preventing divide-by-zero and partial trailing entries.
  - Dynamic iteration supports both `SHT_DYNAMIC` sections and `PT_DYNAMIC` segments, stopping cleanly at the first `DT_NULL` terminator (matching `readelf -d`) or safely at table end if `DT_NULL` is absent.
  - Relocation decoding handles both `SHT_REL` and `SHT_RELA` with exact signed two's-complement `r_addend` sign extension (32-bit and 64-bit), standard unpacked `r_sym` / `r_type`, and specialized ELF64 `EM_MIPS` (byte-split `r_sym` + `r_type`) and `EM_SPARCV9` (8-bit `r_type`) layouts.

## Error Codes & `--checked-exports` Contract

Every `rhn_elf_*` function returning `uint32_t` uses the following status codes:

| Code | Constant | Meaning |
| ---: | --- | --- |
| `0` | `ERR_OK` | Operation succeeded. |
| `1` | `ERR_EOF` | Iterator reached end of table (or `find_section_by_name` found no match). |
| `2` | `ERR_TRUNCATED` | Input buffer is shorter than the required ELF header. |
| `3` | `ERR_INVALID_MAGIC` | Missing `\x7fELF` magic prefix. |
| `4` | `ERR_INVALID_CLASS` | `EI_CLASS` is neither `ELFCLASS32` nor `ELFCLASS64`. |
| `5` | `ERR_INVALID_DATA` | `EI_DATA` is neither `ELFDATA2LSB` nor `ELFDATA2MSB`. |
| `6` | `ERR_INVALID_VERSION` | `EI_VERSION` or `e_version` is not `EV_CURRENT` (`1`). |
| `7` | `ERR_INVALID_HEADER` | Invalid header/segment invariants (e.g., `e_ehsize`, `e_shentsize`, `e_phentsize`, header overlap, `PT_LOAD` `p_filesz > p_memsz`, invalid extended numbering). |
| `8` | `ERR_OVERFLOW` | Arithmetic wraparound detected in offset/size/stride/vaddr bounds. |
| `9` | `ERR_OUT_OF_BOUNDS` | Table, segment, section, or index exceeds `file.len` or table bounds (including `e_shstrndx >= shnum`). |
| `10` | `ERR_INVALID_SECTION` | Wrong section/segment type for operation (including file reads against `SHT_NOBITS`, `SHT_NULL`, or `PT_NULL`). |
| `11` | `ERR_INVALID_STRTAB` | Section is not a valid `SHT_STRTAB` (wrong type or non-empty table missing leading NUL). |
| `12` | `ERR_UNTERMINATED_STRING` | Non-empty string table lacks a terminating NUL byte. |
| `13` | `ERR_INVALID_TABLE` | Symbol/dynamic/relocation/shndx table has invalid `sh_entsize` or misaligned `sh_size`. |
| `14` | `ERR_INVALID_STATE` | Uninitialized, inactive (post-error), or out-of-bounds caller-held header/iterator struct. |

Every `export c` symbol ships with a `<sym>_checked` wrapper generated by `--checked-exports`. Check **both** `status == RHENIUM_CHECKED_OK` and `rc == 0`:

```c
ElfHeader hdr;
uint32_t rc = 0;
rhenium_checked_status_t st = rhn_elf_parse_header_checked(buf, len, &hdr, &rc);
if (st != RHENIUM_CHECKED_OK || rc != 0) {
    // Reject: either C boundary check failed (st != 0) or ELF validation failed (rc != 0).
}
```

## Build, Certify & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option.
