/*
 * Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Comprehensive test suite for verified `elf.parser`:
 *   1. Real host ELF64 binaries (test binary, elf_parser.o, rheniumc) cross-verified
 *      against <elf.h> ground truth (and readelf when available).
 *   2. Synthetic ELF32 & ELF64 fixtures in BOTH little-endian and big-endian,
 *      covering headers, phdrs, shdrs, strtabs, symtabs, dynamic (PT_DYNAMIC +
 *      SHT_DYNAMIC), SHT_REL & SHT_RELA (including signed negative addends),
 *      stripped binaries, and relocatable objects.
 *   3. System V gABI extended numbering fixtures (65,300 sections via shdr[0].sh_size,
 *      SHN_XINDEX shstrndx, 65,536 phdrs via PN_XNUM, and SHT_SYMTAB_SHNDX).
 *   4. 55+ classic binutils/libelf/readelf CVE & malformed payloads.
 *   5. Tampered C struct and `--checked-exports` boundary-wrapper tests.
 */

#define _GNU_SOURCE
#include <elf.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "elf_parser.h"

/* Mirror `elf.parser` error & flag constants for strict assertions. */
enum {
    RHN_ERR_OK = 0,
    RHN_ERR_EOF = 1,
    RHN_ERR_TRUNCATED = 2,
    RHN_ERR_INVALID_MAGIC = 3,
    RHN_ERR_INVALID_CLASS = 4,
    RHN_ERR_INVALID_DATA = 5,
    RHN_ERR_INVALID_VERSION = 6,
    RHN_ERR_INVALID_HEADER = 7,
    RHN_ERR_OVERFLOW = 8,
    RHN_ERR_OUT_OF_BOUNDS = 9,
    RHN_ERR_INVALID_SECTION = 10,
    RHN_ERR_INVALID_STRTAB = 11,
    RHN_ERR_UNTERMINATED_STRING = 12,
    RHN_ERR_INVALID_TABLE = 13,
    RHN_ERR_INVALID_STATE = 14
};

enum {
    RHN_HDR_FLAG_EXT_SHNUM = 1,
    RHN_HDR_FLAG_EXT_PHNUM = 2,
    RHN_HDR_FLAG_EXT_SHSTRNDX = 4
};

enum {
    RHN_SHNDX_UNDEF = 0,
    RHN_SHNDX_SECTION = 1,
    RHN_SHNDX_SPECIAL = 2
};

static uint64_t g_checks = 0;

#define CHECK(cond)                                                                           \
    do {                                                                                      \
        g_checks++;                                                                           \
        if (!(cond)) {                                                                        \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);                 \
            exit(1);                                                                          \
        }                                                                                     \
    } while (0)

#define CHECK_EQ_U64(got, exp)                                                                \
    do {                                                                                      \
        uint64_t _g = (uint64_t)(got);                                                        \
        uint64_t _e = (uint64_t)(exp);                                                        \
        g_checks++;                                                                           \
        if (_g != _e) {                                                                       \
            fprintf(stderr, "FAIL [%s:%d]: %s == %" PRIu64 " (0x%" PRIx64 "), expected %"     \
                    PRIu64 " (0x%" PRIx64 ")\n", __FILE__, __LINE__, #got, _g, _g, _e, _e);   \
            exit(1);                                                                          \
        }                                                                                     \
    } while (0)

#define CHECK_EQ_I64(got, exp)                                                                \
    do {                                                                                      \
        int64_t _g = (int64_t)(got);                                                          \
        int64_t _e = (int64_t)(exp);                                                          \
        g_checks++;                                                                           \
        if (_g != _e) {                                                                       \
            fprintf(stderr, "FAIL [%s:%d]: %s == %" PRId64 ", expected %" PRId64 "\n",        \
                    __FILE__, __LINE__, #got, _g, _e);                                        \
            exit(1);                                                                          \
        }                                                                                     \
    } while (0)

/* ========================================================================= */
/* Byte-Order Encoding Helpers for Synthetic ELF Fixtures                    */
/* ========================================================================= */

static void put16(uint8_t *buf, size_t off, uint16_t v, bool be) {
    if (be) {
        buf[off + 0] = (uint8_t)(v >> 8);
        buf[off + 1] = (uint8_t)(v & 0xffu);
    } else {
        buf[off + 0] = (uint8_t)(v & 0xffu);
        buf[off + 1] = (uint8_t)(v >> 8);
    }
}

static void put32(uint8_t *buf, size_t off, uint32_t v, bool be) {
    if (be) {
        buf[off + 0] = (uint8_t)(v >> 24);
        buf[off + 1] = (uint8_t)((v >> 16) & 0xffu);
        buf[off + 2] = (uint8_t)((v >> 8) & 0xffu);
        buf[off + 3] = (uint8_t)(v & 0xffu);
    } else {
        buf[off + 0] = (uint8_t)(v & 0xffu);
        buf[off + 1] = (uint8_t)((v >> 8) & 0xffu);
        buf[off + 2] = (uint8_t)((v >> 16) & 0xffu);
        buf[off + 3] = (uint8_t)(v >> 24);
    }
}

static void put64(uint8_t *buf, size_t off, uint64_t v, bool be) {
    if (be) {
        for (int i = 0; i < 8; i++) {
            buf[off + (size_t)i] = (uint8_t)((v >> (56 - i * 8)) & 0xffu);
        }
    } else {
        for (int i = 0; i < 8; i++) {
            buf[off + (size_t)i] = (uint8_t)((v >> (i * 8)) & 0xffu);
        }
    }
}

static void write_ehdr(
    uint8_t *buf, bool is64, bool be,
    uint16_t e_type, uint16_t e_machine, uint32_t e_version,
    uint64_t e_entry, uint64_t e_phoff, uint64_t e_shoff,
    uint32_t e_flags, uint16_t e_ehsize,
    uint16_t e_phentsize, uint16_t e_phnum,
    uint16_t e_shentsize, uint16_t e_shnum, uint16_t e_shstrndx
) {
    memset(buf, 0, is64 ? 64 : 52);
    buf[0] = 0x7fu;
    buf[1] = 'E';
    buf[2] = 'L';
    buf[3] = 'F';
    buf[4] = is64 ? ELFCLASS64 : ELFCLASS32;
    buf[5] = be ? ELFDATA2MSB : ELFDATA2LSB;
    buf[6] = EV_CURRENT;
    buf[7] = ELFOSABI_LINUX;
    buf[8] = 2u;
    put16(buf, 16, e_type, be);
    put16(buf, 18, e_machine, be);
    put32(buf, 20, e_version, be);
    if (!is64) {
        put32(buf, 24, (uint32_t)e_entry, be);
        put32(buf, 28, (uint32_t)e_phoff, be);
        put32(buf, 32, (uint32_t)e_shoff, be);
        put32(buf, 36, e_flags, be);
        put16(buf, 40, e_ehsize, be);
        put16(buf, 42, e_phentsize, be);
        put16(buf, 44, e_phnum, be);
        put16(buf, 46, e_shentsize, be);
        put16(buf, 48, e_shnum, be);
        put16(buf, 50, e_shstrndx, be);
    } else {
        put64(buf, 24, e_entry, be);
        put64(buf, 32, e_phoff, be);
        put64(buf, 40, e_shoff, be);
        put32(buf, 48, e_flags, be);
        put16(buf, 52, e_ehsize, be);
        put16(buf, 54, e_phentsize, be);
        put16(buf, 56, e_phnum, be);
        put16(buf, 58, e_shentsize, be);
        put16(buf, 60, e_shnum, be);
        put16(buf, 62, e_shstrndx, be);
    }
}

static void write_phdr(
    uint8_t *buf, size_t off, bool is64, bool be,
    uint32_t p_type, uint32_t p_flags, uint64_t p_offset,
    uint64_t p_vaddr, uint64_t p_paddr, uint64_t p_filesz,
    uint64_t p_memsz, uint64_t p_align
) {
    if (!is64) {
        put32(buf, off + 0, p_type, be);
        put32(buf, off + 4, (uint32_t)p_offset, be);
        put32(buf, off + 8, (uint32_t)p_vaddr, be);
        put32(buf, off + 12, (uint32_t)p_paddr, be);
        put32(buf, off + 16, (uint32_t)p_filesz, be);
        put32(buf, off + 20, (uint32_t)p_memsz, be);
        put32(buf, off + 24, p_flags, be);
        put32(buf, off + 28, (uint32_t)p_align, be);
    } else {
        put32(buf, off + 0, p_type, be);
        put32(buf, off + 4, p_flags, be);
        put64(buf, off + 8, p_offset, be);
        put64(buf, off + 16, p_vaddr, be);
        put64(buf, off + 24, p_paddr, be);
        put64(buf, off + 32, p_filesz, be);
        put64(buf, off + 40, p_memsz, be);
        put64(buf, off + 48, p_align, be);
    }
}

static void write_shdr(
    uint8_t *buf, size_t off, bool is64, bool be,
    uint32_t sh_name, uint32_t sh_type, uint64_t sh_flags,
    uint64_t sh_addr, uint64_t sh_offset, uint64_t sh_size,
    uint32_t sh_link, uint32_t sh_info, uint64_t sh_addralign,
    uint64_t sh_entsize
) {
    if (!is64) {
        put32(buf, off + 0, sh_name, be);
        put32(buf, off + 4, sh_type, be);
        put32(buf, off + 8, (uint32_t)sh_flags, be);
        put32(buf, off + 12, (uint32_t)sh_addr, be);
        put32(buf, off + 16, (uint32_t)sh_offset, be);
        put32(buf, off + 20, (uint32_t)sh_size, be);
        put32(buf, off + 24, sh_link, be);
        put32(buf, off + 28, sh_info, be);
        put32(buf, off + 32, (uint32_t)sh_addralign, be);
        put32(buf, off + 36, (uint32_t)sh_entsize, be);
    } else {
        put32(buf, off + 0, sh_name, be);
        put32(buf, off + 4, sh_type, be);
        put64(buf, off + 8, sh_flags, be);
        put64(buf, off + 16, sh_addr, be);
        put64(buf, off + 24, sh_offset, be);
        put64(buf, off + 32, sh_size, be);
        put32(buf, off + 40, sh_link, be);
        put32(buf, off + 44, sh_info, be);
        put64(buf, off + 48, sh_addralign, be);
        put64(buf, off + 56, sh_entsize, be);
    }
}

static void write_sym(
    uint8_t *buf, size_t off, bool is64, bool be,
    uint32_t st_name, uint8_t st_info, uint8_t st_other,
    uint16_t st_shndx, uint64_t st_value, uint64_t st_size
) {
    if (!is64) {
        put32(buf, off + 0, st_name, be);
        put32(buf, off + 4, (uint32_t)st_value, be);
        put32(buf, off + 8, (uint32_t)st_size, be);
        buf[off + 12] = st_info;
        buf[off + 13] = st_other;
        put16(buf, off + 14, st_shndx, be);
    } else {
        put32(buf, off + 0, st_name, be);
        buf[off + 4] = st_info;
        buf[off + 5] = st_other;
        put16(buf, off + 6, st_shndx, be);
        put64(buf, off + 8, st_value, be);
        put64(buf, off + 16, st_size, be);
    }
}

static void write_dyn(
    uint8_t *buf, size_t off, bool is64, bool be,
    int64_t d_tag, uint64_t d_val
) {
    if (!is64) {
        put32(buf, off + 0, (uint32_t)(int32_t)d_tag, be);
        put32(buf, off + 4, (uint32_t)d_val, be);
    } else {
        put64(buf, off + 0, (uint64_t)d_tag, be);
        put64(buf, off + 8, d_val, be);
    }
}

static void write_rel(
    uint8_t *buf, size_t off, bool is64, bool be, bool is_rela,
    uint64_t r_offset, uint32_t r_sym, uint32_t r_type, int64_t r_addend
) {
    if (!is64) {
        uint32_t info = (r_sym << 8) | (r_type & 0xffu);
        put32(buf, off + 0, (uint32_t)r_offset, be);
        put32(buf, off + 4, info, be);
        if (is_rela) {
            put32(buf, off + 8, (uint32_t)(int32_t)r_addend, be);
        }
    } else {
        uint64_t info = ((uint64_t)r_sym << 32) | (uint64_t)r_type;
        put64(buf, off + 0, r_offset, be);
        put64(buf, off + 8, info, be);
        if (is_rela) {
            put64(buf, off + 16, (uint64_t)r_addend, be);
        }
    }
}

static uint8_t *read_whole_file(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return NULL;
    }
    CHECK(fseek(fp, 0, SEEK_END) == 0);
    long sz = ftell(fp);
    CHECK(sz > 0);
    CHECK(fseek(fp, 0, SEEK_SET) == 0);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    CHECK(buf != NULL);
    CHECK(fread(buf, 1, (size_t)sz, fp) == (size_t)sz);
    fclose(fp);
    *out_len = (size_t)sz;
    return buf;
}

/* ========================================================================= */
/* 1. Real Host ELF64 Binary Cross-Verification against <elf.h>              */
/* ========================================================================= */

static void verify_real_host_elf64(const char *path, bool expect_elf_parser_syms, bool optional_non_elf) {
    size_t len = 0;
    uint8_t *buf = read_whole_file(path, &len);
    if (!buf && optional_non_elf) {
        printf("  SKIP optional path (unreadable): %s\n", path);
        return;
    }
    CHECK(buf != NULL);
    if (optional_non_elf && (len < sizeof(Elf64_Ehdr) || memcmp(buf, ELFMAG, SELFMAG) != 0 || buf[EI_CLASS] != ELFCLASS64)) {
        printf("  SKIP optional non-ELF64 path (e.g. wrapper script): %s\n", path);
        free(buf);
        return;
    }
    CHECK(len >= sizeof(Elf64_Ehdr));

    Elf64_Ehdr ref_eh;
    memcpy(&ref_eh, buf, sizeof(ref_eh));
    CHECK(memcmp(ref_eh.e_ident, ELFMAG, SELFMAG) == 0);
    CHECK(ref_eh.e_ident[EI_CLASS] == ELFCLASS64);

    /* Parse via both raw and `_checked` C ABI entrypoints. */
    ElfHeader hdr;
    uint32_t rc = 999;
    rhenium_checked_status_t st = rhn_elf_parse_header_checked(buf, len, &hdr, &rc);
    CHECK_EQ_U64(st, RHENIUM_CHECKED_OK);
    CHECK_EQ_U64(rc, RHN_ERR_OK);

    CHECK_EQ_U64(hdr.ei_class, ref_eh.e_ident[EI_CLASS]);
    CHECK_EQ_U64(hdr.ei_data, ref_eh.e_ident[EI_DATA]);
    CHECK_EQ_U64(hdr.ei_version, ref_eh.e_ident[EI_VERSION]);
    CHECK_EQ_U64(hdr.ei_osabi, ref_eh.e_ident[EI_OSABI]);
    CHECK_EQ_U64(hdr.ei_abiversion, ref_eh.e_ident[EI_ABIVERSION]);
    CHECK_EQ_U64(hdr.e_type, ref_eh.e_type);
    CHECK_EQ_U64(hdr.e_machine, ref_eh.e_machine);
    CHECK_EQ_U64(hdr.e_version, ref_eh.e_version);
    CHECK_EQ_U64(hdr.e_entry, ref_eh.e_entry);
    CHECK_EQ_U64(hdr.e_phoff, ref_eh.e_phoff);
    CHECK_EQ_U64(hdr.e_shoff, ref_eh.e_shoff);
    CHECK_EQ_U64(hdr.e_flags, ref_eh.e_flags);
    CHECK_EQ_U64(hdr.e_ehsize, ref_eh.e_ehsize);
    CHECK_EQ_U64(hdr.e_phentsize, ref_eh.e_phentsize);
    CHECK_EQ_U64(hdr.phnum, ref_eh.e_phnum);
    CHECK_EQ_U64(hdr.e_shentsize, ref_eh.e_shentsize);
    CHECK_EQ_U64(hdr.shnum, ref_eh.e_shnum);
    CHECK_EQ_U64(hdr.shstrndx, ref_eh.e_shstrndx);

    /* Cross-verify every program header (iterator + indexed) and PT_DYNAMIC. */
    ElfPhdrIter pit;
    CHECK_EQ_U64(rhn_elf_phdr_iter_init(buf, len, &hdr, &pit), RHN_ERR_OK);
    CHECK_EQ_U64(pit.count, hdr.phnum);

    bool found_pt_dynamic = false;
    ElfPhdr pt_dyn_phdr;
    memset(&pt_dyn_phdr, 0, sizeof(pt_dyn_phdr));

    uint32_t ph_seen = 0;
    for (;;) {
        ElfPhdr ph;
        uint32_t prc = rhn_elf_phdr_iter_next(buf, len, &pit, &ph);
        if (prc == RHN_ERR_EOF) {
            break;
        }
        CHECK_EQ_U64(prc, RHN_ERR_OK);

        Elf64_Phdr ref_ph;
        memcpy(&ref_ph, buf + ref_eh.e_phoff + (size_t)ph_seen * ref_eh.e_phentsize, sizeof(ref_ph));
        CHECK_EQ_U64(ph.p_type, ref_ph.p_type);
        CHECK_EQ_U64(ph.p_flags, ref_ph.p_flags);
        CHECK_EQ_U64(ph.p_offset, ref_ph.p_offset);
        CHECK_EQ_U64(ph.p_vaddr, ref_ph.p_vaddr);
        CHECK_EQ_U64(ph.p_paddr, ref_ph.p_paddr);
        CHECK_EQ_U64(ph.p_filesz, ref_ph.p_filesz);
        CHECK_EQ_U64(ph.p_memsz, ref_ph.p_memsz);
        CHECK_EQ_U64(ph.p_align, ref_ph.p_align);

        ElfPhdr ph_idx;
        CHECK_EQ_U64(rhn_elf_get_phdr(buf, len, &hdr, ph_seen, &ph_idx), RHN_ERR_OK);
        CHECK(memcmp(&ph, &ph_idx, sizeof(ph)) == 0);

        ElfDataSpan pspan;
        CHECK_EQ_U64(rhn_elf_phdr_data_span(buf, len, &ph, &pspan), RHN_ERR_OK);
        CHECK_EQ_U64(pspan.offset, ph.p_offset);
        CHECK_EQ_U64(pspan.len, ph.p_filesz);
        CHECK(pspan.offset <= len && pspan.len <= len - pspan.offset);

        if (ph.p_type == PT_DYNAMIC) {
            found_pt_dynamic = true;
            pt_dyn_phdr = ph;
        }
        ph_seen++;
    }
    CHECK_EQ_U64(ph_seen, hdr.phnum);
    ElfPhdr ph_oob;
    CHECK_EQ_U64(rhn_elf_get_phdr(buf, len, &hdr, hdr.phnum, &ph_oob), RHN_ERR_OUT_OF_BOUNDS);

    /* Cross-verify every section header, section name, symtab, dynamic, and rela. */
    ElfShdr shstrtab;
    CHECK_EQ_U64(rhn_elf_get_shstrtab(buf, len, &hdr, &shstrtab), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_validate_strtab(buf, len, &shstrtab), RHN_ERR_OK);

    Elf64_Shdr ref_shstr;
    memcpy(&ref_shstr, buf + ref_eh.e_shoff + (size_t)ref_eh.e_shstrndx * ref_eh.e_shentsize, sizeof(ref_shstr));

    ElfShdrIter sit;
    CHECK_EQ_U64(rhn_elf_shdr_iter_init(buf, len, &hdr, &sit), RHN_ERR_OK);
    CHECK_EQ_U64(sit.count, hdr.shnum);

    uint64_t sh_seen = 0;
    uint64_t total_syms = 0;
    uint64_t total_rels = 0;
    uint64_t sht_dyn_count = 0;
    bool found_parse_header_sym = false;
    bool found_parse_header_checked_sym = false;
    bool saw_nobits = false;
    ElfShdr sht_dyn_shdr;
    bool found_sht_dynamic = false;
    memset(&sht_dyn_shdr, 0, sizeof(sht_dyn_shdr));

    for (;;) {
        ElfShdr sh;
        uint32_t src = rhn_elf_shdr_iter_next(buf, len, &sit, &sh);
        if (src == RHN_ERR_EOF) {
            break;
        }
        CHECK_EQ_U64(src, RHN_ERR_OK);

        Elf64_Shdr ref_sh;
        memcpy(&ref_sh, buf + ref_eh.e_shoff + (size_t)sh_seen * ref_eh.e_shentsize, sizeof(ref_sh));
        CHECK_EQ_U64(sh.sh_name, ref_sh.sh_name);
        CHECK_EQ_U64(sh.sh_type, ref_sh.sh_type);
        CHECK_EQ_U64(sh.sh_flags, ref_sh.sh_flags);
        CHECK_EQ_U64(sh.sh_addr, ref_sh.sh_addr);
        CHECK_EQ_U64(sh.sh_offset, ref_sh.sh_offset);
        CHECK_EQ_U64(sh.sh_size, ref_sh.sh_size);
        CHECK_EQ_U64(sh.sh_link, ref_sh.sh_link);
        CHECK_EQ_U64(sh.sh_info, ref_sh.sh_info);
        CHECK_EQ_U64(sh.sh_addralign, ref_sh.sh_addralign);
        CHECK_EQ_U64(sh.sh_entsize, ref_sh.sh_entsize);

        ElfShdr sh_idx;
        CHECK_EQ_U64(rhn_elf_get_shdr(buf, len, &hdr, sh_seen, &sh_idx), RHN_ERR_OK);
        CHECK(memcmp(&sh, &sh_idx, sizeof(sh)) == 0);

        ElfStrSpan nspan;
        CHECK_EQ_U64(rhn_elf_section_name(buf, len, &hdr, &sh, &nspan), RHN_ERR_OK);
        const char *ref_name = (const char *)(buf + ref_shstr.sh_offset + ref_sh.sh_name);
        CHECK_EQ_U64(nspan.len, strlen(ref_name));
        CHECK(memcmp(buf + nspan.offset, ref_name, nspan.len) == 0);
        CHECK(buf[nspan.offset + nspan.len] == 0);
        CHECK(rhn_elf_str_span_eq(buf, len, &nspan, (const uint8_t *)ref_name, strlen(ref_name)));

        ElfDataSpan dspan;
        if (sh.sh_type == SHT_NULL || sh.sh_type == SHT_NOBITS) {
            CHECK_EQ_U64(rhn_elf_section_data_span(buf, len, &sh, &dspan), RHN_ERR_INVALID_SECTION);
            if (sh.sh_type == SHT_NOBITS) {
                saw_nobits = true;
            }
        } else {
            CHECK_EQ_U64(rhn_elf_section_data_span(buf, len, &sh, &dspan), RHN_ERR_OK);
            CHECK_EQ_U64(dspan.offset, sh.sh_offset);
            CHECK_EQ_U64(dspan.len, sh.sh_size);
        }

        if (sh.sh_type == SHT_SYMTAB || sh.sh_type == SHT_DYNSYM) {
            ElfSymIter sym_it;
            CHECK_EQ_U64(rhn_elf_sym_iter_init(buf, len, &hdr, &sh, &sym_it), RHN_ERR_OK);
            CHECK_EQ_U64(sym_it.count, ref_sh.sh_size / ref_sh.sh_entsize);

            Elf64_Shdr ref_str;
            memcpy(&ref_str, buf + ref_eh.e_shoff + (size_t)ref_sh.sh_link * ref_eh.e_shentsize, sizeof(ref_str));

            size_t sym_idx = 0;
            for (;;) {
                ElfSym sym;
                uint32_t sym_rc = rhn_elf_sym_iter_next(buf, len, &sym_it, &sym);
                if (sym_rc == RHN_ERR_EOF) {
                    break;
                }
                CHECK_EQ_U64(sym_rc, RHN_ERR_OK);

                Elf64_Sym ref_sym;
                memcpy(&ref_sym, buf + ref_sh.sh_offset + sym_idx * ref_sh.sh_entsize, sizeof(ref_sym));
                CHECK_EQ_U64(sym.st_name, ref_sym.st_name);
                CHECK_EQ_U64(sym.st_info, ref_sym.st_info);
                CHECK_EQ_U64(sym.st_other, ref_sym.st_other);
                CHECK_EQ_U64(sym.st_shndx, ref_sym.st_shndx);
                CHECK_EQ_U64(sym.st_value, ref_sym.st_value);
                CHECK_EQ_U64(sym.st_size, ref_sym.st_size);
                CHECK_EQ_U64(rhn_elf_sym_bind(sym.st_info), ELF64_ST_BIND(ref_sym.st_info));
                CHECK_EQ_U64(rhn_elf_sym_type(sym.st_info), ELF64_ST_TYPE(ref_sym.st_info));
                CHECK_EQ_U64(rhn_elf_sym_visibility(sym.st_other), ELF64_ST_VISIBILITY(ref_sym.st_other));

                ElfStrSpan sym_span;
                CHECK_EQ_U64(rhn_elf_sym_name(buf, len, &hdr, &sh, &sym, &sym_span), RHN_ERR_OK);
                const char *ref_sym_name = (const char *)(buf + ref_str.sh_offset + ref_sym.st_name);
                CHECK_EQ_U64(sym_span.len, strlen(ref_sym_name));
                CHECK(memcmp(buf + sym_span.offset, ref_sym_name, sym_span.len) == 0);

                if (strcmp(ref_sym_name, "rhn_elf_parse_header") == 0) {
                    found_parse_header_sym = true;
                }
                if (strcmp(ref_sym_name, "rhn_elf_parse_header_checked") == 0) {
                    found_parse_header_checked_sym = true;
                }

                if (sym_idx == 0 || sym_idx + 1 == sym_it.count) {
                    ElfSym sym_rand;
                    CHECK_EQ_U64(rhn_elf_get_sym(buf, len, &hdr, &sh, sym_idx, &sym_rand), RHN_ERR_OK);
                    CHECK(memcmp(&sym, &sym_rand, sizeof(sym)) == 0);
                }
                sym_idx++;
                total_syms++;
            }
            CHECK_EQ_U64(sym_idx, sym_it.count);
        } else if (sh.sh_type == SHT_DYNAMIC) {
            found_sht_dynamic = true;
            sht_dyn_shdr = sh;
            ElfDynIter dit;
            CHECK_EQ_U64(rhn_elf_dyn_iter_init_shdr(buf, len, &hdr, &sh, &dit), RHN_ERR_OK);
            size_t di = 0;
            bool saw_null = false;
            for (;;) {
                ElfDyn d;
                uint32_t drc = rhn_elf_dyn_iter_next(buf, len, &dit, &d);
                if (drc == RHN_ERR_EOF) {
                    break;
                }
                CHECK_EQ_U64(drc, RHN_ERR_OK);
                CHECK(!saw_null);
                Elf64_Dyn ref_d;
                memcpy(&ref_d, buf + ref_sh.sh_offset + di * ref_sh.sh_entsize, sizeof(ref_d));
                CHECK_EQ_I64(d.d_tag, ref_d.d_tag);
                CHECK_EQ_U64(d.d_val, ref_d.d_un.d_val);
                if (d.d_tag == DT_NULL) {
                    saw_null = true;
                }
                di++;
            }
            sht_dyn_count = di;
            CHECK(saw_null);
        } else if (sh.sh_type == SHT_REL || sh.sh_type == SHT_RELA) {
            ElfRelIter rit;
            CHECK_EQ_U64(rhn_elf_rel_iter_init(buf, len, &hdr, &sh, &rit), RHN_ERR_OK);
            CHECK_EQ_U64(rit.count, ref_sh.sh_size / ref_sh.sh_entsize);
            size_t ri = 0;
            for (;;) {
                ElfRel rel;
                uint32_t rrc = rhn_elf_rel_iter_next(buf, len, &rit, &rel);
                if (rrc == RHN_ERR_EOF) {
                    break;
                }
                CHECK_EQ_U64(rrc, RHN_ERR_OK);
                if (sh.sh_type == SHT_RELA) {
                    Elf64_Rela ref_r;
                    memcpy(&ref_r, buf + ref_sh.sh_offset + ri * ref_sh.sh_entsize, sizeof(ref_r));
                    CHECK_EQ_U64(rel.r_offset, ref_r.r_offset);
                    CHECK_EQ_U64(rel.r_info, ref_r.r_info);
                    CHECK_EQ_I64(rel.r_addend, ref_r.r_addend);
                    CHECK_EQ_U64(rel.r_sym, ELF64_R_SYM(ref_r.r_info));
                    CHECK_EQ_U64(rel.r_type, ELF64_R_TYPE(ref_r.r_info));
                    CHECK_EQ_U64(rel.has_addend, 1u);
                } else {
                    Elf64_Rel ref_r;
                    memcpy(&ref_r, buf + ref_sh.sh_offset + ri * ref_sh.sh_entsize, sizeof(ref_r));
                    CHECK_EQ_U64(rel.r_offset, ref_r.r_offset);
                    CHECK_EQ_U64(rel.r_info, ref_r.r_info);
                    CHECK_EQ_I64(rel.r_addend, 0);
                    CHECK_EQ_U64(rel.r_sym, ELF64_R_SYM(ref_r.r_info));
                    CHECK_EQ_U64(rel.r_type, ELF64_R_TYPE(ref_r.r_info));
                    CHECK_EQ_U64(rel.has_addend, 0u);
                }
                if (ri == 0 || ri + 1 == rit.count) {
                    ElfRel rel_rand;
                    CHECK_EQ_U64(rhn_elf_get_rel(buf, len, &hdr, &sh, ri, &rel_rand), RHN_ERR_OK);
                    CHECK(memcmp(&rel, &rel_rand, sizeof(rel)) == 0);
                }
                ri++;
                total_rels++;
            }
            CHECK_EQ_U64(ri, rit.count);
        }

        sh_seen++;
    }
    CHECK_EQ_U64(sh_seen, hdr.shnum);

    /* Cross-verify PT_DYNAMIC matches SHT_DYNAMIC entry-for-entry when both exist. */
    if (found_pt_dynamic && found_sht_dynamic) {
        ElfDynIter pit_dyn, sit_dyn;
        CHECK_EQ_U64(rhn_elf_dyn_iter_init_phdr(buf, len, &hdr, &pt_dyn_phdr, &pit_dyn), RHN_ERR_OK);
        CHECK_EQ_U64(rhn_elf_dyn_iter_init_shdr(buf, len, &hdr, &sht_dyn_shdr, &sit_dyn), RHN_ERR_OK);
        CHECK_EQ_U64(pit_dyn.count, sit_dyn.count);
        uint64_t pt_count = 0;
        for (;;) {
            ElfDyn dp, ds;
            uint32_t rp = rhn_elf_dyn_iter_next(buf, len, &pit_dyn, &dp);
            uint32_t rs = rhn_elf_dyn_iter_next(buf, len, &sit_dyn, &ds);
            CHECK_EQ_U64(rp, rs);
            if (rp == RHN_ERR_EOF) {
                break;
            }
            CHECK_EQ_U64(rp, RHN_ERR_OK);
            CHECK_EQ_I64(dp.d_tag, ds.d_tag);
            CHECK_EQ_U64(dp.d_val, ds.d_val);
            pt_count++;
        }
        CHECK_EQ_U64(pt_count, sht_dyn_count);
    }

    /* Verify find_section_by_name on .text and missing section. */
    uint64_t text_idx = 0;
    ElfShdr text_shdr;
    CHECK_EQ_U64(
        rhn_elf_find_section_by_name(buf, len, &hdr, (const uint8_t *)".text", 5, &text_idx, &text_shdr),
        RHN_ERR_OK
    );
    CHECK(text_idx > 0 && text_idx < hdr.shnum);
    CHECK_EQ_U64(text_shdr.sh_type, SHT_PROGBITS);
    CHECK_EQ_U64(
        rhn_elf_find_section_by_name(buf, len, &hdr, (const uint8_t *)".definitely_missing", 19, &text_idx, &text_shdr),
        RHN_ERR_EOF
    );

    if (expect_elf_parser_syms) {
        CHECK(found_parse_header_sym);
        CHECK(found_parse_header_checked_sym);
    }
    (void)saw_nobits;

    printf("  PASS real ELF64 %-56s (ph=%u sh=%" PRIu64 " sym=%" PRIu64 " dyn=%" PRIu64 " rel=%" PRIu64 ")\n",
           path, hdr.phnum, hdr.shnum, total_syms, sht_dyn_count, total_rels);
    free(buf);
}

/* ========================================================================= */
/* 2. Synthetic Complete ELF32 & ELF64 Fixtures (Little-Endian & Big-Endian) */
/* ========================================================================= */

static void test_synthetic_elf_variant(bool is64, bool be) {
    /*
     * Layout of synthetic ELF (2048 bytes):
     *   0x000: Ehdr (52 or 64 B)
     *   0x040: Phdr table (3 entries: PT_LOAD, PT_TLS, PT_DYNAMIC)
     *   0x180: .text (16 B)
     *   0x190: .symtab (3 entries: UNDEF, func_main, global_var)
     *   0x200: .strtab ("\0func_main\0global_var\0")
     *   0x240: .dynamic (4 entries: DT_NEEDED, DT_STRTAB, negative custom tag, DT_NULL + 1 padding slot)
     *   0x2c0: .rel.text (2 entries)
     *   0x300: .rela.text (2 entries, including negative INT32_MIN / INT64_MIN addend)
     *   0x360: .shstrtab ("\0.text\0.bss\0.symtab\0.strtab\0.dynamic\0.rel.text\0.rela.text\0.shstrtab\0")
     *   0x400: Shdr table (9 entries: 0=NULL, 1=.text, 2=.bss, 3=.symtab, 4=.strtab,
     *                                 5=.dynamic, 6=.rel.text, 7=.rela.text, 8=.shstrtab)
     */
    uint8_t img[2048];
    memset(img, 0, sizeof(img));

    const uint16_t ehsz = is64 ? 64u : 52u;
    const uint16_t phsz = is64 ? 56u : 32u;
    const uint16_t shsz = is64 ? 64u : 40u;
    const size_t symsz = is64 ? 24u : 16u;
    const size_t dynsz = is64 ? 16u : 8u;
    const size_t relsz = is64 ? 16u : 8u;
    const size_t relasz = is64 ? 24u : 12u;

    const size_t phoff = 0x040;
    const size_t text_off = 0x180;
    const size_t sym_off = 0x190;
    const size_t str_off = 0x200;
    const size_t dyn_off = 0x240;
    const size_t rel_off = 0x2c0;
    const size_t rela_off = 0x300;
    const size_t shstr_off = 0x360;
    const size_t shoff = 0x400;

    const uint64_t entry_addr = is64 ? 0x0000000100401234ULL : 0x08048120ULL;
    const uint64_t load_vaddr = is64 ? 0x0000000100400000ULL : 0x08048000ULL;
    const uint64_t bss_memsz = is64 ? 0x100000000ULL : 0x20000000ULL; /* >> file size! */

    write_ehdr(img, is64, be,
               ET_DYN, is64 ? EM_AARCH64 : EM_PPC, EV_CURRENT,
               entry_addr, phoff, shoff, 0x05000200u,
               ehsz, phsz, 3u, shsz, 9u, 8u);

    /* 3 Program Headers */
    write_phdr(img, phoff + 0 * phsz, is64, be, PT_LOAD, PF_R | PF_X, text_off, load_vaddr, load_vaddr, 16, 4096, 4096);
    write_phdr(img, phoff + 1 * phsz, is64, be, PT_TLS, PF_R, text_off, load_vaddr + 0x1000, load_vaddr + 0x1000, 8, 64, 8);
    write_phdr(img, phoff + 2 * phsz, is64, be, PT_DYNAMIC, PF_R | PF_W, dyn_off, load_vaddr + 0x2000, load_vaddr + 0x2000, 5 * dynsz, 5 * dynsz, 8);

    /* .text bytes */
    for (size_t i = 0; i < 16; i++) {
        img[text_off + i] = (uint8_t)(0x90u + i);
    }

    /* .strtab: "\0func_main\0global_var\0" */
    const char strtab_data[] = "\0func_main\0global_var";
    const size_t strtab_len = sizeof(strtab_data); /* includes trailing NUL */
    memcpy(img + str_off, strtab_data, strtab_len);

    /* .symtab: 3 entries */
    write_sym(img, sym_off + 0 * symsz, is64, be, 0u, 0u, 0u, SHN_UNDEF, 0u, 0u);
    write_sym(img, sym_off + 1 * symsz, is64, be, 1u, (uint8_t)((STB_GLOBAL << 4) | STT_FUNC), STV_DEFAULT, 1u, entry_addr, 16u);
    write_sym(img, sym_off + 2 * symsz, is64, be, 11u, (uint8_t)((STB_WEAK << 4) | STT_OBJECT), STV_HIDDEN, 2u, load_vaddr + 0x3000, 8u);

    /* .dynamic: 4 logical entries (ending with DT_NULL) + 1 trailing non-zero padding slot (must NOT be yielded!) */
    const int64_t neg_tag = -42;
    write_dyn(img, dyn_off + 0 * dynsz, is64, be, DT_NEEDED, 1u);
    write_dyn(img, dyn_off + 1 * dynsz, is64, be, DT_STRTAB, load_vaddr + str_off);
    write_dyn(img, dyn_off + 2 * dynsz, is64, be, neg_tag, 0xdeadbeefu);
    write_dyn(img, dyn_off + 3 * dynsz, is64, be, DT_NULL, 0u);
    write_dyn(img, dyn_off + 4 * dynsz, is64, be, DT_SONAME, 99u); /* padding after DT_NULL */

    /* .rel.text: 2 entries */
    write_rel(img, rel_off + 0 * relsz, is64, be, false, 0x10u, 1u, 7u, 0);
    write_rel(img, rel_off + 1 * relsz, is64, be, false, 0x14u, 2u, 42u, 0);

    /* .rela.text: 2 entries (negative addends!) */
    const int64_t extreme_addend = is64 ? INT64_MIN : (int64_t)INT32_MIN;
    write_rel(img, rela_off + 0 * relasz, is64, be, true, 0x20u, 1u, 4u, -4);
    write_rel(img, rela_off + 1 * relasz, is64, be, true, 0x28u, 2u, 11u, extreme_addend);

    /* .shstrtab */
    static const char shstr_data[] =
        "\0.text\0.bss\0.symtab\0.strtab\0.dynamic\0.rel.text\0.rela.text\0.shstrtab";
    const size_t shstr_len = sizeof(shstr_data);
    memcpy(img + shstr_off, shstr_data, shstr_len);

    /* Compute offsets inside shstr_data */
    const uint32_t nm_text = 1u;
    const uint32_t nm_bss = 7u;
    const uint32_t nm_symtab = 12u;
    const uint32_t nm_strtab = 20u;
    const uint32_t nm_dynamic = 28u;
    const uint32_t nm_rel = 37u;
    const uint32_t nm_rela = 47u;
    const uint32_t nm_shstr = 58u;

    /* 9 Section Headers */
    write_shdr(img, shoff + 0 * shsz, is64, be, 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0);
    write_shdr(img, shoff + 1 * shsz, is64, be, nm_text, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, load_vaddr, text_off, 16, 0, 0, 16, 0);
    write_shdr(img, shoff + 2 * shsz, is64, be, nm_bss, SHT_NOBITS, SHF_ALLOC | SHF_WRITE, load_vaddr + 0x4000, text_off + 16, bss_memsz, 0, 0, 64, 0);
    write_shdr(img, shoff + 3 * shsz, is64, be, nm_symtab, SHT_SYMTAB, 0, 0, sym_off, 3 * symsz, 4, 1, 8, symsz);
    write_shdr(img, shoff + 4 * shsz, is64, be, nm_strtab, SHT_STRTAB, 0, 0, str_off, strtab_len, 0, 0, 1, 0);
    write_shdr(img, shoff + 5 * shsz, is64, be, nm_dynamic, SHT_DYNAMIC, SHF_ALLOC | SHF_WRITE, load_vaddr + 0x2000, dyn_off, 5 * dynsz, 4, 0, 8, dynsz);
    write_shdr(img, shoff + 6 * shsz, is64, be, nm_rel, SHT_REL, SHF_INFO_LINK, 0, rel_off, 2 * relsz, 3, 1, 4, relsz);
    write_shdr(img, shoff + 7 * shsz, is64, be, nm_rela, SHT_RELA, SHF_INFO_LINK, 0, rela_off, 2 * relasz, 3, 1, 8, relasz);
    write_shdr(img, shoff + 8 * shsz, is64, be, nm_shstr, SHT_STRTAB, 0, 0, shstr_off, shstr_len, 0, 0, 1, 0);

    /* Verify header */
    ElfHeader hdr;
    CHECK_EQ_U64(rhn_elf_parse_header(img, sizeof(img), &hdr), RHN_ERR_OK);
    CHECK_EQ_U64(hdr.ei_class, is64 ? ELFCLASS64 : ELFCLASS32);
    CHECK_EQ_U64(hdr.ei_data, be ? ELFDATA2MSB : ELFDATA2LSB);
    CHECK_EQ_U64(hdr.ei_osabi, ELFOSABI_LINUX);
    CHECK_EQ_U64(hdr.ei_abiversion, 2u);
    CHECK_EQ_U64(hdr.e_type, ET_DYN);
    CHECK_EQ_U64(hdr.e_machine, is64 ? EM_AARCH64 : EM_PPC);
    CHECK_EQ_U64(hdr.e_entry, entry_addr);
    CHECK_EQ_U64(hdr.e_flags, 0x05000200u);
    CHECK_EQ_U64(hdr.phnum, 3u);
    CHECK_EQ_U64(hdr.shnum, 9u);
    CHECK_EQ_U64(hdr.shstrndx, 8u);
    CHECK_EQ_U64(hdr.ext_flags, 0u);

    /* Verify phdrs (checking p_flags layout difference between ELF32 & ELF64!) */
    ElfPhdr ph0, ph1, ph2;
    ElfPhdrIter pit;
    CHECK_EQ_U64(rhn_elf_phdr_iter_init(img, sizeof(img), &hdr, &pit), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_phdr_iter_next(img, sizeof(img), &pit, &ph0), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_phdr_iter_next(img, sizeof(img), &pit, &ph1), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_phdr_iter_next(img, sizeof(img), &pit, &ph2), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_phdr_iter_next(img, sizeof(img), &pit, &ph2), RHN_ERR_EOF);

    CHECK_EQ_U64(ph0.p_type, PT_LOAD);
    CHECK_EQ_U64(ph0.p_flags, PF_R | PF_X);
    CHECK_EQ_U64(ph0.p_offset, text_off);
    CHECK_EQ_U64(ph0.p_vaddr, load_vaddr);
    CHECK_EQ_U64(ph0.p_filesz, 16u);
    CHECK_EQ_U64(ph0.p_memsz, 4096u);
    CHECK_EQ_U64(ph0.p_align, 4096u);

    CHECK_EQ_U64(ph1.p_type, PT_TLS);
    CHECK_EQ_U64(ph1.p_flags, PF_R);
    CHECK_EQ_U64(ph1.p_filesz, 8u);
    CHECK_EQ_U64(ph1.p_memsz, 64u);

    /* Re-fetch ph2 cleanly */
    CHECK_EQ_U64(rhn_elf_get_phdr(img, sizeof(img), &hdr, 2u, &ph2), RHN_ERR_OK);
    CHECK_EQ_U64(ph2.p_type, PT_DYNAMIC);
    CHECK_EQ_U64(ph2.p_flags, PF_R | PF_W);

    /* Verify .bss (SHT_NOBITS with huge sh_size > file size) */
    uint64_t bss_idx = 0;
    ElfShdr bss_sh;
    CHECK_EQ_U64(rhn_elf_find_section_by_name(img, sizeof(img), &hdr, (const uint8_t *)".bss", 4, &bss_idx, &bss_sh), RHN_ERR_OK);
    CHECK_EQ_U64(bss_idx, 2u);
    CHECK_EQ_U64(bss_sh.sh_type, SHT_NOBITS);
    CHECK_EQ_U64(bss_sh.sh_size, bss_memsz);
    ElfDataSpan bss_span;
    CHECK_EQ_U64(rhn_elf_section_data_span(img, sizeof(img), &bss_sh, &bss_span), RHN_ERR_INVALID_SECTION);

    /* Verify suffix-shared string lookup in .strtab ("main" inside "func_main") */
    ElfShdr strtab_sh;
    CHECK_EQ_U64(rhn_elf_get_shdr(img, sizeof(img), &hdr, 4u, &strtab_sh), RHN_ERR_OK);
    ElfStrSpan suffix_span;
    CHECK_EQ_U64(rhn_elf_strtab_lookup(img, sizeof(img), &strtab_sh, 6u, &suffix_span), RHN_ERR_OK);
    CHECK(rhn_elf_str_span_eq(img, sizeof(img), &suffix_span, (const uint8_t *)"main", 4));
    /* Index 0 -> empty string */
    ElfStrSpan empty_span;
    CHECK_EQ_U64(rhn_elf_strtab_lookup(img, sizeof(img), &strtab_sh, 0u, &empty_span), RHN_ERR_OK);
    CHECK_EQ_U64(empty_span.len, 0u);

    /* Verify .symtab (including ELF32 vs ELF64 field layout difference!) */
    ElfShdr sym_sh;
    CHECK_EQ_U64(rhn_elf_get_shdr(img, sizeof(img), &hdr, 3u, &sym_sh), RHN_ERR_OK);
    ElfSymIter sym_it;
    CHECK_EQ_U64(rhn_elf_sym_iter_init(img, sizeof(img), &hdr, &sym_sh, &sym_it), RHN_ERR_OK);
    CHECK_EQ_U64(sym_it.count, 3u);
    CHECK_EQ_U64(sym_it.strtab_shndx, 4u);

    ElfSym s0, s1, s2;
    CHECK_EQ_U64(rhn_elf_sym_iter_next(img, sizeof(img), &sym_it, &s0), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_sym_iter_next(img, sizeof(img), &sym_it, &s1), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_sym_iter_next(img, sizeof(img), &sym_it, &s2), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_sym_iter_next(img, sizeof(img), &sym_it, &s2), RHN_ERR_EOF);

    CHECK_EQ_U64(s1.st_value, entry_addr);
    CHECK_EQ_U64(s1.st_size, 16u);
    CHECK_EQ_U64(s1.st_shndx, 1u);
    CHECK_EQ_U64(rhn_elf_sym_bind(s1.st_info), STB_GLOBAL);
    CHECK_EQ_U64(rhn_elf_sym_type(s1.st_info), STT_FUNC);
    CHECK_EQ_U64(rhn_elf_sym_visibility(s1.st_other), STV_DEFAULT);

    ElfStrSpan s1_name;
    CHECK_EQ_U64(rhn_elf_sym_name(img, sizeof(img), &hdr, &sym_sh, &s1, &s1_name), RHN_ERR_OK);
    CHECK(rhn_elf_str_span_eq(img, sizeof(img), &s1_name, (const uint8_t *)"func_main", 9));

    CHECK_EQ_U64(rhn_elf_get_sym(img, sizeof(img), &hdr, &sym_sh, 2u, &s2), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_sym_bind(s2.st_info), STB_WEAK);
    CHECK_EQ_U64(rhn_elf_sym_type(s2.st_info), STT_OBJECT);
    CHECK_EQ_U64(rhn_elf_sym_visibility(s2.st_other), STV_HIDDEN);
    ElfStrSpan s2_name;
    CHECK_EQ_U64(rhn_elf_sym_name(img, sizeof(img), &hdr, &sym_sh, &s2, &s2_name), RHN_ERR_OK);
    CHECK(rhn_elf_str_span_eq(img, sizeof(img), &s2_name, (const uint8_t *)"global_var", 10));

    /* Verify .dynamic via BOTH SHT_DYNAMIC and PT_DYNAMIC, including negative d_tag & DT_NULL stop */
    ElfShdr dyn_sh;
    CHECK_EQ_U64(rhn_elf_get_shdr(img, sizeof(img), &hdr, 5u, &dyn_sh), RHN_ERR_OK);
    ElfDynIter dit_s, dit_p;
    CHECK_EQ_U64(rhn_elf_dyn_iter_init_shdr(img, sizeof(img), &hdr, &dyn_sh, &dit_s), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_dyn_iter_init_phdr(img, sizeof(img), &hdr, &ph2, &dit_p), RHN_ERR_OK);
    CHECK_EQ_U64(dit_s.count, 5u);
    CHECK_EQ_U64(dit_p.count, 5u);

    /* Raw slot 4 (past DT_NULL) is accessible via get_dyn_at, while iterator stops after slot 3 (DT_NULL). */
    ElfDyn raw_pad;
    CHECK_EQ_U64(rhn_elf_get_dyn_at(img, sizeof(img), &dit_s, 4u, &raw_pad), RHN_ERR_OK);
    CHECK_EQ_I64(raw_pad.d_tag, DT_SONAME);
    CHECK_EQ_U64(raw_pad.d_val, 99u);

    int64_t expected_tags[4] = { DT_NEEDED, DT_STRTAB, neg_tag, DT_NULL };
    uint64_t expected_vals[4] = { 1u, load_vaddr + str_off, 0xdeadbeefu, 0u };
    for (int i = 0; i < 4; i++) {
        ElfDyn ds, dp;
        CHECK_EQ_U64(rhn_elf_dyn_iter_next(img, sizeof(img), &dit_s, &ds), RHN_ERR_OK);
        CHECK_EQ_U64(rhn_elf_dyn_iter_next(img, sizeof(img), &dit_p, &dp), RHN_ERR_OK);
        CHECK_EQ_I64(ds.d_tag, expected_tags[i]);
        CHECK_EQ_U64(ds.d_val, expected_vals[i]);
        CHECK_EQ_I64(dp.d_tag, expected_tags[i]);
        CHECK_EQ_U64(dp.d_val, expected_vals[i]);
    }
    ElfDyn d_eof;
    CHECK_EQ_U64(rhn_elf_dyn_iter_next(img, sizeof(img), &dit_s, &d_eof), RHN_ERR_EOF);
    CHECK_EQ_U64(rhn_elf_dyn_iter_next(img, sizeof(img), &dit_p, &d_eof), RHN_ERR_EOF);

    /* Verify SHT_REL */
    ElfShdr rel_sh;
    CHECK_EQ_U64(rhn_elf_get_shdr(img, sizeof(img), &hdr, 6u, &rel_sh), RHN_ERR_OK);
    ElfRelIter rit;
    CHECK_EQ_U64(rhn_elf_rel_iter_init(img, sizeof(img), &hdr, &rel_sh, &rit), RHN_ERR_OK);
    CHECK_EQ_U64(rit.count, 2u);
    CHECK_EQ_U64(rit.is_rela, 0u);
    CHECK_EQ_U64(rit.symtab_shndx, 3u);
    CHECK_EQ_U64(rit.target_shndx, 1u);
    ElfRel r0, r1;
    CHECK_EQ_U64(rhn_elf_rel_iter_next(img, sizeof(img), &rit, &r0), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_rel_iter_next(img, sizeof(img), &rit, &r1), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_rel_iter_next(img, sizeof(img), &rit, &r1), RHN_ERR_EOF);
    CHECK_EQ_U64(r0.r_offset, 0x10u);
    CHECK_EQ_U64(r0.r_sym, 1u);
    CHECK_EQ_U64(r0.r_type, 7u);
    CHECK_EQ_I64(r0.r_addend, 0);
    CHECK_EQ_U64(r0.has_addend, 0u);
    CHECK_EQ_U64(rhn_elf_get_rel(img, sizeof(img), &hdr, &rel_sh, 1u, &r1), RHN_ERR_OK);
    CHECK_EQ_U64(r1.r_offset, 0x14u);
    CHECK_EQ_U64(r1.r_sym, 2u);
    CHECK_EQ_U64(r1.r_type, 42u);

    /* Verify SHT_RELA with signed negative addends */
    ElfShdr rela_sh;
    CHECK_EQ_U64(rhn_elf_get_shdr(img, sizeof(img), &hdr, 7u, &rela_sh), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_rel_iter_init(img, sizeof(img), &hdr, &rela_sh, &rit), RHN_ERR_OK);
    CHECK_EQ_U64(rit.count, 2u);
    CHECK_EQ_U64(rit.is_rela, 1u);
    CHECK_EQ_U64(rhn_elf_rel_iter_next(img, sizeof(img), &rit, &r0), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_rel_iter_next(img, sizeof(img), &rit, &r1), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_rel_iter_next(img, sizeof(img), &rit, &r1), RHN_ERR_EOF);
    CHECK_EQ_U64(r0.r_offset, 0x20u);
    CHECK_EQ_U64(r0.r_sym, 1u);
    CHECK_EQ_U64(r0.r_type, 4u);
    CHECK_EQ_I64(r0.r_addend, -4);
    CHECK_EQ_U64(r0.has_addend, 1u);
    CHECK_EQ_U64(rhn_elf_get_rel(img, sizeof(img), &hdr, &rela_sh, 1u, &r1), RHN_ERR_OK);
    CHECK_EQ_U64(r1.r_offset, 0x28u);
    CHECK_EQ_U64(r1.r_sym, 2u);
    CHECK_EQ_U64(r1.r_type, 11u);
    CHECK_EQ_I64(r1.r_addend, extreme_addend);

    printf("  PASS synthetic ELF%s %s (full phdr/shdr/strtab/symtab/dyn/rel/rela)\n",
           is64 ? "64" : "32", be ? "BE" : "LE");
}

static void test_stripped_and_relocatable_minimal(void) {
    /* Stripped ELF64 LE: 1 PT_LOAD, NO section headers (e_shoff=0, e_shnum=0, e_shstrndx=0) */
    uint8_t stripped[256];
    memset(stripped, 0, sizeof(stripped));
    write_ehdr(stripped, true, false, ET_EXEC, EM_X86_64, EV_CURRENT,
               0x401000u, 64u, 0u, 0u, 64u, 56u, 1u, 0u, 0u, 0u);
    write_phdr(stripped, 64u, true, false, PT_LOAD, PF_R | PF_X, 128u, 0x401000u, 0x401000u, 32u, 32u, 4096u);
    ElfHeader hdr;
    CHECK_EQ_U64(rhn_elf_parse_header(stripped, sizeof(stripped), &hdr), RHN_ERR_OK);
    CHECK_EQ_U64(hdr.phnum, 1u);
    CHECK_EQ_U64(hdr.shnum, 0u);
    CHECK_EQ_U64(hdr.shstrndx, 0u);
    ElfShdrIter sit;
    CHECK_EQ_U64(rhn_elf_shdr_iter_init(stripped, sizeof(stripped), &hdr, &sit), RHN_ERR_OK);
    ElfShdr dummy_sh;
    CHECK_EQ_U64(rhn_elf_shdr_iter_next(stripped, sizeof(stripped), &sit, &dummy_sh), RHN_ERR_EOF);
    CHECK_EQ_U64(rhn_elf_get_shstrtab(stripped, sizeof(stripped), &hdr, &dummy_sh), RHN_ERR_INVALID_STRTAB);

    /* Minimal ELF32 BE relocatable: 0 phdrs (e_phoff=0, e_phentsize=0, e_phnum=0), 2 shdrs */
    uint8_t reloc[256];
    memset(reloc, 0, sizeof(reloc));
    write_ehdr(reloc, false, true, ET_REL, EM_MIPS, EV_CURRENT,
               0u, 0u, 64u, 0u, 52u, 0u, 0u, 40u, 2u, 1u);
    reloc[160] = 0;
    memcpy(reloc + 161, ".shstrtab", 10);
    write_shdr(reloc, 64u, false, true, 0u, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0);
    write_shdr(reloc, 104u, false, true, 1u, SHT_STRTAB, 0, 0, 160u, 11u, 0, 0, 1, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(reloc, sizeof(reloc), &hdr), RHN_ERR_OK);
    CHECK_EQ_U64(hdr.phnum, 0u);
    CHECK_EQ_U64(hdr.shnum, 2u);
    ElfPhdrIter pit;
    CHECK_EQ_U64(rhn_elf_phdr_iter_init(reloc, sizeof(reloc), &hdr, &pit), RHN_ERR_OK);
    ElfPhdr dummy_ph;
    CHECK_EQ_U64(rhn_elf_phdr_iter_next(reloc, sizeof(reloc), &pit, &dummy_ph), RHN_ERR_EOF);

    printf("  PASS stripped ELF64 LE & relocatable ELF32 BE\n");
}

/* ========================================================================= */
/* 3. Extended Section & Program Header Numbering (SHN_XINDEX / PN_XNUM)     */
/* ========================================================================= */

static void test_extended_numbering(void) {
    /* 3a: Real >= SHN_LORESERVE (65,530 sections!) ELF32 LE with SHN_XINDEX + SHT_SYMTAB_SHNDX */
    /* Includes section 65521 (0xfff1 == SHN_ABS) to test SHN_ABS vs real section 65521 disambiguation! */
    const uint32_t num_secs = 65530u;
    const uint32_t shstr_idx = num_secs - 1u;
    const uint32_t sym_target_sec = 0xfff1u; /* 65521: collides numerically with SHN_ABS! */
    const size_t str_off = 64;
    const char shstr[] = "\0.shstrtab\0.shndx";
    const size_t shndx_off = 128;
    const size_t shoff = 256;
    const size_t total_sz = shoff + (size_t)num_secs * 40u;

    uint8_t *big = (uint8_t *)calloc(1, total_sz);
    CHECK(big != NULL);

    write_ehdr(big, false, false, ET_REL, EM_386, EV_CURRENT,
               0u, 0u, shoff, 0u, 52u, 0u, 0u, 40u, 0u /* extended! */, SHN_XINDEX);
    memcpy(big + str_off, shstr, sizeof(shstr));
    /* shndx table: 2 entries (sym 0 -> 0, sym 1 -> 65521 == 0xfff1) */
    put32(big, shndx_off + 0, 0u, false);
    put32(big, shndx_off + 4, sym_target_sec, false);

    /* shdr[0]: SHT_NULL carrying sh_size = num_secs, sh_link = shstr_idx */
    write_shdr(big, shoff + 0 * 40u, false, false, 0u, SHT_NULL, 0, 0, 0, num_secs, shstr_idx, 0, 0, 0);
    /* shdr[1]: SHT_SYMTAB_SHNDX */
    write_shdr(big, shoff + 1 * 40u, false, false, 11u, SHT_SYMTAB_SHNDX, 0, 0, shndx_off, 8u, 0, 0, 4, 4u);
    /* shdr[shstr_idx]: SHT_STRTAB */
    write_shdr(big, shoff + (size_t)shstr_idx * 40u, false, false, 1u, SHT_STRTAB, 0, 0, str_off, sizeof(shstr), 0, 0, 1, 0);

    ElfHeader hdr;
    CHECK_EQ_U64(rhn_elf_parse_header(big, total_sz, &hdr), RHN_ERR_OK);
    CHECK_EQ_U64(hdr.shnum, num_secs);
    CHECK_EQ_U64(hdr.shstrndx, shstr_idx);
    CHECK_EQ_U64(hdr.ext_flags, RHN_HDR_FLAG_EXT_SHNUM | RHN_HDR_FLAG_EXT_SHSTRNDX);

    ElfShdr last_sh;
    CHECK_EQ_U64(rhn_elf_get_shdr(big, total_sz, &hdr, shstr_idx, &last_sh), RHN_ERR_OK);
    ElfStrSpan nm;
    CHECK_EQ_U64(rhn_elf_section_name(big, total_sz, &hdr, &last_sh, &nm), RHN_ERR_OK);
    CHECK(rhn_elf_str_span_eq(big, total_sz, &nm, (const uint8_t *)".shstrtab", 9));

    /* Resolve SHN_XINDEX symbol -> real section 65521 (ELF_SHNDX_SECTION) vs SHN_ABS (ELF_SHNDX_SPECIAL)! */
    ElfShdr shndx_sh;
    CHECK_EQ_U64(rhn_elf_get_shdr(big, total_sz, &hdr, 1u, &shndx_sh), RHN_ERR_OK);
    ElfSym xsym = { .st_value = 0, .st_size = 0, .st_name = 0, .st_shndx = SHN_XINDEX, .st_info = 0, .st_other = 0 };
    uint32_t resolved = 0;
    uint8_t kind = 99u;
    CHECK_EQ_U64(rhn_elf_sym_resolve_shndx(big, total_sz, &hdr, &shndx_sh, 1u, &xsym, &resolved, &kind), RHN_ERR_OK);
    CHECK_EQ_U64(resolved, sym_target_sec);
    CHECK_EQ_U64(kind, RHN_SHNDX_SECTION);

    ElfSym abs_sym = { .st_shndx = SHN_ABS };
    CHECK_EQ_U64(rhn_elf_sym_resolve_shndx(big, total_sz, &hdr, &shndx_sh, 0u, &abs_sym, &resolved, &kind), RHN_ERR_OK);
    CHECK_EQ_U64(resolved, SHN_ABS);
    CHECK_EQ_U64(kind, RHN_SHNDX_SPECIAL);

    ElfSym undef_sym = { .st_shndx = SHN_UNDEF };
    CHECK_EQ_U64(rhn_elf_sym_resolve_shndx(big, total_sz, &hdr, &shndx_sh, 0u, &undef_sym, &resolved, &kind), RHN_ERR_OK);
    CHECK_EQ_U64(resolved, 0u);
    CHECK_EQ_U64(kind, RHN_SHNDX_UNDEF);

    ElfSym norm_sym = { .st_shndx = 42u };
    CHECK_EQ_U64(rhn_elf_sym_resolve_shndx(big, total_sz, &hdr, &shndx_sh, 0u, &norm_sym, &resolved, &kind), RHN_ERR_OK);
    CHECK_EQ_U64(resolved, 42u);
    CHECK_EQ_U64(kind, RHN_SHNDX_SECTION);

    /* SHN_XINDEX entry 0 resolving to 0 is rejected (ERR_INVALID_TABLE); OOB sym_index rejected */
    CHECK_EQ_U64(rhn_elf_sym_resolve_shndx(big, total_sz, &hdr, &shndx_sh, 0u, &xsym, &resolved, &kind), RHN_ERR_INVALID_TABLE);
    CHECK_EQ_U64(rhn_elf_sym_resolve_shndx(big, total_sz, &hdr, &shndx_sh, 2u, &xsym, &resolved, &kind), RHN_ERR_OUT_OF_BOUNDS);
    free(big);

    /* 3b: Real >= PN_XNUM (65,536 program headers!) ELF32 BE + ELF64 LE with shdr[0].sh_info = 65536 */
    const uint32_t num_phdrs = 65536u;
    const size_t ph_off = 64u;
    const size_t sh_off_ph = ph_off + (size_t)num_phdrs * 32u;
    const size_t total_ph_sz = sh_off_ph + 40u;
    uint8_t *bigph = (uint8_t *)calloc(1, total_ph_sz);
    CHECK(bigph != NULL);

    write_ehdr(bigph, false, true, ET_EXEC, EM_PPC, EV_CURRENT,
               0x1000u, ph_off, sh_off_ph, 0u, 52u, 32u, PN_XNUM, 40u, 1u, 0u);
    write_shdr(bigph, sh_off_ph, false, true, 0u, SHT_NULL, 0, 0, 0, 0, 0, num_phdrs, 0, 0);
    write_phdr(bigph, ph_off + (size_t)(num_phdrs - 1u) * 32u, false, true,
               PT_NOTE, PF_R, 0u, 0u, 0u, 16u, 16u, 4u);

    CHECK_EQ_U64(rhn_elf_parse_header(bigph, total_ph_sz, &hdr), RHN_ERR_OK);
    CHECK_EQ_U64(hdr.phnum, num_phdrs);
    CHECK_EQ_U64(hdr.ext_flags, RHN_HDR_FLAG_EXT_PHNUM);

    ElfPhdr last_ph;
    CHECK_EQ_U64(rhn_elf_get_phdr(bigph, total_ph_sz, &hdr, num_phdrs - 1u, &last_ph), RHN_ERR_OK);
    CHECK_EQ_U64(last_ph.p_type, PT_NOTE);
    CHECK_EQ_U64(last_ph.p_filesz, 16u);
    free(bigph);

    /* ELF64 LE PN_XNUM (65,536 program headers) */
    const size_t sh_off_ph64 = ph_off + (size_t)num_phdrs * 56u;
    const size_t total_ph64_sz = sh_off_ph64 + 64u;
    uint8_t *bigph64 = (uint8_t *)calloc(1, total_ph64_sz);
    CHECK(bigph64 != NULL);
    write_ehdr(bigph64, true, false, ET_EXEC, EM_X86_64, EV_CURRENT,
               0x400000u, ph_off, sh_off_ph64, 0u, 64u, 56u, PN_XNUM, 64u, 1u, 0u);
    write_shdr(bigph64, sh_off_ph64, true, false, 0u, SHT_NULL, 0, 0, 0, 0, 0, num_phdrs, 0, 0);
    write_phdr(bigph64, ph_off + (size_t)(num_phdrs - 1u) * 56u, true, false,
               PT_NOTE, PF_R, 0u, 0u, 0u, 32u, 32u, 8u);
    CHECK_EQ_U64(rhn_elf_parse_header(bigph64, total_ph64_sz, &hdr), RHN_ERR_OK);
    CHECK_EQ_U64(hdr.phnum, num_phdrs);
    CHECK_EQ_U64(hdr.ext_flags, RHN_HDR_FLAG_EXT_PHNUM);
    CHECK_EQ_U64(rhn_elf_get_phdr(bigph64, total_ph64_sz, &hdr, num_phdrs - 1u, &last_ph), RHN_ERR_OK);
    CHECK_EQ_U64(last_ph.p_type, PT_NOTE);
    CHECK_EQ_U64(last_ph.p_filesz, 32u);
    free(bigph64);

    /* 3c: ELF64 BE extended shnum + SHN_XINDEX + BE SHT_SYMTAB_SHNDX + ordinary OOB st_shndx */
    uint8_t ext64[512];
    memset(ext64, 0, sizeof(ext64));
    write_ehdr(ext64, true, true, ET_REL, EM_S390, EV_CURRENT,
               0u, 0u, 64u, 0u, 64u, 0u, 0u, 64u, 0u, SHN_XINDEX);
    memcpy(ext64 + 320, "\0.shstrtab", 11);
    put32(ext64, 384, 2u, true); /* BE extended shndx = 2 */
    write_shdr(ext64, 64u, true, true, 0u, SHT_NULL, 0, 0, 0, 3u, 1u, 0, 0, 0);
    write_shdr(ext64, 128u, true, true, 1u, SHT_STRTAB, 0, 0, 320u, 11u, 0, 0, 1, 0);
    write_shdr(ext64, 192u, true, true, 0u, SHT_SYMTAB_SHNDX, 0, 0, 384u, 4u, 0, 0, 4, 4u);
    CHECK_EQ_U64(rhn_elf_parse_header(ext64, sizeof(ext64), &hdr), RHN_ERR_OK);
    CHECK_EQ_U64(hdr.shnum, 3u);
    CHECK_EQ_U64(hdr.shstrndx, 1u);
    CHECK_EQ_U64(hdr.ext_flags, RHN_HDR_FLAG_EXT_SHNUM | RHN_HDR_FLAG_EXT_SHSTRNDX);
    ElfShdr be_shndx_sh;
    CHECK_EQ_U64(rhn_elf_get_shdr(ext64, sizeof(ext64), &hdr, 2u, &be_shndx_sh), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_sym_resolve_shndx(ext64, sizeof(ext64), &hdr, &be_shndx_sh, 0u, &xsym, &resolved, &kind), RHN_ERR_OK);
    CHECK_EQ_U64(resolved, 2u);
    CHECK_EQ_U64(kind, RHN_SHNDX_SECTION);
    /* Ordinary st_shndx >= hdr.shnum is strictly rejected! */
    ElfSym oob_sym = { .st_shndx = 3u };
    CHECK_EQ_U64(rhn_elf_sym_resolve_shndx(ext64, sizeof(ext64), &hdr, &be_shndx_sh, 0u, &oob_sym, &resolved, &kind), RHN_ERR_OUT_OF_BOUNDS);

    printf("  PASS extended numbering (65,530 shdrs + SHN_ABS vs 65521 + BE SHNDX + ELF32/64 PN_XNUM)\n");
}

/* ========================================================================= */
/* 4. 55+ Classic Binutils / Libelf / Readelf CVE & Malformed Payloads       */
/* ========================================================================= */

static void test_adversarial_cve_payloads(void) {
    int cve_count = 0;
    ElfHeader hdr;
    uint8_t buf[512];
    memset(buf, 0, sizeof(buf));

    /* [01-07] Truncated headers (empty, 3B, 15B, 16B ELF32, 51B ELF32, 52B ELF64, 63B ELF64) */
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 0, &hdr), RHN_ERR_TRUNCATED); cve_count++;
    buf[0] = 0x7f; buf[1] = 'E'; buf[2] = 'L';
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 3, &hdr), RHN_ERR_TRUNCATED); cve_count++;
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 15, &hdr), RHN_ERR_TRUNCATED); cve_count++;
    write_ehdr(buf, false, false, ET_EXEC, EM_386, EV_CURRENT, 0, 0, 0, 0, 52, 0, 0, 0, 0, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 16, &hdr), RHN_ERR_TRUNCATED); cve_count++;
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 51, &hdr), RHN_ERR_TRUNCATED); cve_count++;
    write_ehdr(buf, true, false, ET_EXEC, EM_X86_64, EV_CURRENT, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 52, &hdr), RHN_ERR_TRUNCATED); cve_count++;
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 63, &hdr), RHN_ERR_TRUNCATED); cve_count++;

    /* [08-11] Corrupt ELF magic bytes 0..3 */
    for (int i = 0; i < 4; i++) {
        write_ehdr(buf, true, false, ET_EXEC, EM_X86_64, EV_CURRENT, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0);
        buf[i] ^= 0x01u;
        CHECK_EQ_U64(rhn_elf_parse_header(buf, 64, &hdr), RHN_ERR_INVALID_MAGIC);
        cve_count++;
    }

    /* [12-19] Invalid EI_CLASS, EI_DATA, EI_VERSION, e_version (LE & BE) */
    write_ehdr(buf, true, false, ET_EXEC, EM_X86_64, EV_CURRENT, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0);
    buf[4] = ELFCLASSNONE;
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 64, &hdr), RHN_ERR_INVALID_CLASS); cve_count++;
    buf[4] = 3u;
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 64, &hdr), RHN_ERR_INVALID_CLASS); cve_count++;

    write_ehdr(buf, true, false, ET_EXEC, EM_X86_64, EV_CURRENT, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0);
    buf[5] = ELFDATANONE;
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 64, &hdr), RHN_ERR_INVALID_DATA); cve_count++;
    buf[5] = 3u;
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 64, &hdr), RHN_ERR_INVALID_DATA); cve_count++;

    write_ehdr(buf, true, false, ET_EXEC, EM_X86_64, EV_CURRENT, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0);
    buf[6] = 0u;
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 64, &hdr), RHN_ERR_INVALID_VERSION); cve_count++;
    buf[6] = 2u;
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 64, &hdr), RHN_ERR_INVALID_VERSION); cve_count++;

    write_ehdr(buf, true, false, ET_EXEC, EM_X86_64, 0u, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 64, &hdr), RHN_ERR_INVALID_VERSION); cve_count++;
    write_ehdr(buf, true, true, ET_EXEC, EM_S390, 2u, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 64, &hdr), RHN_ERR_INVALID_VERSION); cve_count++;

    /* [20-22] Bad e_ehsize (0, ELF32 size in ELF64, ELF64 size in ELF32) */
    write_ehdr(buf, true, false, ET_EXEC, EM_X86_64, EV_CURRENT, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 64, &hdr), RHN_ERR_INVALID_HEADER); cve_count++;
    write_ehdr(buf, true, false, ET_EXEC, EM_X86_64, EV_CURRENT, 0, 0, 0, 0, 52, 0, 0, 0, 0, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 64, &hdr), RHN_ERR_INVALID_HEADER); cve_count++;
    write_ehdr(buf, false, false, ET_EXEC, EM_386, EV_CURRENT, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 64, &hdr), RHN_ERR_INVALID_HEADER); cve_count++;

    /* [23-29] Section table structural header CVEs */
    write_ehdr(buf, true, false, ET_REL, EM_X86_64, EV_CURRENT, 0, 0, 0, 0, 64, 0, 0, 64, 1, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_INVALID_HEADER); cve_count++;
    write_ehdr(buf, true, false, ET_REL, EM_X86_64, EV_CURRENT, 0, 0, 0, 0, 64, 0, 0, 0, 0, 1);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_INVALID_HEADER); cve_count++;
    write_ehdr(buf, true, false, ET_EXEC, EM_X86_64, EV_CURRENT, 0, 64, 0, 0, 64, 56, PN_XNUM, 0, 0, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_INVALID_HEADER); cve_count++;
    /* e_shoff overlapping ELF header */
    write_ehdr(buf, true, false, ET_REL, EM_X86_64, EV_CURRENT, 0, 0, 16, 0, 64, 0, 0, 64, 1, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_INVALID_HEADER); cve_count++;
    /* e_shentsize == 0 / < 64 / < 40 (classic binutils div-by-zero / OOB) */
    write_ehdr(buf, true, false, ET_REL, EM_X86_64, EV_CURRENT, 0, 0, 64, 0, 64, 0, 0, 0, 1, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_INVALID_HEADER); cve_count++;
    write_ehdr(buf, true, false, ET_REL, EM_X86_64, EV_CURRENT, 0, 0, 64, 0, 64, 0, 0, 63, 1, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_INVALID_HEADER); cve_count++;
    write_ehdr(buf, false, false, ET_REL, EM_386, EV_CURRENT, 0, 0, 64, 0, 52, 0, 0, 39, 1, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_INVALID_HEADER); cve_count++;

    /* [30] CLASSIC CVE: e_shnum * e_shentsize 64-bit multiplication wrap to 64! */
    memset(buf, 0, sizeof(buf));
    write_ehdr(buf, true, false, ET_REL, EM_X86_64, EV_CURRENT, 0, 0, 64, 0, 64, 0, 0, 64, 0, 0);
    write_shdr(buf, 64, true, false, 0, SHT_NULL, 0, 0, 0, 0x0400000000000001ULL, 0, 0, 0, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_OVERFLOW); cve_count++;

    /* [31] CLASSIC CVE: e_shoff + shnum * e_shentsize 64-bit addition wrap! */
    memset(buf, 0, sizeof(buf));
    write_ehdr(buf, true, false, ET_REL, EM_X86_64, EV_CURRENT, 0, 0, UINT64_MAX - 31ULL, 0, 64, 0, 0, 64, 1, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_OVERFLOW); cve_count++;

    /* [32] Truncated section header table (shoff + shnum * shentsize > file.len) */
    memset(buf, 0, sizeof(buf));
    write_ehdr(buf, true, false, ET_REL, EM_X86_64, EV_CURRENT, 0, 0, 64, 0, 64, 0, 0, 64, 5, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_OUT_OF_BOUNDS); cve_count++;

    /* [33-35] Extended shnum abuse (sh0.sh_size == 0, sh0.sh_type != SHT_NULL, e_shnum in SHN_LORESERVE) */
    memset(buf, 0, sizeof(buf));
    write_ehdr(buf, true, false, ET_REL, EM_X86_64, EV_CURRENT, 0, 0, 64, 0, 64, 0, 0, 64, 0, 0);
    write_shdr(buf, 64, true, false, 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_INVALID_HEADER); cve_count++;
    write_shdr(buf, 64, true, false, 0, SHT_PROGBITS, 0, 0, 0, 2, 0, 0, 0, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_INVALID_HEADER); cve_count++;
    write_ehdr(buf, true, false, ET_REL, EM_X86_64, EV_CURRENT, 0, 0, 64, 0, 64, 0, 0, 64, SHN_LORESERVE, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_INVALID_HEADER); cve_count++;

    /* [36-40] CLASSIC CVE: e_shstrndx >= e_shnum, reserved range, SHN_XINDEX link=0 or link>=shnum */
    memset(buf, 0, sizeof(buf));
    write_ehdr(buf, true, false, ET_REL, EM_X86_64, EV_CURRENT, 0, 0, 64, 0, 64, 0, 0, 64, 2, 2);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_OUT_OF_BOUNDS); cve_count++;
    write_ehdr(buf, true, false, ET_REL, EM_X86_64, EV_CURRENT, 0, 0, 64, 0, 64, 0, 0, 64, 2, 99);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_OUT_OF_BOUNDS); cve_count++;
    write_ehdr(buf, true, false, ET_REL, EM_X86_64, EV_CURRENT, 0, 0, 64, 0, 64, 0, 0, 64, 2, 0xff05u);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_INVALID_HEADER); cve_count++;
    write_ehdr(buf, true, false, ET_REL, EM_X86_64, EV_CURRENT, 0, 0, 64, 0, 64, 0, 0, 64, 2, SHN_XINDEX);
    write_shdr(buf, 64, true, false, 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_INVALID_HEADER); cve_count++;
    write_shdr(buf, 64, true, false, 0, SHT_NULL, 0, 0, 0, 0, 2, 0, 0, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_OUT_OF_BOUNDS); cve_count++;

    /* [41-48] Program header table CVEs */
    write_ehdr(buf, true, false, ET_EXEC, EM_X86_64, EV_CURRENT, 0, 64, 0, 0, 64, 56, 0, 0, 0, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_INVALID_HEADER); cve_count++;
    write_ehdr(buf, true, false, ET_EXEC, EM_X86_64, EV_CURRENT, 0, 0, 0, 0, 64, 56, 1, 0, 0, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_INVALID_HEADER); cve_count++;
    write_ehdr(buf, true, false, ET_EXEC, EM_X86_64, EV_CURRENT, 0, 16, 0, 0, 64, 56, 1, 0, 0, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_INVALID_HEADER); cve_count++;
    write_ehdr(buf, true, false, ET_EXEC, EM_X86_64, EV_CURRENT, 0, 64, 0, 0, 64, 0, 1, 0, 0, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_INVALID_HEADER); cve_count++;
    write_ehdr(buf, true, false, ET_EXEC, EM_X86_64, EV_CURRENT, 0, 64, 0, 0, 64, 55, 1, 0, 0, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_INVALID_HEADER); cve_count++;
    /* PN_XNUM with sh0.sh_info < 0xffff */
    memset(buf, 0, sizeof(buf));
    write_ehdr(buf, true, false, ET_EXEC, EM_X86_64, EV_CURRENT, 0, 64, 128, 0, 64, 56, PN_XNUM, 64, 1, 0);
    write_shdr(buf, 128, true, false, 0, SHT_NULL, 0, 0, 0, 0, 0, 10, 0, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_INVALID_HEADER); cve_count++;
    /* e_phoff + phnum * e_phentsize wrap */
    write_ehdr(buf, true, false, ET_EXEC, EM_X86_64, EV_CURRENT, 0, UINT64_MAX - 15ULL, 0, 0, 64, 56, 1, 0, 0, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_OVERFLOW); cve_count++;
    /* Truncated phdr table */
    write_ehdr(buf, true, false, ET_EXEC, EM_X86_64, EV_CURRENT, 0, 64, 0, 0, 64, 56, 5, 0, 0, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_OUT_OF_BOUNDS); cve_count++;

    /* [49-53] CLASSIC CVE: Program header entry p_offset + p_filesz wrap / OOB / filesz > memsz / vaddr wrap */
    ElfPhdr ph;
    memset(buf, 0, sizeof(buf));
    write_ehdr(buf, true, false, ET_EXEC, EM_X86_64, EV_CURRENT, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_OK);
    /* p_offset + p_filesz 64-bit wraparound */
    write_phdr(buf, 64, true, false, PT_LOAD, PF_R, UINT64_MAX - 15ULL, 0x1000, 0x1000, 32, 64, 4096);
    CHECK_EQ_U64(rhn_elf_get_phdr(buf, 256, &hdr, 0, &ph), RHN_ERR_OVERFLOW); cve_count++;
    /* p_offset + p_filesz > file.len (sticky error on iterator too!) */
    write_phdr(buf, 64, true, false, PT_LOAD, PF_R, 200, 0x1000, 0x1000, 100, 100, 4096);
    ElfPhdrIter pit;
    CHECK_EQ_U64(rhn_elf_phdr_iter_init(buf, 256, &hdr, &pit), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_phdr_iter_next(buf, 256, &pit, &ph), RHN_ERR_OUT_OF_BOUNDS); cve_count++;
    /* Subsequent call on errored iterator fails closed with ERR_INVALID_STATE */
    CHECK_EQ_U64(rhn_elf_phdr_iter_next(buf, 256, &pit, &ph), RHN_ERR_INVALID_STATE);
    /* PT_LOAD p_filesz > p_memsz */
    write_phdr(buf, 64, true, false, PT_LOAD, PF_R, 0, 0x1000, 0x1000, 128, 64, 4096);
    CHECK_EQ_U64(rhn_elf_get_phdr(buf, 256, &hdr, 0, &ph), RHN_ERR_INVALID_HEADER); cve_count++;
    /* PT_LOAD p_vaddr + p_memsz 64-bit wrap */
    write_phdr(buf, 64, true, false, PT_LOAD, PF_R, 0, UINT64_MAX - 15ULL, 0, 16, 64, 4096);
    CHECK_EQ_U64(rhn_elf_get_phdr(buf, 256, &hdr, 0, &ph), RHN_ERR_OVERFLOW); cve_count++;
    /* ELF32 PT_LOAD p_vaddr + p_memsz > 2^32 */
    write_ehdr(buf, false, false, ET_EXEC, EM_386, EV_CURRENT, 0, 64, 0, 0, 52, 32, 1, 0, 0, 0);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_OK);
    write_phdr(buf, 64, false, false, PT_LOAD, PF_R, 0, 0xffffff00u, 0, 16, 0x200u, 4096);
    CHECK_EQ_U64(rhn_elf_get_phdr(buf, 256, &hdr, 0, &ph), RHN_ERR_OVERFLOW); cve_count++;

    /* [54-56] Section payload wrap, OOB, and SHT_NOBITS weaponization */
    ElfShdr sh;
    memset(buf, 0, sizeof(buf));
    write_ehdr(buf, true, false, ET_REL, EM_X86_64, EV_CURRENT, 0, 0, 64, 0, 64, 0, 0, 64, 2, 1);
    CHECK_EQ_U64(rhn_elf_parse_header(buf, 256, &hdr), RHN_ERR_OK);
    /* sh_offset + sh_size wrap */
    write_shdr(buf, 128, true, false, 0, SHT_PROGBITS, 0, 0, UINT64_MAX - 7ULL, 16, 0, 0, 1, 0);
    CHECK_EQ_U64(rhn_elf_get_shdr(buf, 256, &hdr, 1, &sh), RHN_ERR_OVERFLOW); cve_count++;
    /* sh_offset + sh_size > file.len */
    write_shdr(buf, 128, true, false, 0, SHT_PROGBITS, 0, 0, 200, 100, 0, 0, 1, 0);
    CHECK_EQ_U64(rhn_elf_get_shdr(buf, 256, &hdr, 1, &sh), RHN_ERR_OUT_OF_BOUNDS); cve_count++;
    /* SHT_NOBITS huge sh_size accepted as shdr, REJECTED as strtab/symtab/dyn/rel/data_span! */
    write_shdr(buf, 128, true, false, 0, SHT_NOBITS, 0, 0, 192, 0x100000000ULL, 0, 0, 1, 24);
    CHECK_EQ_U64(rhn_elf_get_shdr(buf, 256, &hdr, 1, &sh), RHN_ERR_OK);
    ElfDataSpan dspan;
    ElfStrSpan sspan;
    ElfSymIter sym_it;
    ElfDynIter dyn_it;
    ElfRelIter rel_it;
    CHECK_EQ_U64(rhn_elf_section_data_span(buf, 256, &sh, &dspan), RHN_ERR_INVALID_SECTION);
    CHECK_EQ_U64(rhn_elf_strtab_lookup(buf, 256, &sh, 0, &sspan), RHN_ERR_INVALID_STRTAB);
    CHECK_EQ_U64(rhn_elf_get_shstrtab(buf, 256, &hdr, &sh), RHN_ERR_INVALID_STRTAB);
    CHECK_EQ_U64(rhn_elf_sym_iter_init(buf, 256, &hdr, &sh, &sym_it), RHN_ERR_INVALID_SECTION);
    CHECK_EQ_U64(rhn_elf_dyn_iter_init_shdr(buf, 256, &hdr, &sh, &dyn_it), RHN_ERR_INVALID_SECTION);
    CHECK_EQ_U64(rhn_elf_rel_iter_init(buf, 256, &hdr, &sh, &rel_it), RHN_ERR_INVALID_SECTION);
    cve_count++;

    /* [57-61] String table CVEs (wrong type, unterminated, missing leading NUL, empty, OOB str_idx) */
    write_shdr(buf, 128, true, false, 0, SHT_PROGBITS, 0, 0, 200, 16, 0, 0, 1, 0);
    CHECK_EQ_U64(rhn_elf_get_shstrtab(buf, 256, &hdr, &sh), RHN_ERR_INVALID_STRTAB); cve_count++;
    /* Unterminated strtab: "\0.text" (no trailing NUL!) */
    memcpy(buf + 200, "\0.text", 6);
    write_shdr(buf, 128, true, false, 0, SHT_STRTAB, 0, 0, 200, 6, 0, 0, 1, 0);
    CHECK_EQ_U64(rhn_elf_get_shdr(buf, 256, &hdr, 1, &sh), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_strtab_lookup(buf, 256, &sh, 1, &sspan), RHN_ERR_UNTERMINATED_STRING);
    CHECK_EQ_U64(rhn_elf_strtab_lookup(buf, 256, &sh, 0, &sspan), RHN_ERR_UNTERMINATED_STRING);
    cve_count++;
    /* Missing leading NUL: ".text\0" */
    memcpy(buf + 200, ".text\0", 6);
    CHECK_EQ_U64(rhn_elf_strtab_lookup(buf, 256, &sh, 0, &sspan), RHN_ERR_INVALID_STRTAB); cve_count++;
    /* Empty strtab (sh_size = 0) permitted per gABI: idx 0 -> "", idx 1 -> ERR_OUT_OF_BOUNDS */
    write_shdr(buf, 128, true, false, 0, SHT_STRTAB, 0, 0, 200, 0, 0, 0, 1, 0);
    CHECK_EQ_U64(rhn_elf_get_shdr(buf, 256, &hdr, 1, &sh), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_validate_strtab(buf, 256, &sh), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_strtab_lookup(buf, 256, &sh, 0, &sspan), RHN_ERR_OK);
    CHECK_EQ_U64(sspan.len, 0u);
    CHECK_EQ_U64(rhn_elf_strtab_lookup(buf, 256, &sh, 1, &sspan), RHN_ERR_OUT_OF_BOUNDS); cve_count++;
    /* Valid strtab, OOB str_idx (== sh_size and UINT32_MAX) */
    memcpy(buf + 200, "\0.text\0", 7);
    write_shdr(buf, 128, true, false, 0, SHT_STRTAB, 0, 0, 200, 7, 0, 0, 1, 0);
    CHECK_EQ_U64(rhn_elf_get_shdr(buf, 256, &hdr, 1, &sh), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_strtab_lookup(buf, 256, &sh, 7, &sspan), RHN_ERR_OUT_OF_BOUNDS);
    CHECK_EQ_U64(rhn_elf_strtab_lookup(buf, 256, &sh, UINT32_MAX, &sspan), RHN_ERR_OUT_OF_BOUNDS);
    cve_count++;

    /* [62-64] Symbol table CVEs (sh_entsize=0 div0, sh_entsize<24, misaligned sh_size, bad sh_link) */
    write_shdr(buf, 128, true, false, 0, SHT_SYMTAB, 0, 0, 192, 48, 99, 0, 8, 0);
    CHECK_EQ_U64(rhn_elf_get_shdr(buf, 256, &hdr, 1, &sh), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_sym_iter_init(buf, 256, &hdr, &sh, &sym_it), RHN_ERR_INVALID_TABLE); cve_count++;
    write_shdr(buf, 128, true, false, 0, SHT_SYMTAB, 0, 0, 192, 48, 99, 0, 8, 16);
    CHECK_EQ_U64(rhn_elf_get_shdr(buf, 256, &hdr, 1, &sh), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_sym_iter_init(buf, 256, &hdr, &sh, &sym_it), RHN_ERR_INVALID_TABLE);
    write_shdr(buf, 128, true, false, 0, SHT_SYMTAB, 0, 0, 192, 30, 99, 0, 8, 24);
    CHECK_EQ_U64(rhn_elf_get_shdr(buf, 256, &hdr, 1, &sh), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_sym_iter_init(buf, 256, &hdr, &sh, &sym_it), RHN_ERR_INVALID_TABLE); cve_count++;
    /* Valid symtab structure, but sh_link >= hdr.shnum */
    write_shdr(buf, 128, true, false, 0, SHT_SYMTAB, 0, 0, 192, 24, 99, 0, 8, 24);
    CHECK_EQ_U64(rhn_elf_get_shdr(buf, 256, &hdr, 1, &sh), RHN_ERR_OK);
    ElfSym dummy_sym = { 0 };
    CHECK_EQ_U64(rhn_elf_sym_name(buf, 256, &hdr, &sh, &dummy_sym, &sspan), RHN_ERR_OUT_OF_BOUNDS); cve_count++;

    /* [65-66] Dynamic table CVEs (bad entsize, misaligned PT_DYNAMIC, NO DT_NULL terminator!) */
    write_shdr(buf, 128, true, false, 0, SHT_DYNAMIC, 0, 0, 192, 32, 0, 0, 8, 8);
    CHECK_EQ_U64(rhn_elf_get_shdr(buf, 256, &hdr, 1, &sh), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_dyn_iter_init_shdr(buf, 256, &hdr, &sh, &dyn_it), RHN_ERR_INVALID_TABLE); cve_count++;
    ElfPhdr bad_dyn_ph = { .p_offset = 192, .p_filesz = 20, .p_memsz = 20, .p_type = PT_DYNAMIC };
    CHECK_EQ_U64(rhn_elf_dyn_iter_init_phdr(buf, 256, &hdr, &bad_dyn_ph, &dyn_it), RHN_ERR_INVALID_TABLE);
    /* Dynamic table WITHOUT DT_NULL terminates cleanly at count == 2 with ERR_EOF! */
    write_dyn(buf, 192, true, false, DT_NEEDED, 1);
    write_dyn(buf, 208, true, false, DT_NEEDED, 2);
    write_shdr(buf, 128, true, false, 0, SHT_DYNAMIC, 0, 0, 192, 32, 0, 0, 8, 16);
    CHECK_EQ_U64(rhn_elf_get_shdr(buf, 256, &hdr, 1, &sh), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_dyn_iter_init_shdr(buf, 256, &hdr, &sh, &dyn_it), RHN_ERR_OK);
    ElfDyn dd;
    CHECK_EQ_U64(rhn_elf_dyn_iter_next(buf, 256, &dyn_it, &dd), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_dyn_iter_next(buf, 256, &dyn_it, &dd), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_dyn_iter_next(buf, 256, &dyn_it, &dd), RHN_ERR_EOF);
    cve_count++;

    /* [67-68] Relocation & SYMTAB_SHNDX CVEs */
    write_shdr(buf, 128, true, false, 0, SHT_RELA, 0, 0, 192, 48, 0, 0, 8, 16); /* ELF64 RELA needs >= 24! */
    CHECK_EQ_U64(rhn_elf_get_shdr(buf, 256, &hdr, 1, &sh), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_rel_iter_init(buf, 256, &hdr, &sh, &rel_it), RHN_ERR_INVALID_TABLE);
    write_shdr(buf, 128, true, false, 0, SHT_REL, 0, 0, 192, 20, 0, 0, 8, 16); /* misaligned */
    CHECK_EQ_U64(rhn_elf_get_shdr(buf, 256, &hdr, 1, &sh), RHN_ERR_OK);
    CHECK_EQ_U64(rhn_elf_rel_iter_init(buf, 256, &hdr, &sh, &rel_it), RHN_ERR_INVALID_TABLE); cve_count++;

    /* SHT_SYMTAB_SHNDX pointing to section >= hdr.shnum */
    put32(buf, 192, 999u, false);
    write_shdr(buf, 128, true, false, 0, SHT_SYMTAB_SHNDX, 0, 0, 192, 4, 0, 0, 4, 4);
    CHECK_EQ_U64(rhn_elf_get_shdr(buf, 256, &hdr, 1, &sh), RHN_ERR_OK);
    ElfSym xsym = { .st_shndx = SHN_XINDEX };
    uint32_t res_shndx = 0;
    uint8_t res_kind = 0;
    CHECK_EQ_U64(rhn_elf_sym_resolve_shndx(buf, 256, &hdr, &sh, 0, &xsym, &res_shndx, &res_kind), RHN_ERR_OUT_OF_BOUNDS);
    cve_count++;

    CHECK(cve_count >= 50);
    printf("  PASS %d classic binutils/libelf CVE & malformed payloads rejected cleanly\n", cve_count);
}

/* ========================================================================= */
/* 4b. Audit Regressions: MIPS64/SPARC64 Relocs, Quadratic DoS, PT_NULL,     */
/*     2^64 Boundary, Empty Tables, and PROT_NONE Guard-Page Over-Read Test  */
/* ========================================================================= */

static void test_audit_edge_cases_and_guard_pages(void) {
    /* A. MIPS64 LE & BE and SPARC64 relocation decoding (H1) */
    for (int endian = 0; endian < 2; endian++) {
        bool be = (endian == 1);
        uint8_t mips[512];
        memset(mips, 0, sizeof(mips));
        write_ehdr(mips, true, be, ET_REL, EM_MIPS, EV_CURRENT,
                   0, 0, 64, 0, 64, 0, 0, 64, 2, 0);
        /* MIPS64 Rela at offset 256: r_offset=0x1234, r_sym=0x00001234, r_ssym=1, r_type3=2, r_type2=3, r_type=18, r_addend=-16 */
        put64(mips, 256, 0x1234ULL, be);
        put32(mips, 264, 0x00001234u, be); /* r_sym in file endianness! */
        mips[268] = 1u;  /* r_ssym */
        mips[269] = 2u;  /* r_type3 */
        mips[270] = 3u;  /* r_type2 */
        mips[271] = 18u; /* r_type */
        put64(mips, 272, (uint64_t)(int64_t)-16, be);
        write_shdr(mips, 128, true, be, 0, SHT_RELA, 0, 0, 256, 24, 0, 0, 8, 24);

        ElfHeader hdr;
        ElfShdr sh;
        ElfRelIter rit;
        ElfRel rel, rel_rand;
        CHECK_EQ_U64(rhn_elf_parse_header(mips, sizeof(mips), &hdr), RHN_ERR_OK);
        CHECK_EQ_U64(rhn_elf_get_shdr(mips, sizeof(mips), &hdr, 1, &sh), RHN_ERR_OK);
        CHECK_EQ_U64(rhn_elf_rel_iter_init(mips, sizeof(mips), &hdr, &sh, &rit), RHN_ERR_OK);
        CHECK_EQ_U64(rhn_elf_rel_iter_next(mips, sizeof(mips), &rit, &rel), RHN_ERR_OK);
        CHECK_EQ_U64(rel.r_offset, 0x1234ULL);
        CHECK_EQ_U64(rel.r_sym, 0x00001234u);
        CHECK_EQ_U64(rel.r_type, 18u);
        CHECK_EQ_I64(rel.r_addend, -16);
        CHECK_EQ_U64(rhn_elf_get_rel(mips, sizeof(mips), &hdr, &sh, 0, &rel_rand), RHN_ERR_OK);
        CHECK(memcmp(&rel, &rel_rand, sizeof(rel)) == 0);
    }

    /* SPARC64 relocation: low 8 bits of r_info are type ID, bits 8..31 are r_type_data */
    {
        uint8_t sparc[512];
        memset(sparc, 0, sizeof(sparc));
        write_ehdr(sparc, true, true, ET_REL, EM_SPARCV9, EV_CURRENT,
                   0, 0, 64, 0, 64, 0, 0, 64, 2, 0);
        uint64_t r_info = ((uint64_t)77u << 32) | ((uint64_t)0xabcdefu << 8) | 54u;
        put64(sparc, 256, 0x400ULL, true);
        put64(sparc, 264, r_info, true);
        put64(sparc, 272, 128ULL, true);
        write_shdr(sparc, 128, true, true, 0, SHT_RELA, 0, 0, 256, 24, 0, 0, 8, 24);
        ElfHeader hdr;
        ElfShdr sh;
        ElfRel rel;
        CHECK_EQ_U64(rhn_elf_parse_header(sparc, sizeof(sparc), &hdr), RHN_ERR_OK);
        CHECK_EQ_U64(rhn_elf_get_shdr(sparc, sizeof(sparc), &hdr, 1, &sh), RHN_ERR_OK);
        CHECK_EQ_U64(rhn_elf_get_rel(sparc, sizeof(sparc), &hdr, &sh, 0, &rel), RHN_ERR_OK);
        CHECK_EQ_U64(rel.r_sym, 77u);
        CHECK_EQ_U64(rel.r_type, 54u);
        CHECK_EQ_U64(rel.r_info, r_info);
    }

    /* B. Quadratic DoS regression on find_section_by_name (H2): 10,000 sections aliasing 64 KiB string */
    {
        const uint32_t nsec = 10000u;
        const size_t str_sz = 65536u;
        const size_t str_off = 64u;
        const size_t shoff = str_off + str_sz;
        const size_t total = shoff + (size_t)nsec * 64u;
        uint8_t *dos = (uint8_t *)calloc(1, total);
        CHECK(dos != NULL);
        write_ehdr(dos, true, false, ET_REL, EM_X86_64, EV_CURRENT,
                   0, 0, shoff, 0, 64, 0, 0, 64, (uint16_t)nsec, 1u);
        dos[str_off] = 0;
        memset(dos + str_off + 1, 'A', str_sz - 16);
        dos[str_off + str_sz - 15] = 0;
        memcpy(dos + str_off + str_sz - 14, ".needle", 8);
        dos[str_off + str_sz - 1] = 0;
        write_shdr(dos, shoff + 0 * 64u, true, false, 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0);
        write_shdr(dos, shoff + 1 * 64u, true, false, 1u, SHT_STRTAB, 0, 0, str_off, str_sz, 0, 0, 1, 0);
        for (uint32_t i = 2; i < nsec - 1u; i++) {
            write_shdr(dos, shoff + (size_t)i * 64u, true, false, 1u, SHT_PROGBITS, 0, 0, 0, 0, 0, 0, 1, 0);
        }
        write_shdr(dos, shoff + (size_t)(nsec - 1u) * 64u, true, false,
                   (uint32_t)(str_sz - 14), SHT_PROGBITS, 0, 0, 0, 0, 0, 0, 1, 0);
        ElfHeader hdr;
        uint64_t idx = 0;
        ElfShdr found;
        CHECK_EQ_U64(rhn_elf_parse_header(dos, total, &hdr), RHN_ERR_OK);
        CHECK_EQ_U64(rhn_elf_find_section_by_name(dos, total, &hdr, (const uint8_t *)".needle", 7, &idx, &found), RHN_ERR_OK);
        CHECK_EQ_U64(idx, nsec - 1u);
        CHECK_EQ_U64(rhn_elf_find_section_by_name(dos, total, &hdr, (const uint8_t *)".absent", 7, &idx, &found), RHN_ERR_EOF);
        free(dos);
    }

    /* C. PT_NULL with garbage fields (M2), exact 2^64 vaddr boundary (L1), empty tables with entsize=0 (L2) */
    {
        uint8_t img[512];
        memset(img, 0, sizeof(img));
        write_ehdr(img, true, false, ET_EXEC, EM_X86_64, EV_CURRENT,
                   0, 64, 256, 0, 64, 56, 2, 64, 4, 0);
        /* PT_NULL with garbage UINT64_MAX fields */
        write_phdr(img, 64, true, false, PT_NULL, 0xffffffffu, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, 0, 0);
        /* PT_LOAD ending at exact 2^64 (last byte = UINT64_MAX) */
        write_phdr(img, 120, true, false, PT_LOAD, PF_R, 0, UINT64_MAX - 0xfffULL, 0, 16, 0x1000ULL, 4096);
        /* Empty SHT_SYMTAB, SHT_DYNAMIC, SHT_RELA with sh_size=0 and sh_entsize=0 */
        write_shdr(img, 256 + 0 * 64, true, false, 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0);
        write_shdr(img, 256 + 1 * 64, true, false, 0, SHT_SYMTAB, 0, 0, 0, 0, 0, 0, 8, 0);
        write_shdr(img, 256 + 2 * 64, true, false, 0, SHT_DYNAMIC, 0, 0, 0, 0, 0, 0, 8, 0);
        write_shdr(img, 256 + 3 * 64, true, false, 0, SHT_RELA, 0, 0, 0, 0, 0, 0, 8, 0);

        ElfHeader hdr;
        CHECK_EQ_U64(rhn_elf_parse_header(img, sizeof(img), &hdr), RHN_ERR_OK);
        ElfPhdr ph0, ph1;
        CHECK_EQ_U64(rhn_elf_get_phdr(img, sizeof(img), &hdr, 0, &ph0), RHN_ERR_OK);
        CHECK_EQ_U64(ph0.p_type, PT_NULL);
        ElfDataSpan dspan;
        CHECK_EQ_U64(rhn_elf_phdr_data_span(img, sizeof(img), &ph0, &dspan), RHN_ERR_INVALID_SECTION);
        CHECK_EQ_U64(rhn_elf_get_phdr(img, sizeof(img), &hdr, 1, &ph1), RHN_ERR_OK);
        CHECK_EQ_U64(ph1.p_memsz, 0x1000ULL);
        /* 1 byte past 2^64 wraps -> ERR_OVERFLOW */
        write_phdr(img, 120, true, false, PT_LOAD, PF_R, 0, UINT64_MAX - 0xfffULL, 0, 16, 0x1001ULL, 4096);
        CHECK_EQ_U64(rhn_elf_get_phdr(img, sizeof(img), &hdr, 1, &ph1), RHN_ERR_OVERFLOW);

        /* Empty symtab/dynamic/rela with sh_entsize == 0 */
        ElfShdr s1, s2, s3;
        ElfSymIter sym_it;
        ElfDynIter dyn_it;
        ElfRelIter rel_it;
        ElfSym sym;
        ElfDyn dyn;
        ElfRel rel;
        CHECK_EQ_U64(rhn_elf_get_shdr(img, sizeof(img), &hdr, 1, &s1), RHN_ERR_OK);
        CHECK_EQ_U64(rhn_elf_get_shdr(img, sizeof(img), &hdr, 2, &s2), RHN_ERR_OK);
        CHECK_EQ_U64(rhn_elf_get_shdr(img, sizeof(img), &hdr, 3, &s3), RHN_ERR_OK);
        CHECK_EQ_U64(rhn_elf_sym_iter_init(img, sizeof(img), &hdr, &s1, &sym_it), RHN_ERR_OK);
        CHECK_EQ_U64(rhn_elf_sym_iter_next(img, sizeof(img), &sym_it, &sym), RHN_ERR_EOF);
        CHECK_EQ_U64(rhn_elf_dyn_iter_init_shdr(img, sizeof(img), &hdr, &s2, &dyn_it), RHN_ERR_OK);
        CHECK_EQ_U64(rhn_elf_dyn_iter_next(img, sizeof(img), &dyn_it, &dyn), RHN_ERR_EOF);
        CHECK_EQ_U64(rhn_elf_rel_iter_init(img, sizeof(img), &hdr, &s3, &rel_it), RHN_ERR_OK);
        CHECK_EQ_U64(rhn_elf_rel_iter_next(img, sizeof(img), &rel_it, &rel), RHN_ERR_EOF);
    }

    /* D. Hardware MMU PROT_NONE guard-page test (M7): verify zero 1-byte over-reads inside elf_parser.o! */
    {
        long pg_long = sysconf(_SC_PAGESIZE);
        CHECK(pg_long > 0);
        size_t pg = (size_t)pg_long;
        uint8_t *region = (uint8_t *)mmap(NULL, pg * 2u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        CHECK(region != MAP_FAILED);
        CHECK(mprotect(region + pg, pg, PROT_NONE) == 0);

        /* Prepare a valid 64B ELF64 header and 52B ELF32 header, test EVERY truncation 0..64 flush against guard page! */
        uint8_t valid64[64], valid32[52];
        write_ehdr(valid64, true, false, ET_EXEC, EM_X86_64, EV_CURRENT, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0);
        write_ehdr(valid32, false, true, ET_EXEC, EM_PPC, EV_CURRENT, 0, 0, 0, 0, 52, 0, 0, 0, 0, 0);

        ElfHeader hdr;
        for (size_t n = 0; n <= 64; n++) {
            uint8_t *p = region + pg - n;
            if (n > 0) {
                memcpy(p, valid64, n);
            }
            uint32_t rc = rhn_elf_parse_header(p, n, &hdr);
            CHECK_EQ_U64(rc, n < 64 ? RHN_ERR_TRUNCATED : RHN_ERR_OK);
        }
        for (size_t n = 0; n <= 52; n++) {
            uint8_t *p = region + pg - n;
            if (n > 0) {
                memcpy(p, valid32, n);
            }
            uint32_t rc = rhn_elf_parse_header(p, n, &hdr);
            CHECK_EQ_U64(rc, n < 52 ? RHN_ERR_TRUNCATED : RHN_ERR_OK);
        }

        /* Exact-fit ELF64 with phdr + shdr + unterminated strtab flush against guard page! */
        const size_t exact_len = 64 + 56 + 128 + 5;
        uint8_t *p = region + pg - exact_len;
        memset(p, 0, exact_len);
        write_ehdr(p, true, false, ET_EXEC, EM_X86_64, EV_CURRENT, 0, 64, 120, 0, 64, 56, 1, 64, 2, 1);
        write_phdr(p, 64, true, false, PT_LOAD, PF_R, 0, 0x1000, 0x1000, exact_len, exact_len, 4096);
        write_shdr(p, 120, true, false, 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0);
        write_shdr(p, 184, true, false, 1, SHT_STRTAB, 0, 0, 248, 5, 0, 0, 1, 0);
        memcpy(p + 248, "\0text", 5); /* unterminated right at guard page! */
        CHECK_EQ_U64(rhn_elf_parse_header(p, exact_len, &hdr), RHN_ERR_OK);
        ElfPhdr ph;
        CHECK_EQ_U64(rhn_elf_get_phdr(p, exact_len, &hdr, 0, &ph), RHN_ERR_OK);
        ElfShdr sh;
        CHECK_EQ_U64(rhn_elf_get_shdr(p, exact_len, &hdr, 1, &sh), RHN_ERR_OK);
        ElfStrSpan sp;
        CHECK_EQ_U64(rhn_elf_strtab_lookup(p, exact_len, &sh, 1, &sp), RHN_ERR_UNTERMINATED_STRING);
        /* Truncate by 1 byte while remaining flush against guard page -> phdr & shdr OOB without SIGSEGV! */
        memmove(p + 1, p, exact_len - 1);
        CHECK_EQ_U64(rhn_elf_get_phdr(p + 1, exact_len - 1, &hdr, 0, &ph), RHN_ERR_OUT_OF_BOUNDS);
        CHECK_EQ_U64(rhn_elf_get_shdr(p + 1, exact_len - 1, &hdr, 1, &sh), RHN_ERR_OUT_OF_BOUNDS);

        CHECK(munmap(region, pg * 2u) == 0);
    }

    printf("  PASS audit regressions (MIPS64/SPARC64, O(N) find_section, PT_NULL, 2^64, empty tables, PROT_NONE guard page)\n");
}

/* ========================================================================= */
/* 5. Tampered C Struct & `--checked-exports` Boundary Contract Tests        */
/* ========================================================================= */

static void test_tampered_structs_and_checked_exports(void) {
    uint8_t buf[256];
    memset(buf, 0, sizeof(buf));
    write_ehdr(buf, true, false, ET_EXEC, EM_X86_64, EV_CURRENT, 0, 64, 128, 0, 64, 56, 1, 64, 2, 0);
    write_phdr(buf, 64, true, false, PT_LOAD, PF_R, 0, 0x1000, 0x1000, 64, 64, 4096);

    ElfHeader hdr;
    CHECK_EQ_U64(rhn_elf_parse_header(buf, sizeof(buf), &hdr), RHN_ERR_OK);

    /* Uninitialized (zero-filled) iterators must fail with ERR_INVALID_STATE */
    ElfPhdrIter z_pit = { 0 };
    ElfShdrIter z_sit = { 0 };
    ElfSymIter z_symit = { 0 };
    ElfDynIter z_dynit = { 0 };
    ElfRelIter z_relit = { 0 };
    ElfPhdr ph;
    ElfShdr sh;
    ElfSym sym;
    ElfDyn dyn;
    ElfRel rel;
    CHECK_EQ_U64(rhn_elf_phdr_iter_next(buf, sizeof(buf), &z_pit, &ph), RHN_ERR_INVALID_STATE);
    CHECK_EQ_U64(rhn_elf_shdr_iter_next(buf, sizeof(buf), &z_sit, &sh), RHN_ERR_INVALID_STATE);
    CHECK_EQ_U64(rhn_elf_sym_iter_next(buf, sizeof(buf), &z_symit, &sym), RHN_ERR_INVALID_STATE);
    CHECK_EQ_U64(rhn_elf_dyn_iter_next(buf, sizeof(buf), &z_dynit, &dyn), RHN_ERR_INVALID_STATE);
    CHECK_EQ_U64(rhn_elf_rel_iter_next(buf, sizeof(buf), &z_relit, &rel), RHN_ERR_INVALID_STATE);

    /* Tampered iterators across ALL 5 iterator types + get_dyn_at (M8) */
    ElfPhdrIter t_pit;
    CHECK_EQ_U64(rhn_elf_phdr_iter_init(buf, sizeof(buf), &hdr, &t_pit), RHN_ERR_OK);
    t_pit.table_end = 99999u;
    CHECK_EQ_U64(rhn_elf_phdr_iter_next(buf, sizeof(buf), &t_pit, &ph), RHN_ERR_INVALID_STATE);
    CHECK_EQ_U64(ph.p_type, 0u);
    CHECK_EQ_U64(rhn_elf_phdr_iter_init(buf, sizeof(buf), &hdr, &t_pit), RHN_ERR_OK);
    t_pit.entsize = 8u;
    CHECK_EQ_U64(rhn_elf_phdr_iter_next(buf, sizeof(buf), &t_pit, &ph), RHN_ERR_INVALID_STATE);

    ElfShdrIter t_sit;
    CHECK_EQ_U64(rhn_elf_shdr_iter_init(buf, sizeof(buf), &hdr, &t_sit), RHN_ERR_OK);
    t_sit.cur_off = sizeof(buf) + 1u;
    CHECK_EQ_U64(rhn_elf_shdr_iter_next(buf, sizeof(buf), &t_sit, &sh), RHN_ERR_INVALID_STATE);
    CHECK_EQ_U64(rhn_elf_shdr_iter_init(buf, sizeof(buf), &hdr, &t_sit), RHN_ERR_OK);
    t_sit.index = 99u;
    CHECK_EQ_U64(rhn_elf_shdr_iter_next(buf, sizeof(buf), &t_sit, &sh), RHN_ERR_INVALID_STATE);

    ElfSymIter t_sym = { .cur_off = 0, .table_end = 24, .entsize = 12, .count = 1, .index = 0, .ei_class = ELFCLASS64, .ei_data = ELFDATA2LSB, .active = 1 };
    CHECK_EQ_U64(rhn_elf_sym_iter_next(buf, sizeof(buf), &t_sym, &sym), RHN_ERR_INVALID_STATE);
    t_sym.active = 1; t_sym.entsize = 24; t_sym.table_end = 9999u;
    CHECK_EQ_U64(rhn_elf_sym_iter_next(buf, sizeof(buf), &t_sym, &sym), RHN_ERR_INVALID_STATE);

    ElfDynIter t_dyn = { .table_off = 64, .cur_off = 32, .table_end = 128, .entsize = 16, .count = 4, .index = 0, .ei_class = ELFCLASS64, .ei_data = ELFDATA2LSB, .active = 1 };
    CHECK_EQ_U64(rhn_elf_dyn_iter_next(buf, sizeof(buf), &t_dyn, &dyn), RHN_ERR_INVALID_STATE);
    t_dyn.active = 1; t_dyn.table_off = 128; t_dyn.table_end = 64;
    CHECK_EQ_U64(rhn_elf_get_dyn_at(buf, sizeof(buf), &t_dyn, 0, &dyn), RHN_ERR_INVALID_STATE);
    t_dyn.table_off = 64; t_dyn.table_end = 80; t_dyn.count = 10;
    CHECK_EQ_U64(rhn_elf_get_dyn_at(buf, sizeof(buf), &t_dyn, 5, &dyn), RHN_ERR_OUT_OF_BOUNDS);

    ElfRelIter t_rel = { .cur_off = 0, .table_end = 24, .entsize = 24, .count = 1, .index = 0, .ei_class = ELFCLASS64, .ei_data = ELFDATA2LSB, .is_rela = 2, .active = 1 };
    CHECK_EQ_U64(rhn_elf_rel_iter_next(buf, sizeof(buf), &t_rel, &rel), RHN_ERR_INVALID_STATE);
    t_rel.is_rela = 1; t_rel.entsize = 16;
    CHECK_EQ_U64(rhn_elf_rel_iter_next(buf, sizeof(buf), &t_rel, &rel), RHN_ERR_INVALID_STATE);

    /* Mismatched smaller buffer with header parsed from larger buffer */
    CHECK_EQ_U64(rhn_elf_get_shdr(buf, 100, &hdr, 1, &sh), RHN_ERR_OUT_OF_BOUNDS);
    CHECK_EQ_U64(rhn_elf_get_phdr(buf, 80, &hdr, 0, &ph), RHN_ERR_OUT_OF_BOUNDS);

    /* Tampered ElfHeader.ei_class */
    ElfHeader bad_hdr = hdr;
    bad_hdr.ei_class = 99u;
    CHECK_EQ_U64(rhn_elf_get_shdr(buf, sizeof(buf), &bad_hdr, 0, &sh), RHN_ERR_INVALID_STATE);
    CHECK_EQ_U64(rhn_elf_get_phdr(buf, sizeof(buf), &bad_hdr, 0, &ph), RHN_ERR_INVALID_STATE);

    /* `--checked-exports` C-boundary wrapper checks across families */
    uint32_t rc = 0;
    CHECK_EQ_U64(rhn_elf_parse_header_checked(NULL, 64, &hdr, &rc), RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK_EQ_U64(rhn_elf_parse_header_checked(buf, sizeof(buf), NULL, &rc), RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK_EQ_U64(rhn_elf_parse_header_checked(buf, sizeof(buf), &hdr, NULL), RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK_EQ_U64(rhn_elf_parse_header_checked(buf, sizeof(buf), (ElfHeader *)(void *)buf, &rc), RHENIUM_CHECKED_ERR_OVERLAP);
    CHECK_EQ_U64(rhn_elf_get_phdr_checked(buf, sizeof(buf), NULL, 0, &ph, &rc), RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK_EQ_U64(rhn_elf_phdr_iter_init_checked(buf, sizeof(buf), &hdr, NULL, &rc), RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK_EQ_U64(rhn_elf_phdr_iter_next_checked(buf, sizeof(buf), &z_pit, NULL, &rc), RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK_EQ_U64(rhn_elf_get_shdr_checked(buf, sizeof(buf), &hdr, 0, NULL, &rc), RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK_EQ_U64(rhn_elf_shdr_iter_init_checked(buf, sizeof(buf), &hdr, NULL, &rc), RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK_EQ_U64(rhn_elf_shdr_iter_next_checked(buf, sizeof(buf), &z_sit, NULL, &rc), RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK_EQ_U64(rhn_elf_strtab_lookup_checked(buf, sizeof(buf), NULL, 0, NULL, &rc), RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK_EQ_U64(rhn_elf_sym_iter_init_checked(buf, sizeof(buf), &hdr, &sh, NULL, &rc), RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK_EQ_U64(rhn_elf_dyn_iter_init_shdr_checked(buf, sizeof(buf), &hdr, &sh, NULL, &rc), RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK_EQ_U64(rhn_elf_dyn_iter_init_phdr_checked(buf, sizeof(buf), &hdr, &ph, NULL, &rc), RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK_EQ_U64(rhn_elf_rel_iter_init_checked(buf, sizeof(buf), &hdr, &sh, NULL, &rc), RHENIUM_CHECKED_ERR_NULL_POINTER);
    uint8_t misalign_storage[sizeof(ElfHeader) + 16];
    memset(misalign_storage, 0, sizeof(misalign_storage));
    ElfHeader *misaligned_hdr = (ElfHeader *)(void *)(misalign_storage + 1);
    CHECK_EQ_U64(rhn_elf_parse_header_checked(buf, sizeof(buf), misaligned_hdr, &rc), RHENIUM_CHECKED_ERR_MISALIGNED);
    /* Verify output zeroed on error via _checked wrapper */
    ElfPhdr dirty_ph;
    memset(&dirty_ph, 0xaa, sizeof(dirty_ph));
    CHECK_EQ_U64(rhn_elf_get_phdr_checked(buf, sizeof(buf), &hdr, 99u, &dirty_ph, &rc), RHENIUM_CHECKED_OK);
    CHECK_EQ_U64(rc, RHN_ERR_OUT_OF_BOUNDS);
    CHECK_EQ_U64(dirty_ph.p_type, 0u);
    CHECK_EQ_U64(dirty_ph.p_offset, 0u);
    /* Read-only aliasing allowed in rhn_elf_str_span_eq_checked (expected inside file) */
    memcpy(buf + 200, "hello", 5);
    ElfStrSpan sp = { .offset = 200, .len = 5 };
    bool eq_out = false;
    CHECK_EQ_U64(rhn_elf_str_span_eq_checked(buf, sizeof(buf), &sp, buf + 200, 5, &eq_out), RHENIUM_CHECKED_OK);
    CHECK(eq_out == true);

    printf("  PASS tampered structs & --checked-exports C-boundary contracts\n");
}

int main(int argc, char **argv) {
    printf("=== Verified elf.parser Test Suite ===\n");

    if (argc > 1) {
        for (int i = 1; i < argc; i++) {
            if (argv[i] && argv[i][0] != '\0') {
                bool is_elf_obj = (strstr(argv[i], "elf_parser.o") != NULL);
                bool optional_non_elf = (i >= 3);
                verify_real_host_elf64(argv[i], is_elf_obj, optional_non_elf);
            }
        }
    }

    test_synthetic_elf_variant(false, false); /* ELF32 LE */
    test_synthetic_elf_variant(false, true);  /* ELF32 BE */
    test_synthetic_elf_variant(true, false);  /* ELF64 LE */
    test_synthetic_elf_variant(true, true);   /* ELF64 BE */
    test_stripped_and_relocatable_minimal();
    test_extended_numbering();
    test_adversarial_cve_payloads();
    test_audit_edge_cases_and_guard_pages();
    test_tampered_structs_and_checked_exports();

    printf("ALL ELF TESTS PASSED (%" PRIu64 " assertions verified).\n", g_checks);
    return 0;
}
