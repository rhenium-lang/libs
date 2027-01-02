/*
 * Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Comprehensive test suite for verified `wasm_bin.parser`:
 *   1. Strict LEB128 torture tests (u32, s32, s33, s64, u64: boundaries, padded
 *      canonical lengths, overlong >5/>10 bytes, non-canonical unused upper bits).
 *   2. Complete synthetic WebAssembly Core 2.0 (+ EH Tag) module fixtures exercising
 *      ALL 14 section IDs, ALL 7 valtypes, ALL 5 import/export kinds, ALL 8 Element
 *      modes (0..7), ALL 3 Data modes (0..2), ALL const-expr opcodes, multi-run locals,
 *      multi-byte RFC 3629 UTF-8 names, and strict Core 2.0 flag gating.
 *   3. Real production `.wasm` binaries (optional argv paths, e.g. rhenium_kernel.wasm
 *      and rhenium_sandbox.wasm) validated and iterated end-to-end across every section,
 *      code body, local run, export, and data segment.
 *   4. 60+ classic WebAssembly binary CVE & malformed payloads (magic/version,
 *      section order/duplicate, overlong/overflowing LEB, trailing bytes inside every
 *      section, invalid UTF-8, limits/mem > 65536, locals u32 overflow, missing 0x0b,
 *      func/code & datacount/data mismatches, OOB indices).
 *   5. Hardware MMU PROT_NONE guard-page truncation & boundary over-read tests.
 *   6. Tampered C iterator structs & `--checked-exports` boundary contract tests.
 */

#define _GNU_SOURCE
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "wasm_defs.h"
#include "wasm_parser.h"

/* Short aliases bound directly to `wasm_defs.h` so constants can never drift. */
#define WERR_OK                  WASM_ERR_OK
#define WERR_EOF                 WASM_ERR_EOF
#define WERR_TRUNCATED           WASM_ERR_TRUNCATED
#define WERR_INVALID_MAGIC       WASM_ERR_INVALID_MAGIC
#define WERR_INVALID_VERSION     WASM_ERR_INVALID_VERSION
#define WERR_LEB_OVERLONG        WASM_ERR_LEB_OVERLONG
#define WERR_LEB_OVERFLOW        WASM_ERR_LEB_OVERFLOW
#define WERR_INVALID_SECTION_ID  WASM_ERR_INVALID_SECTION_ID
#define WERR_SECTION_ORDER       WASM_ERR_SECTION_ORDER
#define WERR_DUPLICATE_SECTION   WASM_ERR_DUPLICATE_SECTION
#define WERR_TRAILING_BYTES      WASM_ERR_TRAILING_BYTES
#define WERR_INVALID_UTF8        WASM_ERR_INVALID_UTF8
#define WERR_INVALID_TYPE        WASM_ERR_INVALID_TYPE
#define WERR_INVALID_LIMITS      WASM_ERR_INVALID_LIMITS
#define WERR_INVALID_MUTABILITY  WASM_ERR_INVALID_MUTABILITY
#define WERR_INVALID_KIND        WASM_ERR_INVALID_KIND
#define WERR_INVALID_EXPR        WASM_ERR_INVALID_EXPR
#define WERR_INVALID_ELEMENT     WASM_ERR_INVALID_ELEMENT
#define WERR_INVALID_DATA_SEG    WASM_ERR_INVALID_DATA_SEG
#define WERR_INVALID_CODE_BODY   WASM_ERR_INVALID_CODE_BODY
#define WERR_LOCALS_OVERFLOW     WASM_ERR_LOCALS_OVERFLOW
#define WERR_INDEX_OUT_OF_BOUNDS WASM_ERR_INDEX_OUT_OF_BOUNDS
#define WERR_FUNC_CODE_MISMATCH  WASM_ERR_FUNC_CODE_MISMATCH
#define WERR_DATA_COUNT_MISMATCH WASM_ERR_DATA_COUNT_MISMATCH
#define WERR_TOO_MANY_MEMORIES   WASM_ERR_TOO_MANY_MEMORIES
#define WERR_INVALID_STATE       WASM_ERR_INVALID_STATE
#define WERR_INVALID_FLAGS       WASM_ERR_INVALID_FLAGS

#define WFLAG_DEFAULT            WASM_FLAG_DEFAULT
#define WFLAG_STRICT_CORE_2      WASM_FLAG_STRICT_CORE_2

#define WSEC_CUSTOM              WASM_SEC_CUSTOM
#define WSEC_TYPE                WASM_SEC_TYPE
#define WSEC_IMPORT              WASM_SEC_IMPORT
#define WSEC_FUNCTION            WASM_SEC_FUNCTION
#define WSEC_TABLE               WASM_SEC_TABLE
#define WSEC_MEMORY              WASM_SEC_MEMORY
#define WSEC_GLOBAL              WASM_SEC_GLOBAL
#define WSEC_EXPORT              WASM_SEC_EXPORT
#define WSEC_START               WASM_SEC_START
#define WSEC_ELEMENT             WASM_SEC_ELEMENT
#define WSEC_CODE                WASM_SEC_CODE
#define WSEC_DATA                WASM_SEC_DATA
#define WSEC_DATACOUNT           WASM_SEC_DATACOUNT
#define WSEC_TAG                 WASM_SEC_TAG

#define WVT_I32                  WASM_VALTYPE_I32
#define WVT_I64                  WASM_VALTYPE_I64
#define WVT_F32                  WASM_VALTYPE_F32
#define WVT_F64                  WASM_VALTYPE_F64
#define WVT_V128                 WASM_VALTYPE_V128
#define WVT_FUNCREF              WASM_VALTYPE_FUNCREF
#define WVT_EXTERNREF            WASM_VALTYPE_EXTERNREF
#define WVT_EXNREF               WASM_VALTYPE_EXNREF

#define WEXT_FUNC                WASM_EXT_FUNC
#define WEXT_TABLE               WASM_EXT_TABLE
#define WEXT_MEM                 WASM_EXT_MEM
#define WEXT_GLOBAL              WASM_EXT_GLOBAL
#define WEXT_TAG                 WASM_EXT_TAG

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
/* Tiny Growable Byte Builder for Synthetic .wasm Modules                    */
/* ========================================================================= */

typedef struct Buf {
    uint8_t data[16384];
    size_t len;
} Buf;

static void buf_init(Buf *b) {
    b->len = 0;
}

static void buf_u8(Buf *b, uint8_t v) {
    CHECK(b->len < sizeof(b->data));
    b->data[b->len++] = v;
}

static void buf_bytes(Buf *b, const void *src, size_t n) {
    CHECK(b->len + n <= sizeof(b->data));
    if (n > 0) {
        memcpy(b->data + b->len, src, n);
        b->len += n;
    }
}

static void buf_uleb32(Buf *b, uint32_t v) {
    do {
        uint8_t byte = (uint8_t)(v & 0x7fu);
        v >>= 7;
        if (v != 0u) {
            byte |= 0x80u;
        }
        buf_u8(b, byte);
    } while (v != 0u);
}

static void buf_sleb32(Buf *b, int32_t v) {
    bool more = true;
    while (more) {
        uint8_t byte = (uint8_t)(v & 0x7f);
        v >>= 7;
        if ((v == 0 && (byte & 0x40u) == 0) || (v == -1 && (byte & 0x40u) != 0)) {
            more = false;
        } else {
            byte |= 0x80u;
        }
        buf_u8(b, byte);
    }
}

static void buf_sleb64(Buf *b, int64_t v) {
    bool more = true;
    while (more) {
        uint8_t byte = (uint8_t)(v & 0x7f);
        v >>= 7;
        if ((v == 0 && (byte & 0x40u) == 0) || (v == -1 && (byte & 0x40u) != 0)) {
            more = false;
        } else {
            byte |= 0x80u;
        }
        buf_u8(b, byte);
    }
}

static void buf_name(Buf *b, const char *s) {
    size_t n = strlen(s);
    buf_uleb32(b, (uint32_t)n);
    buf_bytes(b, s, n);
}

static void buf_header(Buf *b) {
    static const uint8_t hdr[8] = { 0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00 };
    buf_init(b);
    buf_bytes(b, hdr, 8);
}

static void buf_section(Buf *dst, uint8_t id, const Buf *payload) {
    buf_u8(dst, id);
    buf_uleb32(dst, (uint32_t)payload->len);
    buf_bytes(dst, payload->data, payload->len);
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
/* 1. Strict LEB128 Torture Tests (u32, s32, s33, s64, u64)                  */
/* ========================================================================= */

static void test_leb128_strict(void) {
    uint32_t u32v = 0;
    int32_t i32v = 0;
    int64_t i64v = 0;
    uint64_t u64v = 0;
    size_t next = 0;

    /* u32 valid cases (including 5-byte padded 0 and UINT32_MAX) */
    {
        const uint8_t c0[] = { 0x00 };
        CHECK_EQ_U64(rhn_wasm_read_uleb_u32(c0, sizeof(c0), 0, sizeof(c0), &u32v, &next), WERR_OK);
        CHECK_EQ_U64(u32v, 0u); CHECK_EQ_U64(next, 1u);

        const uint8_t c1[] = { 0x7f };
        CHECK_EQ_U64(rhn_wasm_read_uleb_u32(c1, sizeof(c1), 0, sizeof(c1), &u32v, &next), WERR_OK);
        CHECK_EQ_U64(u32v, 127u); CHECK_EQ_U64(next, 1u);

        const uint8_t c2[] = { 0x80, 0x01 };
        CHECK_EQ_U64(rhn_wasm_read_uleb_u32(c2, sizeof(c2), 0, sizeof(c2), &u32v, &next), WERR_OK);
        CHECK_EQ_U64(u32v, 128u); CHECK_EQ_U64(next, 2u);

        /* Padded 5-byte zero is valid per Wasm 2.0 §5.2.2 */
        const uint8_t cpad[] = { 0x80, 0x80, 0x80, 0x80, 0x00 };
        CHECK_EQ_U64(rhn_wasm_read_uleb_u32(cpad, sizeof(cpad), 0, sizeof(cpad), &u32v, &next), WERR_OK);
        CHECK_EQ_U64(u32v, 0u); CHECK_EQ_U64(next, 5u);

        const uint8_t cmax[] = { 0xff, 0xff, 0xff, 0xff, 0x0f };
        CHECK_EQ_U64(rhn_wasm_read_uleb_u32(cmax, sizeof(cmax), 0, sizeof(cmax), &u32v, &next), WERR_OK);
        CHECK_EQ_U64(u32v, UINT32_MAX); CHECK_EQ_U64(next, 5u);

        /* Overflow unused upper bits in 5th byte: 0x10..0x7f */
        for (uint8_t b4 = 0x10; b4 < 0x80; b4++) {
            uint8_t bad[5] = { 0xff, 0xff, 0xff, 0xff, b4 };
            CHECK_EQ_U64(rhn_wasm_read_uleb_u32(bad, 5, 0, 5, &u32v, &next), WERR_LEB_OVERFLOW);
        }
        /* Overlong 6-byte encoding */
        const uint8_t over6[] = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x00 };
        CHECK_EQ_U64(rhn_wasm_read_uleb_u32(over6, 6, 0, 6, &u32v, &next), WERR_LEB_OVERLONG);
        /* Truncated */
        CHECK_EQ_U64(rhn_wasm_read_uleb_u32(over6, 4, 0, 4, &u32v, &next), WERR_TRUNCATED);
        CHECK_EQ_U64(rhn_wasm_read_uleb_u32(over6, 0, 0, 0, &u32v, &next), WERR_TRUNCATED);
    }

    /* s32 valid & invalid cases */
    {
        const uint8_t z[] = { 0x00 };
        CHECK_EQ_U64(rhn_wasm_read_sleb_i32(z, 1, 0, 1, &i32v, &next), WERR_OK);
        CHECK_EQ_I64(i32v, 0);

        const uint8_t m1[] = { 0x7f };
        CHECK_EQ_U64(rhn_wasm_read_sleb_i32(m1, 1, 0, 1, &i32v, &next), WERR_OK);
        CHECK_EQ_I64(i32v, -1);

        const uint8_t p63[] = { 0x3f };
        CHECK_EQ_U64(rhn_wasm_read_sleb_i32(p63, 1, 0, 1, &i32v, &next), WERR_OK);
        CHECK_EQ_I64(i32v, 63);

        const uint8_t m64[] = { 0x40 };
        CHECK_EQ_U64(rhn_wasm_read_sleb_i32(m64, 1, 0, 1, &i32v, &next), WERR_OK);
        CHECK_EQ_I64(i32v, -64);

        const uint8_t imax[] = { 0xff, 0xff, 0xff, 0xff, 0x07 };
        CHECK_EQ_U64(rhn_wasm_read_sleb_i32(imax, 5, 0, 5, &i32v, &next), WERR_OK);
        CHECK_EQ_I64(i32v, INT32_MAX);

        const uint8_t imin[] = { 0x80, 0x80, 0x80, 0x80, 0x78 };
        CHECK_EQ_U64(rhn_wasm_read_sleb_i32(imin, 5, 0, 5, &i32v, &next), WERR_OK);
        CHECK_EQ_I64(i32v, INT32_MIN);

        const uint8_t m1_5[] = { 0xff, 0xff, 0xff, 0xff, 0x7f };
        CHECK_EQ_U64(rhn_wasm_read_sleb_i32(m1_5, 5, 0, 5, &i32v, &next), WERR_OK);
        CHECK_EQ_I64(i32v, -1);

        /* Non-canonical sign-extension bits in 5th byte: EVERY byte in 0x08..0x77 must fail! */
        for (uint8_t b4 = 0x08; b4 <= 0x77; b4++) {
            uint8_t bad[5] = { 0x80, 0x80, 0x80, 0x80, b4 };
            CHECK_EQ_U64(rhn_wasm_read_sleb_i32(bad, 5, 0, 5, &i32v, &next), WERR_LEB_OVERFLOW);
        }
        const uint8_t over6[] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0x00 };
        CHECK_EQ_U64(rhn_wasm_read_sleb_i32(over6, 6, 0, 6, &i32v, &next), WERR_LEB_OVERLONG);
    }

    /* s33 (WebAssembly blocktype) boundaries: [-2^32, 2^32 - 1] */
    {
        const uint8_t pmax33[] = { 0xff, 0xff, 0xff, 0xff, 0x0f };
        CHECK_EQ_U64(rhn_wasm_read_sleb_i33(pmax33, 5, 0, 5, &i64v, &next), WERR_OK);
        CHECK_EQ_I64(i64v, 4294967295LL);

        const uint8_t nmin33[] = { 0x80, 0x80, 0x80, 0x80, 0x70 };
        CHECK_EQ_U64(rhn_wasm_read_sleb_i33(nmin33, 5, 0, 5, &i64v, &next), WERR_OK);
        CHECK_EQ_I64(i64v, -4294967296LL);

        const uint8_t bt_empty[] = { 0x40 }; /* -64 (empty blocktype) */
        CHECK_EQ_U64(rhn_wasm_read_sleb_i33(bt_empty, 1, 0, 1, &i64v, &next), WERR_OK);
        CHECK_EQ_I64(i64v, -64);

        /* Non-canonical s33 5th byte: EVERY byte in 0x10..0x6f must fail! */
        for (uint8_t b4 = 0x10; b4 <= 0x6f; b4++) {
            uint8_t bad[5] = { 0x80, 0x80, 0x80, 0x80, b4 };
            CHECK_EQ_U64(rhn_wasm_read_sleb_i33(bad, 5, 0, 5, &i64v, &next), WERR_LEB_OVERFLOW);
        }
        const uint8_t over6[] = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x00 };
        CHECK_EQ_U64(rhn_wasm_read_sleb_i33(over6, 6, 0, 6, &i64v, &next), WERR_LEB_OVERLONG);
    }

    /* s64 & u64 boundaries */
    {
        const uint8_t s64max[10] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00 };
        CHECK_EQ_U64(rhn_wasm_read_sleb_i64(s64max, 10, 0, 10, &i64v, &next), WERR_OK);
        CHECK_EQ_I64(i64v, INT64_MAX); CHECK_EQ_U64(next, 10u);

        const uint8_t s64min[10] = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f };
        CHECK_EQ_U64(rhn_wasm_read_sleb_i64(s64min, 10, 0, 10, &i64v, &next), WERR_OK);
        CHECK_EQ_I64(i64v, INT64_MIN); CHECK_EQ_U64(next, 10u);

        const uint8_t s64m1[10] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f };
        CHECK_EQ_U64(rhn_wasm_read_sleb_i64(s64m1, 10, 0, 10, &i64v, &next), WERR_OK);
        CHECK_EQ_I64(i64v, -1);

        /* Non-canonical s64 10th byte: 0x01..0x7e must ALL fail! */
        for (uint8_t b9 = 0x01; b9 <= 0x7e; b9++) {
            uint8_t bad[10] = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, b9 };
            CHECK_EQ_U64(rhn_wasm_read_sleb_i64(bad, 10, 0, 10, &i64v, &next), WERR_LEB_OVERFLOW);
        }
        const uint8_t over11[11] = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00 };
        CHECK_EQ_U64(rhn_wasm_read_sleb_i64(over11, 11, 0, 11, &i64v, &next), WERR_LEB_OVERLONG);

        const uint8_t u64max[10] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01 };
        CHECK_EQ_U64(rhn_wasm_read_uleb_u64(u64max, 10, 0, 10, &u64v, &next), WERR_OK);
        CHECK_EQ_U64(u64v, UINT64_MAX);
        for (uint8_t b9 = 0x02; b9 < 0x80; b9++) {
            uint8_t bad[10] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, b9 };
            CHECK_EQ_U64(rhn_wasm_read_uleb_u64(bad, 10, 0, 10, &u64v, &next), WERR_LEB_OVERFLOW);
        }
        CHECK_EQ_U64(rhn_wasm_read_uleb_u64(over11, 11, 0, 11, &u64v, &next), WERR_LEB_OVERLONG);
    }

    printf("  PASS strict LEB128 torture tests (u32, s32, s33, s64, u64)\n");
}

/* ========================================================================= */
/* 2. Complete Synthetic Core 2.0 + EH Tag Module Fixture                    */
/* ========================================================================= */

static void build_complete_module(Buf *out, bool include_eh_and_ext_const) {
    Buf sec;
    buf_header(out);

    /* Custom section #1 at start */
    buf_init(&sec);
    buf_name(&sec, "producers");
    buf_bytes(&sec, "rhenium", 7);
    buf_section(out, WSEC_CUSTOM, &sec);

    /* Section 1: Type (2 signatures covering ALL 7 Core 2.0 value types!) */
    buf_init(&sec);
    buf_uleb32(&sec, 2u);
    /* type 0: () -> () */
    buf_u8(&sec, 0x60); buf_uleb32(&sec, 0u); buf_uleb32(&sec, 0u);
    /* type 1: (i32, i64, f32, f64, v128, funcref, externref) -> (i32, externref) */
    buf_u8(&sec, 0x60);
    buf_uleb32(&sec, 7u);
    buf_u8(&sec, WVT_I32); buf_u8(&sec, WVT_I64); buf_u8(&sec, WVT_F32);
    buf_u8(&sec, WVT_F64); buf_u8(&sec, WVT_V128); buf_u8(&sec, WVT_FUNCREF); buf_u8(&sec, WVT_EXTERNREF);
    buf_uleb32(&sec, 2u);
    buf_u8(&sec, WVT_I32); buf_u8(&sec, WVT_EXTERNREF);
    buf_section(out, WSEC_TYPE, &sec);

    /* Section 2: Import (func, table, global, and when extensions enabled: mem + tag -> ALL 5 kinds!) */
    buf_init(&sec);
    buf_uleb32(&sec, include_eh_and_ext_const ? 5u : 3u);
    buf_name(&sec, "env"); buf_name(&sec, "imp_fn"); buf_u8(&sec, WEXT_FUNC); buf_uleb32(&sec, 0u);
    buf_name(&sec, "env"); buf_name(&sec, "imp_tbl"); buf_u8(&sec, WEXT_TABLE); buf_u8(&sec, WVT_FUNCREF); buf_u8(&sec, 0x00); buf_uleb32(&sec, 4u);
    buf_name(&sec, "env"); buf_name(&sec, "imp_glb"); buf_u8(&sec, WEXT_GLOBAL); buf_u8(&sec, WVT_I32); buf_u8(&sec, 0x00);
    if (include_eh_and_ext_const) {
        buf_name(&sec, "env"); buf_name(&sec, "imp_mem"); buf_u8(&sec, WEXT_MEM); buf_u8(&sec, 0x01); buf_uleb32(&sec, 1u); buf_uleb32(&sec, 4u);
        buf_name(&sec, "env"); buf_name(&sec, "imp_tag"); buf_u8(&sec, WEXT_TAG); buf_u8(&sec, 0x00); buf_uleb32(&sec, 0u);
    }
    buf_section(out, WSEC_IMPORT, &sec);

    /* Section 3: Function (2 defined functions) */
    buf_init(&sec);
    buf_uleb32(&sec, 2u);
    buf_uleb32(&sec, 0u);
    buf_uleb32(&sec, 1u);
    buf_section(out, WSEC_FUNCTION, &sec);

    /* Section 4: Table (1 defined externref table with min=1, max=16) */
    buf_init(&sec);
    buf_uleb32(&sec, 1u);
    buf_u8(&sec, WVT_EXTERNREF); buf_u8(&sec, 0x01); buf_uleb32(&sec, 1u); buf_uleb32(&sec, 16u);
    buf_section(out, WSEC_TABLE, &sec);

    /* Section 5: Memory (1 memory, min=1, max=65536 exact Core 2.0 max!) */
    buf_init(&sec);
    buf_uleb32(&sec, 1u);
    buf_u8(&sec, 0x01); buf_uleb32(&sec, 1u); buf_uleb32(&sec, 65536u);
    buf_section(out, WSEC_MEMORY, &sec);

    /* Section 13: Tag (optional Wasm EH, between Memory 5 and Global 6!) */
    if (include_eh_and_ext_const) {
        buf_init(&sec);
        buf_uleb32(&sec, 1u);
        buf_u8(&sec, 0x00); buf_uleb32(&sec, 0u);
        buf_section(out, WSEC_TAG, &sec);
    }

    /* Section 6: Global (all const-expr variants: i32, i64, f32, f64, v128, ref.null, ref.func, global.get + all 6 extended-const ops) */
    buf_init(&sec);
    buf_uleb32(&sec, include_eh_and_ext_const ? 14u : 8u);
    /* 0: i32.const -42 */
    buf_u8(&sec, WVT_I32); buf_u8(&sec, 0x00); buf_u8(&sec, 0x41); buf_sleb32(&sec, -42); buf_u8(&sec, 0x0b);
    /* 1: i64.const INT64_MIN */
    buf_u8(&sec, WVT_I64); buf_u8(&sec, 0x01); buf_u8(&sec, 0x42); buf_sleb64(&sec, INT64_MIN); buf_u8(&sec, 0x0b);
    /* 2: f32.const 0 */
    buf_u8(&sec, WVT_F32); buf_u8(&sec, 0x00); buf_u8(&sec, 0x43); buf_bytes(&sec, "\0\0\0\0", 4); buf_u8(&sec, 0x0b);
    /* 3: f64.const 0 */
    buf_u8(&sec, WVT_F64); buf_u8(&sec, 0x00); buf_u8(&sec, 0x44); buf_bytes(&sec, "\0\0\0\0\0\0\0\0", 8); buf_u8(&sec, 0x0b);
    /* 4: v128.const (0xfd 0x0c + 16B) */
    buf_u8(&sec, WVT_V128); buf_u8(&sec, 0x00); buf_u8(&sec, 0xfd); buf_uleb32(&sec, 12u);
    for (int i = 0; i < 16; i++) buf_u8(&sec, (uint8_t)i);
    buf_u8(&sec, 0x0b);
    /* 5: ref.null externref */
    buf_u8(&sec, WVT_EXTERNREF); buf_u8(&sec, 0x00); buf_u8(&sec, 0xd0); buf_u8(&sec, WVT_EXTERNREF); buf_u8(&sec, 0x0b);
    /* 6: ref.func 1 */
    buf_u8(&sec, WVT_FUNCREF); buf_u8(&sec, 0x00); buf_u8(&sec, 0xd2); buf_uleb32(&sec, 1u); buf_u8(&sec, 0x0b);
    /* 7: global.get 0 (imported global) */
    buf_u8(&sec, WVT_I32); buf_u8(&sec, 0x00); buf_u8(&sec, 0x23); buf_uleb32(&sec, 0u); buf_u8(&sec, 0x0b);
    if (include_eh_and_ext_const) {
        /* 8..10: i32.add, i32.sub, i32.mul */
        buf_u8(&sec, WVT_I32); buf_u8(&sec, 0x00); buf_u8(&sec, 0x41); buf_sleb32(&sec, 10); buf_u8(&sec, 0x41); buf_sleb32(&sec, 32); buf_u8(&sec, 0x6a); buf_u8(&sec, 0x0b);
        buf_u8(&sec, WVT_I32); buf_u8(&sec, 0x00); buf_u8(&sec, 0x41); buf_sleb32(&sec, 50); buf_u8(&sec, 0x41); buf_sleb32(&sec, 8);  buf_u8(&sec, 0x6b); buf_u8(&sec, 0x0b);
        buf_u8(&sec, WVT_I32); buf_u8(&sec, 0x00); buf_u8(&sec, 0x41); buf_sleb32(&sec, 6);  buf_u8(&sec, 0x41); buf_sleb32(&sec, 7);  buf_u8(&sec, 0x6c); buf_u8(&sec, 0x0b);
        /* 11..13: i64.add, i64.sub, i64.mul */
        buf_u8(&sec, WVT_I64); buf_u8(&sec, 0x00); buf_u8(&sec, 0x42); buf_sleb64(&sec, 10); buf_u8(&sec, 0x42); buf_sleb64(&sec, 32); buf_u8(&sec, 0x7c); buf_u8(&sec, 0x0b);
        buf_u8(&sec, WVT_I64); buf_u8(&sec, 0x00); buf_u8(&sec, 0x42); buf_sleb64(&sec, 50); buf_u8(&sec, 0x42); buf_sleb64(&sec, 8);  buf_u8(&sec, 0x7d); buf_u8(&sec, 0x0b);
        buf_u8(&sec, WVT_I64); buf_u8(&sec, 0x00); buf_u8(&sec, 0x42); buf_sleb64(&sec, 6);  buf_u8(&sec, 0x42); buf_sleb64(&sec, 7);  buf_u8(&sec, 0x7e); buf_u8(&sec, 0x0b);
    }
    buf_section(out, WSEC_GLOBAL, &sec);

    /* Custom section #2 in the middle (valid 2/3/4-byte UTF-8 name!) */
    buf_init(&sec);
    buf_name(&sec, "caf\xc3\xa9-\xe6\x97\xa5\xe6\x9c\xac-\xf0\x9f\x9a\x80");
    buf_u8(&sec, 0x42);
    buf_section(out, WSEC_CUSTOM, &sec);

    /* Section 7: Export (func, table, mem, global, and optionally tag) */
    buf_init(&sec);
    buf_uleb32(&sec, include_eh_and_ext_const ? 5u : 4u);
    buf_name(&sec, "main"); buf_u8(&sec, WEXT_FUNC); buf_uleb32(&sec, 1u);
    buf_name(&sec, "tbl");  buf_u8(&sec, WEXT_TABLE); buf_uleb32(&sec, 1u);
    buf_name(&sec, "mem");  buf_u8(&sec, WEXT_MEM); buf_uleb32(&sec, 0u);
    buf_name(&sec, "glb");  buf_u8(&sec, WEXT_GLOBAL); buf_uleb32(&sec, 2u);
    if (include_eh_and_ext_const) {
        buf_name(&sec, "exc"); buf_u8(&sec, WEXT_TAG); buf_uleb32(&sec, 1u);
    }
    buf_section(out, WSEC_EXPORT, &sec);

    /* Section 8: Start (funcidx 1) */
    buf_init(&sec);
    buf_uleb32(&sec, 1u);
    buf_section(out, WSEC_START, &sec);

    /* Section 9: Element — ALL 8 Core 2.0 modes (0..7)! */
    buf_init(&sec);
    buf_uleb32(&sec, 8u);
    /* mode 0: active table 0, i32.const 0 end, vec(funcidx) = [1] */
    buf_uleb32(&sec, 0u); buf_u8(&sec, 0x41); buf_sleb32(&sec, 0); buf_u8(&sec, 0x0b); buf_uleb32(&sec, 1u); buf_uleb32(&sec, 1u);
    /* mode 1: passive, elemkind 0x00, vec(funcidx) = [0, 2] */
    buf_uleb32(&sec, 1u); buf_u8(&sec, 0x00); buf_uleb32(&sec, 2u); buf_uleb32(&sec, 0u); buf_uleb32(&sec, 2u);
    /* mode 2: active explicit table 0, i32.const 1 end, elemkind 0x00, vec(funcidx) = [2] */
    buf_uleb32(&sec, 2u); buf_uleb32(&sec, 0u); buf_u8(&sec, 0x41); buf_sleb32(&sec, 1); buf_u8(&sec, 0x0b); buf_u8(&sec, 0x00); buf_uleb32(&sec, 1u); buf_uleb32(&sec, 2u);
    /* mode 3: declarative, elemkind 0x00, vec(funcidx) = [1] */
    buf_uleb32(&sec, 3u); buf_u8(&sec, 0x00); buf_uleb32(&sec, 1u); buf_uleb32(&sec, 1u);
    /* mode 4: active table 0, i32.const 2 end, vec(expr) = [ref.func 1 end] */
    buf_uleb32(&sec, 4u); buf_u8(&sec, 0x41); buf_sleb32(&sec, 2); buf_u8(&sec, 0x0b); buf_uleb32(&sec, 1u); buf_u8(&sec, 0xd2); buf_uleb32(&sec, 1u); buf_u8(&sec, 0x0b);
    /* mode 5: passive, reftype externref, vec(expr) = [ref.null externref end] */
    buf_uleb32(&sec, 5u); buf_u8(&sec, WVT_EXTERNREF); buf_uleb32(&sec, 1u); buf_u8(&sec, 0xd0); buf_u8(&sec, WVT_EXTERNREF); buf_u8(&sec, 0x0b);
    /* mode 6: active explicit table 1 (externref), i32.const 0 end, reftype externref, vec(expr) */
    buf_uleb32(&sec, 6u); buf_uleb32(&sec, 1u); buf_u8(&sec, 0x41); buf_sleb32(&sec, 0); buf_u8(&sec, 0x0b); buf_u8(&sec, WVT_EXTERNREF); buf_uleb32(&sec, 1u); buf_u8(&sec, 0xd0); buf_u8(&sec, WVT_EXTERNREF); buf_u8(&sec, 0x0b);
    /* mode 7: declarative, reftype funcref, vec(expr) = [ref.null funcref end] */
    buf_uleb32(&sec, 7u); buf_u8(&sec, WVT_FUNCREF); buf_uleb32(&sec, 1u); buf_u8(&sec, 0xd0); buf_u8(&sec, WVT_FUNCREF); buf_u8(&sec, 0x0b);
    buf_section(out, WSEC_ELEMENT, &sec);

    /* Section 12: DataCount = 3 (MUST appear before Code 10!) */
    buf_init(&sec);
    buf_uleb32(&sec, 3u);
    buf_section(out, WSEC_DATACOUNT, &sec);

    /* Section 10: Code (2 bodies) */
    buf_init(&sec);
    buf_uleb32(&sec, 2u);
    /* Body 0: 0 locals, `end` (size=2: 0x00 0x0b) */
    buf_uleb32(&sec, 2u); buf_uleb32(&sec, 0u); buf_u8(&sec, 0x0b);
    /* Body 1: 2 local runs (3 x i32, 2 x v128 -> total 5), `i32.const 7, ref.null externref, end` */
    {
        Buf body;
        buf_init(&body);
        buf_uleb32(&body, 2u);
        buf_uleb32(&body, 3u); buf_u8(&body, WVT_I32);
        buf_uleb32(&body, 2u); buf_u8(&body, WVT_V128);
        buf_u8(&body, 0x41); buf_sleb32(&body, 7);
        buf_u8(&body, 0xd0); buf_u8(&body, WVT_EXTERNREF);
        buf_u8(&body, 0x0b);
        buf_uleb32(&sec, (uint32_t)body.len);
        buf_bytes(&sec, body.data, body.len);
    }
    buf_section(out, WSEC_CODE, &sec);

    /* Section 11: Data — ALL 3 Core 2.0 modes (0, 1, 2)! */
    buf_init(&sec);
    buf_uleb32(&sec, 3u);
    /* mode 0: active mem 0, i32.const 16 end, "hello" */
    buf_uleb32(&sec, 0u); buf_u8(&sec, 0x41); buf_sleb32(&sec, 16); buf_u8(&sec, 0x0b); buf_uleb32(&sec, 5u); buf_bytes(&sec, "hello", 5);
    /* mode 1: passive, "world!" */
    buf_uleb32(&sec, 1u); buf_uleb32(&sec, 6u); buf_bytes(&sec, "world!", 6);
    /* mode 2: active explicit mem 0, i32.const 32 end, "wasm" */
    buf_uleb32(&sec, 2u); buf_uleb32(&sec, 0u); buf_u8(&sec, 0x41); buf_sleb32(&sec, 32); buf_u8(&sec, 0x0b); buf_uleb32(&sec, 4u); buf_bytes(&sec, "wasm", 4);
    buf_section(out, WSEC_DATA, &sec);

    /* Custom section #3 at end */
    buf_init(&sec);
    buf_name(&sec, "name");
    buf_section(out, WSEC_CUSTOM, &sec);
}

static void test_complete_synthetic_modules(void) {
    /* 2a: Full Core 2.0 + EH Tag module */
    Buf mod;
    build_complete_module(&mod, true);

    WasmModuleSummary sum;
    uint32_t rc = 999;
    rhenium_checked_status_t st = rhn_wasm_validate_module_checked(mod.data, mod.len, &sum, &rc);
    CHECK_EQ_U64(st, RHENIUM_CHECKED_OK);
    CHECK_EQ_U64(rc, WERR_OK);
    CHECK_EQ_U64(sum.custom_sections, 3u);
    CHECK_EQ_U64(sum.type_count, 2u);
    CHECK_EQ_U64(sum.import_count, 5u);
    CHECK_EQ_U64(sum.imported_funcs, 1u);
    CHECK_EQ_U64(sum.imported_tables, 1u);
    CHECK_EQ_U64(sum.imported_mems, 1u);
    CHECK_EQ_U64(sum.imported_globals, 1u);
    CHECK_EQ_U64(sum.imported_tags, 1u);
    CHECK_EQ_U64(sum.func_count, 2u);
    CHECK_EQ_U64(sum.table_count, 1u);
    CHECK_EQ_U64(sum.mem_count, 1u);
    CHECK_EQ_U64(sum.tag_count, 1u);
    CHECK_EQ_U64(sum.global_count, 14u);
    CHECK_EQ_U64(sum.export_count, 5u);
    CHECK_EQ_U64(sum.has_start, 1u);
    CHECK_EQ_U64(sum.start_func, 1u);
    CHECK_EQ_U64(sum.elem_count, 8u);
    CHECK_EQ_U64(sum.has_data_count, 1u);
    CHECK_EQ_U64(sum.data_count_declared, 3u);
    CHECK_EQ_U64(sum.code_count, 2u);
    CHECK_EQ_U64(sum.data_count, 3u);
    CHECK_EQ_U64(sum.total_locals, 5u);

    /* Strict Core 2.0 mode must reject Tag import/section */
    WasmModuleSummary strict_sum;
    CHECK_EQ_U64(rhn_wasm_validate_module_with_flags(mod.data, mod.len, WFLAG_STRICT_CORE_2, &strict_sum), WERR_INVALID_KIND);

    /* Exercise EVERY single per-section iterator on the complete module (asserting exact WERR_EOF!) */
    WasmSectionIter sit;
    CHECK_EQ_U64(rhn_wasm_section_iter_init(mod.data, mod.len, &sit), WERR_OK);
    uint32_t seen_sections = 0;
    for (;;) {
        WasmSection sec;
        uint32_t src = rhn_wasm_section_iter_next(mod.data, mod.len, &sit, &sec);
        if (src == WERR_EOF) break;
        CHECK_EQ_U64(src, WERR_OK);
        seen_sections++;

        if (sec.id == WSEC_CUSTOM) {
            WasmCustomSection cs;
            CHECK_EQ_U64(rhn_wasm_parse_custom_section(mod.data, mod.len, &sec, &cs), WERR_OK);
            CHECK(cs.name_offset + cs.name_len <= mod.len);
            CHECK(cs.data_offset + cs.data_len <= mod.len);
        } else if (sec.id == WSEC_TYPE) {
            WasmTypeIter tit;
            CHECK_EQ_U64(rhn_wasm_type_iter_init(mod.data, mod.len, &sec, &tit), WERR_OK);
            WasmFuncType ft0, ft1, fteof;
            CHECK_EQ_U64(rhn_wasm_type_iter_next(mod.data, mod.len, &tit, &ft0), WERR_OK);
            CHECK_EQ_U64(ft0.param_count, 0u); CHECK_EQ_U64(ft0.result_count, 0u);
            CHECK_EQ_U64(rhn_wasm_type_iter_next(mod.data, mod.len, &tit, &ft1), WERR_OK);
            CHECK_EQ_U64(ft1.param_count, 7u); CHECK_EQ_U64(ft1.result_count, 2u);
            CHECK_EQ_U64(mod.data[ft1.params_offset + 4], WVT_V128);
            CHECK_EQ_U64(mod.data[ft1.results_offset + 1], WVT_EXTERNREF);
            CHECK_EQ_U64(rhn_wasm_type_iter_next(mod.data, mod.len, &tit, &fteof), WERR_EOF);
            /* Repeated EOF is idempotent */
            CHECK_EQ_U64(rhn_wasm_type_iter_next(mod.data, mod.len, &tit, &fteof), WERR_EOF);
        } else if (sec.id == WSEC_IMPORT) {
            WasmImportIter iit;
            CHECK_EQ_U64(rhn_wasm_import_iter_init(mod.data, mod.len, &sec, &iit), WERR_OK);
            uint32_t cnt = 0;
            uint32_t kind_mask = 0;
            for (;;) {
                WasmImport imp;
                uint32_t irc = rhn_wasm_import_iter_next(mod.data, mod.len, &iit, &imp);
                if (irc == WERR_EOF) break;
                CHECK_EQ_U64(irc, WERR_OK);
                CHECK_EQ_U64(imp.module_len, 3u);
                CHECK(memcmp(mod.data + imp.module_offset, "env", 3) == 0);
                kind_mask |= (1u << imp.kind);
                cnt++;
            }
            CHECK_EQ_U64(cnt, 5u);
            CHECK_EQ_U64(kind_mask, 0x1fu); /* ALL 5 import kinds exercised! */
        } else if (sec.id == WSEC_FUNCTION) {
            WasmFuncIter fit;
            CHECK_EQ_U64(rhn_wasm_func_iter_init(mod.data, mod.len, &sec, &fit), WERR_OK);
            uint32_t t0 = 99, t1 = 99, teof = 99;
            CHECK_EQ_U64(rhn_wasm_func_iter_next(mod.data, mod.len, &fit, &t0), WERR_OK);
            CHECK_EQ_U64(rhn_wasm_func_iter_next(mod.data, mod.len, &fit, &t1), WERR_OK);
            CHECK_EQ_U64(rhn_wasm_func_iter_next(mod.data, mod.len, &fit, &teof), WERR_EOF);
            CHECK_EQ_U64(t0, 0u); CHECK_EQ_U64(t1, 1u);
        } else if (sec.id == WSEC_TABLE) {
            WasmTableIter tbit;
            CHECK_EQ_U64(rhn_wasm_table_iter_init(mod.data, mod.len, &sec, &tbit), WERR_OK);
            WasmTable tbl;
            CHECK_EQ_U64(rhn_wasm_table_iter_next(mod.data, mod.len, &tbit, &tbl), WERR_OK);
            CHECK_EQ_U64(tbl.elem_type, WVT_EXTERNREF);
            CHECK_EQ_U64(tbl.has_max, 1u); CHECK_EQ_U64(tbl.min, 1u); CHECK_EQ_U64(tbl.max, 16u);
            CHECK_EQ_U64(rhn_wasm_table_iter_next(mod.data, mod.len, &tbit, &tbl), WERR_EOF);
        } else if (sec.id == WSEC_MEMORY) {
            WasmMemIter mit;
            CHECK_EQ_U64(rhn_wasm_mem_iter_init(mod.data, mod.len, &sec, &mit), WERR_OK);
            WasmMemory mem;
            CHECK_EQ_U64(rhn_wasm_mem_iter_next(mod.data, mod.len, &mit, &mem), WERR_OK);
            CHECK_EQ_U64(mem.has_max, 1u); CHECK_EQ_U64(mem.min, 1u); CHECK_EQ_U64(mem.max, 65536u);
            CHECK_EQ_U64(rhn_wasm_mem_iter_next(mod.data, mod.len, &mit, &mem), WERR_EOF);
        } else if (sec.id == WSEC_TAG) {
            WasmTagIter tgit;
            CHECK_EQ_U64(rhn_wasm_tag_iter_init(mod.data, mod.len, &sec, &tgit), WERR_OK);
            WasmTag tg;
            CHECK_EQ_U64(rhn_wasm_tag_iter_next(mod.data, mod.len, &tgit, &tg), WERR_OK);
            CHECK_EQ_U64(tg.attr, 0u); CHECK_EQ_U64(tg.type_idx, 0u);
            CHECK_EQ_U64(rhn_wasm_tag_iter_next(mod.data, mod.len, &tgit, &tg), WERR_EOF);
        } else if (sec.id == WSEC_GLOBAL) {
            WasmGlobalIter git;
            CHECK_EQ_U64(rhn_wasm_global_iter_init(mod.data, mod.len, &sec, &git), WERR_OK);
            uint32_t gc = 0;
            for (;;) {
                WasmGlobal g;
                uint32_t grc = rhn_wasm_global_iter_next(mod.data, mod.len, &git, &g);
                if (grc == WERR_EOF) break;
                CHECK_EQ_U64(grc, WERR_OK);
                CHECK(g.expr_len >= 2);
                CHECK_EQ_U64(mod.data[g.expr_offset + g.expr_len - 1], 0x0bu);
                gc++;
            }
            CHECK_EQ_U64(gc, 14u);
        } else if (sec.id == WSEC_EXPORT) {
            WasmExportIter eit;
            CHECK_EQ_U64(rhn_wasm_export_iter_init(mod.data, mod.len, &sec, &eit), WERR_OK);
            uint32_t ec = 0;
            for (;;) {
                WasmExport ex;
                uint32_t erc = rhn_wasm_export_iter_next(mod.data, mod.len, &eit, &ex);
                if (erc == WERR_EOF) break;
                CHECK_EQ_U64(erc, WERR_OK);
                ec++;
            }
            CHECK_EQ_U64(ec, 5u);
        } else if (sec.id == WSEC_START) {
            uint32_t sf = 99;
            CHECK_EQ_U64(rhn_wasm_parse_start_section(mod.data, mod.len, &sec, &sf), WERR_OK);
            CHECK_EQ_U64(sf, 1u);
        } else if (sec.id == WSEC_ELEMENT) {
            const uint8_t exp_mode[8] = {
                WASM_SEG_MODE_ACTIVE, WASM_SEG_MODE_PASSIVE, WASM_SEG_MODE_ACTIVE, WASM_SEG_MODE_DECLARATIVE,
                WASM_SEG_MODE_ACTIVE, WASM_SEG_MODE_PASSIVE, WASM_SEG_MODE_ACTIVE, WASM_SEG_MODE_DECLARATIVE
            };
            const uint8_t exp_type[8] = {
                WVT_FUNCREF, WVT_FUNCREF, WVT_FUNCREF, WVT_FUNCREF,
                WVT_FUNCREF, WVT_EXTERNREF, WVT_EXTERNREF, WVT_FUNCREF
            };
            const uint32_t exp_tidx[8] = { 0, 0, 0, 0, 0, 0, 1, 0 };
            const uint32_t exp_cnt[8]  = { 1, 2, 1, 1, 1, 1, 1, 1 };
            WasmElemIter elit;
            CHECK_EQ_U64(rhn_wasm_elem_iter_init(mod.data, mod.len, &sec, &elit), WERR_OK);
            for (uint32_t f = 0; f < 8; f++) {
                WasmElemSeg es;
                CHECK_EQ_U64(rhn_wasm_elem_iter_next(mod.data, mod.len, &elit, &es), WERR_OK);
                CHECK_EQ_U64(es.flags, f);
                CHECK_EQ_U64(es.mode, exp_mode[f]);
                CHECK_EQ_U64(es.elem_type, exp_type[f]);
                CHECK_EQ_U64(es.table_idx, exp_tidx[f]);
                CHECK_EQ_U64(es.item_count, exp_cnt[f]);
                CHECK_EQ_U64(es.items_are_exprs, (f >= 4u) ? 1u : 0u);
                CHECK(es.items_len > 0);
                if (exp_mode[f] == WASM_SEG_MODE_ACTIVE) {
                    CHECK(es.expr_len >= 2);
                    CHECK_EQ_U64(mod.data[es.expr_offset + es.expr_len - 1], 0x0bu);
                } else {
                    CHECK_EQ_U64(es.expr_len, 0u);
                }

                /* Walk EVERY item via WasmElemItemIter! */
                WasmElemItemIter item_it;
                CHECK_EQ_U64(rhn_wasm_elem_item_iter_init(mod.data, mod.len, &es, &item_it), WERR_OK);
                uint32_t walked = 0;
                for (;;) {
                    WasmElemItem item;
                    uint32_t irc = rhn_wasm_elem_item_iter_next(mod.data, mod.len, &item_it, &item);
                    if (irc == WERR_EOF) break;
                    CHECK_EQ_U64(irc, WERR_OK);
                    CHECK_EQ_U64(item.is_expr, es.items_are_exprs);
                    if (item.is_expr) {
                        CHECK(item.expr_len >= 2);
                        CHECK_EQ_U64(mod.data[item.expr_offset + item.expr_len - 1], 0x0bu);
                    }
                    walked++;
                }
                CHECK_EQ_U64(walked, exp_cnt[f]);
            }
            WasmElemSeg es_eof;
            CHECK_EQ_U64(rhn_wasm_elem_iter_next(mod.data, mod.len, &elit, &es_eof), WERR_EOF);
        } else if (sec.id == WSEC_DATACOUNT) {
            uint32_t dc = 0;
            CHECK_EQ_U64(rhn_wasm_parse_datacount_section(mod.data, mod.len, &sec, &dc), WERR_OK);
            CHECK_EQ_U64(dc, 3u);
        } else if (sec.id == WSEC_CODE) {
            WasmCodeIter cit;
            CHECK_EQ_U64(rhn_wasm_code_iter_init(mod.data, mod.len, &sec, &cit), WERR_OK);
            WasmCodeBody b0, b1, beof;
            CHECK_EQ_U64(rhn_wasm_code_iter_next(mod.data, mod.len, &cit, &b0), WERR_OK);
            CHECK_EQ_U64(b0.total_locals, 0u);
            CHECK_EQ_U64(rhn_wasm_code_iter_next(mod.data, mod.len, &cit, &b1), WERR_OK);
            CHECK_EQ_U64(b1.local_decl_count, 2u); CHECK_EQ_U64(b1.total_locals, 5u);
            CHECK_EQ_U64(mod.data[b1.expr_offset + b1.expr_len - 1], 0x0bu);

            /* Verify WasmLocalIter on Body 1 */
            WasmLocalIter lit;
            CHECK_EQ_U64(rhn_wasm_local_iter_init(mod.data, mod.len, &b1, &lit), WERR_OK);
            WasmLocalDecl d0, d1, deof;
            CHECK_EQ_U64(rhn_wasm_local_iter_next(mod.data, mod.len, &lit, &d0), WERR_OK);
            CHECK_EQ_U64(d0.count, 3u); CHECK_EQ_U64(d0.val_type, WVT_I32);
            CHECK_EQ_U64(rhn_wasm_local_iter_next(mod.data, mod.len, &lit, &d1), WERR_OK);
            CHECK_EQ_U64(d1.count, 2u); CHECK_EQ_U64(d1.val_type, WVT_V128);
            CHECK_EQ_U64(rhn_wasm_local_iter_next(mod.data, mod.len, &lit, &deof), WERR_EOF);

            CHECK_EQ_U64(rhn_wasm_code_iter_next(mod.data, mod.len, &cit, &beof), WERR_EOF);
        } else if (sec.id == WSEC_DATA) {
            WasmDataIter dit;
            CHECK_EQ_U64(rhn_wasm_data_iter_init(mod.data, mod.len, &sec, &dit), WERR_OK);
            WasmDataSeg d0, d1, d2, deof;
            CHECK_EQ_U64(rhn_wasm_data_iter_next(mod.data, mod.len, &dit, &d0), WERR_OK);
            CHECK_EQ_U64(d0.mode, 0u); CHECK_EQ_U64(d0.data_len, 5u);
            CHECK(memcmp(mod.data + d0.data_offset, "hello", 5) == 0);
            CHECK_EQ_U64(rhn_wasm_data_iter_next(mod.data, mod.len, &dit, &d1), WERR_OK);
            CHECK_EQ_U64(d1.mode, 1u); CHECK_EQ_U64(d1.data_len, 6u);
            CHECK(memcmp(mod.data + d1.data_offset, "world!", 6) == 0);
            CHECK_EQ_U64(rhn_wasm_data_iter_next(mod.data, mod.len, &dit, &d2), WERR_OK);
            CHECK_EQ_U64(d2.mode, 2u); CHECK_EQ_U64(d2.data_len, 4u);
            CHECK(memcmp(mod.data + d2.data_offset, "wasm", 4) == 0);
            CHECK_EQ_U64(rhn_wasm_data_iter_next(mod.data, mod.len, &dit, &deof), WERR_EOF);
        }
    }
    CHECK_EQ_U64(seen_sections, 16u);

    /* 2b: Pure strict Core 2.0 module passes BOTH default and WASM_FLAG_STRICT_CORE_2! */
    Buf core2;
    build_complete_module(&core2, false);
    CHECK_EQ_U64(rhn_wasm_validate_module(core2.data, core2.len, &sum), WERR_OK);
    CHECK_EQ_U64(rhn_wasm_validate_module_with_flags(core2.data, core2.len, WFLAG_STRICT_CORE_2, &strict_sum), WERR_OK);
    CHECK(memcmp(&sum, &strict_sum, sizeof(sum)) == 0);

    printf("  PASS complete synthetic Core 2.0 + EH Tag modules (all 14 section IDs, all 8 elem & 3 data modes)\n");
}

/* ========================================================================= */
/* 3. Real Production .wasm Binary End-to-End Verification                   */
/* ========================================================================= */

static void verify_real_wasm_binary(const char *path) {
    size_t len = 0;
    uint8_t *buf = read_whole_file(path, &len);
    if (!buf) {
        printf("  SKIP optional real .wasm (not present): %s\n", path);
        return;
    }

    WasmModuleSummary sum;
    uint32_t rc = 999;
    rhenium_checked_status_t st = rhn_wasm_validate_module_checked(buf, len, &sum, &rc);
    CHECK_EQ_U64(st, RHENIUM_CHECKED_OK);
    CHECK_EQ_U64(rc, WERR_OK);
    CHECK_EQ_U64(sum.func_count, sum.code_count);
    if (sum.has_data_count) {
        CHECK_EQ_U64(sum.data_count_declared, sum.data_count);
    }

    /* If module uses EH tags or >1 memory, strict Core 2.0 must reject; otherwise strict may pass or reject if exnref/extended-const used. */
    {
        WasmModuleSummary ssum;
        uint32_t s_rc = rhn_wasm_validate_module_with_flags(buf, len, WFLAG_STRICT_CORE_2, &ssum);
        if (sum.tag_count > 0 || sum.imported_tags > 0 || sum.mem_count + sum.imported_mems > 1) {
            CHECK(s_rc == WERR_INVALID_SECTION_ID || s_rc == WERR_INVALID_TYPE ||
                  s_rc == WERR_INVALID_KIND || s_rc == WERR_TOO_MANY_MEMORIES ||
                  s_rc == WERR_INVALID_EXPR || s_rc == WERR_INDEX_OUT_OF_BOUNDS);
        } else {
            CHECK(s_rc == WERR_OK || s_rc == WERR_INVALID_TYPE ||
                  s_rc == WERR_INVALID_EXPR || s_rc == WERR_INDEX_OUT_OF_BOUNDS);
        }
    }

    /* Stream all sections & verify WasmLocalIter sums match WasmCodeBody.total_locals on EVERY body! */
    WasmSectionIter sit;
    CHECK_EQ_U64(rhn_wasm_section_iter_init(buf, len, &sit), WERR_OK);
    uint64_t code_bodies_walked = 0;
    uint64_t total_locals_walked = 0;
    uint64_t data_bytes = 0;
    for (;;) {
        WasmSection sec;
        uint32_t src = rhn_wasm_section_iter_next(buf, len, &sit, &sec);
        if (src == WERR_EOF) break;
        CHECK_EQ_U64(src, WERR_OK);

        if (sec.id == WSEC_CODE) {
            WasmCodeIter cit;
            CHECK_EQ_U64(rhn_wasm_code_iter_init(buf, len, &sec, &cit), WERR_OK);
            for (;;) {
                WasmCodeBody body;
                uint32_t crc = rhn_wasm_code_iter_next(buf, len, &cit, &body);
                if (crc == WERR_EOF) break;
                CHECK_EQ_U64(crc, WERR_OK);
                CHECK_EQ_U64(buf[body.expr_offset + body.expr_len - 1], 0x0bu);

                WasmLocalIter lit;
                CHECK_EQ_U64(rhn_wasm_local_iter_init(buf, len, &body, &lit), WERR_OK);
                uint64_t body_loc_sum = 0;
                for (;;) {
                    WasmLocalDecl decl;
                    uint32_t lrc = rhn_wasm_local_iter_next(buf, len, &lit, &decl);
                    if (lrc == WERR_EOF) break;
                    CHECK_EQ_U64(lrc, WERR_OK);
                    body_loc_sum += decl.count;
                }
                CHECK_EQ_U64(body_loc_sum, body.total_locals);
                total_locals_walked += body_loc_sum;
                code_bodies_walked++;
            }
        } else if (sec.id == WSEC_DATA) {
            WasmDataIter dit;
            CHECK_EQ_U64(rhn_wasm_data_iter_init(buf, len, &sec, &dit), WERR_OK);
            for (;;) {
                WasmDataSeg dseg;
                uint32_t drc = rhn_wasm_data_iter_next(buf, len, &dit, &dseg);
                if (drc == WERR_EOF) break;
                CHECK_EQ_U64(drc, WERR_OK);
                data_bytes += dseg.data_len;
            }
        }
    }
    CHECK_EQ_U64(code_bodies_walked, sum.code_count);
    CHECK_EQ_U64(total_locals_walked, sum.total_locals);

    printf("  PASS real .wasm %-58s (%zu B, types=%u imp=%u fn=%u tag=%u exp=%u data=%u locals=%" PRIu64 " dataB=%" PRIu64 ")\n",
           path, len, sum.type_count, sum.import_count, sum.func_count, sum.tag_count,
           sum.export_count, sum.data_count, sum.total_locals, data_bytes);
    free(buf);
}

/* ========================================================================= */
/* 4. 60+ Malformed WebAssembly Binary CVE & Edge-Case Payloads              */
/* ========================================================================= */

static void test_adversarial_cve_payloads(void) {
    int cve = 0;
    WasmModuleSummary sum;
    Buf m, s;

    /* [01-08] Truncated header 0..7 */
    {
        const uint8_t valid_hdr[8] = { 0x00, 'a', 's', 'm', 1, 0, 0, 0 };
        for (size_t n = 0; n < 8; n++) {
            CHECK_EQ_U64(rhn_wasm_validate_module(valid_hdr, n, &sum), WERR_TRUNCATED);
            cve++;
        }
    }

    /* [09-12] Corrupt magic bytes 0..3 */
    for (int i = 0; i < 4; i++) {
        uint8_t bad[8] = { 0x00, 'a', 's', 'm', 1, 0, 0, 0 };
        bad[i] ^= 0x01;
        CHECK_EQ_U64(rhn_wasm_validate_module(bad, 8, &sum), WERR_INVALID_MAGIC);
        cve++;
    }

    /* [13-15] Bad versions (0, 2, 0x01000000 big-endian) */
    {
        const uint8_t v0[8] = { 0x00, 'a', 's', 'm', 0, 0, 0, 0 };
        const uint8_t v2[8] = { 0x00, 'a', 's', 'm', 2, 0, 0, 0 };
        const uint8_t vbe[8] = { 0x00, 'a', 's', 'm', 0, 0, 0, 1 };
        CHECK_EQ_U64(rhn_wasm_validate_module(v0, 8, &sum), WERR_INVALID_VERSION); cve++;
        CHECK_EQ_U64(rhn_wasm_validate_module(v2, 8, &sum), WERR_INVALID_VERSION); cve++;
        CHECK_EQ_U64(rhn_wasm_validate_module(vbe, 8, &sum), WERR_INVALID_VERSION); cve++;
    }

    /* [16-18] Unknown section IDs (14, 255) & Tag (13) in strict Core 2.0 */
    {
        buf_header(&m); buf_init(&s); buf_uleb32(&s, 0); buf_section(&m, 14, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_SECTION_ID); cve++;

        buf_header(&m); buf_init(&s); buf_uleb32(&s, 0); buf_section(&m, 255, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_SECTION_ID); cve++;

        buf_header(&m); buf_init(&s); buf_uleb32(&s, 0); buf_section(&m, WSEC_TAG, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module_with_flags(m.data, m.len, WFLAG_STRICT_CORE_2, &sum), WERR_INVALID_SECTION_ID); cve++;
    }

    /* [19-24] Out-of-order sections (Import<Type, Code<DataCount, Element>DataCount, Global<Tag, Data<Code, Start<Export) */
    {
        buf_header(&m); buf_init(&s); buf_uleb32(&s, 0);
        buf_section(&m, WSEC_IMPORT, &s); buf_section(&m, WSEC_TYPE, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_SECTION_ORDER); cve++;

        /* DataCount (12) AFTER Code (10) -> ERR_SECTION_ORDER! */
        buf_header(&m); buf_init(&s); buf_uleb32(&s, 0);
        buf_section(&m, WSEC_CODE, &s);
        buf_init(&s); buf_uleb32(&s, 0); buf_section(&m, WSEC_DATACOUNT, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_SECTION_ORDER); cve++;

        /* Element (9) AFTER DataCount (12) -> ERR_SECTION_ORDER! */
        buf_header(&m); buf_init(&s); buf_uleb32(&s, 0);
        buf_section(&m, WSEC_DATACOUNT, &s); buf_section(&m, WSEC_ELEMENT, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_SECTION_ORDER); cve++;

        /* Tag (13) AFTER Global (6) -> ERR_SECTION_ORDER! */
        buf_header(&m); buf_init(&s); buf_uleb32(&s, 0);
        buf_section(&m, WSEC_GLOBAL, &s); buf_section(&m, WSEC_TAG, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_SECTION_ORDER); cve++;

        /* Data (11) BEFORE Code (10) -> ERR_SECTION_ORDER! */
        buf_header(&m); buf_init(&s); buf_uleb32(&s, 0);
        buf_section(&m, WSEC_DATA, &s); buf_section(&m, WSEC_CODE, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_SECTION_ORDER); cve++;

        /* Export (7) AFTER Start (8) -> ERR_SECTION_ORDER! */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x60); buf_uleb32(&s, 0); buf_uleb32(&s, 0); buf_section(&m, WSEC_TYPE, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 0); buf_section(&m, WSEC_FUNCTION, &s);
        buf_init(&s); buf_uleb32(&s, 0); buf_section(&m, WSEC_START, &s);
        buf_init(&s); buf_uleb32(&s, 0); buf_section(&m, WSEC_EXPORT, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_SECTION_ORDER); cve++;
    }

    /* [25-28] Duplicate known sections (Type, Function, DataCount, Tag) */
    {
        const uint8_t dup_ids[4] = { WSEC_TYPE, WSEC_FUNCTION, WSEC_DATACOUNT, WSEC_TAG };
        for (int i = 0; i < 4; i++) {
            buf_header(&m); buf_init(&s); buf_uleb32(&s, 0);
            buf_section(&m, dup_ids[i], &s); buf_section(&m, dup_ids[i], &s);
            CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_DUPLICATE_SECTION);
            cve++;
        }
    }

    /* [29-31] Section length > file, overlong LEB section length, overflow LEB section length */
    {
        buf_header(&m); buf_u8(&m, WSEC_TYPE); buf_uleb32(&m, 500u); buf_u8(&m, 0);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_TRUNCATED); cve++;

        buf_header(&m); buf_u8(&m, WSEC_TYPE);
        const uint8_t over6[] = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x00 };
        buf_bytes(&m, over6, 6);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_LEB_OVERLONG); cve++;

        buf_header(&m); buf_u8(&m, WSEC_TYPE);
        const uint8_t ovf5[] = { 0x80, 0x80, 0x80, 0x80, 0x10 };
        buf_bytes(&m, ovf5, 5);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_LEB_OVERFLOW); cve++;
    }

    /* [32-44] Trailing garbage bytes inside ALL 13 non-custom sections (Type, Import, Function, Table, Memory, Tag, Global, Export, Start, Element, DataCount, Code, Data) */
    {
        const uint8_t sec_ids[12] = {
            WSEC_TYPE, WSEC_IMPORT, WSEC_FUNCTION, WSEC_TABLE, WSEC_MEMORY,
            WSEC_TAG, WSEC_GLOBAL, WSEC_EXPORT, WSEC_ELEMENT, WSEC_DATACOUNT, WSEC_CODE, WSEC_DATA
        };
        for (int i = 0; i < 12; i++) {
            buf_header(&m);
            buf_init(&s); buf_uleb32(&s, 0); buf_u8(&s, 0xde); /* trailing byte! */
            buf_section(&m, sec_ids[i], &s);
            CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_TRAILING_BYTES);
            cve++;
        }
        /* Trailing byte inside Start section */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x60); buf_uleb32(&s, 0); buf_uleb32(&s, 0); buf_section(&m, WSEC_TYPE, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 0); buf_section(&m, WSEC_FUNCTION, &s);
        buf_init(&s); buf_uleb32(&s, 0); buf_u8(&s, 0xde); buf_section(&m, WSEC_START, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_TRAILING_BYTES); cve++;
    }

    /* Invalid UTF-8 in Custom name, Import module/field names, Export name + direct read_utf8_name */
    {
        const uint8_t bad_utf8[6][4] = {
            { 0xc0, 0xaf, 0, 0 },       /* overlong 2-byte '/' */
            { 0xe0, 0x80, 0xaf, 0 },    /* overlong 3-byte '/' */
            { 0xed, 0xa0, 0x80, 0 },    /* UTF-16 high surrogate U+D800 */
            { 0xf4, 0x90, 0x80, 0x80 }, /* > U+10FFFF */
            { 0x80, 0, 0, 0 },          /* lone continuation byte */
            { 0xe2, 0x82, 0, 0 }        /* truncated 3-byte */
        };
        const size_t bad_lens[6] = { 2, 3, 3, 4, 1, 2 };
        for (int i = 0; i < 6; i++) {
            buf_header(&m);
            buf_init(&s); buf_uleb32(&s, (uint32_t)bad_lens[i]); buf_bytes(&s, bad_utf8[i], bad_lens[i]);
            buf_section(&m, WSEC_CUSTOM, &s);
            CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_UTF8);
            cve++;
        }
        /* Invalid UTF-8 in Import module name */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x60); buf_uleb32(&s, 0); buf_uleb32(&s, 0); buf_section(&m, WSEC_TYPE, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 2); buf_bytes(&s, "\xc0\xaf", 2); buf_name(&s, "f"); buf_u8(&s, WEXT_FUNC); buf_uleb32(&s, 0);
        buf_section(&m, WSEC_IMPORT, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_UTF8); cve++;

        /* Invalid UTF-8 in Import field name */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x60); buf_uleb32(&s, 0); buf_uleb32(&s, 0); buf_section(&m, WSEC_TYPE, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_name(&s, "env"); buf_uleb32(&s, 3); buf_bytes(&s, "\xed\xa0\x80", 3); buf_u8(&s, WEXT_FUNC); buf_uleb32(&s, 0);
        buf_section(&m, WSEC_IMPORT, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_UTF8); cve++;

        /* Invalid UTF-8 in Export name */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x60); buf_uleb32(&s, 0); buf_uleb32(&s, 0); buf_section(&m, WSEC_TYPE, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 0); buf_section(&m, WSEC_FUNCTION, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 3); buf_bytes(&s, "\xed\xbf\xbf", 3); buf_u8(&s, WEXT_FUNC); buf_uleb32(&s, 0);
        buf_section(&m, WSEC_EXPORT, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_UTF8); cve++;

        /* Direct rhn_wasm_read_utf8_name & _checked tests */
        {
            const uint8_t ok_nm[] = { 4, 'w', 'a', 's', 'm' };
            const uint8_t bad_nm[] = { 2, 0xc0, 0x80 };
            WasmSpan sp;
            size_t nxt = 0;
            uint32_t nrc = 99;
            CHECK_EQ_U64(rhn_wasm_read_utf8_name_checked(ok_nm, sizeof(ok_nm), 0, sizeof(ok_nm), &sp, &nxt, &nrc), RHENIUM_CHECKED_OK);
            CHECK_EQ_U64(nrc, WERR_OK);
            CHECK_EQ_U64(sp.offset, 1u); CHECK_EQ_U64(sp.len, 4u); CHECK_EQ_U64(nxt, 5u);
            CHECK_EQ_U64(rhn_wasm_read_utf8_name(bad_nm, sizeof(bad_nm), 0, sizeof(bad_nm), &sp, &nxt), WERR_INVALID_UTF8);
            CHECK_EQ_U64(rhn_wasm_read_utf8_name(ok_nm, sizeof(ok_nm), 0, 3, &sp, &nxt), WERR_TRUNCATED);
            CHECK_EQ_U64(rhn_wasm_read_utf8_name(ok_nm, sizeof(ok_nm), 4, 2, &sp, &nxt), WERR_INVALID_STATE);
        }
    }

    /* [49-53] Invalid types, limits, memory > 65536, min > max, mutability */
    {
        /* functype != 0x60 */
        buf_header(&m); buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x61); buf_uleb32(&s, 0); buf_uleb32(&s, 0);
        buf_section(&m, WSEC_TYPE, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_TYPE); cve++;

        /* invalid valtype 0x7a */
        buf_header(&m); buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x60); buf_uleb32(&s, 1); buf_u8(&s, 0x7a); buf_uleb32(&s, 0);
        buf_section(&m, WSEC_TYPE, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_TYPE); cve++;

        /* memory min > max */
        buf_header(&m); buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x01); buf_uleb32(&s, 10); buf_uleb32(&s, 5);
        buf_section(&m, WSEC_MEMORY, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_LIMITS); cve++;

        /* memory max = 65537 (> Core 2.0 4 GiB limit) */
        buf_header(&m); buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x01); buf_uleb32(&s, 1); buf_uleb32(&s, 65537u);
        buf_section(&m, WSEC_MEMORY, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_LIMITS); cve++;

        /* global mutability = 2 */
        buf_header(&m); buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, WVT_I32); buf_u8(&s, 0x02); buf_u8(&s, 0x41); buf_u8(&s, 0); buf_u8(&s, 0x0b);
        buf_section(&m, WSEC_GLOBAL, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_MUTABILITY); cve++;
    }

    /* [54-57] Invalid const expressions (empty, non-const opcode, extended const in strict mode, OOB global.get) */
    {
        /* Empty const expr `0x0b` */
        buf_header(&m); buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, WVT_I32); buf_u8(&s, 0); buf_u8(&s, 0x0b);
        buf_section(&m, WSEC_GLOBAL, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_EXPR); cve++;

        /* Non-const opcode `call 0` in global init */
        buf_header(&m); buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, WVT_I32); buf_u8(&s, 0); buf_u8(&s, 0x10); buf_u8(&s, 0); buf_u8(&s, 0x0b);
        buf_section(&m, WSEC_GLOBAL, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_EXPR); cve++;

        /* Extended const `i32.add` rejected under WASM_FLAG_STRICT_CORE_2 */
        buf_header(&m); buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, WVT_I32); buf_u8(&s, 0);
        buf_u8(&s, 0x41); buf_u8(&s, 1); buf_u8(&s, 0x41); buf_u8(&s, 2); buf_u8(&s, 0x6a); buf_u8(&s, 0x0b);
        buf_section(&m, WSEC_GLOBAL, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_OK);
        CHECK_EQ_U64(rhn_wasm_validate_module_with_flags(m.data, m.len, WFLAG_STRICT_CORE_2, &sum), WERR_INVALID_EXPR); cve++;

        /* OOB global.get 0 when 0 globals imported */
        buf_header(&m); buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, WVT_I32); buf_u8(&s, 0); buf_u8(&s, 0x23); buf_u8(&s, 0); buf_u8(&s, 0x0b);
        buf_section(&m, WSEC_GLOBAL, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INDEX_OUT_OF_BOUNDS); cve++;
    }

    /* [58-61] CRITICAL CVE: Code locals u32 sum overflow, missing 0x0b, empty body, invalid element/data mode */
    {
        /* Locals count 0xffffffff + 1 wraps u32 -> ERR_LOCALS_OVERFLOW! */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x60); buf_uleb32(&s, 0); buf_uleb32(&s, 0); buf_section(&m, WSEC_TYPE, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 0); buf_section(&m, WSEC_FUNCTION, &s);
        {
            Buf body;
            buf_init(&body);
            buf_uleb32(&body, 2u);
            buf_uleb32(&body, UINT32_MAX); buf_u8(&body, WVT_I32);
            buf_uleb32(&body, 1u);         buf_u8(&body, WVT_I32);
            buf_u8(&body, 0x0b);
            buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, (uint32_t)body.len); buf_bytes(&s, body.data, body.len);
            buf_section(&m, WSEC_CODE, &s);
        }
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_LOCALS_OVERFLOW); cve++;

        /* Code body missing trailing 0x0b (ends with 0x01 nop) */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x60); buf_uleb32(&s, 0); buf_uleb32(&s, 0); buf_section(&m, WSEC_TYPE, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 0); buf_section(&m, WSEC_FUNCTION, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 2); buf_u8(&s, 0); buf_u8(&s, 0x01); buf_section(&m, WSEC_CODE, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_CODE_BODY); cve++;

        /* Invalid element flags = 8 */
        buf_header(&m); buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 8u); buf_section(&m, WSEC_ELEMENT, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_ELEMENT); cve++;

        /* Invalid data segment mode = 3 */
        buf_header(&m); buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 3u); buf_section(&m, WSEC_DATA, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_DATA_SEG); cve++;
    }

    /* [62-67] Cross-section mismatches: func!=code, missing Code, datacount!=data, OOB export, OOB start, >1 memory in strict Core 2.0 */
    {
        /* Function has 1 entry, NO Code section -> ERR_FUNC_CODE_MISMATCH */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x60); buf_uleb32(&s, 0); buf_uleb32(&s, 0); buf_section(&m, WSEC_TYPE, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 0); buf_section(&m, WSEC_FUNCTION, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_FUNC_CODE_MISMATCH); cve++;

        /* DataCount=2, Data has 1 -> ERR_DATA_COUNT_MISMATCH */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 2u); buf_section(&m, WSEC_DATACOUNT, &s);
        buf_init(&s); buf_uleb32(&s, 1u); buf_uleb32(&s, 1u); buf_uleb32(&s, 1u); buf_u8(&s, 0xaa); buf_section(&m, WSEC_DATA, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_DATA_COUNT_MISMATCH); cve++;

        /* DataCount=1, NO Data section -> ERR_DATA_COUNT_MISMATCH */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1u); buf_section(&m, WSEC_DATACOUNT, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_DATA_COUNT_MISMATCH); cve++;

        /* Export func idx 0 when 0 funcs exist -> ERR_INDEX_OUT_OF_BOUNDS */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_name(&s, "f"); buf_u8(&s, WEXT_FUNC); buf_uleb32(&s, 0); buf_section(&m, WSEC_EXPORT, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INDEX_OUT_OF_BOUNDS); cve++;

        /* Start func idx 0 when 0 funcs exist -> ERR_INDEX_OUT_OF_BOUNDS */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 0); buf_section(&m, WSEC_START, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INDEX_OUT_OF_BOUNDS); cve++;

        /* 2 memories rejected under WASM_FLAG_STRICT_CORE_2, accepted under WASM_FLAG_DEFAULT */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 2); buf_u8(&s, 0); buf_uleb32(&s, 1); buf_u8(&s, 0); buf_uleb32(&s, 1);
        buf_section(&m, WSEC_MEMORY, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_OK);
        CHECK_EQ_U64(rhn_wasm_validate_module_with_flags(m.data, m.len, WFLAG_STRICT_CORE_2, &sum), WERR_TOO_MANY_MEMORIES); cve++;

        /* exnref (0x69) accepted under WASM_FLAG_DEFAULT (Wasm EH), rejected under WASM_FLAG_STRICT_CORE_2 */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x60); buf_uleb32(&s, 1); buf_u8(&s, 0x69); buf_uleb32(&s, 0);
        buf_section(&m, WSEC_TYPE, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x69); buf_u8(&s, 0x00); buf_uleb32(&s, 1);
        buf_section(&m, WSEC_TABLE, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x69); buf_u8(&s, 0x00); buf_u8(&s, 0xd0); buf_u8(&s, 0x69); buf_u8(&s, 0x0b);
        buf_section(&m, WSEC_GLOBAL, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_OK);
        CHECK_EQ_U64(rhn_wasm_validate_module_with_flags(m.data, m.len, WFLAG_STRICT_CORE_2, &sum), WERR_INVALID_TYPE); cve++;

        /* Non-imported global.get in data offset rejected under strict Core 2.0, allowed in default mode */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x00); buf_uleb32(&s, 1);
        buf_section(&m, WSEC_MEMORY, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x7f); buf_u8(&s, 0x00); buf_u8(&s, 0x41); buf_u8(&s, 0x00); buf_u8(&s, 0x0b);
        buf_section(&m, WSEC_GLOBAL, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 0); buf_u8(&s, 0x23); buf_uleb32(&s, 0); buf_u8(&s, 0x0b); buf_uleb32(&s, 1); buf_u8(&s, 0xaa);
        buf_section(&m, WSEC_DATA, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_OK);
        CHECK_EQ_U64(rhn_wasm_validate_module_with_flags(m.data, m.len, WFLAG_STRICT_CORE_2, &sum), WERR_INDEX_OUT_OF_BOUNDS); cve++;
    }

    /* H1/H2: Constant-expression stack discipline & type checking */
    {
        /* H1: `i32.const 1; i32.const 2; end` leaves 2 values -> rejected in BOTH modes */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, WVT_I32); buf_u8(&s, 0);
        buf_u8(&s, 0x41); buf_u8(&s, 1); buf_u8(&s, 0x41); buf_u8(&s, 2); buf_u8(&s, 0x0b);
        buf_section(&m, WSEC_GLOBAL, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_EXPR);
        CHECK_EQ_U64(rhn_wasm_validate_module_with_flags(m.data, m.len, WFLAG_STRICT_CORE_2, &sum), WERR_INVALID_EXPR); cve++;

        /* H1: `i32.add; end` stack underflow (depth 0 < 2) -> rejected */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, WVT_I32); buf_u8(&s, 0);
        buf_u8(&s, 0x6a); buf_u8(&s, 0x0b);
        buf_section(&m, WSEC_GLOBAL, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_EXPR); cve++;

        /* H1: `i32.const 1; i32.add; end` stack underflow (depth 1 < 2) -> rejected */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, WVT_I32); buf_u8(&s, 0);
        buf_u8(&s, 0x41); buf_u8(&s, 1); buf_u8(&s, 0x6a); buf_u8(&s, 0x0b);
        buf_section(&m, WSEC_GLOBAL, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_EXPR); cve++;

        /* H1: `i32.const 1; i32.const 2; i32.const 3; i32.add; end` leaves depth 2 -> rejected */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, WVT_I32); buf_u8(&s, 0);
        buf_u8(&s, 0x41); buf_u8(&s, 1); buf_u8(&s, 0x41); buf_u8(&s, 2);
        buf_u8(&s, 0x41); buf_u8(&s, 3); buf_u8(&s, 0x6a); buf_u8(&s, 0x0b);
        buf_section(&m, WSEC_GLOBAL, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_EXPR); cve++;

        /* H2: i32 global initialized with i64.const 0 -> WERR_INVALID_TYPE */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, WVT_I32); buf_u8(&s, 0);
        buf_u8(&s, 0x42); buf_u8(&s, 0); buf_u8(&s, 0x0b);
        buf_section(&m, WSEC_GLOBAL, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_TYPE); cve++;

        /* H2: funcref elem item holding i32.const 0 -> WERR_INVALID_TYPE */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 5u); buf_u8(&s, WVT_FUNCREF);
        buf_uleb32(&s, 1); buf_u8(&s, 0x41); buf_u8(&s, 0); buf_u8(&s, 0x0b);
        buf_section(&m, WSEC_ELEMENT, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_TYPE); cve++;

        /* H2: active data offset with f64.const -> WERR_INVALID_TYPE */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0); buf_uleb32(&s, 1); buf_section(&m, WSEC_MEMORY, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 0);
        buf_u8(&s, 0x44); buf_bytes(&s, "\0\0\0\0\0\0\0\0", 8); buf_u8(&s, 0x0b);
        buf_uleb32(&s, 1); buf_u8(&s, 0xaa);
        buf_section(&m, WSEC_DATA, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_TYPE); cve++;

        /* H2: i64 global using i32.add -> WERR_INVALID_TYPE */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, WVT_I64); buf_u8(&s, 0);
        buf_u8(&s, 0x42); buf_u8(&s, 1); buf_u8(&s, 0x42); buf_u8(&s, 2); buf_u8(&s, 0x6a); buf_u8(&s, 0x0b);
        buf_section(&m, WSEC_GLOBAL, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_TYPE); cve++;

        /* H2: ref.null externref for funcref global -> WERR_INVALID_TYPE */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, WVT_FUNCREF); buf_u8(&s, 0);
        buf_u8(&s, 0xd0); buf_u8(&s, WVT_EXTERNREF); buf_u8(&s, 0x0b);
        buf_section(&m, WSEC_GLOBAL, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_TYPE); cve++;
    }

    /* M2: Start function signature `[] -> []` validation (defined & imported) */
    {
        /* Defined start func with `(i32) -> ()` -> WERR_INVALID_TYPE */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x60); buf_uleb32(&s, 1); buf_u8(&s, WVT_I32); buf_uleb32(&s, 0); buf_section(&m, WSEC_TYPE, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 0); buf_section(&m, WSEC_FUNCTION, &s);
        buf_init(&s); buf_uleb32(&s, 0); buf_section(&m, WSEC_START, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 2); buf_u8(&s, 0); buf_u8(&s, 0x0b); buf_section(&m, WSEC_CODE, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_TYPE); cve++;

        /* Defined start func with `() -> (i32)` -> WERR_INVALID_TYPE */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x60); buf_uleb32(&s, 0); buf_uleb32(&s, 1); buf_u8(&s, WVT_I32); buf_section(&m, WSEC_TYPE, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 0); buf_section(&m, WSEC_FUNCTION, &s);
        buf_init(&s); buf_uleb32(&s, 0); buf_section(&m, WSEC_START, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 2); buf_u8(&s, 0); buf_u8(&s, 0x0b); buf_section(&m, WSEC_CODE, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_TYPE); cve++;

        /* Imported start func with `(i32) -> ()` -> WERR_INVALID_TYPE; with `() -> ()` -> WERR_OK */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 2);
        buf_u8(&s, 0x60); buf_uleb32(&s, 0); buf_uleb32(&s, 0);
        buf_u8(&s, 0x60); buf_uleb32(&s, 1); buf_u8(&s, WVT_I32); buf_uleb32(&s, 0);
        buf_section(&m, WSEC_TYPE, &s);
        buf_init(&s); buf_uleb32(&s, 2);
        buf_name(&s, "e"); buf_name(&s, "ok"); buf_u8(&s, WEXT_FUNC); buf_uleb32(&s, 0);
        buf_name(&s, "e"); buf_name(&s, "bad"); buf_u8(&s, WEXT_FUNC); buf_uleb32(&s, 1);
        buf_section(&m, WSEC_IMPORT, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_section(&m, WSEC_START, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_TYPE); cve++;

        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x60); buf_uleb32(&s, 0); buf_uleb32(&s, 0); buf_section(&m, WSEC_TYPE, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_name(&s, "e"); buf_name(&s, "ok"); buf_u8(&s, WEXT_FUNC); buf_uleb32(&s, 0); buf_section(&m, WSEC_IMPORT, &s);
        buf_init(&s); buf_uleb32(&s, 0); buf_section(&m, WSEC_START, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_OK);
    }

    /* M4: Unknown/reserved flag bits rejected fail-closed with WERR_INVALID_FLAGS */
    {
        buf_header(&m);
        CHECK_EQ_U64(rhn_wasm_validate_module_with_flags(m.data, m.len, 2u, &sum), WERR_INVALID_FLAGS);
        CHECK_EQ_U64(rhn_wasm_validate_module_with_flags(m.data, m.len, 0x80000000u, &sum), WERR_INVALID_FLAGS);
        WasmSectionIter sit;
        CHECK_EQ_U64(rhn_wasm_section_iter_init_with_flags(m.data, m.len, 3u, &sit), WERR_INVALID_FLAGS);
        WasmSection dummy = { 0 };
        WasmTypeIter tit; WasmImportIter iit; WasmTableIter tbit; WasmGlobalIter git;
        WasmExportIter eit; WasmElemIter elit; WasmCodeIter cit; WasmDataIter dit;
        WasmElemSeg eseg = { 0 }; WasmElemItemIter eiit;
        WasmCodeBody cbody = { 0 }; WasmLocalIter lit;
        CHECK_EQ_U64(rhn_wasm_type_iter_init_with_flags(m.data, m.len, &dummy, 2u, &tit), WERR_INVALID_FLAGS);
        CHECK_EQ_U64(rhn_wasm_import_iter_init_with_flags(m.data, m.len, &dummy, 2u, &iit), WERR_INVALID_FLAGS);
        CHECK_EQ_U64(rhn_wasm_table_iter_init_with_flags(m.data, m.len, &dummy, 2u, &tbit), WERR_INVALID_FLAGS);
        CHECK_EQ_U64(rhn_wasm_global_iter_init_with_flags(m.data, m.len, &dummy, 2u, &git), WERR_INVALID_FLAGS);
        CHECK_EQ_U64(rhn_wasm_export_iter_init_with_flags(m.data, m.len, &dummy, 2u, &eit), WERR_INVALID_FLAGS);
        CHECK_EQ_U64(rhn_wasm_elem_iter_init_with_flags(m.data, m.len, &dummy, 2u, &elit), WERR_INVALID_FLAGS);
        CHECK_EQ_U64(rhn_wasm_elem_item_iter_init_with_flags(m.data, m.len, &eseg, 2u, &eiit), WERR_INVALID_FLAGS);
        CHECK_EQ_U64(rhn_wasm_code_iter_init_with_flags(m.data, m.len, &dummy, 2u, &cit), WERR_INVALID_FLAGS);
        CHECK_EQ_U64(rhn_wasm_local_iter_init_with_flags(m.data, m.len, &cbody, 2u, &lit), WERR_INVALID_FLAGS);
        CHECK_EQ_U64(rhn_wasm_data_iter_init_with_flags(m.data, m.len, &dummy, 2u, &dit), WERR_INVALID_FLAGS);
        cve++;
    }

    /* M9: Additional edge cases (empty code bodies, non-zero func!=code, imported+defined mem in strict, zero-len known sections, DataCount/Data presence combinations) */
    {
        /* Empty code body: body_size = 0 -> WERR_TRUNCATED */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x60); buf_uleb32(&s, 0); buf_uleb32(&s, 0); buf_section(&m, WSEC_TYPE, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 0); buf_section(&m, WSEC_FUNCTION, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 0); buf_section(&m, WSEC_CODE, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_TRUNCATED); cve++;

        /* Empty code body expression: body_size = 1 (0 locals, 0 expr bytes) -> WERR_INVALID_CODE_BODY */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x60); buf_uleb32(&s, 0); buf_uleb32(&s, 0); buf_section(&m, WSEC_TYPE, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 0); buf_section(&m, WSEC_FUNCTION, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 1); buf_u8(&s, 0); buf_section(&m, WSEC_CODE, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_INVALID_CODE_BODY); cve++;

        /* Non-zero Function(2) != Code(1) mismatch -> WERR_FUNC_CODE_MISMATCH */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x60); buf_uleb32(&s, 0); buf_uleb32(&s, 0); buf_section(&m, WSEC_TYPE, &s);
        buf_init(&s); buf_uleb32(&s, 2); buf_uleb32(&s, 0); buf_uleb32(&s, 0); buf_section(&m, WSEC_FUNCTION, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 2); buf_u8(&s, 0); buf_u8(&s, 0x0b); buf_section(&m, WSEC_CODE, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_FUNC_CODE_MISMATCH); cve++;

        /* Non-zero Function(1) != Code(2) mismatch -> WERR_FUNC_CODE_MISMATCH */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0x60); buf_uleb32(&s, 0); buf_uleb32(&s, 0); buf_section(&m, WSEC_TYPE, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_uleb32(&s, 0); buf_section(&m, WSEC_FUNCTION, &s);
        buf_init(&s); buf_uleb32(&s, 2); buf_uleb32(&s, 2); buf_u8(&s, 0); buf_u8(&s, 0x0b); buf_uleb32(&s, 2); buf_u8(&s, 0); buf_u8(&s, 0x0b); buf_section(&m, WSEC_CODE, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_FUNC_CODE_MISMATCH); cve++;

        /* Imported memory + defined memory = 2 memories rejected under strict Core 2.0 */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1); buf_name(&s, "e"); buf_name(&s, "m"); buf_u8(&s, WEXT_MEM); buf_u8(&s, 0); buf_uleb32(&s, 1); buf_section(&m, WSEC_IMPORT, &s);
        buf_init(&s); buf_uleb32(&s, 1); buf_u8(&s, 0); buf_uleb32(&s, 1); buf_section(&m, WSEC_MEMORY, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_OK);
        CHECK_EQ_U64(rhn_wasm_validate_module_with_flags(m.data, m.len, WFLAG_STRICT_CORE_2, &sum), WERR_TOO_MANY_MEMORIES); cve++;

        /* Zero-length known sections rejected with WERR_TRUNCATED */
        const uint8_t zsecs[4] = { WSEC_TYPE, WSEC_IMPORT, WSEC_CODE, WSEC_DATA };
        for (int i = 0; i < 4; i++) {
            buf_header(&m);
            buf_init(&s);
            buf_section(&m, zsecs[i], &s);
            CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_TRUNCATED);
            cve++;
        }

        /* Valid absent combinations: DataCount=0 without Data, and Data without DataCount */
        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 0u); buf_section(&m, WSEC_DATACOUNT, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_OK);
        CHECK_EQ_U64(sum.has_data_count, 1u); CHECK_EQ_U64(sum.data_count_declared, 0u); CHECK_EQ_U64(sum.data_count, 0u);

        buf_header(&m);
        buf_init(&s); buf_uleb32(&s, 1u); buf_uleb32(&s, 1u); buf_uleb32(&s, 2u); buf_u8(&s, 0xaa); buf_u8(&s, 0xbb);
        buf_section(&m, WSEC_DATA, &s);
        CHECK_EQ_U64(rhn_wasm_validate_module(m.data, m.len, &sum), WERR_OK);
        CHECK_EQ_U64(sum.has_data_count, 0u); CHECK_EQ_U64(sum.data_count, 1u);
    }

    CHECK(cve >= 90);
    printf("  PASS %d classic WebAssembly binary CVE & malformed payloads rejected cleanly\n", cve);
}

/* ========================================================================= */
/* 5. Hardware MMU PROT_NONE Guard-Page Truncation & Over-Read Tests         */
/* ========================================================================= */

static void test_guard_page_truncations(void) {
    Buf mod;
    build_complete_module(&mod, true);
    CHECK(mod.len > 64 && mod.len < 4096);

    /* Record exact section end offsets so every mid-section cut is asserted non-OK! */
    size_t sec_ends[32];
    size_t sec_end_count = 0;
    sec_ends[sec_end_count++] = 8u; /* exact 8-byte header boundary */
    {
        WasmSectionIter sit;
        CHECK_EQ_U64(rhn_wasm_section_iter_init(mod.data, mod.len, &sit), WERR_OK);
        for (;;) {
            WasmSection sec;
            uint32_t src = rhn_wasm_section_iter_next(mod.data, mod.len, &sit, &sec);
            if (src == WERR_EOF) break;
            CHECK_EQ_U64(src, WERR_OK);
            CHECK(sec_end_count < 32);
            sec_ends[sec_end_count++] = sec.payload_offset + sec.payload_len;
        }
    }

    long pg_long = sysconf(_SC_PAGESIZE);
    CHECK(pg_long > 0);
    size_t pg = (size_t)pg_long;
    uint8_t *region = (uint8_t *)mmap(NULL, pg * 2u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(region != MAP_FAILED);
    CHECK(mprotect(region + pg, pg, PROT_NONE) == 0);

    /* Test EVERY single prefix truncation 0..mod.len flush against the PROT_NONE guard page! */
    WasmModuleSummary sum;
    size_t mid_section_cuts = 0;
    for (size_t n = 0; n <= mod.len; n++) {
        uint8_t *p = region + pg - n;
        if (n > 0) {
            memcpy(p, mod.data, n);
        }
        uint32_t rc = rhn_wasm_validate_module(p, n, &sum);
        if (n == mod.len) {
            CHECK_EQ_U64(rc, WERR_OK);
        } else if (n < 8) {
            CHECK_EQ_U64(rc, WERR_TRUNCATED);
        } else {
            bool on_boundary = false;
            for (size_t k = 0; k < sec_end_count; k++) {
                if (sec_ends[k] == n) {
                    on_boundary = true;
                    break;
                }
            }
            if (!on_boundary) {
                /* Strict non-vacuous assertion: EVERY cut inside a section MUST fail cleanly! */
                CHECK(rc != WERR_OK);
                CHECK(rc <= WERR_INVALID_FLAGS);
                mid_section_cuts++;
            } else {
                CHECK(rc <= WERR_INVALID_FLAGS);
            }
        }
    }
    CHECK(mid_section_cuts > 300);

    /* Truncated multi-byte LEB128 AND multi-byte UTF-8 flush against PROT_NONE guard page */
    {
        uint8_t *p = region + pg - 3;
        p[0] = 0x80; p[1] = 0x80; p[2] = 0x80;
        uint32_t u32v = 0;
        int32_t i32v = 0;
        int64_t i64v = 0;
        size_t next = 0;
        CHECK_EQ_U64(rhn_wasm_read_uleb_u32(p, 3, 0, 3, &u32v, &next), WERR_TRUNCATED);
        CHECK_EQ_U64(rhn_wasm_read_sleb_i32(p, 3, 0, 3, &i32v, &next), WERR_TRUNCATED);
        CHECK_EQ_U64(rhn_wasm_read_sleb_i33(p, 3, 0, 3, &i64v, &next), WERR_TRUNCATED);
        CHECK_EQ_U64(rhn_wasm_read_sleb_i64(p, 3, 0, 3, &i64v, &next), WERR_TRUNCATED);

        /* 4-byte UTF-8 lead byte truncated at 3 bytes flush against PROT_NONE */
        uint8_t *u = region + pg - 4;
        u[0] = 3; u[1] = 0xf0; u[2] = 0x9f; u[3] = 0x9a; /* length=3, missing 4th byte of U+1F680! */
        WasmSpan sp;
        CHECK_EQ_U64(rhn_wasm_read_utf8_name(u, 4, 0, 4, &sp, &next), WERR_INVALID_UTF8);
        /* Length prefix claims 10 bytes when only 3 remain flush against PROT_NONE */
        u[0] = 10;
        CHECK_EQ_U64(rhn_wasm_read_utf8_name(u, 4, 0, 4, &sp, &next), WERR_TRUNCATED);
    }

    CHECK(munmap(region, pg * 2u) == 0);
    printf("  PASS PROT_NONE guard-page test (all %zu prefix truncations, %zu mid-section rejects + LEB128/UTF-8 boundary)\n",
           mod.len + 1, mid_section_cuts);
}

/* ========================================================================= */
/* 6. Tampered C Iterators & `--checked-exports` Boundary Contract Tests     */
/* ========================================================================= */

static void test_tampered_iterators_and_checked_exports(void) {
    Buf mod;
    build_complete_module(&mod, false);

    /* Zero-filled uninitialized iterators must fail closed with WERR_INVALID_STATE */
    WasmSectionIter z_sit = { 0 };
    WasmTypeIter z_tit = { 0 };
    WasmImportIter z_iit = { 0 };
    WasmFuncIter z_fit = { 0 };
    WasmTableIter z_tbit = { 0 };
    WasmMemIter z_mit = { 0 };
    WasmTagIter z_tgit = { 0 };
    WasmGlobalIter z_git = { 0 };
    WasmExportIter z_eit = { 0 };
    WasmElemIter z_elit = { 0 };
    WasmCodeIter z_cit = { 0 };
    WasmLocalIter z_lit = { 0 };
    WasmDataIter z_dit = { 0 };

    WasmSection sec; WasmFuncType ft; WasmImport imp; uint32_t fidx;
    WasmTable tbl; WasmMemory mem; WasmTag tg; WasmGlobal glb; WasmExport ex;
    WasmElemSeg es; WasmCodeBody cb; WasmLocalDecl ld; WasmDataSeg ds;

    CHECK_EQ_U64(rhn_wasm_section_iter_next(mod.data, mod.len, &z_sit, &sec), WERR_INVALID_STATE);
    CHECK_EQ_U64(rhn_wasm_type_iter_next(mod.data, mod.len, &z_tit, &ft), WERR_INVALID_STATE);
    CHECK_EQ_U64(rhn_wasm_import_iter_next(mod.data, mod.len, &z_iit, &imp), WERR_INVALID_STATE);
    CHECK_EQ_U64(rhn_wasm_func_iter_next(mod.data, mod.len, &z_fit, &fidx), WERR_INVALID_STATE);
    CHECK_EQ_U64(rhn_wasm_table_iter_next(mod.data, mod.len, &z_tbit, &tbl), WERR_INVALID_STATE);
    CHECK_EQ_U64(rhn_wasm_mem_iter_next(mod.data, mod.len, &z_mit, &mem), WERR_INVALID_STATE);
    CHECK_EQ_U64(rhn_wasm_tag_iter_next(mod.data, mod.len, &z_tgit, &tg), WERR_INVALID_STATE);
    CHECK_EQ_U64(rhn_wasm_global_iter_next(mod.data, mod.len, &z_git, &glb), WERR_INVALID_STATE);
    CHECK_EQ_U64(rhn_wasm_export_iter_next(mod.data, mod.len, &z_eit, &ex), WERR_INVALID_STATE);
    CHECK_EQ_U64(rhn_wasm_elem_iter_next(mod.data, mod.len, &z_elit, &es), WERR_INVALID_STATE);
    CHECK_EQ_U64(rhn_wasm_code_iter_next(mod.data, mod.len, &z_cit, &cb), WERR_INVALID_STATE);
    CHECK_EQ_U64(rhn_wasm_local_iter_next(mod.data, mod.len, &z_lit, &ld), WERR_INVALID_STATE);
    CHECK_EQ_U64(rhn_wasm_data_iter_next(mod.data, mod.len, &z_dit, &ds), WERR_INVALID_STATE);

    /* Tampered section iterator with end > wasm.len */
    WasmSectionIter t_sit;
    CHECK_EQ_U64(rhn_wasm_section_iter_init(mod.data, mod.len, &t_sit), WERR_OK);
    t_sit.end = mod.len + 100u;
    CHECK_EQ_U64(rhn_wasm_section_iter_next(mod.data, mod.len, &t_sit, &sec), WERR_INVALID_STATE);
    /* Sticky inactive */
    t_sit.end = mod.len;
    CHECK_EQ_U64(rhn_wasm_section_iter_next(mod.data, mod.len, &t_sit, &sec), WERR_INVALID_STATE);

    /* Tampered WasmSection with wrong id / OOB offset */
    WasmSection bad_sec = { .payload_offset = mod.len + 1u, .payload_len = 1u, .id = WSEC_TYPE };
    CHECK_EQ_U64(rhn_wasm_type_iter_init(mod.data, mod.len, &bad_sec, &z_tit), WERR_INVALID_STATE);
    bad_sec.payload_offset = 8; bad_sec.id = WSEC_CODE;
    CHECK_EQ_U64(rhn_wasm_type_iter_init(mod.data, mod.len, &bad_sec, &z_tit), WERR_INVALID_SECTION_ID);

    /* L2/L3: Zeroed & forged WasmCodeBody rejected by local_iter_init; forged overflow caught by local_iter_next */
    {
        WasmCodeBody zbody = { 0 };
        WasmLocalIter lit;
        CHECK_EQ_U64(rhn_wasm_local_iter_init(mod.data, mod.len, &zbody, &lit), WERR_INVALID_STATE);
        /* Forged body missing trailing 0x0b */
        const uint8_t fake_no_end[4] = { 0, 0, 0, 0x01 };
        WasmCodeBody bad_end = { .body_offset = 0, .body_len = 4, .locals_offset = 1, .expr_offset = 3, .expr_len = 1, .local_decl_count = 0 };
        CHECK_EQ_U64(rhn_wasm_local_iter_init(fake_no_end, sizeof(fake_no_end), &bad_end, &lit), WERR_INVALID_STATE);
        /* Forged body whose local runs overflow u32 */
        const uint8_t fake_ovf[] = { 0xff, 0xff, 0xff, 0xff, 0x0f, WVT_I32, 0x01, WVT_I32, 0x0b };
        WasmCodeBody ovf_body = {
            .body_offset = 0, .body_len = sizeof(fake_ovf),
            .locals_offset = 0, .expr_offset = sizeof(fake_ovf) - 1, .expr_len = 1,
            .local_decl_count = 2
        };
        CHECK_EQ_U64(rhn_wasm_local_iter_init(fake_ovf, sizeof(fake_ovf), &ovf_body, &lit), WERR_OK);
        WasmLocalDecl d;
        CHECK_EQ_U64(rhn_wasm_local_iter_next(fake_ovf, sizeof(fake_ovf), &lit, &d), WERR_OK);
        CHECK_EQ_U64(d.count, UINT32_MAX);
        CHECK_EQ_U64(rhn_wasm_local_iter_next(fake_ovf, sizeof(fake_ovf), &lit, &d), WERR_LOCALS_OVERFLOW);
    }

    /* Invalid pos > end in LEB128 C wrappers */
    uint32_t u32v = 0; size_t next = 0;
    CHECK_EQ_U64(rhn_wasm_read_uleb_u32(mod.data, mod.len, 10, 5, &u32v, &next), WERR_INVALID_STATE);
    CHECK_EQ_U64(rhn_wasm_read_uleb_u32(mod.data, mod.len, 0, mod.len + 1, &u32v, &next), WERR_INVALID_STATE);

    /* `--checked-exports` boundary wrappers: NULL, overlap, misalignment, zeroed output on error */
    WasmModuleSummary sum;
    uint32_t rc = 0;
    CHECK_EQ_U64(rhn_wasm_validate_module_checked(NULL, 16, &sum, &rc), RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK_EQ_U64(rhn_wasm_validate_module_checked(mod.data, mod.len, NULL, &rc), RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK_EQ_U64(rhn_wasm_validate_module_checked(mod.data, mod.len, &sum, NULL), RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK_EQ_U64(rhn_wasm_validate_module_checked(mod.data, mod.len, (WasmModuleSummary *)(void *)mod.data, &rc), RHENIUM_CHECKED_ERR_OVERLAP);
    CHECK_EQ_U64(rhn_wasm_section_iter_init_checked(mod.data, mod.len, NULL, &rc), RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK_EQ_U64(rhn_wasm_section_iter_next_checked(mod.data, mod.len, &z_sit, NULL, &rc), RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK_EQ_U64(rhn_wasm_code_iter_next_checked(mod.data, mod.len, &z_cit, NULL, &rc), RHENIUM_CHECKED_ERR_NULL_POINTER);

    _Alignas(8) uint8_t misalign_buf[sizeof(WasmModuleSummary) + 16];
    memset(misalign_buf, 0, sizeof(misalign_buf));
    WasmModuleSummary *misaligned = (WasmModuleSummary *)(void *)(misalign_buf + 1);
    CHECK_EQ_U64(rhn_wasm_validate_module_checked(mod.data, mod.len, misaligned, &rc), RHENIUM_CHECKED_ERR_MISALIGNED);

    /* Output zeroed on error */
    memset(&sum, 0xaa, sizeof(sum));
    uint8_t bad_magic[8] = { 1, 2, 3, 4, 1, 0, 0, 0 };
    CHECK_EQ_U64(rhn_wasm_validate_module_checked(bad_magic, 8, &sum, &rc), RHENIUM_CHECKED_OK);
    CHECK_EQ_U64(rc, WERR_INVALID_MAGIC);
    CHECK_EQ_U64(sum.type_count, 0u);
    CHECK_EQ_U64(sum.total_locals, 0u);

    printf("  PASS tampered iterators & --checked-exports C-boundary contracts\n");
}

int main(int argc, char **argv) {
    printf("=== Verified wasm_bin.parser Test Suite ===\n");

    test_leb128_strict();
    test_complete_synthetic_modules();
    test_adversarial_cve_payloads();
    test_guard_page_truncations();
    test_tampered_iterators_and_checked_exports();

    for (int i = 1; i < argc; i++) {
        if (argv[i] && argv[i][0] != '\0') {
            verify_real_wasm_binary(argv[i]);
        }
    }

    printf("ALL WASM_BIN TESTS PASSED (%" PRIu64 " assertions verified).\n", g_checks);
    return 0;
}
