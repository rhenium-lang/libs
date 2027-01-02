/* Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Exhaustive C ABI + --checked-exports test suite for verified `msgpack.codec`:
 *   - Every single leading format tag 0x00..0xFF (verified via 256-bit coverage bitmap)
 *   - Minimal-width canonical encode -> decode round-trips across all integer, float,
 *     string, binary, array, map, and ext width boundaries
 *   - Timestamp ext -1 (32/64/96-bit) boundaries, negative epochs, and invalid nsec/lengths
 *   - Strict RFC 3629 UTF-8 mode (short & SIMD >=16B paths, overlongs, surrogates, >U+10FFFF)
 *   - Reserved 0xC1 rejection at root, nested, in skip_value, and in validate
 *   - Truncation at every byte offset across every format family
 *   - Huge array32/map32/str32/bin32/ext32 OOM-trap & cumulative pending-item rejection
 *   - Exact depth 64 acceptance and depth 65 rejection (arrays, maps, mixed, empty)
 *   - Streaming multi-document FLAG_ALLOW_TRAILING + decoder_next_root
 *   - Stateless skip_value, decoder_skip_value, and decoder_skip_container
 *   - Writer atomicity, sticky error state, and buffer-too-small guard at every byte length
 *   - --checked-exports boundary wrappers (null, overlap, uninitialized init, corrupted state)
 */
#include <assert.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "msgpack_codec.h"

/* Public constants mirrored from msgpack.codec */
enum {
    ERR_OK                = 0,
    ERR_EOF               = 1,
    ERR_UNEXPECTED_EOF    = 2,
    ERR_RESERVED_TAG      = 3,
    ERR_DEPTH_LIMIT       = 4,
    ERR_INVALID_UTF8      = 5,
    ERR_NON_CANONICAL     = 6,
    ERR_TRAILING_DATA     = 7,
    ERR_INVALID_TIMESTAMP = 8,
    ERR_BUFFER_TOO_SMALL  = 9,
    ERR_INVALID_ARG       = 10
};

enum {
    EV_EOF         = 0,
    EV_NIL         = 1,
    EV_BOOL        = 2,
    EV_UINT        = 3,
    EV_INT         = 4,
    EV_FLOAT32     = 5,
    EV_FLOAT64     = 6,
    EV_STR         = 7,
    EV_BIN         = 8,
    EV_EXT         = 9,
    EV_ARRAY_BEGIN = 10,
    EV_ARRAY_END   = 11,
    EV_MAP_BEGIN   = 12,
    EV_MAP_END     = 13
};

enum {
    EV_FLAG_BOOL_TRUE = 1,
    EV_FLAG_MAP_KEY   = 2,
    EV_FLAG_MAP_VAL   = 4
};

enum {
    FLAG_NONE             = 0,
    FLAG_STRICT_UTF8      = 1,
    FLAG_CANONICAL        = 2,
    FLAG_ALLOW_TRAILING   = 4,
    FLAG_STRICT_TIMESTAMP = 8
};

static uint64_t g_checks = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        g_checks++;                                                          \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

static uint32_t f32_bits(float v) {
    uint32_t b = 0;
    memcpy(&b, &v, sizeof(b));
    return b;
}

static float bits_f32(uint32_t b) {
    float v = 0.0f;
    memcpy(&v, &b, sizeof(v));
    return v;
}

static uint64_t f64_bits(double v) {
    uint64_t b = 0;
    memcpy(&b, &v, sizeof(b));
    return b;
}

static double bits_f64(uint64_t b) {
    double v = 0.0;
    memcpy(&v, &b, sizeof(v));
    return v;
}

static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static void put_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56);
    p[1] = (uint8_t)((v >> 48) & 0xFFu);
    p[2] = (uint8_t)((v >> 40) & 0xFFu);
    p[3] = (uint8_t)((v >> 32) & 0xFFu);
    p[4] = (uint8_t)((v >> 24) & 0xFFu);
    p[5] = (uint8_t)((v >> 16) & 0xFFu);
    p[6] = (uint8_t)((v >> 8) & 0xFFu);
    p[7] = (uint8_t)(v & 0xFFu);
}

static void test_all_256_tags(void) {
    bool seen[256];
    memset(seen, 0, sizeof(seen));

    MsgPackDecoder dec;
    MsgPackEvent ev;
    MsgPackStats st;

    /* 0x00..0x7F: positive fixint */
    for (unsigned t = 0x00u; t <= 0x7Fu; t++) {
        uint8_t buf[1] = { (uint8_t)t };
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL | FLAG_STRICT_UTF8) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(buf, 1, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_UINT);
        CHECK(ev.tag == (uint8_t)t);
        CHECK(ev.u64_val == (uint64_t)t);
        CHECK(ev.i64_val == (int64_t)t);
        CHECK(rhn_msgpack_pull_next(buf, 1, &dec, &ev) == ERR_EOF);
        CHECK(ev.kind == EV_EOF);
        seen[t] = true;
    }

    /* 0x80..0x8F: fixmap (0..15 pairs) */
    for (unsigned t = 0x80u; t <= 0x8Fu; t++) {
        unsigned n = t & 0x0Fu;
        uint8_t buf[1 + 30];
        buf[0] = (uint8_t)t;
        for (unsigned i = 0; i < n; i++) {
            buf[1 + 2 * i] = (uint8_t)i;          /* key: pos fixint i */
            buf[1 + 2 * i + 1] = (uint8_t)(i + 1); /* val: pos fixint i+1 */
        }
        size_t len = 1 + 2 * n;
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(buf, len, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_MAP_BEGIN && ev.tag == (uint8_t)t && ev.count == n);
        for (unsigned i = 0; i < n; i++) {
            CHECK(rhn_msgpack_pull_next(buf, len, &dec, &ev) == ERR_OK);
            CHECK(ev.kind == EV_UINT && ev.u64_val == i && (ev.event_flags & EV_FLAG_MAP_KEY) != 0);
            CHECK(rhn_msgpack_pull_next(buf, len, &dec, &ev) == ERR_OK);
            CHECK(ev.kind == EV_UINT && ev.u64_val == i + 1 && (ev.event_flags & EV_FLAG_MAP_VAL) != 0);
        }
        CHECK(rhn_msgpack_pull_next(buf, len, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_MAP_END);
        CHECK(rhn_msgpack_pull_next(buf, len, &dec, &ev) == ERR_EOF);
        seen[t] = true;
    }

    /* 0x90..0x9F: fixarray (0..15 elements) */
    for (unsigned t = 0x90u; t <= 0x9Fu; t++) {
        unsigned n = t & 0x0Fu;
        uint8_t buf[1 + 15];
        buf[0] = (uint8_t)t;
        for (unsigned i = 0; i < n; i++) {
            buf[1 + i] = (uint8_t)(0x20u + i);
        }
        size_t len = 1 + n;
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(buf, len, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_ARRAY_BEGIN && ev.tag == (uint8_t)t && ev.count == n);
        for (unsigned i = 0; i < n; i++) {
            CHECK(rhn_msgpack_pull_next(buf, len, &dec, &ev) == ERR_OK);
            CHECK(ev.kind == EV_UINT && ev.u64_val == 0x20u + i && ev.event_flags == 0);
        }
        CHECK(rhn_msgpack_pull_next(buf, len, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_ARRAY_END);
        CHECK(rhn_msgpack_pull_next(buf, len, &dec, &ev) == ERR_EOF);
        seen[t] = true;
    }

    /* 0xA0..0xBF: fixstr (0..31 bytes) */
    for (unsigned t = 0xA0u; t <= 0xBFu; t++) {
        unsigned n = t & 0x1Fu;
        uint8_t buf[1 + 31];
        buf[0] = (uint8_t)t;
        for (unsigned i = 0; i < n; i++) {
            buf[1 + i] = (uint8_t)('a' + (i % 26));
        }
        size_t len = 1 + n;
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL | FLAG_STRICT_UTF8) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(buf, len, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_STR && ev.tag == (uint8_t)t && ev.span_start == 1 && ev.span_len == n);
        CHECK(rhn_msgpack_pull_next(buf, len, &dec, &ev) == ERR_EOF);
        seen[t] = true;
    }

    /* 0xC0: nil */
    {
        uint8_t buf[1] = { 0xC0u };
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(buf, 1, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_NIL && ev.tag == 0xC0u);
        CHECK(rhn_msgpack_pull_next(buf, 1, &dec, &ev) == ERR_EOF);
        seen[0xC0] = true;
    }

    /* 0xC1: reserved / never used (MUST reject everywhere!) */
    {
        uint8_t buf[1] = { 0xC1u };
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_NONE) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(buf, 1, &dec, &ev) == ERR_RESERVED_TAG);
        CHECK(dec.pos == 0 && dec.err == ERR_RESERVED_TAG);
        /* Sticky error check */
        CHECK(rhn_msgpack_pull_next(buf, 1, &dec, &ev) == ERR_RESERVED_TAG);
        CHECK(rhn_msgpack_validate(buf, 1, FLAG_NONE, &st) == ERR_RESERVED_TAG);
        CHECK(st.error_offset == 0);
        size_t next_pos = 99;
        CHECK(rhn_msgpack_skip_value(buf, 1, 0, FLAG_NONE, &next_pos) == ERR_RESERVED_TAG);
        CHECK(next_pos == 0);
        /* Nested 0xC1 inside array */
        uint8_t nested[3] = { 0x92u, 0x01u, 0xC1u };
        CHECK(rhn_msgpack_validate(nested, 3, FLAG_NONE, &st) == ERR_RESERVED_TAG);
        CHECK(st.error_offset == 2);
        CHECK(rhn_msgpack_skip_value(nested, 3, 0, FLAG_NONE, &next_pos) == ERR_RESERVED_TAG);
        CHECK(next_pos == 2);
        seen[0xC1] = true;
    }

    /* 0xC2: false, 0xC3: true */
    {
        uint8_t bf[1] = { 0xC2u };
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(bf, 1, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_BOOL && ev.tag == 0xC2u && (ev.event_flags & EV_FLAG_BOOL_TRUE) == 0);
        CHECK(rhn_msgpack_pull_next(bf, 1, &dec, &ev) == ERR_EOF);
        seen[0xC2] = true;

        uint8_t bt[1] = { 0xC3u };
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(bt, 1, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_BOOL && ev.tag == 0xC3u && (ev.event_flags & EV_FLAG_BOOL_TRUE) != 0);
        CHECK(rhn_msgpack_pull_next(bt, 1, &dec, &ev) == ERR_EOF);
        seen[0xC3] = true;
    }

    /* 0xC4 bin8, 0xC5 bin16, 0xC6 bin32 */
    {
        uint8_t b8[5] = { 0xC4u, 3u, 0xDEu, 0xADu, 0xBEu };
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(b8, 5, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_BIN && ev.tag == 0xC4u && ev.span_start == 2 && ev.span_len == 3);
        CHECK(rhn_msgpack_pull_next(b8, 5, &dec, &ev) == ERR_EOF);
        seen[0xC4] = true;

        uint8_t *b16 = (uint8_t *)malloc(3 + 256);
        CHECK(b16 != NULL);
        b16[0] = 0xC5u;
        put_be16(b16 + 1, 256u);
        memset(b16 + 3, 0xAB, 256);
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(b16, 3 + 256, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_BIN && ev.tag == 0xC5u && ev.span_start == 3 && ev.span_len == 256);
        CHECK(rhn_msgpack_pull_next(b16, 3 + 256, &dec, &ev) == ERR_EOF);
        /* Non-canonical bin16 with len 10 */
        b16[0] = 0xC5u;
        put_be16(b16 + 1, 10u);
        CHECK(rhn_msgpack_validate(b16, 13, FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(b16, 13, FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        free(b16);
        seen[0xC5] = true;

        uint8_t *b32 = (uint8_t *)malloc(5 + 65536);
        CHECK(b32 != NULL);
        b32[0] = 0xC6u;
        put_be32(b32 + 1, 65536u);
        memset(b32 + 5, 0xCD, 65536);
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(b32, 5 + 65536, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_BIN && ev.tag == 0xC6u && ev.span_start == 5 && ev.span_len == 65536);
        CHECK(rhn_msgpack_pull_next(b32, 5 + 65536, &dec, &ev) == ERR_EOF);
        /* Non-canonical bin32 with len 65535 */
        put_be32(b32 + 1, 65535u);
        CHECK(rhn_msgpack_validate(b32, 5 + 65535, FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(b32, 5 + 65535, FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        free(b32);
        seen[0xC6] = true;
    }

    /* 0xC7 ext8, 0xC8 ext16, 0xC9 ext32 */
    {
        uint8_t e8[6] = { 0xC7u, 3u, 0x80u /* -128 */, 1u, 2u, 3u };
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(e8, 6, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_EXT && ev.tag == 0xC7u && ev.ext_type == -128 && ev.span_start == 3 && ev.span_len == 3);
        CHECK(rhn_msgpack_pull_next(e8, 6, &dec, &ev) == ERR_EOF);
        /* Non-canonical ext8 of len 1, 2, 4, 8, 16 */
        const uint8_t fixlens[5] = { 1, 2, 4, 8, 16 };
        for (size_t i = 0; i < 5; i++) {
            uint8_t nc[3 + 16];
            memset(nc, 0x55, sizeof(nc));
            nc[0] = 0xC7u;
            nc[1] = fixlens[i];
            nc[2] = 7u;
            CHECK(rhn_msgpack_validate(nc, (size_t)(3 + fixlens[i]), FLAG_NONE, &st) == ERR_OK);
            CHECK(rhn_msgpack_validate(nc, (size_t)(3 + fixlens[i]), FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        }
        seen[0xC7] = true;

        uint8_t *e16 = (uint8_t *)malloc(4 + 256);
        CHECK(e16 != NULL);
        e16[0] = 0xC8u;
        put_be16(e16 + 1, 256u);
        e16[3] = 0x7Fu; /* +127 */
        memset(e16 + 4, 0x11, 256);
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(e16, 4 + 256, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_EXT && ev.tag == 0xC8u && ev.ext_type == 127 && ev.span_start == 4 && ev.span_len == 256);
        put_be16(e16 + 1, 255u);
        CHECK(rhn_msgpack_validate(e16, 4 + 255, FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(e16, 4 + 255, FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        free(e16);
        seen[0xC8] = true;

        uint8_t *e32 = (uint8_t *)malloc(6 + 65536);
        CHECK(e32 != NULL);
        e32[0] = 0xC9u;
        put_be32(e32 + 1, 65536u);
        e32[5] = 0xFEu; /* -2 */
        memset(e32 + 6, 0x22, 65536);
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(e32, 6 + 65536, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_EXT && ev.tag == 0xC9u && ev.ext_type == -2 && ev.span_start == 6 && ev.span_len == 65536);
        put_be32(e32 + 1, 65535u);
        CHECK(rhn_msgpack_validate(e32, 6 + 65535, FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(e32, 6 + 65535, FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        free(e32);
        seen[0xC9] = true;
    }

    /* 0xCA float32, 0xCB float64 */
    {
        const uint32_t f32_cases[] = {
            0x00000000u, /* +0.0 */
            0x80000000u, /* -0.0 */
            0x3F800000u, /* 1.0 */
            0xBF800000u, /* -1.0 */
            0x00000001u, /* min subnormal */
            0x7F7FFFFFu, /* FLT_MAX */
            0x7F800000u, /* +inf */
            0xFF800000u, /* -inf */
            0x7FC00001u, /* qNaN */
            0x7F800001u  /* sNaN */
        };
        for (size_t i = 0; i < sizeof(f32_cases) / sizeof(f32_cases[0]); i++) {
            uint8_t b[5];
            b[0] = 0xCAu;
            put_be32(b + 1, f32_cases[i]);
            CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
            CHECK(rhn_msgpack_pull_next(b, 5, &dec, &ev) == ERR_OK);
            CHECK(ev.kind == EV_FLOAT32 && ev.tag == 0xCAu);
            CHECK(ev.u64_val == (uint64_t)f32_cases[i]);
            CHECK(f32_bits(ev.f32_val) == f32_cases[i]);
            CHECK(rhn_msgpack_pull_next(b, 5, &dec, &ev) == ERR_EOF);
        }
        seen[0xCA] = true;

        const uint64_t f64_cases[] = {
            0x0000000000000000ULL, /* +0.0 */
            0x8000000000000000ULL, /* -0.0 */
            0x3FF0000000000000ULL, /* 1.0 */
            0xBFF0000000000000ULL, /* -1.0 */
            0x0000000000000001ULL, /* min subnormal */
            0x7FEFFFFFFFFFFFFFULL, /* DBL_MAX */
            0x7FF0000000000000ULL, /* +inf */
            0xFFF0000000000000ULL, /* -inf */
            0x7FF8000000000001ULL, /* qNaN */
            0x7FF0000000000001ULL  /* sNaN */
        };
        for (size_t i = 0; i < sizeof(f64_cases) / sizeof(f64_cases[0]); i++) {
            uint8_t b[9];
            b[0] = 0xCBu;
            put_be64(b + 1, f64_cases[i]);
            CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
            CHECK(rhn_msgpack_pull_next(b, 9, &dec, &ev) == ERR_OK);
            CHECK(ev.kind == EV_FLOAT64 && ev.tag == 0xCBu);
            CHECK(ev.u64_val == f64_cases[i]);
            CHECK(f64_bits(ev.f64_val) == f64_cases[i]);
            CHECK(rhn_msgpack_pull_next(b, 9, &dec, &ev) == ERR_EOF);
        }
        seen[0xCB] = true;
    }

    /* 0xCC uint8, 0xCD uint16, 0xCE uint32, 0xCF uint64 */
    {
        uint8_t u8c[2] = { 0xCCu, 0x80u };
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(u8c, 2, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_UINT && ev.tag == 0xCCu && ev.u64_val == 128u && ev.i64_val == 128);
        u8c[1] = 0x7Fu;
        CHECK(rhn_msgpack_validate(u8c, 2, FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(u8c, 2, FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        seen[0xCC] = true;

        uint8_t u16c[3] = { 0xCDu, 0x01u, 0x00u };
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(u16c, 3, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_UINT && ev.tag == 0xCDu && ev.u64_val == 256u);
        put_be16(u16c + 1, 255u);
        CHECK(rhn_msgpack_validate(u16c, 3, FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(u16c, 3, FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        seen[0xCD] = true;

        uint8_t u32c[5] = { 0xCEu, 0x00u, 0x01u, 0x00u, 0x00u };
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(u32c, 5, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_UINT && ev.tag == 0xCEu && ev.u64_val == 65536u);
        put_be32(u32c + 1, 65535u);
        CHECK(rhn_msgpack_validate(u32c, 5, FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(u32c, 5, FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        seen[0xCE] = true;

        uint8_t u64c[9];
        u64c[0] = 0xCFu;
        put_be64(u64c + 1, UINT64_MAX);
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(u64c, 9, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_UINT && ev.tag == 0xCFu && ev.u64_val == UINT64_MAX && ev.i64_val == 0);
        put_be64(u64c + 1, (uint64_t)INT64_MAX);
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(u64c, 9, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_UINT && ev.u64_val == (uint64_t)INT64_MAX && ev.i64_val == INT64_MAX);
        put_be64(u64c + 1, 0xFFFFFFFFULL);
        CHECK(rhn_msgpack_validate(u64c, 9, FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(u64c, 9, FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        seen[0xCF] = true;
    }

    /* 0xD0 int8, 0xD1 int16, 0xD2 int32, 0xD3 int64 */
    {
        uint8_t i8c[2] = { 0xD0u, 0xDFu }; /* -33 */
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(i8c, 2, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_INT && ev.tag == 0xD0u && ev.i64_val == -33);
        /* Non-canonical positive int8 (+42) -> EV_UINT(42) with tag 0xD0 in non-canonical mode */
        i8c[1] = 42u;
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_NONE) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(i8c, 2, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_UINT && ev.tag == 0xD0u && ev.u64_val == 42u && ev.i64_val == 42);
        CHECK(rhn_msgpack_validate(i8c, 2, FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        i8c[1] = 0xE0u; /* -32 -> non-canonical as int8 */
        CHECK(rhn_msgpack_validate(i8c, 2, FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        seen[0xD0] = true;

        uint8_t i16c[3] = { 0xD1u, 0xFFu, 0x7Fu }; /* -129 */
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(i16c, 3, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_INT && ev.tag == 0xD1u && ev.i64_val == -129);
        put_be16(i16c + 1, (uint16_t)(int16_t)-128);
        CHECK(rhn_msgpack_validate(i16c, 3, FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(i16c, 3, FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        /* Positive int16 (+1000), int32 (+100000), int64 (+5000000000) -> EV_UINT in non-canonical mode */
        put_be16(i16c + 1, 1000u);
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_NONE) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(i16c, 3, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_UINT && ev.tag == 0xD1u && ev.u64_val == 1000u && ev.i64_val == 1000);
        CHECK(rhn_msgpack_validate(i16c, 3, FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        seen[0xD1] = true;

        uint8_t i32c[5];
        i32c[0] = 0xD2u;
        put_be32(i32c + 1, (uint32_t)(int32_t)-32769);
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(i32c, 5, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_INT && ev.tag == 0xD2u && ev.i64_val == -32769);
        put_be32(i32c + 1, (uint32_t)(int32_t)-32768);
        CHECK(rhn_msgpack_validate(i32c, 5, FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(i32c, 5, FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        put_be32(i32c + 1, 100000u);
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_NONE) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(i32c, 5, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_UINT && ev.tag == 0xD2u && ev.u64_val == 100000u && ev.i64_val == 100000);
        CHECK(rhn_msgpack_validate(i32c, 5, FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        seen[0xD2] = true;

        uint8_t i64c[9];
        i64c[0] = 0xD3u;
        put_be64(i64c + 1, (uint64_t)INT64_MIN);
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(i64c, 9, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_INT && ev.tag == 0xD3u && ev.i64_val == INT64_MIN);
        put_be64(i64c + 1, (uint64_t)(int64_t)INT32_MIN);
        CHECK(rhn_msgpack_validate(i64c, 9, FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(i64c, 9, FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        put_be64(i64c + 1, 5000000000ULL);
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_NONE) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(i64c, 9, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_UINT && ev.tag == 0xD3u && ev.u64_val == 5000000000ULL && ev.i64_val == 5000000000LL);
        CHECK(rhn_msgpack_validate(i64c, 9, FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        seen[0xD3] = true;
    }

    /* 0xD4..0xD8: fixext1, 2, 4, 8, 16 */
    {
        const uint8_t tags[5] = { 0xD4u, 0xD5u, 0xD6u, 0xD7u, 0xD8u };
        const size_t lens[5]  = { 1, 2, 4, 8, 16 };
        for (size_t i = 0; i < 5; i++) {
            uint8_t b[2 + 16];
            b[0] = tags[i];
            b[1] = (uint8_t)(int8_t)(-(int)(i + 2));
            for (size_t k = 0; k < lens[i]; k++) {
                b[2 + k] = (uint8_t)(0xA0u + k);
            }
            CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
            CHECK(rhn_msgpack_pull_next(b, 2 + lens[i], &dec, &ev) == ERR_OK);
            CHECK(ev.kind == EV_EXT && ev.tag == tags[i] && ev.ext_type == (int8_t)(-(int)(i + 2)));
            CHECK(ev.span_start == 2 && ev.span_len == lens[i]);
            CHECK(rhn_msgpack_pull_next(b, 2 + lens[i], &dec, &ev) == ERR_EOF);
            seen[tags[i]] = true;
        }
    }

    /* 0xD9 str8, 0xDA str16, 0xDB str32 */
    {
        uint8_t s8[2 + 32];
        s8[0] = 0xD9u;
        s8[1] = 32u;
        memset(s8 + 2, 'A', 32);
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL | FLAG_STRICT_UTF8) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(s8, 34, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_STR && ev.tag == 0xD9u && ev.span_start == 2 && ev.span_len == 32);
        s8[1] = 31u;
        CHECK(rhn_msgpack_validate(s8, 33, FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(s8, 33, FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        seen[0xD9] = true;

        uint8_t *s16 = (uint8_t *)malloc(3 + 256);
        CHECK(s16 != NULL);
        s16[0] = 0xDAu;
        put_be16(s16 + 1, 256u);
        memset(s16 + 3, 'B', 256);
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL | FLAG_STRICT_UTF8) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(s16, 3 + 256, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_STR && ev.tag == 0xDAu && ev.span_start == 3 && ev.span_len == 256);
        put_be16(s16 + 1, 255u);
        CHECK(rhn_msgpack_validate(s16, 3 + 255, FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(s16, 3 + 255, FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        free(s16);
        seen[0xDA] = true;

        uint8_t *s32 = (uint8_t *)malloc(5 + 65536);
        CHECK(s32 != NULL);
        s32[0] = 0xDBu;
        put_be32(s32 + 1, 65536u);
        memset(s32 + 5, 'C', 65536);
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL | FLAG_STRICT_UTF8) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(s32, 5 + 65536, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_STR && ev.tag == 0xDBu && ev.span_start == 5 && ev.span_len == 65536);
        put_be32(s32 + 1, 65535u);
        CHECK(rhn_msgpack_validate(s32, 5 + 65535, FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(s32, 5 + 65535, FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        free(s32);
        seen[0xDB] = true;
    }

    /* 0xDC array16, 0xDD array32, 0xDE map16, 0xDF map32 */
    {
        uint8_t a16[3 + 16];
        a16[0] = 0xDCu;
        put_be16(a16 + 1, 16u);
        memset(a16 + 3, 0xC0, 16);
        CHECK(rhn_msgpack_validate(a16, sizeof(a16), FLAG_CANONICAL, &st) == ERR_OK);
        CHECK(st.arrays == 1 && st.nils == 16);
        put_be16(a16 + 1, 15u);
        CHECK(rhn_msgpack_validate(a16, 3 + 15, FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(a16, 3 + 15, FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        seen[0xDC] = true;

        uint8_t *a32 = (uint8_t *)malloc(5 + 65536);
        CHECK(a32 != NULL);
        a32[0] = 0xDDu;
        put_be32(a32 + 1, 65536u);
        memset(a32 + 5, 0x01, 65536);
        CHECK(rhn_msgpack_validate(a32, 5 + 65536, FLAG_CANONICAL, &st) == ERR_OK);
        CHECK(st.arrays == 1 && st.uints == 65536);
        put_be32(a32 + 1, 65535u);
        CHECK(rhn_msgpack_validate(a32, 5 + 65535, FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(a32, 5 + 65535, FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        free(a32);
        seen[0xDD] = true;

        uint8_t m16[3 + 32];
        m16[0] = 0xDEu;
        put_be16(m16 + 1, 16u);
        memset(m16 + 3, 0x00, 32);
        CHECK(rhn_msgpack_validate(m16, sizeof(m16), FLAG_CANONICAL, &st) == ERR_OK);
        CHECK(st.maps == 1 && st.uints == 32);
        put_be16(m16 + 1, 15u);
        CHECK(rhn_msgpack_validate(m16, 3 + 30, FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(m16, 3 + 30, FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        seen[0xDE] = true;

        uint8_t *m32 = (uint8_t *)malloc(5 + 131072);
        CHECK(m32 != NULL);
        m32[0] = 0xDFu;
        put_be32(m32 + 1, 65536u);
        memset(m32 + 5, 0x02, 131072);
        CHECK(rhn_msgpack_validate(m32, 5 + 131072, FLAG_CANONICAL, &st) == ERR_OK);
        CHECK(st.maps == 1 && st.uints == 131072);
        put_be32(m32 + 1, 65535u);
        CHECK(rhn_msgpack_validate(m32, 5 + 131070, FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(m32, 5 + 131070, FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);
        free(m32);
        seen[0xDF] = true;
    }

    /* 0xE0..0xFF: negative fixint (-32..-1) */
    for (unsigned t = 0xE0u; t <= 0xFFu; t++) {
        uint8_t buf[1] = { (uint8_t)t };
        int64_t expected = (int64_t)t - 256;
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(buf, 1, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_INT && ev.tag == (uint8_t)t && ev.i64_val == expected);
        CHECK(rhn_msgpack_pull_next(buf, 1, &dec, &ev) == ERR_EOF);
        seen[t] = true;
    }

    /* Verify ALL 256 leading bytes were exercised! */
    for (unsigned t = 0; t < 256; t++) {
        CHECK(seen[t]);
    }
}

static void test_roundtrip_and_canonical_writer(void) {
    uint8_t buf[1024];
    MsgPackWriter w;
    MsgPackDecoder dec;
    MsgPackEvent ev;
    MsgPackStats st;

    /* Unsigned integer width boundaries */
    const struct {
        uint64_t val;
        size_t expected_len;
        uint8_t expected_tag;
    } u_cases[] = {
        { 0ULL,                   1, 0x00u },
        { 127ULL,                 1, 0x7Fu },
        { 128ULL,                 2, 0xCCu },
        { 255ULL,                 2, 0xCCu },
        { 256ULL,                 3, 0xCDu },
        { 65535ULL,               3, 0xCDu },
        { 65536ULL,               5, 0xCEu },
        { 0xFFFFFFFFULL,          5, 0xCEu },
        { 0x100000000ULL,         9, 0xCFu },
        { (uint64_t)INT64_MAX,    9, 0xCFu },
        { (uint64_t)INT64_MAX+1U, 9, 0xCFu },
        { UINT64_MAX,             9, 0xCFu }
    };
    for (size_t i = 0; i < sizeof(u_cases) / sizeof(u_cases[0]); i++) {
        rhn_msgpack_writer_init(&w, sizeof(buf));
        CHECK(rhn_msgpack_write_u64(buf, sizeof(buf), &w, u_cases[i].val) == ERR_OK);
        CHECK(w.pos == u_cases[i].expected_len);
        CHECK(buf[0] == u_cases[i].expected_tag);
        CHECK(rhn_msgpack_validate(buf, w.pos, FLAG_CANONICAL, &st) == ERR_OK);
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(buf, w.pos, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_UINT && ev.u64_val == u_cases[i].val);
        CHECK(rhn_msgpack_pull_next(buf, w.pos, &dec, &ev) == ERR_EOF);
    }

    /* Signed integer width boundaries */
    const struct {
        int64_t val;
        size_t expected_len;
        uint8_t expected_tag;
    } i_cases[] = {
        { INT64_MIN,              9, 0xD3u },
        { -2147483649LL,          9, 0xD3u },
        { -2147483648LL,          5, 0xD2u },
        { -32769LL,               5, 0xD2u },
        { -32768LL,               3, 0xD1u },
        { -129LL,                 3, 0xD1u },
        { -128LL,                 2, 0xD0u },
        { -33LL,                  2, 0xD0u },
        { -32LL,                  1, 0xE0u },
        { -1LL,                   1, 0xFFu },
        { 0LL,                    1, 0x00u },
        { 127LL,                  1, 0x7Fu },
        { 128LL,                  2, 0xCCu },
        { 256LL,                  3, 0xCDu },
        { 65536LL,                5, 0xCEu },
        { INT64_MAX,              9, 0xCFu }
    };
    for (size_t i = 0; i < sizeof(i_cases) / sizeof(i_cases[0]); i++) {
        rhn_msgpack_writer_init(&w, sizeof(buf));
        CHECK(rhn_msgpack_write_i64(buf, sizeof(buf), &w, i_cases[i].val) == ERR_OK);
        CHECK(w.pos == i_cases[i].expected_len);
        CHECK(buf[0] == i_cases[i].expected_tag);
        CHECK(rhn_msgpack_validate(buf, w.pos, FLAG_CANONICAL, &st) == ERR_OK);
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(buf, w.pos, &dec, &ev) == ERR_OK);
        if (i_cases[i].val < 0) {
            CHECK(ev.kind == EV_INT && ev.i64_val == i_cases[i].val);
        } else {
            CHECK(ev.kind == EV_UINT && ev.u64_val == (uint64_t)i_cases[i].val && ev.i64_val == i_cases[i].val);
        }
        CHECK(rhn_msgpack_pull_next(buf, w.pos, &dec, &ev) == ERR_EOF);
    }

    /* Complex nested heterogeneous document round-trip */
    const uint8_t bin_payload[5] = { 0x00u, 0xFFu, 0x10u, 0x20u, 0x30u };
    const uint8_t ext_payload[4] = { 0xCAu, 0xFEu, 0xBAu, 0xBEu };
    const uint8_t utf8_str[] = "hello \xC3\xA9 \xE2\x82\xAC \xF0\x9F\x9A\x80"; /* ASCII + 2B + 3B + 4B */
    rhn_msgpack_writer_init(&w, sizeof(buf));
    CHECK(rhn_msgpack_write_map_header(buf, sizeof(buf), &w, 6u) == ERR_OK);
    CHECK(rhn_msgpack_write_str_utf8(buf, sizeof(buf), &w, (const uint8_t *)"nil", 3) == ERR_OK);
    CHECK(rhn_msgpack_write_nil(buf, sizeof(buf), &w) == ERR_OK);
    CHECK(rhn_msgpack_write_str_utf8(buf, sizeof(buf), &w, (const uint8_t *)"bools", 5) == ERR_OK);
    CHECK(rhn_msgpack_write_array_header(buf, sizeof(buf), &w, 2u) == ERR_OK);
    CHECK(rhn_msgpack_write_bool(buf, sizeof(buf), &w, false) == ERR_OK);
    CHECK(rhn_msgpack_write_bool(buf, sizeof(buf), &w, true) == ERR_OK);
    CHECK(rhn_msgpack_write_str_utf8(buf, sizeof(buf), &w, (const uint8_t *)"floats", 6) == ERR_OK);
    CHECK(rhn_msgpack_write_array_header(buf, sizeof(buf), &w, 2u) == ERR_OK);
    CHECK(rhn_msgpack_write_f32(buf, sizeof(buf), &w, bits_f32(0x80000000u)) == ERR_OK);
    CHECK(rhn_msgpack_write_f64(buf, sizeof(buf), &w, bits_f64(0x400921FB54442D18ULL)) == ERR_OK);
    CHECK(rhn_msgpack_write_str_utf8(buf, sizeof(buf), &w, (const uint8_t *)"bin", 3) == ERR_OK);
    CHECK(rhn_msgpack_write_bin(buf, sizeof(buf), &w, bin_payload, sizeof(bin_payload)) == ERR_OK);
    CHECK(rhn_msgpack_write_str_utf8(buf, sizeof(buf), &w, (const uint8_t *)"ext", 3) == ERR_OK);
    CHECK(rhn_msgpack_write_ext(buf, sizeof(buf), &w, 42, ext_payload, sizeof(ext_payload)) == ERR_OK);
    /* Non-string integer map key mapping to UTF-8 string */
    CHECK(rhn_msgpack_write_i64(buf, sizeof(buf), &w, -1000) == ERR_OK);
    CHECK(rhn_msgpack_write_str_utf8(buf, sizeof(buf), &w, utf8_str, sizeof(utf8_str) - 1) == ERR_OK);

    const uint32_t strict = FLAG_STRICT_UTF8 | FLAG_CANONICAL | FLAG_STRICT_TIMESTAMP;
    CHECK(rhn_msgpack_validate(buf, w.pos, strict, &st) == ERR_OK);
    CHECK(st.bytes_consumed == w.pos);
    CHECK(st.maps == 1 && st.arrays == 2 && st.nils == 1 && st.bools == 2);
    CHECK(st.float32s == 1 && st.float64s == 1 && st.binaries == 1 && st.exts == 1);
    CHECK(st.ints == 1 && st.strings == 6 && st.max_depth_seen == 2);

    /* Pull-verify key fields */
    CHECK(rhn_msgpack_decoder_init(&dec, strict) == ERR_OK);
    CHECK(rhn_msgpack_pull_next(buf, w.pos, &dec, &ev) == ERR_OK && ev.kind == EV_MAP_BEGIN && ev.count == 6);
    CHECK(rhn_msgpack_pull_next(buf, w.pos, &dec, &ev) == ERR_OK && ev.kind == EV_STR && (ev.event_flags & EV_FLAG_MAP_KEY));
    CHECK(rhn_msgpack_pull_next(buf, w.pos, &dec, &ev) == ERR_OK && ev.kind == EV_NIL && (ev.event_flags & EV_FLAG_MAP_VAL));
    /* Skip "bools" -> [false, true] using decoder_skip_value */
    CHECK(rhn_msgpack_pull_next(buf, w.pos, &dec, &ev) == ERR_OK && ev.kind == EV_STR);
    CHECK(rhn_msgpack_decoder_skip_value(buf, w.pos, &dec) == ERR_OK);
    /* Pull "floats" -> [ -0.0f, pi ] */
    CHECK(rhn_msgpack_pull_next(buf, w.pos, &dec, &ev) == ERR_OK && ev.kind == EV_STR);
    CHECK(rhn_msgpack_pull_next(buf, w.pos, &dec, &ev) == ERR_OK && ev.kind == EV_ARRAY_BEGIN && ev.count == 2);
    CHECK(rhn_msgpack_pull_next(buf, w.pos, &dec, &ev) == ERR_OK && ev.kind == EV_FLOAT32 && ev.u64_val == 0x80000000ULL);
    CHECK(rhn_msgpack_pull_next(buf, w.pos, &dec, &ev) == ERR_OK && ev.kind == EV_FLOAT64 && ev.u64_val == 0x400921FB54442D18ULL);
    CHECK(rhn_msgpack_pull_next(buf, w.pos, &dec, &ev) == ERR_OK && ev.kind == EV_ARRAY_END);
    /* Pull "bin" */
    CHECK(rhn_msgpack_pull_next(buf, w.pos, &dec, &ev) == ERR_OK && ev.kind == EV_STR);
    CHECK(rhn_msgpack_pull_next(buf, w.pos, &dec, &ev) == ERR_OK && ev.kind == EV_BIN && ev.span_len == 5);
    CHECK(memcmp(buf + ev.span_start, bin_payload, 5) == 0);
    /* Pull "ext" */
    CHECK(rhn_msgpack_pull_next(buf, w.pos, &dec, &ev) == ERR_OK && ev.kind == EV_STR);
    CHECK(rhn_msgpack_pull_next(buf, w.pos, &dec, &ev) == ERR_OK && ev.kind == EV_EXT && ev.ext_type == 42 && ev.span_len == 4);
    CHECK(memcmp(buf + ev.span_start, ext_payload, 4) == 0);
    /* Pull -1000 -> utf8_str */
    CHECK(rhn_msgpack_pull_next(buf, w.pos, &dec, &ev) == ERR_OK && ev.kind == EV_INT && ev.i64_val == -1000 && (ev.event_flags & EV_FLAG_MAP_KEY));
    CHECK(rhn_msgpack_pull_next(buf, w.pos, &dec, &ev) == ERR_OK && ev.kind == EV_STR && ev.span_len == sizeof(utf8_str) - 1);
    CHECK(memcmp(buf + ev.span_start, utf8_str, sizeof(utf8_str) - 1) == 0);
    CHECK(rhn_msgpack_pull_next(buf, w.pos, &dec, &ev) == ERR_OK && ev.kind == EV_MAP_END);
    CHECK(rhn_msgpack_pull_next(buf, w.pos, &dec, &ev) == ERR_EOF);

    /* Writer atomicity & sticky ERR_BUFFER_TOO_SMALL across every short length */
    for (size_t cap = 0; cap < 9; cap++) {
        uint8_t small[16];
        memset(small, 0x5A, sizeof(small));
        rhn_msgpack_writer_init(&w, cap);
        CHECK(rhn_msgpack_write_u64(small, cap, &w, UINT64_MAX) == ERR_BUFFER_TOO_SMALL);
        CHECK(w.pos == 0 && w.err == ERR_BUFFER_TOO_SMALL);
        for (size_t k = 0; k < sizeof(small); k++) {
            CHECK(small[k] == 0x5Au);
        }
        /* Sticky error: even 1-byte nil must fail while error is sticky */
        CHECK(rhn_msgpack_write_nil(small, cap, &w) == ERR_BUFFER_TOO_SMALL);
    }

    /* Streamed ext_header + write_raw_bytes round-trip */
    {
        uint8_t raw_ext[32];
        const uint8_t body[7] = { 1, 2, 3, 4, 5, 6, 7 };
        rhn_msgpack_writer_init(&w, sizeof(raw_ext));
        CHECK(rhn_msgpack_write_ext_header(raw_ext, sizeof(raw_ext), &w, -10, 7u) == ERR_OK);
        CHECK(rhn_msgpack_write_raw_bytes(raw_ext, sizeof(raw_ext), &w, body, 7) == ERR_OK);
        CHECK(w.pos == 10);
        CHECK(rhn_msgpack_validate(raw_ext, w.pos, FLAG_CANONICAL, &st) == ERR_OK);
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_CANONICAL) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(raw_ext, w.pos, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_EXT && ev.ext_type == -10 && ev.span_len == 7);
        CHECK(memcmp(raw_ext + ev.span_start, body, 7) == 0);
    }

    /* Wide writer encodings: str8/16/32, bin8/16/32, array16/32, map16/32, fixext1/2/4/8/16 & ext8/16/32 */
    {
        size_t big_cap = 140000;
        uint8_t *big = (uint8_t *)malloc(big_cap);
        uint8_t *payload = (uint8_t *)malloc(70000);
        CHECK(big != NULL && payload != NULL);
        for (size_t i = 0; i < 70000; i++) {
            payload[i] = (uint8_t)('a' + (i % 26));
        }

        /* Strings across all width boundaries */
        const struct { size_t len; uint8_t tag; size_t hdr; } str_cases[] = {
            { 0,     0xA0u, 1 },
            { 31,    0xBFu, 1 },
            { 32,    0xD9u, 2 },
            { 255,   0xD9u, 2 },
            { 256,   0xDAu, 3 },
            { 65535, 0xDAu, 3 },
            { 65536, 0xDBu, 5 }
        };
        for (size_t i = 0; i < sizeof(str_cases) / sizeof(str_cases[0]); i++) {
            rhn_msgpack_writer_init(&w, big_cap);
            CHECK(rhn_msgpack_write_str_utf8(big, big_cap, &w, payload, str_cases[i].len) == ERR_OK);
            CHECK(w.pos == str_cases[i].hdr + str_cases[i].len);
            CHECK(big[0] == str_cases[i].tag);
            CHECK(rhn_msgpack_validate(big, w.pos, strict, &st) == ERR_OK);
            CHECK(rhn_msgpack_decoder_init(&dec, strict) == ERR_OK);
            CHECK(rhn_msgpack_pull_next(big, w.pos, &dec, &ev) == ERR_OK);
            CHECK(ev.kind == EV_STR && ev.tag == str_cases[i].tag && ev.span_len == str_cases[i].len);
            if (str_cases[i].len > 0) {
                CHECK(memcmp(big + ev.span_start, payload, str_cases[i].len) == 0);
            }
            CHECK(rhn_msgpack_pull_next(big, w.pos, &dec, &ev) == ERR_EOF);
            /* Buffer-too-small atomicity at exact_len - 1 */
            size_t short_cap = w.pos - 1;
            memset(big, 0x77, short_cap + 1);
            rhn_msgpack_writer_init(&w, short_cap);
            CHECK(rhn_msgpack_write_str(big, short_cap, &w, payload, str_cases[i].len) == ERR_BUFFER_TOO_SMALL);
            CHECK(w.pos == 0 && w.err == ERR_BUFFER_TOO_SMALL && big[0] == 0x77u);
        }

        /* Binaries across all width boundaries */
        const struct { size_t len; uint8_t tag; size_t hdr; } bin_cases[] = {
            { 0,     0xC4u, 2 },
            { 255,   0xC4u, 2 },
            { 256,   0xC5u, 3 },
            { 65535, 0xC5u, 3 },
            { 65536, 0xC6u, 5 }
        };
        for (size_t i = 0; i < sizeof(bin_cases) / sizeof(bin_cases[0]); i++) {
            rhn_msgpack_writer_init(&w, big_cap);
            CHECK(rhn_msgpack_write_bin(big, big_cap, &w, payload, bin_cases[i].len) == ERR_OK);
            CHECK(w.pos == bin_cases[i].hdr + bin_cases[i].len);
            CHECK(big[0] == bin_cases[i].tag);
            CHECK(rhn_msgpack_validate(big, w.pos, strict, &st) == ERR_OK);
            CHECK(rhn_msgpack_decoder_init(&dec, strict) == ERR_OK);
            CHECK(rhn_msgpack_pull_next(big, w.pos, &dec, &ev) == ERR_OK);
            CHECK(ev.kind == EV_BIN && ev.tag == bin_cases[i].tag && ev.span_len == bin_cases[i].len);
            /* Buffer-too-small atomicity at exact_len - 1 */
            size_t short_cap = w.pos - 1;
            memset(big, 0x66, short_cap + 1);
            rhn_msgpack_writer_init(&w, short_cap);
            CHECK(rhn_msgpack_write_bin(big, short_cap, &w, payload, bin_cases[i].len) == ERR_BUFFER_TOO_SMALL);
            CHECK(w.pos == 0 && w.err == ERR_BUFFER_TOO_SMALL && big[0] == 0x66u);
        }

        /* Extensions across EVERY fixext and ext8/16/32 boundary (both write_ext & write_ext_header) */
        const struct { size_t len; uint8_t tag; size_t hdr; } ext_cases[] = {
            { 0,     0xC7u, 3 },
            { 1,     0xD4u, 2 },
            { 2,     0xD5u, 2 },
            { 3,     0xC7u, 3 },
            { 4,     0xD6u, 2 },
            { 8,     0xD7u, 2 },
            { 16,    0xD8u, 2 },
            { 255,   0xC7u, 3 },
            { 256,   0xC8u, 4 },
            { 65535, 0xC8u, 4 },
            { 65536, 0xC9u, 6 }
        };
        for (size_t i = 0; i < sizeof(ext_cases) / sizeof(ext_cases[0]); i++) {
            int8_t et = (int8_t)(i - 5);
            if (et == -1) et = 11;
            rhn_msgpack_writer_init(&w, big_cap);
            CHECK(rhn_msgpack_write_ext(big, big_cap, &w, et, payload, ext_cases[i].len) == ERR_OK);
            CHECK(w.pos == ext_cases[i].hdr + ext_cases[i].len);
            CHECK(big[0] == ext_cases[i].tag);
            CHECK(rhn_msgpack_validate(big, w.pos, strict, &st) == ERR_OK);
            CHECK(rhn_msgpack_decoder_init(&dec, strict) == ERR_OK);
            CHECK(rhn_msgpack_pull_next(big, w.pos, &dec, &ev) == ERR_OK);
            CHECK(ev.kind == EV_EXT && ev.tag == ext_cases[i].tag && ev.ext_type == et && ev.span_len == ext_cases[i].len);
            /* Also test write_ext_header + write_raw_bytes */
            rhn_msgpack_writer_init(&w, big_cap);
            CHECK(rhn_msgpack_write_ext_header(big, big_cap, &w, et, (uint32_t)ext_cases[i].len) == ERR_OK);
            CHECK(w.pos == ext_cases[i].hdr && big[0] == ext_cases[i].tag);
            CHECK(rhn_msgpack_write_raw_bytes(big, big_cap, &w, payload, ext_cases[i].len) == ERR_OK);
            CHECK(rhn_msgpack_validate(big, w.pos, strict, &st) == ERR_OK);
            /* Buffer-too-small on write_ext_header & write_ext */
            rhn_msgpack_writer_init(&w, ext_cases[i].hdr - 1);
            CHECK(rhn_msgpack_write_ext_header(big, ext_cases[i].hdr - 1, &w, et, (uint32_t)ext_cases[i].len) == ERR_BUFFER_TOO_SMALL);
            CHECK(w.pos == 0 && w.err == ERR_BUFFER_TOO_SMALL);
            rhn_msgpack_writer_init(&w, ext_cases[i].hdr + ext_cases[i].len - 1);
            CHECK(rhn_msgpack_write_ext(big, ext_cases[i].hdr + ext_cases[i].len - 1, &w, et, payload, ext_cases[i].len) == ERR_BUFFER_TOO_SMALL);
            CHECK(w.pos == 0 && w.err == ERR_BUFFER_TOO_SMALL);
        }

        /* Array headers: fixarray(0/15), array16(16/65535), array32(65536) */
        const struct { uint32_t cnt; uint8_t tag; size_t hdr; } arr_cases[] = {
            { 0u,     0x90u, 1 },
            { 15u,    0x9Fu, 1 },
            { 16u,    0xDCu, 3 },
            { 65535u, 0xDCu, 3 },
            { 65536u, 0xDDu, 5 }
        };
        for (size_t i = 0; i < sizeof(arr_cases) / sizeof(arr_cases[0]); i++) {
            rhn_msgpack_writer_init(&w, big_cap);
            CHECK(rhn_msgpack_write_array_header(big, big_cap, &w, arr_cases[i].cnt) == ERR_OK);
            CHECK(w.pos == arr_cases[i].hdr && big[0] == arr_cases[i].tag);
            memset(big + w.pos, 0xC0, arr_cases[i].cnt); /* nil elements */
            size_t total_len = w.pos + arr_cases[i].cnt;
            CHECK(rhn_msgpack_validate(big, total_len, strict, &st) == ERR_OK);
            CHECK(st.arrays == 1 && st.nils == arr_cases[i].cnt);
            rhn_msgpack_writer_init(&w, arr_cases[i].hdr - 1);
            CHECK(rhn_msgpack_write_array_header(big, arr_cases[i].hdr - 1, &w, arr_cases[i].cnt) == ERR_BUFFER_TOO_SMALL);
            CHECK(w.pos == 0 && w.err == ERR_BUFFER_TOO_SMALL);
        }

        /* Map headers: fixmap(0/15), map16(16/65535), map32(65536) */
        const struct { uint32_t cnt; uint8_t tag; size_t hdr; } map_cases[] = {
            { 0u,     0x80u, 1 },
            { 15u,    0x8Fu, 1 },
            { 16u,    0xDEu, 3 },
            { 65535u, 0xDEu, 3 },
            { 65536u, 0xDFu, 5 }
        };
        for (size_t i = 0; i < sizeof(map_cases) / sizeof(map_cases[0]); i++) {
            rhn_msgpack_writer_init(&w, big_cap);
            CHECK(rhn_msgpack_write_map_header(big, big_cap, &w, map_cases[i].cnt) == ERR_OK);
            CHECK(w.pos == map_cases[i].hdr && big[0] == map_cases[i].tag);
            memset(big + w.pos, 0x01, (size_t)map_cases[i].cnt * 2);
            size_t total_len = w.pos + (size_t)map_cases[i].cnt * 2;
            CHECK(rhn_msgpack_validate(big, total_len, strict, &st) == ERR_OK);
            CHECK(st.maps == 1 && st.uints == (uint64_t)map_cases[i].cnt * 2);
            rhn_msgpack_writer_init(&w, map_cases[i].hdr - 1);
            CHECK(rhn_msgpack_write_map_header(big, map_cases[i].hdr - 1, &w, map_cases[i].cnt) == ERR_BUFFER_TOO_SMALL);
            CHECK(w.pos == 0 && w.err == ERR_BUFFER_TOO_SMALL);
        }

        /* Remaining scalar writer buffer-too-small atomicity checks */
        uint8_t tiny[16];
        rhn_msgpack_writer_init(&w, 0);
        CHECK(rhn_msgpack_write_nil(tiny, 0, &w) == ERR_BUFFER_TOO_SMALL);
        rhn_msgpack_writer_init(&w, 0);
        CHECK(rhn_msgpack_write_bool(tiny, 0, &w, true) == ERR_BUFFER_TOO_SMALL);
        rhn_msgpack_writer_init(&w, 8);
        CHECK(rhn_msgpack_write_i64(tiny, 8, &w, INT64_MIN) == ERR_BUFFER_TOO_SMALL);
        rhn_msgpack_writer_init(&w, 4);
        CHECK(rhn_msgpack_write_f32(tiny, 4, &w, 1.0f) == ERR_BUFFER_TOO_SMALL);
        rhn_msgpack_writer_init(&w, 8);
        CHECK(rhn_msgpack_write_f64(tiny, 8, &w, 1.0) == ERR_BUFFER_TOO_SMALL);
        rhn_msgpack_writer_init(&w, 5);
        CHECK(rhn_msgpack_write_timestamp(tiny, 5, &w, 100, 0) == ERR_BUFFER_TOO_SMALL);
        rhn_msgpack_writer_init(&w, 9);
        CHECK(rhn_msgpack_write_timestamp(tiny, 9, &w, 100, 1) == ERR_BUFFER_TOO_SMALL);
        rhn_msgpack_writer_init(&w, 14);
        CHECK(rhn_msgpack_write_timestamp(tiny, 14, &w, -1, 0) == ERR_BUFFER_TOO_SMALL);
        rhn_msgpack_writer_init(&w, 3);
        CHECK(rhn_msgpack_write_raw_bytes(tiny, 3, &w, payload, 4) == ERR_BUFFER_TOO_SMALL);

        free(payload);
        free(big);
    }
}

static void test_timestamps(void) {
    uint8_t buf[32];
    MsgPackWriter w;
    MsgPackDecoder dec;
    MsgPackEvent ev;
    MsgPackTimestamp ts;
    MsgPackStats st;

    const struct {
        int64_t sec;
        uint32_t nsec;
        size_t expected_wire_len;
        uint8_t expected_tag;
    } cases[] = {
        /* Timestamp 32 (fixext4, 6B) */
        { 0LL,                 0u,          6,  0xD6u },
        { 1LL,                 0u,          6,  0xD6u },
        { 1700000000LL,        0u,          6,  0xD6u },
        { 4294967295LL,        0u,          6,  0xD6u },
        /* Timestamp 64 (fixext8, 10B) */
        { 0LL,                 1u,          10, 0xD7u },
        { 0LL,                 999999999u,  10, 0xD7u },
        { 4294967295LL,        1u,          10, 0xD7u },
        { 4294967296LL,        0u,          10, 0xD7u },
        { 17179869183LL,       0u,          10, 0xD7u },
        { 17179869183LL,       999999999u,  10, 0xD7u },
        /* Timestamp 96 (ext8(12), 15B) */
        { -1LL,                0u,          15, 0xC7u },
        { -1LL,                999999999u,  15, 0xC7u },
        { -2208988800LL,       500000000u,  15, 0xC7u },
        { INT64_MIN,           0u,          15, 0xC7u },
        { INT64_MIN,           999999999u,  15, 0xC7u },
        { 17179869184LL,       0u,          15, 0xC7u },
        { INT64_MAX,           999999999u,  15, 0xC7u }
    };

    const uint32_t strict = FLAG_CANONICAL | FLAG_STRICT_TIMESTAMP;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        rhn_msgpack_writer_init(&w, sizeof(buf));
        CHECK(rhn_msgpack_write_timestamp(buf, sizeof(buf), &w, cases[i].sec, cases[i].nsec) == ERR_OK);
        CHECK(w.pos == cases[i].expected_wire_len);
        CHECK(buf[0] == cases[i].expected_tag);
        CHECK(rhn_msgpack_validate(buf, w.pos, strict, &st) == ERR_OK);
        CHECK(rhn_msgpack_decoder_init(&dec, strict) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(buf, w.pos, &dec, &ev) == ERR_OK);
        CHECK(ev.kind == EV_EXT && ev.ext_type == -1);
        CHECK(rhn_msgpack_decode_timestamp(buf + ev.span_start, ev.span_len, &ts) == ERR_OK);
        CHECK(ts.sec == cases[i].sec && ts.nsec == cases[i].nsec);
        CHECK(rhn_msgpack_pull_next(buf, w.pos, &dec, &ev) == ERR_EOF);
    }

    /* Invalid nsec in writer */
    rhn_msgpack_writer_init(&w, sizeof(buf));
    CHECK(rhn_msgpack_write_timestamp(buf, sizeof(buf), &w, 0, 1000000000u) == ERR_INVALID_TIMESTAMP);
    CHECK(w.pos == 0 && w.err == ERR_INVALID_TIMESTAMP);

    /* Invalid nsec in Timestamp 64 (nsec = 1_000_000_000 in upper 30 bits) */
    {
        uint8_t bad64[10];
        bad64[0] = 0xD7u;
        bad64[1] = 0xFFu;
        put_be64(bad64 + 2, (1000000000ULL << 34) | 42ULL);
        CHECK(rhn_msgpack_decode_timestamp(bad64 + 2, 8, &ts) == ERR_INVALID_TIMESTAMP);
        CHECK(rhn_msgpack_validate(bad64, 10, FLAG_NONE, &st) == ERR_OK); /* generic ext passes */
        CHECK(rhn_msgpack_validate(bad64, 10, FLAG_STRICT_TIMESTAMP, &st) == ERR_INVALID_TIMESTAMP);
    }

    /* Invalid nsec in Timestamp 96 */
    {
        uint8_t bad96[15];
        bad96[0] = 0xC7u;
        bad96[1] = 12u;
        bad96[2] = 0xFFu;
        put_be32(bad96 + 3, 1000000000u);
        put_be64(bad96 + 7, (uint64_t)(int64_t)-1);
        CHECK(rhn_msgpack_decode_timestamp(bad96 + 3, 12, &ts) == ERR_INVALID_TIMESTAMP);
        CHECK(rhn_msgpack_validate(bad96, 15, FLAG_STRICT_TIMESTAMP, &st) == ERR_INVALID_TIMESTAMP);
    }

    /* Invalid lengths for Timestamp ext -1 */
    {
        uint8_t payload[16];
        memset(payload, 0, sizeof(payload));
        const size_t bad_lens[] = { 0, 1, 2, 3, 5, 6, 7, 9, 10, 11, 13, 16 };
        for (size_t i = 0; i < sizeof(bad_lens) / sizeof(bad_lens[0]); i++) {
            CHECK(rhn_msgpack_decode_timestamp(payload, bad_lens[i], &ts) == ERR_INVALID_TIMESTAMP);
        }
        uint8_t fixext1_ts[3] = { 0xD4u, 0xFFu, 0x00u };
        CHECK(rhn_msgpack_validate(fixext1_ts, 3, FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(fixext1_ts, 3, FLAG_STRICT_TIMESTAMP, &st) == ERR_INVALID_TIMESTAMP);
    }

    /* Non-canonical valid Timestamp 64 & 96 at exact boundaries */
    {
        uint8_t nc64[10];
        nc64[0] = 0xD7u;
        nc64[1] = 0xFFu;
        put_be64(nc64 + 2, 0xFFFFFFFFULL); /* nsec=0, sec=2^32-1 -> fits in Timestamp 32 */
        CHECK(rhn_msgpack_validate(nc64, 10, FLAG_STRICT_TIMESTAMP, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(nc64, 10, FLAG_STRICT_TIMESTAMP | FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);

        uint8_t nc96[15];
        nc96[0] = 0xC7u;
        nc96[1] = 12u;
        nc96[2] = 0xFFu;
        put_be32(nc96 + 3, 5u);
        put_be64(nc96 + 7, 0x3FFFFFFFFULL); /* sec=2^34-1 -> fits in Timestamp 64 */
        CHECK(rhn_msgpack_validate(nc96, 15, FLAG_STRICT_TIMESTAMP, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(nc96, 15, FLAG_STRICT_TIMESTAMP | FLAG_CANONICAL, &st) == ERR_NON_CANONICAL);

        /* Non-spec ext containers for ext_type == -1 rejected by FLAG_STRICT_TIMESTAMP */
        uint8_t bad_ext8_4[7] = { 0xC7u, 4u, 0xFFu, 0, 0, 0, 1 };
        CHECK(rhn_msgpack_validate(bad_ext8_4, sizeof(bad_ext8_4), FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(bad_ext8_4, sizeof(bad_ext8_4), FLAG_STRICT_TIMESTAMP, &st) == ERR_INVALID_TIMESTAMP);

        uint8_t bad_ext16_4[8] = { 0xC8u, 0, 4u, 0xFFu, 0, 0, 0, 1 };
        CHECK(rhn_msgpack_validate(bad_ext16_4, sizeof(bad_ext16_4), FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(bad_ext16_4, sizeof(bad_ext16_4), FLAG_STRICT_TIMESTAMP, &st) == ERR_INVALID_TIMESTAMP);

        uint8_t bad_ext32_12[18];
        memset(bad_ext32_12, 0, sizeof(bad_ext32_12));
        bad_ext32_12[0] = 0xC9u;
        put_be32(bad_ext32_12 + 1, 12u);
        bad_ext32_12[5] = 0xFFu;
        CHECK(rhn_msgpack_validate(bad_ext32_12, sizeof(bad_ext32_12), FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(bad_ext32_12, sizeof(bad_ext32_12), FLAG_STRICT_TIMESTAMP, &st) == ERR_INVALID_TIMESTAMP);
    }
}

static void test_strict_utf8(void) {
    MsgPackStats st;
    MsgPackWriter w;

    /* Valid RFC 3629 UTF-8 including NUL, controls, SIMD >=16B ASCII runs, and boundary code points */
    const uint8_t valid_cases_0[] = { 0x00, 0x1F, 'a', 'z', 0x7F };
    const uint8_t valid_cases_1[] = { 0xC2, 0x80, 0xDF, 0xBF };                         /* U+0080, U+07FF */
    const uint8_t valid_cases_2[] = { 0xE0, 0xA0, 0x80, 0xED, 0x9F, 0xBF, 0xEE, 0x80, 0x80, 0xEF, 0xBF, 0xBF };
    const uint8_t valid_cases_3[] = { 0xF0, 0x90, 0x80, 0x80, 0xF4, 0x8F, 0xBF, 0xBF }; /* U+10000, U+10FFFF */
    CHECK(rhn_msgpack_validate_utf8(valid_cases_0, sizeof(valid_cases_0)));
    CHECK(rhn_msgpack_validate_utf8(valid_cases_1, sizeof(valid_cases_1)));
    CHECK(rhn_msgpack_validate_utf8(valid_cases_2, sizeof(valid_cases_2)));
    CHECK(rhn_msgpack_validate_utf8(valid_cases_3, sizeof(valid_cases_3)));

    /* Long mixed string crossing multiple 16-byte SIMD lanes */
    uint8_t long_utf8[96];
    memset(long_utf8, 'x', sizeof(long_utf8));
    long_utf8[17] = 0xE2u; long_utf8[18] = 0x82u; long_utf8[19] = 0xACu; /* EUR */
    long_utf8[50] = 0xF0u; long_utf8[51] = 0x9Fu; long_utf8[52] = 0x9Au; long_utf8[53] = 0x80u;
    CHECK(rhn_msgpack_validate_utf8(long_utf8, sizeof(long_utf8)));

    /* Invalid RFC 3629 UTF-8 sequences */
    const struct {
        const uint8_t bytes[4];
        size_t len;
    } bad_utf8[] = {
        { { 0x80 }, 1 },                         /* lone continuation */
        { { 0xBF }, 1 },                         /* lone continuation */
        { { 0xC0, 0x80 }, 2 },                   /* overlong NUL */
        { { 0xC1, 0xBF }, 2 },                   /* overlong 2B */
        { { 0xC2 }, 1 },                         /* truncated 2B */
        { { 0xC2, 0x7F }, 2 },                   /* bad continuation */
        { { 0xE0, 0x9F, 0xBF }, 3 },             /* overlong 3B */
        { { 0xE0, 0xA0 }, 2 },                   /* truncated 3B */
        { { 0xE1, 0x80, 0x7F }, 3 },             /* bad 3rd byte (< 0x80) */
        { { 0xE1, 0x80, 0xC0 }, 3 },             /* bad 3rd byte (> 0xBF) */
        { { 0xED, 0xA0, 0x80 }, 3 },             /* UTF-16 high surrogate U+D800 */
        { { 0xED, 0xBF, 0xBF }, 3 },             /* UTF-16 low surrogate U+DFFF */
        { { 0xF0, 0x8F, 0xBF, 0xBF }, 4 },       /* overlong 4B */
        { { 0xF0, 0x90, 0x80 }, 3 },             /* truncated 4B */
        { { 0xF1, 0x80, 0x7F, 0x80 }, 4 },       /* bad 3rd byte in 4B */
        { { 0xF1, 0x80, 0x80, 0x7F }, 4 },       /* bad 4th byte (< 0x80) */
        { { 0xF1, 0x80, 0x80, 0xC0 }, 4 },       /* bad 4th byte (> 0xBF) */
        { { 0xF4, 0x90, 0x80, 0x80 }, 4 },       /* U+110000 > U+10FFFF */
        { { 0xF5, 0x80, 0x80, 0x80 }, 4 },       /* invalid 4B lead */
        { { 0xFE }, 1 },                         /* invalid byte */
        { { 0xFF }, 1 }                          /* invalid byte */
    };

    for (size_t i = 0; i < sizeof(bad_utf8) / sizeof(bad_utf8[0]); i++) {
        CHECK(!rhn_msgpack_validate_utf8(bad_utf8[i].bytes, bad_utf8[i].len));

        /* Wrap as fixstr: accepted without FLAG_STRICT_UTF8, rejected with FLAG_STRICT_UTF8 */
        uint8_t fix[8];
        fix[0] = (uint8_t)(0xA0u | bad_utf8[i].len);
        memcpy(fix + 1, bad_utf8[i].bytes, bad_utf8[i].len);
        CHECK(rhn_msgpack_validate(fix, 1 + bad_utf8[i].len, FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(fix, 1 + bad_utf8[i].len, FLAG_STRICT_UTF8, &st) == ERR_INVALID_UTF8);

        /* Also test after 32 ASCII bytes (str8, testing SIMD-to-multibyte transition) */
        uint8_t s8[2 + 32 + 4];
        s8[0] = 0xD9u;
        s8[1] = (uint8_t)(32 + bad_utf8[i].len);
        memset(s8 + 2, 'z', 32);
        memcpy(s8 + 34, bad_utf8[i].bytes, bad_utf8[i].len);
        CHECK(rhn_msgpack_validate(s8, 34 + bad_utf8[i].len, FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(s8, 34 + bad_utf8[i].len, FLAG_STRICT_UTF8, &st) == ERR_INVALID_UTF8);

        /* Also test inside 32-byte ASCII string at offset 5 (exercises SIMD ctz32 non-zero jump!) */
        uint8_t s8_mid[2 + 32];
        s8_mid[0] = 0xD9u;
        s8_mid[1] = 32u;
        memset(s8_mid + 2, 'q', 32);
        memcpy(s8_mid + 2 + 5, bad_utf8[i].bytes, bad_utf8[i].len);
        CHECK(!rhn_msgpack_validate_utf8(s8_mid + 2, 32));
        CHECK(rhn_msgpack_validate(s8_mid, sizeof(s8_mid), FLAG_NONE, &st) == ERR_OK);
        CHECK(rhn_msgpack_validate(s8_mid, sizeof(s8_mid), FLAG_STRICT_UTF8, &st) == ERR_INVALID_UTF8);

        /* write_str_utf8 must reject atomically */
        uint8_t out[16];
        rhn_msgpack_writer_init(&w, sizeof(out));
        CHECK(rhn_msgpack_write_str_utf8(out, sizeof(out), &w, bad_utf8[i].bytes, bad_utf8[i].len) == ERR_INVALID_UTF8);
        CHECK(w.pos == 0 && w.err == ERR_INVALID_UTF8);
    }
}

static void test_adversarial_truncation_oom_and_depth(void) {
    MsgPackStats st;
    MsgPackDecoder dec;
    MsgPackEvent ev;

    /* Empty input is ERR_UNEXPECTED_EOF even with FLAG_ALLOW_TRAILING */
    {
        uint8_t dummy[1] = { 0 };
        CHECK(rhn_msgpack_validate(dummy, 0, FLAG_NONE, &st) == ERR_UNEXPECTED_EOF);
        CHECK(rhn_msgpack_validate(dummy, 0, FLAG_ALLOW_TRAILING, &st) == ERR_UNEXPECTED_EOF);
    }

    /* Systematic truncation at every prefix length 0..len-1 across every multi-byte format */
    {
        const uint8_t samples[][18] = {
            { 0xA4, 'a', 'b', 'c', 'd' },                                    /* fixstr(4), len 5 */
            { 0xC4, 0x03, 1, 2, 3 },                                         /* bin8(3), len 5 */
            { 0xC5, 0x00, 0x03, 1, 2, 3 },                                   /* bin16(3), len 6 */
            { 0xC6, 0x00, 0x00, 0x00, 0x03, 1, 2, 3 },                       /* bin32(3), len 8 */
            { 0xC7, 0x03, 0x01, 1, 2, 3 },                                   /* ext8(3), len 6 */
            { 0xC8, 0x00, 0x03, 0x01, 1, 2, 3 },                             /* ext16(3), len 7 */
            { 0xC9, 0x00, 0x00, 0x00, 0x03, 0x01, 1, 2, 3 },                 /* ext32(3), len 9 */
            { 0xCA, 0x3F, 0x80, 0x00, 0x00 },                                /* float32, len 5 */
            { 0xCB, 0x3F, 0xF0, 0, 0, 0, 0, 0, 0 },                          /* float64, len 9 */
            { 0xCC, 0x80 },                                                  /* uint8, len 2 */
            { 0xCD, 0x01, 0x00 },                                            /* uint16, len 3 */
            { 0xCE, 0x00, 0x01, 0x00, 0x00 },                                /* uint32, len 5 */
            { 0xCF, 0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0 },                    /* uint64, len 9 */
            { 0xD0, 0x80 },                                                  /* int8, len 2 */
            { 0xD1, 0x80, 0x00 },                                            /* int16, len 3 */
            { 0xD2, 0x80, 0x00, 0x00, 0x00 },                                /* int32, len 5 */
            { 0xD3, 0x80, 0, 0, 0, 0, 0, 0, 0 },                             /* int64, len 9 */
            { 0xD4, 0x01, 0xAA },                                            /* fixext1, len 3 */
            { 0xD5, 0x01, 0xAA, 0xBB },                                      /* fixext2, len 4 */
            { 0xD6, 0x01, 1, 2, 3, 4 },                                      /* fixext4, len 6 */
            { 0xD7, 0x01, 1, 2, 3, 4, 5, 6, 7, 8 },                          /* fixext8, len 10 */
            { 0xD8, 0x01, 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 },          /* fixext16, len 18 */
            { 0xD9, 0x03, 'a', 'b', 'c' },                                   /* str8(3), len 5 */
            { 0xDA, 0x00, 0x03, 'a', 'b', 'c' },                             /* str16(3), len 6 */
            { 0xDB, 0x00, 0x00, 0x00, 0x03, 'a', 'b', 'c' },                 /* str32(3), len 8 */
            { 0xDC, 0x00, 0x02, 0x01, 0x02 },                                /* array16(2), len 5 */
            { 0xDD, 0x00, 0x00, 0x00, 0x02, 0x01, 0x02 },                    /* array32(2), len 7 */
            { 0xDE, 0x00, 0x01, 0x01, 0x02 },                                /* map16(1), len 5 */
            { 0xDF, 0x00, 0x00, 0x00, 0x01, 0x01, 0x02 }                     /* map32(1), len 7 */
        };
        const size_t slens[] = {
            5, 5, 6, 8, 6, 7, 9, 5, 9, 2, 3, 5, 9, 2, 3, 5, 9, 3, 4, 6, 10, 18, 5, 6, 8, 5, 7, 5, 7
        };
        for (size_t i = 0; i < sizeof(slens) / sizeof(slens[0]); i++) {
            CHECK(rhn_msgpack_validate(samples[i], slens[i], FLAG_NONE, &st) == ERR_OK);
            for (size_t trunc = 0; trunc < slens[i]; trunc++) {
                CHECK(rhn_msgpack_validate(samples[i], trunc, FLAG_NONE, &st) == ERR_UNEXPECTED_EOF);
            }
        }
    }

    /* Huge OOM-trap headers: must immediately reject on header with ERR_UNEXPECTED_EOF */
    {
        const uint8_t array32_max[5] = { 0xDDu, 0xFFu, 0xFFu, 0xFFu, 0xFFu };
        const uint8_t map32_max[5]   = { 0xDFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu };
        const uint8_t map32_half[5]  = { 0xDFu, 0x80u, 0x00u, 0x00u, 0x00u }; /* 2^31 pairs -> 2^32 items */
        const uint8_t str32_max[5]   = { 0xDBu, 0xFFu, 0xFFu, 0xFFu, 0xFFu };
        const uint8_t bin32_max[5]   = { 0xC6u, 0xFFu, 0xFFu, 0xFFu, 0xFFu };
        const uint8_t ext32_max[6]   = { 0xC9u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x01u };
        const uint8_t nested_amp[32] = {
            0x9Fu, 0x9Fu, 0x9Fu, 0x9Fu, 0x9Fu, 0x9Fu, 0x9Fu, 0x9Fu,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        };

        /* Check direct pull_next fails immediately BEFORE emitting EV_ARRAY_BEGIN/EV_MAP_BEGIN */
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_NONE) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(array32_max, 5, &dec, &ev) == ERR_UNEXPECTED_EOF);
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_NONE) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(map32_max, 5, &dec, &ev) == ERR_UNEXPECTED_EOF);
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_NONE) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(map32_half, 5, &dec, &ev) == ERR_UNEXPECTED_EOF);
        CHECK(rhn_msgpack_validate(str32_max, 5, FLAG_NONE, &st) == ERR_UNEXPECTED_EOF);
        CHECK(rhn_msgpack_validate(bin32_max, 5, FLAG_NONE, &st) == ERR_UNEXPECTED_EOF);
        CHECK(rhn_msgpack_validate(ext32_max, 6, FLAG_NONE, &st) == ERR_UNEXPECTED_EOF);
        CHECK(rhn_msgpack_validate(nested_amp, sizeof(nested_amp), FLAG_NONE, &st) == ERR_UNEXPECTED_EOF);
    }

    /* Exact nesting depth 64 accepted, depth 65 rejected (arrays, maps, empty, mixed) */
    {
        /* 64 nested fixarray(1) + scalar 0 */
        uint8_t arr64[65];
        memset(arr64, 0x91, 64);
        arr64[64] = 0x00u;
        CHECK(rhn_msgpack_validate(arr64, 65, FLAG_CANONICAL, &st) == ERR_OK);
        CHECK(st.arrays == 64 && st.uints == 1 && st.max_depth_seen == 64);

        /* 64 nested arrays ending in empty fixarray(0) -> depth 64 */
        uint8_t empty64[64];
        memset(empty64, 0x91, 63);
        empty64[63] = 0x90u;
        CHECK(rhn_msgpack_validate(empty64, 64, FLAG_CANONICAL, &st) == ERR_OK);
        CHECK(st.arrays == 64 && st.max_depth_seen == 64);

        /* 65 nested arrays ending in empty fixarray(0) -> ERR_DEPTH_LIMIT */
        uint8_t empty65[65];
        memset(empty65, 0x91, 64);
        empty65[64] = 0x90u;
        CHECK(rhn_msgpack_validate(empty65, 65, FLAG_CANONICAL, &st) == ERR_DEPTH_LIMIT);
        CHECK(st.error_offset == 64);

        /* 65 nested fixarray(1) + scalar 0 -> ERR_DEPTH_LIMIT */
        uint8_t arr65[66];
        memset(arr65, 0x91, 65);
        arr65[65] = 0x00u;
        CHECK(rhn_msgpack_validate(arr65, 66, FLAG_NONE, &st) == ERR_DEPTH_LIMIT);
        CHECK(st.error_offset == 64);

        /* 64 nested maps -> OK; 65 nested maps -> ERR_DEPTH_LIMIT */
        uint8_t map64[64 * 2 + 1];
        for (int i = 0; i < 64; i++) {
            map64[2 * i]     = 0x81u; /* fixmap(1) */
            map64[2 * i + 1] = 0x01u; /* key 1 */
        }
        map64[128] = 0x02u;
        CHECK(rhn_msgpack_validate(map64, sizeof(map64), FLAG_CANONICAL, &st) == ERR_OK);
        CHECK(st.maps == 64 && st.max_depth_seen == 64);

        uint8_t map65[65 * 2 + 1];
        for (int i = 0; i < 65; i++) {
            map65[2 * i]     = 0x81u;
            map65[2 * i + 1] = 0x01u;
        }
        map65[130] = 0x02u;
        CHECK(rhn_msgpack_validate(map65, sizeof(map65), FLAG_NONE, &st) == ERR_DEPTH_LIMIT);
        CHECK(st.error_offset == 128);

        /* Mixed alternating array/map nesting at depth 64 (OK) and depth 65 (ERR_DEPTH_LIMIT) */
        uint8_t mix64[256];
        size_t ml = 0;
        for (int i = 0; i < 64; i++) {
            if ((i & 1) == 0) {
                mix64[ml++] = 0x91u; /* fixarray(1) */
            } else {
                mix64[ml++] = 0x81u; /* fixmap(1) */
                mix64[ml++] = 0x00u; /* key 0 */
            }
        }
        mix64[ml++] = 0xC3u; /* true */
        CHECK(rhn_msgpack_validate(mix64, ml, FLAG_CANONICAL, &st) == ERR_OK);
        CHECK(st.arrays == 32 && st.maps == 32 && st.max_depth_seen == 64);

        mix64[ml - 1] = 0x90u; /* 65th container (empty fixarray) */
        CHECK(rhn_msgpack_validate(mix64, ml, FLAG_CANONICAL, &st) == ERR_DEPTH_LIMIT);
        CHECK(st.error_offset == ml - 1);
    }
}

static void test_streaming_skip_and_trailing(void) {
    uint8_t stream[128];
    MsgPackWriter w;
    MsgPackDecoder dec;
    MsgPackEvent ev;
    MsgPackStats st;

    /* Concatenate 4 distinct MessagePack documents into one buffer */
    rhn_msgpack_writer_init(&w, sizeof(stream));
    CHECK(rhn_msgpack_write_u64(stream, sizeof(stream), &w, 42) == ERR_OK);
    size_t off1 = w.pos;
    CHECK(rhn_msgpack_write_array_header(stream, sizeof(stream), &w, 2) == ERR_OK);
    CHECK(rhn_msgpack_write_str(stream, sizeof(stream), &w, (const uint8_t *)"hi", 2) == ERR_OK);
    CHECK(rhn_msgpack_write_nil(stream, sizeof(stream), &w) == ERR_OK);
    size_t off2 = w.pos;
    CHECK(rhn_msgpack_write_map_header(stream, sizeof(stream), &w, 1) == ERR_OK);
    CHECK(rhn_msgpack_write_u64(stream, sizeof(stream), &w, 1) == ERR_OK);
    CHECK(rhn_msgpack_write_bool(stream, sizeof(stream), &w, true) == ERR_OK);
    size_t off3 = w.pos;
    CHECK(rhn_msgpack_write_i64(stream, sizeof(stream), &w, -99999) == ERR_OK);
    size_t total = w.pos;

    /* Without FLAG_ALLOW_TRAILING, trailing bytes must fail with ERR_TRAILING_DATA */
    CHECK(rhn_msgpack_validate(stream, total, FLAG_NONE, &st) == ERR_TRAILING_DATA);
    CHECK(st.error_offset == off1);

    /* With FLAG_ALLOW_TRAILING, validate stops cleanly at off1 */
    CHECK(rhn_msgpack_validate(stream, total, FLAG_ALLOW_TRAILING | FLAG_CANONICAL, &st) == ERR_OK);
    CHECK(st.bytes_consumed == off1);

    /* Stateless skip_value walks all 4 values */
    size_t p = 0, next_p = 0;
    CHECK(rhn_msgpack_skip_value(stream, total, p, FLAG_CANONICAL, &next_p) == ERR_OK && next_p == off1);
    p = next_p;
    CHECK(rhn_msgpack_skip_value(stream, total, p, FLAG_CANONICAL, &next_p) == ERR_OK && next_p == off2);
    p = next_p;
    CHECK(rhn_msgpack_skip_value(stream, total, p, FLAG_CANONICAL, &next_p) == ERR_OK && next_p == off3);
    p = next_p;
    CHECK(rhn_msgpack_skip_value(stream, total, p, FLAG_CANONICAL, &next_p) == ERR_OK && next_p == total);

    /* Stream all 4 root documents via FLAG_ALLOW_TRAILING + decoder_next_root */
    CHECK(rhn_msgpack_decoder_init(&dec, FLAG_ALLOW_TRAILING | FLAG_CANONICAL) == ERR_OK);
    /* Doc 1 */
    CHECK(rhn_msgpack_pull_next(stream, total, &dec, &ev) == ERR_OK && ev.kind == EV_UINT && ev.u64_val == 42);
    CHECK(rhn_msgpack_pull_next(stream, total, &dec, &ev) == ERR_EOF && dec.pos == off1);
    /* Doc 2: open array then skip entire container via decoder_skip_container */
    CHECK(rhn_msgpack_decoder_next_root(&dec) == ERR_OK);
    CHECK(rhn_msgpack_pull_next(stream, total, &dec, &ev) == ERR_OK && ev.kind == EV_ARRAY_BEGIN && ev.count == 2);
    CHECK(rhn_msgpack_decoder_skip_container(stream, total, &dec) == ERR_OK);
    CHECK(dec.depth == 0 && dec.pos == off2);
    CHECK(rhn_msgpack_pull_next(stream, total, &dec, &ev) == ERR_EOF);
    /* Doc 3: skip entire map with decoder_skip_value */
    CHECK(rhn_msgpack_decoder_next_root(&dec) == ERR_OK);
    CHECK(rhn_msgpack_decoder_skip_value(stream, total, &dec) == ERR_OK);
    CHECK(dec.pos == off3);
    CHECK(rhn_msgpack_pull_next(stream, total, &dec, &ev) == ERR_EOF);
    /* Doc 4 */
    CHECK(rhn_msgpack_decoder_next_root(&dec) == ERR_OK);
    CHECK(rhn_msgpack_pull_next(stream, total, &dec, &ev) == ERR_OK && ev.kind == EV_INT && ev.i64_val == -99999);
    CHECK(rhn_msgpack_pull_next(stream, total, &dec, &ev) == ERR_EOF && dec.pos == total);
    /* Calling decoder_skip_value at clean root EOF returns ERR_EOF */
    CHECK(rhn_msgpack_decoder_skip_value(stream, total, &dec) == ERR_EOF);
    /* Calling decoder_next_root at dec.pos == total yields ERR_UNEXPECTED_EOF on next pull */
    CHECK(rhn_msgpack_decoder_next_root(&dec) == ERR_OK);
    CHECK(rhn_msgpack_pull_next(stream, total, &dec, &ev) == ERR_UNEXPECTED_EOF);

    /* State-machine misuse checks */
    {
        uint8_t arr1[2] = { 0x91u, 0x05u };
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_NONE) == ERR_OK);
        /* decoder_skip_container at depth 0 -> ERR_INVALID_ARG */
        CHECK(rhn_msgpack_decoder_skip_container(arr1, 2, &dec) == ERR_INVALID_ARG);

        /* decoder_skip_value at container end (stack_rem == 0) -> ERR_INVALID_ARG */
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_NONE) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(arr1, 2, &dec, &ev) == ERR_OK && ev.kind == EV_ARRAY_BEGIN);
        CHECK(rhn_msgpack_pull_next(arr1, 2, &dec, &ev) == ERR_OK && ev.kind == EV_UINT);
        CHECK(rhn_msgpack_decoder_skip_value(arr1, 2, &dec) == ERR_INVALID_ARG);

        /* decoder_next_root mid-container -> ERR_INVALID_ARG */
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_ALLOW_TRAILING) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(arr1, 2, &dec, &ev) == ERR_OK && ev.kind == EV_ARRAY_BEGIN);
        CHECK(rhn_msgpack_decoder_next_root(&dec) == ERR_INVALID_ARG);

        /* decoder_next_root without FLAG_ALLOW_TRAILING -> ERR_INVALID_ARG */
        CHECK(rhn_msgpack_decoder_init(&dec, FLAG_NONE) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(arr1, 2, &dec, &ev) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(arr1, 2, &dec, &ev) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(arr1, 2, &dec, &ev) == ERR_OK);
        CHECK(rhn_msgpack_pull_next(arr1, 2, &dec, &ev) == ERR_EOF);
        CHECK(rhn_msgpack_decoder_next_root(&dec) == ERR_INVALID_ARG);
    }
}

static void test_checked_exports_and_defensive_state(void) {
    /* 1. Exercise ALL 25 *_checked wrappers including uninitialized stack init */
    MsgPackDecoder dec;
    MsgPackWriter w;
    MsgPackEvent ev;
    MsgPackStats st;
    MsgPackTimestamp ts;
    memset(&dec, 0xAA, sizeof(dec));
    memset(&w, 0xAA, sizeof(w));
    memset(&ev, 0xAA, sizeof(ev));
    memset(&st, 0xAA, sizeof(st));
    memset(&ts, 0xAA, sizeof(ts));

    uint32_t rc = 999u;
    bool ok_utf8 = false;
    uint8_t buf[256];
    const uint8_t b3[3] = { 1, 2, 3 };
    const uint8_t hi[2] = { 'h', 'i' };

    CHECK(rhn_msgpack_writer_init_checked(&w, sizeof(buf)) == RHENIUM_CHECKED_OK);
    CHECK(rhn_msgpack_write_map_header_checked(buf, sizeof(buf), &w, 2u, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_msgpack_write_str_checked(buf, sizeof(buf), &w, hi, 2, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_msgpack_write_array_header_checked(buf, sizeof(buf), &w, 10u, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_msgpack_write_nil_checked(buf, sizeof(buf), &w, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_msgpack_write_bool_checked(buf, sizeof(buf), &w, true, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_msgpack_write_u64_checked(buf, sizeof(buf), &w, 123456ULL, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_msgpack_write_i64_checked(buf, sizeof(buf), &w, -123456LL, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_msgpack_write_f32_checked(buf, sizeof(buf), &w, 1.5f, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_msgpack_write_f64_checked(buf, sizeof(buf), &w, 2.5, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_msgpack_write_str_utf8_checked(buf, sizeof(buf), &w, hi, 2, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_msgpack_write_bin_checked(buf, sizeof(buf), &w, b3, 3, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_msgpack_write_ext_checked(buf, sizeof(buf), &w, 7, b3, 3, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_msgpack_write_timestamp_checked(buf, sizeof(buf), &w, 1700000000LL, 5u, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_msgpack_write_u64_checked(buf, sizeof(buf), &w, 9u, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_msgpack_write_ext_header_checked(buf, sizeof(buf), &w, 9, 3u, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_msgpack_write_raw_bytes_checked(buf, sizeof(buf), &w, b3, 3, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    size_t doc1_len = w.pos;
    /* Second concatenated doc */
    CHECK(rhn_msgpack_write_nil_checked(buf, sizeof(buf), &w, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    size_t full_len = w.pos;

    CHECK(rhn_msgpack_validate_utf8_checked(hi, 2, &ok_utf8) == RHENIUM_CHECKED_OK && ok_utf8);
    CHECK(rhn_msgpack_validate_utf8_checked(NULL, 0, &ok_utf8) == RHENIUM_CHECKED_OK && ok_utf8);
    CHECK(rhn_msgpack_validate_checked(buf, doc1_len, FLAG_STRICT_UTF8 | FLAG_CANONICAL | FLAG_STRICT_TIMESTAMP, &st, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    size_t skipped = 0;
    CHECK(rhn_msgpack_skip_value_checked(buf, full_len, 0, FLAG_CANONICAL, &skipped, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && skipped == doc1_len);

    CHECK(rhn_msgpack_decoder_init_checked(&dec, FLAG_ALLOW_TRAILING | FLAG_STRICT_UTF8 | FLAG_CANONICAL | FLAG_STRICT_TIMESTAMP, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_msgpack_pull_next_checked(buf, full_len, &dec, &ev, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && ev.kind == EV_MAP_BEGIN);
    CHECK(rhn_msgpack_pull_next_checked(buf, full_len, &dec, &ev, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && ev.kind == EV_STR);
    /* Pull array begin, skip first 9 items via decoder_skip_value_checked, decode 10th (timestamp) via decode_timestamp_checked */
    CHECK(rhn_msgpack_pull_next_checked(buf, full_len, &dec, &ev, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && ev.kind == EV_ARRAY_BEGIN);
    for (int k = 0; k < 9; k++) {
        CHECK(rhn_msgpack_decoder_skip_value_checked(buf, full_len, &dec, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    }
    CHECK(rhn_msgpack_pull_next_checked(buf, full_len, &dec, &ev, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && ev.kind == EV_EXT);
    CHECK(rhn_msgpack_decode_timestamp_checked(buf + ev.span_start, ev.span_len, &ts, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(ts.sec == 1700000000LL && ts.nsec == 5u);
    CHECK(rhn_msgpack_pull_next_checked(buf, full_len, &dec, &ev, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && ev.kind == EV_ARRAY_END);
    /* Skip rest of outer map with decoder_skip_container_checked */
    CHECK(rhn_msgpack_decoder_skip_container_checked(buf, full_len, &dec, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_msgpack_pull_next_checked(buf, full_len, &dec, &ev, &rc) == RHENIUM_CHECKED_OK && rc == ERR_EOF && dec.pos == doc1_len);
    CHECK(rhn_msgpack_decoder_next_root_checked(&dec, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_msgpack_pull_next_checked(buf, full_len, &dec, &ev, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && ev.kind == EV_NIL);

    /* (NULL, 0) empty slices accepted by checked writers */
    {
        uint8_t eb[32];
        rhn_msgpack_writer_init(&w, sizeof(eb));
        CHECK(rhn_msgpack_write_str_checked(eb, sizeof(eb), &w, NULL, 0, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
        CHECK(rhn_msgpack_write_str_utf8_checked(eb, sizeof(eb), &w, NULL, 0, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
        CHECK(rhn_msgpack_write_bin_checked(eb, sizeof(eb), &w, NULL, 0, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
        CHECK(rhn_msgpack_write_ext_checked(eb, sizeof(eb), &w, 1, NULL, 0, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
        CHECK(rhn_msgpack_write_raw_bytes_checked(eb, sizeof(eb), &w, NULL, 0, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    }

    /* 2. Null pointer & misalignment checks */
    CHECK(rhn_msgpack_decoder_init_checked(NULL, FLAG_NONE, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_msgpack_pull_next_checked(NULL, 1, &dec, &ev, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_msgpack_pull_next_checked(buf, 1, &dec, &ev, NULL) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_msgpack_write_nil_checked(NULL, 1, &w, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    {
        uint8_t unaligned_raw[sizeof(MsgPackWriter) + 8];
        MsgPackWriter *bad_w = (MsgPackWriter *)(unaligned_raw + 1);
        CHECK(rhn_msgpack_writer_init_checked(bad_w, 16) == RHENIUM_CHECKED_ERR_MISALIGNED);
    }

    /* 3. Overlap checks (src overlaps dst in write_str / write_bin / write_ext / write_raw_bytes) */
    rhn_msgpack_writer_init(&w, sizeof(buf));
    CHECK(rhn_msgpack_write_str_checked(buf, sizeof(buf), &w, buf + 4, 8, &rc) == RHENIUM_CHECKED_ERR_OVERLAP);
    CHECK(rhn_msgpack_write_bin_checked(buf, sizeof(buf), &w, buf, 4, &rc) == RHENIUM_CHECKED_ERR_OVERLAP);
    CHECK(rhn_msgpack_write_ext_checked(buf, sizeof(buf), &w, 1, buf, 4, &rc) == RHENIUM_CHECKED_ERR_OVERLAP);
    CHECK(rhn_msgpack_write_raw_bytes_checked(buf, sizeof(buf), &w, buf + 1, 4, &rc) == RHENIUM_CHECKED_ERR_OVERLAP);

    /* 4. Invalid flags, >512 MiB cap, and start_pos > len */
    CHECK(rhn_msgpack_decoder_init(&dec, 0x100u) == ERR_INVALID_ARG);
    CHECK(rhn_msgpack_pull_next(buf, 1, &dec, &ev) == ERR_INVALID_ARG);
    CHECK(rhn_msgpack_validate(buf, 1, 0xFFu, &st) == ERR_INVALID_ARG);
    CHECK(rhn_msgpack_validate(buf, 536870913u, FLAG_NONE, &st) == ERR_INVALID_ARG);
    size_t np = 0;
    CHECK(rhn_msgpack_skip_value(buf, 1, 0, 0xFFu, &np) == ERR_INVALID_ARG);
    CHECK(rhn_msgpack_skip_value(buf, 1, 5, FLAG_NONE, &np) == ERR_INVALID_ARG);
    CHECK(np == 1); /* N4: clamps to src_len rather than resetting to 0 */

    /* 5. Corrupted decoder / writer structs fail closed & preserve prior sticky errors */
    CHECK(rhn_msgpack_decoder_init(&dec, FLAG_NONE) == ERR_OK);
    dec.depth = 65u;
    CHECK(rhn_msgpack_pull_next(buf, 5, &dec, &ev) == ERR_INVALID_ARG);

    CHECK(rhn_msgpack_decoder_init(&dec, FLAG_NONE) == ERR_OK);
    dec.pos = 999;
    CHECK(rhn_msgpack_pull_next(buf, 5, &dec, &ev) == ERR_INVALID_ARG);

    CHECK(rhn_msgpack_decoder_init(&dec, FLAG_NONE) == ERR_OK);
    dec.pending_items = 3;
    CHECK(rhn_msgpack_pull_next(buf, 5, &dec, &ev) == ERR_INVALID_ARG);

    /* N1: depth == 0 && pending_items != 0 in decoder_skip_value -> ERR_INVALID_ARG */
    CHECK(rhn_msgpack_decoder_init(&dec, FLAG_NONE) == ERR_OK);
    dec.state = 1u;
    dec.pending_items = 2;
    CHECK(rhn_msgpack_decoder_skip_value(buf, 5, &dec) == ERR_INVALID_ARG);

    /* N3: existing sticky error preserved even if oversized src_len is passed */
    CHECK(rhn_msgpack_decoder_init(&dec, FLAG_NONE) == ERR_OK);
    uint8_t bad_c1[1] = { 0xC1u };
    CHECK(rhn_msgpack_pull_next(bad_c1, 1, &dec, &ev) == ERR_RESERVED_TAG);
    CHECK(rhn_msgpack_pull_next(bad_c1, 536870913u, &dec, &ev) == ERR_RESERVED_TAG);

    /* L1: corrupted writer w.pos > w.cap resets w.pos = 0 and preserves sticky w.err */
    rhn_msgpack_writer_init(&w, sizeof(buf));
    w.pos = sizeof(buf) + 10;
    CHECK(rhn_msgpack_write_nil(buf, sizeof(buf), &w) == ERR_INVALID_ARG);
    CHECK(w.pos == 0 && w.err == ERR_INVALID_ARG);

    rhn_msgpack_writer_init(&w, sizeof(buf));
    w.err = ERR_BUFFER_TOO_SMALL;
    w.pos = sizeof(buf) + 5;
    CHECK(rhn_msgpack_write_nil(buf, sizeof(buf), &w) == ERR_BUFFER_TOO_SMALL);
    CHECK(w.pos == 0 && w.err == ERR_BUFFER_TOO_SMALL);

    rhn_msgpack_writer_init(&w, sizeof(buf) - 1);
    CHECK(rhn_msgpack_write_nil(buf, sizeof(buf), &w) == ERR_INVALID_ARG);
}

int main(void) {
    test_all_256_tags();
    test_roundtrip_and_canonical_writer();
    test_timestamps();
    test_strict_utf8();
    test_adversarial_truncation_oom_and_depth();
    test_streaming_skip_and_trailing();
    test_checked_exports_and_defensive_state();

    printf("PASS: msgpack.codec full spec + adversarial + --checked-exports suite (%" PRIu64 " assertions, 0 failures)\n",
           g_checks);
    return 0;
}
