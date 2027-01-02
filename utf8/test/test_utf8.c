// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "utf8_simd.h"

#define ERR_OK                   0
#define ERR_EOF                  1
#define ERR_TOO_SHORT           -1
#define ERR_OVERLONG            -2
#define ERR_SURROGATE           -3
#define ERR_TOO_LARGE           -4
#define ERR_INVALID_CONTINUATION -5
#define ERR_UNPAIRED_SURROGATE  -6
#define ERR_BUFFER_TOO_SMALL    -7
#define ERR_INVALID_CODEPOINT   -8
#define ERR_INVALID_ARG         -9

static size_t g_checks = 0;

#define CHECK(cond, msg) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

static int expect_valid(const uint8_t *buf, size_t len, size_t exp_cps, const char *label) {
    size_t err_off = 999999;
    size_t cnt = 999999;
    CHECK(rhn_utf8_is_valid(buf, len), label);
    int32_t rc = rhn_utf8_validate(buf, len, &err_off);
    if (rc != ERR_OK || err_off != len) {
        fprintf(stderr, "FAIL valid [%s]: rc=%d err_off=%zu len=%zu\n", label, rc, err_off, len);
        return 1;
    }
    rc = rhn_utf8_count_codepoints(buf, len, &cnt);
    if (rc != ERR_OK || cnt != exp_cps) {
        fprintf(stderr, "FAIL count [%s]: rc=%d cnt=%zu exp=%zu\n", label, rc, cnt, exp_cps);
        return 1;
    }
    // Also exercise forced portable 16-byte SIMD kernel on every alignment/vector!
    size_t p_off = 999999, p_cnt = 999999;
    int32_t prc = rhn_utf8_validate_simd16(buf, len, &p_off, &p_cnt);
    if (prc != ERR_OK || p_off != len || p_cnt != exp_cps) {
        fprintf(stderr, "FAIL simd16 valid [%s]: rc=%d off=%zu cnt=%zu exp=%zu\n",
                label, prc, p_off, p_cnt, exp_cps);
        return 1;
    }
    g_checks += 3;
    return 0;
}

static int expect_invalid(const uint8_t *buf, size_t len, int32_t exp_rc, size_t exp_off, const char *label) {
    size_t err_off = 999999;
    size_t cnt = 999999;
    if (rhn_utf8_is_valid(buf, len)) {
        fprintf(stderr, "FAIL invalid [%s]: unexpectedly accepted\n", label);
        return 1;
    }
    int32_t rc = rhn_utf8_validate(buf, len, &err_off);
    if (rc != exp_rc || err_off != exp_off) {
        fprintf(stderr, "FAIL invalid [%s]: got rc=%d off=%zu, exp rc=%d off=%zu\n",
                label, rc, err_off, exp_rc, exp_off);
        return 1;
    }
    int32_t rc2 = rhn_utf8_count_codepoints(buf, len, &cnt);
    if (rc2 != exp_rc) {
        fprintf(stderr, "FAIL count-invalid [%s]: got rc=%d exp=%d\n", label, rc2, exp_rc);
        return 1;
    }
    // Also exercise forced portable 16-byte SIMD kernel on every invalid vector!
    size_t p_off = 999999, p_cnt = 999999;
    int32_t prc = rhn_utf8_validate_simd16(buf, len, &p_off, &p_cnt);
    if (prc != exp_rc || p_off != exp_off) {
        fprintf(stderr, "FAIL simd16 invalid [%s]: got rc=%d off=%zu, exp rc=%d off=%zu\n",
                label, prc, p_off, exp_rc, exp_off);
        return 1;
    }
    g_checks += 4;
    return 0;
}

// Exhaustive test over ALL 1,114,112 Unicode codepoints (U+0000..U+10FFFF):
// valid scalar values encode/decode/validate/round-trip UTF-16LE & UTF-16BE;
// all 2,048 UTF-16 surrogates U+D800..U+DFFF are rejected in UTF-8 & UTF-16.
static int test_all_unicode_codepoints(void) {
    uint8_t u8buf[8];
    uint8_t u16le[8];
    uint8_t u16be[8];
    uint8_t rt[8];

    for (uint32_t cp = 0; cp <= 0x10ffffu; cp++) {
        size_t written = 0;
        int32_t rc = rhn_utf8_encode_one(cp, u8buf, sizeof(u8buf), &written);
        if (cp >= 0xd800u && cp <= 0xdfffu) {
            CHECK(rc == ERR_SURROGATE, "encode_one must reject surrogate");
            // Construct raw 3-byte CESU-8 / WTF-8 surrogate and verify rejection!
            uint8_t bad[3];
            bad[0] = (uint8_t)(0xe0u | (cp >> 12));
            bad[1] = (uint8_t)(0x80u | ((cp >> 6) & 0x3fu));
            bad[2] = (uint8_t)(0x80u | (cp & 0x3fu));
            if (expect_invalid(bad, 3, ERR_SURROGATE, 0, "surrogate UTF-8")) return 1;

            // Also verify unpaired UTF-16LE and UTF-16BE surrogate rejection!
            uint8_t s_le[2] = { (uint8_t)(cp & 0xffu), (uint8_t)(cp >> 8) };
            uint8_t s_be[2] = { (uint8_t)(cp >> 8), (uint8_t)(cp & 0xffu) };
            size_t out_w = 0, err_off = 99;
            CHECK(rhn_utf16le_to_utf8(s_le, 2, rt, sizeof(rt), &out_w, &err_off) == ERR_UNPAIRED_SURROGATE
                  && err_off == 0, "unpaired LE surrogate");
            CHECK(rhn_utf16be_to_utf8(s_be, 2, rt, sizeof(rt), &out_w, &err_off) == ERR_UNPAIRED_SURROGATE
                  && err_off == 0, "unpaired BE surrogate");
            continue;
        }

        size_t exp_len = cp < 0x80u ? 1 : (cp < 0x800u ? 2 : (cp < 0x10000u ? 3 : 4));
        if (rc != ERR_OK || written != exp_len) {
            fprintf(stderr, "FAIL encode_one U+%04X: rc=%d len=%zu\n", cp, rc, written);
            return 1;
        }

        // Validate + iterator check
        if (expect_valid(u8buf, written, 1, "all_cp")) return 1;
        Utf8Iter it;
        rhn_utf8_iter_init(&it);
        uint32_t dec = 0xffffffffu;
        CHECK(rhn_utf8_iter_next(u8buf, written, &it, &dec) == ERR_OK && dec == cp, "iter_next cp");
        CHECK(rhn_utf8_iter_next(u8buf, written, &it, &dec) == ERR_EOF, "iter_next eof");

        // UTF-8 -> UTF-16LE -> UTF-8 round-trip
        size_t w16 = 0, err_off = 0, w8 = 0;
        size_t exp_u16 = cp < 0x10000u ? 2 : 4;
        CHECK(rhn_utf8_to_utf16le(u8buf, written, u16le, sizeof(u16le), &w16, &err_off) == ERR_OK
              && w16 == exp_u16 && err_off == written, "u8->u16le");
        CHECK(rhn_utf16le_to_utf8(u16le, w16, rt, sizeof(rt), &w8, &err_off) == ERR_OK
              && w8 == written && memcmp(rt, u8buf, written) == 0, "u16le->u8 rt");

        // UTF-8 -> UTF-16BE -> UTF-8 round-trip + byte-swap check
        CHECK(rhn_utf8_to_utf16be(u8buf, written, u16be, sizeof(u16be), &w16, &err_off) == ERR_OK
              && w16 == exp_u16 && err_off == written, "u8->u16be");
        for (size_t k = 0; k < w16; k += 2) {
            CHECK(u16be[k] == u16le[k + 1] && u16be[k + 1] == u16le[k], "LE/BE swap");
        }
        CHECK(rhn_utf16be_to_utf8(u16be, w16, rt, sizeof(rt), &w8, &err_off) == ERR_OK
              && w8 == written && memcmp(rt, u8buf, written) == 0, "u16be->u8 rt");
    }

    // Beyond U+10FFFF rejected by encode_one
    size_t w = 0;
    CHECK(rhn_utf8_encode_one(0x110000u, u8buf, sizeof(u8buf), &w) == ERR_INVALID_CODEPOINT, "U+110000");
    CHECK(rhn_utf8_encode_one(0xffffffffu, u8buf, sizeof(u8buf), &w) == ERR_INVALID_CODEPOINT, "U+FFFFFFFF");
    return 0;
}

// Exhaustive Markus Kuhn / RFC 3629 invalid vectors across every SIMD alignment 0..135!
static int test_rfc3629_boundaries_and_alignments(void) {
    // Empty input
    if (expect_valid((const uint8_t *)"", 0, 0, "empty")) return 1;

    // Boundary valid 1/2/3/4-byte sequences
    const uint8_t v_min1[] = { 0x00 };
    const uint8_t v_max1[] = { 0x7f };
    const uint8_t v_min2[] = { 0xc2, 0x80 };
    const uint8_t v_max2[] = { 0xdf, 0xbf };
    const uint8_t v_min3[] = { 0xe0, 0xa0, 0x80 };
    const uint8_t v_pre_sur[] = { 0xed, 0x9f, 0xbf }; // U+D7FF
    const uint8_t v_post_sur[] = { 0xee, 0x80, 0x80 }; // U+E000
    const uint8_t v_max3[] = { 0xef, 0xbf, 0xbf };
    const uint8_t v_min4[] = { 0xf0, 0x90, 0x80, 0x80 };
    const uint8_t v_max4[] = { 0xf4, 0x8f, 0xbf, 0xbf }; // U+10FFFF

    if (expect_valid(v_min1, 1, 1, "min1")) return 1;
    if (expect_valid(v_max1, 1, 1, "max1")) return 1;
    if (expect_valid(v_min2, 2, 1, "min2")) return 1;
    if (expect_valid(v_max2, 2, 1, "max2")) return 1;
    if (expect_valid(v_min3, 3, 1, "min3")) return 1;
    if (expect_valid(v_pre_sur, 3, 1, "U+D7FF")) return 1;
    if (expect_valid(v_post_sur, 3, 1, "U+E000")) return 1;
    if (expect_valid(v_max3, 3, 1, "max3")) return 1;
    if (expect_valid(v_min4, 4, 1, "min4")) return 1;
    if (expect_valid(v_max4, 4, 1, "U+10FFFF")) return 1;

    typedef struct {
        const char *name;
        uint8_t bytes[4];
        size_t len;
        int32_t exp_rc;
        bool pad_after_ascii; // whether appending ASCII changes expected rc (truncation vs invalid cont)
    } BadVec;

    static const BadVec bads[] = {
        { "stray cont 0x80",          { 0x80 },                   1, ERR_INVALID_CONTINUATION, false },
        { "stray cont 0xbf",          { 0xbf },                   1, ERR_INVALID_CONTINUATION, false },
        { "overlong 2b C0 80",        { 0xc0, 0x80 },             2, ERR_OVERLONG, false },
        { "overlong 2b C0 AF",        { 0xc0, 0xaf },             2, ERR_OVERLONG, false },
        { "overlong 2b C1 BF",        { 0xc1, 0xbf },             2, ERR_OVERLONG, false },
        { "overlong 3b E0 80 80",     { 0xe0, 0x80, 0x80 },       3, ERR_OVERLONG, false },
        { "overlong 3b E0 9F BF",     { 0xe0, 0x9f, 0xbf },       3, ERR_OVERLONG, false },
        { "overlong 4b F0 80 80 80",  { 0xf0, 0x80, 0x80, 0x80 }, 4, ERR_OVERLONG, false },
        { "overlong 4b F0 8F BF BF",  { 0xf0, 0x8f, 0xbf, 0xbf }, 4, ERR_OVERLONG, false },
        { "surrogate U+D800",         { 0xed, 0xa0, 0x80 },       3, ERR_SURROGATE, false },
        { "surrogate U+DBFF",         { 0xed, 0xaf, 0xbf },       3, ERR_SURROGATE, false },
        { "surrogate U+DC00",         { 0xed, 0xb0, 0x80 },       3, ERR_SURROGATE, false },
        { "surrogate U+DFFF",         { 0xed, 0xbf, 0xbf },       3, ERR_SURROGATE, false },
        { "too large U+110000",       { 0xf4, 0x90, 0x80, 0x80 }, 4, ERR_TOO_LARGE, false },
        { "too large F4 BF BF BF",    { 0xf4, 0xbf, 0xbf, 0xbf }, 4, ERR_TOO_LARGE, false },
        { "invalid lead F5",          { 0xf5, 0x80, 0x80, 0x80 }, 4, ERR_TOO_LARGE, false },
        { "invalid lead FE",          { 0xfe },                   1, ERR_TOO_LARGE, false },
        { "invalid lead FF",          { 0xff },                   1, ERR_TOO_LARGE, false },
        { "bad 2nd byte 2b",          { 0xc2, 0x20 },             2, ERR_INVALID_CONTINUATION, false },
        { "bad 2nd byte 2b C0",       { 0xc2, 0xc0 },             2, ERR_INVALID_CONTINUATION, false },
        { "bad 2nd byte 3b",          { 0xe2, 0x20, 0x80 },       3, ERR_INVALID_CONTINUATION, false },
        { "bad 3rd byte 3b",          { 0xe2, 0x82, 0x20 },       3, ERR_INVALID_CONTINUATION, false },
        { "bad 2nd byte 4b",          { 0xf0, 0x20, 0x80, 0x80 }, 4, ERR_INVALID_CONTINUATION, false },
        { "bad 3rd byte 4b",          { 0xf0, 0x90, 0x20, 0x80 }, 4, ERR_INVALID_CONTINUATION, false },
        { "bad 4th byte 4b",          { 0xf0, 0x90, 0x80, 0x20 }, 4, ERR_INVALID_CONTINUATION, false },
        { "trunc 2b",                 { 0xc2 },                   1, ERR_TOO_SHORT, true },
        { "trunc 3b (1/3)",           { 0xe2 },                   1, ERR_TOO_SHORT, true },
        { "trunc 3b (2/3)",           { 0xe2, 0x82 },             2, ERR_TOO_SHORT, true },
        { "trunc 4b (1/4)",           { 0xf0 },                   1, ERR_TOO_SHORT, true },
        { "trunc 4b (2/4)",           { 0xf0, 0x90 },             2, ERR_TOO_SHORT, true },
        { "trunc 4b (3/4)",           { 0xf0, 0x90, 0x80 },       3, ERR_TOO_SHORT, true },
        { "overlong 3b trunc",        { 0xe0, 0x80 },             2, ERR_OVERLONG, false },
        { "surrogate trunc",          { 0xed, 0xa0 },             2, ERR_SURROGATE, false },
        { "too large 4b trunc",       { 0xf4, 0x90 },             2, ERR_TOO_LARGE, false },
    };

    uint8_t buf[512];
    for (size_t i = 0; i < sizeof(bads) / sizeof(bads[0]); i++) {
        // Test standalone
        if (expect_invalid(bads[i].bytes, bads[i].len, bads[i].exp_rc, 0, bads[i].name)) return 1;

        // Test embedded at EVERY alignment 0..135 (crossing 16, 32, 64, 128-byte SIMD boundaries!)
        for (size_t pad = 0; pad <= 135; pad++) {
            memset(buf, 'A', pad);
            memcpy(buf + pad, bads[i].bytes, bads[i].len);
            // Case 1: invalid sequence at EOF
            if (expect_invalid(buf, pad + bads[i].len, bads[i].exp_rc, pad, bads[i].name)) return 1;

            // Case 2: followed by 160 ASCII bytes (tests `prev_clean` across 128B fast-path!)
            memset(buf + pad + bads[i].len, 'Z', 160);
            int32_t exp2 = bads[i].pad_after_ascii ? ERR_INVALID_CONTINUATION : bads[i].exp_rc;
            if (expect_invalid(buf, pad + bads[i].len + 160, exp2, pad, bads[i].name)) return 1;
        }
    }

    // Valid multi-byte sequences crossing EVERY SIMD boundary (16, 32, 64, 128)
    const uint8_t *multibyte[] = { v_min2, v_min3, v_max3, v_min4, v_max4 };
    const size_t mb_lens[] = { 2, 3, 3, 4, 4 };
    for (size_t m = 0; m < 5; m++) {
        for (size_t pad = 0; pad <= 135; pad++) {
            memset(buf, 'x', pad);
            memcpy(buf + pad, multibyte[m], mb_lens[m]);
            memset(buf + pad + mb_lens[m], 'y', 160);
            size_t total = pad + mb_lens[m] + 160;
            if (expect_valid(buf, total, pad + 1 + 160, "straddling valid mb")) return 1;
            // Also exact end with no trailing ASCII
            if (expect_valid(buf, pad + mb_lens[m], pad + 1, "ending valid mb")) return 1;
        }
    }

    // All 2-byte lead/cont combinations: exhaustive 256 x 256 check against oracle!
    for (uint32_t b0 = 0; b0 < 256; b0++) {
        for (uint32_t b1 = 0; b1 < 256; b1++) {
            uint8_t pair[2] = { (uint8_t)b0, (uint8_t)b1 };
            bool oracle_valid = (b0 < 0x80 && b1 < 0x80)
                || (b0 >= 0xc2 && b0 <= 0xdf && b1 >= 0x80 && b1 <= 0xbf);
            bool got = rhn_utf8_is_valid(pair, 2);
            if (got != oracle_valid) {
                fprintf(stderr, "FAIL 2-byte oracle %02x %02x: got=%d exp=%d\n", b0, b1, got, oracle_valid);
                return 1;
            }
            g_checks++;
        }
    }

    return 0;
}

static int test_utf16_simd_and_errors(void) {
    // Long mixed ASCII + 2-byte + 3-byte + 4-byte string exercising SIMD ASCII fast paths
    const char *sample =
        "The quick brown fox jumps over the lazy dog 0123456789! "
        "ASCII fast path segment 1234567890abcdefABCDEF! "
        "\xc3\xa9\xc3\xbc\xc3\xb1"                  // é ü ñ (2-byte)
        " more pure ASCII to trigger 16-byte SIMD widen and narrow! "
        "\xe2\x82\xac\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e" // € 日本語 (3-byte)
        " another long ASCII run >= 32 bytes right here! "
        "\xf0\x9f\x9a\x80\xf0\x9d\x84\x9e\xf4\x8f\xbf\xbf" // 🚀 𝄞 U+10FFFF (4-byte)
        " tail ASCII";
    size_t slen = strlen(sample);
    size_t need16 = 0, err_off = 0;
    CHECK(rhn_utf8_utf16_bytes_len((const uint8_t *)sample, slen, &need16, &err_off) == ERR_OK
          && err_off == slen, "utf16_bytes_len");

    uint8_t *u16le = (uint8_t *)malloc(need16);
    uint8_t *u16be = (uint8_t *)malloc(need16);
    uint8_t *back = (uint8_t *)malloc(slen);
    CHECK(u16le && u16be && back, "malloc");

    size_t w16 = 0, w8 = 0, need8 = 0;
    CHECK(rhn_utf8_to_utf16le((const uint8_t *)sample, slen, u16le, need16, &w16, &err_off) == ERR_OK
          && w16 == need16, "simd u8->u16le");
    CHECK(rhn_utf16le_utf8_bytes_len(u16le, w16, &need8, &err_off) == ERR_OK && need8 == slen, "u16le->u8 len");
    CHECK(rhn_utf16le_to_utf8(u16le, w16, back, slen, &w8, &err_off) == ERR_OK
          && w8 == slen && memcmp(back, sample, slen) == 0, "simd u16le->u8");

    memset(back, 0, slen);
    CHECK(rhn_utf8_to_utf16be((const uint8_t *)sample, slen, u16be, need16, &w16, &err_off) == ERR_OK
          && w16 == need16, "simd u8->u16be");
    CHECK(rhn_utf16be_utf8_bytes_len(u16be, w16, &need8, &err_off) == ERR_OK && need8 == slen, "u16be->u8 len");
    CHECK(rhn_utf16be_to_utf8(u16be, w16, back, slen, &w8, &err_off) == ERR_OK
          && w8 == slen && memcmp(back, sample, slen) == 0, "simd u16be->u8");

    // Buffer too small checks
    CHECK(rhn_utf8_to_utf16le((const uint8_t *)sample, slen, u16le, need16 - 1, &w16, &err_off) == ERR_BUFFER_TOO_SMALL,
          "u8->u16le small dst");
    CHECK(rhn_utf16le_to_utf8(u16le, need16, back, slen - 1, &w8, &err_off) == ERR_BUFFER_TOO_SMALL,
          "u16le->u8 small dst");

    // Odd UTF-16 byte lengths
    uint8_t odd_le[3] = { 'A', 0x00, 'B' };
    CHECK(rhn_utf16le_to_utf8(odd_le, 3, back, slen, &w8, &err_off) == ERR_TOO_SHORT && err_off == 2,
          "odd utf16le");
    uint8_t odd_be[3] = { 0x00, 'A', 0x00 };
    CHECK(rhn_utf16be_to_utf8(odd_be, 3, back, slen, &w8, &err_off) == ERR_TOO_SHORT && err_off == 2,
          "odd utf16be");

    // High surrogate followed by ASCII (not low surrogate)
    uint8_t bad_hi_ascii[4] = { 0x00, 0xd8, 'A', 0x00 };
    CHECK(rhn_utf16le_to_utf8(bad_hi_ascii, 4, back, slen, &w8, &err_off) == ERR_UNPAIRED_SURROGATE
          && err_off == 0, "hi surrogate + ASCII");
    // High surrogate followed by another high surrogate
    uint8_t bad_hi_hi[4] = { 0x00, 0xd8, 0x01, 0xd8 };
    CHECK(rhn_utf16le_to_utf8(bad_hi_hi, 4, back, slen, &w8, &err_off) == ERR_UNPAIRED_SURROGATE
          && err_off == 0, "hi + hi surrogate");

    free(u16le);
    free(u16be);
    free(back);
    return 0;
}

static int test_checked_exports_wrappers(void) {
    uint8_t buf[64];
    memset(buf, 'a', sizeof(buf));
    bool ok = false;
    int32_t rc = -999;
    size_t err_off = 0, written = 0;

    // Valid checked call
    CHECK(rhn_utf8_is_valid_checked(buf, sizeof(buf), &ok) == RHENIUM_CHECKED_OK && ok, "checked valid");

    // Null pointer rejection on non-empty slice
    CHECK(rhn_utf8_is_valid_checked(NULL, 10, &ok) == RHENIUM_CHECKED_ERR_NULL_POINTER, "checked null src");
    CHECK(rhn_utf8_validate_checked(buf, 10, NULL, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER, "checked null out");

    // Overlap rejection between noalias src and dst
    CHECK(rhn_utf8_to_utf16le_checked(buf, 16, buf, 32, &written, &err_off, &rc) == RHENIUM_CHECKED_ERR_OVERLAP,
          "checked overlap rejected");
    return 0;
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void bench_utf8_sanity(void) {
    const size_t N = 1024 * 1024; // 1 MiB
    const int ITERS = 100;
    uint8_t *ascii = (uint8_t *)malloc(N);
    uint8_t *mixed = (uint8_t *)malloc(N);
    if (!ascii || !mixed) {
        free(ascii);
        free(mixed);
        return;
    }
    memset(ascii, 'a', N);
    // Mixed valid 1/2/3/4-byte UTF-8: "hello world! é € 🚀 " = 23 bytes repeated
    const uint8_t pat[] = "hello world! \xc3\xa9 \xe2\x82\xac \xf0\x9f\x9a\x80 ";
    const size_t plen = sizeof(pat) - 1;
    for (size_t i = 0; i < N; i += plen) {
        size_t chunk = (N - i < plen) ? (N - i) : plen;
        if (chunk < plen) {
            memset(mixed + i, 'a', chunk);
        } else {
            memcpy(mixed + i, pat, plen);
        }
    }

    size_t sink = 0;
    double t0 = now_sec();
    for (int i = 0; i < ITERS; i++) {
        size_t cnt = 0;
        rhn_utf8_count_codepoints(ascii, N, &cnt);
        sink += cnt;
    }
    double dt_ascii = now_sec() - t0;

    t0 = now_sec();
    for (int i = 0; i < ITERS; i++) {
        size_t cnt = 0;
        rhn_utf8_count_codepoints(mixed, N, &cnt);
        sink += cnt;
    }
    double dt_mixed = now_sec() - t0;

    printf("  [bench] UTF-8 ASCII validate+count: %.2f GB/s | mixed 1-4B UTF-8 validate+count: %.2f GB/s (sink=%zu)\n",
           ((double)N * ITERS / 1e9) / dt_ascii,
           ((double)N * ITERS / 1e9) / dt_mixed,
           sink);
    free(ascii);
    free(mixed);
}

// Independent scalar oracle over randomized dense 1/2/3/4-byte multibyte buffers (lengths up to 4096)
// verifying AVX2, portable 16-byte SIMD, codepoint counts, and error offsets on injected faults.
static int test_dense_multibyte_oracle(void) {
    uint64_t rng = 0x243f6a8885a308d3ULL;
    uint8_t buf[4096];
    uint8_t u16[8192];
    uint8_t rt[4096];

    for (size_t trial = 0; trial < 200; trial++) {
        size_t target_len = (size_t)((rng * 17ULL) % 2048ULL) + 64;
        size_t len = 0;
        size_t exp_cps = 0;
        while (len + 4 <= target_len) {
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            uint32_t kind = (uint32_t)(rng & 3u);
            uint32_t cp = 0;
            if (kind == 0) {
                cp = (uint32_t)((rng >> 8) % 0x80u);
            } else if (kind == 1) {
                cp = 0x80u + (uint32_t)((rng >> 8) % (0x800u - 0x80u));
            } else if (kind == 2) {
                uint32_t r = (uint32_t)((rng >> 8) % (0x10000u - 0x800u - 0x800u));
                cp = 0x800u + r;
                if (cp >= 0xd800u) cp += 0x800u;
            } else {
                cp = 0x10000u + (uint32_t)((rng >> 8) % (0x110000u - 0x10000u));
            }
            size_t w = 0;
            CHECK(rhn_utf8_encode_one(cp, buf + len, 4, &w) == ERR_OK, "dense encode");
            len += w;
            exp_cps += 1;
        }
        if (expect_valid(buf, len, exp_cps, "dense multibyte")) return 1;

        // Round-trip dense multibyte buffer through UTF-16LE and UTF-16BE
        size_t w16 = 0, w8 = 0, eoff = 0;
        CHECK(rhn_utf8_to_utf16le(buf, len, u16, sizeof(u16), &w16, &eoff) == ERR_OK && eoff == len, "dense u16le");
        CHECK(rhn_utf16le_to_utf8(u16, w16, rt, sizeof(rt), &w8, &eoff) == ERR_OK
              && w8 == len && memcmp(rt, buf, len) == 0, "dense u16le rt");
        CHECK(rhn_utf8_to_utf16be(buf, len, u16, sizeof(u16), &w16, &eoff) == ERR_OK && eoff == len, "dense u16be");
        CHECK(rhn_utf16be_to_utf8(u16, w16, rt, sizeof(rt), &w8, &eoff) == ERR_OK
              && w8 == len && memcmp(rt, buf, len) == 0, "dense u16be rt");

        // Inject a fault at a random codepoint boundary and verify AVX2 == SIMD16 == exact offset!
        size_t cut = 0;
        size_t stop_at = (size_t)((rng >> 16) % (exp_cps > 0 ? exp_cps : 1));
        Utf8Iter it;
        rhn_utf8_iter_init(&it);
        for (size_t c = 0; c < stop_at; c++) {
            uint32_t cp = 0;
            CHECK(rhn_utf8_iter_next(buf, len, &it, &cp) == ERR_OK, "dense iter");
        }
        cut = it.pos;
        if (cut + 3 <= len) {
            buf[cut] = 0xed; buf[cut + 1] = 0xa0; buf[cut + 2] = 0x80; // surrogate at cut
            if (expect_invalid(buf, len, ERR_SURROGATE, cut, "dense injected surrogate")) return 1;
        }
    }
    return 0;
}

int main(void) {
    if (test_all_unicode_codepoints() != 0) return 1;
    if (test_rfc3629_boundaries_and_alignments() != 0) return 1;
    if (test_dense_multibyte_oracle() != 0) return 1;
    if (test_utf16_simd_and_errors() != 0) return 1;
    if (test_checked_exports_wrappers() != 0) return 1;
    printf("PASS utf8.simd: %zu assertions passed (all 1,114,112 codepoints + RFC 3629 alignments + AVX2/SIMD16 dense oracle + UTF-16LE/BE + checked exports)\n",
           g_checks);
    bench_utf8_sanity();
    return 0;
}
