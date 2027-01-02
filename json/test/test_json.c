/*
 * Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

#include "rhenium_json.h"
#include "rhenium_json_constants.h"

#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_failures++; \
    } \
} while (0)

#define CHECK_EQ_U64(a, b) do { \
    uint64_t _va = (uint64_t)(a); \
    uint64_t _vb = (uint64_t)(b); \
    if (_va != _vb) { \
        fprintf(stderr, "FAIL %s:%d: %s (%llu) != %s (%llu)\n", \
                __FILE__, __LINE__, #a, (unsigned long long)_va, #b, (unsigned long long)_vb); \
        g_failures++; \
    } \
} while (0)

typedef struct {
    uint32_t rc;
    JsonParseInfo info;
    JsonToken* tokens;
    size_t tok_count;
    uint8_t* pool;
    size_t pool_len;
} GuardedParse;

static void guarded_parse_free(GuardedParse* gp) {
    free(gp->tokens);
    free(gp->pool);
    gp->tokens = NULL;
    gp->pool = NULL;
}

static GuardedParse raw_parse_guarded(
    const uint8_t* input,
    size_t input_len,
    size_t tok_cap,
    size_t pool_cap,
    uint32_t max_depth
) {
    GuardedParse out;
    memset(&out, 0, sizeof(out));

    const size_t kGuard = 4;
    JsonToken canary = {0xDEADBEEFu, 0xCAFEBABEu, 0x1122334455667788ULL, 0x99AABBCCDDEEFF00ULL};

    JsonToken* raw_toks = (JsonToken*)malloc((tok_cap + 2 * kGuard) * sizeof(JsonToken));
    uint8_t* raw_pool = (uint8_t*)malloc(pool_cap + 2 * kGuard);
    CHECK(raw_toks != NULL && raw_pool != NULL);
    for (size_t i = 0; i < tok_cap + 2 * kGuard; ++i) {
        raw_toks[i] = canary;
    }
    memset(raw_pool, 0xA5, pool_cap + 2 * kGuard);

    uint8_t dummy_in = 0;
    const uint8_t* in_ptr = (input_len == 0) ? &dummy_in : input;

    memset(&out.info, 0xCC, sizeof(out.info));
    out.rc = rhn_json_parse(
        in_ptr,
        input_len,
        raw_toks + kGuard,
        tok_cap,
        raw_pool + kGuard,
        pool_cap,
        max_depth,
        &out.info
    );

    for (size_t i = 0; i < kGuard; ++i) {
        CHECK(memcmp(&raw_toks[i], &canary, sizeof(JsonToken)) == 0);
        CHECK(memcmp(&raw_toks[kGuard + tok_cap + i], &canary, sizeof(JsonToken)) == 0);
        CHECK(raw_pool[i] == 0xA5u);
        CHECK(raw_pool[kGuard + pool_cap + i] == 0xA5u);
    }
    CHECK_EQ_U64(out.info.reserved, 0);

    if (out.rc == RHN_JSON_OK) {
        out.tok_count = out.info.token_count;
        out.pool_len = out.info.string_bytes;
        if (out.tok_count > 0) {
            out.tokens = (JsonToken*)malloc(out.tok_count * sizeof(JsonToken));
            CHECK(out.tokens != NULL);
            memcpy(out.tokens, raw_toks + kGuard, out.tok_count * sizeof(JsonToken));
        }
        if (out.pool_len > 0) {
            out.pool = (uint8_t*)malloc(out.pool_len);
            CHECK(out.pool != NULL);
            memcpy(out.pool, raw_pool + kGuard, out.pool_len);
        }
    }

    free(raw_toks);
    free(raw_pool);
    return out;
}

static GuardedParse parse_alloc(const uint8_t* data, size_t len, uint32_t max_depth) {
    GuardedParse meas = raw_parse_guarded(data, len, 0, 0, max_depth);
    if (meas.rc != RHN_JSON_ERR_BUF_TOO_SMALL && meas.rc != RHN_JSON_OK) {
        return meas;
    }
    size_t tc = meas.info.token_count;
    size_t pl = meas.info.string_bytes;
    guarded_parse_free(&meas);
    return raw_parse_guarded(data, len, tc, pl, max_depth);
}

static uint32_t serialize_alloc(
    const JsonToken* toks,
    size_t ntok,
    const uint8_t* input,
    size_t input_len,
    const uint8_t* pool,
    size_t pool_len,
    uint32_t flags,
    uint8_t** out_buf,
    size_t* out_len,
    JsonWriteInfo* out_info
) {
    uint8_t d1 = 0, d2 = 0, d3 = 0;
    JsonToken dt = {0, 0, 0, 0};
    JsonWriteInfo meas;
    memset(&meas, 0xEE, sizeof(meas));
    uint32_t rc = rhn_json_serialize(
        ntok ? toks : &dt, ntok,
        input_len ? input : &d1, input_len,
        pool_len ? pool : &d2, pool_len,
        flags,
        &d3, 0,
        &meas
    );
    CHECK_EQ_U64(meas.reserved, 0);
    if (rc != RHN_JSON_ERR_BUF_TOO_SMALL && rc != RHN_JSON_OK) {
        *out_buf = NULL;
        *out_len = 0;
        if (out_info) *out_info = meas;
        return rc;
    }
    size_t cap = meas.bytes_needed;
    const size_t kGuard = 16;
    uint8_t* raw = (uint8_t*)malloc(cap + 2 * kGuard);
    CHECK(raw != NULL);
    memset(raw, 0x5A, cap + 2 * kGuard);
    JsonWriteInfo wi;
    memset(&wi, 0xDD, sizeof(wi));
    rc = rhn_json_serialize(
        ntok ? toks : &dt, ntok,
        input_len ? input : &d1, input_len,
        pool_len ? pool : &d2, pool_len,
        flags,
        raw + kGuard, cap,
        &wi
    );
    for (size_t i = 0; i < kGuard; ++i) {
        CHECK(raw[i] == 0x5Au);
        CHECK(raw[kGuard + cap + i] == 0x5Au);
    }
    CHECK_EQ_U64(wi.reserved, 0);
    if (out_info) *out_info = wi;
    if (rc == RHN_JSON_OK) {
        CHECK_EQ_U64(wi.bytes_written, cap);
        *out_buf = (uint8_t*)malloc(cap + 1);
        CHECK(*out_buf != NULL);
        if (cap > 0) memcpy(*out_buf, raw + kGuard, cap);
        (*out_buf)[cap] = '\0';
        *out_len = cap;
    } else {
        *out_buf = NULL;
        *out_len = 0;
    }
    free(raw);
    return rc;
}

static void test_abi_and_checked_exports(void) {
    CHECK_EQ_U64(sizeof(JsonToken), 24);
    CHECK_EQ_U64(sizeof(JsonParseInfo), 32);
    CHECK_EQ_U64(sizeof(JsonWriteInfo), 32);

    /* Early error initializes all JsonParseInfo fields including reserved = 0. */
    GuardedParse empty = raw_parse_guarded((const uint8_t*)"", 0, 0, 0, 64);
    CHECK_EQ_U64(empty.rc, RHN_JSON_ERR_UNEXPECTED_EOF);
    CHECK_EQ_U64(empty.info.token_count, 0);
    CHECK_EQ_U64(empty.info.string_bytes, 0);
    CHECK_EQ_U64(empty.info.error_offset, 0);
    CHECK_EQ_U64(empty.info.max_depth_seen, 0);
    CHECK_EQ_U64(empty.info.reserved, 0);
    guarded_parse_free(&empty);

    /* Serializer early error initializes all JsonWriteInfo fields. */
    JsonToken empty_tok = {0, 0, 0, 0};
    uint8_t b = 0;
    JsonWriteInfo wi;
    memset(&wi, 0xEE, sizeof(wi));
    uint32_t wrc = rhn_json_serialize(&empty_tok, 0, &b, 0, &b, 0, 0, &b, 0, &wi);
    CHECK_EQ_U64(wrc, RHN_JSON_ERR_MALFORMED_TAPE);
    CHECK_EQ_U64(wi.bytes_needed, 0);
    CHECK_EQ_U64(wi.bytes_written, 0);
    CHECK_EQ_U64(wi.error_index, 0);
    CHECK_EQ_U64(wi.error_byte, 0);
    CHECK_EQ_U64(wi.reserved, 0);

    /* Checked C ABI boundary wrappers reject NULL non-empty slices and accept valid calls. */
    JsonParseInfo pi;
    memset(&pi, 0, sizeof(pi));
    uint32_t out_rc = 0;
    CHECK(rhn_json_parse_checked(NULL, 5, &empty_tok, 1, &b, 1, 64, &pi, &out_rc) != 0);
    CHECK(rhn_json_parse_checked((const uint8_t*)"true", 4, &empty_tok, 1, &b, 1, 64, NULL, &out_rc) != 0);
    CHECK(rhn_json_parse_checked((const uint8_t*)"true", 4, &empty_tok, 1, &b, 1, 64, &pi, &out_rc) == 0);
    CHECK_EQ_U64(out_rc, RHN_JSON_OK);
    CHECK_EQ_U64(pi.token_count, 1);

    uint8_t out_s[16];
    CHECK(rhn_json_serialize_checked(NULL, 1, &b, 0, &b, 0, 0, out_s, sizeof(out_s), &wi, &out_rc) != 0);
    CHECK(rhn_json_serialize_checked(&empty_tok, 1, (const uint8_t*)"true", 4, &b, 0, 0, out_s, sizeof(out_s), &wi, &out_rc) == 0);
    CHECK_EQ_U64(out_rc, RHN_JSON_OK);
    CHECK_EQ_U64(wi.bytes_written, 4);
    CHECK(memcmp(out_s, "true", 4) == 0);
}

static void test_grammar_and_whitespace(void) {
    const char* valid_docs[] = {
        "null", "true", "false", " \t\r\n 42 \r\n\t ", "[]", "{}",
        "[null,true,false,0,-0,1,-1,\"\",[],{}]",
        "{\"a\":1,\"b\":[true,false,null],\"c\":{\"d\":\"ok\"}}"
    };
    for (size_t i = 0; i < sizeof(valid_docs) / sizeof(valid_docs[0]); ++i) {
        const uint8_t* s = (const uint8_t*)valid_docs[i];
        size_t n = strlen(valid_docs[i]);
        GuardedParse gp = parse_alloc(s, n, 64);
        CHECK_EQ_U64(gp.rc, RHN_JSON_OK);
        uint8_t* ser = NULL;
        size_t ser_len = 0;
        uint32_t wrc = serialize_alloc(gp.tokens, gp.tok_count, s, n, gp.pool, gp.pool_len, 0, &ser, &ser_len, NULL);
        CHECK_EQ_U64(wrc, RHN_JSON_OK);
        /* Round-trip re-parse must produce identical serialization. */
        GuardedParse gp2 = parse_alloc(ser, ser_len, 64);
        CHECK_EQ_U64(gp2.rc, RHN_JSON_OK);
        uint8_t* ser2 = NULL;
        size_t ser2_len = 0;
        CHECK_EQ_U64(serialize_alloc(gp2.tokens, gp2.tok_count, ser, ser_len, gp2.pool, gp2.pool_len, 0, &ser2, &ser2_len, NULL), RHN_JSON_OK);
        CHECK_EQ_U64(ser_len, ser2_len);
        CHECK(memcmp(ser, ser2, ser_len) == 0);
        free(ser);
        free(ser2);
        guarded_parse_free(&gp);
        guarded_parse_free(&gp2);
    }

    struct { const char* doc; size_t len; uint32_t rc; size_t off; } bad_docs[] = {
        { "\v1", 2, RHN_JSON_ERR_UNEXPECTED_TOKEN, 0 },
        { "\f1", 2, RHN_JSON_ERR_UNEXPECTED_TOKEN, 0 },
        { "\xEF\xBB\xBF" "1", 4, RHN_JSON_ERR_UNEXPECTED_TOKEN, 0 },
        { "1\0", 2, RHN_JSON_ERR_TRAILING_DATA, 1 },
        { "", 0, RHN_JSON_ERR_UNEXPECTED_EOF, 0 },
        { "   \t\r\n ", 7, RHN_JSON_ERR_UNEXPECTED_EOF, 7 },
        { "[1,]", 4, RHN_JSON_ERR_UNEXPECTED_TOKEN, 3 },
        { "[,1]", 4, RHN_JSON_ERR_UNEXPECTED_TOKEN, 1 },
        { "[1,,2]", 6, RHN_JSON_ERR_UNEXPECTED_TOKEN, 3 },
        { "{\"a\":1,}", 8, RHN_JSON_ERR_UNEXPECTED_TOKEN, 7 },
        { "{,\"a\":1}", 8, RHN_JSON_ERR_UNEXPECTED_TOKEN, 1 },
        { "{\"a\" 1}", 7, RHN_JSON_ERR_UNEXPECTED_TOKEN, 5 },
        { "{1:2}", 5, RHN_JSON_ERR_UNEXPECTED_TOKEN, 1 },
        { "[1}", 3, RHN_JSON_ERR_UNEXPECTED_TOKEN, 2 },
        { "{\"a\":1]", 7, RHN_JSON_ERR_UNEXPECTED_TOKEN, 6 },
        { "[1,2", 4, RHN_JSON_ERR_UNEXPECTED_EOF, 4 },
        { "{\"a\":1", 6, RHN_JSON_ERR_UNEXPECTED_EOF, 6 },
        { "true false", 10, RHN_JSON_ERR_TRAILING_DATA, 5 },
        { "truefalse", 9, RHN_JSON_ERR_TRAILING_DATA, 4 },
        { "tru", 3, RHN_JSON_ERR_UNEXPECTED_EOF, 3 },
        { "fals", 4, RHN_JSON_ERR_UNEXPECTED_EOF, 4 },
        { "nul", 3, RHN_JSON_ERR_UNEXPECTED_EOF, 3 },
        { "123 456", 7, RHN_JSON_ERR_TRAILING_DATA, 4 },
    };
    for (size_t i = 0; i < sizeof(bad_docs) / sizeof(bad_docs[0]); ++i) {
        /* Test short (portable) and >= 64B leading-whitespace padded (AVX2 replay) forms. */
        GuardedParse gp = raw_parse_guarded((const uint8_t*)bad_docs[i].doc, bad_docs[i].len, 32, 32, 64);
        CHECK_EQ_U64(gp.rc, bad_docs[i].rc);
        CHECK_EQ_U64(gp.info.error_offset, bad_docs[i].off);
        guarded_parse_free(&gp);

        size_t pad = 72;
        uint8_t* padded = (uint8_t*)malloc(pad + bad_docs[i].len);
        CHECK(padded != NULL);
        if (padded != NULL) {
            memset(padded, ' ', pad);
            if (bad_docs[i].len > 0) memcpy(padded + pad, bad_docs[i].doc, bad_docs[i].len);
            GuardedParse gp2 = raw_parse_guarded(padded, pad + bad_docs[i].len, 32, 32, 64);
            CHECK_EQ_U64(gp2.rc, bad_docs[i].rc);
            CHECK_EQ_U64(gp2.info.error_offset, pad + bad_docs[i].off);
            guarded_parse_free(&gp2);
            free(padded);
        }
    }
}

static void test_numbers_exact_boundaries(void) {
    /* Combined >= 64B document exercising BOTH AVX2 and portable integer/float classification. */
    const char* doc =
        "[0,-0,-9223372036854775808,9223372036854775807,9223372036854775808,"
        "18446744073709551615,18446744073709551616,-9223372036854775809,"
        "-0.0,1e-308,3.141592653589793,123456789,999999999999999999]";
    size_t len = strlen(doc);
    CHECK(len > 64);
    GuardedParse gp = parse_alloc((const uint8_t*)doc, len, 64);
    CHECK_EQ_U64(gp.rc, RHN_JSON_OK);
    CHECK_EQ_U64(gp.tok_count, 15);
    if (gp.rc == RHN_JSON_OK && gp.tok_count == 15 && gp.tokens != NULL) {
        CHECK_EQ_U64(gp.tokens[0].tag, RHN_JSON_TOK_ARRAY_BEGIN);
        CHECK_EQ_U64(gp.tokens[1].tag, RHN_JSON_TOK_INT);   CHECK_EQ_U64(gp.tokens[1].a, 0ULL);
        CHECK_EQ_U64(gp.tokens[2].tag, RHN_JSON_TOK_INT);   CHECK_EQ_U64(gp.tokens[2].a, 0ULL);
        CHECK_EQ_U64(gp.tokens[3].tag, RHN_JSON_TOK_INT);   CHECK_EQ_U64(gp.tokens[3].a, (uint64_t)INT64_MIN);
        CHECK_EQ_U64(gp.tokens[4].tag, RHN_JSON_TOK_INT);   CHECK_EQ_U64(gp.tokens[4].a, (uint64_t)INT64_MAX);
        CHECK_EQ_U64(gp.tokens[5].tag, RHN_JSON_TOK_UINT);  CHECK_EQ_U64(gp.tokens[5].a, 9223372036854775808ULL);
        CHECK_EQ_U64(gp.tokens[6].tag, RHN_JSON_TOK_UINT);  CHECK_EQ_U64(gp.tokens[6].a, UINT64_MAX);
        CHECK_EQ_U64(gp.tokens[7].tag, RHN_JSON_TOK_FLOAT); CHECK_EQ_U64(gp.tokens[7].flags, RHN_JSON_SRC_INPUT);
        CHECK_EQ_U64(gp.tokens[8].tag, RHN_JSON_TOK_FLOAT); CHECK_EQ_U64(gp.tokens[8].flags, RHN_JSON_SRC_INPUT);
        CHECK_EQ_U64(gp.tokens[9].tag, RHN_JSON_TOK_FLOAT);
        CHECK_EQ_U64(gp.tokens[10].tag, RHN_JSON_TOK_FLOAT);
        CHECK_EQ_U64(gp.tokens[11].tag, RHN_JSON_TOK_FLOAT);
        CHECK_EQ_U64(gp.tokens[12].tag, RHN_JSON_TOK_INT);  CHECK_EQ_U64(gp.tokens[12].a, 123456789ULL);
        CHECK_EQ_U64(gp.tokens[13].tag, RHN_JSON_TOK_INT);  CHECK_EQ_U64(gp.tokens[13].a, 999999999999999999ULL);
        CHECK_EQ_U64(gp.tokens[14].tag, RHN_JSON_TOK_ARRAY_END);

        uint8_t* ser = NULL;
        size_t ser_len = 0;
        CHECK_EQ_U64(serialize_alloc(gp.tokens, gp.tok_count, (const uint8_t*)doc, len, gp.pool, gp.pool_len, 0, &ser, &ser_len, NULL), RHN_JSON_OK);
        /* `-0` canonicalizes to `0`; all other numbers round-trip identically. */
        const char* expect =
            "[0,0,-9223372036854775808,9223372036854775807,9223372036854775808,"
            "18446744073709551615,18446744073709551616,-9223372036854775809,"
            "-0.0,1e-308,3.141592653589793,123456789,999999999999999999]";
        CHECK_EQ_U64(ser_len, strlen(expect));
        if (ser != NULL && ser_len == strlen(expect)) {
            CHECK(memcmp(ser, expect, ser_len) == 0);
        }
        free(ser);
    }
    guarded_parse_free(&gp);

    const char* bad_nums[] = {
        "00", "01", "-01", "+1", "-", "1.", ".5", "1e", "1e+", "1e-", "NaN", "Infinity", "-Infinity", "0x10"
    };
    for (size_t i = 0; i < sizeof(bad_nums) / sizeof(bad_nums[0]); ++i) {
        size_t blen = strlen(bad_nums[i]);
        GuardedParse bg = raw_parse_guarded((const uint8_t*)bad_nums[i], blen, 8, 8, 64);
        CHECK(bg.rc != RHN_JSON_OK);
        size_t expected_off = bg.info.error_offset;
        uint32_t expected_rc = bg.rc;
        guarded_parse_free(&bg);

        size_t pad = 72;
        uint8_t* padded = (uint8_t*)malloc(pad + blen);
        CHECK(padded != NULL);
        if (padded != NULL) {
            memset(padded, ' ', pad);
            memcpy(padded + pad, bad_nums[i], blen);
            GuardedParse bg2 = raw_parse_guarded(padded, pad + blen, 8, 8, 64);
            CHECK_EQ_U64(bg2.rc, expected_rc);
            CHECK_EQ_U64(bg2.info.error_offset, pad + expected_off);
            guarded_parse_free(&bg2);
            free(padded);
        }
    }
}

static void test_unicode_escapes_and_chunk_boundaries(void) {
    /* All 8 simple escapes, embedded NUL, surrogates, raw 0x7F. */
    const char* s1 = "\"\\\"\\\\\\/\\b\\f\\n\\r\\t\"";
    GuardedParse g1 = parse_alloc((const uint8_t*)s1, strlen(s1), 64);
    CHECK_EQ_U64(g1.rc, RHN_JSON_OK);
    CHECK_EQ_U64(g1.pool_len, 8);
    CHECK(memcmp(g1.pool, "\"\\/\b\f\n\r\t", 8) == 0);
    guarded_parse_free(&g1);

    const char* s_nul = "\"a\\u0000b\"";
    GuardedParse g_nul = parse_alloc((const uint8_t*)s_nul, strlen(s_nul), 64);
    CHECK_EQ_U64(g_nul.rc, RHN_JSON_OK);
    CHECK_EQ_U64(g_nul.pool_len, 3);
    CHECK(g_nul.pool[0] == 'a' && g_nul.pool[1] == 0 && g_nul.pool[2] == 'b');
    uint8_t* ser_nul = NULL;
    size_t ser_nul_len = 0;
    CHECK_EQ_U64(serialize_alloc(g_nul.tokens, g_nul.tok_count, (const uint8_t*)s_nul, strlen(s_nul), g_nul.pool, g_nul.pool_len, 0, &ser_nul, &ser_nul_len, NULL), RHN_JSON_OK);
    CHECK_EQ_U64(ser_nul_len, strlen(s_nul));
    CHECK(memcmp(ser_nul, s_nul, ser_nul_len) == 0);
    free(ser_nul);
    guarded_parse_free(&g_nul);

    /* Surrogate pairs & BMP escapes, both short and straddling 64-byte chunk boundary. */
    for (size_t pad = 0; pad <= 70; pad += 7) {
        char buf[256];
        buf[0] = '"';
        memset(buf + 1, 'x', pad);
        const char* tail = "\\uD83D\\uDE00\\uD800\\uDC00\\uDBFF\\uDFFF\\u00E9\\u4E2D\"";
        size_t tlen = strlen(tail);
        memcpy(buf + 1 + pad, tail, tlen);
        size_t total = 1 + pad + tlen;
        GuardedParse gs = parse_alloc((const uint8_t*)buf, total, 64);
        CHECK_EQ_U64(gs.rc, RHN_JSON_OK);
        CHECK_EQ_U64(gs.tok_count, 1);
        if (gs.rc == RHN_JSON_OK && gs.tok_count == 1 && gs.tokens != NULL) {
            CHECK_EQ_U64(gs.tokens[0].flags, RHN_JSON_SRC_POOL);
        }
        const uint8_t expect_tail[] = {
            0xF0, 0x9F, 0x98, 0x80,
            0xF0, 0x90, 0x80, 0x80,
            0xF4, 0x8F, 0xBF, 0xBF,
            0xC3, 0xA9,
            0xE4, 0xB8, 0xAD
        };
        CHECK_EQ_U64(gs.pool_len, pad + sizeof(expect_tail));
        if (gs.pool != NULL && gs.pool_len == pad + sizeof(expect_tail)) {
            CHECK(memcmp(gs.pool + pad, expect_tail, sizeof(expect_tail)) == 0);
        }
        guarded_parse_free(&gs);
    }

    /* Raw 0x7F accepted; all 32 control bytes 0x00..0x1F rejected with exact offset (short & >64B). */
    const uint8_t del_doc[3] = {'"', 0x7Fu, '"'};
    GuardedParse gdel = parse_alloc(del_doc, 3, 64);
    CHECK_EQ_U64(gdel.rc, RHN_JSON_OK);
    guarded_parse_free(&gdel);

    for (int c = 0; c < 0x20; ++c) {
        uint8_t s[3] = {'"', (uint8_t)c, '"'};
        GuardedParse gc = raw_parse_guarded(s, 3, 8, 8, 64);
        CHECK_EQ_U64(gc.rc, RHN_JSON_ERR_UNESCAPED_CONTROL);
        CHECK_EQ_U64(gc.info.error_offset, 1);
        guarded_parse_free(&gc);

        uint8_t big[96];
        big[0] = '"';
        memset(big + 1, 'a', 63);
        big[64] = (uint8_t)c;
        memset(big + 65, 'b', 30);
        big[95] = '"';
        GuardedParse gb = raw_parse_guarded(big, sizeof(big), 8, 96, 64);
        CHECK_EQ_U64(gb.rc, RHN_JSON_ERR_UNESCAPED_CONTROL);
        CHECK_EQ_U64(gb.info.error_offset, 64);
        guarded_parse_free(&gb);
    }

    /* Invalid escapes & surrogates (short + straddling offset 62..68). */
    const char* bad_esc[] = { "\"\\a\"", "\"\\x41\"", "\"\\u123\"", "\"\\u123G\"", "\"\\uD83D\\uGGGG\"" };
    for (size_t i = 0; i < sizeof(bad_esc) / sizeof(bad_esc[0]); ++i) {
        GuardedParse ge = raw_parse_guarded((const uint8_t*)bad_esc[i], strlen(bad_esc[i]), 8, 32, 64);
        CHECK_EQ_U64(ge.rc, RHN_JSON_ERR_INVALID_ESCAPE);
        guarded_parse_free(&ge);
    }
    const char* bad_sur[] = {
        "\"\\uD800\"", "\"\\uD800a\"", "\"\\uD800\\n\"", "\"\\uD800\\u0041\"", "\"\\uDC00\"", "\"\\uDC00\\uD800\""
    };
    for (size_t i = 0; i < sizeof(bad_sur) / sizeof(bad_sur[0]); ++i) {
        GuardedParse gs = raw_parse_guarded((const uint8_t*)bad_sur[i], strlen(bad_sur[i]), 8, 32, 64);
        CHECK_EQ_U64(gs.rc, RHN_JSON_ERR_INVALID_SURROGATE);
        guarded_parse_free(&gs);
    }
    /* Lone high surrogate straddling 64-byte boundary. */
    for (size_t pos = 58; pos <= 66; ++pos) {
        char buf[128];
        buf[0] = '"';
        memset(buf + 1, 'z', pos - 1);
        memcpy(buf + pos, "\\uD800\\u0041", 12);
        memset(buf + pos + 12, 'y', 20);
        buf[pos + 32] = '"';
        GuardedParse gs = raw_parse_guarded((const uint8_t*)buf, pos + 33, 8, 128, 64);
        CHECK_EQ_U64(gs.rc, RHN_JSON_ERR_INVALID_SURROGATE);
        CHECK_EQ_U64(gs.info.error_offset, pos);
        guarded_parse_free(&gs);
    }

    /* Invalid UTF-8 sequences (short AND straddling 64-byte chunk boundary). */
    struct { const uint8_t bytes[4]; size_t n; } bad_u8[] = {
        { {0x80}, 1 },
        { {0xC0, 0xAF}, 2 },
        { {0xED, 0xA0, 0x80}, 3 },
        { {0xF4, 0x90, 0x80, 0x80}, 4 },
        { {0xE1, 0x80}, 2 },
        { {0xF0, 0x80, 0x80, 0x80}, 4 },
    };
    for (size_t i = 0; i < sizeof(bad_u8) / sizeof(bad_u8[0]); ++i) {
        for (size_t pos = 1; pos <= 66; pos = (pos == 1 ? 61 : pos + 1)) {
            uint8_t buf[128];
            buf[0] = '"';
            if (pos > 1) memset(buf + 1, 'a', pos - 1);
            memcpy(buf + pos, bad_u8[i].bytes, bad_u8[i].n);
            size_t tail_off = pos + bad_u8[i].n;
            if (pos > 1) {
                memset(buf + tail_off, 'b', 20);
                tail_off += 20;
            }
            buf[tail_off] = '"';
            GuardedParse gu = raw_parse_guarded(buf, tail_off + 1, 8, 128, 64);
            CHECK_EQ_U64(gu.rc, RHN_JSON_ERR_INVALID_UTF8);
            CHECK_EQ_U64(gu.info.error_offset, pos);
            guarded_parse_free(&gu);
        }
    }

    /* Strict vs Unicode 16.0 Chapter 3 D93b maximal-subpart U+FFFD replacement on serialize. */
    struct { const char* raw; size_t raw_len; const char* expect; uint32_t err_byte; } d93b[] = {
        { "\x80", 1, "\"\xEF\xBF\xBD\"", 0 },
        { "\xC0\xAF", 2, "\"\xEF\xBF\xBD\xEF\xBF\xBD\"", 0 },
        { "\xE1\x80", 2, "\"\xEF\xBF\xBD\"", 0 },
        { "\xE1\x80" "A", 3, "\"\xEF\xBF\xBD" "A\"", 0 },
        { "\xED\xA0\x80", 3, "\"\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD\"", 0 },
        { "\xF0\x90\x80", 3, "\"\xEF\xBF\xBD\"", 0 },
        { "\xF0\x90\x80" "A", 4, "\"\xEF\xBF\xBD" "A\"", 0 },
        { "ok\xFF!", 4, "\"ok\xEF\xBF\xBD!\"", 2 },
    };
    for (size_t i = 0; i < sizeof(d93b) / sizeof(d93b[0]); ++i) {
        JsonToken tok = { RHN_JSON_TOK_STRING, RHN_JSON_SRC_POOL, 0, d93b[i].raw_len };
        uint8_t* out_strict = NULL;
        size_t len_strict = 0;
        JsonWriteInfo wi_s;
        uint32_t rc_s = serialize_alloc(&tok, 1, NULL, 0, (const uint8_t*)d93b[i].raw, d93b[i].raw_len,
                                        RHN_JSON_WRITE_STRICT_UTF8, &out_strict, &len_strict, &wi_s);
        CHECK_EQ_U64(rc_s, RHN_JSON_ERR_INVALID_UTF8);
        CHECK_EQ_U64(wi_s.error_index, 0);
        CHECK_EQ_U64(wi_s.error_byte, d93b[i].err_byte);

        uint8_t* out_rep = NULL;
        size_t len_rep = 0;
        uint32_t rc_r = serialize_alloc(&tok, 1, NULL, 0, (const uint8_t*)d93b[i].raw, d93b[i].raw_len,
                                        RHN_JSON_WRITE_REPLACE_INVALID_UTF8, &out_rep, &len_rep, NULL);
        CHECK_EQ_U64(rc_r, RHN_JSON_OK);
        CHECK_EQ_U64(len_rep, strlen(d93b[i].expect));
        CHECK(memcmp(out_rep, d93b[i].expect, len_rep) == 0);
        free(out_rep);
    }
}

static void test_depth_retry_and_malformed_tape(void) {
    /* Depth 64 accepted, depth 65 rejected at exact offset 64. */
    char arr64[129];
    memset(arr64, '[', 64);
    memset(arr64 + 64, ']', 64);
    arr64[128] = '\0';
    GuardedParse g64 = parse_alloc((const uint8_t*)arr64, 128, 64);
    CHECK_EQ_U64(g64.rc, RHN_JSON_OK);
    CHECK_EQ_U64(g64.info.max_depth_seen, 64);
    uint8_t* s64 = NULL;
    size_t s64_len = 0;
    CHECK_EQ_U64(serialize_alloc(g64.tokens, g64.tok_count, (const uint8_t*)arr64, 128, g64.pool, g64.pool_len, 0, &s64, &s64_len, NULL), RHN_JSON_OK);
    CHECK_EQ_U64(s64_len, 128);
    CHECK(memcmp(s64, arr64, 128) == 0);
    free(s64);
    guarded_parse_free(&g64);

    char arr65[131];
    memset(arr65, '[', 65);
    memset(arr65 + 65, ']', 65);
    arr65[130] = '\0';
    GuardedParse g65 = raw_parse_guarded((const uint8_t*)arr65, 130, 256, 64, 64);
    CHECK_EQ_U64(g65.rc, RHN_JSON_ERR_DEPTH_LIMIT);
    CHECK_EQ_U64(g65.info.error_offset, 64);
    guarded_parse_free(&g65);

    /* Custom max_depth=3, max_depth=0 (defaults to 64), max_depth=999 (clamps to 64). */
    GuardedParse gd3_ok = parse_alloc((const uint8_t*)"[[[]]]", 6, 3);
    CHECK_EQ_U64(gd3_ok.rc, RHN_JSON_OK);
    guarded_parse_free(&gd3_ok);
    GuardedParse gd3_bad = raw_parse_guarded((const uint8_t*)"[[[[]]]]", 8, 16, 16, 3);
    CHECK_EQ_U64(gd3_bad.rc, RHN_JSON_ERR_DEPTH_LIMIT);
    CHECK_EQ_U64(gd3_bad.info.error_offset, 3);
    guarded_parse_free(&gd3_bad);
    GuardedParse gd0 = parse_alloc((const uint8_t*)arr64, 128, 0);
    CHECK_EQ_U64(gd0.rc, RHN_JSON_OK);
    guarded_parse_free(&gd0);
    GuardedParse gd999 = raw_parse_guarded((const uint8_t*)arr65, 130, 256, 64, 999);
    CHECK_EQ_U64(gd999.rc, RHN_JSON_ERR_DEPTH_LIMIT);
    guarded_parse_free(&gd999);

    /* 0-cap and 1-short measurement/retry equivalence (on >64B document exercising AVX2). */
    const char* sample =
        "{\"id\":1,\"\\u0069d\":null,\"arr\":[1,\"hello\\nworld\",\"\\uD83D\\uDE00\","
        "{\"z\":true,\"a\":false,\"long\":\"0123456789abcdef0123456789abcdef\"}]}";
    size_t slen = strlen(sample);
    CHECK(slen > 64);
    GuardedParse meas = raw_parse_guarded((const uint8_t*)sample, slen, 0, 0, 64);
    CHECK_EQ_U64(meas.rc, RHN_JSON_ERR_BUF_TOO_SMALL);
    CHECK(meas.info.token_count > 0 && meas.info.string_bytes > 0);
    GuardedParse st = raw_parse_guarded((const uint8_t*)sample, slen, meas.info.token_count - 1, meas.info.string_bytes, 64);
    CHECK_EQ_U64(st.rc, RHN_JSON_ERR_BUF_TOO_SMALL);
    CHECK_EQ_U64(st.info.token_count, meas.info.token_count);
    CHECK_EQ_U64(st.info.string_bytes, meas.info.string_bytes);
    GuardedParse sp = raw_parse_guarded((const uint8_t*)sample, slen, meas.info.token_count, meas.info.string_bytes - 1, 64);
    CHECK_EQ_U64(sp.rc, RHN_JSON_ERR_BUF_TOO_SMALL);
    CHECK_EQ_U64(sp.info.token_count, meas.info.token_count);
    CHECK_EQ_U64(sp.info.string_bytes, meas.info.string_bytes);
    GuardedParse exact = raw_parse_guarded((const uint8_t*)sample, slen, meas.info.token_count, meas.info.string_bytes, 64);
    CHECK_EQ_U64(exact.rc, RHN_JSON_OK);

    /* Syntax error AFTER buffer shortage still reports syntax error (short portable AND >= 64B AVX2). */
    const char* err_after = "[\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"b\\nc\",\"d\\ne\",INVALID]";
    GuardedParse ea = raw_parse_guarded((const uint8_t*)err_after, strlen(err_after), 1, 1, 64);
    CHECK_EQ_U64(ea.rc, RHN_JSON_ERR_UNEXPECTED_TOKEN);
    guarded_parse_free(&ea);
    const char* err_after_long =
        "[\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"b\\nc\",\"d\\ne\",INVALID]";
    CHECK(strlen(err_after_long) > 64);
    GuardedParse eal = raw_parse_guarded((const uint8_t*)err_after_long, strlen(err_after_long), 1, 1, 64);
    CHECK_EQ_U64(eal.rc, RHN_JSON_ERR_UNEXPECTED_TOKEN);
    guarded_parse_free(&eal);
    guarded_parse_free(&meas);
    guarded_parse_free(&st);
    guarded_parse_free(&sp);
    guarded_parse_free(&exact);

    /* Malformed tape & invalid float lexeme rejection. */
    uint8_t d = 0, out_b[64];
    JsonWriteInfo wi;
    JsonToken bad_flag = { RHN_JSON_TOK_NULL, 0, 0, 0 };
    CHECK_EQ_U64(rhn_json_serialize(&bad_flag, 1, &d, 0, &d, 0, 2, out_b, sizeof(out_b), &wi), RHN_JSON_ERR_MALFORMED_TAPE);
    JsonToken bad_tag = { 99, 0, 0, 0 };
    CHECK_EQ_U64(rhn_json_serialize(&bad_tag, 1, &d, 0, &d, 0, 0, out_b, sizeof(out_b), &wi), RHN_JSON_ERR_MALFORMED_TAPE);
    JsonToken bad_uint = { RHN_JSON_TOK_UINT, 0, 42, 0 };
    CHECK_EQ_U64(rhn_json_serialize(&bad_uint, 1, &d, 0, &d, 0, 0, out_b, sizeof(out_b), &wi), RHN_JSON_ERR_MALFORMED_TAPE);
    JsonToken oob_str = { RHN_JSON_TOK_STRING, RHN_JSON_SRC_POOL, 0, 5 };
    CHECK_EQ_U64(rhn_json_serialize(&oob_str, 1, &d, 0, (const uint8_t*)"abc", 3, 0, out_b, sizeof(out_b), &wi), RHN_JSON_ERR_MALFORMED_TAPE);
    const char* invalid_floats[] = { "1, \"x\":2", "NaN", "01", " 1.0 ", "-1e" };
    for (size_t i = 0; i < sizeof(invalid_floats) / sizeof(invalid_floats[0]); ++i) {
        JsonToken ft = { RHN_JSON_TOK_FLOAT, RHN_JSON_SRC_POOL, 0, strlen(invalid_floats[i]) };
        CHECK_EQ_U64(rhn_json_serialize(&ft, 1, &d, 0, (const uint8_t*)invalid_floats[i], strlen(invalid_floats[i]), 0, out_b, sizeof(out_b), &wi),
                     RHN_JSON_ERR_MALFORMED_TAPE);
    }
}

static void test_large_multichunk_simd_roundtrip(void) {
    /* Build a >32 KiB document combining GeoJSON coord rings, indented objects, long escaped markdown,
     * and multi-script UTF-8 (Japanese/Arabic/Emoji) to stress Stage 1, Stage 2, ring fast path, and serializer. */
    size_t cap = 128 * 1024;
    char* doc = (char*)malloc(cap);
    CHECK(doc != NULL);
    size_t n = 0;
    n += (size_t)snprintf(doc + n, cap - n, "{\"type\":\"FeatureCollection\",\"coords\":[[");
    for (int i = 0; i < 200; ++i) {
        if (i > 0) doc[n++] = ',';
        if (i % 2 == 0) {
            n += (size_t)snprintf(doc + n, cap - n, "[-65.%015d,43.%015d]", 613616000 + i, 420273000 + i);
        } else {
            n += (size_t)snprintf(doc + n, cap - n, "[-110.%014d,45.%015d]", 12345600 + i, 987654000 + i);
        }
    }
    n += (size_t)snprintf(doc + n, cap - n, "]],\n  \"records\": [\n");
    for (int i = 0; i < 60; ++i) {
        if (i > 0) n += (size_t)snprintf(doc + n, cap - n, ",\n");
        n += (size_t)snprintf(
            doc + n, cap - n,
            "    {\n"
            "      \"id\": %d,\n"
            "      \"big_u64\": 18446744073709551615,\n"
            "      \"neg\": %d,\n"
            "      \"flag\": %s,\n"
            "      \"empty\": null,\n"
            "      \"utf8\": \"日本語テスト العربية 😀🚀 #%d\",\n"
            "      \"escaped\": \"line1\\nline2\\r\\n\\\"quoted\\\"\\\\slash\\t\\u00E9\\uD83D\\uDE00 "
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\nend\"\n"
            "    }",
            100000000 + i,
            -500000 - i,
            (i & 1) ? "true" : "false",
            i
        );
    }
    n += (size_t)snprintf(doc + n, cap - n, "\n  ]\n}\n");
    CHECK(n > 16384);

    GuardedParse gp1 = parse_alloc((const uint8_t*)doc, n, 64);
    CHECK_EQ_U64(gp1.rc, RHN_JSON_OK);
    CHECK(gp1.tok_count > 1000);
    CHECK(gp1.pool_len > 2000);

    uint8_t* ser1 = NULL;
    size_t ser1_len = 0;
    CHECK_EQ_U64(serialize_alloc(gp1.tokens, gp1.tok_count, (const uint8_t*)doc, n, gp1.pool, gp1.pool_len,
                                 RHN_JSON_WRITE_STRICT_UTF8, &ser1, &ser1_len, NULL), RHN_JSON_OK);

    /* Also verify direct serialization with spare output headroom (exercising 40-byte pair fast path). */
    size_t spare_cap = ser1_len + 128;
    uint8_t* spare_out = (uint8_t*)malloc(spare_cap);
    CHECK(spare_out != NULL);
    if (spare_out != NULL && ser1 != NULL) {
        JsonWriteInfo wi_spare;
        memset(&wi_spare, 0xCC, sizeof(wi_spare));
        uint32_t rc_spare = rhn_json_serialize(
            gp1.tokens, gp1.tok_count, (const uint8_t*)doc, n, gp1.pool, gp1.pool_len,
            RHN_JSON_WRITE_STRICT_UTF8, spare_out, spare_cap, &wi_spare
        );
        CHECK_EQ_U64(rc_spare, RHN_JSON_OK);
        CHECK_EQ_U64(wi_spare.bytes_written, ser1_len);
        CHECK_EQ_U64(wi_spare.bytes_needed, ser1_len);
        CHECK_EQ_U64(wi_spare.reserved, 0);
        CHECK(memcmp(spare_out, ser1, ser1_len) == 0);
        free(spare_out);
    }

    GuardedParse gp2 = parse_alloc(ser1, ser1_len, 64);
    CHECK_EQ_U64(gp2.rc, RHN_JSON_OK);
    CHECK_EQ_U64(gp2.tok_count, gp1.tok_count);

    uint8_t* ser2 = NULL;
    size_t ser2_len = 0;
    CHECK_EQ_U64(serialize_alloc(gp2.tokens, gp2.tok_count, ser1, ser1_len, gp2.pool, gp2.pool_len,
                                 RHN_JSON_WRITE_STRICT_UTF8, &ser2, &ser2_len, NULL), RHN_JSON_OK);
    CHECK_EQ_U64(ser1_len, ser2_len);
    CHECK(memcmp(ser1, ser2, ser1_len) == 0);

    free(ser1);
    free(ser2);
    guarded_parse_free(&gp1);
    guarded_parse_free(&gp2);
    free(doc);
}

int main(void) {
    test_abi_and_checked_exports();
    test_grammar_and_whitespace();
    test_numbers_exact_boundaries();
    test_unicode_escapes_and_chunk_boundaries();
    test_depth_retry_and_malformed_tape();
    test_large_multichunk_simd_roundtrip();

    if (g_failures != 0) {
        fprintf(stderr, "FAILED: %d check(s) failed\n", g_failures);
        return 1;
    }
    printf("PASS: all verified SIMD json tests passed\n");
    return 0;
}
