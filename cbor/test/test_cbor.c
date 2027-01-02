// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cbor_codec.h"

#define ERR_OK                     0
#define ERR_INVALID_ARG            (-1)
#define ERR_OUTPUT_TOO_SMALL       (-2)
#define ERR_UNEXPECTED_EOF         (-3)
#define ERR_TRAILING_DATA          (-4)
#define ERR_DEPTH_LIMIT            (-5)
#define ERR_MALFORMED_HEAD         (-6)
#define ERR_MALFORMED_SIMPLE       (-7)
#define ERR_UNEXPECTED_BREAK       (-8)
#define ERR_INVALID_CHUNK          (-9)
#define ERR_INVALID_UTF8           (-10)
#define ERR_NON_CANONICAL          (-11)
#define ERR_INDEF_IN_DETERMINISTIC (-12)
#define ERR_DUPLICATE_MAP_KEY      (-13)
#define ERR_UNSORTED_MAP_KEY       (-14)
#define ERR_NO_VALUE               (-15)
#define ERR_INT_OVERFLOW           (-16)

#define CBOR_FLAG_PREFERRED     1u
#define CBOR_FLAG_SORTED_KEYS   2u
#define CBOR_FLAG_DETERMINISTIC 3u
#define CBOR_FLAG_CANONICAL     3u
#define CBOR_FLAG_SEQUENCE      4u

#define EV_EOF          0u
#define EV_UINT         1u
#define EV_NEGINT       2u
#define EV_BYTES        3u
#define EV_BYTES_BEGIN  4u
#define EV_BYTES_END    5u
#define EV_TEXT         6u
#define EV_TEXT_BEGIN   7u
#define EV_TEXT_END     8u
#define EV_ARRAY_BEGIN  9u
#define EV_ARRAY_END    10u
#define EV_MAP_BEGIN    11u
#define EV_MAP_END      12u
#define EV_TAG          13u
#define EV_BOOL         14u
#define EV_NULL         15u
#define EV_UNDEFINED    16u
#define EV_SIMPLE       17u
#define EV_FLOAT        18u
#define EV_ERROR        19u

#define FLAG_INDEF      1u
#define FLAG_CHUNK      2u
#define FLAG_FLOAT16    4u
#define FLAG_FLOAT32    8u
#define FLAG_FLOAT64    16u
#define FLAG_BOOL_TRUE  32u
#define FLAG_MAP_KEY    64u

static uint64_t g_checks = 0;

#define CHECK(cond, msg) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
        return 1; \
    } \
} while (0)

static int hex_nib(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t from_hex(const char *s, uint8_t *out, size_t max_out) {
    size_t n = 0;
    while (*s) {
        if (*s == ' ' || *s == '\n') { s++; continue; }
        int hi = hex_nib(s[0]);
        int lo = hex_nib(s[1]);
        if (hi < 0 || lo < 0 || n >= max_out) {
            fprintf(stderr, "INTERNAL: bad hex literal\n");
            exit(2);
        }
        out[n++] = (uint8_t)((hi << 4) | lo);
        s += 2;
    }
    return n;
}

static uint64_t dbl_bits(double d) {
    uint64_t u = 0;
    memcpy(&u, &d, 8);
    return u;
}

static double bits_dbl(uint64_t u) {
    double d = 0.0;
    memcpy(&d, &u, 8);
    return d;
}

// Reference binary16 -> double using ldexp for exhaustive 65536-value verification.
static double ref_f16_to_f64(uint16_t h) {
    int sign = (h >> 15) & 1;
    int exp = (h >> 10) & 0x1F;
    int mant = h & 0x03FF;
    double val = 0.0;
    if (exp == 0) {
        val = ldexp((double)mant, -24);
    } else if (exp == 31) {
        if (mant == 0) {
            val = INFINITY;
        } else {
            return NAN;
        }
    } else {
        val = ldexp((double)(1024 + mant), exp - 25);
    }
    return sign ? -val : val;
}

// ============================================================================
// 1. RFC 8949 Appendix A Official Test Vectors (All 8 Major Types)
// ============================================================================

static int test_rfc8949_appendix_a_scalars(void) {
    uint8_t buf[128];
    CborCursor cur;
    CborEvent ev;

    // Unsigned integers
    typedef struct { const char *hex; uint64_t val; } UintVec;
    static const UintVec uvecs[] = {
        { "00", 0ULL },
        { "01", 1ULL },
        { "0a", 10ULL },
        { "17", 23ULL },
        { "1818", 24ULL },
        { "1819", 25ULL },
        { "1864", 100ULL },
        { "1903e8", 1000ULL },
        { "1a000f4240", 1000000ULL },
        { "1b000000e8d4a51000", 1000000000000ULL },
        { "1bffffffffffffffff", 18446744073709551615ULL },
    };
    for (size_t i = 0; i < sizeof(uvecs) / sizeof(uvecs[0]); i++) {
        size_t n = from_hex(uvecs[i].hex, buf, sizeof(buf));
        CHECK(rhn_cbor_cursor_init(&cur, CBOR_FLAG_CANONICAL) == ERR_OK, "uint init");
        CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK, "uint next");
        CHECK(ev.kind == EV_UINT && ev.u64_val == uvecs[i].val, "uint value");
        CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_EOF, "uint eof");

        // Writer roundtrip must be byte-exact
        CborWriter w;
        uint8_t enc[32];
        CHECK(rhn_cbor_writer_init(&w, CBOR_FLAG_PREFERRED) == ERR_OK, "uint writer init");
        CHECK(rhn_cbor_write_uint(&w, enc, sizeof(enc), uvecs[i].val) == ERR_OK, "uint write");
        CHECK(w.pos == n && memcmp(enc, buf, n) == 0, "uint write bytes");
        CHECK(rhn_cbor_head_size(uvecs[i].val) == n, "uint head_size");
    }

    // Negative integers (-1 - arg)
    typedef struct { const char *hex; uint64_t arg; bool fits_i64; int64_t i64v; } NegVec;
    static const NegVec nvecs[] = {
        { "20", 0ULL, true, -1LL },
        { "29", 9ULL, true, -10LL },
        { "3863", 99ULL, true, -100LL },
        { "3903e7", 999ULL, true, -1000LL },
        { "3b7fffffffffffffff", 9223372036854775807ULL, true, INT64_MIN },
        { "3bffffffffffffffff", 18446744073709551615ULL, false, 0 },
    };
    for (size_t i = 0; i < sizeof(nvecs) / sizeof(nvecs[0]); i++) {
        size_t n = from_hex(nvecs[i].hex, buf, sizeof(buf));
        CHECK(rhn_cbor_cursor_init(&cur, CBOR_FLAG_CANONICAL) == ERR_OK, "neg init");
        CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK, "neg next");
        CHECK(ev.kind == EV_NEGINT && ev.u64_val == nvecs[i].arg, "neg arg");
        int64_t iv = 0;
        int32_t cv = rhn_cbor_negint_to_i64(ev.u64_val, &iv);
        if (nvecs[i].fits_i64) {
            CHECK(cv == ERR_OK && iv == nvecs[i].i64v, "neg to i64");
            CborWriter w;
            uint8_t enc[32];
            CHECK(rhn_cbor_writer_init(&w, CBOR_FLAG_PREFERRED) == ERR_OK, "neg writer init");
            CHECK(rhn_cbor_write_int(&w, enc, sizeof(enc), nvecs[i].i64v) == ERR_OK, "write_int neg");
            CHECK(w.pos == n && memcmp(enc, buf, n) == 0, "write_int neg bytes");
        } else {
            CHECK(cv == ERR_INT_OVERFLOW, "neg i64 overflow");
        }
        CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_EOF, "neg eof");
    }

    // Simple values (RFC 8949 Appendix A)
    {
        uint8_t b_false = 0xf4, b_true = 0xf5, b_null = 0xf6, b_undef = 0xf7, b_s16 = 0xf0;
        uint8_t b_s255[2] = { 0xf8, 0xff };
        CHECK(rhn_cbor_cursor_init(&cur, CBOR_FLAG_CANONICAL) == ERR_OK &&
              rhn_cbor_next(&b_false, 1, &cur, &ev) == ERR_OK &&
              ev.kind == EV_BOOL && (ev.flags & FLAG_BOOL_TRUE) == 0 && ev.u64_val == 0, "false");
        CHECK(rhn_cbor_cursor_init(&cur, CBOR_FLAG_CANONICAL) == ERR_OK &&
              rhn_cbor_next(&b_true, 1, &cur, &ev) == ERR_OK &&
              ev.kind == EV_BOOL && (ev.flags & FLAG_BOOL_TRUE) != 0 && ev.u64_val == 1, "true");
        CHECK(rhn_cbor_cursor_init(&cur, CBOR_FLAG_CANONICAL) == ERR_OK &&
              rhn_cbor_next(&b_null, 1, &cur, &ev) == ERR_OK && ev.kind == EV_NULL, "null");
        CHECK(rhn_cbor_cursor_init(&cur, CBOR_FLAG_CANONICAL) == ERR_OK &&
              rhn_cbor_next(&b_undef, 1, &cur, &ev) == ERR_OK && ev.kind == EV_UNDEFINED, "undefined");
        CHECK(rhn_cbor_cursor_init(&cur, CBOR_FLAG_CANONICAL) == ERR_OK &&
              rhn_cbor_next(&b_s16, 1, &cur, &ev) == ERR_OK && ev.kind == EV_SIMPLE && ev.u64_val == 16, "simple(16)");
        CHECK(rhn_cbor_cursor_init(&cur, CBOR_FLAG_CANONICAL) == ERR_OK &&
              rhn_cbor_next(b_s255, 2, &cur, &ev) == ERR_OK && ev.kind == EV_SIMPLE && ev.u64_val == 255, "simple(255)");
    }

    return 0;
}

static int test_rfc8949_floats_and_exhaustive_f16(void) {
    uint8_t buf[32];
    CborCursor cur;
    CborEvent ev;

    // RFC 8949 Appendix A binary16, binary32, binary64 vectors
    typedef struct {
        const char *hex;
        uint32_t width_flag;
        bool is_nan;
        uint64_t expected_f64_bits;
        bool canonical_ok;
    } FloatVec;

    static const FloatVec fvecs[] = {
        { "f90000", FLAG_FLOAT16, false, 0x0000000000000000ULL, true },  // 0.0
        { "f98000", FLAG_FLOAT16, false, 0x8000000000000000ULL, true },  // -0.0
        { "f93c00", FLAG_FLOAT16, false, 0x3ff0000000000000ULL, true },  // 1.0
        { "f93e00", FLAG_FLOAT16, false, 0x3ff8000000000000ULL, true },  // 1.5
        { "f97bff", FLAG_FLOAT16, false, 0x40effc0000000000ULL, true },  // 65504.0
        { "f90001", FLAG_FLOAT16, false, 0x3e70000000000000ULL, true },  // 2^-24 (min subnormal)
        { "f903ff", FLAG_FLOAT16, false, 0x3f0ff80000000000ULL, true },  // 1023 * 2^-24 (max subnormal)
        { "f90400", FLAG_FLOAT16, false, 0x3f10000000000000ULL, true },  // 2^-14 (min normal)
        { "f9c400", FLAG_FLOAT16, false, 0xc010000000000000ULL, true },  // -4.0
        { "f97c00", FLAG_FLOAT16, false, 0x7ff0000000000000ULL, true },  // +Inf
        { "f9fc00", FLAG_FLOAT16, false, 0xfff0000000000000ULL, true },  // -Inf
        { "f97e00", FLAG_FLOAT16, true,  0x7ff8000000000000ULL, true },  // canonical NaN
        { "fa47c35000", FLAG_FLOAT32, false, 0x40f86a0000000000ULL, true }, // 100000.0
        { "fa7f7fffff", FLAG_FLOAT32, false, 0x47efffffe0000000ULL, true }, // FLT_MAX
        { "fa00000001", FLAG_FLOAT32, false, 0x36a0000000000000ULL, true }, // min f32 subnormal 2^-149
        { "fa7f800000", FLAG_FLOAT32, false, 0x7ff0000000000000ULL, false }, // +Inf non-preferred in det
        { "fa7fc00000", FLAG_FLOAT32, true,  0x7ff8000000000000ULL, false }, // NaN non-preferred in det
        { "faff800000", FLAG_FLOAT32, false, 0xfff0000000000000ULL, false }, // -Inf non-preferred in det
        { "fb3ff199999999999a", FLAG_FLOAT64, false, 0x3ff199999999999aULL, true }, // 1.1
        { "fb7e37e43c8800759c", FLAG_FLOAT64, false, 0x7e37e43c8800759cULL, true }, // 1.0e+300
        { "fbc010666666666666", FLAG_FLOAT64, false, 0xc010666666666666ULL, true }, // -4.1
        { "fb7ff0000000000000", FLAG_FLOAT64, false, 0x7ff0000000000000ULL, false }, // +Inf non-preferred
        { "fb7ff8000000000000", FLAG_FLOAT64, true,  0x7ff8000000000000ULL, false }, // NaN non-preferred
        { "fbfff0000000000000", FLAG_FLOAT64, false, 0xfff0000000000000ULL, false }, // -Inf non-preferred
    };

    for (size_t i = 0; i < sizeof(fvecs) / sizeof(fvecs[0]); i++) {
        size_t n = from_hex(fvecs[i].hex, buf, sizeof(buf));
        // Permissive mode accepts all
        CHECK(rhn_cbor_cursor_init(&cur, 0u) == ERR_OK, "float perm init");
        CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK, "float perm next");
        CHECK(ev.kind == EV_FLOAT && (ev.flags & fvecs[i].width_flag) != 0, "float width flag");
        if (fvecs[i].is_nan) {
            CHECK(isnan(ev.f64_val), "float is NaN");
        } else {
            CHECK(ev.u64_val == fvecs[i].expected_f64_bits, "float exact f64 bits");
            CHECK(dbl_bits(ev.f64_val) == fvecs[i].expected_f64_bits, "float f64_val bits");
        }

        // Deterministic mode enforces preferred serialization
        CHECK(rhn_cbor_cursor_init(&cur, CBOR_FLAG_DETERMINISTIC) == ERR_OK, "float det init");
        int32_t drc = rhn_cbor_next(buf, n, &cur, &ev);
        if (fvecs[i].canonical_ok) {
            CHECK(drc == ERR_OK, "float det accepted");
            // Preferred writer roundtrip produces identical minimal bytes
            CborWriter w;
            uint8_t enc[16];
            CHECK(rhn_cbor_writer_init(&w, CBOR_FLAG_PREFERRED) == ERR_OK, "pref init");
            CHECK(rhn_cbor_write_float_preferred(&w, enc, sizeof(enc), ev.f64_val) == ERR_OK, "pref write");
            CHECK(w.pos == n && memcmp(enc, buf, n) == 0, "pref write exact bytes");
        } else {
            CHECK(drc == ERR_NON_CANONICAL, "float det rejected non-preferred");
        }
    }

    // Exhaustive verification of ALL 65,536 binary16 encodings!
    for (uint32_t h = 0; h < 65536u; h++) {
        uint64_t got = rhn_cbor_f16_bits_to_f64_bits((uint16_t)h);
        double ref = ref_f16_to_f64((uint16_t)h);
        if (isnan(ref)) {
            CHECK(isnan(bits_dbl(got)), "exhaustive f16 NaN");
        } else {
            CHECK(got == dbl_bits(ref), "exhaustive f16 exact bits");
            // Preferred serialization of this double must emit exact 3-byte binary16 matching h
            CborWriter w;
            uint8_t enc[16];
            CHECK(rhn_cbor_writer_init(&w, CBOR_FLAG_PREFERRED) == ERR_OK, "exhaustive f16 pref init");
            CHECK(rhn_cbor_write_float_preferred(&w, enc, sizeof(enc), ref) == ERR_OK, "exhaustive f16 pref write");
            CHECK(w.pos == 3 && enc[0] == 0xF9u &&
                  enc[1] == (uint8_t)(h >> 8) && enc[2] == (uint8_t)(h & 0xFFu),
                  "exhaustive f16 pref roundtrip");
        }
    }

    return 0;
}

static int test_rfc8949_strings_containers_tags_and_skip(void) {
    uint8_t buf[256];
    CborCursor cur;
    CborEvent ev;

    // 1. UTF-8 text strings (including 2-byte, 3-byte, 4-byte Unicode U+10151)
    size_t n = from_hex("64 f0 90 85 91", buf, sizeof(buf));
    CHECK(rhn_cbor_cursor_init(&cur, CBOR_FLAG_CANONICAL) == ERR_OK, "utf8 init");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_TEXT &&
          ev.span_start == 1 && ev.span_len == 4, "utf8 U+10151");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_EOF, "utf8 eof");

    // 2. Indefinite-length byte string & text string chunks (RFC 8949 Appendix A)
    n = from_hex("5f 42 0102 43 030405 ff", buf, sizeof(buf));
    CHECK(rhn_cbor_cursor_init(&cur, 0u) == ERR_OK, "indef bytes init");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_BYTES_BEGIN && (ev.flags & FLAG_INDEF), "indef bytes begin");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_BYTES && (ev.flags & FLAG_CHUNK) && ev.span_len == 2, "indef bytes chunk 1");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_BYTES && (ev.flags & FLAG_CHUNK) && ev.span_len == 3, "indef bytes chunk 2");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_BYTES_END && (ev.flags & FLAG_INDEF), "indef bytes end");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_EOF, "indef bytes eof");

    n = from_hex("7f 65 7374726561 64 6d696e67 ff", buf, sizeof(buf));
    CHECK(rhn_cbor_cursor_init(&cur, 0u) == ERR_OK, "indef text init");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_TEXT_BEGIN, "indef text begin");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_TEXT && ev.span_len == 5 &&
          memcmp(buf + ev.span_start, "strea", 5) == 0, "indef text chunk 1");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_TEXT && ev.span_len == 4 &&
          memcmp(buf + ev.span_start, "ming", 4) == 0, "indef text chunk 2");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_TEXT_END, "indef text end");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_EOF, "indef text eof");

    // 3. Semantic tags & nested structures: [1, [2, 3], [4, 5]] and tag(0, "2013-03-21T20:04:00Z")
    n = from_hex("c0 74 323031332d30332d32315432303a30343a30305a", buf, sizeof(buf));
    CHECK(rhn_cbor_cursor_init(&cur, CBOR_FLAG_CANONICAL) == ERR_OK, "tag0 init");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_TAG && ev.u64_val == 0, "tag0");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_TEXT && ev.span_len == 20, "tag0 text");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_EOF, "tag0 eof");

    // 4. Empty definite & indefinite arrays/maps
    const char *empty_containers[] = { "80", "a0", "9fff", "bfff" };
    const uint32_t expected_begin[] = { EV_ARRAY_BEGIN, EV_MAP_BEGIN, EV_ARRAY_BEGIN, EV_MAP_BEGIN };
    const uint32_t expected_end[] = { EV_ARRAY_END, EV_MAP_END, EV_ARRAY_END, EV_MAP_END };
    for (int i = 0; i < 4; i++) {
        n = from_hex(empty_containers[i], buf, sizeof(buf));
        CHECK(rhn_cbor_cursor_init(&cur, 0u) == ERR_OK, "empty cont init");
        CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == expected_begin[i], "empty cont begin");
        CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == expected_end[i], "empty cont end");
        CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_EOF, "empty cont eof");
    }

    // 5. Iterative non-recursive `skip_value` and `skip_rest`
    // Map: {"a": 1, "b": tag(99, [2, {"x": [3, 4]}, 5]), "c": 42}
    n = from_hex("a3 6161 01 6162 d863 83 02 a1 6178 82 03 04 05 6163 182a", buf, sizeof(buf));
    CHECK(rhn_cbor_cursor_init(&cur, CBOR_FLAG_CANONICAL) == ERR_OK, "skip init");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_MAP_BEGIN && ev.u64_val == 3, "skip map begin");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_TEXT && (ev.flags & FLAG_MAP_KEY), "skip key a");
    CHECK(rhn_cbor_skip_value(buf, n, &cur) == ERR_OK, "skip scalar val 1");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_TEXT && (ev.flags & FLAG_MAP_KEY), "skip key b");
    CHECK(rhn_cbor_skip_value(buf, n, &cur) == ERR_OK, "skip nested tagged array value");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_TEXT &&
          ev.span_len == 1 && buf[ev.span_start] == 'c', "after skip arrives at key c");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_UINT && ev.u64_val == 42, "val c == 42");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_MAP_END, "skip map end");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_EOF, "skip map eof");

    // `skip_rest` from inside an open array
    CHECK(rhn_cbor_cursor_init(&cur, CBOR_FLAG_CANONICAL) == ERR_OK, "skip_rest init");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_MAP_BEGIN, "skip_rest map begin");
    CHECK(rhn_cbor_skip_rest(buf, n, &cur) == ERR_OK, "skip_rest map");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_EOF, "skip_rest eof");

    // Non-destructive `skip_value` loop over indefinite array (must NOT poison cursor at 0xFF)
    n = from_hex("9f 01 82 02 03 ff", buf, sizeof(buf));
    CHECK(rhn_cbor_cursor_init(&cur, 0u) == ERR_OK, "skip indef loop init");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_ARRAY_BEGIN, "skip indef begin");
    int skipped_items = 0;
    while (rhn_cbor_skip_value(buf, n, &cur) == ERR_OK) {
        skipped_items++;
    }
    CHECK(skipped_items == 2 && cur.err == ERR_OK, "skip_value stopped cleanly without poisoning cursor");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_ARRAY_END, "pull EV_ARRAY_END after skip_value");
    CHECK(rhn_cbor_next(buf, n, &cur, &ev) == ERR_OK && ev.kind == EV_EOF, "skip indef loop eof");

    // Pure integer binary32->binary64 subnormal & special value checks
    CHECK(rhn_cbor_f32_bits_to_f64_bits(0x00000001u) == 0x36a0000000000000ULL, "f32 min subnormal exact");
    CHECK(rhn_cbor_f32_bits_to_f64_bits(0x007fffffu) == 0x380fffffc0000000ULL, "f32 max subnormal exact");
    CHECK(rhn_cbor_f32_bits_to_f64_bits(0x80000000u) == 0x8000000000000000ULL, "f32 -0.0 exact");
    CHECK(rhn_cbor_f32_bits_to_f64_bits(0x7f800000u) == 0x7ff0000000000000ULL, "f32 +Inf exact");
    CHECK(rhn_cbor_f32_bits_to_f64_bits(0xff800000u) == 0xfff0000000000000ULL, "f32 -Inf exact");

    return 0;
}

static int test_deterministic_and_sorted_map_keys(void) {
    uint8_t buf[256];
    CborStats stats;

    // 1. Non-minimal ints/lengths/tags accepted in permissive mode, rejected in deterministic mode
    const char *non_min[] = {
        "18 00", "18 17", "19 00 ff", "1a 00 00 ff ff", "1b 00 00 00 00 ff ff ff ff",
        "38 00", "58 00", "78 00", "98 00", "b8 00", "d8 00 00"
    };
    for (size_t i = 0; i < sizeof(non_min) / sizeof(non_min[0]); i++) {
        size_t n = from_hex(non_min[i], buf, sizeof(buf));
        CHECK(rhn_cbor_validate(buf, n, 0u, &stats) == ERR_OK, "non-minimal allowed permissive");
        CHECK(rhn_cbor_validate(buf, n, CBOR_FLAG_DETERMINISTIC, &stats) == ERR_NON_CANONICAL,
              "non-minimal rejected deterministic");
    }

    // 2. Indefinite-length rejected in deterministic mode
    const char *indefs[] = { "5f ff", "7f ff", "9f ff", "bf ff" };
    for (size_t i = 0; i < sizeof(indefs) / sizeof(indefs[0]); i++) {
        size_t n = from_hex(indefs[i], buf, sizeof(buf));
        CHECK(rhn_cbor_validate(buf, n, 0u, &stats) == ERR_OK, "indef allowed permissive");
        CHECK(rhn_cbor_validate(buf, n, CBOR_FLAG_DETERMINISTIC, &stats) == ERR_INDEF_IN_DETERMINISTIC,
              "indef rejected deterministic");
    }

    // 3. RFC 8949 §4.2.1 bytewise lexicographic canonical key ordering:
    //    10 (0a) < 100 (1864) < -1 (20) < "z" (617a) < "aa" (626161) < [100] (811864) < [-1] (8120) < false (f4)
    size_t n = from_hex(
        "a8"
        " 0a 01"
        " 1864 02"
        " 20 03"
        " 617a 04"
        " 626161 05"
        " 811864 06"
        " 8120 07"
        " f4 08",
        buf, sizeof(buf)
    );
    CHECK(rhn_cbor_validate(buf, n, CBOR_FLAG_CANONICAL, &stats) == ERR_OK, "RFC 8949 §4.2.1 canonical map order");
    CHECK(stats.maps == 1 && stats.arrays == 2, "canonical map stats");

    // Out-of-order: "aa" before "z" (bytewise 0x62 > 0x61)
    n = from_hex("a2 626161 01 617a 02", buf, sizeof(buf));
    CHECK(rhn_cbor_validate(buf, n, 0u, &stats) == ERR_OK, "unsorted map allowed permissive");
    CHECK(rhn_cbor_validate(buf, n, CBOR_FLAG_CANONICAL, &stats) == ERR_UNSORTED_MAP_KEY, "unsorted map rejected");

    // Duplicate scalar key {1: 2, 1: 3}
    n = from_hex("a2 01 02 01 03", buf, sizeof(buf));
    CHECK(rhn_cbor_validate(buf, n, CBOR_FLAG_CANONICAL, &stats) == ERR_DUPLICATE_MAP_KEY, "duplicate scalar key");

    // Duplicate compound key {[1, 2]: 0, [1, 2]: 1}
    n = from_hex("a2 820102 00 820102 01", buf, sizeof(buf));
    CHECK(rhn_cbor_validate(buf, n, CBOR_FLAG_CANONICAL, &stats) == ERR_DUPLICATE_MAP_KEY, "duplicate array key");

    // Sorted & duplicate tagged keys: {0("a"): 1, 0("b"): 2} vs {0("a"): 1, 0("a"): 2}
    n = from_hex("a2 c06161 01 c06162 02", buf, sizeof(buf));
    CHECK(rhn_cbor_validate(buf, n, CBOR_FLAG_CANONICAL, &stats) == ERR_OK, "sorted tagged keys");
    n = from_hex("a2 c06161 01 c06161 02", buf, sizeof(buf));
    CHECK(rhn_cbor_validate(buf, n, CBOR_FLAG_CANONICAL, &stats) == ERR_DUPLICATE_MAP_KEY, "duplicate tagged keys");

    // Non-canonical binary16 NaNs rejected in deterministic mode
    n = from_hex("f9 7e 01", buf, sizeof(buf));
    CHECK(rhn_cbor_validate(buf, n, CBOR_FLAG_DETERMINISTIC, &stats) == ERR_NON_CANONICAL, "non-canonical f16 NaN payload");
    n = from_hex("f9 fe 00", buf, sizeof(buf));
    CHECK(rhn_cbor_validate(buf, n, CBOR_FLAG_DETERMINISTIC, &stats) == ERR_NON_CANONICAL, "non-canonical neg f16 NaN");

    return 0;
}

static int test_adversarial_and_malformed(void) {
    uint8_t buf[256] = { 0 };
    CborStats stats;

    // 1. Empty input
    CHECK(rhn_cbor_validate(buf, 0, 0u, &stats) == ERR_UNEXPECTED_EOF, "empty input rejected");

    // 2. Reserved additional info 28, 29, 30 across major types + AI 31 on majors 0, 1, 6
    const uint8_t bad_heads[] = { 0x1c, 0x1d, 0x1e, 0x1f, 0x3c, 0x3f, 0x5c, 0x7c, 0x9c, 0xbc, 0xdc, 0xdf, 0xfc, 0xfd, 0xfe };
    for (size_t i = 0; i < sizeof(bad_heads); i++) {
        CHECK(rhn_cbor_validate(&bad_heads[i], 1, 0u, &stats) == ERR_MALFORMED_HEAD, "reject reserved AI");
    }

    // 3. RFC 8949 §3.3 illegal 2-byte simple values 0..31
    for (uint8_t sv = 0; sv < 32; sv++) {
        uint8_t b[2] = { 0xf8, sv };
        CHECK(rhn_cbor_validate(b, 2, 0u, &stats) == ERR_MALFORMED_SIMPLE, "reject 0xf8 0..31");
    }

    // 4. Invalid UTF-8 in text string & indefinite text chunk
    const char *bad_utf8[] = {
        "62 c0 af",          // overlong '/'
        "63 ed a0 80",       // UTF-16 high surrogate U+D800
        "64 f4 90 80 80",    // > U+10FFFF
        "62 e2 82",          // truncated 3-byte sequence
        "61 80",             // stray continuation byte
        "7f 61 61 61 ff ff", // invalid UTF-8 inside indefinite text chunk
    };
    for (size_t i = 0; i < sizeof(bad_utf8) / sizeof(bad_utf8[0]); i++) {
        size_t n = from_hex(bad_utf8[i], buf, sizeof(buf));
        CHECK(rhn_cbor_validate(buf, n, 0u, &stats) == ERR_INVALID_UTF8, "reject invalid UTF-8");
    }

    // 5. Bad break codes & dangling tags
    const char *bad_breaks[] = { "ff", "81 ff", "a1 01 ff", "bf 01 ff", "9f c0 ff" };
    for (size_t i = 0; i < sizeof(bad_breaks) / sizeof(bad_breaks[0]); i++) {
        size_t n = from_hex(bad_breaks[i], buf, sizeof(buf));
        CHECK(rhn_cbor_validate(buf, n, 0u, &stats) == ERR_UNEXPECTED_BREAK, "reject bad break");
    }
    // Dangling tag at EOF
    uint8_t dangling_tag = 0xc0;
    CHECK(rhn_cbor_validate(&dangling_tag, 1, 0u, &stats) == ERR_UNEXPECTED_EOF, "reject dangling tag");

    // 6. Invalid chunks inside indefinite byte/text strings
    const char *bad_chunks[] = { "5f 5f ff ff", "5f 61 61 ff", "7f 00 ff", "5f c0 40 ff" };
    for (size_t i = 0; i < sizeof(bad_chunks) / sizeof(bad_chunks[0]); i++) {
        size_t n = from_hex(bad_chunks[i], buf, sizeof(buf));
        CHECK(rhn_cbor_validate(buf, n, 0u, &stats) == ERR_INVALID_CHUNK, "reject bad indef chunk");
    }

    // 7. Huge length DoS / truncated buffers
    const char *truncs[] = {
        "18", "19 01", "1a 010203", "1b 01020304050607",
        "f9 00", "fa 000000", "fb 00000000000000",
        "45 010203", "5b 7fffffffffffffff", "9b 0000000100000000", "bb 0000000100000000"
    };
    for (size_t i = 0; i < sizeof(truncs) / sizeof(truncs[0]); i++) {
        size_t n = from_hex(truncs[i], buf, sizeof(buf));
        CHECK(rhn_cbor_validate(buf, n, 0u, &stats) == ERR_UNEXPECTED_EOF, "reject truncated/huge length");
    }

    // 8. Exact MAX_DEPTH=64 boundary (64 nested arrays OK, 65 rejected; 65 chained tags rejected)
    uint8_t deep[70];
    memset(deep, 0x81, 64);
    deep[64] = 0x00;
    CHECK(rhn_cbor_validate(deep, 65, CBOR_FLAG_CANONICAL, &stats) == ERR_OK && stats.max_depth_seen == 64,
          "depth 64 accepted");
    memset(deep, 0x81, 65);
    deep[65] = 0x00;
    CHECK(rhn_cbor_validate(deep, 66, CBOR_FLAG_CANONICAL, &stats) == ERR_DEPTH_LIMIT, "depth 65 rejected");
    memset(deep, 0xc0, 65);
    deep[65] = 0x00;
    CHECK(rhn_cbor_validate(deep, 66, CBOR_FLAG_CANONICAL, &stats) == ERR_DEPTH_LIMIT, "tag depth 65 rejected");

    // 9. Trailing data rejected in single-item mode, accepted in CBOR_FLAG_SEQUENCE (including empty RFC 8742 sequence)
    uint8_t seq[3] = { 0x01, 0x02, 0x03 };
    CHECK(rhn_cbor_validate(seq, 3, 0u, &stats) == ERR_TRAILING_DATA, "trailing data rejected");
    CHECK(rhn_cbor_validate(seq, 3, CBOR_FLAG_SEQUENCE, &stats) == ERR_OK && stats.uints == 3, "CBOR sequence accepted");
    CHECK(rhn_cbor_validate(seq, 0, CBOR_FLAG_SEQUENCE, &stats) == ERR_OK && stats.items == 0, "empty RFC 8742 CBOR sequence accepted");

    // 10. Error event sets EV_ERROR (distinct from EV_EOF) & indefinite string stats count logical item once
    CborCursor ecur;
    CborEvent eev;
    CHECK(rhn_cbor_cursor_init(&ecur, 0u) == ERR_OK, "ev_error init");
    CHECK(rhn_cbor_next(seq, 0, &ecur, &eev) == ERR_UNEXPECTED_EOF && eev.kind == EV_ERROR, "error sets EV_ERROR");
    size_t in_len = from_hex("5f 42 0102 43 030405 ff", buf, sizeof(buf));
    CHECK(rhn_cbor_validate(buf, in_len, 0u, &stats) == ERR_OK && stats.items == 1 && stats.bytes_items == 1,
          "indefinite bytes chunks not double-counted in stats");

    // 11. CBOR_FLAG_DETERMINISTIC alone enforces RFC 8949 §4.2.1 sorted unique map keys
    size_t unsort_n = from_hex("a2 02 00 01 00", buf, sizeof(buf));
    CHECK(rhn_cbor_validate(buf, unsort_n, CBOR_FLAG_DETERMINISTIC, &stats) == ERR_UNSORTED_MAP_KEY,
          "CBOR_FLAG_DETERMINISTIC rejects unsorted map keys per RFC 8949 §4.2.1");
    CHECK(rhn_cbor_validate(buf, unsort_n, CBOR_FLAG_PREFERRED, &stats) == ERR_OK,
          "CBOR_FLAG_PREFERRED checks preferred serialization only");

    return 0;
}

static int test_writer_and_checked_exports(void) {
    uint8_t buf[256];
    CborWriter w;
    CHECK(rhn_cbor_writer_init(&w, CBOR_FLAG_PREFERRED) == ERR_OK, "w init preferred");

    // Encode a rich canonical map: {0: true, 1: -1000, 2: h'deadbeef', 3: "hello", 4: [null, undefined, 1.5, 1.1]}
    const uint8_t blob[4] = { 0xde, 0xad, 0xbe, 0xef };
    CHECK(rhn_cbor_write_map_begin(&w, buf, sizeof(buf), 5) == ERR_OK, "w map");
    CHECK(rhn_cbor_write_uint(&w, buf, sizeof(buf), 0) == ERR_OK, "w k0");
    CHECK(rhn_cbor_write_bool(&w, buf, sizeof(buf), true) == ERR_OK, "w v0");
    CHECK(rhn_cbor_write_uint(&w, buf, sizeof(buf), 1) == ERR_OK, "w k1");
    CHECK(rhn_cbor_write_int(&w, buf, sizeof(buf), -1000) == ERR_OK, "w v1");
    CHECK(rhn_cbor_write_uint(&w, buf, sizeof(buf), 2) == ERR_OK, "w k2");
    CHECK(rhn_cbor_write_bytes(&w, buf, sizeof(buf), blob, 4) == ERR_OK, "w v2");
    CHECK(rhn_cbor_write_uint(&w, buf, sizeof(buf), 3) == ERR_OK, "w k3");
    CHECK(rhn_cbor_write_text(&w, buf, sizeof(buf), (const uint8_t *)"hello", 5) == ERR_OK, "w v3");
    CHECK(rhn_cbor_write_uint(&w, buf, sizeof(buf), 4) == ERR_OK, "w k4");
    CHECK(rhn_cbor_write_array_begin(&w, buf, sizeof(buf), 4) == ERR_OK, "w arr");
    CHECK(rhn_cbor_write_null(&w, buf, sizeof(buf)) == ERR_OK, "w null");
    CHECK(rhn_cbor_write_undefined(&w, buf, sizeof(buf)) == ERR_OK, "w undef");
    CHECK(rhn_cbor_write_float_preferred(&w, buf, sizeof(buf), 1.5) == ERR_OK, "w 1.5");
    CHECK(rhn_cbor_write_float_preferred(&w, buf, sizeof(buf), 1.1) == ERR_OK, "w 1.1");

    CborStats stats;
    CHECK(rhn_cbor_validate(buf, w.pos, CBOR_FLAG_CANONICAL, &stats) == ERR_OK, "roundtrip canonical validate");
    CHECK(stats.maps == 1 && stats.arrays == 1 && stats.floats == 2 && stats.simples == 3, "roundtrip stats");

    // Writer rejects SORTED_KEYS flag, non-preferred floats in PREFERRED mode, invalid UTF-8, reserved simple 24..31, indefinite, undersized
    CborWriter w2;
    uint8_t small[2];
    const uint8_t bad_u[2] = { 0xc0, 0xaf };
    CHECK(rhn_cbor_writer_init(&w2, CBOR_FLAG_SORTED_KEYS) == ERR_INVALID_ARG, "writer rejects unsupported SORTED_KEYS");
    CHECK(rhn_cbor_writer_init(&w2, CBOR_FLAG_PREFERRED) == ERR_OK, "w2 pref init");
    CHECK(rhn_cbor_write_f64(&w2, buf, sizeof(buf), 1.0) == ERR_NON_CANONICAL, "writer pref rejects f64(1.0)");
    CHECK(rhn_cbor_writer_init(&w2, CBOR_FLAG_PREFERRED) == ERR_OK, "w2 pref init 2");
    CHECK(rhn_cbor_write_f32(&w2, buf, sizeof(buf), 1.0f) == ERR_NON_CANONICAL, "writer pref rejects f32(1.0)");
    CHECK(rhn_cbor_writer_init(&w2, CBOR_FLAG_PREFERRED) == ERR_OK, "w2 pref init 3");
    CHECK(rhn_cbor_write_f16_bits(&w2, buf, sizeof(buf), 0x7e01u) == ERR_NON_CANONICAL, "writer pref rejects non-canonical f16 NaN");
    CHECK(rhn_cbor_writer_init(&w2, CBOR_FLAG_PREFERRED) == ERR_OK, "w2 pref init 4");
    CHECK(rhn_cbor_write_text(&w2, buf, sizeof(buf), bad_u, 2) == ERR_INVALID_UTF8, "writer rejects bad UTF-8");
    CHECK(rhn_cbor_writer_init(&w2, CBOR_FLAG_PREFERRED) == ERR_OK, "w2 pref init 5");
    CHECK(rhn_cbor_write_simple(&w2, buf, sizeof(buf), 24) == ERR_MALFORMED_SIMPLE, "writer rejects simple(24)");
    CHECK(rhn_cbor_writer_init(&w2, CBOR_FLAG_PREFERRED) == ERR_OK, "w2 pref init 6");
    CHECK(rhn_cbor_write_array_indef_begin(&w2, buf, sizeof(buf)) == ERR_INDEF_IN_DETERMINISTIC, "writer rejects indef in pref");
    CHECK(rhn_cbor_writer_init(&w2, 0u) == ERR_OK, "w2 perm init");
    CHECK(rhn_cbor_write_f64(&w2, small, 2, 1.1) == ERR_OUTPUT_TOO_SMALL, "writer undersized");
    CHECK(rhn_cbor_write_uint(&w2, small, 2, 0) == ERR_OUTPUT_TOO_SMALL, "writer sticky error");

    // --checked-exports C boundary checks
    int32_t rc = -99;
    rhenium_checked_status_t st = rhn_cbor_validate_checked(buf, w.pos, CBOR_FLAG_CANONICAL, &stats, &rc);
    CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_OK, "cbor checked validate ok");
    st = rhn_cbor_validate_checked(NULL, 4, 0u, &stats, &rc);
    CHECK(st == RHENIUM_CHECKED_ERR_NULL_POINTER, "cbor checked null");
    st = rhn_cbor_write_bytes_checked(&w2, buf, 16, buf, 4, &rc);
    CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP, "cbor checked overlap");

    return 0;
}

int main(void) {
    if (test_rfc8949_appendix_a_scalars() != 0) return 1;
    if (test_rfc8949_floats_and_exhaustive_f16() != 0) return 1;
    if (test_rfc8949_strings_containers_tags_and_skip() != 0) return 1;
    if (test_deterministic_and_sorted_map_keys() != 0) return 1;
    if (test_adversarial_and_malformed() != 0) return 1;
    if (test_writer_and_checked_exports() != 0) return 1;

    printf("PASS: cbor/ suite (%llu assertions passed: RFC 8949 App A + all 65,536 binary16 + canonical + adversarial)\n",
           (unsigned long long)g_checks);
    return 0;
}
