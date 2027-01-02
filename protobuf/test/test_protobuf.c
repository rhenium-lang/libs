// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf_wire.h"

#define ERR_OK                    0
#define ERR_INVALID_ARG           (-1)
#define ERR_OUTPUT_TOO_SMALL      (-2)
#define ERR_UNEXPECTED_EOF        (-3)
#define ERR_VARINT_OVERFLOW       (-4)
#define ERR_VARINT_OVERLONG       (-5)
#define ERR_INT32_OVERFLOW        (-6)
#define ERR_INVALID_TAG           (-7)
#define ERR_INVALID_WIRE_TYPE     (-8)
#define ERR_DEPTH_LIMIT           (-9)
#define ERR_INVALID_UTF8          (-10)
#define ERR_LENGTH_EXCEEDS_BOUNDS (-11)
#define ERR_UNMATCHED_GROUP       (-12)
#define ERR_INVALID_PACKED        (-13)
#define ERR_INVALID_BOOL          (-14)

#define PB_WIRE_VARINT 0u
#define PB_WIRE_I64    1u
#define PB_WIRE_LEN    2u
#define PB_WIRE_SGROUP 3u
#define PB_WIRE_EGROUP 4u
#define PB_WIRE_I32    5u

#define PB_FLAG_STRICT                0u
#define PB_FLAG_ALLOW_GROUPS          1u
#define PB_FLAG_ALLOW_OVERLONG_VARINT 2u
#define PB_FLAG_STRICT_SCALARS        4u

static uint64_t g_checks = 0;

#define CHECK(cond, msg) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
        return 1; \
    } \
} while (0)

static uint32_t flt_bits(float f) {
    uint32_t u = 0;
    memcpy(&u, &f, 4);
    return u;
}

static uint64_t dbl_bits(double d) {
    uint64_t u = 0;
    memcpy(&u, &d, 8);
    return u;
}

// ============================================================================
// 1. Official Protocol Buffers Wire Format Spec Examples
// ============================================================================

static int test_official_protobuf_spec_examples(void) {
    // Test1: optional int32 a = 1; a = 150 -> 08 96 01
    {
        const uint8_t exp[3] = { 0x08, 0x96, 0x01 };
        uint8_t buf[3];
        PbWriter w;
        rhn_pb_writer_init(&w, PB_FLAG_STRICT);
        CHECK(rhn_pb_size_field_i32(1, 150) == 3, "Test1 size");
        CHECK(rhn_pb_write_field_i32(&w, buf, sizeof(buf), 1, 150) == ERR_OK, "Test1 write");
        CHECK(w.pos == 3 && memcmp(buf, exp, 3) == 0, "Test1 bytes");

        PbReader r;
        PbTag tag;
        int32_t val = 0;
        CHECK(rhn_pb_reader_init(&r, 3, PB_FLAG_STRICT) == ERR_OK, "Test1 r init");
        CHECK(rhn_pb_read_tag(buf, 3, &r, &tag) == ERR_OK && tag.field_number == 1 && tag.wire_type == PB_WIRE_VARINT, "Test1 tag");
        CHECK(rhn_pb_read_varint_i32(buf, 3, &r, &val) == ERR_OK && val == 150, "Test1 val");
        CHECK(rhn_pb_reader_eof(&r), "Test1 eof");
    }

    // Test2: optional string b = 2; b = "testing" -> 12 07 74 65 73 74 69 6e 67
    {
        const uint8_t exp[9] = { 0x12, 0x07, 't', 'e', 's', 't', 'i', 'n', 'g' };
        uint8_t buf[9];
        PbWriter w;
        rhn_pb_writer_init(&w, PB_FLAG_STRICT);
        CHECK(rhn_pb_size_field_bytes(2, 7) == 9, "Test2 size");
        CHECK(rhn_pb_write_field_string(&w, buf, sizeof(buf), 2, (const uint8_t *)"testing", 7) == ERR_OK, "Test2 write");
        CHECK(w.pos == 9 && memcmp(buf, exp, 9) == 0, "Test2 bytes");

        PbReader r;
        PbTag tag;
        size_t s = 0, l = 0;
        CHECK(rhn_pb_reader_init(&r, 9, PB_FLAG_STRICT) == ERR_OK, "Test2 r init");
        CHECK(rhn_pb_read_tag(buf, 9, &r, &tag) == ERR_OK && tag.field_number == 2 && tag.wire_type == PB_WIRE_LEN, "Test2 tag");
        CHECK(rhn_pb_read_string(buf, 9, &r, &s, &l) == ERR_OK && l == 7 && memcmp(buf + s, "testing", 7) == 0, "Test2 str");
        CHECK(rhn_pb_reader_eof(&r), "Test2 eof");
    }

    // Test3: optional Test1 c = 3; c.a = 150 -> 1a 03 08 96 01
    {
        const uint8_t exp[5] = { 0x1a, 0x03, 0x08, 0x96, 0x01 };
        size_t inner_sz = rhn_pb_size_field_i32(1, 150);
        size_t outer_sz = rhn_pb_size_field_bytes(3, inner_sz);
        CHECK(inner_sz == 3 && outer_sz == 5, "Test3 exact pre-sizing");

        uint8_t buf[5];
        PbWriter w;
        rhn_pb_writer_init(&w, PB_FLAG_STRICT);
        CHECK(rhn_pb_write_submessage_header(&w, buf, outer_sz, 3, inner_sz) == ERR_OK, "Test3 sub hdr");
        CHECK(rhn_pb_write_field_i32(&w, buf, outer_sz, 1, 150) == ERR_OK, "Test3 inner");
        CHECK(w.pos == 5 && memcmp(buf, exp, 5) == 0, "Test3 bytes");

        PbReader r, sub;
        PbTag tag;
        int32_t a = 0;
        CHECK(rhn_pb_reader_init(&r, 5, PB_FLAG_STRICT) == ERR_OK, "Test3 r init");
        CHECK(rhn_pb_read_tag(buf, 5, &r, &tag) == ERR_OK && tag.field_number == 3 && tag.wire_type == PB_WIRE_LEN, "Test3 tag");
        CHECK(rhn_pb_read_submessage(buf, 5, &r, &sub) == ERR_OK && sub.depth == 1, "Test3 sub");
        CHECK(rhn_pb_read_tag(buf, 5, &sub, &tag) == ERR_OK && tag.field_number == 1, "Test3 inner tag");
        CHECK(rhn_pb_read_varint_i32(buf, 5, &sub, &a) == ERR_OK && a == 150, "Test3 inner val");
        CHECK(rhn_pb_reader_eof(&sub) && rhn_pb_reader_eof(&r), "Test3 eof");
    }

    // Test4: repeated uint64 d = 4 [packed=true]; [3, 270, 86942] -> 22 06 03 8e 02 9e a7 05
    {
        const uint8_t exp[8] = { 0x22, 0x06, 0x03, 0x8e, 0x02, 0x9e, 0xa7, 0x05 };
        const uint64_t vals[3] = { 3ULL, 270ULL, 86942ULL };
        size_t sz = 0;
        CHECK(rhn_pb_size_packed_u64(4, vals, 3, &sz) == ERR_OK && sz == 8, "Test4 packed size");
        uint8_t buf[8];
        PbWriter w;
        rhn_pb_writer_init(&w, PB_FLAG_STRICT);
        CHECK(rhn_pb_write_packed_u64(&w, buf, sizeof(buf), 4, vals, 3) == ERR_OK, "Test4 write");
        CHECK(w.pos == 8 && memcmp(buf, exp, 8) == 0, "Test4 bytes");

        PbReader r;
        PbTag tag;
        uint64_t out[4];
        size_t cnt = 0;
        CHECK(rhn_pb_reader_init(&r, 8, PB_FLAG_STRICT) == ERR_OK, "Test4 r init");
        CHECK(rhn_pb_read_tag(buf, 8, &r, &tag) == ERR_OK && tag.field_number == 4 && tag.wire_type == PB_WIRE_LEN, "Test4 tag");
        CHECK(rhn_pb_read_packed_u64(buf, 8, &r, out, 4, &cnt) == ERR_OK, "Test4 read packed");
        CHECK(cnt == 3 && out[0] == 3 && out[1] == 270 && out[2] == 86942, "Test4 values");
        CHECK(rhn_pb_reader_eof(&r), "Test4 eof");
    }

    return 0;
}

// ============================================================================
// 2. Full Scalar Round-Trip, ZigZag, Varint Boundaries, Exact Wire Sizing
// ============================================================================

static int test_scalars_zigzag_and_sizing(void) {
    // ZigZag 32 & 64 boundary vectors
    CHECK(rhn_pb_zigzag_encode_32(0) == 0u && rhn_pb_zigzag_decode_32(0u) == 0, "zz32 0");
    CHECK(rhn_pb_zigzag_encode_32(-1) == 1u && rhn_pb_zigzag_decode_32(1u) == -1, "zz32 -1");
    CHECK(rhn_pb_zigzag_encode_32(1) == 2u && rhn_pb_zigzag_decode_32(2u) == 1, "zz32 1");
    CHECK(rhn_pb_zigzag_encode_32(-2) == 3u && rhn_pb_zigzag_decode_32(3u) == -2, "zz32 -2");
    CHECK(rhn_pb_zigzag_encode_32(INT32_MAX) == 0xFFFFFFFEu && rhn_pb_zigzag_decode_32(0xFFFFFFFEu) == INT32_MAX, "zz32 max");
    CHECK(rhn_pb_zigzag_encode_32(INT32_MIN) == 0xFFFFFFFFu && rhn_pb_zigzag_decode_32(0xFFFFFFFFu) == INT32_MIN, "zz32 min");

    CHECK(rhn_pb_zigzag_encode_64(0) == 0ULL && rhn_pb_zigzag_decode_64(0ULL) == 0, "zz64 0");
    CHECK(rhn_pb_zigzag_encode_64(-1) == 1ULL && rhn_pb_zigzag_decode_64(1ULL) == -1, "zz64 -1");
    CHECK(rhn_pb_zigzag_encode_64(INT64_MAX) == 0xFFFFFFFFFFFFFFFEULL &&
          rhn_pb_zigzag_decode_64(0xFFFFFFFFFFFFFFFEULL) == INT64_MAX, "zz64 max");
    CHECK(rhn_pb_zigzag_encode_64(INT64_MIN) == 0xFFFFFFFFFFFFFFFFULL &&
          rhn_pb_zigzag_decode_64(0xFFFFFFFFFFFFFFFFULL) == INT64_MIN, "zz64 min");

    // Varint u64 boundary sweep (1..10 bytes exact size match)
    const uint64_t u64_edges[] = {
        0ULL, 1ULL, 127ULL, 128ULL, 16383ULL, 16384ULL,
        (1ULL << 21) - 1, (1ULL << 21),
        (1ULL << 28) - 1, (1ULL << 28),
        (1ULL << 35) - 1, (1ULL << 35),
        (1ULL << 42) - 1, (1ULL << 42),
        (1ULL << 49) - 1, (1ULL << 49),
        (1ULL << 56) - 1, (1ULL << 56),
        (1ULL << 63) - 1, (1ULL << 63),
        UINT64_MAX
    };
    for (size_t i = 0; i < sizeof(u64_edges) / sizeof(u64_edges[0]); i++) {
        size_t sz = rhn_pb_size_varint_u64(u64_edges[i]);
        uint8_t buf[16];
        PbWriter w;
        rhn_pb_writer_init(&w, PB_FLAG_STRICT);
        CHECK(rhn_pb_write_varint_u64(&w, buf, sz, u64_edges[i]) == ERR_OK && w.pos == sz, "u64 edge write exact");
        PbReader r;
        uint64_t got = 0;
        CHECK(rhn_pb_reader_init(&r, sz, PB_FLAG_STRICT) == ERR_OK, "u64 edge r init");
        CHECK(rhn_pb_read_varint_u64(buf, sz, &r, &got) == ERR_OK && got == u64_edges[i] && rhn_pb_reader_eof(&r), "u64 edge read");
    }

    // Full multi-field message roundtrip with exact pre-sized buffer!
    const int64_t packed_s64[4] = { 0, -1, INT64_MIN, INT64_MAX };
    const uint32_t packed_f32[3] = { 0x11223344u, 0xdeadbeefu, 0x00000000u };
    const uint64_t packed_f64[2] = { 0x0102030405060708ULL, 0xfedcba9876543210ULL };
    const uint8_t raw_bytes[5] = { 0x00, 0xff, 0x80, 0x7f, 0x42 };
    const char *utf8_str = "Rhenium \xF0\x9F\x9A\x80 Wire";
    const size_t utf8_len = strlen(utf8_str);
    const float fval = -3.25f;
    const double dval = -0.0;

    size_t sz_ps64 = 0, sz_pf32 = 0, sz_pf64 = 0;
    CHECK(rhn_pb_size_packed_sint64(14, packed_s64, 4, &sz_ps64) == ERR_OK, "sz ps64");
    CHECK(rhn_pb_size_packed_fixed32(15, 3, &sz_pf32) == ERR_OK, "sz pf32");
    CHECK(rhn_pb_size_packed_fixed64(16, 2, &sz_pf64) == ERR_OK, "sz pf64");

    size_t exact_total =
        rhn_pb_size_field_u64(1, UINT64_MAX) +
        rhn_pb_size_field_i64(2, INT64_MIN) +
        rhn_pb_size_field_u32(3, UINT32_MAX) +
        rhn_pb_size_field_i32(4, INT32_MIN) +
        rhn_pb_size_field_sint32(5, INT32_MIN) +
        rhn_pb_size_field_sint64(6, INT64_MIN) +
        rhn_pb_size_field_bool(7) +
        rhn_pb_size_field_fixed32(8) +
        rhn_pb_size_field_fixed32(9) +
        rhn_pb_size_field_fixed32(10) +
        rhn_pb_size_field_fixed64(11) +
        rhn_pb_size_field_fixed64(12) +
        rhn_pb_size_field_fixed64(13) +
        sz_ps64 + sz_pf32 + sz_pf64 +
        rhn_pb_size_field_bytes(17, 5) +
        rhn_pb_size_field_bytes(536870911u, utf8_len);

    uint8_t *msg = (uint8_t *)malloc(exact_total);
    CHECK(msg != NULL, "malloc exact msg");

    PbWriter w;
    rhn_pb_writer_init(&w, PB_FLAG_STRICT);
    CHECK(rhn_pb_write_field_u64(&w, msg, exact_total, 1, UINT64_MAX) == ERR_OK, "w f1");
    CHECK(rhn_pb_write_field_i64(&w, msg, exact_total, 2, INT64_MIN) == ERR_OK, "w f2");
    CHECK(rhn_pb_write_field_u32(&w, msg, exact_total, 3, UINT32_MAX) == ERR_OK, "w f3");
    CHECK(rhn_pb_write_field_i32(&w, msg, exact_total, 4, INT32_MIN) == ERR_OK, "w f4");
    CHECK(rhn_pb_write_field_sint32(&w, msg, exact_total, 5, INT32_MIN) == ERR_OK, "w f5");
    CHECK(rhn_pb_write_field_sint64(&w, msg, exact_total, 6, INT64_MIN) == ERR_OK, "w f6");
    CHECK(rhn_pb_write_field_bool(&w, msg, exact_total, 7, true) == ERR_OK, "w f7");
    CHECK(rhn_pb_write_field_fixed32(&w, msg, exact_total, 8, 0x89abcdefu) == ERR_OK, "w f8");
    CHECK(rhn_pb_write_field_sfixed32(&w, msg, exact_total, 9, INT32_MIN) == ERR_OK, "w f9");
    CHECK(rhn_pb_write_field_float(&w, msg, exact_total, 10, fval) == ERR_OK, "w f10");
    CHECK(rhn_pb_write_field_fixed64(&w, msg, exact_total, 11, 0x1122334455667788ULL) == ERR_OK, "w f11");
    CHECK(rhn_pb_write_field_sfixed64(&w, msg, exact_total, 12, INT64_MIN) == ERR_OK, "w f12");
    CHECK(rhn_pb_write_field_double(&w, msg, exact_total, 13, dval) == ERR_OK, "w f13");
    CHECK(rhn_pb_write_packed_sint64(&w, msg, exact_total, 14, packed_s64, 4) == ERR_OK, "w f14");
    CHECK(rhn_pb_write_packed_fixed32(&w, msg, exact_total, 15, packed_f32, 3) == ERR_OK, "w f15");
    CHECK(rhn_pb_write_packed_fixed64(&w, msg, exact_total, 16, packed_f64, 2) == ERR_OK, "w f16");
    CHECK(rhn_pb_write_field_bytes(&w, msg, exact_total, 17, raw_bytes, 5) == ERR_OK, "w f17");
    CHECK(rhn_pb_write_field_string(&w, msg, exact_total, 536870911u, (const uint8_t *)utf8_str, utf8_len) == ERR_OK, "w fmax");
    CHECK(w.pos == exact_total, "exact pre-calculated size matched written bytes");

    // Validate whole message
    PbMessageStats stats;
    CHECK(rhn_pb_validate_message(msg, exact_total, PB_FLAG_STRICT, &stats) == ERR_OK, "validate full msg");
    CHECK(stats.fields == 18 && stats.varints == 7 && stats.fixed32s == 3 &&
          stats.fixed64s == 3 && stats.len_delimited == 5, "validate full msg counts");

    // Read every field back and verify bit-exact values
    PbReader r;
    CHECK(rhn_pb_reader_init(&r, exact_total, PB_FLAG_STRICT) == ERR_OK, "r full init");
    PbTag tag;
    bool has = false;
    int seen = 0;
    while (rhn_pb_next_tag(msg, exact_total, &r, &tag, &has) == ERR_OK && has) {
        seen++;
        switch (tag.field_number) {
            case 1: { uint64_t v = 0; CHECK(rhn_pb_read_varint_u64(msg, exact_total, &r, &v) == ERR_OK && v == UINT64_MAX, "r f1"); break; }
            case 2: { int64_t v = 0; CHECK(rhn_pb_read_varint_i64(msg, exact_total, &r, &v) == ERR_OK && v == INT64_MIN, "r f2"); break; }
            case 3: { uint32_t v = 0; CHECK(rhn_pb_read_varint_u32(msg, exact_total, &r, &v) == ERR_OK && v == UINT32_MAX, "r f3"); break; }
            case 4: { int32_t v = 0; CHECK(rhn_pb_read_varint_i32(msg, exact_total, &r, &v) == ERR_OK && v == INT32_MIN, "r f4"); break; }
            case 5: { int32_t v = 0; CHECK(rhn_pb_read_sint32(msg, exact_total, &r, &v) == ERR_OK && v == INT32_MIN, "r f5"); break; }
            case 6: { int64_t v = 0; CHECK(rhn_pb_read_sint64(msg, exact_total, &r, &v) == ERR_OK && v == INT64_MIN, "r f6"); break; }
            case 7: { bool v = false; CHECK(rhn_pb_read_bool(msg, exact_total, &r, &v) == ERR_OK && v == true, "r f7"); break; }
            case 8: { uint32_t v = 0; CHECK(rhn_pb_read_fixed32(msg, exact_total, &r, &v) == ERR_OK && v == 0x89abcdefu, "r f8"); break; }
            case 9: { int32_t v = 0; CHECK(rhn_pb_read_sfixed32(msg, exact_total, &r, &v) == ERR_OK && v == INT32_MIN, "r f9"); break; }
            case 10: { float v = 0; CHECK(rhn_pb_read_float(msg, exact_total, &r, &v) == ERR_OK && flt_bits(v) == flt_bits(fval), "r f10"); break; }
            case 11: { uint64_t v = 0; CHECK(rhn_pb_read_fixed64(msg, exact_total, &r, &v) == ERR_OK && v == 0x1122334455667788ULL, "r f11"); break; }
            case 12: { int64_t v = 0; CHECK(rhn_pb_read_sfixed64(msg, exact_total, &r, &v) == ERR_OK && v == INT64_MIN, "r f12"); break; }
            case 13: { double v = 1.0; CHECK(rhn_pb_read_double(msg, exact_total, &r, &v) == ERR_OK && dbl_bits(v) == dbl_bits(dval), "r f13 -0.0"); break; }
            case 14: {
                int64_t out[4]; size_t cnt = 0;
                CHECK(rhn_pb_read_packed_sint64(msg, exact_total, &r, out, 4, &cnt) == ERR_OK &&
                      cnt == 4 && memcmp(out, packed_s64, sizeof(packed_s64)) == 0, "r f14");
                break;
            }
            case 15: {
                uint32_t out[3]; size_t cnt = 0;
                CHECK(rhn_pb_read_packed_fixed32(msg, exact_total, &r, out, 3, &cnt) == ERR_OK &&
                      cnt == 3 && memcmp(out, packed_f32, sizeof(packed_f32)) == 0, "r f15");
                break;
            }
            case 16: {
                uint64_t out[2]; size_t cnt = 0;
                CHECK(rhn_pb_read_packed_fixed64(msg, exact_total, &r, out, 2, &cnt) == ERR_OK &&
                      cnt == 2 && memcmp(out, packed_f64, sizeof(packed_f64)) == 0, "r f16");
                break;
            }
            case 17: {
                size_t s = 0, l = 0;
                CHECK(rhn_pb_read_bytes(msg, exact_total, &r, &s, &l) == ERR_OK &&
                      l == 5 && memcmp(msg + s, raw_bytes, 5) == 0, "r f17");
                break;
            }
            case 536870911u: {
                size_t s = 0, l = 0;
                CHECK(rhn_pb_read_string(msg, exact_total, &r, &s, &l) == ERR_OK &&
                      l == utf8_len && memcmp(msg + s, utf8_str, utf8_len) == 0, "r fmax");
                break;
            }
            default: CHECK(false, "unexpected field");
        }
    }
    CHECK(seen == 18 && rhn_pb_reader_eof(&r), "all 18 fields decoded");
    free(msg);
    return 0;
}

// ============================================================================
// 3. Adversarial, Overlong/Overflow Varints, Deep Nesting, Groups & DoS Tests
// ============================================================================

static int test_adversarial_and_groups(void) {
    PbReader r;
    uint64_t u64v = 0;
    uint32_t u32v = 0;
    int32_t i32v = 0;
    bool bv = false;

    // 1. Overlong varints rejected in strict mode, accepted in PB_FLAG_ALLOW_OVERLONG_VARINT
    const uint8_t overlong2[2] = { 0x80, 0x00 };
    const uint8_t overlong10[10] = { 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00 };
    CHECK(rhn_pb_reader_init(&r, 2, PB_FLAG_STRICT) == ERR_OK &&
          rhn_pb_read_varint_u64(overlong2, 2, &r, &u64v) == ERR_VARINT_OVERLONG, "reject 2-byte overlong");
    CHECK(rhn_pb_reader_init(&r, 10, PB_FLAG_STRICT) == ERR_OK &&
          rhn_pb_read_varint_u64(overlong10, 10, &r, &u64v) == ERR_VARINT_OVERLONG, "reject 10-byte overlong");
    CHECK(rhn_pb_reader_init(&r, 2, PB_FLAG_ALLOW_OVERLONG_VARINT) == ERR_OK &&
          rhn_pb_read_varint_u64(overlong2, 2, &r, &u64v) == ERR_OK && u64v == 0, "allow 2-byte overlong when opted in");
    CHECK(rhn_pb_reader_init(&r, 10, PB_FLAG_ALLOW_OVERLONG_VARINT) == ERR_OK &&
          rhn_pb_read_varint_u64(overlong10, 10, &r, &u64v) == ERR_OK && u64v == 1, "allow 10-byte overlong when opted in");

    // 2. 10th-byte overflow (> 0x01) & >10-byte varints ALWAYS rejected
    const uint8_t ovf_b9_2[10] = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02 };
    const uint8_t ovf_b9_7f[10] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f };
    const uint8_t ovf_11[11] = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01 };
    for (uint32_t fl = 0; fl <= 2; fl += 2) {
        CHECK(rhn_pb_reader_init(&r, 10, fl) == ERR_OK &&
              rhn_pb_read_varint_u64(ovf_b9_2, 10, &r, &u64v) == ERR_VARINT_OVERFLOW, "reject 10th byte = 0x02");
        CHECK(rhn_pb_reader_init(&r, 10, fl) == ERR_OK &&
              rhn_pb_read_varint_u64(ovf_b9_7f, 10, &r, &u64v) == ERR_VARINT_OVERFLOW, "reject 10th byte = 0x7f");
        CHECK(rhn_pb_reader_init(&r, 11, fl) == ERR_OK &&
              rhn_pb_read_varint_u64(ovf_11, 11, &r, &u64v) == ERR_VARINT_OVERFLOW, "reject 11-byte varint");
    }

    // 3. Truncated varint, truncated fixed32/fixed64
    const uint8_t trunc_v[3] = { 0x80, 0x80, 0x80 };
    CHECK(rhn_pb_reader_init(&r, 3, PB_FLAG_STRICT) == ERR_OK &&
          rhn_pb_read_varint_u64(trunc_v, 3, &r, &u64v) == ERR_UNEXPECTED_EOF, "reject truncated varint");
    CHECK(rhn_pb_reader_init(&r, 3, PB_FLAG_STRICT) == ERR_OK &&
          rhn_pb_read_fixed32(trunc_v, 3, &r, &u32v) == ERR_UNEXPECTED_EOF, "reject truncated fixed32");
    CHECK(rhn_pb_reader_init(&r, 3, PB_FLAG_STRICT) == ERR_OK &&
          rhn_pb_read_fixed64(trunc_v, 3, &r, &u64v) == ERR_UNEXPECTED_EOF, "reject truncated fixed64");

    // 4. int32/uint32/bool Protobuf wire spec conversion (default) vs PB_FLAG_STRICT_SCALARS rejection
    const uint8_t u32_ovf[5] = { 0x80, 0x80, 0x80, 0x80, 0x10 }; // 2^32 -> low 32 bits = 0
    CHECK(rhn_pb_reader_init(&r, 5, PB_FLAG_STRICT) == ERR_OK &&
          rhn_pb_read_varint_u32(u32_ovf, 5, &r, &u32v) == ERR_OK && u32v == 0u, "u32 default spec truncation");
    CHECK(rhn_pb_reader_init(&r, 5, PB_FLAG_STRICT_SCALARS) == ERR_OK &&
          rhn_pb_read_varint_u32(u32_ovf, 5, &r, &u32v) == ERR_INT32_OVERFLOW, "u32 strict overflow");

    const uint8_t i32_5b_neg1[5] = { 0xff, 0xff, 0xff, 0xff, 0x0f }; // 5-byte 0xFFFFFFFF -> -1 by default, rejected strict
    CHECK(rhn_pb_reader_init(&r, 5, PB_FLAG_STRICT) == ERR_OK &&
          rhn_pb_read_varint_i32(i32_5b_neg1, 5, &r, &i32v) == ERR_OK && i32v == -1, "i32 5-byte -1 spec truncation");
    CHECK(rhn_pb_reader_init(&r, 5, PB_FLAG_STRICT_SCALARS) == ERR_OK &&
          rhn_pb_read_varint_i32(i32_5b_neg1, 5, &r, &i32v) == ERR_INT32_OVERFLOW, "i32 strict rejects 5-byte 0xFFFFFFFF");

    const uint8_t bad_bool[1] = { 0x02 };
    CHECK(rhn_pb_reader_init(&r, 1, PB_FLAG_STRICT) == ERR_OK &&
          rhn_pb_read_bool(bad_bool, 1, &r, &bv) == ERR_OK && bv == true, "bool nonzero -> true per spec");
    CHECK(rhn_pb_reader_init(&r, 1, PB_FLAG_STRICT_SCALARS) == ERR_OK &&
          rhn_pb_read_bool(bad_bool, 1, &r, &bv) == ERR_INVALID_BOOL, "bool > 1 rejected in strict scalars");

    // Verify pb_reader_eof does NOT mask errors after truncated varint
    CHECK(rhn_pb_reader_init(&r, 3, PB_FLAG_STRICT) == ERR_OK &&
          rhn_pb_read_varint_u64(trunc_v, 3, &r, &u64v) == ERR_UNEXPECTED_EOF &&
          !rhn_pb_reader_eof(&r) && rhn_pb_reader_status(&r) == ERR_UNEXPECTED_EOF,
          "pb_reader_eof does not mask error");

    // Verify pb_skip_field takes (field_number, wire_type) and validates field_number for ALL wire types
    const uint8_t skip_v[1] = { 0x2a };
    CHECK(rhn_pb_reader_init(&r, 1, PB_FLAG_STRICT) == ERR_OK &&
          rhn_pb_skip_field(skip_v, 1, &r, 0u, PB_WIRE_VARINT) == ERR_INVALID_TAG,
          "pb_skip_field rejects field_number == 0 even for varint");
    CHECK(rhn_pb_reader_init(&r, 1, PB_FLAG_STRICT) == ERR_OK &&
          rhn_pb_skip_field(skip_v, 1, &r, 1u, PB_WIRE_VARINT) == ERR_OK && rhn_pb_reader_eof(&r),
          "pb_skip_field (field_number=1, wire_type=VARINT) succeeds");

    // Verify empty packed writer rejects invalid field_number == 0 (consistent with size helper)
    {
        PbWriter pw;
        uint8_t pbuf[8];
        uint64_t dummy = 0;
        rhn_pb_writer_init(&pw, PB_FLAG_STRICT);
        CHECK(rhn_pb_write_packed_u64(&pw, pbuf, sizeof(pbuf), 0u, &dummy, 0) == ERR_INVALID_ARG,
              "empty packed writer rejects field_number == 0");
    }

    // 5. Invalid tags (field 0, tag > u32::MAX, wire types 6 & 7, groups 3 & 4 in strict mode)
    PbMessageStats stats;
    const uint8_t tag_f0[2] = { 0x00, 0x01 };
    CHECK(rhn_pb_validate_message(tag_f0, 2, PB_FLAG_STRICT, &stats) == ERR_INVALID_TAG, "reject field_number == 0");
    const uint8_t tag_big[6] = { 0x80, 0x80, 0x80, 0x80, 0x10, 0x00 }; // raw tag 2^32
    CHECK(rhn_pb_validate_message(tag_big, 6, PB_FLAG_STRICT, &stats) == ERR_INVALID_TAG, "reject tag > u32::MAX");
    const uint8_t wt6[2] = { (1u << 3) | 6u, 0x00 };
    const uint8_t wt7[2] = { (1u << 3) | 7u, 0x00 };
    CHECK(rhn_pb_validate_message(wt6, 2, PB_FLAG_STRICT, &stats) == ERR_INVALID_WIRE_TYPE, "reject wire type 6");
    CHECK(rhn_pb_validate_message(wt7, 2, PB_FLAG_STRICT, &stats) == ERR_INVALID_WIRE_TYPE, "reject wire type 7");
    CHECK(rhn_pb_validate_message(wt6, 2, PB_FLAG_ALLOW_GROUPS, &stats) == ERR_INVALID_WIRE_TYPE, "reject wire type 6 even with groups");

    // 6. Legacy groups: rejected in strict mode, iteratively validated/skipped with PB_FLAG_ALLOW_GROUPS
    // Group field 1 containing varint field 2=42, nested group field 3 (with fixed32 field 4), end 3, end 1
    const uint8_t nested_group[] = {
        (1u << 3) | 3u,           // SGROUP 1
        (2u << 3) | 0u, 42,       // field 2 = 42
        (3u << 3) | 3u,           // SGROUP 3
        (4u << 3) | 5u, 1,2,3,4,  // field 4 = fixed32
        (3u << 3) | 4u,           // EGROUP 3
        (1u << 3) | 4u            // EGROUP 1
    };
    CHECK(rhn_pb_validate_message(nested_group, sizeof(nested_group), PB_FLAG_STRICT, &stats) == ERR_INVALID_WIRE_TYPE,
          "groups rejected in proto3 strict mode");
    CHECK(rhn_pb_validate_message(nested_group, sizeof(nested_group), PB_FLAG_ALLOW_GROUPS, &stats) == ERR_OK &&
          stats.groups == 1, "nested group skipped cleanly in PB_FLAG_ALLOW_GROUPS");

    // Mismatched EGROUP, stray EGROUP, unclosed SGROUP
    const uint8_t bad_grp_mismatch[2] = { (1u << 3) | 3u, (2u << 3) | 4u };
    const uint8_t bad_grp_stray[1] = { (1u << 3) | 4u };
    const uint8_t bad_grp_unclosed[1] = { (1u << 3) | 3u };
    CHECK(rhn_pb_validate_message(bad_grp_mismatch, 2, PB_FLAG_ALLOW_GROUPS, &stats) == ERR_UNMATCHED_GROUP, "mismatched EGROUP");
    CHECK(rhn_pb_validate_message(bad_grp_stray, 1, PB_FLAG_ALLOW_GROUPS, &stats) == ERR_UNMATCHED_GROUP, "stray EGROUP");
    CHECK(rhn_pb_validate_message(bad_grp_unclosed, 1, PB_FLAG_ALLOW_GROUPS, &stats) == ERR_UNEXPECTED_EOF, "unclosed SGROUP");

    // Group depth limit: 64 nested groups OK, 65 rejected
    uint8_t deep_grp[130];
    for (int i = 0; i < 64; i++) deep_grp[i] = (1u << 3) | 3u;
    for (int i = 0; i < 64; i++) deep_grp[64 + i] = (1u << 3) | 4u;
    CHECK(rhn_pb_validate_message(deep_grp, 128, PB_FLAG_ALLOW_GROUPS, &stats) == ERR_OK, "group depth 64 OK");
    for (int i = 0; i < 65; i++) deep_grp[i] = (1u << 3) | 3u;
    for (int i = 0; i < 65; i++) deep_grp[65 + i] = (1u << 3) | 4u;
    CHECK(rhn_pb_validate_message(deep_grp, 130, PB_FLAG_ALLOW_GROUPS, &stats) == ERR_DEPTH_LIMIT, "group depth 65 rejected");

    // 7. Huge length prefix DoS (UINT64_MAX length on 12-byte buffer)
    const uint8_t huge_len[12] = { 0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0x00 };
    CHECK(rhn_pb_validate_message(huge_len, 12, PB_FLAG_STRICT, &stats) == ERR_LENGTH_EXCEEDS_BOUNDS, "reject UINT64_MAX length prefix");

    // 8. Submessage nesting depth limit (64 OK, 65 rejected)
    // Build 65 nested submessages: field 1 LEN wrapping innermost empty message
    uint8_t nested_msg[256];
    size_t nlen = 0;
    for (int d = 0; d < 65; d++) {
        // Wrap current nlen bytes with tag 0x0a + length varint (fits in 1-2 bytes)
        uint8_t tmp[256];
        PbWriter tw;
        rhn_pb_writer_init(&tw, PB_FLAG_STRICT);
        CHECK(rhn_pb_write_field_bytes(&tw, tmp, sizeof(tmp), 1, nested_msg, nlen) == ERR_OK, "build deep submsg");
        memcpy(nested_msg, tmp, tw.pos);
        nlen = tw.pos;
    }
    PbReader cur;
    CHECK(rhn_pb_reader_init(&cur, nlen, PB_FLAG_STRICT) == ERR_OK, "deep submsg init");
    for (int d = 0; d < 64; d++) {
        PbTag t;
        PbReader child;
        CHECK(rhn_pb_read_tag(nested_msg, nlen, &cur, &t) == ERR_OK && t.field_number == 1, "deep submsg tag");
        CHECK(rhn_pb_read_submessage(nested_msg, nlen, &cur, &child) == ERR_OK, "deep submsg enter <= 64");
        cur = child;
    }
    PbTag t65;
    PbReader child65;
    CHECK(rhn_pb_read_tag(nested_msg, nlen, &cur, &t65) == ERR_OK, "deep submsg tag 65");
    CHECK(rhn_pb_read_submessage(nested_msg, nlen, &cur, &child65) == ERR_DEPTH_LIMIT, "submsg depth 65 rejected");

    // 9. Invalid UTF-8 rejected on both string read and string write
    const uint8_t bad_utf8_field[4] = { 0x0a, 0x02, 0xc0, 0xaf };
    CHECK(rhn_pb_reader_init(&r, 4, PB_FLAG_STRICT) == ERR_OK, "bad utf8 r init");
    PbTag utag;
    size_t us = 0, ul = 0;
    CHECK(rhn_pb_read_tag(bad_utf8_field, 4, &r, &utag) == ERR_OK, "bad utf8 tag");
    CHECK(rhn_pb_read_string(bad_utf8_field, 4, &r, &us, &ul) == ERR_INVALID_UTF8, "reject bad UTF-8 string read");
    PbWriter bw;
    uint8_t bbuf[16];
    rhn_pb_writer_init(&bw, PB_FLAG_STRICT);
    CHECK(rhn_pb_write_field_string(&bw, bbuf, sizeof(bbuf), 1, bad_utf8_field + 2, 2) == ERR_INVALID_UTF8, "reject bad UTF-8 string write");

    // 10. Invalid packed fixed32 / fixed64 lengths
    const uint8_t bad_pf32[5] = { 0x0a, 0x03, 0x01, 0x02, 0x03 };
    uint32_t pf32_out[2];
    size_t pcnt = 0;
    CHECK(rhn_pb_reader_init(&r, 5, PB_FLAG_STRICT) == ERR_OK &&
          rhn_pb_read_tag(bad_pf32, 5, &r, &utag) == ERR_OK &&
          rhn_pb_read_packed_fixed32(bad_pf32, 5, &r, pf32_out, 2, &pcnt) == ERR_INVALID_PACKED,
          "reject non-multiple-of-4 packed fixed32");
    const uint8_t bad_pf64[9] = { 0x0a, 0x07, 1,2,3,4,5,6,7 };
    uint64_t pf64_out[2];
    CHECK(rhn_pb_reader_init(&r, 9, PB_FLAG_STRICT) == ERR_OK &&
          rhn_pb_read_tag(bad_pf64, 9, &r, &utag) == ERR_OK &&
          rhn_pb_read_packed_fixed64(bad_pf64, 9, &r, pf64_out, 2, &pcnt) == ERR_INVALID_PACKED,
          "reject non-multiple-of-8 packed fixed64");

    // 11. --checked-exports C boundary checks
    int32_t rc = -99;
    rhenium_checked_status_t st = rhn_pb_validate_message_checked(nested_group, sizeof(nested_group), PB_FLAG_ALLOW_GROUPS, &stats, &rc);
    CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_OK, "pb checked validate ok");
    st = rhn_pb_validate_message_checked(NULL, 4, PB_FLAG_STRICT, &stats, &rc);
    CHECK(st == RHENIUM_CHECKED_ERR_NULL_POINTER, "pb checked null");
    uint8_t ov[16] = { 0 };
    rhn_pb_writer_init(&bw, PB_FLAG_STRICT);
    st = rhn_pb_write_field_bytes_checked(&bw, ov, 16, 1, ov, 4, &rc);
    CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP, "pb checked overlap");

    return 0;
}

int main(void) {
    if (test_official_protobuf_spec_examples() != 0) return 1;
    if (test_scalars_zigzag_and_sizing() != 0) return 1;
    if (test_adversarial_and_groups() != 0) return 1;

    printf("PASS: protobuf/ suite (%llu assertions passed: wire spec + zigzag + packed + groups + adversarial)\n",
           (unsigned long long)g_checks);
    return 0;
}
