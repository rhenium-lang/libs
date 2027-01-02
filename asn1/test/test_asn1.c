// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include "asn1_der.h"
#include "asn1_x509.h"

#ifdef WITH_OPENSSL
#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/objects.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#endif

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg, ...)                                                    \
    do {                                                                         \
        if (cond) {                                                              \
            g_pass++;                                                            \
        } else {                                                                 \
            g_fail++;                                                            \
            fprintf(stderr, "FAIL [%s:%d]: " msg "\n", __FILE__, __LINE__,       \
                    ##__VA_ARGS__);                                              \
        }                                                                        \
    } while (0)

// ============================================================================
// Minimal DER Builder Helpers (for self-contained adversarial test construction)
// ============================================================================

typedef struct Buf {
    uint8_t data[16384];
    size_t len;
} Buf;

static void buf_reset(Buf *b) { b->len = 0; }

static void buf_push(Buf *b, uint8_t v) {
    if (b->len < sizeof(b->data)) {
        b->data[b->len++] = v;
    }
}

static void buf_append(Buf *b, const uint8_t *p, size_t n) {
    if (b->len + n <= sizeof(b->data)) {
        memcpy(b->data + b->len, p, n);
        b->len += n;
    }
}

static void buf_wrap_tlv(Buf *out, uint8_t tag, const uint8_t *val, size_t len) {
    buf_push(out, tag);
    if (len < 128) {
        buf_push(out, (uint8_t)len);
    } else if (len < 256) {
        buf_push(out, 0x81u);
        buf_push(out, (uint8_t)len);
    } else {
        buf_push(out, 0x82u);
        buf_push(out, (uint8_t)(len >> 8));
        buf_push(out, (uint8_t)(len & 0xFFu));
    }
    buf_append(out, val, len);
}

// ============================================================================
// Part 1: Strict X.690 DER Unit & Adversarial CVE Tests (40+ cases)
// ============================================================================

static void test_der_primitives_and_adversarial(void) {
    // --- TLV structural adversarial payloads ---
    const uint8_t empty[] = {0};
    {
        DerCursor cur;
        DerTlv tlv;
        CHECK(rhn_der_cursor_init(empty, 0, &cur) == 0, "init empty");
        CHECK(rhn_der_read_tlv(empty, 0, &cur, &tlv) == -2, "empty input truncated");
    }

    // Indefinite length (BER 0x80) - CVE classic
    {
        const uint8_t p[] = {0x30, 0x80, 0x00, 0x00};
        DerCursor cur;
        DerTlv tlv;
        rhn_der_cursor_init(p, sizeof(p), &cur);
        CHECK(rhn_der_read_tlv(p, sizeof(p), &cur, &tlv) == -4, "reject BER indefinite length");
    }

    // Reserved length 0xFF
    {
        const uint8_t p[] = {0x04, 0xFF, 0x01};
        DerCursor cur;
        DerTlv tlv;
        rhn_der_cursor_init(p, sizeof(p), &cur);
        CHECK(rhn_der_read_tlv(p, sizeof(p), &cur, &tlv) == -6, "reject reserved 0xFF length");
    }

    // Non-minimal long-form length (< 128 in 1-byte long form)
    {
        const uint8_t p1[] = {0x02, 0x81, 0x01, 0x05};
        const uint8_t p2[] = {0x04, 0x81, 0x7F};
        const uint8_t p3[] = {0x04, 0x82, 0x00, 0x80};
        DerCursor cur;
        DerTlv tlv;
        rhn_der_cursor_init(p1, sizeof(p1), &cur);
        CHECK(rhn_der_read_tlv(p1, sizeof(p1), &cur, &tlv) == -5, "reject non-minimal length 0x81 0x01");
        rhn_der_cursor_init(p2, sizeof(p2), &cur);
        CHECK(rhn_der_read_tlv(p2, sizeof(p2), &cur, &tlv) == -5, "reject non-minimal length 0x81 0x7F");
        rhn_der_cursor_init(p3, sizeof(p3), &cur);
        CHECK(rhn_der_read_tlv(p3, sizeof(p3), &cur, &tlv) == -5, "reject leading zero length 0x82 0x00 0x80");
    }

    // Length > remaining input & 5-byte length overflow
    {
        const uint8_t p1[] = {0x04, 0x05, 0xAA, 0xBB};
        const uint8_t p2[] = {0x04, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00};
        const uint8_t p3[] = {0x04, 0x84, 0xFF, 0xFF, 0xFF, 0xFF};
        DerCursor cur;
        DerTlv tlv;
        rhn_der_cursor_init(p1, sizeof(p1), &cur);
        CHECK(rhn_der_read_tlv(p1, sizeof(p1), &cur, &tlv) == -2, "reject length > remaining");
        rhn_der_cursor_init(p2, sizeof(p2), &cur);
        CHECK(rhn_der_read_tlv(p2, sizeof(p2), &cur, &tlv) == -6, "reject 5-byte length overflow");
        rhn_der_cursor_init(p3, sizeof(p3), &cur);
        CHECK(rhn_der_read_tlv(p3, sizeof(p3), &cur, &tlv) == -6, "reject >MAX_DER_LEN length");
    }

    // High-tag-number form (valid canonical >= 31 vs non-canonical)
    {
        const uint8_t good[] = {0x1F, 0x1F, 0x01, 0x42}; // tag 31
        const uint8_t good2[] = {0x9F, 0x81, 0x00, 0x00}; // context tag 128
        const uint8_t bad_low[] = {0x1F, 0x1E, 0x00}; // tag 30 in high-tag form
        const uint8_t bad_lead[] = {0x1F, 0x80, 0x20, 0x00}; // leading 0x80
        const uint8_t bad_trunc[] = {0x1F, 0x81}; // truncated high tag
        const uint8_t bad_ovf[] = {0x1F, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F, 0x00}; // u32 overflow
        DerCursor cur;
        DerTlv tlv;
        rhn_der_cursor_init(good, sizeof(good), &cur);
        CHECK(rhn_der_read_tlv(good, sizeof(good), &cur, &tlv) == 0 && tlv.tag_number == 31, "valid high tag 31");
        rhn_der_cursor_init(good2, sizeof(good2), &cur);
        CHECK(rhn_der_read_tlv(good2, sizeof(good2), &cur, &tlv) == 0 && tlv.tag_number == 128 && tlv.tag_class == 0x80, "valid high tag 128");
        rhn_der_cursor_init(bad_low, sizeof(bad_low), &cur);
        CHECK(rhn_der_read_tlv(bad_low, sizeof(bad_low), &cur, &tlv) == -7, "reject non-canonical high tag < 31");
        rhn_der_cursor_init(bad_lead, sizeof(bad_lead), &cur);
        CHECK(rhn_der_read_tlv(bad_lead, sizeof(bad_lead), &cur, &tlv) == -7, "reject high tag leading 0x80");
        rhn_der_cursor_init(bad_trunc, sizeof(bad_trunc), &cur);
        CHECK(rhn_der_read_tlv(bad_trunc, sizeof(bad_trunc), &cur, &tlv) == -2, "reject truncated high tag");
        rhn_der_cursor_init(bad_ovf, sizeof(bad_ovf), &cur);
        CHECK(rhn_der_read_tlv(bad_ovf, sizeof(bad_ovf), &cur, &tlv) == -7, "reject high tag overflow");
    }

    // P1-1: Forbidden DER universal forms in generic der_read_tlv (EOC 00 00, primitive SEQUENCE 10 00, constructed UTF8String 2C ...)
    {
        const uint8_t eoc[] = {0x00, 0x00};
        const uint8_t prim_seq[] = {0x10, 0x00};
        const uint8_t cons_utf8[] = {0x2C, 0x03, 0x0C, 0x01, 'a'};
        DerCursor cur;
        DerTlv tlv;
        rhn_der_cursor_init(eoc, sizeof(eoc), &cur);
        CHECK(rhn_der_read_tlv(eoc, sizeof(eoc), &cur, &tlv) == -8, "P1-1 reject DER EOC 00 00");
        rhn_der_cursor_init(prim_seq, sizeof(prim_seq), &cur);
        CHECK(rhn_der_read_tlv(prim_seq, sizeof(prim_seq), &cur, &tlv) == -15, "P1-1 reject primitive SEQUENCE 10 00");
        rhn_der_cursor_init(cons_utf8, sizeof(cons_utf8), &cur);
        CHECK(rhn_der_read_tlv(cons_utf8, sizeof(cons_utf8), &cur, &tlv) == -15, "P1-1 reject constructed UTF8String");
    }

    // P1-2: Typed readers MUST restore cur.pos on failure (optional field probing)
    {
        const uint8_t seq[] = {0x02, 0x01, 0x05, 0x04, 0x01, 0xAA};
        DerCursor cur;
        uint8_t bval = 0;
        uint64_t uval = 0;
        rhn_der_cursor_init(seq, sizeof(seq), &cur);
        CHECK(rhn_der_read_boolean(seq, sizeof(seq), &cur, &bval) == -8 && cur.pos == 0,
              "P1-2 failed boolean read preserves cur.pos == 0");
        CHECK(rhn_der_read_integer_u64(seq, sizeof(seq), &cur, &uval) == 0 && uval == 5 && cur.pos == 3,
              "P1-2 subsequent integer read succeeds at pos 0");
    }

    // --- BOOLEAN (0x00 and 0xFF only) ---
    {
        const uint8_t b_false[] = {0x01, 0x01, 0x00};
        const uint8_t b_true[] = {0x01, 0x01, 0xFF};
        const uint8_t b_01[] = {0x01, 0x01, 0x01};
        const uint8_t b_7f[] = {0x01, 0x01, 0x7F};
        const uint8_t b_fe[] = {0x01, 0x01, 0xFE};
        const uint8_t b_len0[] = {0x01, 0x00};
        const uint8_t b_len2[] = {0x01, 0x02, 0x00, 0x00};
        const uint8_t b_cons[] = {0x21, 0x01, 0xFF};
        DerCursor cur;
        uint8_t v = 99;
        rhn_der_cursor_init(b_false, sizeof(b_false), &cur);
        CHECK(rhn_der_read_boolean(b_false, sizeof(b_false), &cur, &v) == 0 && v == 0, "bool false");
        rhn_der_cursor_init(b_true, sizeof(b_true), &cur);
        CHECK(rhn_der_read_boolean(b_true, sizeof(b_true), &cur, &v) == 0 && v == 1, "bool true");
        rhn_der_cursor_init(b_01, sizeof(b_01), &cur);
        CHECK(rhn_der_read_boolean(b_01, sizeof(b_01), &cur, &v) == -9, "reject non-DER bool 0x01");
        rhn_der_cursor_init(b_7f, sizeof(b_7f), &cur);
        CHECK(rhn_der_read_boolean(b_7f, sizeof(b_7f), &cur, &v) == -9, "reject non-DER bool 0x7F");
        rhn_der_cursor_init(b_fe, sizeof(b_fe), &cur);
        CHECK(rhn_der_read_boolean(b_fe, sizeof(b_fe), &cur, &v) == -9, "reject non-DER bool 0xFE");
        rhn_der_cursor_init(b_len0, sizeof(b_len0), &cur);
        CHECK(rhn_der_read_boolean(b_len0, sizeof(b_len0), &cur, &v) == -9, "reject empty bool");
        rhn_der_cursor_init(b_len2, sizeof(b_len2), &cur);
        CHECK(rhn_der_read_boolean(b_len2, sizeof(b_len2), &cur, &v) == -9, "reject 2-byte bool");
        rhn_der_cursor_init(b_cons, sizeof(b_cons), &cur);
        CHECK(rhn_der_read_boolean(b_cons, sizeof(b_cons), &cur, &v) == -15, "reject constructed bool");
    }

    // --- NULL ---
    {
        const uint8_t n_ok[] = {0x05, 0x00};
        const uint8_t n_bad[] = {0x05, 0x01, 0x00};
        const uint8_t n_cons[] = {0x25, 0x00};
        DerCursor cur;
        rhn_der_cursor_init(n_ok, sizeof(n_ok), &cur);
        CHECK(rhn_der_read_null(n_ok, sizeof(n_ok), &cur) == 0, "valid NULL");
        rhn_der_cursor_init(n_bad, sizeof(n_bad), &cur);
        CHECK(rhn_der_read_null(n_bad, sizeof(n_bad), &cur) == -12, "reject non-empty NULL");
        rhn_der_cursor_init(n_cons, sizeof(n_cons), &cur);
        CHECK(rhn_der_read_null(n_cons, sizeof(n_cons), &cur) == -15, "reject constructed NULL");
    }

    // --- INTEGER (minimal padding + u64 + signed i64 including INT64_MIN) ---
    {
        const uint8_t i_zero[] = {0x02, 0x01, 0x00};
        const uint8_t i_127[] = {0x02, 0x01, 0x7F};
        const uint8_t i_128[] = {0x02, 0x02, 0x00, 0x80};
        const uint8_t i_m1[] = {0x02, 0x01, 0xFF};
        const uint8_t i_m128[] = {0x02, 0x01, 0x80};
        const uint8_t i_m129[] = {0x02, 0x02, 0xFF, 0x7F};
        const uint8_t i_u64max[] = {0x02, 0x09, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
        const uint8_t i_i64max[] = {0x02, 0x08, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
        const uint8_t i_i64min[] = {0x02, 0x08, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        const uint8_t i_empty[] = {0x02, 0x00};
        const uint8_t i_pad0[] = {0x02, 0x02, 0x00, 0x00};
        const uint8_t i_pad0_7f[] = {0x02, 0x02, 0x00, 0x7F};
        const uint8_t i_padff[] = {0x02, 0x02, 0xFF, 0x80};
        const uint8_t i_padff2[] = {0x02, 0x02, 0xFF, 0xFF};
        const uint8_t i_cons[] = {0x22, 0x01, 0x00};
        const uint8_t i_u64ovf[] = {0x02, 0x09, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

        DerCursor cur;
        uint64_t uv = 0;
        int64_t iv = 0;

        rhn_der_cursor_init(i_zero, sizeof(i_zero), &cur);
        CHECK(rhn_der_read_integer_u64(i_zero, sizeof(i_zero), &cur, &uv) == 0 && uv == 0, "int 0");
        rhn_der_cursor_init(i_127, sizeof(i_127), &cur);
        CHECK(rhn_der_read_integer_u64(i_127, sizeof(i_127), &cur, &uv) == 0 && uv == 127, "int 127");
        rhn_der_cursor_init(i_128, sizeof(i_128), &cur);
        CHECK(rhn_der_read_integer_u64(i_128, sizeof(i_128), &cur, &uv) == 0 && uv == 128, "int 128");
        rhn_der_cursor_init(i_u64max, sizeof(i_u64max), &cur);
        CHECK(rhn_der_read_integer_u64(i_u64max, sizeof(i_u64max), &cur, &uv) == 0 && uv == UINT64_MAX, "int UINT64_MAX");
        rhn_der_cursor_init(i_u64ovf, sizeof(i_u64ovf), &cur);
        CHECK(rhn_der_read_integer_u64(i_u64ovf, sizeof(i_u64ovf), &cur, &uv) == -10, "reject u64 overflow");
        rhn_der_cursor_init(i_m1, sizeof(i_m1), &cur);
        CHECK(rhn_der_read_integer_u64(i_m1, sizeof(i_m1), &cur, &uv) == -10, "reject negative for u64");

        rhn_der_cursor_init(i_m1, sizeof(i_m1), &cur);
        CHECK(rhn_der_read_integer_i64(i_m1, sizeof(i_m1), &cur, &iv) == 0 && iv == -1, "i64 -1");
        rhn_der_cursor_init(i_m128, sizeof(i_m128), &cur);
        CHECK(rhn_der_read_integer_i64(i_m128, sizeof(i_m128), &cur, &iv) == 0 && iv == -128, "i64 -128");
        rhn_der_cursor_init(i_m129, sizeof(i_m129), &cur);
        CHECK(rhn_der_read_integer_i64(i_m129, sizeof(i_m129), &cur, &iv) == 0 && iv == -129, "i64 -129");
        rhn_der_cursor_init(i_i64max, sizeof(i_i64max), &cur);
        CHECK(rhn_der_read_integer_i64(i_i64max, sizeof(i_i64max), &cur, &iv) == 0 && iv == INT64_MAX, "i64 INT64_MAX");
        rhn_der_cursor_init(i_i64min, sizeof(i_i64min), &cur);
        CHECK(rhn_der_read_integer_i64(i_i64min, sizeof(i_i64min), &cur, &iv) == 0 && iv == INT64_MIN, "i64 INT64_MIN");
        rhn_der_cursor_init(i_u64max, sizeof(i_u64max), &cur);
        CHECK(rhn_der_read_integer_i64(i_u64max, sizeof(i_u64max), &cur, &iv) == -10, "reject i64 overflow");

        DerSpan sp;
        uint8_t neg = 0;
        rhn_der_cursor_init(i_empty, sizeof(i_empty), &cur);
        CHECK(rhn_der_read_integer_span(i_empty, sizeof(i_empty), &cur, &sp, &neg) == -10, "reject empty int");
        rhn_der_cursor_init(i_pad0, sizeof(i_pad0), &cur);
        CHECK(rhn_der_read_integer_span(i_pad0, sizeof(i_pad0), &cur, &sp, &neg) == -10, "reject non-minimal 00 00");
        rhn_der_cursor_init(i_pad0_7f, sizeof(i_pad0_7f), &cur);
        CHECK(rhn_der_read_integer_span(i_pad0_7f, sizeof(i_pad0_7f), &cur, &sp, &neg) == -10, "reject non-minimal 00 7F");
        rhn_der_cursor_init(i_padff, sizeof(i_padff), &cur);
        CHECK(rhn_der_read_integer_span(i_padff, sizeof(i_padff), &cur, &sp, &neg) == -10, "reject non-minimal FF 80");
        rhn_der_cursor_init(i_padff2, sizeof(i_padff2), &cur);
        CHECK(rhn_der_read_integer_span(i_padff2, sizeof(i_padff2), &cur, &sp, &neg) == -10, "reject non-minimal FF FF");
        rhn_der_cursor_init(i_cons, sizeof(i_cons), &cur);
        CHECK(rhn_der_read_integer_span(i_cons, sizeof(i_cons), &cur, &sp, &neg) == -15, "reject constructed int");
    }

    // --- BIT STRING ---
    {
        const uint8_t bs_ok[] = {0x03, 0x02, 0x03, 0xA8}; // 3 unused bits, low 3 bits 000
        const uint8_t bs_empty_ok[] = {0x03, 0x01, 0x00};
        const uint8_t bs_len0[] = {0x03, 0x00};
        const uint8_t bs_unused8[] = {0x03, 0x02, 0x08, 0x00};
        const uint8_t bs_unused255[] = {0x03, 0x02, 0xFF, 0x00};
        const uint8_t bs_empty_u1[] = {0x03, 0x01, 0x01};
        const uint8_t bs_pad_dirty1[] = {0x03, 0x02, 0x01, 0x01};
        const uint8_t bs_pad_dirty3[] = {0x03, 0x02, 0x03, 0x04};
        const uint8_t bs_cons[] = {0x23, 0x02, 0x00, 0xAA};
        DerCursor cur;
        DerSpan sp;
        uint8_t unused = 0;

        rhn_der_cursor_init(bs_ok, sizeof(bs_ok), &cur);
        CHECK(rhn_der_read_bit_string(bs_ok, sizeof(bs_ok), &cur, &sp, &unused) == 0 && unused == 3 && sp.len == 1, "valid bit string");
        rhn_der_cursor_init(bs_empty_ok, sizeof(bs_empty_ok), &cur);
        CHECK(rhn_der_read_bit_string(bs_empty_ok, sizeof(bs_empty_ok), &cur, &sp, &unused) == 0 && unused == 0 && sp.len == 0, "valid empty bit string");
        rhn_der_cursor_init(bs_len0, sizeof(bs_len0), &cur);
        CHECK(rhn_der_read_bit_string(bs_len0, sizeof(bs_len0), &cur, &sp, &unused) == -11, "reject 0-byte bit string");
        rhn_der_cursor_init(bs_unused8, sizeof(bs_unused8), &cur);
        CHECK(rhn_der_read_bit_string(bs_unused8, sizeof(bs_unused8), &cur, &sp, &unused) == -11, "reject unused=8");
        rhn_der_cursor_init(bs_unused255, sizeof(bs_unused255), &cur);
        CHECK(rhn_der_read_bit_string(bs_unused255, sizeof(bs_unused255), &cur, &sp, &unused) == -11, "reject unused=255");
        rhn_der_cursor_init(bs_empty_u1, sizeof(bs_empty_u1), &cur);
        CHECK(rhn_der_read_bit_string(bs_empty_u1, sizeof(bs_empty_u1), &cur, &sp, &unused) == -11, "reject empty bit string with unused=1");
        rhn_der_cursor_init(bs_pad_dirty1, sizeof(bs_pad_dirty1), &cur);
        CHECK(rhn_der_read_bit_string(bs_pad_dirty1, sizeof(bs_pad_dirty1), &cur, &sp, &unused) == -11, "reject dirty pad bit (unused=1)");
        rhn_der_cursor_init(bs_pad_dirty3, sizeof(bs_pad_dirty3), &cur);
        CHECK(rhn_der_read_bit_string(bs_pad_dirty3, sizeof(bs_pad_dirty3), &cur, &sp, &unused) == -11, "reject dirty pad bit (unused=3)");
        rhn_der_cursor_init(bs_cons, sizeof(bs_cons), &cur);
        CHECK(rhn_der_read_bit_string(bs_cons, sizeof(bs_cons), &cur, &sp, &unused) == -15, "reject constructed bit string");
    }

    // --- OCTET STRING (reject constructed in DER) ---
    {
        const uint8_t os_cons[] = {0x24, 0x03, 0x04, 0x01, 0xAA};
        DerCursor cur;
        DerSpan sp;
        rhn_der_cursor_init(os_cons, sizeof(os_cons), &cur);
        CHECK(rhn_der_read_octet_string(os_cons, sizeof(os_cons), &cur, &sp) == -15, "reject constructed octet string");
    }

    // --- OBJECT IDENTIFIER ---
    {
        // sha256WithRSAEncryption: 1.2.840.113549.1.1.11
        const uint8_t oid_ok[] = {0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B};
        const uint8_t oid_empty[] = {0x06, 0x00};
        const uint8_t oid_nonmin1[] = {0x06, 0x02, 0x80, 0x2A};
        const uint8_t oid_nonmin2[] = {0x06, 0x03, 0x2A, 0x80, 0x01};
        const uint8_t oid_trunc[] = {0x06, 0x02, 0x2A, 0x81};
        const uint8_t oid_ovf[] = {0x06, 0x0B, 0x2A, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F};
        const uint8_t oid_cons[] = {0x26, 0x01, 0x2A};

        DerCursor cur;
        DerSpan sp;
        size_t cnt = 0;
        uint64_t arcs[16];
        rhn_der_cursor_init(oid_ok, sizeof(oid_ok), &cur);
        CHECK(rhn_der_read_oid(oid_ok, sizeof(oid_ok), &cur, &sp, &cnt) == 0 && cnt == 7, "valid sha256WithRSA OID");
        CHECK(rhn_der_decode_oid_arcs(oid_ok, sizeof(oid_ok), sp.start, sp.len, arcs, 16, &cnt) == 0
                  && cnt == 7 && arcs[0] == 1 && arcs[1] == 2 && arcs[2] == 840
                  && arcs[3] == 113549 && arcs[4] == 1 && arcs[5] == 1 && arcs[6] == 11,
              "decode sha256WithRSA OID arcs");
        CHECK(rhn_der_decode_oid_arcs(oid_ok, sizeof(oid_ok), sp.start, sp.len, arcs, 4, &cnt) == -16, "OID small out_arcs");

        rhn_der_cursor_init(oid_empty, sizeof(oid_empty), &cur);
        CHECK(rhn_der_read_oid(oid_empty, sizeof(oid_empty), &cur, &sp, &cnt) == -13, "reject empty OID");
        rhn_der_cursor_init(oid_nonmin1, sizeof(oid_nonmin1), &cur);
        CHECK(rhn_der_read_oid(oid_nonmin1, sizeof(oid_nonmin1), &cur, &sp, &cnt) == -13, "reject non-minimal first arc 0x80");
        rhn_der_cursor_init(oid_nonmin2, sizeof(oid_nonmin2), &cur);
        CHECK(rhn_der_read_oid(oid_nonmin2, sizeof(oid_nonmin2), &cur, &sp, &cnt) == -13, "reject non-minimal sub-arc 0x80");
        rhn_der_cursor_init(oid_trunc, sizeof(oid_trunc), &cur);
        CHECK(rhn_der_read_oid(oid_trunc, sizeof(oid_trunc), &cur, &sp, &cnt) == -13, "reject truncated base-128 OID");
        rhn_der_cursor_init(oid_ovf, sizeof(oid_ovf), &cur);
        CHECK(rhn_der_read_oid(oid_ovf, sizeof(oid_ovf), &cur, &sp, &cnt) == -13, "reject u64 overflow OID");
        rhn_der_cursor_init(oid_cons, sizeof(oid_cons), &cur);
        CHECK(rhn_der_read_oid(oid_cons, sizeof(oid_cons), &cur, &sp, &cnt) == -15, "reject constructed OID");
    }

    // --- UTCTime & GeneralizedTime ---
    {
        struct TimeCase {
            uint8_t tag;
            const char *str;
            uint8_t allow_frac;
            int expect_ok;
            int64_t expect_epoch;
        } cases[] = {
            {0x17, "700101000000Z", 0, 1, 0LL},
            {0x17, "500101000000Z", 0, 1, -631152000LL},
            {0x17, "991231235959Z", 0, 1, 946684799LL},
            {0x17, "000229120000Z", 0, 1, 951825600LL},  // 2000 leap year
            {0x17, "240229000000Z", 0, 1, 1709164800LL}, // 2024 leap year
            {0x17, "491231235959Z", 0, 1, 2524607999LL}, // 2049
            // Invalid UTCTime
            {0x17, "260230000000Z", 0, 0, 0},            // Feb 30
            {0x17, "250229000000Z", 0, 0, 0},            // 2025 non-leap Feb 29
            {0x17, "260431000000Z", 0, 0, 0},            // Apr 31
            {0x17, "260001000000Z", 0, 0, 0},            // month 00
            {0x17, "261301000000Z", 0, 0, 0},            // month 13
            {0x17, "260100000000Z", 0, 0, 0},            // day 00
            {0x17, "260101240000Z", 0, 0, 0},            // hour 24
            {0x17, "260101006000Z", 0, 0, 0},            // min 60
            {0x17, "260101000060Z", 0, 0, 0},            // sec 60
            {0x17, "2601010000Z",   0, 0, 0},            // missing seconds
            {0x17, "260101000000+0000", 0, 0, 0},        // tz offset forbidden in DER
            {0x17, "260101000000z", 0, 0, 0},            // lowercase z
            // GeneralizedTime
            {0x18, "20550615123045Z", 0, 1, 2696675445LL},
            {0x18, "20000229000000Z", 0, 1, 951782400LL},
            {0x18, "20260101000000.5Z", 1, 1, 1767225600LL},
            {0x18, "20260101000000.5Z", 0, 0, 0},        // frac rejected when allow_frac=0
            {0x18, "20260101000000.50Z", 1, 0, 0},       // trailing 0 forbidden in DER
            {0x18, "20260101000000.Z", 1, 0, 0},         // empty frac
            {0x18, "20260101000000,5Z", 1, 0, 0},        // comma forbidden in DER
            {0x18, "19000229000000Z", 0, 0, 0},          // 1900 not a leap year
            {0x18, "21000229000000Z", 0, 0, 0},          // 2100 not a leap year
            {0x18, "20550230000000Z", 0, 0, 0},          // Feb 30
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            Buf b;
            buf_reset(&b);
            buf_wrap_tlv(&b, cases[i].tag, (const uint8_t *)cases[i].str, strlen(cases[i].str));
            DerCursor cur;
            DerTime tm;
            rhn_der_cursor_init(b.data, b.len, &cur);
            int32_t rc = rhn_der_read_time(b.data, b.len, &cur, cases[i].allow_frac, &tm);
            if (cases[i].expect_ok) {
                CHECK(rc == 0 && tm.epoch_sec == cases[i].expect_epoch,
                      "valid time '%s': rc=%d epoch=%lld exp=%lld",
                      cases[i].str, rc, (long long)tm.epoch_sec, (long long)cases[i].expect_epoch);
            } else {
                CHECK(rc == -14, "reject invalid time '%s': got rc=%d", cases[i].str, rc);
            }
        }
    }
}

// ============================================================================
// Part 2: Real OpenSSL 3.5.9 X.509v3 Certs & Differential Field Verification
// ============================================================================

static int load_file(const char *path, uint8_t *out, size_t cap, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    size_t n = fread(out, 1, cap, f);
    int err = ferror(f);
    fclose(f);
    if (err || n == 0 || n == cap) return 0;
    *out_len = n;
    return 1;
}

#ifdef WITH_OPENSSL
static int64_t openssl_asn1_time_to_epoch(const ASN1_TIME *t) {
    struct tm tm_val;
    memset(&tm_val, 0, sizeof(tm_val));
    if (!ASN1_TIME_to_tm(t, &tm_val)) {
        return INT64_MIN;
    }
    return (int64_t)timegm(&tm_val);
}

static void compare_cert_against_openssl(const char *label, const uint8_t *der, size_t der_len) {
    const unsigned char *p = der;
    X509 *ox = d2i_X509(NULL, &p, (long)der_len);
    CHECK(ox != NULL && (size_t)(p - der) == der_len, "%s: OpenSSL d2i_X509", label);
    if (!ox) return;

    X509Cert cert;
    X509SanEntry sans[32];
    size_t san_written = 0;
    int32_t rc = -999;
    rhenium_checked_status_t cst = rhn_x509_parse_cert_checked(
        der, der_len, &cert, sans, 32, &san_written, &rc);
    CHECK(cst == RHENIUM_CHECKED_OK && rc == 0,
          "%s: rhn_x509_parse_cert_checked cst=%d rc=%d", label, (int)cst, rc);
    if (cst != RHENIUM_CHECKED_OK || rc != 0) {
        X509_free(ox);
        return;
    }

    // 1. Version
    long o_ver = X509_get_version(ox) + 1;
    CHECK((long)cert.version == o_ver, "%s: version %u vs OpenSSL %ld", label, cert.version, o_ver);

    // 2. tbsCertificate raw bytes
    unsigned char *o_tbs = NULL;
    int o_tbs_len = i2d_re_X509_tbs(ox, &o_tbs);
    CHECK(o_tbs_len > 0 && (size_t)o_tbs_len == cert.tbs_raw.len
              && memcmp(der + cert.tbs_raw.start, o_tbs, cert.tbs_raw.len) == 0,
          "%s: tbsCertificate raw DER exact match (%zu vs %d)", label, cert.tbs_raw.len, o_tbs_len);
    OPENSSL_free(o_tbs);

    // 3. Serial number raw bytes (compare big-endian magnitude via BIGNUM)
    const ASN1_INTEGER *o_ser = X509_get0_serialNumber(ox);
    BIGNUM *bn_o = ASN1_INTEGER_to_BN(o_ser, NULL);
    BIGNUM *bn_r = BN_bin2bn(der + cert.serial_raw.start, (int)cert.serial_raw.len, NULL);
    CHECK(bn_o && bn_r && BN_cmp(bn_o, bn_r) == 0, "%s: serialNumber exact match", label);
    BN_free(bn_o);
    BN_free(bn_r);

    // 4. Signature Algorithm OID
    const X509_ALGOR *o_alg = X509_get0_tbs_sigalg(ox);
    const ASN1_OBJECT *o_oid = NULL;
    X509_ALGOR_get0(&o_oid, NULL, NULL, o_alg);
    unsigned char *o_oid_der = NULL;
    int o_oid_der_len = i2d_ASN1_OBJECT(o_oid, &o_oid_der);
    // i2d_ASN1_OBJECT emits [0x06, len, val...]; skip 2-byte short header for standard OIDs
    CHECK(o_oid_der_len > 2 && o_oid_der[0] == 0x06 && (size_t)o_oid_der[1] == cert.sig_alg_oid.len
              && memcmp(der + cert.sig_alg_oid.start, o_oid_der + 2, cert.sig_alg_oid.len) == 0,
          "%s: sig_alg OID exact match", label);
    OPENSSL_free(o_oid_der);

    // 5. Issuer & Subject raw DER
    unsigned char *o_iss = NULL;
    int o_iss_len = i2d_X509_NAME(X509_get_issuer_name(ox), &o_iss);
    CHECK(o_iss_len > 0 && (size_t)o_iss_len == cert.issuer_raw.len
              && memcmp(der + cert.issuer_raw.start, o_iss, cert.issuer_raw.len) == 0,
          "%s: issuer_raw DER exact match", label);
    OPENSSL_free(o_iss);

    unsigned char *o_sub = NULL;
    int o_sub_len = i2d_X509_NAME(X509_get_subject_name(ox), &o_sub);
    CHECK(o_sub_len > 0 && (size_t)o_sub_len == cert.subject_raw.len
              && memcmp(der + cert.subject_raw.start, o_sub, cert.subject_raw.len) == 0,
          "%s: subject_raw DER exact match", label);
    OPENSSL_free(o_sub);

    // 6. Validity UTC timestamps
    int64_t o_nb = openssl_asn1_time_to_epoch(X509_get0_notBefore(ox));
    int64_t o_na = openssl_asn1_time_to_epoch(X509_get0_notAfter(ox));
    CHECK(cert.not_before_epoch == o_nb, "%s: notBefore %lld vs %lld",
          label, (long long)cert.not_before_epoch, (long long)o_nb);
    CHECK(cert.not_after_epoch == o_na, "%s: notAfter %lld vs %lld",
          label, (long long)cert.not_after_epoch, (long long)o_na);

    // 7. SubjectPublicKeyInfo raw DER + key bytes
    X509_PUBKEY *o_pk = X509_get_X509_PUBKEY(ox);
    unsigned char *o_spki = NULL;
    int o_spki_len = i2d_X509_PUBKEY(o_pk, &o_spki);
    CHECK(o_spki_len > 0 && (size_t)o_spki_len == cert.spki_raw.len
              && memcmp(der + cert.spki_raw.start, o_spki, cert.spki_raw.len) == 0,
          "%s: spki_raw DER exact match", label);
    OPENSSL_free(o_spki);

    const unsigned char *o_pk_bytes = NULL;
    int o_pk_len = 0;
    X509_PUBKEY_get0_param(NULL, &o_pk_bytes, &o_pk_len, NULL, o_pk);
    CHECK(o_pk_len > 0 && (size_t)o_pk_len == cert.spki_key_bytes.len
              && memcmp(der + cert.spki_key_bytes.start, o_pk_bytes, cert.spki_key_bytes.len) == 0,
          "%s: spki_key_bytes exact match", label);

    // 8. Signature value bytes
    const ASN1_BIT_STRING *o_sig = NULL;
    X509_get0_signature(&o_sig, NULL, ox);
    CHECK(o_sig != NULL && (size_t)o_sig->length == cert.sig_value_bytes.len
              && memcmp(der + cert.sig_value_bytes.start, o_sig->data, cert.sig_value_bytes.len) == 0,
          "%s: signatureValue exact match", label);

    // 9. BasicConstraints
    uint32_t ext_flags = X509_get_extension_flags(ox);
    int o_has_bc = (ext_flags & EXFLAG_BCONS) != 0;
    int o_is_ca = (ext_flags & EXFLAG_CA) != 0;
    long o_pathlen = X509_get_pathlen(ox);
    CHECK(cert.has_basic_constraints == (uint8_t)o_has_bc, "%s: has_basic_constraints", label);
    if (o_has_bc) {
        CHECK(cert.is_ca == (uint8_t)o_is_ca, "%s: is_ca %u vs %d", label, cert.is_ca, o_is_ca);
        if (o_pathlen >= 0) {
            CHECK(cert.has_path_len == 1 && (long)cert.path_len == o_pathlen,
                  "%s: path_len %u vs %ld", label, cert.path_len, o_pathlen);
        } else {
            CHECK(cert.has_path_len == 0, "%s: no path_len", label);
        }
    }

    // 10. KeyUsage (map OpenSSL KU_* bits to our RFC 5280 bit indices 0..8)
    int o_has_ku = (ext_flags & EXFLAG_KUSAGE) != 0;
    CHECK(cert.has_key_usage == (uint8_t)o_has_ku, "%s: has_key_usage", label);
    if (o_has_ku) {
        uint32_t oku = X509_get_key_usage(ox);
        uint16_t exp_ku = 0;
        if (oku & KU_DIGITAL_SIGNATURE) exp_ku |= 0x0001u;
        if (oku & KU_NON_REPUDIATION)   exp_ku |= 0x0002u;
        if (oku & KU_KEY_ENCIPHERMENT)  exp_ku |= 0x0004u;
        if (oku & KU_DATA_ENCIPHERMENT) exp_ku |= 0x0008u;
        if (oku & KU_KEY_AGREEMENT)     exp_ku |= 0x0010u;
        if (oku & KU_KEY_CERT_SIGN)     exp_ku |= 0x0020u;
        if (oku & KU_CRL_SIGN)          exp_ku |= 0x0040u;
        if (oku & KU_ENCIPHER_ONLY)     exp_ku |= 0x0080u;
        if (oku & KU_DECIPHER_ONLY)     exp_ku |= 0x0100u;
        CHECK(cert.key_usage_bits == exp_ku,
              "%s: key_usage 0x%04x vs OpenSSL 0x%04x", label, cert.key_usage_bits, exp_ku);
    }

    // 11. SubjectAltName entries (array AND streaming cursor!)
    GENERAL_NAMES *o_sans = (GENERAL_NAMES *)X509_get_ext_d2i(ox, NID_subject_alt_name, NULL, NULL);
    if (o_sans) {
        int o_cnt = sk_GENERAL_NAME_num(o_sans);
        CHECK(cert.has_san == 1 && (int)cert.san_total_count == o_cnt && (int)san_written == o_cnt,
              "%s: SAN count %u/%zu vs OpenSSL %d", label, cert.san_total_count, san_written, o_cnt);

        size_t sp_pos = cert.san_ext_raw.start;
        for (int i = 0; i < o_cnt; i++) {
            const GENERAL_NAME *gn = sk_GENERAL_NAME_value(o_sans, i);
            X509SanEntry streamed;
            int32_t s_rc = rhn_x509_next_san(der, der_len, cert.san_ext_raw.start,
                                             cert.san_ext_raw.len, &sp_pos, &streamed);
            CHECK(s_rc == 0 && streamed.kind == sans[i].kind
                      && streamed.value.start == sans[i].value.start
                      && streamed.value.len == sans[i].value.len,
                  "%s: SAN[%d] streaming parity", label, i);
            if (gn->type == GEN_DNS) {
                const ASN1_STRING *s = gn->d.dNSName;
                CHECK(sans[i].kind == 2 && (size_t)ASN1_STRING_length(s) == sans[i].value.len
                          && memcmp(der + sans[i].value.start, ASN1_STRING_get0_data(s), sans[i].value.len) == 0,
                      "%s: SAN[%d] DNS exact match", label, i);
            } else if (gn->type == GEN_IPADD) {
                const ASN1_STRING *s = gn->d.iPAddress;
                CHECK(sans[i].kind == 7 && (size_t)ASN1_STRING_length(s) == sans[i].value.len
                          && memcmp(der + sans[i].value.start, ASN1_STRING_get0_data(s), sans[i].value.len) == 0,
                      "%s: SAN[%d] IP exact match", label, i);
            } else if (gn->type == GEN_EMAIL) {
                const ASN1_STRING *s = gn->d.rfc822Name;
                CHECK(sans[i].kind == 1 && (size_t)ASN1_STRING_length(s) == sans[i].value.len
                          && memcmp(der + sans[i].value.start, ASN1_STRING_get0_data(s), sans[i].value.len) == 0,
                      "%s: SAN[%d] EMAIL exact match", label, i);
            } else if (gn->type == GEN_URI) {
                const ASN1_STRING *s = gn->d.uniformResourceIdentifier;
                CHECK(sans[i].kind == 6 && (size_t)ASN1_STRING_length(s) == sans[i].value.len
                          && memcmp(der + sans[i].value.start, ASN1_STRING_get0_data(s), sans[i].value.len) == 0,
                      "%s: SAN[%d] URI exact match", label, i);
            }
        }
        X509SanEntry eof_ent;
        CHECK(rhn_x509_next_san(der, der_len, cert.san_ext_raw.start,
                                cert.san_ext_raw.len, &sp_pos, &eof_ent) == 1,
              "%s: SAN stream EOF", label);
        GENERAL_NAMES_free(o_sans);
    } else {
        CHECK(cert.has_san == 0 && san_written == 0, "%s: no SAN", label);
    }

    X509_free(ox);
}
#endif

static void test_real_openssl_certs(uint8_t *ecdsa_der_out, size_t *ecdsa_len_out) {
    const char *cmd =
        "set -e\n"
        "DIR=build/test_certs\n"
        "rm -rf \"$DIR\" && mkdir -p \"$DIR\"\n"
        ": > \"$DIR/index.txt\"\n"
        "printf '01\\n' > \"$DIR/serial\"\n"
        "# 1. RSA-2048 X.509v3 Root CA with GeneralizedTime 2055 + BasicConstraints pathlen:2\n"
        "#    Uses openssl ca -startdate/-enddate (portable across OpenSSL 1.1.1 / 3.0 / 3.2+).\n"
        "cat > \"$DIR/ca.cnf\" << 'EOF'\n"
        "[ca]\n"
        "default_ca = CA_default\n"
        "[CA_default]\n"
        "dir = build/test_certs\n"
        "database = $dir/index.txt\n"
        "new_certs_dir = $dir\n"
        "serial = $dir/serial\n"
        "default_md = sha256\n"
        "policy = policy_any\n"
        "x509_extensions = v3_ca\n"
        "unique_subject = no\n"
        "[policy_any]\n"
        "commonName = supplied\n"
        "organizationName = optional\n"
        "countryName = optional\n"
        "[req]\n"
        "distinguished_name = dn\n"
        "prompt = no\n"
        "[dn]\n"
        "CN = Rhenium Test Root CA\n"
        "O = Rhenium Project\n"
        "C = US\n"
        "[v3_ca]\n"
        "basicConstraints = critical, CA:TRUE, pathlen:2\n"
        "keyUsage = critical, keyCertSign, cRLSign\n"
        "subjectKeyIdentifier = hash\n"
        "EOF\n"
        "/usr/bin/openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out \"$DIR/ca.key\" 2>/dev/null\n"
        "/usr/bin/openssl req -new -key \"$DIR/ca.key\" -config \"$DIR/ca.cnf\" -out \"$DIR/ca.csr\" 2>/dev/null\n"
        "/usr/bin/openssl ca -batch -selfsign -notext -config \"$DIR/ca.cnf\" "
        "  -in \"$DIR/ca.csr\" -keyfile \"$DIR/ca.key\" "
        "  -startdate 260101000000Z -enddate 20550615123045Z "
        "  -out \"$DIR/ca_rsa.pem\" 2>/dev/null\n"
        "/usr/bin/openssl x509 -in \"$DIR/ca_rsa.pem\" -outform DER -out \"$DIR/ca_rsa.der\" 2>/dev/null\n"
        "# 2. ECDSA P-256 Leaf Server cert signed by Root CA (SAN DNS/IPv4/IPv6/email/URI/RID)\n"
        "cat > \"$DIR/leaf.cnf\" << 'EOF'\n"
        "[req]\n"
        "distinguished_name = dn\n"
        "prompt = no\n"
        "[dn]\n"
        "CN = api.rhenium-lang.org\n"
        "O = Rhenium Project\n"
        "[v3_leaf]\n"
        "basicConstraints = critical, CA:FALSE\n"
        "keyUsage = critical, digitalSignature, keyEncipherment\n"
        "subjectAltName = DNS:example.com, DNS:*.api.example.com, IP:192.0.2.1, IP:2001:db8::1, email:ops@example.com, URI:https://example.com/id, RID:1.2.840.113549.1.1.11\n"
        "EOF\n"
        "/usr/bin/openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out \"$DIR/leaf.key\" 2>/dev/null\n"
        "/usr/bin/openssl req -new -key \"$DIR/leaf.key\" -config \"$DIR/leaf.cnf\" -out \"$DIR/leaf.csr\" 2>/dev/null\n"
        "/usr/bin/openssl x509 -req -in \"$DIR/leaf.csr\" -CA \"$DIR/ca_rsa.pem\" -CAkey \"$DIR/ca.key\" -CAcreateserial "
        "  -extfile \"$DIR/leaf.cnf\" -extensions v3_leaf -days 1460 "
        "  -outform DER -out \"$DIR/leaf_ecdsa.der\" 2>/dev/null\n"
        "# 3. Ed25519 X.509v3 cert (no AlgorithmIdentifier params + GeneralizedTime >=2050 + empty subject with critical SAN)\n"
        "cat > \"$DIR/ed.cnf\" << 'EOF'\n"
        "[v3_ed_ca]\n"
        "basicConstraints = critical, CA:TRUE\n"
        "keyUsage = critical, keyCertSign\n"
        "[v3_ed]\n"
        "basicConstraints = CA:FALSE\n"
        "keyUsage = critical, digitalSignature\n"
        "subjectAltName = critical, DNS:ed25519.example.org, IP:10.0.0.42\n"
        "EOF\n"
        "/usr/bin/openssl genpkey -algorithm ED25519 -out \"$DIR/ed_ca.key\" 2>/dev/null\n"
        "/usr/bin/openssl req -new -key \"$DIR/ed_ca.key\" -subj \"/CN=Ed25519 Test CA\" -out \"$DIR/ed_ca.csr\" 2>/dev/null\n"
        "/usr/bin/openssl x509 -req -in \"$DIR/ed_ca.csr\" -signkey \"$DIR/ed_ca.key\" "
        "  -extfile \"$DIR/ed.cnf\" -extensions v3_ed_ca -days 12500 "
        "  -out \"$DIR/ed_ca.pem\" 2>/dev/null\n"
        "/usr/bin/openssl genpkey -algorithm ED25519 -out \"$DIR/ed.key\" 2>/dev/null\n"
        "/usr/bin/openssl req -new -key \"$DIR/ed.key\" -subj \"/\" -out \"$DIR/ed.csr\" 2>/dev/null\n"
        "/usr/bin/openssl x509 -req -in \"$DIR/ed.csr\" -CA \"$DIR/ed_ca.pem\" -CAkey \"$DIR/ed_ca.key\" -CAcreateserial "
        "  -extfile \"$DIR/ed.cnf\" -extensions v3_ed -days 12500 "
        "  -outform DER -out \"$DIR/ed25519.der\" 2>/dev/null\n"
        "# 4. ECDSA P-384 cert testing 9-bit KeyUsage (decipherOnly bit 8)\n"
        "cat > \"$DIR/p384.cnf\" << 'EOF'\n"
        "[v3_p384]\n"
        "keyUsage = critical, digitalSignature, keyAgreement, decipherOnly\n"
        "EOF\n"
        "/usr/bin/openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp384r1 -out \"$DIR/p384.key\" 2>/dev/null\n"
        "/usr/bin/openssl req -new -key \"$DIR/p384.key\" -subj \"/CN=p384.example.org\" -out \"$DIR/p384.csr\" 2>/dev/null\n"
        "/usr/bin/openssl x509 -req -in \"$DIR/p384.csr\" -signkey \"$DIR/p384.key\" "
        "  -extfile \"$DIR/p384.cnf\" -extensions v3_p384 -days 730 "
        "  -outform DER -out \"$DIR/p384.der\" 2>/dev/null\n"
        "# 5. Classic X.509v1 cert (no version tag, no extensions)\n"
        "/usr/bin/openssl req -new -key \"$DIR/ca.key\" -subj \"/CN=legacy-v1.example.org\" -out \"$DIR/v1.csr\" 2>/dev/null\n"
        "/usr/bin/openssl x509 -req -in \"$DIR/v1.csr\" -signkey \"$DIR/ca.key\" -days 365 "
        "  -outform DER -out \"$DIR/v1_rsa.der\" 2>/dev/null\n";

    int sys_rc = system(cmd);
    CHECK(sys_rc == 0, "openssl generated 5 real X.509 certificates");
    if (sys_rc != 0) return;

    const char *files[] = {
        "build/test_certs/ca_rsa.der",
        "build/test_certs/leaf_ecdsa.der",
        "build/test_certs/ed25519.der",
        "build/test_certs/p384.der",
        "build/test_certs/v1_rsa.der",
    };
    const char *labels[] = {"RSA-2048 CA", "ECDSA P-256 Leaf", "Ed25519 EmptySubj", "ECDSA P-384 KU9", "RSA X.509v1"};

    for (size_t i = 0; i < 5; i++) {
        uint8_t buf[8192];
        size_t len = 0;
        CHECK(load_file(files[i], buf, sizeof(buf), &len), "load %s", files[i]);
        if (len == 0) continue;
        if (i == 1) {
            memcpy(ecdsa_der_out, buf, len);
            *ecdsa_len_out = len;
        }
#ifdef WITH_OPENSSL
        compare_cert_against_openssl(labels[i], buf, len);
#else
        X509Cert cert;
        X509SanEntry sans[16];
        size_t w = 0;
        CHECK(rhn_x509_parse_cert(buf, len, &cert, sans, 16, &w) == 0, "%s: parse ok", labels[i]);
#endif
    }

    // Verify specific expected fields on CA and Ed25519 certs explicitly
    {
        uint8_t buf[8192];
        size_t len = 0;
        if (load_file("build/test_certs/ca_rsa.der", buf, sizeof(buf), &len)) {
            X509Cert cert;
            X509SanEntry sans[8];
            size_t w = 0;
            CHECK(rhn_x509_parse_cert(buf, len, &cert, sans, 8, &w) == 0, "CA parse");
            CHECK(cert.version == 3 && cert.is_ca == 1 && cert.has_path_len == 1 && cert.path_len == 2,
                  "CA BasicConstraints isCA=1 pathLen=2");
            CHECK(cert.not_before_is_generalized == 0 && cert.not_after_is_generalized == 1,
                  "CA UTCTime notBefore + GeneralizedTime notAfter");
            CHECK(cert.not_after_epoch == 2696675445LL, "CA 2055 epoch exact");
        }
        if (load_file("build/test_certs/ed25519.der", buf, sizeof(buf), &len)) {
            X509Cert cert;
            X509SanEntry sans[8];
            size_t w = 0;
            CHECK(rhn_x509_parse_cert(buf, len, &cert, sans, 8, &w) == 0, "Ed25519 parse");
            CHECK(cert.has_sig_alg_params == 0 && cert.has_spki_alg_params == 0,
                  "Ed25519 absent AlgorithmIdentifier params");
            CHECK(cert.has_san == 1 && cert.san_critical == 1 && w == 2, "Ed25519 critical SAN");
        }
        if (load_file("build/test_certs/p384.der", buf, sizeof(buf), &len)) {
            X509Cert cert;
            X509SanEntry sans[8];
            size_t w = 0;
            CHECK(rhn_x509_parse_cert(buf, len, &cert, sans, 8, &w) == 0, "P-384 parse");
            CHECK((cert.key_usage_bits & 0x0100u) != 0 && (cert.key_usage_bits & 0x0011u) == 0x0011u,
                  "P-384 9-bit KeyUsage decipherOnly bit");
        }
    }
}

// ============================================================================
// Part 3: Adversarial X.509 Certificate CVE Constructions (24+ cases)
// ============================================================================

// Helper to synthesize a minimal valid X.509 certificate with customizable parts
typedef struct SynthOpts {
    int version_mode; // 0=omit(v1), 1=v2, 2=v3, 3=explicit-v1(illegal), 4=v4(illegal)
    int bad_serial;   // 1=non-minimal 00 01
    int alg_mismatch; // 1=OID mismatch, 2=params mismatch
    int empty_issuer;
    int empty_subject;
    int bad_date;     // 1=Feb 30, 2=inverted notAfter<notBefore, 3=frac GeneralizedTime
    int include_iuid; // [1]
    const uint8_t *exts_val; // inner content of Extensions SEQUENCE
    size_t exts_len;
    int empty_exts;   // [3] { SEQUENCE {} }
    int trailing_outer;
    int trailing_in_cert_seq;
} SynthOpts;

static void build_synth_cert(Buf *out, const SynthOpts *o) {
    // Common OIDs
    // sha256WithRSAEncryption: 1.2.840.113549.1.1.11
    const uint8_t alg_sha256[] = {0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00};
    // sha384WithRSAEncryption: 1.2.840.113549.1.1.12
    const uint8_t alg_sha384[] = {0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C, 0x05, 0x00};
    // sha256WithRSAEncryption without NULL params
    const uint8_t alg_sha256_noparam[] = {0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B};
    // Name: CN=a -> 30 0C 31 0A 30 08 06 03 55 04 03 0C 01 61
    const uint8_t name_cn[] = {0x30, 0x0C, 0x31, 0x0A, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x01, 0x61};
    const uint8_t name_empty[] = {0x30, 0x00};
    // SPKI: Ed25519 (1.3.101.112) + 32-byte key
    const uint8_t spki[] = {
        0x30, 0x2A,
        0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70,
        0x03, 0x21, 0x00,
        1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,
        17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32
    };
    const uint8_t sig_val[] = {0x03, 0x05, 0x00, 0xDE, 0xAD, 0xBE, 0xEF};

    Buf tbs_body;
    buf_reset(&tbs_body);

    // Version
    if (o->version_mode == 1) {
        const uint8_t v2[] = {0xA0, 0x03, 0x02, 0x01, 0x01};
        buf_append(&tbs_body, v2, sizeof(v2));
    } else if (o->version_mode == 2) {
        const uint8_t v3[] = {0xA0, 0x03, 0x02, 0x01, 0x02};
        buf_append(&tbs_body, v3, sizeof(v3));
    } else if (o->version_mode == 3) {
        const uint8_t v1_exp[] = {0xA0, 0x03, 0x02, 0x01, 0x00};
        buf_append(&tbs_body, v1_exp, sizeof(v1_exp));
    } else if (o->version_mode == 4) {
        const uint8_t v4[] = {0xA0, 0x03, 0x02, 0x01, 0x03};
        buf_append(&tbs_body, v4, sizeof(v4));
    }

    // Serial
    if (o->bad_serial) {
        const uint8_t s[] = {0x02, 0x02, 0x00, 0x01};
        buf_append(&tbs_body, s, sizeof(s));
    } else {
        const uint8_t s[] = {0x02, 0x01, 0x01};
        buf_append(&tbs_body, s, sizeof(s));
    }

    // Inner signature alg
    buf_append(&tbs_body, alg_sha256, sizeof(alg_sha256));

    // Issuer
    if (o->empty_issuer) {
        buf_append(&tbs_body, name_empty, sizeof(name_empty));
    } else {
        buf_append(&tbs_body, name_cn, sizeof(name_cn));
    }

    // Validity
    Buf val_body;
    buf_reset(&val_body);
    if (o->bad_date == 1) {
        buf_wrap_tlv(&val_body, 0x17, (const uint8_t *)"260230000000Z", 13);
        buf_wrap_tlv(&val_body, 0x17, (const uint8_t *)"270101000000Z", 13);
    } else if (o->bad_date == 2) {
        buf_wrap_tlv(&val_body, 0x17, (const uint8_t *)"270101000000Z", 13);
        buf_wrap_tlv(&val_body, 0x17, (const uint8_t *)"260101000000Z", 13);
    } else if (o->bad_date == 3) {
        buf_wrap_tlv(&val_body, 0x18, (const uint8_t *)"20260101000000.5Z", 17);
        buf_wrap_tlv(&val_body, 0x18, (const uint8_t *)"20550101000000Z", 15);
    } else {
        buf_wrap_tlv(&val_body, 0x17, (const uint8_t *)"260101000000Z", 13);
        buf_wrap_tlv(&val_body, 0x17, (const uint8_t *)"270101000000Z", 13);
    }
    buf_wrap_tlv(&tbs_body, 0x30, val_body.data, val_body.len);

    // Subject
    if (o->empty_subject) {
        buf_append(&tbs_body, name_empty, sizeof(name_empty));
    } else {
        buf_append(&tbs_body, name_cn, sizeof(name_cn));
    }

    // SPKI
    buf_append(&tbs_body, spki, sizeof(spki));

    // Optional issuerUniqueID [1]
    if (o->include_iuid) {
        const uint8_t uid[] = {0x81, 0x02, 0x00, 0xAA};
        buf_append(&tbs_body, uid, sizeof(uid));
    }

    // Optional extensions [3]
    if (o->empty_exts) {
        const uint8_t ee[] = {0xA3, 0x02, 0x30, 0x00};
        buf_append(&tbs_body, ee, sizeof(ee));
    } else if (o->exts_val && o->exts_len > 0) {
        Buf seq_ex;
        buf_reset(&seq_ex);
        buf_wrap_tlv(&seq_ex, 0x30, o->exts_val, o->exts_len);
        buf_wrap_tlv(&tbs_body, 0xA3, seq_ex.data, seq_ex.len);
    }

    Buf cert_body;
    buf_reset(&cert_body);
    buf_wrap_tlv(&cert_body, 0x30, tbs_body.data, tbs_body.len);
    if (o->alg_mismatch == 1) {
        buf_append(&cert_body, alg_sha384, sizeof(alg_sha384));
    } else if (o->alg_mismatch == 2) {
        buf_append(&cert_body, alg_sha256_noparam, sizeof(alg_sha256_noparam));
    } else {
        buf_append(&cert_body, alg_sha256, sizeof(alg_sha256));
    }
    buf_append(&cert_body, sig_val, sizeof(sig_val));
    if (o->trailing_in_cert_seq) {
        const uint8_t extra[] = {0x05, 0x00};
        buf_append(&cert_body, extra, sizeof(extra));
    }

    buf_reset(out);
    buf_wrap_tlv(out, 0x30, cert_body.data, cert_body.len);
    if (o->trailing_outer) {
        buf_push(out, 0x00);
    }
}

static void make_ext(Buf *dst, const uint8_t *oid, size_t oid_len, int crit_mode,
                     const uint8_t *val, size_t val_len) {
    // crit_mode: 0=omit, 1=explicit TRUE (0xFF), 2=explicit FALSE (0x00, illegal DER!)
    Buf body;
    buf_reset(&body);
    buf_wrap_tlv(&body, 0x06, oid, oid_len);
    if (crit_mode == 1) {
        const uint8_t t[] = {0x01, 0x01, 0xFF};
        buf_append(&body, t, sizeof(t));
    } else if (crit_mode == 2) {
        const uint8_t f[] = {0x01, 0x01, 0x00};
        buf_append(&body, f, sizeof(f));
    }
    buf_wrap_tlv(&body, 0x04, val, val_len);
    buf_wrap_tlv(dst, 0x30, body.data, body.len);
}

static void test_adversarial_x509(const uint8_t *real_ecdsa, size_t real_ecdsa_len) {
    X509Cert cert;
    X509SanEntry sans[16];
    size_t w = 0;

    // 0. Sanity: baseline synth cert passes!
    {
        Buf b;
        SynthOpts o;
        memset(&o, 0, sizeof(o));
        o.version_mode = 2;
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == 0, "baseline synth cert passes");
    }

    // 1. Trailing garbage after real ECDSA cert & synth cert
    if (real_ecdsa_len > 0 && real_ecdsa_len < 8000) {
        uint8_t mut[8192];
        memcpy(mut, real_ecdsa, real_ecdsa_len);
        mut[real_ecdsa_len] = 0x00;
        CHECK(rhn_x509_parse_cert(mut, real_ecdsa_len + 1, &cert, sans, 16, &w) == -3,
              "reject trailing byte after real ECDSA cert");
        // Truncated by 1 byte
        CHECK(rhn_x509_parse_cert(mut, real_ecdsa_len - 1, &cert, sans, 16, &w) == -2,
              "reject truncated real ECDSA cert");
    }

    // 2. Extra element inside outer Certificate SEQUENCE
    {
        Buf b;
        SynthOpts o = {.version_mode = 2, .trailing_in_cert_seq = 1};
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -3, "reject 4th element in Certificate");
    }

    // 3. Outer vs inner signatureAlgorithm OID mismatch
    {
        Buf b;
        SynthOpts o = {.version_mode = 2, .alg_mismatch = 1};
        build_synth_cert(&b, &o);
        memset(&cert, 0xAA, sizeof(cert));
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -6, "reject outer/inner alg OID mismatch");
        X509Cert zero_cert;
        memset(&zero_cert, 0, sizeof(zero_cert));
        CHECK(memcmp(&cert, &zero_cert, sizeof(cert)) == 0 && w == 0,
              "x509_parse_cert zeroes output struct on mid-parse error");
    }

    // 4. Outer vs inner signatureAlgorithm params mismatch
    {
        Buf b;
        SynthOpts o = {.version_mode = 2, .alg_mismatch = 2};
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -6, "reject outer/inner alg params mismatch");
    }

    // 5. Explicit v1 [0] INTEGER 0 (violates DER DEFAULT omission)
    {
        Buf b;
        SynthOpts o = {.version_mode = 3};
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -4, "reject explicit v1 DEFAULT");
    }

    // 6. Invalid version v4
    {
        Buf b;
        SynthOpts o = {.version_mode = 4};
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -4, "reject version v4");
    }

    // 7. Non-minimal serial number
    {
        Buf b;
        SynthOpts o = {.version_mode = 2, .bad_serial = 1};
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -5, "reject non-minimal serial");
    }

    // 8. Empty issuer
    {
        Buf b;
        SynthOpts o = {.version_mode = 2, .empty_issuer = 1};
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -8, "reject empty issuer");
    }

    // 9. Bad calendar date (Feb 30), inverted validity, fractional GeneralizedTime
    {
        Buf b;
        SynthOpts o1 = {.version_mode = 2, .bad_date = 1};
        build_synth_cert(&b, &o1);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -9, "reject Feb 30 validity");
        SynthOpts o2 = {.version_mode = 2, .bad_date = 2};
        build_synth_cert(&b, &o2);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -9, "reject inverted validity");
        SynthOpts o3 = {.version_mode = 2, .bad_date = 3};
        build_synth_cert(&b, &o3);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -9, "reject fractional GeneralizedTime in X.509");
    }

    // 10. issuerUniqueID in v1 forbidden, allowed in v2
    {
        Buf b;
        SynthOpts o1 = {.version_mode = 0, .include_iuid = 1};
        build_synth_cert(&b, &o1);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -4, "reject issuerUniqueID in v1");
        SynthOpts o2 = {.version_mode = 1, .include_iuid = 1};
        build_synth_cert(&b, &o2);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == 0 && cert.version == 2 && cert.has_issuer_uid == 1,
              "accept issuerUniqueID in v2");
    }

    // 11. Extensions in v1 or v2 forbidden; empty extensions forbidden in v3
    {
        const uint8_t oid_bc[] = {0x55, 0x1D, 0x13};
        const uint8_t bc_empty[] = {0x30, 0x00};
        Buf exts;
        buf_reset(&exts);
        make_ext(&exts, oid_bc, sizeof(oid_bc), 0, bc_empty, sizeof(bc_empty));

        Buf b;
        SynthOpts o1 = {.version_mode = 0, .exts_val = exts.data, .exts_len = exts.len};
        build_synth_cert(&b, &o1);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -4, "reject extensions in v1");

        SynthOpts o2 = {.version_mode = 1, .exts_val = exts.data, .exts_len = exts.len};
        build_synth_cert(&b, &o2);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -4, "reject extensions in v2");

        SynthOpts o3 = {.version_mode = 2, .empty_exts = 1};
        build_synth_cert(&b, &o3);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -13, "reject empty Extensions SEQUENCE");
    }

    // 12. Duplicate extensions (BasicConstraints AND unknown custom OID)
    {
        const uint8_t oid_bc[] = {0x55, 0x1D, 0x13};
        const uint8_t bc_empty[] = {0x30, 0x00};
        Buf exts;
        buf_reset(&exts);
        make_ext(&exts, oid_bc, sizeof(oid_bc), 0, bc_empty, sizeof(bc_empty));
        make_ext(&exts, oid_bc, sizeof(oid_bc), 1, bc_empty, sizeof(bc_empty));
        Buf b;
        SynthOpts o = {.version_mode = 2, .exts_val = exts.data, .exts_len = exts.len};
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -14, "reject duplicate BasicConstraints");

        const uint8_t oid_custom[] = {0x2A, 0x03, 0x04, 0x05};
        const uint8_t nul[] = {0x05, 0x00};
        buf_reset(&exts);
        make_ext(&exts, oid_custom, sizeof(oid_custom), 0, nul, sizeof(nul));
        make_ext(&exts, oid_custom, sizeof(oid_custom), 0, nul, sizeof(nul));
        o.exts_val = exts.data;
        o.exts_len = exts.len;
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -14, "reject duplicate custom extension");
    }

    // 13. Explicit critical=FALSE, explicit BasicConstraints cA=FALSE, pathLen with !cA
    {
        const uint8_t oid_bc[] = {0x55, 0x1D, 0x13};
        const uint8_t bc_empty[] = {0x30, 0x00};
        const uint8_t bc_exp_false[] = {0x30, 0x03, 0x01, 0x01, 0x00};
        const uint8_t bc_pl_noca[] = {0x30, 0x03, 0x02, 0x01, 0x00};
        Buf exts, b;
        SynthOpts o = {.version_mode = 2};

        buf_reset(&exts);
        make_ext(&exts, oid_bc, sizeof(oid_bc), 2, bc_empty, sizeof(bc_empty));
        o.exts_val = exts.data; o.exts_len = exts.len;
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -13, "reject explicit critical=FALSE");

        buf_reset(&exts);
        make_ext(&exts, oid_bc, sizeof(oid_bc), 0, bc_exp_false, sizeof(bc_exp_false));
        o.exts_val = exts.data; o.exts_len = exts.len;
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -13, "reject explicit cA=FALSE");

        buf_reset(&exts);
        make_ext(&exts, oid_bc, sizeof(oid_bc), 0, bc_pl_noca, sizeof(bc_pl_noca));
        o.exts_val = exts.data; o.exts_len = exts.len;
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -13, "reject pathLen when !cA");
    }

    // 14. KeyUsage non-minimal trailing zero bits & empty KeyUsage
    {
        const uint8_t oid_ku[] = {0x55, 0x1D, 0x0F};
        const uint8_t ku_nonmin[] = {0x03, 0x02, 0x00, 0x80}; // unused=0 but low 7 bits are 0
        const uint8_t ku_empty[] = {0x03, 0x01, 0x00};
        Buf exts, b;
        SynthOpts o = {.version_mode = 2};

        buf_reset(&exts);
        make_ext(&exts, oid_ku, sizeof(oid_ku), 1, ku_nonmin, sizeof(ku_nonmin));
        o.exts_val = exts.data; o.exts_len = exts.len;
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -13, "reject non-minimal KeyUsage");

        buf_reset(&exts);
        make_ext(&exts, oid_ku, sizeof(oid_ku), 1, ku_empty, sizeof(ku_empty));
        o.exts_val = exts.data; o.exts_len = exts.len;
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -13, "reject empty KeyUsage");
    }

    // 15. SAN CVE-2009-2408 embedded NUL byte in dNSName, bad IP length, empty SAN, empty Subject w/ non-critical SAN
    {
        const uint8_t oid_san[] = {0x55, 0x1D, 0x11};
        const uint8_t san_nul[] = {0x30, 0x0C, 0x82, 0x0A, 'a', '.', 'c', 'o', 'm', 0x00, '.', 'b', 'a', 'd'};
        const uint8_t san_badip[] = {0x30, 0x07, 0x87, 0x05, 1, 2, 3, 4, 5};
        const uint8_t san_empty[] = {0x30, 0x00};
        const uint8_t san_ok[] = {0x30, 0x07, 0x82, 0x05, 'a', '.', 'o', 'r', 'g'};
        Buf exts, b;
        SynthOpts o = {.version_mode = 2};

        buf_reset(&exts);
        make_ext(&exts, oid_san, sizeof(oid_san), 0, san_nul, sizeof(san_nul));
        o.exts_val = exts.data; o.exts_len = exts.len;
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -16, "reject SAN DNS embedded NUL");

        buf_reset(&exts);
        make_ext(&exts, oid_san, sizeof(oid_san), 0, san_badip, sizeof(san_badip));
        o.exts_val = exts.data; o.exts_len = exts.len;
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -16, "reject SAN 5-byte IP");

        buf_reset(&exts);
        make_ext(&exts, oid_san, sizeof(oid_san), 0, san_empty, sizeof(san_empty));
        o.exts_val = exts.data; o.exts_len = exts.len;
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -16, "reject empty SAN");

        // Empty subject with non-critical SAN rejected
        buf_reset(&exts);
        make_ext(&exts, oid_san, sizeof(oid_san), 0, san_ok, sizeof(san_ok));
        o.empty_subject = 1; o.exts_val = exts.data; o.exts_len = exts.len;
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -17,
              "reject empty subject with non-critical SAN");

        // P1-3: Malformed SAN entries (empty otherName wrapper, corrupt ediPartyName, empty directoryName, space in dNSName)
        const uint8_t san_bad_other[] = {0x30, 0x09, 0xA0, 0x07, 0x06, 0x03, 0x2A, 0x03, 0x04, 0xA0, 0x00};
        const uint8_t san_bad_edi[]   = {0x30, 0x03, 0xA5, 0x01, 0xFF};
        const uint8_t san_empty_dir[] = {0x30, 0x04, 0xA4, 0x02, 0x30, 0x00};
        const uint8_t san_space_dns[] = {0x30, 0x07, 0x82, 0x05, 'a', ' ', 'b', '.', 'c'};

        buf_reset(&exts);
        make_ext(&exts, oid_san, sizeof(oid_san), 0, san_bad_other, sizeof(san_bad_other));
        o.empty_subject = 0; o.exts_val = exts.data; o.exts_len = exts.len;
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -16, "P1-3 reject empty otherName [0] wrapper");

        buf_reset(&exts);
        make_ext(&exts, oid_san, sizeof(oid_san), 0, san_bad_edi, sizeof(san_bad_edi));
        o.exts_val = exts.data; o.exts_len = exts.len;
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -16, "P1-3 reject malformed ediPartyName");

        buf_reset(&exts);
        make_ext(&exts, oid_san, sizeof(oid_san), 0, san_empty_dir, sizeof(san_empty_dir));
        o.exts_val = exts.data; o.exts_len = exts.len;
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -16, "P1-3 reject empty directoryName in SAN");

        buf_reset(&exts);
        make_ext(&exts, oid_san, sizeof(oid_san), 0, san_space_dns, sizeof(san_space_dns));
        o.exts_val = exts.data; o.exts_len = exts.len;
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -16, "P2 reject space in SAN dNSName");

        // P1-4: CA certificate with empty subject MUST be rejected even with critical SAN!
        const uint8_t oid_bc[] = {0x55, 0x1D, 0x13};
        const uint8_t bc_ca[] = {0x30, 0x03, 0x01, 0x01, 0xFF};
        buf_reset(&exts);
        make_ext(&exts, oid_bc, sizeof(oid_bc), 1, bc_ca, sizeof(bc_ca));
        make_ext(&exts, oid_san, sizeof(oid_san), 1, san_ok, sizeof(san_ok));
        o.empty_subject = 1; o.exts_val = exts.data; o.exts_len = exts.len;
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == -17 && cert.is_ca == 0 && w == 0,
              "P1-4 reject CA cert with empty subject & reset outputs on error");

        // Unknown critical extension counted properly
        const uint8_t oid_unk[] = {0x2A, 0x09, 0x09, 0x09};
        const uint8_t nul[] = {0x05, 0x00};
        buf_reset(&exts);
        make_ext(&exts, oid_unk, sizeof(oid_unk), 1, nul, sizeof(nul));
        o.empty_subject = 0; o.exts_val = exts.data; o.exts_len = exts.len;
        build_synth_cert(&b, &o);
        CHECK(rhn_x509_parse_cert(b.data, b.len, &cert, sans, 16, &w) == 0 && cert.unknown_critical_count == 1,
              "track unknown critical extension count");
    }

    // 16. --checked-exports C-boundary validation (null pointer & overlap)
    {
        int32_t rc = 0;
        DerCursor cur;
        DerTlv tlv;
        CHECK(rhn_der_read_tlv_checked(NULL, 4, &cur, &tlv, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER,
              "checked-exports rejects null src");
        CHECK(rhn_x509_parse_cert_checked(NULL, 10, &cert, sans, 16, &w, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER,
              "checked-exports rejects null x509 src");
        uint8_t overlap_buf[512];
        memset(overlap_buf, 0, sizeof(overlap_buf));
        CHECK(rhn_x509_parse_cert_checked(overlap_buf, sizeof(overlap_buf),
                                          (X509Cert *)overlap_buf, sans, 16, &w, &rc)
                  == RHENIUM_CHECKED_ERR_OVERLAP,
              "checked-exports rejects overlapping src and out_cert");
    }
}

int main(void) {
    test_der_primitives_and_adversarial();
    uint8_t ecdsa_der[8192];
    size_t ecdsa_len = 0;
    test_real_openssl_certs(ecdsa_der, &ecdsa_len);
    test_adversarial_x509(ecdsa_der, ecdsa_len);

    printf("asn1 tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
