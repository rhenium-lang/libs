// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

#include "hpack_codec.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* LP64 ABI layout invariants (zero implicit padding). */
_Static_assert(sizeof(HpackDynEntry) == 16, "HpackDynEntry size mismatch");
_Static_assert(sizeof(HpackTable) == 44, "HpackTable size mismatch");
_Static_assert(sizeof(HpackDecoder) == 32 || sizeof(size_t) == 4, "HpackDecoder LP64 size mismatch");
_Static_assert(sizeof(HpackHeaderMeta) == 24 || sizeof(size_t) == 4, "HpackHeaderMeta LP64 size mismatch");

enum {
    ERR_OK = 0,
    ERR_DONE = 1,
    ERR_INVALID_ARG = -1,
    ERR_TRUNCATED = -2,
    ERR_INTEGER_OVERFLOW = -3,
    ERR_INVALID_INDEX = -4,
    ERR_INVALID_HUFFMAN = -5,
    ERR_TABLE_SIZE_EXCEEDED = -6,
    ERR_LATE_SIZE_UPDATE = -7,
    ERR_BUF_TOO_SMALL = -8,
    ERR_DECODED_TOO_LARGE = -9,
    ERR_TOO_MANY_SIZE_UPDATES = -10,
    ERR_MISSING_SIZE_UPDATE = -11
};

enum {
    HPACK_REP_INDEXED = 0,
    HPACK_REP_LITERAL_INDEXED = 1,
    HPACK_REP_LITERAL_WITHOUT_INDEXING = 2,
    HPACK_REP_LITERAL_NEVER_INDEXED = 3
};

enum {
    HPACK_ENC_INDEXED = 0,
    HPACK_ENC_LITERAL_INDEXED = 1,
    HPACK_ENC_WITHOUT_INDEXING = 2,
    HPACK_ENC_NEVER_INDEXED = 3
};

enum {
    HPACK_HUFF_NEVER = 0,
    HPACK_HUFF_ALWAYS = 1,
    HPACK_HUFF_AUTO = 2
};

static size_t g_assertions = 0;

#define CHECK(cond)                                                               \
    do {                                                                          \
        g_assertions++;                                                           \
        if (!(cond)) {                                                            \
            fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            exit(1);                                                              \
        }                                                                         \
    } while (0)

#define CHECK_EQ_I32(a, b)                                                        \
    do {                                                                          \
        int32_t _a = (a);                                                         \
        int32_t _b = (b);                                                         \
        g_assertions++;                                                           \
        if (_a != _b) {                                                           \
            fprintf(stderr, "FAIL at %s:%d: %s (%d) != %s (%d)\n",                \
                    __FILE__, __LINE__, #a, _a, #b, _b);                          \
            exit(1);                                                              \
        }                                                                         \
    } while (0)

#define CHECK_EQ_U32(a, b)                                                        \
    do {                                                                          \
        uint32_t _a = (a);                                                        \
        uint32_t _b = (b);                                                        \
        g_assertions++;                                                           \
        if (_a != _b) {                                                           \
            fprintf(stderr, "FAIL at %s:%d: %s (%u) != %s (%u)\n",                \
                    __FILE__, __LINE__, #a, _a, #b, _b);                          \
            exit(1);                                                              \
        }                                                                         \
    } while (0)

#define CHECK_EQ_SZ(a, b)                                                         \
    do {                                                                          \
        size_t _a = (a);                                                          \
        size_t _b = (b);                                                          \
        g_assertions++;                                                           \
        if (_a != _b) {                                                           \
            fprintf(stderr, "FAIL at %s:%d: %s (%zu) != %s (%zu)\n",              \
                    __FILE__, __LINE__, #a, _a, #b, _b);                          \
            exit(1);                                                              \
        }                                                                         \
    } while (0)

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static size_t parse_hex(const char *hex, uint8_t *out, size_t cap) {
    size_t n = 0;
    while (*hex != '\0') {
        while (*hex == ' ' || *hex == '\n' || *hex == '\r' || *hex == '\t') {
            hex++;
        }
        if (*hex == '\0') break;
        int hi = hex_nibble(hex[0]);
        int lo = hex_nibble(hex[1]);
        CHECK(hi >= 0 && lo >= 0);
        CHECK(n < cap);
        out[n++] = (uint8_t)((hi << 4) | lo);
        hex += 2;
    }
    return n;
}

typedef struct HeaderKV {
    const char *name;
    const char *value;
} HeaderKV;

static void check_str_eq(const uint8_t *buf, size_t len, const char *expected) {
    size_t elen = strlen(expected);
    CHECK_EQ_SZ(len, elen);
    if (elen > 0) {
        CHECK(memcmp(buf, expected, elen) == 0);
    }
}

static void check_bytes_eq(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen) {
    CHECK_EQ_SZ(alen, blen);
    if (alen > 0) {
        CHECK(memcmp(a, b, alen) == 0);
    }
}

/* ============================================================================
 * 1. RFC 7541 Appendix A: All 61 Static Table Entries
 * ============================================================================ */
static void test_static_table(void) {
    static const HeaderKV kStatic[61] = {
        {":authority", ""},
        {":method", "GET"},
        {":method", "POST"},
        {":path", "/"},
        {":path", "/index.html"},
        {":scheme", "http"},
        {":scheme", "https"},
        {":status", "200"},
        {":status", "204"},
        {":status", "206"},
        {":status", "304"},
        {":status", "400"},
        {":status", "404"},
        {":status", "500"},
        {"accept-charset", ""},
        {"accept-encoding", "gzip, deflate"},
        {"accept-language", ""},
        {"accept-ranges", ""},
        {"accept", ""},
        {"access-control-allow-origin", ""},
        {"age", ""},
        {"allow", ""},
        {"authorization", ""},
        {"cache-control", ""},
        {"content-disposition", ""},
        {"content-encoding", ""},
        {"content-language", ""},
        {"content-length", ""},
        {"content-location", ""},
        {"content-range", ""},
        {"content-type", ""},
        {"cookie", ""},
        {"date", ""},
        {"etag", ""},
        {"expect", ""},
        {"expires", ""},
        {"from", ""},
        {"host", ""},
        {"if-match", ""},
        {"if-modified-since", ""},
        {"if-none-match", ""},
        {"if-range", ""},
        {"if-unmodified-since", ""},
        {"last-modified", ""},
        {"link", ""},
        {"location", ""},
        {"max-forwards", ""},
        {"proxy-authenticate", ""},
        {"proxy-authorization", ""},
        {"range", ""},
        {"referer", ""},
        {"refresh", ""},
        {"retry-after", ""},
        {"server", ""},
        {"set-cookie", ""},
        {"strict-transport-security", ""},
        {"transfer-encoding", ""},
        {"user-agent", ""},
        {"vary", ""},
        {"via", ""},
        {"www-authenticate", ""},
    };

    uint8_t nbuf[64];
    uint8_t vbuf[64];
    size_t nlen = 0, vlen = 0;

    for (size_t i = 0; i < 61; i++) {
        CHECK_EQ_I32(rhn_hpack_static_get(i + 1, nbuf, sizeof(nbuf), &nlen, vbuf, sizeof(vbuf), &vlen), ERR_OK);
        check_str_eq(nbuf, nlen, kStatic[i].name);
        check_str_eq(vbuf, vlen, kStatic[i].value);
    }

    /* Out-of-range static indices */
    CHECK_EQ_I32(rhn_hpack_static_get(0, nbuf, sizeof(nbuf), &nlen, vbuf, sizeof(vbuf), &vlen), ERR_INVALID_INDEX);
    CHECK_EQ_SZ(nlen, 0);
    CHECK_EQ_SZ(vlen, 0);
    CHECK_EQ_I32(rhn_hpack_static_get(62, nbuf, sizeof(nbuf), &nlen, vbuf, sizeof(vbuf), &vlen), ERR_INVALID_INDEX);

    /* Buffer too small */
    CHECK_EQ_I32(rhn_hpack_static_get(16, nbuf, 4, &nlen, vbuf, sizeof(vbuf), &vlen), ERR_BUF_TOO_SMALL);
    CHECK_EQ_I32(rhn_hpack_static_get(16, nbuf, sizeof(nbuf), &nlen, vbuf, 4, &vlen), ERR_BUF_TOO_SMALL);
}

/* ============================================================================
 * 2. RFC 7541 Appendix C.1: Integer Representation & Adversarial Integer Tests
 * ============================================================================ */
static void test_integers_c1_and_adversarial(void) {
    uint8_t buf[16];
    uint32_t val = 0;
    size_t n = 0;

    /* C.1.1: Encoding 10 using a 5-bit prefix */
    CHECK_EQ_I32(rhn_hpack_encode_int(buf, sizeof(buf), 5, 0x00, 10, &n), ERR_OK);
    CHECK_EQ_SZ(n, 1);
    CHECK_EQ_U32(buf[0], 0x0a);
    CHECK_EQ_I32(rhn_hpack_decode_int(buf, n, 5, &val, &n), ERR_OK);
    CHECK_EQ_U32(val, 10);
    CHECK_EQ_SZ(n, 1);

    /* C.1.2: Encoding 1337 using a 5-bit prefix -> 1f 9a 0a */
    const uint8_t c12[] = {0x1f, 0x9a, 0x0a};
    CHECK_EQ_I32(rhn_hpack_encode_int(buf, sizeof(buf), 5, 0x00, 1337, &n), ERR_OK);
    check_bytes_eq(buf, n, c12, sizeof(c12));
    /* Upper 3 bits in first byte must be ignored on decode */
    uint8_t c12_masked[] = {0xff, 0x9a, 0x0a};
    CHECK_EQ_I32(rhn_hpack_decode_int(c12_masked, sizeof(c12_masked), 5, &val, &n), ERR_OK);
    CHECK_EQ_U32(val, 1337);
    CHECK_EQ_SZ(n, 3);

    /* C.1.3: Encoding 42 starting at an octet boundary (8-bit prefix) -> 2a */
    CHECK_EQ_I32(rhn_hpack_encode_int(buf, sizeof(buf), 8, 0x00, 42, &n), ERR_OK);
    CHECK_EQ_SZ(n, 1);
    CHECK_EQ_U32(buf[0], 0x2a);
    CHECK_EQ_I32(rhn_hpack_decode_int(buf, n, 8, &val, &n), ERR_OK);
    CHECK_EQ_U32(val, 42);
    CHECK_EQ_SZ(n, 1);

    /* Round-trip boundary values across ALL prefix widths 1..8 */
    static const uint32_t kVals[] = {
        0u, 1u, 2u, 3u, 6u, 7u, 8u, 14u, 15u, 16u, 30u, 31u, 32u,
        62u, 63u, 64u, 126u, 127u, 128u, 158u, 159u, 254u, 255u, 256u,
        382u, 383u, 16383u, 16384u, 16511u, 2097151u, 2097152u,
        268435455u, 268435456u, 0x7fffffffu, 0xfffffffeu, 0xffffffffu
    };
    for (uint8_t p = 1; p <= 8; p++) {
        uint8_t mask = (p == 8) ? 0x00 : (uint8_t)(0xffu << p);
        for (size_t vi = 0; vi < sizeof(kVals) / sizeof(kVals[0]); vi++) {
            size_t wn = 0, rn = 0;
            uint32_t outv = 0;
            CHECK_EQ_I32(rhn_hpack_encode_int(buf, sizeof(buf), p, mask, kVals[vi], &wn), ERR_OK);
            CHECK(wn >= 1 && wn <= 6);
            CHECK((buf[0] & mask) == mask);
            CHECK_EQ_I32(rhn_hpack_decode_int(buf, wn, p, &outv, &rn), ERR_OK);
            CHECK_EQ_U32(outv, kVals[vi]);
            CHECK_EQ_SZ(rn, wn);

            /* Atomic ERR_BUF_TOO_SMALL check when dst is 1 byte shorter */
            uint8_t small[8];
            memset(small, 0xa5, sizeof(small));
            size_t sw = 99;
            CHECK_EQ_I32(rhn_hpack_encode_int(small, wn - 1, p, mask, kVals[vi], &sw), ERR_BUF_TOO_SMALL);
            CHECK_EQ_SZ(sw, 0);
            for (size_t j = 0; j < sizeof(small); j++) {
                CHECK_EQ_U32(small[j], 0xa5);
            }
        }
    }

    /* Invalid prefix bits & dirty prefix_mask */
    CHECK_EQ_I32(rhn_hpack_encode_int(buf, sizeof(buf), 0, 0x00, 1, &n), ERR_INVALID_ARG);
    CHECK_EQ_I32(rhn_hpack_encode_int(buf, sizeof(buf), 9, 0x00, 1, &n), ERR_INVALID_ARG);
    CHECK_EQ_I32(rhn_hpack_encode_int(buf, sizeof(buf), 5, 0x01, 1, &n), ERR_INVALID_ARG);
    CHECK_EQ_I32(rhn_hpack_decode_int(buf, 1, 0, &val, &n), ERR_INVALID_ARG);
    CHECK_EQ_I32(rhn_hpack_decode_int(buf, 1, 9, &val, &n), ERR_INVALID_ARG);

    /* Truncated integers */
    CHECK_EQ_I32(rhn_hpack_decode_int(NULL, 0, 5, &val, &n), ERR_TRUNCATED);
    const uint8_t tr1[] = {0x1f};
    CHECK_EQ_I32(rhn_hpack_decode_int(tr1, sizeof(tr1), 5, &val, &n), ERR_TRUNCATED);
    const uint8_t tr2[] = {0x1f, 0x80};
    CHECK_EQ_I32(rhn_hpack_decode_int(tr2, sizeof(tr2), 5, &val, &n), ERR_TRUNCATED);
    const uint8_t tr5[] = {0x1f, 0x80, 0x80, 0x80, 0x80};
    CHECK_EQ_I32(rhn_hpack_decode_int(tr5, sizeof(tr5), 5, &val, &n), ERR_TRUNCATED);

    /* Overlong (non-canonical) continuation sequences */
    const uint8_t ol1[] = {0x1f, 0x80, 0x00}; /* overlong 31 */
    CHECK_EQ_I32(rhn_hpack_decode_int(ol1, sizeof(ol1), 5, &val, &n), ERR_INTEGER_OVERFLOW);
    const uint8_t ol2[] = {0x1f, 0x81, 0x80, 0x00}; /* overlong 32 */
    CHECK_EQ_I32(rhn_hpack_decode_int(ol2, sizeof(ol2), 5, &val, &n), ERR_INTEGER_OVERFLOW);
    const uint8_t ol6[] = {0x1f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00}; /* >5 cont bytes */
    CHECK_EQ_I32(rhn_hpack_decode_int(ol6, sizeof(ol6), 5, &val, &n), ERR_INTEGER_OVERFLOW);
    const uint8_t ol6_trunc[] = {0x1f, 0x80, 0x80, 0x80, 0x80, 0x80};
    CHECK_EQ_I32(rhn_hpack_decode_int(ol6_trunc, sizeof(ol6_trunc), 5, &val, &n), ERR_INTEGER_OVERFLOW);

    /* >32-bit overflow: 2^32 (4294967296) with prefix 1 -> [0x01, 0xff, 0xff, 0xff, 0xff, 0x0f] */
    const uint8_t ov1[] = {0x01, 0xff, 0xff, 0xff, 0xff, 0x0f};
    CHECK_EQ_I32(rhn_hpack_decode_int(ov1, sizeof(ov1), 1, &val, &n), ERR_INTEGER_OVERFLOW);
    /* 0x1f + (0x10 << 28) > 2^32 */
    const uint8_t ov2[] = {0x1f, 0x80, 0x80, 0x80, 0x80, 0x10};
    CHECK_EQ_I32(rhn_hpack_decode_int(ov2, sizeof(ov2), 5, &val, &n), ERR_INTEGER_OVERFLOW);
}

/* ============================================================================
 * 3. RFC 7541 §5.2 & Appendix B: Canonical Huffman Codec + Adversarial Tests
 * ============================================================================ */
static void test_huffman_and_strings(void) {
    uint8_t enc[1024];
    uint8_t dec[1024];
    size_t elen = 0, wn = 0, dlen = 0, dn = 0;

    /* Empty string */
    CHECK_EQ_I32(rhn_hpack_huffman_encoded_len(NULL, 0, &elen), ERR_OK);
    CHECK_EQ_SZ(elen, 0);
    CHECK_EQ_I32(rhn_hpack_huffman_encode(NULL, 0, enc, sizeof(enc), &wn), ERR_OK);
    CHECK_EQ_SZ(wn, 0);
    CHECK_EQ_I32(rhn_hpack_huffman_decoded_len(NULL, 0, &dlen), ERR_OK);
    CHECK_EQ_SZ(dlen, 0);
    CHECK_EQ_I32(rhn_hpack_huffman_decode(NULL, 0, dec, sizeof(dec), &dn), ERR_OK);
    CHECK_EQ_SZ(dn, 0);

    /* Round-trip every single byte 0x00..0xff individually and all 256 together */
    uint8_t all256[256];
    for (int sym = 0; sym < 256; sym++) {
        uint8_t s = (uint8_t)sym;
        all256[sym] = s;
        CHECK_EQ_I32(rhn_hpack_huffman_encoded_len(&s, 1, &elen), ERR_OK);
        CHECK(elen >= 1 && elen <= 4);
        CHECK_EQ_I32(rhn_hpack_huffman_encode(&s, 1, enc, sizeof(enc), &wn), ERR_OK);
        CHECK_EQ_SZ(wn, elen);
        CHECK_EQ_I32(rhn_hpack_huffman_decoded_len(enc, wn, &dlen), ERR_OK);
        CHECK_EQ_SZ(dlen, 1);
        CHECK_EQ_I32(rhn_hpack_huffman_decode(enc, wn, dec, sizeof(dec), &dn), ERR_OK);
        CHECK_EQ_SZ(dn, 1);
        CHECK_EQ_U32(dec[0], s);
    }

    CHECK_EQ_I32(rhn_hpack_huffman_encoded_len(all256, 256, &elen), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_huffman_encode(all256, 256, enc, sizeof(enc), &wn), ERR_OK);
    CHECK_EQ_SZ(wn, elen);
    CHECK_EQ_I32(rhn_hpack_huffman_decoded_len(enc, wn, &dlen), ERR_OK);
    CHECK_EQ_SZ(dlen, 256);
    CHECK_EQ_I32(rhn_hpack_huffman_decode(enc, wn, dec, sizeof(dec), &dn), ERR_OK);
    check_bytes_eq(dec, dn, all256, 256);

    /* Atomic ERR_BUF_TOO_SMALL on huffman encode */
    uint8_t small[4] = {0x77, 0x77, 0x77, 0x77};
    CHECK_EQ_I32(rhn_hpack_huffman_encode(all256, 256, small, sizeof(small), &wn), ERR_BUF_TOO_SMALL);
    CHECK_EQ_SZ(wn, 0);
    for (size_t i = 0; i < sizeof(small); i++) {
        CHECK_EQ_U32(small[i], 0x77);
    }

    /* RFC 7541 Appendix C.4 & C.6 Huffman vectors */
    static const struct { const char *plain; const char *hex; } kHuffVecs[] = {
        {"www.example.com", "f1e3c2e5f23a6ba0ab90f4ff"},
        {"no-cache", "a8eb10649cbf"},
        {"custom-key", "25a849e95ba97d7f"},
        {"custom-value", "25a849e95bb8e8b4bf"},
        {"302", "6402"},
        {"private", "aec3771a4b"},
        {"Mon, 21 Oct 2013 20:13:21 GMT", "d07abe941054d444a8200595040b8166e082a62d1bff"},
        {"https://www.example.com", "9d29ad171863c78f0b97c8e9ae82ae43d3"},
        {"307", "640eff"},
        {"gzip", "9bd9ab"},
        {"foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
         "94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007"},
    };
    for (size_t i = 0; i < sizeof(kHuffVecs) / sizeof(kHuffVecs[0]); i++) {
        uint8_t exp[128];
        size_t exp_len = parse_hex(kHuffVecs[i].hex, exp, sizeof(exp));
        size_t plen = strlen(kHuffVecs[i].plain);
        CHECK_EQ_I32(rhn_hpack_huffman_encode((const uint8_t *)kHuffVecs[i].plain, plen, enc, sizeof(enc), &wn), ERR_OK);
        check_bytes_eq(enc, wn, exp, exp_len);
        CHECK_EQ_I32(rhn_hpack_huffman_decode(exp, exp_len, dec, sizeof(dec), &dn), ERR_OK);
        check_str_eq(dec, dn, kHuffVecs[i].plain);
    }

    /* Adversarial Huffman tests:
     * '0' = 00000 (5 bits). Valid 1-byte encoding is 00000_111 = 0x07.
     * Any non-1s padding 0x00..0x06 MUST be rejected! */
    uint8_t ok0 = 0x07;
    CHECK_EQ_I32(rhn_hpack_huffman_decode(&ok0, 1, dec, sizeof(dec), &dn), ERR_OK);
    check_str_eq(dec, dn, "0");
    for (uint8_t bad = 0x00; bad < 0x07; bad++) {
        CHECK_EQ_I32(rhn_hpack_huffman_decode(&bad, 1, dec, sizeof(dec), &dn), ERR_INVALID_HUFFMAN);
        CHECK_EQ_I32(rhn_hpack_huffman_decoded_len(&bad, 1, &dlen), ERR_INVALID_HUFFMAN);
    }

    /* >7 bits of all-1s padding */
    const uint8_t pad8[] = {0xff};
    CHECK_EQ_I32(rhn_hpack_huffman_decode(pad8, sizeof(pad8), dec, sizeof(dec), &dn), ERR_INVALID_HUFFMAN);
    const uint8_t pad11[] = {0x07, 0xff}; /* '0' + 11 ones */
    CHECK_EQ_I32(rhn_hpack_huffman_decode(pad11, sizeof(pad11), dec, sizeof(dec), &dn), ERR_INVALID_HUFFMAN);
    const uint8_t pad16[] = {0xff, 0xff};
    CHECK_EQ_I32(rhn_hpack_huffman_decode(pad16, sizeof(pad16), dec, sizeof(dec), &dn), ERR_INVALID_HUFFMAN);

    /* Explicit EOS (30 consecutive 1-bits) at start, mid-stream, and end */
    const uint8_t eos1[] = {0xff, 0xff, 0xff, 0xfc};
    CHECK_EQ_I32(rhn_hpack_huffman_decode(eos1, sizeof(eos1), dec, sizeof(dec), &dn), ERR_INVALID_HUFFMAN);
    const uint8_t eos2[] = {0xff, 0xff, 0xff, 0xff};
    CHECK_EQ_I32(rhn_hpack_huffman_decode(eos2, sizeof(eos2), dec, sizeof(dec), &dn), ERR_INVALID_HUFFMAN);
    /* '0' (00000) + 30 ones + trailing '0' (00000) + pad(11):
     * 00000_111 | 11111111 | 11111111 | 11111111 | 111_00000 | 11111111 -> EOS at bit 35! */
    const uint8_t eos_mid[] = {0x07, 0xff, 0xff, 0xff, 0xe0, 0xff};
    CHECK_EQ_I32(rhn_hpack_huffman_decode(eos_mid, sizeof(eos_mid), dec, sizeof(dec), &dn), ERR_INVALID_HUFFMAN);
    CHECK_EQ_I32(rhn_hpack_huffman_decoded_len(eos_mid, sizeof(eos_mid), &dlen), ERR_INVALID_HUFFMAN);

    /* Standalone string encode/decode + HPACK_HUFF_AUTO */
    const uint8_t nul[1] = {0x00}; /* raw=1B (2B wire), huff=2B (3B wire) -> AUTO picks raw! */
    uint8_t sbuf[64];
    size_t sw = 0, slen = 0, scons = 0;
    uint8_t shuff = 99;
    CHECK_EQ_I32(rhn_hpack_encode_string(nul, 1, HPACK_HUFF_AUTO, sbuf, sizeof(sbuf), &sw), ERR_OK);
    CHECK_EQ_SZ(sw, 2);
    CHECK_EQ_U32(sbuf[0], 0x01); /* H=0 */
    CHECK_EQ_I32(rhn_hpack_decode_string(sbuf, sw, dec, sizeof(dec), &slen, &shuff, &scons), ERR_OK);
    CHECK_EQ_SZ(slen, 1);
    CHECK_EQ_U32(shuff, 0);
    CHECK_EQ_SZ(scons, 2);
    CHECK_EQ_U32(dec[0], 0x00);

    const char *host = "www.example.com"; /* raw=15B, huff=12B -> AUTO picks Huffman! */
    CHECK_EQ_I32(rhn_hpack_encode_string((const uint8_t *)host, strlen(host), HPACK_HUFF_AUTO, sbuf, sizeof(sbuf), &sw), ERR_OK);
    CHECK_EQ_SZ(sw, 13);
    CHECK_EQ_U32(sbuf[0], 0x8c); /* H=1, len=12 */
    CHECK_EQ_I32(rhn_hpack_decode_string(sbuf, sw, dec, sizeof(dec), &slen, &shuff, &scons), ERR_OK);
    check_str_eq(dec, slen, host);
    CHECK_EQ_U32(shuff, 1);
    CHECK_EQ_SZ(scons, 13);

    /* Standalone ERR_BUF_TOO_SMALL (must NOT return ERR_DECODED_TOO_LARGE!) */
    CHECK_EQ_I32(rhn_hpack_huffman_decode(sbuf + 1, 12, dec, 4, &dn), ERR_BUF_TOO_SMALL);
    CHECK_EQ_SZ(dn, 0);
    CHECK_EQ_I32(rhn_hpack_huffman_decode(sbuf + 1, 12, NULL, 0, &dn), ERR_BUF_TOO_SMALL);
    CHECK_EQ_I32(rhn_hpack_decode_string(sbuf, sw, dec, 4, &slen, &shuff, &scons), ERR_BUF_TOO_SMALL);
    CHECK_EQ_SZ(slen, 0);
    CHECK_EQ_SZ(scons, 0);
    const uint8_t raw_hi[] = {0x05, 'h', 'e', 'l', 'l', 'o'};
    CHECK_EQ_I32(rhn_hpack_decode_string(raw_hi, sizeof(raw_hi), dec, 3, &slen, &shuff, &scons), ERR_BUF_TOO_SMALL);
    CHECK_EQ_SZ(slen, 0);
    CHECK_EQ_SZ(scons, 0);
}

/* ============================================================================
 * Helper: Verify a decoded header block + exact dynamic table contents
 * ============================================================================ */
static void verify_decode_block(
    HpackTable *tbl,
    uint8_t *arena, size_t arena_len,
    HpackDynEntry *entries, size_t entries_len,
    const char *wire_hex,
    const HeaderKV *expected_headers, size_t num_headers,
    const HeaderKV *expected_dyn, size_t num_dyn,
    uint32_t expected_dyn_size
) {
    uint8_t wire[512];
    size_t wire_len = parse_hex(wire_hex, wire, sizeof(wire));

    HpackDecoder dec;
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);

    uint8_t nbuf[256];
    uint8_t vbuf[256];
    HpackHeaderMeta meta;

    for (size_t i = 0; i < num_headers; i++) {
        CHECK_EQ_I32(rhn_hpack_decode_next(&dec, tbl, arena, arena_len, entries, entries_len,
                                           wire, wire_len, nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                     ERR_OK);
        check_str_eq(nbuf, meta.name_len, expected_headers[i].name);
        check_str_eq(vbuf, meta.value_len, expected_headers[i].value);
    }
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, tbl, arena, arena_len, entries, entries_len,
                                       wire, wire_len, nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_DONE);
    CHECK_EQ_SZ(dec.pos, wire_len);

    CHECK_EQ_U32(tbl->count, (uint32_t)num_dyn);
    CHECK_EQ_U32(tbl->current_size, expected_dyn_size);

    for (size_t k = 0; k < num_dyn; k++) {
        size_t nlen = 0, vlen = 0;
        CHECK_EQ_I32(rhn_hpack_table_get(tbl, arena, arena_len, entries, entries_len,
                                         62 + k, nbuf, sizeof(nbuf), &nlen, vbuf, sizeof(vbuf), &vlen),
                     ERR_OK);
        check_str_eq(nbuf, nlen, expected_dyn[k].name);
        check_str_eq(vbuf, vlen, expected_dyn[k].value);
    }
}

static void verify_encode_block(
    HpackTable *tbl,
    uint8_t *arena, size_t arena_len,
    HpackDynEntry *entries, size_t entries_len,
    const HeaderKV *headers, size_t num_headers,
    uint8_t huff_mode,
    const char *expected_hex,
    uint32_t expected_dyn_count,
    uint32_t expected_dyn_size
) {
    uint8_t out[512];
    size_t pos = 0;
    for (size_t i = 0; i < num_headers; i++) {
        size_t w = 0;
        CHECK_EQ_I32(rhn_hpack_encode_header(tbl, arena, arena_len, entries, entries_len,
                                             (const uint8_t *)headers[i].name, strlen(headers[i].name),
                                             (const uint8_t *)headers[i].value, strlen(headers[i].value),
                                             HPACK_ENC_INDEXED, huff_mode,
                                             out + pos, sizeof(out) - pos, &w),
                     ERR_OK);
        pos += w;
    }
    uint8_t exp[512];
    size_t exp_len = parse_hex(expected_hex, exp, sizeof(exp));
    check_bytes_eq(out, pos, exp, exp_len);
    CHECK_EQ_U32(tbl->count, expected_dyn_count);
    CHECK_EQ_U32(tbl->current_size, expected_dyn_size);
}

/* ============================================================================
 * 4. RFC 7541 Appendix C.2: Header Field Representation Examples (C.2.1..C.2.4)
 * ============================================================================ */
static void test_rfc7541_c2(void) {
    uint8_t arena[4096];
    HpackDynEntry entries[128];
    HpackTable tbl;
    HpackDecoder dec;
    uint8_t wire[128], out[128], nbuf[64], vbuf[64];
    HpackHeaderMeta meta;
    size_t wn = 0;

    /* C.2.1: Literal Header Field with Indexing (custom-key: custom-header) */
    const char *c21_hex = "400a637573746f6d2d6b65790d637573746f6d2d686561646572";
    size_t c21_len = parse_hex(c21_hex, wire, sizeof(wire));
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       wire, c21_len, nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_OK);
    check_str_eq(nbuf, meta.name_len, "custom-key");
    check_str_eq(vbuf, meta.value_len, "custom-header");
    CHECK_EQ_U32(meta.representation, HPACK_REP_LITERAL_INDEXED);
    CHECK_EQ_U32(meta.never_indexed, 0);
    CHECK_EQ_U32(tbl.count, 1);
    CHECK_EQ_U32(tbl.current_size, 55);

    /* Encode C.2.1 exact wire parity */
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_encode_header(&tbl, arena, sizeof(arena), entries, 128,
                                         (const uint8_t *)"custom-key", 10,
                                         (const uint8_t *)"custom-header", 13,
                                         HPACK_ENC_LITERAL_INDEXED, HPACK_HUFF_NEVER,
                                         out, sizeof(out), &wn),
                 ERR_OK);
    check_bytes_eq(out, wn, wire, c21_len);
    CHECK_EQ_U32(tbl.current_size, 55);

    /* C.2.2: Literal Header Field without Indexing (:path: /sample/path) */
    const char *c22_hex = "040c2f73616d706c652f70617468";
    size_t c22_len = parse_hex(c22_hex, wire, sizeof(wire));
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       wire, c22_len, nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_OK);
    check_str_eq(nbuf, meta.name_len, ":path");
    check_str_eq(vbuf, meta.value_len, "/sample/path");
    CHECK_EQ_U32(meta.representation, HPACK_REP_LITERAL_WITHOUT_INDEXING);
    CHECK_EQ_U32(meta.source_index, 4);
    CHECK_EQ_U32(meta.never_indexed, 0);
    CHECK_EQ_U32(tbl.count, 0);
    CHECK_EQ_U32(tbl.current_size, 0);

    CHECK_EQ_I32(rhn_hpack_encode_header(&tbl, arena, sizeof(arena), entries, 128,
                                         (const uint8_t *)":path", 5,
                                         (const uint8_t *)"/sample/path", 12,
                                         HPACK_ENC_WITHOUT_INDEXING, HPACK_HUFF_NEVER,
                                         out, sizeof(out), &wn),
                 ERR_OK);
    check_bytes_eq(out, wn, wire, c22_len);
    CHECK_EQ_U32(tbl.count, 0);

    /* C.2.3: Literal Header Field Never Indexed (password: secret) */
    const char *c23_hex = "100870617373776f726406736563726574";
    size_t c23_len = parse_hex(c23_hex, wire, sizeof(wire));
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       wire, c23_len, nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_OK);
    check_str_eq(nbuf, meta.name_len, "password");
    check_str_eq(vbuf, meta.value_len, "secret");
    CHECK_EQ_U32(meta.representation, HPACK_REP_LITERAL_NEVER_INDEXED);
    CHECK_EQ_U32(meta.never_indexed, 1);
    CHECK_EQ_U32(tbl.count, 0);

    CHECK_EQ_I32(rhn_hpack_encode_header(&tbl, arena, sizeof(arena), entries, 128,
                                         (const uint8_t *)"password", 8,
                                         (const uint8_t *)"secret", 6,
                                         HPACK_ENC_NEVER_INDEXED, HPACK_HUFF_NEVER,
                                         out, sizeof(out), &wn),
                 ERR_OK);
    check_bytes_eq(out, wn, wire, c23_len);
    CHECK_EQ_U32(tbl.count, 0);

    /* C.2.4: Indexed Header Field (:method: GET) */
    const char *c24_hex = "82";
    size_t c24_len = parse_hex(c24_hex, wire, sizeof(wire));
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       wire, c24_len, nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_OK);
    check_str_eq(nbuf, meta.name_len, ":method");
    check_str_eq(vbuf, meta.value_len, "GET");
    CHECK_EQ_U32(meta.representation, HPACK_REP_INDEXED);
    CHECK_EQ_U32(meta.source_index, 2);
    CHECK_EQ_U32(tbl.count, 0);

    CHECK_EQ_I32(rhn_hpack_encode_header(&tbl, arena, sizeof(arena), entries, 128,
                                         (const uint8_t *)":method", 7,
                                         (const uint8_t *)"GET", 3,
                                         HPACK_ENC_INDEXED, HPACK_HUFF_NEVER,
                                         out, sizeof(out), &wn),
                 ERR_OK);
    check_bytes_eq(out, wn, wire, c24_len);
}

/* ============================================================================
 * 5. RFC 7541 Appendix C.3 & C.4: Request Examples (Without & With Huffman)
 * ============================================================================ */
static void test_rfc7541_c3_and_c4(void) {
    static const HeaderKV req1[] = {
        {":method", "GET"},
        {":scheme", "http"},
        {":path", "/"},
        {":authority", "www.example.com"},
    };
    static const HeaderKV dyn1[] = {
        {":authority", "www.example.com"},
    };
    static const HeaderKV req2[] = {
        {":method", "GET"},
        {":scheme", "http"},
        {":path", "/"},
        {":authority", "www.example.com"},
        {"cache-control", "no-cache"},
    };
    static const HeaderKV dyn2[] = {
        {"cache-control", "no-cache"},
        {":authority", "www.example.com"},
    };
    static const HeaderKV req3[] = {
        {":method", "GET"},
        {":scheme", "https"},
        {":path", "/index.html"},
        {":authority", "www.example.com"},
        {"custom-key", "custom-value"},
    };
    static const HeaderKV dyn3[] = {
        {"custom-key", "custom-value"},
        {"cache-control", "no-cache"},
        {":authority", "www.example.com"},
    };

    const char *c31 = "828684410f7777772e6578616d706c652e636f6d";
    const char *c32 = "828684be58086e6f2d6361636865";
    const char *c33 = "828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565";

    const char *c41 = "828684418cf1e3c2e5f23a6ba0ab90f4ff";
    const char *c42 = "828684be5886a8eb10649cbf";
    const char *c43 = "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf";

    uint8_t d_arena[4096], e_arena[4096];
    HpackDynEntry d_entries[128], e_entries[128];
    HpackTable d_tbl, e_tbl;

    /* C.3: Without Huffman */
    CHECK_EQ_I32(rhn_hpack_table_init(&d_tbl, sizeof(d_arena), 128, 4096, 4096), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_table_init(&e_tbl, sizeof(e_arena), 128, 4096, 4096), ERR_OK);
    verify_decode_block(&d_tbl, d_arena, sizeof(d_arena), d_entries, 128, c31, req1, 4, dyn1, 1, 57);
    verify_decode_block(&d_tbl, d_arena, sizeof(d_arena), d_entries, 128, c32, req2, 5, dyn2, 2, 110);
    verify_decode_block(&d_tbl, d_arena, sizeof(d_arena), d_entries, 128, c33, req3, 5, dyn3, 3, 164);
    verify_encode_block(&e_tbl, e_arena, sizeof(e_arena), e_entries, 128, req1, 4, HPACK_HUFF_NEVER, c31, 1, 57);
    verify_encode_block(&e_tbl, e_arena, sizeof(e_arena), e_entries, 128, req2, 5, HPACK_HUFF_NEVER, c32, 2, 110);
    verify_encode_block(&e_tbl, e_arena, sizeof(e_arena), e_entries, 128, req3, 5, HPACK_HUFF_NEVER, c33, 3, 164);

    /* C.4: With Huffman */
    CHECK_EQ_I32(rhn_hpack_table_init(&d_tbl, sizeof(d_arena), 128, 4096, 4096), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_table_init(&e_tbl, sizeof(e_arena), 128, 4096, 4096), ERR_OK);
    verify_decode_block(&d_tbl, d_arena, sizeof(d_arena), d_entries, 128, c41, req1, 4, dyn1, 1, 57);
    verify_decode_block(&d_tbl, d_arena, sizeof(d_arena), d_entries, 128, c42, req2, 5, dyn2, 2, 110);
    verify_decode_block(&d_tbl, d_arena, sizeof(d_arena), d_entries, 128, c43, req3, 5, dyn3, 3, 164);
    verify_encode_block(&e_tbl, e_arena, sizeof(e_arena), e_entries, 128, req1, 4, HPACK_HUFF_ALWAYS, c41, 1, 57);
    verify_encode_block(&e_tbl, e_arena, sizeof(e_arena), e_entries, 128, req2, 5, HPACK_HUFF_ALWAYS, c42, 2, 110);
    verify_encode_block(&e_tbl, e_arena, sizeof(e_arena), e_entries, 128, req3, 5, HPACK_HUFF_ALWAYS, c43, 3, 164);
}

/* ============================================================================
 * 6. RFC 7541 Appendix C.5 & C.6: Response Examples (256-Byte Table Eviction!)
 * ============================================================================ */
static void test_rfc7541_c5_and_c6(void) {
    static const HeaderKV resp1[] = {
        {":status", "302"},
        {"cache-control", "private"},
        {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
        {"location", "https://www.example.com"},
    };
    static const HeaderKV dyn1[] = {
        {"location", "https://www.example.com"},
        {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
        {"cache-control", "private"},
        {":status", "302"},
    };
    static const HeaderKV resp2[] = {
        {":status", "307"},
        {"cache-control", "private"},
        {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
        {"location", "https://www.example.com"},
    };
    static const HeaderKV dyn2[] = {
        {":status", "307"},
        {"location", "https://www.example.com"},
        {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
        {"cache-control", "private"},
    };
    static const HeaderKV resp3[] = {
        {":status", "200"},
        {"cache-control", "private"},
        {"date", "Mon, 21 Oct 2013 20:13:22 GMT"},
        {"location", "https://www.example.com"},
        {"content-encoding", "gzip"},
        {"set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"},
    };
    static const HeaderKV dyn3[] = {
        {"set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"},
        {"content-encoding", "gzip"},
        {"date", "Mon, 21 Oct 2013 20:13:22 GMT"},
    };

    const char *c51 =
        "4803333032580770726976617465611d4d6f6e2c203231204f63742032303133"
        "2032303a31333a323120474d546e1768747470733a2f2f7777772e6578616d70"
        "6c652e636f6d";
    const char *c52 = "4803333037c1c0bf";
    const char *c53 =
        "88c1611d4d6f6e2c203231204f637420323031332032303a31333a323220474d"
        "54c05a04677a69707738666f6f3d4153444a4b48514b425a584f5157454f5049"
        "5541585157454f49553b206d61782d6167653d333630303b2076657273696f6e"
        "3d31";

    const char *c61 =
        "488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a6"
        "2d1bff6e919d29ad171863c78f0b97c8e9ae82ae43d3";
    const char *c62 = "4883640effc1c0bf";
    const char *c63 =
        "88c16196d07abe941054d444a8200595040b8166e084a62d1bffc05a839bd9ab"
        "77ad94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f"
        "9587316065c003ed4ee5b1063d5007";

    uint8_t d_arena[256], e_arena[256];
    HpackDynEntry d_entries[8], e_entries[8];
    HpackTable d_tbl, e_tbl;

    /* C.5: Without Huffman (max_size = 256) */
    CHECK_EQ_I32(rhn_hpack_table_init(&d_tbl, sizeof(d_arena), 8, 256, 256), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_table_init(&e_tbl, sizeof(e_arena), 8, 256, 256), ERR_OK);
    verify_decode_block(&d_tbl, d_arena, sizeof(d_arena), d_entries, 8, c51, resp1, 4, dyn1, 4, 222);
    verify_decode_block(&d_tbl, d_arena, sizeof(d_arena), d_entries, 8, c52, resp2, 4, dyn2, 4, 222);
    verify_decode_block(&d_tbl, d_arena, sizeof(d_arena), d_entries, 8, c53, resp3, 6, dyn3, 3, 215);
    verify_encode_block(&e_tbl, e_arena, sizeof(e_arena), e_entries, 8, resp1, 4, HPACK_HUFF_NEVER, c51, 4, 222);
    verify_encode_block(&e_tbl, e_arena, sizeof(e_arena), e_entries, 8, resp2, 4, HPACK_HUFF_NEVER, c52, 4, 222);
    verify_encode_block(&e_tbl, e_arena, sizeof(e_arena), e_entries, 8, resp3, 6, HPACK_HUFF_NEVER, c53, 3, 215);

    /* C.6: With Huffman (max_size = 256) */
    CHECK_EQ_I32(rhn_hpack_table_init(&d_tbl, sizeof(d_arena), 8, 256, 256), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_table_init(&e_tbl, sizeof(e_arena), 8, 256, 256), ERR_OK);
    verify_decode_block(&d_tbl, d_arena, sizeof(d_arena), d_entries, 8, c61, resp1, 4, dyn1, 4, 222);
    verify_decode_block(&d_tbl, d_arena, sizeof(d_arena), d_entries, 8, c62, resp2, 4, dyn2, 4, 222);
    verify_decode_block(&d_tbl, d_arena, sizeof(d_arena), d_entries, 8, c63, resp3, 6, dyn3, 3, 215);
    verify_encode_block(&e_tbl, e_arena, sizeof(e_arena), e_entries, 8, resp1, 4, HPACK_HUFF_ALWAYS, c61, 4, 222);
    verify_encode_block(&e_tbl, e_arena, sizeof(e_arena), e_entries, 8, resp2, 4, HPACK_HUFF_ALWAYS, c62, 4, 222);
    verify_encode_block(&e_tbl, e_arena, sizeof(e_arena), e_entries, 8, resp3, 6, HPACK_HUFF_ALWAYS, c63, 3, 215);
}

/* ============================================================================
 * 7. Dynamic Table Circular Wrap, §4.4 Self-Referencing Eviction & Size Updates
 * ============================================================================ */
static void test_dynamic_table_edge_cases(void) {
    /* A. Circular wrap-around stress test (arena=128, entries=4), verifying EVERY live entry */
    uint8_t arena[128];
    HpackDynEntry entries[4];
    HpackTable tbl;
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 4, 128, 128), ERR_OK);

    char ref_names[4][32];
    char ref_vals[4][32];
    size_t ref_sizes[4];
    size_t ref_count = 0;
    size_t ref_total = 0;

    for (uint32_t i = 0; i < 200; i++) {
        char name[32], val[32];
        size_t nlen = (size_t)snprintf(name, sizeof(name), "hdr-%03u", i);
        size_t vlen = (size_t)snprintf(val, sizeof(val), "val-%03u-%0*u", i, (int)(i % 9), i);
        size_t esize = 32 + nlen + vlen;

        /* Mirror FIFO eviction in reference model (index 0 = newest) */
        while (ref_count > 0 && ref_total + esize > 128) {
            ref_total -= ref_sizes[ref_count - 1];
            ref_count--;
        }
        for (size_t s = ref_count; s > 0; s--) {
            memcpy(ref_names[s], ref_names[s - 1], sizeof(ref_names[0]));
            memcpy(ref_vals[s], ref_vals[s - 1], sizeof(ref_vals[0]));
            ref_sizes[s] = ref_sizes[s - 1];
        }
        memcpy(ref_names[0], name, nlen + 1);
        memcpy(ref_vals[0], val, vlen + 1);
        ref_sizes[0] = esize;
        ref_count++;
        ref_total += esize;

        CHECK_EQ_I32(rhn_hpack_table_insert(&tbl, arena, sizeof(arena), entries, 4,
                                            (const uint8_t *)name, nlen,
                                            (const uint8_t *)val, vlen),
                     ERR_OK);
        CHECK_EQ_U32(tbl.count, (uint32_t)ref_count);
        CHECK_EQ_U32(tbl.current_size, (uint32_t)ref_total);

        /* Read back and verify EVERY live entry (62 .. 61 + count) */
        for (size_t k = 0; k < ref_count; k++) {
            uint8_t gn[64], gv[64];
            size_t gnl = 0, gvl = 0;
            CHECK_EQ_I32(rhn_hpack_table_get(&tbl, arena, sizeof(arena), entries, 4,
                                             62 + k, gn, sizeof(gn), &gnl, gv, sizeof(gv), &gvl),
                         ERR_OK);
            check_str_eq(gn, gnl, ref_names[k]);
            check_str_eq(gv, gvl, ref_vals[k]);

            size_t fidx = 0;
            uint8_t fexact = 0;
            CHECK_EQ_I32(rhn_hpack_table_find(&tbl, arena, sizeof(arena), entries, 4,
                                              (const uint8_t *)ref_names[k], strlen(ref_names[k]),
                                              (const uint8_t *)ref_vals[k], strlen(ref_vals[k]),
                                              &fidx, &fexact),
                         ERR_OK);
            CHECK_EQ_SZ(fidx, 62 + k);
            CHECK_EQ_U32(fexact, 1);
        }
    }

    /* B. Exact 128-entry empty-header fill (4096 / 32 = 128) + wrap to 135 */
    uint8_t big_arena[4096];
    HpackDynEntry big_entries[128];
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(big_arena), 128, 4096, 4096), ERR_OK);
    for (int i = 0; i < 135; i++) {
        CHECK_EQ_I32(rhn_hpack_table_insert(&tbl, big_arena, sizeof(big_arena), big_entries, 128,
                                            NULL, 0, NULL, 0),
                     ERR_OK);
        uint32_t expected_cnt = (i < 128) ? (uint32_t)(i + 1) : 128u;
        CHECK_EQ_U32(tbl.count, expected_cnt);
        CHECK_EQ_U32(tbl.current_size, expected_cnt * 32u);
        CHECK_EQ_U32(tbl.byte_used, 0);
    }

    /* C. RFC 7541 §4.4 self-referencing dynamic table eviction!
     * max_size = 64. Insert ("abcdefghijklmnop", "1234567890123456") -> size = 32+16+16 = 64 (full!).
     * Now decode Literal Incremental Indexing with name_index = 62 (0x7e = 0x40 | 62 -> 0x7f, 0x00? wait:
     * 6-bit prefix max=63, so 62 fits in 1 byte: 0x40 | 62 = 0x7e!) and value "ZZZZZZZZZZZZZZZZ" (16B).
     * Inserting the new 64B entry EVICTS index 62 whose name was just referenced! */
    uint8_t a64[64];
    HpackDynEntry e64[2];
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(a64), 2, 64, 64), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_table_insert(&tbl, a64, sizeof(a64), e64, 2,
                                        (const uint8_t *)"abcdefghijklmnop", 16,
                                        (const uint8_t *)"1234567890123456", 16),
                 ERR_OK);
    CHECK_EQ_U32(tbl.count, 1);
    CHECK_EQ_U32(tbl.current_size, 64);

    uint8_t self_ref_wire[32];
    self_ref_wire[0] = 0x40 | 62; /* Literal Incremental Indexing, name_index=62 */
    self_ref_wire[1] = 16;        /* raw value len=16 */
    memcpy(self_ref_wire + 2, "ZZZZZZZZZZZZZZZZ", 16);

    HpackDecoder dec;
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    uint8_t nbuf[64], vbuf[64];
    HpackHeaderMeta meta;
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, a64, sizeof(a64), e64, 2,
                                       self_ref_wire, 18, nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_OK);
    check_str_eq(nbuf, meta.name_len, "abcdefghijklmnop");
    check_str_eq(vbuf, meta.value_len, "ZZZZZZZZZZZZZZZZ");
    CHECK_EQ_U32(tbl.count, 1);
    CHECK_EQ_U32(tbl.current_size, 64);

    size_t gnl = 0, gvl = 0;
    CHECK_EQ_I32(rhn_hpack_table_get(&tbl, a64, sizeof(a64), e64, 2,
                                     62, nbuf, sizeof(nbuf), &gnl, vbuf, sizeof(vbuf), &gvl),
                 ERR_OK);
    check_str_eq(nbuf, gnl, "abcdefghijklmnop");
    check_str_eq(vbuf, gvl, "ZZZZZZZZZZZZZZZZ");

    /* D. RFC 7541 §4.4 oversized entry (> max_size) empties table cleanly & still emits header */
    uint8_t oversized_wire[64];
    oversized_wire[0] = 0x40; /* Literal Incremental Indexing, new name */
    oversized_wire[1] = 10;
    memcpy(oversized_wire + 2, "0123456789", 10);
    oversized_wire[12] = 30;
    memcpy(oversized_wire + 13, "abcdefghijklmnopqrstuvwxyzABCD", 30); /* 32+10+30 = 72 > 64 */
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, a64, sizeof(a64), e64, 2,
                                       oversized_wire, 43, nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_OK);
    check_str_eq(nbuf, meta.name_len, "0123456789");
    check_str_eq(vbuf, meta.value_len, "abcdefghijklmnopqrstuvwxyzABCD");
    CHECK_EQ_U32(tbl.count, 0);
    CHECK_EQ_U32(tbl.current_size, 0);

    /* E. SETTINGS_HEADER_TABLE_SIZE == 0 with (NULL, 0) arena & entries */
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, 0, 0, 0, 0), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_table_insert(&tbl, NULL, 0, NULL, 0,
                                        (const uint8_t *)"x", 1, (const uint8_t *)"y", 1),
                 ERR_OK);
    CHECK_EQ_U32(tbl.count, 0);
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    const uint8_t get_wire[] = {0x82};
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, NULL, 0, NULL, 0,
                                       get_wire, 1, nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_OK);
    check_str_eq(nbuf, meta.name_len, ":method");
    check_str_eq(vbuf, meta.value_len, "GET");

    /* F. Dynamic Table Size Update (shrink -> grow -> header; update-only block; protocol_max resize) */
    uint8_t a8k[8192];
    HpackDynEntry e8k[256];
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(a8k), 256, 4096, 4096), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_table_insert(&tbl, a8k, sizeof(a8k), e8k, 256,
                                        (const uint8_t *)"foo", 3, (const uint8_t *)"bar", 3),
                 ERR_OK);
    CHECK_EQ_U32(tbl.count, 1);

    /* Grow protocol_max_size to 8192 (within backing arena), reject 8193 */
    CHECK_EQ_I32(rhn_hpack_table_set_protocol_max(&tbl, e8k, 256, 8192), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_table_set_protocol_max(&tbl, e8k, 256, 8193), ERR_TABLE_SIZE_EXCEEDED);
    CHECK_EQ_U32(tbl.max_size, 4096); /* max_size unchanged until explicit size update */

    /* Encode two leading size updates: 0 (evict all), then 8192, then :method GET */
    uint8_t upd_wire[32];
    size_t u1 = 0, u2 = 0;
    CHECK_EQ_I32(rhn_hpack_encode_table_size_update(&tbl, e8k, 256, 0, upd_wire, sizeof(upd_wire), &u1), ERR_OK);
    CHECK_EQ_U32(tbl.count, 0);
    CHECK_EQ_U32(tbl.max_size, 0);
    CHECK_EQ_I32(rhn_hpack_encode_table_size_update(&tbl, e8k, 256, 8192, upd_wire + u1, sizeof(upd_wire) - u1, &u2), ERR_OK);
    CHECK_EQ_U32(tbl.max_size, 8192);
    upd_wire[u1 + u2] = 0x82;

    /* Decode on peer with protocol_max_size = 8192 */
    uint8_t p_arena[8192];
    HpackDynEntry p_entries[256];
    HpackTable p_tbl;
    CHECK_EQ_I32(rhn_hpack_table_init(&p_tbl, sizeof(p_arena), 256, 8192, 4096), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_table_insert(&p_tbl, p_arena, sizeof(p_arena), p_entries, 256,
                                        (const uint8_t *)"foo", 3, (const uint8_t *)"bar", 3),
                 ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &p_tbl, p_arena, sizeof(p_arena), p_entries, 256,
                                       upd_wire, u1 + u2 + 1, nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_OK);
    CHECK_EQ_U32(p_tbl.count, 0);
    CHECK_EQ_U32(p_tbl.max_size, 8192);
    CHECK_EQ_U32(dec.size_updates_seen, 2);
    check_str_eq(nbuf, meta.name_len, ":method");
    check_str_eq(vbuf, meta.value_len, "GET");

    /* Size-update-only header block returns ERR_DONE cleanly */
    const uint8_t only_upd[] = {0x20}; /* resize to 0 */
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &p_tbl, p_arena, sizeof(p_arena), p_entries, 256,
                                       only_upd, 1, nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_DONE);
    CHECK_EQ_U32(p_tbl.max_size, 0);
}

/* ============================================================================
 * 8. Adversarial Security / CVE Tests + Retry Atomicity + --checked-exports
 * ============================================================================ */
static void test_adversarial_and_checked_exports(void) {
    uint8_t arena[4096];
    HpackDynEntry entries[128];
    HpackTable tbl;
    HpackDecoder dec;
    uint8_t nbuf[4096], vbuf[4096];
    HpackHeaderMeta meta;

    /* A. HPACK Bomb (CVE-2016-1544): 1 large entry (4064B) repeated via 0xbe (index 62) */
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    uint8_t big_val[4060];
    memset(big_val, 'A', sizeof(big_val));
    CHECK_EQ_I32(rhn_hpack_table_insert(&tbl, arena, sizeof(arena), entries, 128,
                                        (const uint8_t *)"bomb", 4, big_val, sizeof(big_val)),
                 ERR_OK);
    CHECK_EQ_U32(tbl.current_size, 4096);

    uint8_t bomb[16];
    memset(bomb, 0xbe, sizeof(bomb)); /* 16 * 4096 = 65536, budget = 12288 (3 headers) */
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 12288), ERR_OK);
    for (int i = 0; i < 3; i++) {
        CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                           bomb, sizeof(bomb), nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                     ERR_OK);
        CHECK_EQ_SZ(meta.value_len, 4060);
    }
    /* 4th header exceeds 12288 budget -> ERR_DECODED_TOO_LARGE + sticky error AND table poisoned! */
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       bomb, sizeof(bomb), nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_DECODED_TOO_LARGE);
    CHECK_EQ_U32(tbl.initialized, 0); /* M1: table poisoned fail-closed */
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       bomb, sizeof(bomb), nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_INVALID_ARG); /* sticky error! */

    /* M1 Regression: cross-block desync cannot misattribute headers!
     * Block 1 inserts x-role: user. Block 2 hits ERR_DECODED_TOO_LARGE before x-role: admin.
     * Block 3 (0xbe) MUST NOT return x-role: user; table is poisoned so it fails with ERR_INVALID_ARG. */
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    uint8_t b1[64], b2[64];
    size_t b1_len = 0, b2_len = 0;
    {
        uint8_t ea[4096];
        HpackDynEntry ee[128];
        HpackTable et;
        CHECK_EQ_I32(rhn_hpack_table_init(&et, sizeof(ea), 128, 4096, 4096), ERR_OK);
        CHECK_EQ_I32(rhn_hpack_encode_header(&et, ea, sizeof(ea), ee, 128,
                                             (const uint8_t *)"x-role", 6,
                                             (const uint8_t *)"user", 4,
                                             HPACK_ENC_INDEXED, HPACK_HUFF_NEVER,
                                             b1, sizeof(b1), &b1_len),
                     ERR_OK);
        size_t w1 = 0, w2 = 0;
        CHECK_EQ_I32(rhn_hpack_encode_header(&et, ea, sizeof(ea), ee, 128,
                                             (const uint8_t *)"x-pad", 5,
                                             (const uint8_t *)"01234567890123456789", 20,
                                             HPACK_ENC_WITHOUT_INDEXING, HPACK_HUFF_NEVER,
                                             b2, sizeof(b2), &w1),
                     ERR_OK);
        CHECK_EQ_I32(rhn_hpack_encode_header(&et, ea, sizeof(ea), ee, 128,
                                             (const uint8_t *)"x-role", 6,
                                             (const uint8_t *)"admin", 5,
                                             HPACK_ENC_INDEXED, HPACK_HUFF_NEVER,
                                             b2 + w1, sizeof(b2) - w1, &w2),
                     ERR_OK);
        b2_len = w1 + w2;
    }
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 1024), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       b1, b1_len, nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_OK);
    check_str_eq(vbuf, meta.value_len, "user");
    /* Block 2 budget 60 fits header 1 (32+5+20=57) but rejects header 2 (x-role: admin) */
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 60), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       b2, b2_len, nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       b2, b2_len, nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_DECODED_TOO_LARGE);
    CHECK_EQ_U32(tbl.initialized, 0);
    /* Block 3 (0xbe) with a brand new HpackDecoder MUST fail because tbl is poisoned! */
    const uint8_t b3[] = {0xbe};
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 1024), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       b3, sizeof(b3), nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_INVALID_ARG);

    /* M2 Regression: Mandatory dynamic table size update after lowering protocol_max_size (RFC 7541 §4.2 / RFC 9113 §4.3.1) */
    /* M2-1 Decoder: lower 4096 -> 100 (evicts oversized entries, sets pending_size_update=1, pending_min_size=100) */
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_table_insert(&tbl, arena, sizeof(arena), entries, 128,
                                        (const uint8_t *)"alpha", 5, (const uint8_t *)"01234567890123456789", 20),
                 ERR_OK); /* size 57 */
    CHECK_EQ_I32(rhn_hpack_table_insert(&tbl, arena, sizeof(arena), entries, 128,
                                        (const uint8_t *)"beta", 4, (const uint8_t *)"01234567890123456789", 20),
                 ERR_OK); /* size 56 -> total 113 */
    CHECK_EQ_I32(rhn_hpack_table_set_protocol_max(&tbl, entries, 128, 100), ERR_OK);
    CHECK_EQ_U32(tbl.count, 1); /* alpha evicted */
    CHECK_EQ_U32(tbl.current_size, 56);
    CHECK_EQ_U32(tbl.max_size, 100);
    CHECK_EQ_U32(tbl.pending_size_update, 1);
    CHECK_EQ_U32(tbl.pending_min_size, 100);
    /* Next block skipping 001xxxxx MUST fail with ERR_MISSING_SIZE_UPDATE and poison tbl */
    const uint8_t just_get[] = {0x82};
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       just_get, sizeof(just_get), nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_MISSING_SIZE_UPDATE);
    CHECK_EQ_U32(tbl.initialized, 0);

    /* M2-2 Decoder: lower 4096 -> 100 -> raise 2048 before next block.
     * Sending ONLY update(2048) (skipping <= 100) MUST fail with ERR_MISSING_SIZE_UPDATE.
     * Sending update(100) + update(2048) + :method:GET MUST succeed and clear pending_size_update! */
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_table_set_protocol_max(&tbl, entries, 128, 100), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_table_set_protocol_max(&tbl, entries, 128, 2048), ERR_OK);
    CHECK_EQ_U32(tbl.pending_size_update, 1);
    CHECK_EQ_U32(tbl.pending_min_size, 100);
    /* 2048 in 5-bit prefix: 2048-31 = 2017 = 97 + 15*128 -> 3f e1 0f */
    const uint8_t skip_min_upd[] = {0x3f, 0xe1, 0x0f, 0x82};
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       skip_min_upd, sizeof(skip_min_upd), nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_MISSING_SIZE_UPDATE);
    CHECK_EQ_U32(tbl.initialized, 0);

    /* Out-of-order updates [2048, 100] also MUST fail (first update must be <= 100 per RFC 9113 §4.3.1)! */
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_table_set_protocol_max(&tbl, entries, 128, 100), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_table_set_protocol_max(&tbl, entries, 128, 2048), ERR_OK);
    const uint8_t reversed_two_upd[] = {0x3f, 0xe1, 0x0f, 0x3f, 0x45, 0x82};
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       reversed_two_upd, sizeof(reversed_two_upd), nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_MISSING_SIZE_UPDATE);
    CHECK_EQ_U32(tbl.initialized, 0);

    /* Now with both 100 (3f 45) and 2048 (3f e1 0f) -> succeeds! */
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_table_set_protocol_max(&tbl, entries, 128, 100), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_table_set_protocol_max(&tbl, entries, 128, 2048), ERR_OK);
    const uint8_t valid_two_upd[] = {0x3f, 0x45, 0x3f, 0xe1, 0x0f, 0x82};
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       valid_two_upd, sizeof(valid_two_upd), nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_OK);
    CHECK_EQ_U32(tbl.pending_size_update, 0);
    CHECK_EQ_U32(tbl.max_size, 2048);
    check_str_eq(nbuf, meta.name_len, ":method");
    check_str_eq(vbuf, meta.value_len, "GET");

    /* M2-3 Decoder: empty block when pending_size_update==1 MUST fail; update-only block (<=100) returns ERR_DONE */
    CHECK_EQ_I32(rhn_hpack_table_set_protocol_max(&tbl, entries, 128, 50), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       NULL, 0, nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_MISSING_SIZE_UPDATE);
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_table_set_protocol_max(&tbl, entries, 128, 50), ERR_OK);
    const uint8_t upd50_only[] = {0x3f, 0x13}; /* 31 + 19 = 50 */
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       upd50_only, sizeof(upd50_only), nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_DONE);
    CHECK_EQ_U32(tbl.pending_size_update, 0);
    CHECK_EQ_U32(tbl.max_size, 50);

    /* M2-4 Encoder: lowering 4096 -> 100 -> 2048 blocks encode_header until update(<=100) is emitted */
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_table_set_protocol_max(&tbl, entries, 128, 100), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_table_set_protocol_max(&tbl, entries, 128, 2048), ERR_OK);
    uint8_t enc_tmp[32];
    memset(enc_tmp, 0xaa, sizeof(enc_tmp));
    size_t enc_w = 99;
    CHECK_EQ_I32(rhn_hpack_encode_header(&tbl, arena, sizeof(arena), entries, 128,
                                         (const uint8_t *)":method", 7, (const uint8_t *)"GET", 3,
                                         HPACK_ENC_INDEXED, HPACK_HUFF_NEVER,
                                         enc_tmp, sizeof(enc_tmp), &enc_w),
                 ERR_MISSING_SIZE_UPDATE);
    CHECK_EQ_SZ(enc_w, 0);
    CHECK_EQ_U32(enc_tmp[0], 0xaa);
    /* Attempting to emit update(2048) before update(<=100) fails atomically with ERR_MISSING_SIZE_UPDATE! */
    CHECK_EQ_I32(rhn_hpack_encode_table_size_update(&tbl, entries, 128, 2048, enc_tmp, sizeof(enc_tmp), &enc_w),
                 ERR_MISSING_SIZE_UPDATE);
    CHECK_EQ_SZ(enc_w, 0);
    CHECK_EQ_U32(tbl.pending_size_update, 1);
    CHECK_EQ_I32(rhn_hpack_encode_header(&tbl, arena, sizeof(arena), entries, 128,
                                         (const uint8_t *)":method", 7, (const uint8_t *)"GET", 3,
                                         HPACK_ENC_INDEXED, HPACK_HUFF_NEVER,
                                         enc_tmp, sizeof(enc_tmp), &enc_w),
                 ERR_MISSING_SIZE_UPDATE);
    /* Emitting update(100) then update(2048) clears pending_size_update and allows encode_header! */
    CHECK_EQ_I32(rhn_hpack_encode_table_size_update(&tbl, entries, 128, 100, enc_tmp, sizeof(enc_tmp), &enc_w), ERR_OK);
    CHECK_EQ_U32(tbl.pending_size_update, 0);
    CHECK_EQ_I32(rhn_hpack_encode_table_size_update(&tbl, entries, 128, 2048, enc_tmp, sizeof(enc_tmp), &enc_w), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_encode_header(&tbl, arena, sizeof(arena), entries, 128,
                                         (const uint8_t *)":method", 7, (const uint8_t *)"GET", 3,
                                         HPACK_ENC_INDEXED, HPACK_HUFF_NEVER,
                                         enc_tmp, sizeof(enc_tmp), &enc_w),
                 ERR_OK);
    CHECK_EQ_SZ(enc_w, 1);
    CHECK_EQ_U32(enc_tmp[0], 0x82);

    /* B. Huffman expansion bomb: 50 bytes of 0x00 ('0' = 5 bits -> 80 bytes decoded) under budget=80 */
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    uint8_t hbomb[64];
    hbomb[0] = 0x04; /* Literal without indexing, name=:path (len 5) */
    hbomb[1] = 0x80 | 50; /* Huffman, 50 wire bytes -> 80 decoded '0's */
    memset(hbomb + 2, 0x00, 50);
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 80), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       hbomb, 52, nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_DECODED_TOO_LARGE);
    CHECK_EQ_U32(tbl.initialized, 0);

    /* C. Empty header amplification bomb: repeated 0x40 0x00 0x00 counts 32B/header */
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    uint8_t emp_bomb[12] = {0x40, 0, 0, 0x40, 0, 0, 0x40, 0, 0, 0x40, 0, 0};
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 64), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       emp_bomb, sizeof(emp_bomb), nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       emp_bomb, sizeof(emp_bomb), nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       emp_bomb, sizeof(emp_bomb), nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_DECODED_TOO_LARGE);
    CHECK_EQ_U32(tbl.initialized, 0);

    /* D. Late Dynamic Table Size Update (RFC 7541 §4.2): size update AFTER a header */
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    const uint8_t late_upd[] = {0x82, 0x20};
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       late_upd, sizeof(late_upd), nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       late_upd, sizeof(late_upd), nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_LATE_SIZE_UPDATE);
    CHECK_EQ_U32(tbl.initialized, 0);

    /* E. Oversized Dynamic Table Size Update (> protocol_max_size = 4096 -> 4097 = 3f e2 1f) */
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    const uint8_t over_upd[] = {0x3f, 0xe2, 0x1f};
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       over_upd, sizeof(over_upd), nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_TABLE_SIZE_EXCEEDED);
    CHECK_EQ_U32(tbl.initialized, 0);

    /* F. Dynamic Table Size Update DoS flood (33 consecutive 0x20 bytes) */
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    uint8_t flood[33];
    memset(flood, 0x20, sizeof(flood));
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       flood, sizeof(flood), nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_TOO_MANY_SIZE_UPDATES);
    CHECK_EQ_U32(tbl.initialized, 0);

    /* G. Index 0 & out-of-range indices (each fatal error poisons tbl) */
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    const uint8_t idx0[] = {0x80};
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       idx0, 1, nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_INVALID_INDEX);
    CHECK_EQ_U32(tbl.initialized, 0);

    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    const uint8_t idx62_empty[] = {0xbe};
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       idx62_empty, 1, nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_INVALID_INDEX);
    CHECK_EQ_U32(tbl.initialized, 0);

    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    const uint8_t lit_bad_name_idx[] = {0x7e, 0x01, 'x'}; /* Literal indexed, name_index=62 on empty table */
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       lit_bad_name_idx, sizeof(lit_bad_name_idx),
                                       nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_INVALID_INDEX);
    CHECK_EQ_U32(tbl.initialized, 0);

    /* N3: Oversized name_dst / val_dst returns non-sticky ERR_INVALID_ARG without poisoning dec or tbl */
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       just_get, sizeof(just_get), nbuf, 67108865u, vbuf, sizeof(vbuf), &meta),
                 ERR_INVALID_ARG);
    CHECK_EQ_U32(tbl.initialized, 1);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       just_get, sizeof(just_get), nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_OK);
    check_str_eq(nbuf, meta.name_len, ":method");
    check_str_eq(vbuf, meta.value_len, "GET");

    /* L4: name.len + value.len > HPACK_MAX_BUF_SIZE rejected cleanly in encode_header */
    CHECK_EQ_I32(rhn_hpack_encode_header(&tbl, arena, sizeof(arena), entries, 128,
                                         nbuf, 10000000u, vbuf, 10000000u,
                                         HPACK_ENC_WITHOUT_INDEXING, HPACK_HUFF_ALWAYS,
                                         enc_tmp, sizeof(enc_tmp), &enc_w),
                 ERR_INVALID_ARG);
    CHECK_EQ_SZ(enc_w, 0);

    /* H. Retry cleanly after ERR_BUF_TOO_SMALL (no cursor advance, no table insert, not sticky!) */
    uint8_t c21[32];
    size_t c21_len = parse_hex("400a637573746f6d2d6b65790d637573746f6d2d686561646572", c21, sizeof(c21));
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    /* Too small name_dst */
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       c21, c21_len, nbuf, 4, vbuf, sizeof(vbuf), &meta),
                 ERR_BUF_TOO_SMALL);
    CHECK_EQ_SZ(dec.pos, 0);
    CHECK_EQ_U32(tbl.count, 0);
    /* Too small val_dst */
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       c21, c21_len, nbuf, sizeof(nbuf), vbuf, 4, &meta),
                 ERR_BUF_TOO_SMALL);
    CHECK_EQ_SZ(dec.pos, 0);
    CHECK_EQ_U32(tbl.count, 0);
    /* Retry with sufficient buffers succeeds! */
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       c21, c21_len, nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_OK);
    check_str_eq(nbuf, meta.name_len, "custom-key");
    check_str_eq(vbuf, meta.value_len, "custom-header");
    CHECK_EQ_U32(tbl.count, 1);

    /* Retry after ERR_BUF_TOO_SMALL when block has a leading dynamic table size update */
    uint8_t upd_and_hdr[64];
    upd_and_hdr[0] = 0x20; /* size update to 0 */
    memcpy(upd_and_hdr + 1, c21, c21_len);
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       upd_and_hdr, 1 + c21_len, nbuf, 4, vbuf, sizeof(vbuf), &meta),
                 ERR_BUF_TOO_SMALL);
    CHECK_EQ_SZ(dec.pos, 1); /* leading size update committed; cursor stopped at header */
    CHECK_EQ_U32(tbl.max_size, 0);
    CHECK_EQ_U32(tbl.count, 0);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       upd_and_hdr, 1 + c21_len, nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_OK);
    check_str_eq(nbuf, meta.name_len, "custom-key");
    check_str_eq(vbuf, meta.value_len, "custom-header");
    CHECK_EQ_U32(tbl.count, 0); /* max_size is 0, so entry not stored */

    /* Empty header block (NULL, 0) returns ERR_DONE cleanly */
    CHECK_EQ_I32(rhn_hpack_decoder_init(&dec, 0), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_decode_next(&dec, &tbl, arena, sizeof(arena), entries, 128,
                                       NULL, 0, nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &meta),
                 ERR_DONE);

    /* I. Atomic hpack_encode_header on ERR_BUF_TOO_SMALL (dst & tbl untouched!) */
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    uint8_t tiny[8];
    memset(tiny, 0x5a, sizeof(tiny));
    size_t ew = 99;
    CHECK_EQ_I32(rhn_hpack_encode_header(&tbl, arena, sizeof(arena), entries, 128,
                                         (const uint8_t *)"custom-key", 10,
                                         (const uint8_t *)"custom-header", 13,
                                         HPACK_ENC_INDEXED, HPACK_HUFF_NEVER,
                                         tiny, sizeof(tiny), &ew),
                 ERR_BUF_TOO_SMALL);
    CHECK_EQ_SZ(ew, 0);
    CHECK_EQ_U32(tbl.count, 0);
    for (size_t i = 0; i < sizeof(tiny); i++) {
        CHECK_EQ_U32(tiny[i], 0x5a);
    }

    /* J. Corrupted table / entry tampering protection */
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    CHECK_EQ_I32(rhn_hpack_table_insert(&tbl, arena, sizeof(arena), entries, 128,
                                        (const uint8_t *)"k", 1, (const uint8_t *)"v", 1),
                 ERR_OK);
    entries[0].name_off = 99999; /* corrupt caller entry */
    size_t gn = 0, gv = 0;
    CHECK_EQ_I32(rhn_hpack_table_get(&tbl, arena, sizeof(arena), entries, 128,
                                     62, nbuf, sizeof(nbuf), &gn, vbuf, sizeof(vbuf), &gv),
                 ERR_INVALID_ARG);
    entries[0].name_off = 0;
    entries[0].value_len = 50000; /* corrupt byte length on eviction */
    CHECK_EQ_I32(rhn_hpack_table_update_max_size(&tbl, entries, 128, 0), ERR_INVALID_ARG);
    CHECK_EQ_U32(tbl.initialized, 0); /* poisoned fail-closed */

    /* K. --checked-exports wrappers: aliasing read-only inputs (name == value), null pointer, overlap */
    CHECK_EQ_I32(rhn_hpack_table_init(&tbl, sizeof(arena), 128, 4096, 4096), ERR_OK);
    const uint8_t same[] = "echo";
    uint8_t out_enc[64];
    int32_t res = 0;
    CHECK_EQ_I32((int32_t)rhn_hpack_encode_header_checked(
                     &tbl, arena, sizeof(arena), entries, 128,
                     same, 4, same, 4,
                     HPACK_ENC_INDEXED, HPACK_HUFF_AUTO,
                     out_enc, sizeof(out_enc), &ew, &res),
                 (int32_t)RHENIUM_CHECKED_OK);
    CHECK_EQ_I32(res, ERR_OK);
    CHECK(ew > 0);

    /* Null pointer rejected cleanly by *_checked */
    CHECK_EQ_I32((int32_t)rhn_hpack_decode_int_checked(NULL, 1, 5, NULL, NULL, &res),
                 (int32_t)RHENIUM_CHECKED_ERR_NULL_POINTER);

    /* Overlapping src and dst rejected cleanly by *_checked */
    uint8_t ov_buf[32] = "hello";
    CHECK_EQ_I32((int32_t)rhn_hpack_huffman_encode_checked(ov_buf, 5, ov_buf, sizeof(ov_buf), &ew, &res),
                 (int32_t)RHENIUM_CHECKED_ERR_OVERLAP);

    /* (0, 0) arena_cap & entry_cap with protocol_max_size == 0 works under *_checked */
    HpackTable ztbl;
    CHECK_EQ_I32((int32_t)rhn_hpack_table_init_checked(&ztbl, 0, 0, 0, 0, &res),
                 (int32_t)RHENIUM_CHECKED_OK);
    CHECK_EQ_I32(res, ERR_OK);
}

int main(void) {
    test_static_table();
    test_integers_c1_and_adversarial();
    test_huffman_and_strings();
    test_rfc7541_c2();
    test_rfc7541_c3_and_c4();
    test_rfc7541_c5_and_c6();
    test_dynamic_table_edge_cases();
    test_adversarial_and_checked_exports();

    printf("PASS: hpack.codec RFC 7541 Appendix A/B/C.1-C.6 + HPACK-bomb & adversarial tests (%zu assertions)\n",
           g_assertions);
    return 0;
}
