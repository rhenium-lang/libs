// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <stdalign.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "uuid_rfc9562.h"

#define ERR_OK              0
#define ERR_INVALID_ARG    -1
#define ERR_INVALID_SYNTAX -2
#define ERR_INVALID_VERSION -3
#define ERR_INVALID_VARIANT -4
#define ERR_OVERFLOW       -5
#define ERR_BUFFER_TOO_SMALL -6

#define VARIANT_NCS       0
#define VARIANT_RFC9562   1
#define VARIANT_MICROSOFT 2
#define VARIANT_FUTURE    3

#define NS_DNS  0
#define NS_URL  1
#define NS_OID  2
#define NS_X500 3

#define MAX_NAME_LEN        ((size_t)268435456u) /* 256 MiB */
#define MAX_TIMESTAMP_MS    UINT64_C(0x0000ffffffffffff)
#define MAX_GREGORIAN_100NS UINT64_C(0x0fffffffffffffff)
#define MAX_CLOCK_SEQ       ((uint16_t)0x3fffu)

static int g_failures = 0;

#define CHECK(cond, ...)                                                     \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL (%s:%d): ", __FILE__, __LINE__);           \
            fprintf(stderr, __VA_ARGS__);                                    \
            fprintf(stderr, "\n");                                           \
            g_failures++;                                                    \
            return;                                                          \
        }                                                                    \
    } while (0)

static void expect_uuid_str(const uint8_t u[16], const char *want_lower, const char *label) {
    uint8_t buf[64];
    size_t len = 0;
    int32_t rc = rhn_uuid_format_lower(u, 16, buf, sizeof(buf), &len);
    CHECK(rc == ERR_OK && len == 36, "%s: format_lower rc=%d len=%zu", label, rc, len);
    CHECK(memcmp(buf, want_lower, 36) == 0,
          "%s: got '%.*s' want '%s'", label, (int)len, (const char *)buf, want_lower);
}

// ============================================================================
// 1. Official RFC 9562 §6.6 & Appendix A/B Test Vectors (v1, v3 parse, v4, v5, v6, v7, v8, Nil, Max)
// ============================================================================

static void test_rfc9562_vectors(void) {
    int before = g_failures;

    // RFC 9562 §6.6: Well-known namespaces
    static const struct {
        uint8_t kind;
        const char *str;
    } ns_vecs[4] = {
        {NS_DNS, "6ba7b810-9dad-11d1-80b4-00c04fd430c8"},
        {NS_URL, "6ba7b811-9dad-11d1-80b4-00c04fd430c8"},
        {NS_OID, "6ba7b812-9dad-11d1-80b4-00c04fd430c8"},
        {NS_X500, "6ba7b814-9dad-11d1-80b4-00c04fd430c8"},
    };
    for (size_t i = 0; i < 4; i++) {
        uint8_t ns[16];
        CHECK(rhn_uuid_namespace(ns_vecs[i].kind, ns, 16) == ERR_OK, "ns %zu", i);
        expect_uuid_str(ns, ns_vecs[i].str, "namespace");
        CHECK(rhn_uuid_version(ns, 16) == 1 && rhn_uuid_variant(ns, 16) == VARIANT_RFC9562,
              "ns %zu ver/var", i);
    }
    {
        uint8_t bad_ns[16];
        memset(bad_ns, 0xAA, 16);
        uint8_t z[16] = {0};
        CHECK(rhn_uuid_namespace(4, bad_ns, 16) == ERR_INVALID_ARG && memcmp(bad_ns, z, 16) == 0,
              "invalid ns kind must fail and zero");
    }

    // Appendix A.1: UUIDv1
    {
        const uint8_t node[6] = {0x9fu, 0x6bu, 0xdeu, 0xceu, 0xd8u, 0x46u};
        const uint64_t ts = UINT64_C(0x1ec9414c232ab00);
        const uint16_t cseq = 0x33c8u;
        uint8_t u[16];
        CHECK(rhn_uuid_build_v1(ts, cseq, node, 6, u, 16) == ERR_OK, "build_v1");
        expect_uuid_str(u, "c232ab00-9414-11ec-b3c8-9f6bdeced846", "RFC 9562 A.1 UUIDv1");
        CHECK(rhn_uuid_version(u, 16) == 1 && rhn_uuid_variant(u, 16) == VARIANT_RFC9562, "v1 meta");
        uint64_t got_ts = 0;
        CHECK(rhn_uuid_v1_v6_timestamp_100ns(u, 16, &got_ts) == ERR_OK && got_ts == ts,
              "v1 timestamp extract: got 0x%llx want 0x%llx",
              (unsigned long long)got_ts, (unsigned long long)ts);
        // Overflow rejection for ts > 2^60-1 and clock_seq > 2^14-1.
        uint8_t z[16] = {0};
        CHECK(rhn_uuid_build_v1(MAX_GREGORIAN_100NS + 1, 0, node, 6, u, 16) == ERR_OVERFLOW &&
                  memcmp(u, z, 16) == 0, "v1 ts overflow");
        CHECK(rhn_uuid_build_v1(0, MAX_CLOCK_SEQ + 1, node, 6, u, 16) == ERR_OVERFLOW &&
                  memcmp(u, z, 16) == 0, "v1 cseq overflow");
        // Max valid v1 timestamp & clock_seq roundtrip.
        CHECK(rhn_uuid_build_v1(MAX_GREGORIAN_100NS, MAX_CLOCK_SEQ, node, 6, u, 16) == ERR_OK, "v1 max");
        CHECK(rhn_uuid_v1_v6_timestamp_100ns(u, 16, &got_ts) == ERR_OK && got_ts == MAX_GREGORIAN_100NS,
              "v1 max ts extract");
    }

    // Appendix A.2: UUIDv3 (parse/inspect only; MD5 builder intentionally omitted)
    {
        const char *v3_str = "5df41881-3aed-3515-88a7-2f4a814cf09e";
        uint8_t u[16];
        CHECK(rhn_uuid_parse_canonical((const uint8_t *)v3_str, 36, u, 16) == ERR_OK, "parse v3 A.2");
        expect_uuid_str(u, v3_str, "RFC 9562 A.2 UUIDv3");
        CHECK(rhn_uuid_version(u, 16) == 3 && rhn_uuid_variant(u, 16) == VARIANT_RFC9562, "v3 meta");
    }

    // Appendix A.3: UUIDv4
    {
        const uint8_t rand16[16] = {
            0x91u, 0x91u, 0x08u, 0xf7u, 0x52u, 0xd1u, 0xf3u, 0x20u,
            0x5bu, 0xacu, 0xf8u, 0x47u, 0xdbu, 0x41u, 0x48u, 0xa8u,
        };
        uint8_t u[16];
        CHECK(rhn_uuid_build_v4(rand16, 16, u, 16) == ERR_OK, "build_v4");
        expect_uuid_str(u, "919108f7-52d1-4320-9bac-f847db4148a8", "RFC 9562 A.3 UUIDv4");
        CHECK(rhn_uuid_version(u, 16) == 4 && rhn_uuid_variant(u, 16) == VARIANT_RFC9562, "v4 meta");
    }

    // Appendix A.4: UUIDv5 (SHA-1) + all 4 namespaces + SHA-1 padding boundary lengths!
    {
        uint8_t ns_dns[16], ns_url[16], ns_oid[16], ns_x500[16];
        CHECK(rhn_uuid_namespace(NS_DNS, ns_dns, 16) == ERR_OK, "ns_dns");
        CHECK(rhn_uuid_namespace(NS_URL, ns_url, 16) == ERR_OK, "ns_url");
        CHECK(rhn_uuid_namespace(NS_OID, ns_oid, 16) == ERR_OK, "ns_oid");
        CHECK(rhn_uuid_namespace(NS_X500, ns_x500, 16) == ERR_OK, "ns_x500");

        static const struct {
            uint8_t ns_kind;
            const char *name;
            const char *expected;
        } v5_named[] = {
            {NS_DNS, "www.example.com", "2ed6657d-e927-568b-95e1-2665a8aea6a2"}, // RFC 9562 A.4
            {NS_DNS, "python.org", "886313e1-3b8a-5372-9b90-0c9aee199e5d"},
            {NS_DNS, "", "4ebd0208-8328-5d69-8c44-ec50939c0967"},
            {NS_URL, "https://www.example.com/", "3d3ed9d2-aa3d-5fa6-90e8-ed662e90f559"},
            {NS_OID, "1.2.840.113549", "570a4ebb-29b9-51da-b9b0-f7072c3fe069"},
            {NS_X500, "cn=John Doe, o=Example, c=US", "d9f51aaa-053a-560c-8caa-603d691b2506"},
        };
        for (size_t i = 0; i < sizeof(v5_named) / sizeof(v5_named[0]); i++) {
            uint8_t ns[16], u[16];
            CHECK(rhn_uuid_namespace(v5_named[i].ns_kind, ns, 16) == ERR_OK, "v5 ns");
            CHECK(rhn_uuid_build_v5(
                      ns, 16, (const uint8_t *)v5_named[i].name, strlen(v5_named[i].name), u, 16) == ERR_OK,
                  "build_v5 %zu", i);
            expect_uuid_str(u, v5_named[i].expected, "UUIDv5 named");
            CHECK(rhn_uuid_version(u, 16) == 5 && rhn_uuid_variant(u, 16) == VARIANT_RFC9562, "v5 meta");
        }

        // SHA-1 block, 56-byte padding wrap, and multi-kilobyte boundaries (exercising high length bytes 60..61).
        static const struct {
            size_t len;
            const char *expected;
        } v5_bounds[] = {
            {39, "e245cf1b-dbdf-520b-ab1c-ed28783e1b96"},
            {40, "a7cecda0-bb03-55e8-8436-86aab180db28"},
            {47, "dbe34c0b-b532-5d4f-9469-dd1ce66f5729"},
            {48, "161c015a-391a-534e-99f0-c5f0e29fe325"},
            {49, "bf9b802e-ce5a-58e0-8e2b-1cc662287c29"},
            {55, "2c9f2b53-953b-5bc4-88ab-d98e2e61a2d1"},
            {56, "58f1ca3f-a740-5260-915f-59275c7fbd10"},
            {63, "fd1375da-55ba-53c2-8443-b79e647c5d40"},
            {64, "e9a2de96-42aa-560b-9f13-05c92d76a2ab"},
            {103, "824bb98c-944f-5e95-9c60-4546aed857b3"},
            {104, "e5c49a6e-f8fa-598e-8282-fffcff29bc85"},
            {111, "243c04e0-544a-5af2-b0f5-8d2892bc1b04"},
            {112, "44f5c617-61d9-5aab-b13e-7dedbe3e6083"},
            {200, "0be0061f-77ab-5754-ad6f-c7b2bf74ae01"},
            {8175, "bdf28274-9106-535c-9149-d482f3393b70"},
            {8176, "fb10168c-d1dd-51fd-9009-2ba832266ad3"},
        };
        uint8_t *name_buf = (uint8_t *)malloc(8176);
        CHECK(name_buf != NULL, "malloc 8176");
        for (size_t k = 0; k < 8176; k++) {
            name_buf[k] = (uint8_t)((k * 37u + 13u) & 0xffu);
        }
        for (size_t i = 0; i < sizeof(v5_bounds) / sizeof(v5_bounds[0]); i++) {
            uint8_t u[16];
            CHECK(rhn_uuid_build_v5(ns_dns, 16, name_buf, v5_bounds[i].len, u, 16) == ERR_OK,
                  "build_v5 boundary len=%zu", v5_bounds[i].len);
            expect_uuid_str(u, v5_bounds[i].expected, "UUIDv5 SHA-1 boundary");
        }
        free(name_buf);

        // Exact MAX_NAME_LEN (256 MiB) acceptance (cross-checked against Python hashlib) and MAX_NAME_LEN + 1 rejection.
        {
            uint8_t *big = (uint8_t *)malloc(MAX_NAME_LEN + 1u);
            CHECK(big != NULL, "malloc MAX_NAME_LEN + 1");
            memset(big, 'A', MAX_NAME_LEN + 1u);
            uint8_t u[16], z[16] = {0};
            memset(u, 0xCC, 16);
            CHECK(rhn_uuid_build_v5(ns_dns, 16, big, MAX_NAME_LEN, u, 16) == ERR_OK, "v5 MAX_NAME_LEN ok");
            expect_uuid_str(u, "5f7eafd1-4baa-50c7-963b-a7cbe079b002", "UUIDv5 256MiB A");
            memset(u, 0xCC, 16);
            CHECK(rhn_uuid_build_v5(ns_dns, 16, big, MAX_NAME_LEN + 1u, u, 16) == ERR_INVALID_ARG &&
                      memcmp(u, z, 16) == 0,
                  "v5 MAX_NAME_LEN + 1 rejected and zeroed");
            free(big);
        }
    }

    // Appendix A.5: UUIDv6
    {
        const uint8_t node[6] = {0x9fu, 0x6bu, 0xdeu, 0xceu, 0xd8u, 0x46u};
        const uint64_t ts = UINT64_C(0x1ec9414c232ab00);
        const uint16_t cseq = 0x33c8u;
        uint8_t u[16], z[16] = {0};
        CHECK(rhn_uuid_build_v6(ts, cseq, node, 6, u, 16) == ERR_OK, "build_v6");
        expect_uuid_str(u, "1ec9414c-232a-6b00-b3c8-9f6bdeced846", "RFC 9562 A.5 UUIDv6");
        CHECK(rhn_uuid_version(u, 16) == 6 && rhn_uuid_variant(u, 16) == VARIANT_RFC9562, "v6 meta");
        uint64_t got_ts = 0;
        CHECK(rhn_uuid_v1_v6_timestamp_100ns(u, 16, &got_ts) == ERR_OK && got_ts == ts,
              "v6 timestamp extract");
        memset(u, 0xCC, 16);
        CHECK(rhn_uuid_build_v6(MAX_GREGORIAN_100NS + 1, 0, node, 6, u, 16) == ERR_OVERFLOW &&
                  memcmp(u, z, 16) == 0, "v6 ts ovf zeroed");
        memset(u, 0xCC, 16);
        CHECK(rhn_uuid_build_v6(0, MAX_CLOCK_SEQ + 1, node, 6, u, 16) == ERR_OVERFLOW &&
                  memcmp(u, z, 16) == 0, "v6 cseq ovf zeroed");
        // Max valid v6 timestamp & clock_seq roundtrip.
        CHECK(rhn_uuid_build_v6(MAX_GREGORIAN_100NS, MAX_CLOCK_SEQ, node, 6, u, 16) == ERR_OK, "v6 max");
        CHECK(rhn_uuid_v1_v6_timestamp_100ns(u, 16, &got_ts) == ERR_OK && got_ts == MAX_GREGORIAN_100NS,
              "v6 max ts extract");
    }

    // Appendix A.6: UUIDv7
    {
        const uint64_t ts_ms = UINT64_C(0x017f22e279b0); // 1645557742000 ms
        const uint8_t rand10[10] = {
            0xfcu, 0xc3u, 0xd8u, 0xc4u, 0xdcu, 0x0cu, 0x0cu, 0x07u, 0x39u, 0x8fu,
        }; // top bits of rand10[0] (0xf0) and rand10[2] (0xc0) must be overwritten to 0x70 / 0x80!
        uint8_t u[16];
        CHECK(rhn_uuid_build_v7(ts_ms, rand10, 10, u, 16) == ERR_OK, "build_v7");
        expect_uuid_str(u, "017f22e2-79b0-7cc3-98c4-dc0c0c07398f", "RFC 9562 A.6 UUIDv7");
        CHECK(rhn_uuid_version(u, 16) == 7 && rhn_uuid_variant(u, 16) == VARIANT_RFC9562, "v7 meta");
        uint64_t got_ms = 0;
        CHECK(rhn_uuid_v7_timestamp_ms(u, 16, &got_ms) == ERR_OK && got_ms == ts_ms,
              "v7 timestamp extract: got %llu want %llu",
              (unsigned long long)got_ms, (unsigned long long)ts_ms);
        // Overflow check at 2^48.
        uint8_t z[16] = {0};
        CHECK(rhn_uuid_build_v7(MAX_TIMESTAMP_MS + 1, rand10, 10, u, 16) == ERR_OVERFLOW &&
                  memcmp(u, z, 16) == 0, "v7 ms overflow");
        // Max valid 48-bit timestamp.
        CHECK(rhn_uuid_build_v7(MAX_TIMESTAMP_MS, rand10, 10, u, 16) == ERR_OK, "v7 max ms");
        CHECK(rhn_uuid_v7_timestamp_ms(u, 16, &got_ms) == ERR_OK && got_ms == MAX_TIMESTAMP_MS,
              "v7 max ms extract");
    }

    // Appendix B.1: UUIDv8
    {
        const uint8_t custom[16] = {
            0x24u, 0x89u, 0xe9u, 0xadu, 0x2eu, 0xe2u, 0x0eu, 0x00u,
            0x0eu, 0xc9u, 0x32u, 0xd5u, 0xf6u, 0x91u, 0x81u, 0xc0u,
        };
        uint8_t u[16];
        CHECK(rhn_uuid_build_v8(custom, 16, u, 16) == ERR_OK, "build_v8");
        expect_uuid_str(u, "2489e9ad-2ee2-8e00-8ec9-32d5f69181c0", "RFC 9562 B.1 UUIDv8");
        CHECK(rhn_uuid_version(u, 16) == 8 && rhn_uuid_variant(u, 16) == VARIANT_RFC9562, "v8 meta");
    }

    // Nil and Max UUIDs (RFC 9562 §5.9 & §5.10)
    {
        uint8_t nil_u[16], max_u[16];
        const char *nil_s = "00000000-0000-0000-0000-000000000000";
        const char *max_s = "ffffffff-ffff-ffff-ffff-ffffffffffff";
        CHECK(rhn_uuid_parse_canonical((const uint8_t *)nil_s, 36, nil_u, 16) == ERR_OK, "parse nil");
        CHECK(rhn_uuid_parse_canonical((const uint8_t *)max_s, 36, max_u, 16) == ERR_OK, "parse max");
        CHECK(rhn_uuid_is_nil(nil_u, 16) == 1 && rhn_uuid_is_max(nil_u, 16) == 0, "nil checks");
        CHECK(rhn_uuid_is_max(max_u, 16) == 1 && rhn_uuid_is_nil(max_u, 16) == 0, "max checks");
        CHECK(rhn_uuid_version(nil_u, 16) == 0 && rhn_uuid_variant(nil_u, 16) == VARIANT_NCS, "nil v/v");
        CHECK(rhn_uuid_version(max_u, 16) == 15 && rhn_uuid_variant(max_u, 16) == VARIANT_FUTURE, "max v/v");
        int32_t c = 0;
        CHECK(rhn_uuid_cmp(nil_u, 16, max_u, 16, &c) == ERR_OK && c == -1, "nil < max");
        CHECK(rhn_uuid_cmp(max_u, 16, nil_u, 16, &c) == ERR_OK && c == 1, "max > nil");
        CHECK(rhn_uuid_cmp(max_u, 16, max_u, 16, &c) == ERR_OK && c == 0, "max == max");
    }

    if (g_failures == before) {
        printf("PASS: official RFC 9562 §6.6 & Appendix A/B vectors (v1/v3/v4/v5/v6/v7/v8/Nil/Max + SHA-1 up to 256MiB)\n");
    }
}

// ============================================================================
// 2. UUID Parsing Formats, Formatting Modes, Variant/Version Validation & Malformed Inputs
// ============================================================================

static void test_uuid_parse_format_and_adversarial(void) {
    int before = g_failures;

    const char *canon = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f";
    const char *upper = "017F22E2-79B0-7CC3-98C4-DC0C0C07398F";
    const char *mixed = "017f22E2-79b0-7Cc3-98c4-Dc0c0c07398F";
    const char *simple_l = "017f22e279b07cc398c4dc0c0c07398f";
    const char *simple_u = "017F22E279B07CC398C4DC0C0C07398F";
    const char *braced = "{017f22e2-79b0-7cc3-98c4-dc0c0c07398f}";
    const char *urn_l = "urn:uuid:017f22e2-79b0-7cc3-98c4-dc0c0c07398f";
    const char *urn_u = "URN:UUID:017F22E2-79B0-7CC3-98C4-DC0C0C07398F";
    const char *urn_m = "Urn:Uuid:017f22e2-79b0-7cc3-98c4-dc0c0c07398f";

    uint8_t ref[16];
    CHECK(rhn_uuid_parse_canonical((const uint8_t *)canon, strlen(canon), ref, 16) == ERR_OK, "canon");

    const char *all_forms[] = {canon, upper, mixed, simple_l, simple_u, braced, urn_l, urn_u, urn_m};
    for (size_t i = 0; i < sizeof(all_forms) / sizeof(all_forms[0]); i++) {
        uint8_t u[16];
        CHECK(rhn_uuid_parse((const uint8_t *)all_forms[i], strlen(all_forms[i]), u, 16) == ERR_OK &&
                  memcmp(u, ref, 16) == 0,
              "parse form %zu '%s'", i, all_forms[i]);
    }
    // Canonical mode accepts upper/mixed 36-char, rejects simple/braced/URN and zeroes out_uuid on error.
    uint8_t u[16], z16[16] = {0};
    CHECK(rhn_uuid_parse_canonical((const uint8_t *)upper, 36, u, 16) == ERR_OK && memcmp(u, ref, 16) == 0,
          "canon upper");
    memset(u, 0xCC, 16);
    CHECK(rhn_uuid_parse_canonical((const uint8_t *)simple_l, 32, u, 16) == ERR_INVALID_SYNTAX &&
              memcmp(u, z16, 16) == 0, "canon rej simple zeroed");
    memset(u, 0xCC, 16);
    CHECK(rhn_uuid_parse_canonical((const uint8_t *)braced, 38, u, 16) == ERR_INVALID_SYNTAX &&
              memcmp(u, z16, 16) == 0, "canon rej braced zeroed");
    memset(u, 0xCC, 16);
    CHECK(rhn_uuid_parse_canonical((const uint8_t *)urn_l, 45, u, 16) == ERR_INVALID_SYNTAX &&
              memcmp(u, z16, 16) == 0, "canon rej urn zeroed");

    // Exact-size buffer success checks with guard byte past out_len verified untouched.
    uint8_t buf[64];
    size_t len = 0;
    memset(buf, 0xAA, sizeof(buf));
    CHECK(rhn_uuid_format_lower(ref, 16, buf, 36, &len) == ERR_OK &&
              len == 36 && memcmp(buf, canon, 36) == 0 && buf[36] == 0xAA, "fmt lower exact");
    memset(buf, 0xAA, sizeof(buf));
    CHECK(rhn_uuid_format_upper(ref, 16, buf, 36, &len) == ERR_OK &&
              len == 36 && memcmp(buf, upper, 36) == 0 && buf[36] == 0xAA, "fmt upper exact");
    memset(buf, 0xAA, sizeof(buf));
    CHECK(rhn_uuid_format_simple(ref, 16, 0, buf, 32, &len) == ERR_OK &&
              len == 32 && memcmp(buf, simple_l, 32) == 0 && buf[32] == 0xAA, "fmt simple lower exact");
    memset(buf, 0xAA, sizeof(buf));
    CHECK(rhn_uuid_format_simple(ref, 16, 1, buf, 32, &len) == ERR_OK &&
              len == 32 && memcmp(buf, simple_u, 32) == 0 && buf[32] == 0xAA, "fmt simple upper exact");
    memset(buf, 0xAA, sizeof(buf));
    CHECK(rhn_uuid_format_urn(ref, 16, buf, 45, &len) == ERR_OK &&
              len == 45 && memcmp(buf, urn_l, 45) == 0 && buf[45] == 0xAA, "fmt urn exact");

    for (size_t cap = 0; cap < 45; cap++) {
        memset(buf, 0xA5, sizeof(buf));
        if (cap < 36) {
            CHECK(rhn_uuid_format_lower(ref, 16, buf, cap, &len) == ERR_BUFFER_TOO_SMALL && len == 0, "lower small");
            CHECK(rhn_uuid_format_upper(ref, 16, buf, cap, &len) == ERR_BUFFER_TOO_SMALL && len == 0, "upper small");
        }
        if (cap < 32) {
            CHECK(rhn_uuid_format_simple(ref, 16, 0, buf, cap, &len) == ERR_BUFFER_TOO_SMALL && len == 0, "simple small");
        }
        CHECK(rhn_uuid_format_urn(ref, 16, buf, cap, &len) == ERR_BUFFER_TOO_SMALL && len == 0, "urn small");
        for (size_t k = 0; k < sizeof(buf); k++) {
            CHECK(buf[k] == 0xA5, "formatter mutated dst on ERR_BUFFER_TOO_SMALL cap=%zu", cap);
        }
    }

    // All 256 byte-8 variant classifications & all 16 version nibbles.
    for (uint32_t b8 = 0; b8 < 256; b8++) {
        uint8_t tmp[16] = {0};
        tmp[8] = (uint8_t)b8;
        int32_t exp_var = (b8 < 0x80u) ? VARIANT_NCS
                        : (b8 < 0xc0u) ? VARIANT_RFC9562
                        : (b8 < 0xe0u) ? VARIANT_MICROSOFT
                                       : VARIANT_FUTURE;
        CHECK(rhn_uuid_variant(tmp, 16) == exp_var, "variant b8=0x%02x", b8);
    }
    for (uint8_t v = 0; v < 16; v++) {
        uint8_t tmp[16] = {0};
        tmp[6] = (uint8_t)(v << 4);
        tmp[8] = 0x80u;
        CHECK(rhn_uuid_version(tmp, 16) == (int32_t)v, "version nibble %u", v);
        uint64_t ts = 123;
        int32_t rc_v7 = rhn_uuid_v7_timestamp_ms(tmp, 16, &ts);
        if (v == 7) {
            CHECK(rc_v7 == ERR_OK && ts == 0, "v7 ok");
        } else {
            CHECK(rc_v7 == ERR_INVALID_VERSION && ts == 0, "v7 rej v=%u", v);
        }
        ts = 123;
        int32_t rc_v16 = rhn_uuid_v1_v6_timestamp_100ns(tmp, 16, &ts);
        if (v == 1 || v == 6) {
            CHECK(rc_v16 == ERR_OK && ts == 0, "v1/v6 ok v=%u", v);
        } else {
            CHECK(rc_v16 == ERR_INVALID_VERSION && ts == 0, "v1/v6 rej v=%u", v);
        }
    }
    // Wrong variant rejected before version in timestamp extractors.
    {
        uint8_t bad_var[16] = {0};
        bad_var[6] = 0x70u;
        bad_var[8] = 0xc0u; // Microsoft variant
        uint64_t ts = 99;
        CHECK(rhn_uuid_v7_timestamp_ms(bad_var, 16, &ts) == ERR_INVALID_VARIANT && ts == 0, "v7 bad var");
        bad_var[6] = 0x60u;
        ts = 99;
        CHECK(rhn_uuid_v1_v6_timestamp_100ns(bad_var, 16, &ts) == ERR_INVALID_VARIANT && ts == 0, "v6 bad var");
    }

    // Malformed UUID strings (must return ERR_INVALID_SYNTAX and zero out_uuid).
    static const char *bad_uuids[] = {
        "",
        "017f22e2-79b0-7cc3-98c4-dc0c0c07398",      // 35 chars
        "017f22e2-79b0-7cc3-98c4-dc0c0c07398f0",    // 37 chars
        "017f22e2-79b0-7cc3-98c4-dc0c0c07398f ",    // trailing space
        " 017f22e2-79b0-7cc3-98c4-dc0c0c07398f",    // leading space
        "017f22e2_79b0-7cc3-98c4-dc0c0c07398f",     // bad hyphen
        "017f22e2-79b0-7cc3-98c4-dc0c0c07398g",     // non-hex 'g'
        "017f22e2-79b0-7cc3-98c4-dc0c0c07398/",     // '/' (below '0')
        "017f22e2-79b0-7cc3-98c4-dc0c0c07398:",     // ':' (above '9')
        "017f22e279b07cc398c4dc0c0c07398g",         // simple non-hex
        "{017f22e2-79b0-7cc3-98c4-dc0c0c07398f]",   // mismatched brace
        "[017f22e2-79b0-7cc3-98c4-dc0c0c07398f}",   // mismatched brace
        "{017f22e279b07cc398c4dc0c0c07398f}",       // braced simple (34 chars)
        "urn:xxxx:017f22e2-79b0-7cc3-98c4-dc0c0c07398f", // wrong NID
        "xxx:uuid:017f22e2-79b0-7cc3-98c4-dc0c0c07398f", // wrong scheme
        "urn:uuid:017f22e279b07cc398c4dc0c0c07398f",     // URN with simple (41 chars)
        "urn:uuid;017f22e2-79b0-7cc3-98c4-dc0c0c07398f", // wrong colon
    };
    for (size_t i = 0; i < sizeof(bad_uuids) / sizeof(bad_uuids[0]); i++) {
        uint8_t out[16];
        uint8_t z[16] = {0};
        memset(out, 0xCC, 16);
        CHECK(rhn_uuid_parse((const uint8_t *)bad_uuids[i], strlen(bad_uuids[i]), out, 16) == ERR_INVALID_SYNTAX &&
                  memcmp(out, z, 16) == 0,
              "expected ERR_INVALID_SYNTAX for '%s'", bad_uuids[i]);
    }

    // Exhaustive per-position 256-byte mutation oracle over all 4 UUID string formats
    // (verifies every hyphen at 8/13/18/23, both braces, all 9 URN prefix bytes, and every hex nibble).
    {
        static const struct {
            const char *base;
            size_t len;
            int kind; /* 0=simple, 1=canon, 2=braced, 3=urn */
        } forms[4] = {
            { "017f22e279b07cc398c4dc0c0c07398f", 32, 0 },
            { "017f22e2-79b0-7cc3-98c4-dc0c0c07398f", 36, 1 },
            { "{017f22e2-79b0-7cc3-98c4-dc0c0c07398f}", 38, 2 },
            { "urn:uuid:017f22e2-79b0-7cc3-98c4-dc0c0c07398f", 45, 3 },
        };
        const char *urn_pfx = "urn:uuid:";
        for (size_t f = 0; f < 4; f++) {
            uint8_t mut[48];
            for (size_t pos = 0; pos < forms[f].len; pos++) {
                memcpy(mut, forms[f].base, forms[f].len);
                for (uint32_t ch = 0; ch < 256; ch++) {
                    mut[pos] = (uint8_t)ch;
                    int expect_ok = 0;
                    if (forms[f].kind == 2 && pos == 0) {
                        expect_ok = (ch == '{');
                    } else if (forms[f].kind == 2 && pos == 37) {
                        expect_ok = (ch == '}');
                    } else if (forms[f].kind == 3 && pos < 9) {
                        uint8_t p = (uint8_t)urn_pfx[pos];
                        if (p >= 'a' && p <= 'z') {
                            expect_ok = (ch == p || ch == (uint32_t)(p - 32));
                        } else {
                            expect_ok = (ch == p);
                        }
                    } else {
                        size_t inner = pos - (forms[f].kind == 2 ? 1u : (forms[f].kind == 3 ? 9u : 0u));
                        int is_hyphen = (forms[f].kind != 0) &&
                                        (inner == 8 || inner == 13 || inner == 18 || inner == 23);
                        if (is_hyphen) {
                            expect_ok = (ch == '-');
                        } else {
                            expect_ok = ((ch >= '0' && ch <= '9') ||
                                         (ch >= 'a' && ch <= 'f') ||
                                         (ch >= 'A' && ch <= 'F'));
                        }
                    }
                    uint8_t out[16];
                    memset(out, 0xCC, 16);
                    int32_t rc = rhn_uuid_parse(mut, forms[f].len, out, 16);
                    if (expect_ok) {
                        CHECK(rc == ERR_OK, "mut form=%zu pos=%zu ch=0x%02x want OK got %d", f, pos, ch, rc);
                    } else {
                        CHECK(rc == ERR_INVALID_SYNTAX && memcmp(out, z16, 16) == 0,
                              "mut form=%zu pos=%zu ch=0x%02x want SYNTAX+zero got %d", f, pos, ch, rc);
                    }
                    if (forms[f].kind == 1) {
                        memset(out, 0xCC, 16);
                        int32_t rc_c = rhn_uuid_parse_canonical(mut, 36, out, 16);
                        if (expect_ok) {
                            CHECK(rc_c == ERR_OK, "canon mut pos=%zu ch=0x%02x", pos, ch);
                        } else {
                            CHECK(rc_c == ERR_INVALID_SYNTAX && memcmp(out, z16, 16) == 0,
                                  "canon mut pos=%zu ch=0x%02x zero", pos, ch);
                        }
                    }
                }
            }
        }
    }

    // Wrong slice lengths return ERR_INVALID_ARG (never pass len > actual buffer; verify zeroing on 16-byte outputs).
    {
        uint8_t buf17[17];
        memset(buf17, 0x42, sizeof(buf17));
        CHECK(rhn_uuid_parse((const uint8_t *)canon, 36, u, 15) == ERR_INVALID_ARG, "short out_uuid");
        CHECK(rhn_uuid_format_lower(ref, 15, buf, sizeof(buf), &len) == ERR_INVALID_ARG && len == 0, "short uuid");
        CHECK(rhn_uuid_version(ref, 15) == ERR_INVALID_ARG, "ver short");
        CHECK(rhn_uuid_variant(buf17, 17) == ERR_INVALID_ARG, "var long");
        CHECK(rhn_uuid_is_nil(ref, 0) == ERR_INVALID_ARG, "nil empty");
        CHECK(rhn_uuid_is_max(ref, 0) == ERR_INVALID_ARG, "max empty");
        int32_t cmp_res = 99;
        CHECK(rhn_uuid_cmp(ref, 15, ref, 16, &cmp_res) == ERR_INVALID_ARG && cmp_res == 0, "cmp short a");
        CHECK(rhn_uuid_cmp(ref, 16, ref, 15, &cmp_res) == ERR_INVALID_ARG && cmp_res == 0, "cmp short b");

        // Builders with wrong input slice lengths must return ERR_INVALID_ARG and zero out_uuid / out16.
        uint8_t out[16];
        memset(out, 0xCC, 16);
        CHECK(rhn_uuid_build_v1(0, 0, buf17, 5, out, 16) == ERR_INVALID_ARG && memcmp(out, z16, 16) == 0, "v1 bad node5");
        memset(out, 0xCC, 16);
        CHECK(rhn_uuid_build_v1(0, 0, buf17, 7, out, 16) == ERR_INVALID_ARG && memcmp(out, z16, 16) == 0, "v1 bad node7");
        memset(out, 0xCC, 16);
        CHECK(rhn_uuid_build_v4(buf17, 15, out, 16) == ERR_INVALID_ARG && memcmp(out, z16, 16) == 0, "v4 bad rand15");
        memset(out, 0xCC, 16);
        CHECK(rhn_uuid_build_v4(buf17, 17, out, 16) == ERR_INVALID_ARG && memcmp(out, z16, 16) == 0, "v4 bad rand17");
        memset(out, 0xCC, 16);
        CHECK(rhn_uuid_build_v5(buf17, 15, buf17, 3, out, 16) == ERR_INVALID_ARG && memcmp(out, z16, 16) == 0, "v5 bad ns15");
        memset(out, 0xCC, 16);
        CHECK(rhn_uuid_build_v6(0, 0, buf17, 5, out, 16) == ERR_INVALID_ARG && memcmp(out, z16, 16) == 0, "v6 bad node5");
        memset(out, 0xCC, 16);
        CHECK(rhn_uuid_build_v7(0, buf17, 9, out, 16) == ERR_INVALID_ARG && memcmp(out, z16, 16) == 0, "v7 bad rand9");
        memset(out, 0xCC, 16);
        CHECK(rhn_uuid_build_v8(buf17, 15, out, 16) == ERR_INVALID_ARG && memcmp(out, z16, 16) == 0, "v8 bad custom15");
        memset(out, 0xCC, 16);
        CHECK(rhn_ulid_build(0, buf17, 9, out, 16) == ERR_INVALID_ARG && memcmp(out, z16, 16) == 0, "ulid bad rand9");
        memset(out, 0xCC, 16);
        CHECK(rhn_ulid_build(0, buf17, 11, out, 16) == ERR_INVALID_ARG && memcmp(out, z16, 16) == 0, "ulid bad rand11");
    }

    if (g_failures == before) {
        printf("PASS: UUID parse formats, formatters, variant/version exhaustion, and malformed corpus\n");
    }
}

// ============================================================================
// 3. ULID Spec Vectors, Strict vs Forgiving Crockford Base32, Overflow & Lossless UUID <-> ULID
// ============================================================================

static void test_ulid_and_uuid_interop(void) {
    int before = g_failures;

    // Nil and Max ULID <-> UUID exact bijection.
    {
        uint8_t raw[16], dst[64];
        size_t len = 0;
        uint64_t ms = 999;

        const char *ulid_min = "00000000000000000000000000";
        const char *ulid_max = "7ZZZZZZZZZZZZZZZZZZZZZZZZZ";
        CHECK(rhn_ulid_parse((const uint8_t *)ulid_min, 26, raw, 16) == ERR_OK &&
                  rhn_uuid_is_nil(raw, 16) == 1, "min ULID == Nil UUID");
        CHECK(rhn_ulid_timestamp_ms(raw, 16, &ms) == ERR_OK && ms == 0, "min ULID ts == 0");
        CHECK(rhn_ulid_format(raw, 16, dst, sizeof(dst), &len) == ERR_OK &&
                  len == 26 && memcmp(dst, ulid_min, 26) == 0, "min ULID format");

        CHECK(rhn_ulid_parse((const uint8_t *)ulid_max, 26, raw, 16) == ERR_OK &&
                  rhn_uuid_is_max(raw, 16) == 1, "max ULID == Max UUID");
        CHECK(rhn_ulid_timestamp_ms(raw, 16, &ms) == ERR_OK && ms == MAX_TIMESTAMP_MS, "max ULID ts == 2^48-1");
        CHECK(rhn_ulid_format(raw, 16, dst, sizeof(dst), &len) == ERR_OK &&
                  len == 26 && memcmp(dst, ulid_max, 26) == 0, "max ULID format");
    }

    // Known ULID specification vectors (cross-checked against exact 128-bit UUID representation).
    {
        static const struct {
            const char *ulid;
            uint64_t ts_ms;
            const char *uuid_lower;
        } ulid_vecs[] = {
            {"01AN4Z07BY79KA1307SR9X4MV3", UINT64_C(1465824320894), "015549f0-1d7e-3a66-a08c-07ce13d25363"},
            {"01ARYZ6S41TSV4RRFFQ69G5FAV", UINT64_C(1469918176385), "01563df3-6481-d676-4c61-efb99302bd5b"},
            {"01ARZ3NDEKTSV4RRFFQ69G5FAV", UINT64_C(1469922850259), "01563e3a-b5d3-d676-4c61-efb99302bd5b"},
            {"01BX5ZZKBKACTAV9WEVGEMMVRZ", UINT64_C(1508808576371), "015f4bff-cd73-5334-ada7-8edc1d4a6f1f"},
            {"01C2QG94000000000000000000", UINT64_C(1514764800000), "0160af04-9000-0000-0000-000000000000"},
        };
        for (size_t i = 0; i < sizeof(ulid_vecs) / sizeof(ulid_vecs[0]); i++) {
            uint8_t raw[16], fmt[32], uuid_str[64], ulid_back[32];
            size_t len = 0;
            uint64_t ms = 0;
            CHECK(rhn_ulid_parse((const uint8_t *)ulid_vecs[i].ulid, 26, raw, 16) == ERR_OK, "ulid vec %zu", i);
            CHECK(rhn_ulid_timestamp_ms(raw, 16, &ms) == ERR_OK && ms == ulid_vecs[i].ts_ms,
                  "ulid vec %zu ts got %llu want %llu", i,
                  (unsigned long long)ms, (unsigned long long)ulid_vecs[i].ts_ms);
            CHECK(rhn_ulid_format(raw, 16, fmt, sizeof(fmt), &len) == ERR_OK &&
                      len == 26 && memcmp(fmt, ulid_vecs[i].ulid, 26) == 0,
                  "ulid vec %zu roundtrip", i);
            // Lossless string conversion ULID -> UUID -> ULID (verifying exact 128-bit UUID hex & exact capacities).
            size_t ulen = 0, blen = 0;
            memset(uuid_str, 0xAA, sizeof(uuid_str));
            CHECK(rhn_ulid_str_to_uuid_str((const uint8_t *)ulid_vecs[i].ulid, 26, 0, uuid_str, 36, &ulen) == ERR_OK &&
                      ulen == 36 && memcmp(uuid_str, ulid_vecs[i].uuid_lower, 36) == 0 && uuid_str[36] == 0xAA,
                  "ulid->uuid str exact vec %zu", i);
            memset(ulid_back, 0xAA, sizeof(ulid_back));
            CHECK(rhn_uuid_str_to_ulid_str(uuid_str, ulen, ulid_back, 26, &blen) == ERR_OK &&
                      blen == 26 && memcmp(ulid_back, ulid_vecs[i].ulid, 26) == 0 && ulid_back[26] == 0xAA,
                  "uuid->ulid str exact roundtrip");
        }
        // String conversion forgiving=1 & error paths (syntax, overflow, small buffer with untouched dst).
        uint8_t dst[64];
        size_t dlen = 77;
        CHECK(rhn_ulid_str_to_uuid_str((const uint8_t *)"OIAN4Z07BY79KA1307SR9X4MV3", 26, 1, dst, 36, &dlen) == ERR_OK &&
                  dlen == 36 && memcmp(dst, "015549f0-1d7e-3a66-a08c-07ce13d25363", 36) == 0,
              "ulid->uuid forgiving=1");
        memset(dst, 0xCC, sizeof(dst));
        dlen = 77;
        CHECK(rhn_ulid_str_to_uuid_str((const uint8_t *)"OIAN4Z07BY79KA1307SR9X4MV3", 26, 0, dst, 36, &dlen) == ERR_INVALID_SYNTAX &&
                  dlen == 0 && dst[0] == 0xCC, "ulid->uuid strict rejects O/I");
        CHECK(rhn_ulid_str_to_uuid_str((const uint8_t *)"80000000000000000000000000", 26, 0, dst, 36, &dlen) == ERR_OVERFLOW &&
                  dlen == 0 && dst[0] == 0xCC, "ulid->uuid overflow");
        CHECK(rhn_ulid_str_to_uuid_str((const uint8_t *)"01AN4Z07BY79KA1307SR9X4MV3", 26, 0, dst, 35, &dlen) == ERR_BUFFER_TOO_SMALL &&
                  dlen == 0 && dst[0] == 0xCC && dst[34] == 0xCC, "ulid->uuid small buf untouched");
        CHECK(rhn_uuid_str_to_ulid_str((const uint8_t *)"not-a-uuid", 10, dst, 26, &dlen) == ERR_INVALID_SYNTAX &&
                  dlen == 0 && dst[0] == 0xCC, "uuid->ulid syntax err");
        CHECK(rhn_uuid_str_to_ulid_str((const uint8_t *)"015549f0-1d7e-3a66-a08c-07ce13d25363", 36, dst, 25, &dlen) == ERR_BUFFER_TOO_SMALL &&
                  dlen == 0 && dst[0] == 0xCC && dst[24] == 0xCC, "uuid->ulid small buf untouched");
    }

    // Strict vs forgiving Crockford Base32 across all 256 byte values (checking exact 5-bit decoded values!).
    {
        const char *alph = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        uint8_t s[26];
        memset(s, '0', 26);
        for (uint32_t ch = 0; ch < 256; ch++) {
            s[25] = (uint8_t)ch;
            uint8_t out_s[16], out_f[16];
            int32_t rc_s = rhn_ulid_parse(s, 26, out_s, 16);
            int32_t rc_f = rhn_ulid_parse_forgiving(s, 26, out_f, 16);

            int is_ambig_0 = (ch == 'O' || ch == 'o');
            int is_ambig_1 = (ch == 'I' || ch == 'i' || ch == 'L' || ch == 'l');
            int is_u = (ch == 'U' || ch == 'u');
            int is_strict_ok = ((ch >= '0' && ch <= '9') ||
                                (ch >= 'A' && ch <= 'Z' && !is_ambig_0 && !is_ambig_1 && !is_u) ||
                                (ch >= 'a' && ch <= 'z' && !is_ambig_0 && !is_ambig_1 && !is_u));

            if (is_strict_ok) {
                uint8_t up = (ch >= 'a' && ch <= 'z') ? (uint8_t)(ch - 32u) : (uint8_t)ch;
                const char *p = strchr(alph, (int)up);
                CHECK(p != NULL, "alph lookup 0x%02x", ch);
                uint8_t exp_val = (uint8_t)(p - alph);
                CHECK(rc_s == ERR_OK && rc_f == ERR_OK &&
                          out_s[15] == exp_val && out_f[15] == exp_val &&
                          memcmp(out_s, out_f, 16) == 0,
                      "strict/forgiving valid char 0x%02x got=%u want=%u", ch, out_s[15], exp_val);
            } else if (is_ambig_0) {
                CHECK(rc_s == ERR_INVALID_SYNTAX && rc_f == ERR_OK && out_f[15] == 0u,
                      "ambig O/o char 0x%02x", ch);
            } else if (is_ambig_1) {
                CHECK(rc_s == ERR_INVALID_SYNTAX && rc_f == ERR_OK && out_f[15] == 1u,
                      "ambig I/i/L/l char 0x%02x", ch);
            } else {
                CHECK(rc_s == ERR_INVALID_SYNTAX && rc_f == ERR_INVALID_SYNTAX,
                      "rejected char 0x%02x (strict=%d forgiving=%d)", ch, rc_s, rc_f);
            }
        }
    }

    // Overflow rejection on c[0] > '7' (all 24 overflowing symbols + syntax-before-overflow priority).
    {
        const char *ovf_chars = "89ABCDEFGHJKMNPQRSTVWXYZabcdefghjkmnpqrstvwxyz";
        uint8_t s[26];
        memset(s, '0', 26);
        uint8_t z[16] = {0};
        for (size_t i = 0; ovf_chars[i] != '\0'; i++) {
            s[0] = (uint8_t)ovf_chars[i];
            uint8_t out[16];
            memset(out, 0xEE, 16);
            CHECK(rhn_ulid_parse(s, 26, out, 16) == ERR_OVERFLOW && memcmp(out, z, 16) == 0,
                  "strict overflow for c[0]='%c'", ovf_chars[i]);
            memset(out, 0xEE, 16);
            CHECK(rhn_ulid_parse_forgiving(s, 26, out, 16) == ERR_OVERFLOW && memcmp(out, z, 16) == 0,
                  "forgiving overflow for c[0]='%c'", ovf_chars[i]);
        }
        // Forgiving 'O'/'I'/'L' at c[0] decode to 0/1 <= 7 (NO overflow!).
        const char *ok_forgiving_c0 = "OoIiLl";
        for (size_t i = 0; ok_forgiving_c0[i] != '\0'; i++) {
            s[0] = (uint8_t)ok_forgiving_c0[i];
            uint8_t out[16];
            CHECK(rhn_ulid_parse(s, 26, out, 16) == ERR_INVALID_SYNTAX, "strict rej c[0]='%c'", ok_forgiving_c0[i]);
            CHECK(rhn_ulid_parse_forgiving(s, 26, out, 16) == ERR_OK, "forgiving ok c[0]='%c'", ok_forgiving_c0[i]);
        }
        // Syntax error later in string wins over c[0] overflow!
        memcpy(s, "8000000000000000000000000U", 26);
        uint8_t out[16];
        CHECK(rhn_ulid_parse(s, 26, out, 16) == ERR_INVALID_SYNTAX, "syntax before overflow");
        CHECK(rhn_ulid_parse_forgiving(s, 26, out, 16) == ERR_INVALID_SYNTAX, "forgiving syntax before overflow");

        // Wrong lengths rejected (using a valid 27-byte buffer of all '0' characters).
        uint8_t s27[27];
        memset(s27, '0', sizeof(s27));
        CHECK(rhn_ulid_parse(s27, 25, out, 16) == ERR_INVALID_SYNTAX, "ulid len 25");
        CHECK(rhn_ulid_parse(s27, 27, out, 16) == ERR_INVALID_SYNTAX, "ulid len 27");
        CHECK(rhn_ulid_parse(s27, 0, out, 16) == ERR_INVALID_SYNTAX, "ulid len 0");
    }

    // ULID builder + overflow check + atomic format_ulid buffer check + exact capacity 26 check.
    {
        uint8_t rand10[10] = {0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22};
        uint8_t raw[16], z[16] = {0};
        CHECK(rhn_ulid_build(MAX_TIMESTAMP_MS + 1, rand10, 10, raw, 16) == ERR_OVERFLOW &&
                  memcmp(raw, z, 16) == 0, "ulid_build overflow");
        CHECK(rhn_ulid_build(UINT64_C(1700000000123), rand10, 10, raw, 16) == ERR_OK, "ulid_build ok");
        uint64_t ms = 0;
        CHECK(rhn_ulid_timestamp_ms(raw, 16, &ms) == ERR_OK && ms == UINT64_C(1700000000123), "ulid ts");
        CHECK(memcmp(raw + 6, rand10, 10) == 0, "ulid_build preserves all 80 random bits");

        uint8_t buf[32];
        size_t len = 99;
        for (size_t cap = 0; cap < 26; cap++) {
            memset(buf, 0x5A, sizeof(buf));
            CHECK(rhn_ulid_format(raw, 16, buf, cap, &len) == ERR_BUFFER_TOO_SMALL && len == 0, "ulid fmt small");
            for (size_t k = 0; k < sizeof(buf); k++) {
                CHECK(buf[k] == 0x5A, "ulid_format mutated dst on ERR_BUFFER_TOO_SMALL");
            }
        }
        memset(buf, 0xAA, sizeof(buf));
        CHECK(rhn_ulid_format(raw, 16, buf, 26, &len) == ERR_OK && len == 26 && buf[26] == 0xAA,
              "ulid_format exact cap 26 preserves guard byte");
    }

    // 5,000 lossless UUID <-> ULID round-trips + sort-order equivalence across ALL 4,999 pairs (v7 & random)!
    {
        uint64_t rng = 0x243f6a8885a308d3ULL;
        uint8_t prev_raw[16] = {0};
        uint8_t prev_ulid[26];
        uint8_t prev_uuid[36];
        uint8_t prev_uuid_u[36];
        memset(prev_ulid, '0', 26);
        memcpy(prev_uuid, "00000000-0000-0000-0000-000000000000", 36);
        memcpy(prev_uuid_u, "00000000-0000-0000-0000-000000000000", 36);

        for (size_t i = 0; i < 5000; i++) {
            uint8_t raw[16], raw2[16], raw3[16];
            if (i < 2000) {
                // Monotonically increasing UUIDv7 timestamps to verify chronological sort-order equivalence.
                uint64_t ts = UINT64_C(1700000000000) + (uint64_t)i * 7u;
                uint8_t r10[10];
                for (size_t k = 0; k < 10; k++) {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    r10[k] = (uint8_t)(rng & 0xffu);
                }
                CHECK(rhn_uuid_build_v7(ts, r10, 10, raw, 16) == ERR_OK, "v7 gen");
                uint64_t got_v7_ms = 0, got_ulid_ms = 0;
                CHECK(rhn_uuid_v7_timestamp_ms(raw, 16, &got_v7_ms) == ERR_OK && got_v7_ms == ts, "v7 ts");
                CHECK(rhn_ulid_timestamp_ms(raw, 16, &got_ulid_ms) == ERR_OK && got_ulid_ms == ts, "ulid ts == v7 ts");
            } else {
                for (size_t k = 0; k < 16; k++) {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    raw[k] = (uint8_t)(rng & 0xffu);
                }
            }

            uint8_t ustr[40], ustr_u[40], lstr[32];
            size_t ulen = 0, uulen = 0, llen = 0;
            CHECK(rhn_uuid_format_lower(raw, 16, ustr, sizeof(ustr), &ulen) == ERR_OK && ulen == 36, "fmt u");
            CHECK(rhn_uuid_format_upper(raw, 16, ustr_u, sizeof(ustr_u), &uulen) == ERR_OK && uulen == 36, "fmt U");
            CHECK(rhn_ulid_format(raw, 16, lstr, sizeof(lstr), &llen) == ERR_OK && llen == 26, "fmt l");
            CHECK(rhn_uuid_parse_canonical(ustr, 36, raw2, 16) == ERR_OK && memcmp(raw, raw2, 16) == 0, "rt u");
            CHECK(rhn_ulid_parse(lstr, 26, raw3, 16) == ERR_OK && memcmp(raw, raw3, 16) == 0, "rt l");

            if (i > 0) {
                int32_t c_raw = 0;
                CHECK(rhn_uuid_cmp(prev_raw, 16, raw, 16, &c_raw) == ERR_OK, "raw cmp");
                int m_raw = memcmp(prev_raw, raw, 16);
                int m_ulid = memcmp(prev_ulid, lstr, 26);
                int m_uuid = memcmp(prev_uuid, ustr, 36);
                int m_uuid_u = memcmp(prev_uuid_u, ustr_u, 36);
                int s_raw = (m_raw > 0) - (m_raw < 0);
                int s_ulid = (m_ulid > 0) - (m_ulid < 0);
                int s_uuid = (m_uuid > 0) - (m_uuid < 0);
                int s_uuid_u = (m_uuid_u > 0) - (m_uuid_u < 0);
                CHECK(c_raw == s_raw && s_raw == s_ulid && s_raw == s_uuid && s_raw == s_uuid_u,
                      "sort-order sign invariant pair %zu: rhn=%d raw=%d ulid=%d uuid=%d UUID=%d",
                      i, c_raw, s_raw, s_ulid, s_uuid, s_uuid_u);
                if (i < 2000) {
                    CHECK(c_raw == -1, "monotonic v7 sort pair %zu", i);
                }
            }
            memcpy(prev_raw, raw, 16);
            memcpy(prev_ulid, lstr, 26);
            memcpy(prev_uuid, ustr, 36);
            memcpy(prev_uuid_u, ustr_u, 36);
        }
    }

    if (g_failures == before) {
        printf("PASS: ULID spec vectors, strict/forgiving Crockford Base32, overflow, and 5,000 lossless UUID<->ULID roundtrips\n");
    }
}

// ============================================================================
// 4. Defensive `--checked-exports` C Boundary Wrapper Tests (ALL 27 wrappers!)
// ============================================================================

static void test_checked_exports_wrappers(void) {
    int before = g_failures;
    int32_t rc = -999;
    rhenium_checked_status_t st;

    const char *canon = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f";
    const char *ulid_s = "01AN4Z07BY79KA1307SR9X4MV3";
    const uint8_t node6[6] = {1, 2, 3, 4, 5, 6};
    const uint8_t rand10[10] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
    const uint8_t rand16[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    uint8_t u[16], u2[16], ns[16], dst[64];
    size_t len = 0;
    uint64_t ts = 0;
    int32_t cmp = 0;

    // Exercise all 27 `_checked` wrappers on valid calls.
    CHECK(rhn_uuid_parse_canonical_checked((const uint8_t *)canon, 36, u, 16, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK, "w1");
    CHECK(rhn_uuid_parse_checked((const uint8_t *)canon, 36, u2, 16, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK, "w2");
    CHECK(rhn_uuid_format_lower_checked(u, 16, dst, sizeof(dst), &len, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && len == 36, "w3");
    CHECK(rhn_uuid_format_upper_checked(u, 16, dst, sizeof(dst), &len, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && len == 36, "w4");
    CHECK(rhn_uuid_format_simple_checked(u, 16, 1, dst, sizeof(dst), &len, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && len == 32, "w5");
    CHECK(rhn_uuid_format_urn_checked(u, 16, dst, sizeof(dst), &len, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && len == 45, "w6");
    CHECK(rhn_uuid_version_checked(u, 16, &rc) == RHENIUM_CHECKED_OK && rc == 7, "w7");
    CHECK(rhn_uuid_variant_checked(u, 16, &rc) == RHENIUM_CHECKED_OK && rc == VARIANT_RFC9562, "w8");
    CHECK(rhn_uuid_is_nil_checked(u, 16, &rc) == RHENIUM_CHECKED_OK && rc == 0, "w9");
    CHECK(rhn_uuid_is_max_checked(u, 16, &rc) == RHENIUM_CHECKED_OK && rc == 0, "w10");
    CHECK(rhn_uuid_cmp_checked(u, 16, u2, 16, &cmp, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && cmp == 0, "w11");
    CHECK(rhn_uuid_namespace_checked(NS_DNS, ns, 16, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK, "w12");
    CHECK(rhn_uuid_build_v1_checked(12345u, 7u, node6, 6, u2, 16, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK, "w13");
    CHECK(rhn_uuid_v1_v6_timestamp_100ns_checked(u2, 16, &ts, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && ts == 12345u, "w14");
    CHECK(rhn_uuid_build_v4_checked(rand16, 16, u2, 16, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK, "w15");
    CHECK(rhn_uuid_build_v5_checked(ns, 16, (const uint8_t *)"www.example.com", 15, u2, 16, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK, "w16");
    CHECK(rhn_uuid_build_v6_checked(54321u, 9u, node6, 6, u2, 16, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK, "w17");
    CHECK(rhn_uuid_build_v7_checked(999999u, rand10, 10, u2, 16, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK, "w18");
    CHECK(rhn_uuid_v7_timestamp_ms_checked(u2, 16, &ts, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && ts == 999999u, "w19");
    CHECK(rhn_uuid_build_v8_checked(rand16, 16, u2, 16, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK, "w20");
    CHECK(rhn_ulid_parse_checked((const uint8_t *)ulid_s, 26, u2, 16, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK, "w21");
    CHECK(rhn_ulid_parse_forgiving_checked((const uint8_t *)"OIAN4Z07BY79KA1307SR9X4MV3", 26, u2, 16, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK, "w22");
    CHECK(rhn_ulid_format_checked(u2, 16, dst, sizeof(dst), &len, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && len == 26, "w23");
    CHECK(rhn_ulid_build_checked(888888u, rand10, 10, u2, 16, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK, "w24");
    CHECK(rhn_ulid_timestamp_ms_checked(u2, 16, &ts, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && ts == 888888u, "w25");
    CHECK(rhn_uuid_str_to_ulid_str_checked((const uint8_t *)canon, 36, dst, sizeof(dst), &len, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && len == 26, "w26");
    CHECK(rhn_ulid_str_to_uuid_str_checked((const uint8_t *)ulid_s, 26, 0, dst, sizeof(dst), &len, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && len == 36, "w27");

    // NULL pointer rejections (verifying kernel is not called and outputs/sentinels remain untouched!).
    {
        uint8_t sent[16];
        memset(sent, 0xCC, 16);
        rc = 12345;
        CHECK(rhn_uuid_version_checked(u, 16, NULL) == RHENIUM_CHECKED_ERR_NULL_POINTER, "null out_result");
        CHECK(rhn_uuid_parse_checked(NULL, 36, sent, 16, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER &&
                  rc == 12345 && sent[0] == 0xCC && sent[15] == 0xCC, "null src leaves outputs untouched");
        CHECK(rhn_uuid_parse_checked((const uint8_t *)canon, 36, NULL, 16, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER &&
                  rc == 12345, "null out leaves rc untouched");
        memset(dst, 0xCC, sizeof(dst));
        CHECK(rhn_ulid_format_checked(u, 16, dst, sizeof(dst), NULL, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER &&
                  rc == 12345 && dst[0] == 0xCC, "null out_len leaves dst untouched");
    }

    // Empty (NULL, 0) slice accepted gracefully by checked wrappers.
    CHECK(rhn_uuid_build_v5_checked(ns, 16, NULL, 0, u2, 16, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK,
          "v5 empty NULL name");
    expect_uuid_str(u2, "4ebd0208-8328-5d69-8c44-ec50939c0967", "v5 empty NULL name digest");
    // Regression: read-only ns16 == name aliasing allowed under --checked-exports
    CHECK(rhn_uuid_build_v5_checked(ns, 16, ns, 16, u2, 16, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK,
          "v5 read-only ns16==name alias");
    CHECK(rhn_uuid_parse_checked(NULL, 0, u2, 16, &rc) == RHENIUM_CHECKED_OK && rc == ERR_INVALID_SYNTAX,
          "parse empty NULL");
    CHECK(rhn_ulid_format_checked(u, 16, NULL, 0, &len, &rc) == RHENIUM_CHECKED_OK &&
              rc == ERR_BUFFER_TOO_SMALL && len == 0, "ulid format empty NULL");

    // Overlap rejection (slice-slice AND scalar-slice overlap) verifying outputs remain untouched!
    _Alignas(8) uint8_t ov[64];
    memcpy(ov, rand16, 16);
    rc = 777;
    st = rhn_uuid_build_v4_checked(ov, 16, ov, 16, &rc);
    CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP && rc == 777 && memcmp(ov, rand16, 16) == 0,
          "v4 in-place overlap must be rejected untouched, got %d", (int)st);
    len = 888;
    st = rhn_uuid_format_lower_checked(ov, 16, ov, 36, &len, &rc);
    CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP && rc == 777 && len == 888,
          "format_lower overlap must be rejected untouched, got %d", (int)st);
    // Partial overlap (e.g. rand10 at out+6 inside out[0..16]).
    st = rhn_ulid_build_checked(12345u, ov + 6, 10, ov, 16, &rc);
    CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP && rc == 777 && memcmp(ov, rand16, 16) == 0,
          "ulid_build partial overlap rejected untouched, got %d", (int)st);
    // Scalar out-pointer overlapping input slice (`out_ms`, `out_len`, `out_cmp`).
    st = rhn_uuid_v7_timestamp_ms_checked(ov, 16, (uint64_t *)(void *)ov, &rc);
    CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP && rc == 777, "scalar out_ms overlap, got %d", (int)st);
    st = rhn_uuid_format_lower_checked(ov, 16, dst, sizeof(dst), (size_t *)(void *)ov, &rc);
    CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP && rc == 777, "scalar out_len overlap, got %d", (int)st);
    st = rhn_uuid_cmp_checked(ov, 16, u, 16, (int32_t *)(void *)ov, &rc);
    CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP && rc == 777, "scalar out_cmp overlap, got %d", (int)st);

    // Misaligned pointer rejection: intentionally construct a 1-byte-offset address via uintptr_t
    // (never dereferenced by the test) to verify the wrapper's alignment guard rejects it cleanly.
    _Alignas(8) uint8_t raw_align[32];
    memset(raw_align, 0xCC, sizeof(raw_align));
    uintptr_t mis_addr = (uintptr_t)(raw_align + 1);
    rc = 777;
    st = rhn_uuid_v7_timestamp_ms_checked(u, 16, (uint64_t *)mis_addr, &rc);
    CHECK(st == RHENIUM_CHECKED_ERR_MISALIGNED && rc == 777 && raw_align[1] == 0xCC,
          "misaligned uint64_t* must be rejected untouched, got %d", (int)st);

    if (g_failures == before) {
        printf("PASS: all 27 --checked-exports boundary wrappers (OK, NULL, empty-NULL, OVERLAP, MISALIGNED)\n");
    }
}

int main(void) {
    test_rfc9562_vectors();
    test_uuid_parse_format_and_adversarial();
    test_ulid_and_uuid_interop();
    test_checked_exports_wrappers();

    if (g_failures != 0) {
        fprintf(stderr, "FAILED: %d check(s) failed\n", g_failures);
        return 1;
    }
    printf("ALL uuid.rfc9562 TESTS PASSED!\n");
    return 0;
}
