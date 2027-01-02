// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "uri_rfc3986.h"

#define ERR_OK                0
#define ERR_EMPTY            -1
#define ERR_INVALID_SCHEME   -2
#define ERR_INVALID_USERINFO -3
#define ERR_INVALID_HOST     -4
#define ERR_INVALID_PORT     -5
#define ERR_INVALID_PATH     -6
#define ERR_INVALID_QUERY    -7
#define ERR_INVALID_FRAGMENT -8
#define ERR_INVALID_PERCENT  -9
#define ERR_INVALID_IPV4     -10
#define ERR_INVALID_IPV6     -11
#define ERR_BUFFER_TOO_SMALL -12
#define ERR_INVALID_ARG      -13

#define HOST_NONE      0u
#define HOST_REG_NAME  1u
#define HOST_IPV4      2u
#define HOST_IPV6      3u
#define HOST_IPVFUTURE 4u

static size_t g_checks = 0;

#define CHECK(cond, msg) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

static bool span_eq(const char *src, UriSpan sp, const char *exp) {
    size_t elen = strlen(exp);
    if (sp.len != elen) return false;
    return elen == 0 || memcmp(src + sp.start, exp, elen) == 0;
}

static int test_ipv4(void) {
    typedef struct { const char *s; uint8_t b[4]; } V4Ok;
    static const V4Ok oks[] = {
        { "0.0.0.0",         { 0, 0, 0, 0 } },
        { "127.0.0.1",       { 127, 0, 0, 1 } },
        { "192.0.2.1",       { 192, 0, 2, 1 } },
        { "10.20.30.40",     { 10, 20, 30, 40 } },
        { "255.255.255.255", { 255, 255, 255, 255 } },
        { "1.2.3.4",         { 1, 2, 3, 4 } },
        { "249.250.254.255", { 249, 250, 254, 255 } },
    };
    for (size_t i = 0; i < sizeof(oks) / sizeof(oks[0]); i++) {
        uint8_t out[4] = { 9, 9, 9, 9 };
        int32_t rc = rhn_uri_parse_ipv4((const uint8_t *)oks[i].s, strlen(oks[i].s), out, 4);
        CHECK(rc == ERR_OK && memcmp(out, oks[i].b, 4) == 0, oks[i].s);
    }

    static const char *bads[] = {
        "",
        "0",
        "1.2.3",
        "1.2.3.4.5",
        "01.2.3.4",
        "1.02.3.4",
        "1.2.03.4",
        "1.2.3.04",
        "00.0.0.0",
        "0.0.0.00",
        "256.0.0.1",
        "1.256.0.1",
        "1.2.256.1",
        "1.2.3.256",
        "999.999.999.999",
        "1000.0.0.1",
        "1.2.3.4.",
        ".1.2.3.4",
        "1..2.3",
        "1.2.3.",
        "0x7f.0.0.1",
        "-1.0.0.1",
        "+1.0.0.1",
        " 1.2.3.4",
        "1.2.3.4 ",
        "1.2.3.4a",
        "a.b.c.d",
    };
    for (size_t i = 0; i < sizeof(bads) / sizeof(bads[0]); i++) {
        uint8_t out[4] = { 0xde, 0xad, 0xbe, 0xef };
        int32_t rc = rhn_uri_parse_ipv4((const uint8_t *)bads[i], strlen(bads[i]), out, 4);
        CHECK(rc == ERR_INVALID_IPV4, bads[i]);
        // Atomic output contract: invalid IPv4 must leave `out` untouched!
        CHECK(out[0] == 0xde && out[1] == 0xad && out[2] == 0xbe && out[3] == 0xef, "ipv4 atomic fail");
    }
    return 0;
}

static int test_ipv6(void) {
    typedef struct { const char *s; uint8_t b[16]; } V6Ok;
    static const V6Ok oks[] = {
        { "::",
          { 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0 } },
        { "::1",
          { 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1 } },
        { "fe80::",
          { 0xfe,0x80,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0 } },
        { "2001:db8::1",
          { 0x20,0x01,0x0d,0xb8, 0,0,0,0, 0,0,0,0, 0,0,0,1 } },
        { "2001:0db8:0000:0000:0000:ff00:0042:8329",
          { 0x20,0x01,0x0d,0xb8, 0,0,0,0, 0,0,0xff,0x00, 0x00,0x42,0x83,0x29 } },
        { "2001:DB8:aBcD:eF01:2345:6789:0:ffff",
          { 0x20,0x01,0x0d,0xb8, 0xab,0xcd,0xef,0x01, 0x23,0x45,0x67,0x89, 0,0,0xff,0xff } },
        { "::ffff:192.0.2.1",
          { 0,0,0,0, 0,0,0,0, 0,0,0xff,0xff, 192,0,2,1 } },
        { "::192.0.2.128",
          { 0,0,0,0, 0,0,0,0, 0,0,0,0, 192,0,2,128 } },
        { "64:ff9b::192.0.2.33",
          { 0x00,0x64,0xff,0x9b, 0,0,0,0, 0,0,0,0, 192,0,2,33 } },
        { "1:2:3:4:5:6:192.0.2.1",
          { 0,1,0,2, 0,3,0,4, 0,5,0,6, 192,0,2,1 } },
        { "1:2:3:4:5::192.0.2.1",
          { 0,1,0,2, 0,3,0,4, 0,5,0,0, 192,0,2,1 } },
        { "1:2:3:4:5:6:7::",
          { 0,1,0,2, 0,3,0,4, 0,5,0,6, 0,7,0,0 } },
        { "::2:3:4:5:6:7:8",
          { 0,0,0,2, 0,3,0,4, 0,5,0,6, 0,7,0,8 } },
    };
    for (size_t i = 0; i < sizeof(oks) / sizeof(oks[0]); i++) {
        uint8_t out[16];
        memset(out, 0xaa, sizeof(out));
        int32_t rc = rhn_uri_parse_ipv6((const uint8_t *)oks[i].s, strlen(oks[i].s), out, 16);
        if (rc != ERR_OK || memcmp(out, oks[i].b, 16) != 0) {
            fprintf(stderr, "FAIL ipv6 ok '%s': rc=%d\n", oks[i].s, rc);
            return 1;
        }
        g_checks++;
    }

    static const char *bads[] = {
        "",
        ":",
        ":::",
        ":::1",
        "1:::",
        ":1::2",
        "1::2:",
        "::1:",
        ":1:2:3:4:5:6:7:8",
        "1:2:3:4:5:6:7:8:",
        "1::2::3",
        "1:2:3:4:5:6:7",
        "1:2:3:4:5:6:7:8:9",
        "1:2:3:4:5:6:7::8",       // :: compressing 0 groups (RFC 3986 invalid!)
        "::1:2:3:4:5:6:7:8",      // :: compressing 0 groups
        "1:2:3:4:5:6::192.0.2.1", // :: compressing 0 groups with embedded IPv4
        "1:2:3:4:5:6:7:192.0.2.1",// 9 groups
        "00001::1",               // 5 hex digits in h16
        "1::00000",               // 5 hex digits
        "::ffff:01.0.2.1",        // leading zero in embedded IPv4
        "::ffff:256.0.2.1",       // overflow in embedded IPv4
        "::192.0.2.1:1",          // trailing group after IPv4
        "192.0.2.1::",            // IPv4 before ::
        "[::1]",                  // brackets not allowed in IPv6address
        "gggg::1",                // non-hex
        "2001:db8::1%25eth0",     // zone id not RFC 3986 IPv6address
        "2001:db8::1 ",           // trailing space
    };
    for (size_t i = 0; i < sizeof(bads) / sizeof(bads[0]); i++) {
        uint8_t out[16];
        int32_t rc = rhn_uri_parse_ipv6((const uint8_t *)bads[i], strlen(bads[i]), out, 16);
        if (rc != ERR_INVALID_IPV6) {
            fprintf(stderr, "FAIL ipv6 bad '%s': got rc=%d\n", bads[i], rc);
            return 1;
        }
        g_checks++;
    }
    return 0;
}

static int test_rfc3986_uris(void) {
    ParsedUri u;

    // 1. Classic full URI from RFC 3986 §3
    {
        const char *s = "foo://user:pass@example.com:8042/over/there?name=ferret#nose";
        CHECK(rhn_uri_parse((const uint8_t *)s, strlen(s), &u) == ERR_OK, "full RFC3986");
        CHECK(u.has_scheme == 1 && span_eq(s, u.scheme, "foo"), "scheme");
        CHECK(u.has_authority == 1, "has_authority");
        CHECK(u.has_userinfo == 1 && span_eq(s, u.userinfo, "user:pass"), "userinfo");
        CHECK(u.host_kind == HOST_REG_NAME && span_eq(s, u.host, "example.com"), "host");
        CHECK(u.has_port == 1 && u.has_port_num == 1 && u.port_num == 8042 && span_eq(s, u.port, "8042"), "port");
        CHECK(span_eq(s, u.path, "/over/there"), "path");
        CHECK(u.has_query == 1 && span_eq(s, u.query, "name=ferret"), "query");
        CHECK(u.has_fragment == 1 && span_eq(s, u.fragment, "nose"), "fragment");
    }

    // 2. URN (no authority)
    {
        const char *s = "urn:example:animal:ferret:nose";
        CHECK(rhn_uri_parse((const uint8_t *)s, strlen(s), &u) == ERR_OK, "urn");
        CHECK(span_eq(s, u.scheme, "urn"), "urn scheme");
        CHECK(u.has_authority == 0 && u.host_kind == HOST_NONE, "urn no auth");
        CHECK(span_eq(s, u.path, "example:animal:ferret:nose"), "urn path");
        CHECK(u.has_query == 0 && u.has_fragment == 0, "urn no q/f");
    }

    // 3. IPv6 literal with port + empty query + empty fragment
    {
        const char *s = "ldap://[2001:db8::7]:389/c=GB?objectClass?one#";
        CHECK(rhn_uri_parse((const uint8_t *)s, strlen(s), &u) == ERR_OK, "ldap ipv6");
        CHECK(u.host_kind == HOST_IPV6 && span_eq(s, u.host, "[2001:db8::7]"), "ipv6 host");
        CHECK(u.has_port == 1 && u.port_num == 389, "ldap port");
        CHECK(span_eq(s, u.path, "/c=GB"), "ldap path");
        CHECK(u.has_query == 1 && span_eq(s, u.query, "objectClass?one"), "ldap query");
        CHECK(u.has_fragment == 1 && span_eq(s, u.fragment, ""), "empty frag");
    }

    // 4. IPv4 host + max valid port 65535
    {
        const char *s = "http://192.0.2.1:65535/api/v1?x=%20%FF";
        CHECK(rhn_uri_parse((const uint8_t *)s, strlen(s), &u) == ERR_OK, "ipv4 65535");
        CHECK(u.host_kind == HOST_IPV4 && span_eq(s, u.host, "192.0.2.1"), "ipv4 host");
        CHECK(u.has_port == 1 && u.has_port_num == 1 && u.port_num == 65535, "port 65535");
    }

    // 5. Leading-zero numeric host is NOT IPv4; per RFC 3986 §3.2.2 it matches reg-name!
    {
        const char *s = "http://01.2.3.4:/";
        CHECK(rhn_uri_parse((const uint8_t *)s, strlen(s), &u) == ERR_OK, "reg-name 01.2.3.4 empty port");
        CHECK(u.host_kind == HOST_REG_NAME && span_eq(s, u.host, "01.2.3.4"), "reg-name kind");
        CHECK(u.has_port == 1 && u.has_port_num == 0 && u.port.len == 0, "empty port");
        CHECK(span_eq(s, u.path, "/"), "root path");
    }

    // 6. IPvFuture host
    {
        const char *s = "http://[v7.fe80::a+b]:0/test";
        CHECK(rhn_uri_parse((const uint8_t *)s, strlen(s), &u) == ERR_OK, "ipvfuture");
        CHECK(u.host_kind == HOST_IPVFUTURE && span_eq(s, u.host, "[v7.fe80::a+b]"), "ipvfuture host");
        CHECK(u.has_port == 1 && u.has_port_num == 1 && u.port_num == 0, "port 0");
    }

    // 7. file:///etc/hosts (empty authority host)
    {
        const char *s = "file:///etc/hosts";
        CHECK(rhn_uri_parse((const uint8_t *)s, strlen(s), &u) == ERR_OK, "file:///");
        CHECK(u.has_authority == 1 && u.host_kind == HOST_REG_NAME && u.host.len == 0, "empty host");
        CHECK(span_eq(s, u.path, "/etc/hosts"), "file path");
    }

    // 8. mailto + tel + custom scheme with +, -, .
    {
        const char *s = "coap+tcp-1.0://user%40name@example.org/p";
        CHECK(rhn_uri_parse((const uint8_t *)s, strlen(s), &u) == ERR_OK, "complex scheme");
        CHECK(span_eq(s, u.scheme, "coap+tcp-1.0"), "scheme chars");
        CHECK(span_eq(s, u.userinfo, "user%40name"), "pct userinfo");
    }

    // 9. URI-reference (relative references!)
    {
        const char *r1 = "//example.com/a/b?c=1#d";
        CHECK(rhn_uri_parse((const uint8_t *)r1, strlen(r1), &u) == ERR_INVALID_SCHEME, "strict URI rejects rel");
        CHECK(rhn_uri_parse_reference((const uint8_t *)r1, strlen(r1), &u) == ERR_OK, "rel network-path");
        CHECK(u.has_scheme == 0 && u.has_authority == 1 && span_eq(r1, u.host, "example.com"), "rel auth");

        const char *r2 = "/a:b/c"; // leading slash allows ':' in first segment
        CHECK(rhn_uri_parse_reference((const uint8_t *)r2, strlen(r2), &u) == ERR_OK, "rel abs path with :");

        const char *r3 = "a/b:c"; // ':' in second segment ok
        CHECK(rhn_uri_parse_reference((const uint8_t *)r3, strlen(r3), &u) == ERR_OK, "rel 2nd seg with :");

        const char *r4 = "1a:b/c"; // invalid scheme AND ':' in first segment of path-noscheme -> REJECT!
        CHECK(rhn_uri_parse_reference((const uint8_t *)r4, strlen(r4), &u) == ERR_INVALID_PATH, "path-noscheme :");

        const char *r5 = ""; // empty relative-ref is valid in RFC 3986
        CHECK(rhn_uri_parse_reference((const uint8_t *)r5, 0, &u) == ERR_OK, "empty rel-ref");
    }

    // 10. Strict rejection of malformed URIs
    static const struct { const char *uri; int32_t exp; } bads[] = {
        { "",                                ERR_EMPTY },
        { "1http://example.com/",            ERR_INVALID_SCHEME },
        { "http_s://example.com/",           ERR_INVALID_SCHEME },
        { "://example.com/",                 ERR_INVALID_SCHEME },
        { "http://example.com:65536/",       ERR_INVALID_PORT },
        { "http://example.com:99999999999/", ERR_INVALID_PORT },
        { "http://example.com:80a/",         ERR_INVALID_PORT },
        { "http://example.com:-1/",          ERR_INVALID_PORT },
        { "http://example.com:80:90/",       ERR_INVALID_PORT },
        { "http://[::1]:65536/",             ERR_INVALID_PORT },
        { "http://[::1]extra/",              ERR_INVALID_HOST },
        { "http://[not-ipv6]/",              ERR_INVALID_HOST },
        { "http://[1:2:3:4:5:6:7::8]/",      ERR_INVALID_HOST },
        { "http://[::1/",                    ERR_INVALID_HOST },
        { "http://[]/",                      ERR_INVALID_HOST },
        { "http://[v1.]/",                   ERR_INVALID_HOST },
        { "http://[v.abc]/",                 ERR_INVALID_HOST },
        { "http://bad host/",                ERR_INVALID_HOST },
        { "http://a@b@c/",                   ERR_INVALID_HOST },
        { "http://example.com%2/",           ERR_INVALID_PERCENT },
        { "http://example.com%GG/",          ERR_INVALID_PERCENT },
        { "http://user%ZZ@example.com/",     ERR_INVALID_PERCENT },
        { "http://user space@example.com/",  ERR_INVALID_USERINFO },
        { "http://example.com/a%2",          ERR_INVALID_PERCENT },
        { "http://example.com/a%2G",         ERR_INVALID_PERCENT },
        { "http://example.com/a b",          ERR_INVALID_PATH },
        { "http://example.com/[bad]",        ERR_INVALID_PATH },
        { "http://example.com/\\bad",        ERR_INVALID_PATH },
        { "http://example.com/?a=%",         ERR_INVALID_PERCENT },
        { "http://example.com/?a=<script>",  ERR_INVALID_QUERY },
        { "http://example.com/#bad frag",    ERR_INVALID_FRAGMENT },
        { "http://example.com/#%1",          ERR_INVALID_PERCENT },
        { "http://example.com/\x80",         ERR_INVALID_PATH },
        { "http://example.com/\x01",         ERR_INVALID_PATH },
    };
    for (size_t i = 0; i < sizeof(bads) / sizeof(bads[0]); i++) {
        int32_t rc = rhn_uri_parse((const uint8_t *)bads[i].uri, strlen(bads[i].uri), &u);
        if (rc != bads[i].exp) {
            fprintf(stderr, "FAIL bad uri '%s': got rc=%d exp=%d\n", bads[i].uri, rc, bads[i].exp);
            return 1;
        }
        g_checks++;
    }
    return 0;
}

static int test_remove_dot_segments(void) {
    // RFC 3986 §5.2.4 & §5.4 normal & abnormal test vectors
    typedef struct { const char *in; const char *exp; } Vec;
    static const Vec vecs[] = {
        { "", "" },
        { "/", "/" },
        { ".", "" },
        { "..", "" },
        { "./", "" },
        { "../", "" },
        { "/.", "/" },
        { "/..", "/" },
        { "/./", "/" },
        { "/../", "/" },
        { "/a/b/c/./../../g", "/a/g" },
        { "mid/content=5/../6", "mid/6" },
        { "/a/b/c/..", "/a/b/" },
        { "/a/b/c/.", "/a/b/c/" },
        { "/a/b/c/./", "/a/b/c/" },
        { "/a/b/c/../", "/a/b/" },
        { "/a/b/c/../../", "/a/" },
        { "/a/b/c/../../..", "/" },
        { "/a/b/c/../../../..", "/" },
        { "/a/b/c/../../../g", "/g" },
        { "/a/b/c/../../../../g", "/g" },
        { "/../../g", "/g" },
        { "/./g", "/g" },
        { "/../g", "/g" },
        { "/a/b/c/.g", "/a/b/c/.g" },
        { "/a/b/c/g.", "/a/b/c/g." },
        { "/a/b/c/..g", "/a/b/c/..g" },
        { "/a/b/c/g..", "/a/b/c/g.." },
        { "/a/b/c/./../g", "/a/b/g" },
        { "/a/b/c/./g/.", "/a/b/c/g/" },
        { "/a/b/c/g/./h", "/a/b/c/g/h" },
        { "/a/b/c/g/../h", "/a/b/c/h" },
        { "a/..", "/" },
        { "a/b/../..", "/" },
        { "./a/./b/../c", "a/c" },
        { "../a/b", "a/b" },
        { "//a//b/..", "//a//" },
        { "/.//evil.com", "//evil.com" },
        { "a/..//evil.com", "//evil.com" },
    };
    uint8_t dst[256];
    for (size_t i = 0; i < sizeof(vecs) / sizeof(vecs[0]); i++) {
        size_t out_len = 999;
        int32_t rc = rhn_uri_remove_dot_segments(
            (const uint8_t *)vecs[i].in, strlen(vecs[i].in), dst, sizeof(dst), &out_len);
        size_t elen = strlen(vecs[i].exp);
        if (rc != ERR_OK || out_len != elen || (elen > 0 && memcmp(dst, vecs[i].exp, elen) != 0)) {
            fprintf(stderr, "FAIL remove_dot_segments '%s': rc=%d got='%.*s' exp='%s'\n",
                    vecs[i].in, rc, (int)out_len, (const char *)dst, vecs[i].exp);
            return 1;
        }
        g_checks++;
    }

    // Exact buffer too small check
    size_t out_len = 0;
    CHECK(rhn_uri_remove_dot_segments((const uint8_t *)"/a/b/c", 6, dst, 5, &out_len) == ERR_BUFFER_TOO_SMALL,
          "remove_dot_segments small buf");
    return 0;
}

static int test_percent_and_checked(void) {
    const char *raw = "hello world/foo?bar=100%&~_-./A-Z";
    uint8_t enc[256], dec[256];
    size_t elen = 0, dlen = 0;
    CHECK(rhn_uri_percent_encode((const uint8_t *)raw, strlen(raw), enc, sizeof(enc), &elen) == ERR_OK,
          "pct encode");
    CHECK(rhn_uri_percent_decode(enc, elen, dec, sizeof(dec), &dlen) == ERR_OK
          && dlen == strlen(raw) && memcmp(dec, raw, dlen) == 0, "pct round-trip");
    CHECK(rhn_uri_percent_decode((const uint8_t *)"abc%2", 5, dec, sizeof(dec), &dlen) == ERR_INVALID_PERCENT,
          "pct trunc");
    CHECK(rhn_uri_percent_decode((const uint8_t *)"abc%2G", 6, dec, sizeof(dec), &dlen) == ERR_INVALID_PERCENT,
          "pct bad hex");

    // --checked-exports boundary tests
    ParsedUri u;
    int32_t rc = -999;
    const char *s = "https://example.com/a/b";
    CHECK(rhn_uri_parse_checked((const uint8_t *)s, strlen(s), &u, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK,
          "checked uri ok");
    CHECK(rhn_uri_parse_checked(NULL, 5, &u, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER,
          "checked null src");
    CHECK(rhn_uri_remove_dot_segments_checked(enc, 10, enc, 10, &dlen, &rc) == RHENIUM_CHECKED_ERR_OVERLAP,
          "checked overlap rejected");
    return 0;
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void bench_uri_sanity(void) {
    const char *sample = "https://user:pass@[2001:db8::7]:8443/api/v2/items/12345?filter=active&sort=desc#top";
    const size_t slen = strlen(sample);
    const int ITERS = 500000;
    ParsedUri u;
    size_t sink = 0;
    double t0 = now_sec();
    for (int i = 0; i < ITERS; i++) {
        rhn_uri_parse((const uint8_t *)sample, slen, &u);
        sink += u.port_num + u.path.len;
    }
    double dt = now_sec() - t0;
    printf("  [bench] RFC 3986 URI parse (IPv6+auth+query+frag, %zuB): %.2f M URI/s (%.2f MB/s, sink=%zu)\n",
           slen, ((double)ITERS / 1e6) / dt, ((double)ITERS * slen / 1e6) / dt, sink);
}

int main(void) {
    if (test_ipv4() != 0) return 1;
    if (test_ipv6() != 0) return 1;
    if (test_rfc3986_uris() != 0) return 1;
    if (test_remove_dot_segments() != 0) return 1;
    if (test_percent_and_checked() != 0) return 1;
    printf("PASS uri.rfc3986: %zu assertions passed (RFC 3986 URIs + IPv4/IPv6 + §5.2.4 dot-segments + pct + checked exports)\n",
           g_checks);
    bench_uri_sanity();
    return 0;
}
