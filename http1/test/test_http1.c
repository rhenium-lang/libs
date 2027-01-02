// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "http1_parser.h"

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

static int span_eq(const char *buf, HttpSpan sp, const char *lit) {
    size_t n = strlen(lit);
    return sp.len == n && memcmp(buf + sp.start, lit, n) == 0;
}

// ============================================================================
// Part 1: Valid RFC 9110 / RFC 9112 Requests & Responses + Incremental Prefixes
// ============================================================================

static void test_valid_requests_and_streaming(void) {
    // 1. Standard HTTP/1.1 GET with incremental byte-by-byte INCOMPLETE checks
    const char *req1 =
        "GET /v1/items?a=1&b=2 HTTP/1.1\r\n"
        "Host: api.example.com:8443\r\n"
        "User-Agent:   rhenium-test/1.0  \t \r\n"
        "Connection: keep-alive\r\n"
        "Accept: */*\r\n"
        "\r\n"
        "NEXT_PIPELINE";
    const size_t head1_len = strlen(req1) - strlen("NEXT_PIPELINE");

    HttpRequest r;
    HttpHeader hdrs[16];
    // Every proper prefix of the head must return HTTP_INCOMPLETE (1)!
    for (size_t cut = 0; cut < head1_len; cut++) {
        int32_t rc = rhn_http1_parse_request((const uint8_t *)req1, cut, &r, hdrs, 16);
        CHECK(rc == 1, "req1 prefix len=%zu expected INCOMPLETE(1) got %d", cut, rc);
    }

    int32_t rc = -99;
    rhenium_checked_status_t cst = rhn_http1_parse_request_checked(
        (const uint8_t *)req1, strlen(req1), &r, hdrs, 16, &rc);
    CHECK(cst == RHENIUM_CHECKED_OK && rc == 0, "req1 checked parse");
    CHECK(span_eq(req1, r.method, "GET") && span_eq(req1, r.target, "/v1/items?a=1&b=2"), "req1 line");
    CHECK(r.version_major == 1 && r.version_minor == 1, "req1 version 1.1");
    CHECK(r.has_host == 1 && span_eq(req1, r.host, "api.example.com:8443"), "req1 host");
    CHECK(r.connection_keep_alive == 1 && r.connection_close == 0, "req1 connection");
    CHECK(r.header_count == 4 && r.bytes_consumed == head1_len, "req1 headers & consumed");
    CHECK(span_eq(req1, hdrs[1].name, "User-Agent") && span_eq(req1, hdrs[1].value, "rhenium-test/1.0"),
          "req1 OWS trimmed");

    // Verify streaming HttpHeaderCursor parity on req1
    {
        HttpSpan m, t;
        uint8_t minor = 0;
        size_t pos = 0;
        CHECK(rhn_http1_parse_request_line((const uint8_t *)req1, strlen(req1), &m, &t, &minor, &pos) == 0,
              "stream req1 line");
        HttpHeaderCursor cur;
        CHECK(rhn_http1_header_cursor_init_request(&cur, pos, minor) == 0, "stream req1 cur init");
        size_t cnt = 0;
        for (;;) {
            HttpHeader h;
            uint8_t has = 0;
            int32_t hrc = rhn_http1_next_header((const uint8_t *)req1, strlen(req1), &cur, &h, &has);
            CHECK(hrc == 0, "stream req1 header %zu", cnt);
            if (!has) break;
            CHECK(h.name.start == hdrs[cnt].name.start && h.name.len == hdrs[cnt].name.len
                      && h.value.start == hdrs[cnt].value.start && h.value.len == hdrs[cnt].value.len,
                  "stream req1 header[%zu] exact match", cnt);
            cnt++;
        }
        CHECK(cnt == 4 && cur.pos == head1_len, "stream req1 end");
    }

    // 2. POST with Content-Length = UINT64_MAX & IPv6 Host
    const char *req2 =
        "POST /upload HTTP/1.1\r\n"
        "Host: [2001:db8::1]:443\r\n"
        "Content-Length: 18446744073709551615\r\n"
        "Connection: close\r\n"
        "\r\n";
    CHECK(rhn_http1_parse_request((const uint8_t *)req2, strlen(req2), &r, hdrs, 16) == 0, "req2 IPv6 + u64max CL");
    CHECK(r.has_content_length == 1 && r.content_length == UINT64_MAX && r.connection_close == 1,
          "req2 u64max CL exact");

    // 3. Multi-coding Transfer-Encoding: gzip, chunked & split Transfer-Encoding headers
    const char *req3 =
        "PUT /data HTTP/1.1\r\n"
        "Host: example.org:\r\n"
        "Transfer-Encoding: gzip\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n";
    CHECK(rhn_http1_parse_request((const uint8_t *)req3, strlen(req3), &r, hdrs, 16) == 0, "req3 gzip+chunked");
    CHECK(r.has_transfer_encoding == 1 && r.is_chunked == 1 && r.has_other_te_coding == 1 && r.has_content_length == 0,
          "req3 TE flags + has_other_te_coding");

    // 3b. Valid absolute-form (matching Host) and CONNECT authority-form
    const char *req3b = "GET http://Example.COM:8080/p?q=1 HTTP/1.1\r\nHost: example.com:8080\r\n\r\n";
    CHECK(rhn_http1_parse_request((const uint8_t *)req3b, strlen(req3b), &r, hdrs, 16) == 0
              && r.target_form == 1 && span_eq(req3b, r.host, "Example.COM:8080"),
          "P1-6 valid absolute-form matching Host");
    const char *req3c = "CONNECT proxy.example.org:443 HTTP/1.1\r\nHost: proxy.example.org:443\r\n\r\n";
    CHECK(rhn_http1_parse_request((const uint8_t *)req3c, strlen(req3c), &r, hdrs, 16) == 0
              && r.target_form == 2,
          "P1-6 valid CONNECT authority-form");

    // 4. HTTP/1.0 request without Host header (legal per RFC 9112 §3.2)
    const char *req4 = "GET /legacy HTTP/1.0\r\nX-Custom!#$%&'*+-.^_`|~: ok\r\n\r\n";
    CHECK(rhn_http1_parse_request((const uint8_t *)req4, strlen(req4), &r, hdrs, 16) == 0, "req4 HTTP/1.0 no Host + all tchars");
    CHECK(r.version_minor == 0 && r.has_host == 0 && r.header_count == 1, "req4 metadata");

    // 5. OPTIONS * HTTP/1.1 & too-many-headers rejection (never silently truncates!)
    const char *req5 = "OPTIONS * HTTP/1.1\r\nHost: a.b\r\nX-1: a\r\nX-2: b\r\n\r\n";
    CHECK(rhn_http1_parse_request((const uint8_t *)req5, strlen(req5), &r, hdrs, 2) == -19,
          "reject when out_headers too small (no silent truncation)");
    CHECK(rhn_http1_parse_request((const uint8_t *)req5, strlen(req5), &r, hdrs, 3) == 0,
          "OPTIONS * passes with exact header capacity");
}

static void test_valid_responses(void) {
    HttpResponse resp;
    HttpHeader hdrs[16];

    // 1. Standard 200 OK with Content-Length + pipelined body
    const char *r1 = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
    size_t h1 = strlen(r1) - 5;
    for (size_t cut = 0; cut < h1; cut++) {
        CHECK(rhn_http1_parse_response((const uint8_t *)r1, cut, &resp, hdrs, 16) == 1,
              "resp1 prefix %zu INCOMPLETE", cut);
    }
    CHECK(rhn_http1_parse_response((const uint8_t *)r1, strlen(r1), &resp, hdrs, 16) == 0, "resp1 parse");
    CHECK(resp.status_code == 200 && span_eq(r1, resp.reason, "OK")
              && resp.has_content_length == 1 && resp.content_length == 5
              && resp.bytes_consumed == h1,
          "resp1 fields");

    // 2. RFC 9112 §4 status-line with empty reason & omitted SP (`HTTP/1.1 204\r\n`)
    const char *r2 = "HTTP/1.1 204\r\nX-Empty: \r\n\r\n";
    CHECK(rhn_http1_parse_response((const uint8_t *)r2, strlen(r2), &resp, hdrs, 16) == 0, "resp2 204 no SP");
    CHECK(resp.status_code == 204 && resp.reason.len == 0 && hdrs[0].value.len == 0, "resp2 metadata");

    // 3. 304 Not Modified MAY carry Content-Length per RFC 9110 §15.4.5
    const char *r3 = "HTTP/1.1 304 Not Modified\r\nContent-Length: 1024\r\n\r\n";
    CHECK(rhn_http1_parse_response((const uint8_t *)r3, strlen(r3), &resp, hdrs, 16) == 0, "resp3 304 with CL");
    CHECK(resp.status_code == 304 && resp.content_length == 1024, "resp3 metadata");

    // 4. Response with non-chunked Transfer-Encoding: gzip (close-delimited, legal for responses!)
    const char *r4 = "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n";
    CHECK(rhn_http1_parse_response((const uint8_t *)r4, strlen(r4), &resp, hdrs, 16) == 0, "resp4 non-chunked TE");
    CHECK(resp.has_transfer_encoding == 1 && resp.is_chunked == 0, "resp4 TE flags");
}

// ============================================================================
// Part 2: Exhaustive Chunked Transfer-Encoding Streaming (Every Byte Split!)
// ============================================================================

static void test_chunked_streaming_exhaustive(void) {
    const char *wire =
        "4;ext=1;q=\"a\\\"b\\\\c\"\r\n"
        "Wiki\r\n"
        "5 ; flag ; k = v\r\n"
        "pedia\r\n"
        "E\r\n"
        " in\r\n\r\nchunks.\r\n"
        "0000;last=\"ok\"\r\n"
        "X-Checksum: sha256=deadbeef\r\n"
        "ETag: \"v1\"\r\n"
        "\r\n"
        "TRAILING_BYTES";
    const char *expected = "Wikipedia in\r\n\r\nchunks.";
    const size_t exp_len = strlen(expected);
    const size_t body_wire_len = strlen(wire) - strlen("TRAILING_BYTES");
    const size_t full_len = strlen(wire);

    // 1. One-shot full decode
    {
        HttpChunkDecoder dec;
        rhn_http1_chunk_decoder_init(&dec);
        uint8_t out[128];
        size_t cons = 0, writ = 0;
        int32_t rc = -99;
        rhenium_checked_status_t cst = rhn_http1_chunk_decode_checked(
            &dec, (const uint8_t *)wire, full_len, out, sizeof(out), &cons, &writ, &rc);
        CHECK(cst == RHENIUM_CHECKED_OK && rc == 0, "chunk one-shot rc=%d", rc);
        CHECK(cons == body_wire_len && writ == exp_len && memcmp(out, expected, exp_len) == 0,
              "chunk one-shot exact consumed=%zu/%zu written=%zu/%zu", cons, body_wire_len, writ, exp_len);
        CHECK(dec.total_decoded == exp_len && dec.trailer_count == 2, "chunk one-shot metadata");
    }

    // 2. 1-byte-at-a-time INPUT streaming (splits every single state transition!)
    {
        HttpChunkDecoder dec;
        rhn_http1_chunk_decoder_init(&dec);
        uint8_t out[128];
        size_t total_out = 0;
        size_t total_in = 0;
        int32_t rc = 1;
        for (size_t i = 0; i < full_len; i++) {
            size_t c = 0, w = 0;
            rc = rhn_http1_chunk_decode(&dec, (const uint8_t *)wire + i, 1,
                                        out + total_out, sizeof(out) - total_out, &c, &w);
            total_in += c;
            total_out += w;
            if (rc == 0) break;
            CHECK(rc == 1 && c == 1, "chunk 1-byte in step %zu rc=%d c=%zu", i, rc, c);
        }
        CHECK(rc == 0 && total_in == body_wire_len && total_out == exp_len
                  && memcmp(out, expected, exp_len) == 0 && dec.trailer_count == 2,
              "chunk 1-byte input streaming exact match");
    }

    // 3. 1-byte-at-a-time OUTPUT buffer streaming!
    {
        HttpChunkDecoder dec;
        rhn_http1_chunk_decoder_init(&dec);
        uint8_t out[128];
        size_t in_off = 0, out_off = 0;
        int32_t rc = 1;
        for (int iter = 0; iter < 500 && rc == 1; iter++) {
            size_t c = 0, w = 0;
            rc = rhn_http1_chunk_decode(&dec, (const uint8_t *)wire + in_off, full_len - in_off,
                                        out + out_off, 1, &c, &w);
            in_off += c;
            out_off += w;
        }
        CHECK(rc == 0 && in_off == body_wire_len && out_off == exp_len
                  && memcmp(out, expected, exp_len) == 0,
              "chunk 1-byte output buffer streaming exact match");
    }

    // 4. Every single 2-way split point across the entire wire message
    {
        int all_ok = 1;
        for (size_t split = 0; split <= full_len; split++) {
            HttpChunkDecoder dec;
            rhn_http1_chunk_decoder_init(&dec);
            uint8_t out[128];
            size_t c1 = 0, w1 = 0, c2 = 0, w2 = 0;
            int32_t rc1 = rhn_http1_chunk_decode(&dec, (const uint8_t *)wire, split, out, sizeof(out), &c1, &w1);
            size_t total_c = c1, total_w = w1;
            int32_t final_rc = rc1;
            if (rc1 == 1) {
                final_rc = rhn_http1_chunk_decode(&dec, (const uint8_t *)wire + split, full_len - split,
                                                  out + w1, sizeof(out) - w1, &c2, &w2);
                total_c += c2;
                total_w += w2;
            }
            if (final_rc != 0 || total_c != body_wire_len || total_w != exp_len
                || memcmp(out, expected, exp_len) != 0)
            {
                fprintf(stderr, "FAIL 2-way split=%zu rc=%d c=%zu w=%zu\n", split, final_rc, total_c, total_w);
                all_ok = 0;
                break;
            }
        }
        CHECK(all_ok, "chunk all %zu 2-way byte splits exact", full_len + 1);
    }

    // 5. Empty chunked body `0\r\n\r\n`
    {
        const char *z = "0\r\n\r\n";
        HttpChunkDecoder dec;
        rhn_http1_chunk_decoder_init(&dec);
        uint8_t out[8];
        size_t c = 0, w = 0;
        CHECK(rhn_http1_chunk_decode(&dec, (const uint8_t *)z, 5, out, sizeof(out), &c, &w) == 0
                  && c == 5 && w == 0,
              "empty chunked body 0\\r\\n\\r\\n");
    }
}

// ============================================================================
// Part 3: 45+ Adversarial HTTP Smuggling & Protocol Violation CVE Payloads
// ============================================================================

static void expect_req_err(const char *label, const char *raw, size_t len, int32_t expected_err) {
    HttpRequest r;
    HttpHeader hdrs[16];
    int32_t rc = rhn_http1_parse_request((const uint8_t *)raw, len, &r, hdrs, 16);
    CHECK(rc == expected_err, "req CVE '%s': expected %d got %d", label, expected_err, rc);
}

static void expect_resp_err(const char *label, const char *raw, size_t len, int32_t expected_err) {
    HttpResponse r;
    HttpHeader hdrs[16];
    int32_t rc = rhn_http1_parse_response((const uint8_t *)raw, len, &r, hdrs, 16);
    CHECK(rc == expected_err, "resp CVE '%s': expected %d got %d", label, expected_err, rc);
}

static void expect_chunk_err(const char *label, const char *raw, size_t len, int32_t expected_err) {
    // Test BOTH one-shot AND 1-byte streaming to ensure identical rejection!
    HttpChunkDecoder dec;
    rhn_http1_chunk_decoder_init(&dec);
    uint8_t out[64];
    size_t c = 0, w = 0;
    int32_t rc = rhn_http1_chunk_decode(&dec, (const uint8_t *)raw, len, out, sizeof(out), &c, &w);
    CHECK(rc == expected_err, "chunk CVE one-shot '%s': expected %d got %d", label, expected_err, rc);

    // Sticky error check: subsequent call with valid data still returns expected_err!
    const char *good = "0\r\n\r\n";
    int32_t rc_sticky = rhn_http1_chunk_decode(&dec, (const uint8_t *)good, 5, out, sizeof(out), &c, &w);
    CHECK(rc_sticky == expected_err, "chunk CVE sticky '%s': expected %d got %d", label, expected_err, rc_sticky);

    // 1-byte streaming check
    rhn_http1_chunk_decoder_init(&dec);
    int32_t s_rc = 1;
    for (size_t i = 0; i < len && s_rc == 1; i++) {
        s_rc = rhn_http1_chunk_decode(&dec, (const uint8_t *)raw + i, 1, out, sizeof(out), &c, &w);
    }
    CHECK(s_rc == expected_err, "chunk CVE 1-byte '%s': expected %d got %d", label, expected_err, s_rc);
}

static void test_smuggling_and_adversarial_cves(void) {
    // --- Request Smuggling: CL.TE / TE.CL / TE.TE / Dual CL ---
    const char *s;

    s = "POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n";
    expect_req_err("CL.TE smuggling", s, strlen(s), -12);

    s = "POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n";
    expect_req_err("TE.CL smuggling", s, strlen(s), -12);

    s = "POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n";
    expect_req_err("TE.TE duplicate chunked headers", s, strlen(s), -15);

    s = "POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked, chunked\r\n\r\n";
    expect_req_err("TE.TE duplicate chunked list", s, strlen(s), -15);

    s = "POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked, gzip\r\n\r\n";
    expect_req_err("TE.TE coding after chunked", s, strlen(s), -15);

    s = "POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: xchunked\r\n\r\n";
    expect_req_err("TE.TE obfuscated xchunked", s, strlen(s), -15);

    s = "POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked; q=1\r\n\r\n";
    expect_req_err("TE.TE parameterized chunked", s, strlen(s), -15);

    s = "POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: identity\r\n\r\n";
    expect_req_err("TE.TE obsolete identity", s, strlen(s), -15);

    s = "POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: \r\n\r\n";
    expect_req_err("TE empty value", s, strlen(s), -15);

    s = "POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked,\r\n\r\n";
    expect_req_err("TE trailing comma", s, strlen(s), -15);

    s = "POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: ,chunked\r\n\r\n";
    expect_req_err("TE leading comma", s, strlen(s), -15);

    s = "POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: gzip\r\n\r\n";
    expect_req_err("TE non-chunked on request", s, strlen(s), -15);

    s = "POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n";
    expect_req_err("TE on HTTP/1.0 request", s, strlen(s), -20);

    // Dual / invalid / overflowing Content-Length
    s = "POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n";
    expect_req_err("dual differing Content-Length", s, strlen(s), -13);

    s = "POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n";
    expect_req_err("dual identical Content-Length", s, strlen(s), -13);

    s = "POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5, 5\r\n\r\n";
    expect_req_err("comma-list Content-Length", s, strlen(s), -14);

    s = "POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: +5\r\n\r\n";
    expect_req_err("signed +Content-Length", s, strlen(s), -14);

    s = "POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: -1\r\n\r\n";
    expect_req_err("negative Content-Length", s, strlen(s), -14);

    s = "POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: \r\n\r\n";
    expect_req_err("empty Content-Length", s, strlen(s), -14);

    s = "POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 18446744073709551616\r\n\r\n";
    expect_req_err("u64 overflow Content-Length (2^64)", s, strlen(s), -14);

    s = "POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 99999999999999999999\r\n\r\n";
    expect_req_err("huge overflow Content-Length", s, strlen(s), -14);

    // Line-ending, obs-fold, whitespace before ':', NUL, CTL, bad tchar
    s = "GET / HTTP/1.1\nHost: a.com\r\n\r\n";
    expect_req_err("bare LF after request-line", s, strlen(s), -7);

    s = "GET / HTTP/1.1\rHost: a.com\r\n\r\n";
    expect_req_err("bare CR after request-line", s, strlen(s), -8);

    s = "GET / HTTP/1.1\r\nHost: a.com\n\r\n";
    expect_req_err("bare LF in header", s, strlen(s), -7);

    s = "GET / HTTP/1.1\r\nHost: a.com\rX\r\n\r\n";
    expect_req_err("bare CR in header value", s, strlen(s), -8);

    s = "GET / HTTP/1.1\r\nHost: a.com\r\n\n";
    expect_req_err("bare LF ending headers", s, strlen(s), -7);

    s = "GET / HTTP/1.1\r\nHost: a.com\r\n folded: val\r\n\r\n";
    expect_req_err("obs-fold space", s, strlen(s), -9);

    s = "GET / HTTP/1.1\r\nHost: a.com\r\n\tfolded: val\r\n\r\n";
    expect_req_err("obs-fold tab", s, strlen(s), -9);

    s = "GET / HTTP/1.1\r\nHost: a.com\r\nContent-Length : 5\r\n\r\n";
    expect_req_err("space before colon in header name", s, strlen(s), -10);

    s = "GET / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding\t: chunked\r\n\r\n";
    expect_req_err("tab before colon in header name", s, strlen(s), -10);

    s = "GET / HTTP/1.1\r\nHost: a.com\r\n: empty-name\r\n\r\n";
    expect_req_err("empty header name", s, strlen(s), -10);

    s = "GET / HTTP/1.1\r\nHost: a.com\r\nBad(Name): 1\r\n\r\n";
    expect_req_err("non-tchar in header name", s, strlen(s), -10);

    const char nul_hdr[] = "GET / HTTP/1.1\r\nHost: a.com\r\nX-Nul: a\0b\r\n\r\n";
    expect_req_err("NUL byte in header value", nul_hdr, sizeof(nul_hdr) - 1, -11);

    const char nul_tgt[] = "GET /a\0b HTTP/1.1\r\nHost: a.com\r\n\r\n";
    expect_req_err("NUL byte in request-target", nul_tgt, sizeof(nul_tgt) - 1, -3);

    s = "GET / HTTP/1.1\r\nHost: a.com\r\nX-VT: a\x0B""b\r\n\r\n";
    expect_req_err("vertical tab CTL in header value", s, strlen(s), -11);

    s = "GET  / HTTP/1.1\r\nHost: a.com\r\n\r\n";
    expect_req_err("double SP before target", s, strlen(s), -3);

    s = "GET / HTTP/2.0\r\nHost: a.com\r\n\r\n";
    expect_req_err("invalid version HTTP/2.0", s, strlen(s), -4);

    s = "GET / http/1.1\r\nHost: a.com\r\n\r\n";
    expect_req_err("lowercase http/1.1", s, strlen(s), -4);

    // Host header CVEs
    s = "GET / HTTP/1.1\r\nX-No-Host: 1\r\n\r\n";
    expect_req_err("missing Host in HTTP/1.1", s, strlen(s), -17);

    s = "GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n";
    expect_req_err("duplicate Host headers", s, strlen(s), -16);

    s = "GET / HTTP/1.1\r\nHost: user@evil.com\r\n\r\n";
    expect_req_err("userinfo @ in Host", s, strlen(s), -18);

    s = "GET / HTTP/1.1\r\nHost: a.com/path\r\n\r\n";
    expect_req_err("path / in Host", s, strlen(s), -18);

    s = "GET / HTTP/1.1\r\nHost: a.com:99999\r\n\r\n";
    expect_req_err("port overflow in Host", s, strlen(s), -18);

    // Response framing CVEs
    s = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n";
    expect_resp_err("response CL.TE smuggling", s, strlen(s), -12);

    s = "HTTP/1.1 100 Continue\r\nContent-Length: 5\r\n\r\n";
    expect_resp_err("1xx response with Content-Length", s, strlen(s), -20);

    s = "HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n";
    expect_resp_err("204 response with Transfer-Encoding", s, strlen(s), -20);

    s = "HTTP/1.1 099 Bad\r\n\r\n";
    expect_resp_err("status code < 100", s, strlen(s), -5);

    s = "HTTP/1.1 200 OK\n\r\n";
    expect_resp_err("bare LF in status-line", s, strlen(s), -7);

    // Chunked decoder CVEs
    expect_chunk_err("chunk hex overflow 17 hex digits", "10000000000000000\r\n", 19, -21);
    expect_chunk_err("chunk leading space", " 5\r\nhello\r\n0\r\n\r\n", 16, -21);
    expect_chunk_err("chunk trailing space without ext", "5 \r\nhello\r\n0\r\n\r\n", 16, -22);
    expect_chunk_err("chunk 0x prefix", "0x5\r\nhello\r\n0\r\n\r\n", 17, -21);
    expect_chunk_err("chunk negative size", "-1\r\n0\r\n\r\n", 9, -21);
    expect_chunk_err("chunk bare LF after size", "5\nhello\r\n0\r\n\r\n", 14, -7);
    expect_chunk_err("chunk corrupt data CRLF", "5\r\nhelloXX0\r\n\r\n", 15, -23);
    expect_chunk_err("chunk bare LF after data", "5\r\nhello\n0\r\n\r\n", 14, -7);
    expect_chunk_err("chunk bare LF in quoted ext", "0;a=\"x\ny\"\r\n\r\n", 13, -7);
    expect_chunk_err("chunk obs-fold in trailer", "0\r\n bad: 1\r\n\r\n", 14, -9);
    expect_chunk_err("chunk forbidden Content-Length trailer", "0\r\ncOnTeNt-LeNgTh: 0\r\n\r\n", 24, -24);
    expect_chunk_err("chunk forbidden Transfer-Encoding trailer", "0\r\nTransfer-Encoding: chunked\r\n\r\n", 33, -24);
    expect_chunk_err("chunk forbidden Host trailer", "0\r\nHost: evil.com\r\n\r\n", 21, -24);
    expect_chunk_err("chunk forbidden Trailer trailer", "0\r\nTrailer: X-Foo\r\n\r\n", 21, -24);
    expect_chunk_err("chunk space before colon in trailer", "0\r\nX-Foo : bar\r\n\r\n", 18, -24);

    // P1-5: HTTP/1.0 response with Transfer-Encoding MUST be rejected!
    s = "HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n";
    expect_resp_err("P1-5 HTTP/1.0 response with TE", s, strlen(s), -20);

    // P1-6: Request-target form validation & absolute-form Host conflict rejection!
    s = "GET http://evil.com/ HTTP/1.1\r\nHost: good.com\r\n\r\n";
    expect_req_err("P1-6 absolute-form Host mismatch", s, strlen(s), -18);

    s = "GET @internal/ HTTP/1.1\r\nHost: a.com\r\n\r\n";
    expect_req_err("P1-6 SSRF @ target rejected", s, strlen(s), -3);

    s = "GET * HTTP/1.1\r\nHost: a.com\r\n\r\n";
    expect_req_err("P1-6 asterisk target on GET rejected", s, strlen(s), -3);

    s = "CONNECT /path HTTP/1.1\r\nHost: a.com\r\n\r\n";
    expect_req_err("P1-6 origin-form target on CONNECT rejected", s, strlen(s), -3);

    s = "GET /a#frag HTTP/1.1\r\nHost: a.com\r\n\r\n";
    expect_req_err("P1-6 fragment # in target rejected", s, strlen(s), -3);

    // P2: Malformed IPv6 literal & bad percent-escape in Host
    s = "GET / HTTP/1.1\r\nHost: [:::::]\r\n\r\n";
    expect_req_err("P2 malformed IPv6 [:::::] in Host", s, strlen(s), -18);

    s = "GET / HTTP/1.1\r\nHost: a%zz.com\r\n\r\n";
    expect_req_err("P2 invalid percent escape in Host", s, strlen(s), -18);

    // P1-7: Unlimited leading zeros in chunk size & cumulative chunk-extension budget (CVE-2023-39326)
    expect_chunk_err("P1-7 >16 leading zeros in chunk size", "00000000000000000\r\n\r\n", 21, -21);
    {
        // 3 chunks each carrying ~3000 bytes of extensions (total > 8192) MUST fail cumulatively!
        char big_ext[10000];
        size_t pos = 0;
        for (int c = 0; c < 3; c++) {
            big_ext[pos++] = '1';
            big_ext[pos++] = ';';
            big_ext[pos++] = 'a';
            big_ext[pos++] = '=';
            memset(big_ext + pos, 'x', 3000);
            pos += 3000;
            big_ext[pos++] = '\r';
            big_ext[pos++] = '\n';
            big_ext[pos++] = 'A';
            big_ext[pos++] = '\r';
            big_ext[pos++] = '\n';
        }
        memcpy(big_ext + pos, "0\r\n\r\n", 5);
        pos += 5;
        HttpChunkDecoder dec;
        rhn_http1_chunk_decoder_init(&dec);
        uint8_t out[16];
        size_t cons = 0, writ = 0;
        CHECK(rhn_http1_chunk_decode(&dec, (const uint8_t *)big_ext, pos, out, sizeof(out), &cons, &writ) == -22,
              "P1-7 cumulative chunk-extension DoS cap across chunks (CVE-2023-39326)");
    }

    // P2: Uninitialized / crafted HttpHeaderCursor rejected by rhn_http1_next_header
    {
        HttpHeaderCursor bad_cur;
        memset(&bad_cur, 0, sizeof(bad_cur));
        HttpHeader hh;
        uint8_t has = 0;
        const char *g = "Host: a.com\r\n\r\n";
        CHECK(rhn_http1_next_header((const uint8_t *)g, strlen(g), &bad_cur, &hh, &has) == -1,
              "P2 uninitialized header cursor rejected");
    }

    // RFC 3986 §3.2.2 IPv4-embedded / IPv4-mapped IPv6 Host literals (valid & invalid)
    {
        static const char *valid_v6_hosts[] = {
            "GET / HTTP/1.1\r\nHost: [::ffff:127.0.0.1]\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: [::ffff:127.0.0.1]:8080\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: [::127.0.0.1]\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: [64:ff9b::192.0.2.33]:443\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: [0:0:0:0:0:ffff:192.168.1.1]\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: [::ffff:0.0.0.0]\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: [::ffff:255.255.255.255]\r\n\r\n",
        };
        for (size_t i = 0; i < sizeof(valid_v6_hosts) / sizeof(valid_v6_hosts[0]); i++) {
            HttpRequest r;
            HttpHeader hdrs[4];
            CHECK(rhn_http1_parse_request((const uint8_t *)valid_v6_hosts[i], strlen(valid_v6_hosts[i]), &r, hdrs, 4) == 0
                      && r.has_host == 1,
                  "valid RFC 3986 IPv4-embedded IPv6 Host literal");
        }

        static const char *invalid_v6_hosts[] = {
            "GET / HTTP/1.1\r\nHost: [::ffff:256.0.0.1]\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: [::ffff:01.0.0.1]\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: [1:2:3:4:5:6:7:1.2.3.4]\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: [1:2:3:4:5:6::1.2.3.4]\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: [::1.2.3]\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: [::1.2.3.4.5]\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: [:::1]\r\n\r\n",
        };
        for (size_t i = 0; i < sizeof(invalid_v6_hosts) / sizeof(invalid_v6_hosts[0]); i++) {
            expect_req_err("invalid IPv4-embedded IPv6 Host", invalid_v6_hosts[i], strlen(invalid_v6_hosts[i]), -18);
        }
    }

    // --checked-exports C-boundary validation
    {
        HttpRequest r;
        HttpHeader hdrs[4];
        int32_t rc = 0;
        CHECK(rhn_http1_parse_request_checked(NULL, 10, &r, hdrs, 4, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER,
              "checked-exports rejects null req src");
        uint8_t overlap[256];
        memset(overlap, 0, sizeof(overlap));
        CHECK(rhn_http1_parse_request_checked(overlap, sizeof(overlap), (HttpRequest *)overlap, hdrs, 4, &rc)
                  == RHENIUM_CHECKED_ERR_OVERLAP,
              "checked-exports rejects overlapping src and out_req");
        HttpChunkDecoder dec;
        rhn_http1_chunk_decoder_init(&dec);
        size_t c = 0, w = 0;
        CHECK(rhn_http1_chunk_decode_checked(&dec, overlap, 16, overlap + 8, 16, &c, &w, &rc)
                  == RHENIUM_CHECKED_ERR_OVERLAP,
              "checked-exports rejects overlapping chunk src/dst");
    }
}

int main(void) {
    test_valid_requests_and_streaming();
    test_valid_responses();
    test_chunked_streaming_exhaustive();
    test_smuggling_and_adversarial_cves();

    printf("http1 tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
