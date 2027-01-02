// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "csv_pull.h"

#define ERR_OK                0
#define ERR_EOF               1
#define ERR_UNCLOSED_QUOTE   -1
#define ERR_UNEXPECTED_QUOTE -2
#define ERR_BARE_CR          -3
#define ERR_INVALID_ARG      -4
#define ERR_BUFFER_TOO_SMALL -5
#define ERR_BARE_LF          -6

#define TOK_EOF        0u
#define TOK_FIELD      1u
#define TOK_RECORD_END 2u

#define FLAG_QUOTED            1u
#define FLAG_HAS_ESCAPED_QUOTE 2u

#define OPT_DEFAULT       0u
#define OPT_STRICT_CRLF   1u
#define OPT_PORTABLE_SIMD 2u

static size_t g_checks = 0;

#define CHECK(cond, msg) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

typedef struct {
    uint32_t kind;
    uint32_t req_flags;
    const char *unescaped; // for TOK_FIELD
} ExpTok;

static int verify_stream(const char *csv, uint8_t delim, uint32_t opts,
                         const ExpTok *exp, size_t n_exp, const char *label) {
    CsvReader r;
    CsvToken tok;
    CHECK(rhn_csv_reader_init(&r, delim, opts) == ERR_OK, label);
    size_t len = strlen(csv);
    uint8_t unesc[4096];

    for (size_t i = 0; i < n_exp; i++) {
        int32_t rc = rhn_csv_reader_next((const uint8_t *)csv, len, &r, &tok);
        if (rc != ERR_OK || tok.kind != exp[i].kind) {
            fprintf(stderr, "FAIL [%s] tok %zu: rc=%d kind=%u exp_kind=%u\n",
                    label, i, rc, tok.kind, exp[i].kind);
            return 1;
        }
        if (exp[i].kind == TOK_FIELD) {
            if ((tok.flags & exp[i].req_flags) != exp[i].req_flags) {
                fprintf(stderr, "FAIL [%s] tok %zu: flags=%u missing=%u\n",
                        label, i, tok.flags, exp[i].req_flags);
                return 1;
            }
            size_t got_len = 0;
            const uint8_t *got_ptr = (const uint8_t *)(csv + tok.span_start);
            if (tok.flags & FLAG_HAS_ESCAPED_QUOTE) {
                int32_t urc = rhn_csv_unescape_field(got_ptr, tok.span_len, unesc, sizeof(unesc), &got_len);
                CHECK(urc == ERR_OK, "unescape_field");
                got_ptr = unesc;
            } else {
                got_len = tok.span_len;
            }
            size_t elen = strlen(exp[i].unescaped);
            if (got_len != elen || (elen > 0 && memcmp(got_ptr, exp[i].unescaped, elen) != 0)) {
                fprintf(stderr, "FAIL [%s] tok %zu: got='%.*s' exp='%s'\n",
                        label, i, (int)got_len, (const char *)got_ptr, exp[i].unescaped);
                return 1;
            }
        }
        g_checks++;
    }

    int32_t eof_rc = rhn_csv_reader_next((const uint8_t *)csv, len, &r, &tok);
    if (eof_rc != ERR_EOF || tok.kind != TOK_EOF) {
        fprintf(stderr, "FAIL [%s] expected EOF: rc=%d kind=%u\n", label, eof_rc, tok.kind);
        return 1;
    }
    // Subsequent EOF call stays cleanly at EOF
    CHECK(rhn_csv_reader_next((const uint8_t *)csv, len, &r, &tok) == ERR_EOF, "sticky eof");
    return 0;
}

static int test_rfc4180_valid(void) {
    // 1. Empty input -> 0 tokens, immediate EOF
    if (verify_stream("", ',', OPT_DEFAULT, NULL, 0, "empty")) return 1;

    // 2. Basic multi-record CRLF + trailing newline (no phantom record!)
    {
        const ExpTok exp[] = {
            { TOK_FIELD, 0, "aaa" }, { TOK_FIELD, 0, "bbb" }, { TOK_FIELD, 0, "ccc" }, { TOK_RECORD_END, 0, NULL },
            { TOK_FIELD, 0, "zzz" }, { TOK_FIELD, 0, "yyy" }, { TOK_FIELD, 0, "xxx" }, { TOK_RECORD_END, 0, NULL },
        };
        if (verify_stream("aaa,bbb,ccc\r\nzzz,yyy,xxx\r\n", ',', OPT_DEFAULT, exp, 8, "rfc4180 basic")) return 1;
        if (verify_stream("aaa,bbb,ccc\r\nzzz,yyy,xxx\r\n", ',', OPT_STRICT_CRLF, exp, 8, "strict crlf")) return 1;
        if (verify_stream("aaa,bbb,ccc\nzzz,yyy,xxx", ',', OPT_DEFAULT, exp, 8, "lf no trailing nl")) return 1;
    }

    // 3. Quoted fields with embedded commas, CRLF, LF, CR, and escaped quotes ""
    {
        const char *csv =
            "\"hello, world\",\"line1\r\nline2\",\"she said \"\"hi\"\"\",\"\"\"\"\r\n"
            "\"\",plain,\"a\rb\"\n";
        const ExpTok exp[] = {
            { TOK_FIELD, FLAG_QUOTED, "hello, world" },
            { TOK_FIELD, FLAG_QUOTED, "line1\r\nline2" },
            { TOK_FIELD, FLAG_QUOTED | FLAG_HAS_ESCAPED_QUOTE, "she said \"hi\"" },
            { TOK_FIELD, FLAG_QUOTED | FLAG_HAS_ESCAPED_QUOTE, "\"" },
            { TOK_RECORD_END, 0, NULL },
            { TOK_FIELD, FLAG_QUOTED, "" },
            { TOK_FIELD, 0, "plain" },
            { TOK_FIELD, FLAG_QUOTED, "a\rb" },
            { TOK_RECORD_END, 0, NULL },
        };
        if (verify_stream(csv, ',', OPT_DEFAULT, exp, 9, "quoted+escapes")) return 1;
    }

    // 4. Edge-case empty fields: ",", "a,", ",a", "\n", "a,b\n\n"
    {
        const ExpTok exp_comma[] = {
            { TOK_FIELD, 0, "" }, { TOK_FIELD, 0, "" }, { TOK_RECORD_END, 0, NULL }
        };
        if (verify_stream(",", ',', OPT_DEFAULT, exp_comma, 3, "single comma")) return 1;

        const ExpTok exp_trail[] = {
            { TOK_FIELD, 0, "a" }, { TOK_FIELD, 0, "" }, { TOK_RECORD_END, 0, NULL }
        };
        if (verify_stream("a,", ',', OPT_DEFAULT, exp_trail, 3, "trailing comma")) return 1;

        const ExpTok exp_lead[] = {
            { TOK_FIELD, 0, "" }, { TOK_FIELD, 0, "a" }, { TOK_RECORD_END, 0, NULL }
        };
        if (verify_stream(",a", ',', OPT_DEFAULT, exp_lead, 3, "leading comma")) return 1;

        const ExpTok exp_blank[] = {
            { TOK_FIELD, 0, "" }, { TOK_RECORD_END, 0, NULL }
        };
        if (verify_stream("\n", ',', OPT_DEFAULT, exp_blank, 2, "single blank line")) return 1;
        if (verify_stream("\r\n", ',', OPT_STRICT_CRLF, exp_blank, 2, "single blank crlf")) return 1;

        const ExpTok exp_2nl[] = {
            { TOK_FIELD, 0, "a" }, { TOK_FIELD, 0, "b" }, { TOK_RECORD_END, 0, NULL },
            { TOK_FIELD, 0, "" }, { TOK_RECORD_END, 0, NULL },
        };
        if (verify_stream("a,b\n\n", ',', OPT_DEFAULT, exp_2nl, 5, "two trailing newlines")) return 1;
    }

    // 5. Custom delimiter (TSV '\t' and semicolon ';') + long >64B fields exercising AVX2/SSE2 SIMD loops
    {
        const char *long_field = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_long_simd_field";
        const char *long_quoted = "quoted_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_with_\"\"_inside";
        char buf[512];
        snprintf(buf, sizeof(buf), "%s\t\"%s\"\t%s\r\n", long_field, long_quoted, long_field);
        const ExpTok exp[] = {
            { TOK_FIELD, 0, long_field },
            { TOK_FIELD, FLAG_QUOTED | FLAG_HAS_ESCAPED_QUOTE,
              "quoted_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_with_\"_inside" },
            { TOK_FIELD, 0, long_field },
            { TOK_RECORD_END, 0, NULL },
        };
        if (verify_stream(buf, '\t', OPT_DEFAULT, exp, 4, "TSV long AVX2/SIMD")) return 1;
        // P1-3: also force portable 16-byte SIMD scanner on AVX2 CPUs!
        if (verify_stream(buf, '\t', OPT_PORTABLE_SIMD, exp, 4, "TSV long portable SIMD16")) return 1;
    }
    return 0;
}

static int test_malformed_errors(void) {
    static const struct { const char *csv; uint32_t opts; int32_t exp_err; } bads[] = {
        { "\"unclosed",          OPT_DEFAULT,     ERR_UNCLOSED_QUOTE },
        { "\"\"\"",              OPT_DEFAULT,     ERR_UNCLOSED_QUOTE },
        { "a,\"b\"\"c",          OPT_DEFAULT,     ERR_UNCLOSED_QUOTE },
        { "ab\"cd,ef",           OPT_DEFAULT,     ERR_UNEXPECTED_QUOTE },
        { "\"abc\"def,g",        OPT_DEFAULT,     ERR_UNEXPECTED_QUOTE },
        { "\"abc\" ,g",          OPT_DEFAULT,     ERR_UNEXPECTED_QUOTE },
        { "a,b\rc",              OPT_DEFAULT,     ERR_BARE_CR },
        { "\"a\"\rb",            OPT_DEFAULT,     ERR_BARE_CR },
        { "a,b\r",               OPT_DEFAULT,     ERR_BARE_CR },
        { "a,b\nc,d\r\n",        OPT_STRICT_CRLF, ERR_BARE_LF },
        { "\"a\"\nb",            OPT_STRICT_CRLF, ERR_BARE_LF },
    };
    for (size_t i = 0; i < sizeof(bads) / sizeof(bads[0]); i++) {
        CsvReader r;
        CsvToken tok;
        CHECK(rhn_csv_reader_init(&r, ',', bads[i].opts) == ERR_OK, "init bad");
        int32_t rc = ERR_OK;
        for (int step = 0; step < 32; step++) {
            rc = rhn_csv_reader_next((const uint8_t *)bads[i].csv, strlen(bads[i].csv), &r, &tok);
            if (rc != ERR_OK) break;
        }
        if (rc != bads[i].exp_err) {
            fprintf(stderr, "FAIL malformed '%s': got rc=%d exp=%d\n", bads[i].csv, rc, bads[i].exp_err);
            return 1;
        }
        // Sticky error check!
        int32_t rc2 = rhn_csv_reader_next((const uint8_t *)bads[i].csv, strlen(bads[i].csv), &r, &tok);
        CHECK(rc2 == bads[i].exp_err, "sticky error");
    }

    // Invalid delimiters rejected by reader & writer
    CsvReader r;
    CsvWriter w;
    CHECK(rhn_csv_reader_init(&r, '"', OPT_DEFAULT) == ERR_INVALID_ARG, "quote delim");
    CHECK(rhn_csv_reader_init(&r, '\n', OPT_DEFAULT) == ERR_INVALID_ARG, "lf delim");
    CHECK(rhn_csv_reader_init(&r, '\r', OPT_DEFAULT) == ERR_INVALID_ARG, "cr delim");
    CHECK(rhn_csv_writer_init(&w, '"', true) == ERR_INVALID_ARG, "writer quote delim");

    // Unescape lone quote rejected
    uint8_t dst[64];
    size_t out_w = 0;
    CHECK(rhn_csv_unescape_field((const uint8_t *)"a\"b", 3, dst, sizeof(dst), &out_w) == ERR_UNEXPECTED_QUOTE,
          "unescape lone quote");
    CHECK(rhn_csv_unescape_field((const uint8_t *)"a\"", 2, dst, sizeof(dst), &out_w) == ERR_UNEXPECTED_QUOTE,
          "unescape trailing lone quote");

    // P1-1 regression: growing/mutating buffer after EOF must fail with ERR_INVALID_ARG, never silently drop data!
    {
        CsvReader gr;
        CsvToken gtok;
        CHECK(rhn_csv_reader_init(&gr, ',', OPT_DEFAULT) == ERR_OK, "grow init");
        CHECK(rhn_csv_reader_next((const uint8_t *)"a", 1, &gr, &gtok) == ERR_OK
              && gtok.kind == TOK_FIELD, "grow f1");
        int32_t grc = rhn_csv_reader_next((const uint8_t *)"ab,c\n", 5, &gr, &gtok);
        CHECK(grc == ERR_INVALID_ARG, "grow buffer rejected");
        CHECK(rhn_csv_reader_next((const uint8_t *)"ab,c\n", 5, &gr, &gtok) == ERR_INVALID_ARG, "grow sticky");
    }
    return 0;
}

static int test_writer_reader_roundtrip(void) {
    const char *rows[4][4] = {
        { "id", "name", "notes", "raw" },
        { "1", "Alice, Bob", "He said \"hello\"\r\nnext line", "" },
        { "2", "\"\"\"\"", "plain_long_unquoted_string_for_simd_fast_path_0123456789", "semi;colon" },
        { "", "", "", "" },
    };

    uint8_t buf[2048];
    CsvWriter w;
    CHECK(rhn_csv_writer_init(&w, ',', true) == ERR_OK, "writer_init");
    for (size_t row = 0; row < 4; row++) {
        for (size_t col = 0; col < 4; col++) {
            CHECK(rhn_csv_writer_write_field(&w, buf, sizeof(buf),
                  (const uint8_t *)rows[row][col], strlen(rows[row][col])) == ERR_OK, "write_field");
        }
        CHECK(rhn_csv_writer_end_record(&w, buf, sizeof(buf)) == ERR_OK, "end_record");
    }

    // Parse back with CsvReader and verify 100% exact field-for-field round-trip!
    CsvReader r;
    CsvToken tok;
    CHECK(rhn_csv_reader_init(&r, ',', OPT_STRICT_CRLF) == ERR_OK, "rt reader_init");
    uint8_t unesc[512];
    for (size_t row = 0; row < 4; row++) {
        for (size_t col = 0; col < 4; col++) {
            CHECK(rhn_csv_reader_next(buf, w.pos, &r, &tok) == ERR_OK && tok.kind == TOK_FIELD, "rt field");
            const uint8_t *got = buf + tok.span_start;
            size_t got_len = tok.span_len;
            if (tok.flags & FLAG_HAS_ESCAPED_QUOTE) {
                CHECK(rhn_csv_unescape_field(got, got_len, unesc, sizeof(unesc), &got_len) == ERR_OK, "rt unesc");
                got = unesc;
            }
            size_t elen = strlen(rows[row][col]);
            CHECK(got_len == elen && (elen == 0 || memcmp(got, rows[row][col], elen) == 0), "rt eq");
        }
        CHECK(rhn_csv_reader_next(buf, w.pos, &r, &tok) == ERR_OK && tok.kind == TOK_RECORD_END, "rt rec_end");
    }
    CHECK(rhn_csv_reader_next(buf, w.pos, &r, &tok) == ERR_EOF && tok.kind == TOK_EOF, "rt eof");

    // P1-2 regression: single-column empty field `[""]` emits `""` (never lost or confused with blank line!)
    {
        CsvWriter ew;
        uint8_t ebuf[32];
        CHECK(rhn_csv_writer_init(&ew, ',', true) == ERR_OK, "empty-rec init");
        // 0-field end_record rejected cleanly
        CHECK(rhn_csv_writer_end_record(&ew, ebuf, sizeof(ebuf)) == ERR_INVALID_ARG, "0-field end_record");
        CHECK(rhn_csv_writer_write_field(&ew, ebuf, sizeof(ebuf), (const uint8_t *)"x", 1) == ERR_OK, "write x");
        CHECK(rhn_csv_writer_end_record(&ew, ebuf, sizeof(ebuf)) == ERR_OK, "end x");
        CHECK(rhn_csv_writer_write_field(&ew, ebuf, sizeof(ebuf), (const uint8_t *)"", 0) == ERR_OK, "write empty");
        // Even WITHOUT trailing end_record, output is "x\r\n\"\"" -> 2nd record is preserved!
        CHECK(ew.pos == 5 && memcmp(ebuf, "x\r\n\"\"", 5) == 0, "empty record not lost");
        CHECK(rhn_csv_writer_end_record(&ew, ebuf, sizeof(ebuf)) == ERR_OK, "end empty");
        CHECK(ew.pos == 7 && memcmp(ebuf, "x\r\n\"\"\r\n", 7) == 0, "empty record matches Python csv");
    }

    // Atomic buffer-too-small on writer
    CsvWriter sw;
    uint8_t small[5];
    CHECK(rhn_csv_writer_init(&sw, ',', true) == ERR_OK, "sw init");
    CHECK(rhn_csv_writer_write_field(&sw, small, sizeof(small), (const uint8_t *)"ab", 2) == ERR_OK, "sw f1");
    CHECK(rhn_csv_writer_write_field(&sw, small, sizeof(small), (const uint8_t *)"c,d", 3) == ERR_BUFFER_TOO_SMALL
          && sw.pos == 2, "sw atomic fail");

    // --checked-exports overlap & null rejection
    size_t out_w = 0;
    int32_t rc = -999;
    CHECK(rhn_csv_unescape_field_checked(buf, 10, buf, 10, &out_w, &rc) == RHENIUM_CHECKED_ERR_OVERLAP,
          "checked overlap");
    CHECK(rhn_csv_reader_next_checked(NULL, 10, &r, &tok, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER,
          "checked null");
    return 0;
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void bench_csv_sanity(void) {
    const char *row = "2026-12-31T12:00:00Z,sensor_alpha_0042,42.195000,\"North Atlantic, Sector 7\",OK,998123\r\n";
    const size_t rlen = strlen(row);
    const size_t NROWS = 12000; // ~1.05 MiB
    const size_t total = rlen * NROWS;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return;
    for (size_t i = 0; i < NROWS; i++) {
        memcpy(buf + i * rlen, row, rlen);
    }

    const int ITERS = 30;
    size_t fields = 0;
    double t0 = now_sec();
    for (int it = 0; it < ITERS; it++) {
        CsvReader r;
        CsvToken tok;
        rhn_csv_reader_init(&r, ',', OPT_DEFAULT);
        while (rhn_csv_reader_next(buf, total, &r, &tok) == ERR_OK) {
            if (tok.kind == TOK_FIELD) fields++;
        }
    }
    double dt = now_sec() - t0;
    printf("  [bench] RFC 4180 CSV pull parse (%.2f MiB x %d): %.2f GB/s (fields=%zu)\n",
           (double)total / (1024.0 * 1024.0), ITERS,
           ((double)total * ITERS / 1e9) / dt, fields);
    free(buf);
}

int main(void) {
    if (test_rfc4180_valid() != 0) return 1;
    if (test_malformed_errors() != 0) return 1;
    if (test_writer_reader_roundtrip() != 0) return 1;
    printf("PASS csv.pull: %zu assertions passed (RFC 4180 streaming pull + SIMD scan + unescape + writer round-trip + checked exports)\n",
           g_checks);
    bench_csv_sanity();
    return 0;
}
