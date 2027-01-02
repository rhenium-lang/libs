/* Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Comprehensive TOML v1.0.0 valid + invalid + adversarial + --checked-exports
 * C ABI test suite for `toml.pull`:
 *   - Comments, blank lines, LF and CRLF endings, bare CR rejection everywhere
 *   - Bare, basic-quoted, literal-quoted, empty-quoted, and dotted keys
 *   - Standard tables [a.b], array-of-tables [[a.b]], spaces & invalid forms
 *   - Single-line inline tables { a = 1, b = 2 } (no trailing comma / no newlines)
 *   - Multiline arrays [ 1, 2, ] with comments, trailing commas, nested depth 64/65
 *   - All 4 string forms ("...", """...""", '...', '''...'''), opening newline trim,
 *     up to 2 trailing quotes ("""", """"""), 6-quote rejection, line-ending backslash
 *     trimming, all escapes (\b\t\n\f\r\"\\\uXXXX\UXXXXXXXX), surrogate & >U+10FFFF
 *     rejection, and unescape_string (including CRLF normalize vs preserve + buffer limits)
 *   - Integers: decimal, 0x hex, 0o octal, 0b binary, leading zero rules, underscore
 *     placement, signed i64 boundaries (INT64_MIN, INT64_MAX, -0, +0) and overflow
 *   - Floats: decimal.f64 exact rounding, underscored floats (including >768-digit
 *     sticky precision & huge exponent cancellation), -0.0, inf/+inf/-inf/nan/+nan/-nan
 *   - Booleans: true/false vs invalid case/trailing chars
 *   - RFC 3339 Offset Date-Time (Z/z/+HH:MM/-HH:MM/-00:00), Local Date-Time (T/t/space),
 *     Local Date, Local Time, fractional nanoseconds, leap years (2000, 2024 vs 1900, 2023)
 *   - Strict RFC 3629 UTF-8 validation & forbidden control chars (0x00..0x08, 0x0B..0x1F, 0x7F)
 *   - Streaming rhn_toml_skip_value (scalars, nested arrays, nested inline tables)
 *   - All 5 *_checked C ABI wrappers (null, overlap, misalignment, uninitialized, corrupted)
 */
#include <assert.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "toml_pull.h"

enum {
    ERR_OK               = 0,
    ERR_EOF              = 1,
    ERR_UNEXPECTED_EOF   = 2,
    ERR_UNEXPECTED_TOKEN = 3,
    ERR_DEPTH_LIMIT      = 4,
    ERR_INVALID_UTF8     = 5,
    ERR_INVALID_CONTROL  = 6,
    ERR_INVALID_ESCAPE   = 7,
    ERR_INVALID_KEY      = 8,
    ERR_INVALID_NUMBER   = 9,
    ERR_INT_OVERFLOW     = 10,
    ERR_INVALID_DATETIME = 11,
    ERR_BUFFER_TOO_SMALL = 12,
    ERR_INVALID_ARG      = 13
};

enum {
    EV_EOF                = 0,
    EV_TABLE_BEGIN        = 1,
    EV_TABLE_END          = 2,
    EV_ARRAY_TABLE_BEGIN  = 3,
    EV_ARRAY_TABLE_END    = 4,
    EV_KEY                = 5,
    EV_STRING             = 6,
    EV_INT                = 7,
    EV_FLOAT              = 8,
    EV_BOOL               = 9,
    EV_OFFSET_DATETIME    = 10,
    EV_LOCAL_DATETIME     = 11,
    EV_LOCAL_DATE         = 12,
    EV_LOCAL_TIME         = 13,
    EV_ARRAY_BEGIN        = 14,
    EV_ARRAY_END          = 15,
    EV_INLINE_TABLE_BEGIN = 16,
    EV_INLINE_TABLE_END   = 17
};

enum {
    EV_FLAG_BOOL_TRUE      = 1,
    EV_FLAG_STR_BARE       = 2,
    EV_FLAG_STR_BASIC      = 4,
    EV_FLAG_STR_ML_BASIC   = 8,
    EV_FLAG_STR_LITERAL    = 16,
    EV_FLAG_STR_ML_LITERAL = 32,
    EV_FLAG_HAS_ESCAPE     = 64,
    EV_FLAG_HAS_CRLF       = 128,
    EV_FLAG_KEY_CONT       = 256,
    EV_FLAG_KEY_LAST       = 512,
    EV_FLAG_DT_UTC_Z       = 1024,
    EV_FLAG_DT_OFFSET_NEG0 = 2048
};

enum {
    UNESCAPE_NONE          = 0,
    UNESCAPE_PRESERVE_CRLF = 1
};

static uint64_t g_checks = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        g_checks++;                                                          \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

static uint64_t f64_bits(double v) {
    uint64_t b = 0;
    memcpy(&b, &v, sizeof(b));
    return b;
}

static uint32_t validate_cstr(const char *s, TomlScanStats *out) {
    TomlScanStats tmp;
    TomlScanStats *st = out ? out : &tmp;
    return rhn_toml_validate((const uint8_t *)s, strlen(s), st);
}

static void parse_single_kv(const char *doc, TomlEvent *out_key, TomlEvent *out_val) {
    const uint8_t *src = (const uint8_t *)doc;
    size_t len = strlen(doc);
    TomlCursor cur;
    TomlEvent eof_ev;
    rhn_toml_cursor_init(&cur);
    CHECK(rhn_toml_pull_next(src, len, &cur, out_key) == ERR_OK);
    CHECK(out_key->kind == EV_KEY && (out_key->flags & EV_FLAG_KEY_LAST) != 0);
    CHECK(rhn_toml_pull_next(src, len, &cur, out_val) == ERR_OK);
    CHECK(rhn_toml_pull_next(src, len, &cur, &eof_ev) == ERR_EOF);
    CHECK(eof_ev.kind == EV_EOF);
}

static void test_empty_comments_and_eol(void) {
    TomlScanStats st;
    CHECK(validate_cstr("", &st) == ERR_OK);
    CHECK(st.keys == 0 && st.tables == 0);
    CHECK(validate_cstr("   \t  \n\r\n# comment 1\r\n\t# comment 2\n", &st) == ERR_OK);
    CHECK(validate_cstr("# UTF-8 comment \xC3\xA9 \xE2\x82\xAC \xF0\x9F\x9A\x80", &st) == ERR_OK);
    CHECK(validate_cstr("a = 1\r\nb = 2\r\n", &st) == ERR_OK && st.ints == 2);
    CHECK(validate_cstr("a = 1 # trailing comment", &st) == ERR_OK && st.ints == 1);

    /* Bare CR forbidden everywhere */
    CHECK(validate_cstr("\r", &st) == ERR_INVALID_CONTROL);
    CHECK(validate_cstr("a = 1\r", &st) == ERR_INVALID_CONTROL);
    CHECK(validate_cstr("a = 1\rb = 2", &st) == ERR_INVALID_CONTROL);
    CHECK(validate_cstr("# comment\r", &st) == ERR_INVALID_CONTROL);
    CHECK(validate_cstr("a = \"hi\r\"", &st) == ERR_INVALID_CONTROL);
    CHECK(validate_cstr("a = \"\"\"hi\r\"\"\"", &st) == ERR_INVALID_CONTROL);
    CHECK(validate_cstr("a = 'hi\r'", &st) == ERR_INVALID_CONTROL);
    CHECK(validate_cstr("a = '''hi\r'''", &st) == ERR_INVALID_CONTROL);
    CHECK(validate_cstr("a = [1,\r2]", &st) == ERR_INVALID_CONTROL);
    CHECK(validate_cstr("a = { b = 1\r }", &st) == ERR_INVALID_CONTROL);

    /* Forbidden control chars in comments & strings (0x00..0x08, 0x0B, 0x0C, 0x0E..0x1F, 0x7F) */
    const uint8_t bad_ctrls[] = { 0x00, 0x01, 0x08, 0x0B, 0x0C, 0x0E, 0x1F, 0x7F };
    for (size_t i = 0; i < sizeof(bad_ctrls); i++) {
        uint8_t c_doc[4] = { '#', ' ', bad_ctrls[i], '\n' };
        CHECK(rhn_toml_validate(c_doc, sizeof(c_doc), &st) == ERR_INVALID_CONTROL);

        uint8_t b_doc[7] = { 'k', '=', '"', 'a', bad_ctrls[i], '"', '\n' };
        CHECK(rhn_toml_validate(b_doc, sizeof(b_doc), &st) == ERR_INVALID_CONTROL);

        uint8_t l_doc[7] = { 'k', '=', '\'', 'a', bad_ctrls[i], '\'', '\n' };
        CHECK(rhn_toml_validate(l_doc, sizeof(l_doc), &st) == ERR_INVALID_CONTROL);

        uint8_t mlb_doc[11] = { 'k', '=', '"', '"', '"', bad_ctrls[i], '"', '"', '"', '\n', ' ' };
        CHECK(rhn_toml_validate(mlb_doc, sizeof(mlb_doc) - 1, &st) == ERR_INVALID_CONTROL);

        uint8_t mll_doc[10] = { 'k', '=', '\'', '\'', '\'', bad_ctrls[i], '\'', '\'', '\'', '\n' };
        CHECK(rhn_toml_validate(mll_doc, sizeof(mll_doc), &st) == ERR_INVALID_CONTROL);
    }

    /* Invalid UTF-8 in comments & strings */
    {
        const uint8_t bad_u8_comment[] = { '#', ' ', 0xED, 0xA0, 0x80, '\n' }; /* surrogate */
        CHECK(rhn_toml_validate(bad_u8_comment, sizeof(bad_u8_comment), &st) == ERR_INVALID_UTF8);

        const uint8_t bad_u8_str[] = { 'a', '=', '"', 0xC0, 0x80, '"' }; /* overlong */
        CHECK(rhn_toml_validate(bad_u8_str, sizeof(bad_u8_str), &st) == ERR_INVALID_UTF8);

        const uint8_t bad_u8_lit[] = { 'a', '=', '\'', 0xF4, 0x90, 0x80, 0x80, '\'' }; /* >U+10FFFF */
        CHECK(rhn_toml_validate(bad_u8_lit, sizeof(bad_u8_lit), &st) == ERR_INVALID_UTF8);

        const uint8_t bad_u8_mlb[] = { 'a', '=', '"', '"', '"', 0x80, '"', '"', '"' };
        CHECK(rhn_toml_validate(bad_u8_mlb, sizeof(bad_u8_mlb), &st) == ERR_INVALID_UTF8);

        const uint8_t bad_u8_mll[] = { 'a', '=', '\'', '\'', '\'', 0xE0, 0x9F, 0xBF, '\'', '\'', '\'' };
        CHECK(rhn_toml_validate(bad_u8_mll, sizeof(bad_u8_mll), &st) == ERR_INVALID_UTF8);

        /* UTF-8 BOM at start of file rejected per strict TOML v1.0.0 ABNF */
        const uint8_t bom_doc[] = { 0xEF, 0xBB, 0xBF, 'a', '=', '1' };
        CHECK(rhn_toml_validate(bom_doc, sizeof(bom_doc), &st) == ERR_INVALID_KEY);
    }

    /* Two statements on one line rejected */
    CHECK(validate_cstr("a = 1 b = 2", &st) == ERR_UNEXPECTED_TOKEN);
    CHECK(validate_cstr("[a] [b]", &st) == ERR_UNEXPECTED_TOKEN);
    CHECK(validate_cstr("[a] b = 1", &st) == ERR_UNEXPECTED_TOKEN);
    CHECK(validate_cstr("[[a]] b = 1", &st) == ERR_UNEXPECTED_TOKEN);
}

static void test_keys_and_tables(void) {
    TomlCursor cur;
    TomlEvent ev;
    TomlScanStats st;

    /* Valid complex dotted keys, quoted keys, empty quoted keys, standard & array tables */
    const char *doc =
        "bare_key-123 = 1\n"
        "\"\" = 2\n"
        "'' = 3\n"
        "a . \"b.c\" . 'd e' = 4\n"
        "[ table . \"sub\\tkey\" . '' ]\n"
        "[[ products . \"v1\" ]]\n"
        "name = \"Hammer\"\n";

    const uint8_t *src = (const uint8_t *)doc;
    size_t len = strlen(doc);
    CHECK(rhn_toml_validate(src, len, &st) == ERR_OK);
    CHECK(st.tables == 1 && st.array_tables == 1 && st.ints == 4 && st.strings == 1 && st.keys == 12);

    /* Pull-verify dotted segments & table begin/end */
    rhn_toml_cursor_init(&cur);
    /* bare_key-123 = 1 */
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_KEY && (ev.flags & EV_FLAG_STR_BARE) && (ev.flags & EV_FLAG_KEY_LAST));
    CHECK(ev.span_len == 12 && memcmp(src + ev.span_start, "bare_key-123", 12) == 0);
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_INT && ev.i64_val == 1);
    /* "" = 2 */
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_KEY && (ev.flags & EV_FLAG_STR_BASIC) && ev.span_len == 0);
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_INT && ev.i64_val == 2);
    /* '' = 3 */
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_KEY && (ev.flags & EV_FLAG_STR_LITERAL) && ev.span_len == 0);
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_INT && ev.i64_val == 3);
    /* a . "b.c" . 'd e' = 4 */
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_KEY && (ev.flags & EV_FLAG_KEY_CONT) && ev.span_len == 1);
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_KEY && (ev.flags & EV_FLAG_KEY_CONT) && ev.span_len == 3);
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_KEY && (ev.flags & EV_FLAG_KEY_LAST) && ev.span_len == 3);
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_INT && ev.i64_val == 4);
    /* [ table . "sub\tkey" . '' ] */
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_TABLE_BEGIN);
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_KEY && (ev.flags & EV_FLAG_KEY_CONT));
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_KEY && (ev.flags & EV_FLAG_KEY_CONT) && (ev.flags & EV_FLAG_HAS_ESCAPE));
    uint8_t unesc[32];
    size_t ulen = 0;
    CHECK(rhn_toml_unescape_string(src + ev.span_start, ev.span_len, ev.flags, UNESCAPE_NONE, unesc, sizeof(unesc), &ulen) == ERR_OK);
    CHECK(ulen == 7 && memcmp(unesc, "sub\tkey", 7) == 0);
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_KEY && (ev.flags & EV_FLAG_KEY_LAST) && ev.span_len == 0);
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_TABLE_END);
    /* [[ products . "v1" ]] */
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_ARRAY_TABLE_BEGIN);
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_KEY && (ev.flags & EV_FLAG_KEY_CONT));
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_KEY && (ev.flags & EV_FLAG_KEY_LAST));
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_ARRAY_TABLE_END);
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_KEY);
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_STRING);
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_EOF);

    /* Invalid keys & table headers */
    CHECK(validate_cstr("= 1", NULL) == ERR_INVALID_KEY);
    CHECK(validate_cstr("a = ", NULL) == ERR_UNEXPECTED_EOF);
    CHECK(validate_cstr("a =\n1", NULL) == ERR_UNEXPECTED_TOKEN);
    CHECK(validate_cstr("a\n= 1", NULL) == ERR_UNEXPECTED_TOKEN);
    CHECK(validate_cstr("a. = 1", NULL) == ERR_INVALID_KEY);
    CHECK(validate_cstr(".a = 1", NULL) == ERR_INVALID_KEY);
    CHECK(validate_cstr("a..b = 1", NULL) == ERR_INVALID_KEY);
    CHECK(validate_cstr("\"\"\"ml\"\"\" = 1", NULL) == ERR_INVALID_KEY);
    CHECK(validate_cstr("'''ml''' = 1", NULL) == ERR_INVALID_KEY);
    CHECK(validate_cstr("[\"\"\"ml\"\"\"]", NULL) == ERR_INVALID_KEY);
    CHECK(validate_cstr("[]", NULL) == ERR_INVALID_KEY);
    CHECK(validate_cstr("[[]]", NULL) == ERR_INVALID_KEY);
    CHECK(validate_cstr("[a.]", NULL) == ERR_INVALID_KEY);
    CHECK(validate_cstr("[.a]", NULL) == ERR_INVALID_KEY);
    CHECK(validate_cstr("[a\n]", NULL) == ERR_UNEXPECTED_TOKEN);
    CHECK(validate_cstr("[ [a] ]", NULL) == ERR_INVALID_KEY);
    CHECK(validate_cstr("[[a] ]", NULL) == ERR_UNEXPECTED_TOKEN);
    CHECK(validate_cstr("[[a]", NULL) == ERR_UNEXPECTED_EOF);
    CHECK(validate_cstr("[a", NULL) == ERR_UNEXPECTED_EOF);
    CHECK(validate_cstr("\xC3\xA9 = 1", NULL) == ERR_INVALID_KEY);       /* non-ASCII bare key start */
    CHECK(validate_cstr("caf\xC3\xA9 = 1", NULL) == ERR_UNEXPECTED_TOKEN); /* non-ASCII inside bare key */
}

static void test_strings_and_unescaping(void) {
    TomlEvent k, v;
    uint8_t out[256];
    size_t ulen = 0;

    /* Basic string with ALL valid TOML v1.0.0 escapes */
    {
        const char *doc = "s = \"\\b\\t\\n\\f\\r\\\"\\\\\\u0041\\u00E9\\u20AC\\U0001F680\"";
        parse_single_kv(doc, &k, &v);
        CHECK(v.kind == EV_STRING && (v.flags & EV_FLAG_STR_BASIC) && (v.flags & EV_FLAG_HAS_ESCAPE));
        CHECK(rhn_toml_unescape_string((const uint8_t *)doc + v.span_start, v.span_len, v.flags, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_OK);
        const uint8_t expected[] = {
            0x08, 0x09, 0x0A, 0x0C, 0x0D, '"', '\\',
            'A',
            0xC3, 0xA9,             /* U+00E9 */
            0xE2, 0x82, 0xAC,       /* U+20AC */
            0xF0, 0x9F, 0x9A, 0x80  /* U+1F680 */
        };
        CHECK(ulen == sizeof(expected) && memcmp(out, expected, sizeof(expected)) == 0);
        /* Buffer too small at every length < ulen */
        for (size_t cap = 0; cap < ulen; cap++) {
            size_t dummy = 999;
            CHECK(rhn_toml_unescape_string((const uint8_t *)doc + v.span_start, v.span_len, v.flags, UNESCAPE_NONE, out, cap, &dummy) == ERR_BUFFER_TOO_SMALL);
            CHECK(dummy == 0);
        }
    }

    /* Multiline basic string: opening LF/CRLF trim, line-ending backslash, 1-2 quotes inside & at end */
    {
        const char *doc =
            "s = \"\"\"\n"
            "The quick brown \\\n"
            "  \t  fox \\\r\n"
            "\n"
            "  jumps over \"one\" and \"\"two\"\" \"\"\"\"\"";
        /* 5 closing quotes = 2 literal trailing `""` + closing `"""` */
        parse_single_kv(doc, &k, &v);
        CHECK(v.kind == EV_STRING && (v.flags & EV_FLAG_STR_ML_BASIC) && (v.flags & EV_FLAG_HAS_ESCAPE));
        CHECK(rhn_toml_unescape_string((const uint8_t *)doc + v.span_start, v.span_len, v.flags, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_OK);
        const char *exp = "The quick brown fox jumps over \"one\" and \"\"two\"\" \"\"";
        CHECK(ulen == strlen(exp) && memcmp(out, exp, ulen) == 0);
    }

    /* Multiline basic string: empty """""", 1-quote """"""" (7), 2-quote """""""" (8), escaped quote before close */
    {
        const char *d0 = "s = \"\"\"\"\"\"";
        parse_single_kv(d0, &k, &v);
        CHECK(v.span_len == 0);

        const char *d1 = "s = \"\"\"\"\"\"\"";
        parse_single_kv(d1, &k, &v);
        CHECK(rhn_toml_unescape_string((const uint8_t *)d1 + v.span_start, v.span_len, v.flags, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_OK);
        CHECK(ulen == 1 && out[0] == '"');

        const char *d2 = "s = \"\"\"\"\"\"\"\"";
        parse_single_kv(d2, &k, &v);
        CHECK(rhn_toml_unescape_string((const uint8_t *)d2 + v.span_start, v.span_len, v.flags, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_OK);
        CHECK(ulen == 2 && out[0] == '"' && out[1] == '"');

        /* 6 quotes after opening """ (9 total) MUST fail! */
        CHECK(validate_cstr("s = \"\"\"\"\"\"\"\"\"", NULL) == ERR_UNEXPECTED_TOKEN);
        CHECK(validate_cstr("s = \"\"\"a\"\"\"\"\"\"", NULL) == ERR_UNEXPECTED_TOKEN);

        /* Escaped quote right before closing """ */
        const char *d_esc = "s = \"\"\"a\\\"\"\"\"";
        parse_single_kv(d_esc, &k, &v);
        CHECK(rhn_toml_unescape_string((const uint8_t *)d_esc + v.span_start, v.span_len, v.flags, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_OK);
        CHECK(ulen == 2 && out[0] == 'a' && out[1] == '"');
    }

    /* Raw CRLF normalization vs preservation in multiline strings, vs explicit \r\n escape */
    {
        const char *doc = "s = \"\"\"\r\nline1\r\nline2\\r\\n\"\"\"";
        parse_single_kv(doc, &k, &v);
        CHECK((v.flags & EV_FLAG_HAS_CRLF) != 0);
        CHECK(rhn_toml_unescape_string((const uint8_t *)doc + v.span_start, v.span_len, v.flags, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_OK);
        const char *exp_lf = "line1\nline2\r\n";
        CHECK(ulen == strlen(exp_lf) && memcmp(out, exp_lf, ulen) == 0);

        CHECK(rhn_toml_unescape_string((const uint8_t *)doc + v.span_start, v.span_len, v.flags, UNESCAPE_PRESERVE_CRLF, out, sizeof(out), &ulen) == ERR_OK);
        const char *exp_crlf = "line1\r\nline2\r\n";
        CHECK(ulen == strlen(exp_crlf) && memcmp(out, exp_crlf, ulen) == 0);
    }

    /* Literal strings ('...' and '''...''') */
    {
        const char *doc1 = "s = 'C:\\Users\\name\\t\\n'";
        parse_single_kv(doc1, &k, &v);
        CHECK(v.kind == EV_STRING && (v.flags & EV_FLAG_STR_LITERAL) && (v.flags & EV_FLAG_HAS_ESCAPE) == 0);
        CHECK(rhn_toml_unescape_string((const uint8_t *)doc1 + v.span_start, v.span_len, v.flags, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_OK);
        CHECK(ulen == 17 && memcmp(out, "C:\\Users\\name\\t\\n", 17) == 0);

        const char *doc2 = "s = '''\nraw \\ line\r\n'one' ''two'' '''''";
        parse_single_kv(doc2, &k, &v);
        CHECK(v.kind == EV_STRING && (v.flags & EV_FLAG_STR_ML_LITERAL));
        CHECK(rhn_toml_unescape_string((const uint8_t *)doc2 + v.span_start, v.span_len, v.flags, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_OK);
        const char *exp2 = "raw \\ line\n'one' ''two'' ''";
        CHECK(ulen == strlen(exp2) && memcmp(out, exp2, ulen) == 0);

        /* 6+ consecutive single quotes in multiline literal string rejected */
        CHECK(validate_cstr("s = '''''''''", NULL) == ERR_UNEXPECTED_TOKEN);
        CHECK(validate_cstr("s = '''a''''''", NULL) == ERR_UNEXPECTED_TOKEN);

        /* Line-ending backslash with trailing spaces/newline right before closing """ */
        const char *doc3 = "s = \"\"\"hello\\   \n   \"\"\"";
        parse_single_kv(doc3, &k, &v);
        CHECK(v.kind == EV_STRING && (v.flags & EV_FLAG_STR_ML_BASIC));
        CHECK(rhn_toml_unescape_string((const uint8_t *)doc3 + v.span_start, v.span_len, v.flags, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_OK);
        CHECK(ulen == 5 && memcmp(out, "hello", 5) == 0);
    }

    /* Invalid escapes & invalid string forms */
    CHECK(validate_cstr("s = \"\\a\"", NULL) == ERR_INVALID_ESCAPE);
    CHECK(validate_cstr("s = \"\\/\"", NULL) == ERR_INVALID_ESCAPE); /* \/ invalid in TOML 1.0! */
    CHECK(validate_cstr("s = \"\\'\"", NULL) == ERR_INVALID_ESCAPE);
    CHECK(validate_cstr("s = \"\\0\"", NULL) == ERR_INVALID_ESCAPE);
    CHECK(validate_cstr("s = \"\\x41\"", NULL) == ERR_INVALID_ESCAPE);
    CHECK(validate_cstr("s = \"\\u123\"", NULL) == ERR_INVALID_ESCAPE);
    CHECK(validate_cstr("s = \"\\u123G\"", NULL) == ERR_INVALID_ESCAPE);
    CHECK(validate_cstr("s = \"\\uD800\"", NULL) == ERR_INVALID_ESCAPE); /* UTF-16 high surrogate */
    CHECK(validate_cstr("s = \"\\uDFFF\"", NULL) == ERR_INVALID_ESCAPE); /* UTF-16 low surrogate */
    CHECK(validate_cstr("s = \"\\U0000D800\"", NULL) == ERR_INVALID_ESCAPE);
    CHECK(validate_cstr("s = \"\\U00110000\"", NULL) == ERR_INVALID_ESCAPE); /* > U+10FFFF */
    CHECK(validate_cstr("s = \"\\UFFFFFFFF\"", NULL) == ERR_INVALID_ESCAPE);
    CHECK(validate_cstr("s = \"\"\"\\ x\"\"\"", NULL) == ERR_INVALID_ESCAPE); /* space then non-nl */
    CHECK(validate_cstr("s = \"unterminated", NULL) == ERR_UNEXPECTED_EOF);
    CHECK(validate_cstr("s = \"line1\nline2\"", NULL) == ERR_INVALID_CONTROL);
    CHECK(validate_cstr("s = 'line1\nline2'", NULL) == ERR_INVALID_CONTROL);
    CHECK(validate_cstr("s = \"\"\"unterminated", NULL) == ERR_UNEXPECTED_EOF);
    CHECK(validate_cstr("s = '''unterminated", NULL) == ERR_UNEXPECTED_EOF);
}

static void test_integers_and_floats(void) {
    TomlEvent k, v;

    /* Valid integers across all bases & i64 extremes */
    const struct {
        const char *doc;
        int64_t expected;
    } int_cases[] = {
        { "a = 0",                           0LL },
        { "a = +0",                          0LL },
        { "a = -0",                          0LL },
        { "a = +99",                         99LL },
        { "a = -17",                         -17LL },
        { "a = 1_000_000",                   1000000LL },
        { "a = 1_2_3_4_5",                   12345LL },
        { "a = 9223372036854775807",         INT64_MAX },
        { "a = +9_223_372_036_854_775_807",  INT64_MAX },
        { "a = -9223372036854775808",        INT64_MIN },
        { "a = -9_223_372_036_854_775_808",  INT64_MIN },
        { "a = 0xDEADBEEF",                  0xDEADBEEFLL },
        { "a = 0xdead_beef",                 0xDEADBEEFLL },
        { "a = 0x0000_0000_0000_0000_0001",  1LL },
        { "a = 0x7fff_ffff_ffff_ffff",       INT64_MAX },
        { "a = 0o01234567",                  01234567LL },
        { "a = 0o755",                       0755LL },
        { "a = 0o7_7777_7777_7777_7777_7777", INT64_MAX },
        { "a = 0b11010110",                  214LL },
        { "a = 0b0000_1010_0101",            0xA5LL },
        { "a = 0b0111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111_1111", INT64_MAX }
    };
    for (size_t i = 0; i < sizeof(int_cases) / sizeof(int_cases[0]); i++) {
        parse_single_kv(int_cases[i].doc, &k, &v);
        CHECK(v.kind == EV_INT && v.i64_val == int_cases[i].expected);
    }

    /* Invalid integers & overflows */
    CHECK(validate_cstr("a = 00", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 01", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = +01", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = -01", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 0_0", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = _1", NULL) == ERR_UNEXPECTED_TOKEN);
    CHECK(validate_cstr("a = 1_", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 1__0", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = +_1", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = -_1", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = +", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = -", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = +0x1", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = -0x1", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = -0o7", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = +0b1", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 0X1", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 0O7", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 0B1", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 0x", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 0x_1", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 0x1_", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 0x1__2", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 0o8", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 0b2", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 9223372036854775808", NULL) == ERR_INT_OVERFLOW);
    CHECK(validate_cstr("a = -9223372036854775809", NULL) == ERR_INT_OVERFLOW);
    CHECK(validate_cstr("a = 0x8000_0000_0000_0000", NULL) == ERR_INT_OVERFLOW);
    CHECK(validate_cstr("a = 0o1000000000000000000000", NULL) == ERR_INT_OVERFLOW);
    CHECK(validate_cstr("a = 0b1000000000000000000000000000000000000000000000000000000000000000", NULL) == ERR_INT_OVERFLOW);
    /* Syntax error takes precedence over overflow on malformed huge integers */
    CHECK(validate_cstr("a = 99999999999999999999abc", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 99999999999999999999_", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 99999999999999999999__1", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 0xFFFF_FFFF_FFFF_FFFF_Z", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 0xFFFF_FFFF_FFFF_FFFF_", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 0o777777777777777777777778", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 0b11111111111111111111111111111111111111111111111111111111111111112", NULL) == ERR_INVALID_NUMBER);

    /* Valid floats including special values, -0.0, underscores, and exact decimal.f64 rounding */
    {
        const struct {
            const char *doc;
            uint64_t expected_bits;
        } flt_cases[] = {
            { "a = +1.0",                 f64_bits(1.0) },
            { "a = 3.1415",               f64_bits(3.1415) },
            { "a = -0.01",                f64_bits(-0.01) },
            { "a = 5e+22",                f64_bits(5e22) },
            { "a = 1e06",                 f64_bits(1e6) },
            { "a = -2E-2",                f64_bits(-2e-2) },
            { "a = 6.626e-34",            f64_bits(6.626e-34) },
            { "a = 224_617.445_991_228",  f64_bits(224617.445991228) },
            { "a = 1_000.5_0e+0_2",       f64_bits(100050.0) },
            { "a = -0.0",                 0x8000000000000000ULL },
            { "a = -0.0_0",               0x8000000000000000ULL },
            { "a = +0.0",                 0x0000000000000000ULL },
            { "a = 0e0",                  0x0000000000000000ULL },
            { "a = -0e0",                 0x8000000000000000ULL },
            { "a = 1_0e+1000000000",      0x7FF0000000000000ULL }, /* underscored overflow -> +inf */
            { "a = -1_0e-1000000000",     0x8000000000000000ULL }, /* underscored underflow -> -0.0 */
            { "a = 1e400",                0x7FF0000000000000ULL }, /* non-underscored overflow -> +inf */
            { "a = -1e400",               0xFFF0000000000000ULL }, /* non-underscored overflow -> -inf */
            { "a = 1e-400",               0x0000000000000000ULL }, /* non-underscored underflow -> +0.0 */
            { "a = -1e-400",              0x8000000000000000ULL }, /* non-underscored underflow -> -0.0 */
            { "a = 1e99999999999999999999", 0x7FF0000000000000ULL }, /* huge exponent -> +inf */
            { "a = 1_0e99999999999999999999", 0x7FF0000000000000ULL },
            { "a = inf",                  0x7FF0000000000000ULL },
            { "a = +inf",                 0x7FF0000000000000ULL },
            { "a = -inf",                 0xFFF0000000000000ULL },
            { "a = nan",                  0x7FF8000000000000ULL },
            { "a = +nan",                 0x7FF8000000000000ULL },
            { "a = -nan",                 0xFFF8000000000000ULL }
        };
        for (size_t i = 0; i < sizeof(flt_cases) / sizeof(flt_cases[0]); i++) {
            parse_single_kv(flt_cases[i].doc, &k, &v);
            CHECK(v.kind == EV_FLOAT);
            CHECK(v.u64_val == flt_cases[i].expected_bits);
            CHECK(f64_bits(v.f64_val) == flt_cases[i].expected_bits);
        }

        /* Long float with 1000 leading fractional zeros: parity with & without underscores */
        char long_flt[1100];
        size_t pos = 0;
        memcpy(long_flt + pos, "a = 0.", 6); pos += 6;
        for (int i = 0; i < 1000; i++) long_flt[pos++] = '0';
        memcpy(long_flt + pos, "1_0e+1_001", 10); pos += 10;
        long_flt[pos] = '\0';
        parse_single_kv(long_flt, &k, &v);
        CHECK(v.kind == EV_FLOAT && v.u64_val == f64_bits(1.0));

        pos = 0;
        memcpy(long_flt + pos, "a = 0.", 6); pos += 6;
        for (int i = 0; i < 1000; i++) long_flt[pos++] = '0';
        memcpy(long_flt + pos, "10e+1001", 8); pos += 8;
        long_flt[pos] = '\0';
        parse_single_kv(long_flt, &k, &v);
        CHECK(v.kind == EV_FLOAT && v.u64_val == f64_bits(1.0));

        /* >768 significant digits halfway tie + late sticky digit (even & odd, + & -,
         * underscored & non-underscored parity, fractional & integer-mantissa forms).
         * Exact midpoint between 1.0 (0x3FF0000000000000, even) and 1.0+2^-52 (0x3FF0000000000001):
         * 1 + 2^-53 = 1.00000000000000011102230246251565404236316680908203125 */
        const char *mid_even_frac = "00000000000000011102230246251565404236316680908203125";
        for (int neg = 0; neg < 2; neg++) {
            for (int sticky = 0; sticky < 2; sticky++) {
                uint64_t expected = (neg ? 0xBFF0000000000000ULL : 0x3FF0000000000000ULL)
                                  + (sticky ? 1ULL : 0ULL);
                /* Underscored fractional form (>800 significant digits) */
                pos = 0;
                memcpy(long_flt + pos, neg ? "a = -1." : "a = +1.", 7); pos += 7;
                memcpy(long_flt + pos, mid_even_frac, 53); pos += 53;
                for (int z = 0; z < 750; z++) long_flt[pos++] = '0';
                long_flt[pos++] = '_';
                long_flt[pos++] = sticky ? '1' : '0';
                long_flt[pos] = '\0';
                parse_single_kv(long_flt, &k, &v);
                CHECK(v.kind == EV_FLOAT && v.u64_val == expected);

                /* Non-underscored fractional twin (exact bit parity via decimal.f64) */
                pos = 0;
                memcpy(long_flt + pos, neg ? "a = -1." : "a = +1.", 7); pos += 7;
                memcpy(long_flt + pos, mid_even_frac, 53); pos += 53;
                for (int z = 0; z < 750; z++) long_flt[pos++] = '0';
                long_flt[pos++] = sticky ? '1' : '0';
                long_flt[pos] = '\0';
                parse_single_kv(long_flt, &k, &v);
                CHECK(v.kind == EV_FLOAT && v.u64_val == expected);

                /* Underscored integer-mantissa >768 digits + exp_adj cancellation */
                pos = 0;
                memcpy(long_flt + pos, neg ? "a = -1" : "a = 1", neg ? 6 : 5); pos += (neg ? 6 : 5);
                memcpy(long_flt + pos, mid_even_frac, 53); pos += 53;
                for (int z = 0; z < 750; z++) long_flt[pos++] = '0';
                long_flt[pos++] = '_';
                long_flt[pos++] = sticky ? '1' : '0';
                memcpy(long_flt + pos, "e-804", 5); pos += 5;
                long_flt[pos] = '\0';
                parse_single_kv(long_flt, &k, &v);
                CHECK(v.kind == EV_FLOAT && v.u64_val == expected);
            }
        }
    }

    /* Invalid floats */
    CHECK(validate_cstr("a = .7", NULL) == ERR_UNEXPECTED_TOKEN);
    CHECK(validate_cstr("a = 7.", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 3.e+20", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 01.5", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = +01.5", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = -00.5", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 1_.5", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 1._5", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 1.5_", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 1.5_e2", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 1e_2", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 1e+_2", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 1e2_", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 1e", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = 1e+", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = Inf", NULL) == ERR_UNEXPECTED_TOKEN);
    CHECK(validate_cstr("a = INF", NULL) == ERR_UNEXPECTED_TOKEN);
    CHECK(validate_cstr("a = NaN", NULL) == ERR_UNEXPECTED_TOKEN);
    CHECK(validate_cstr("a = +NaN", NULL) == ERR_INVALID_NUMBER);
    CHECK(validate_cstr("a = infinity", NULL) == ERR_UNEXPECTED_TOKEN);
}

static void test_booleans_and_datetimes(void) {
    TomlEvent k, v;

    /* Booleans */
    parse_single_kv("b = true", &k, &v);
    CHECK(v.kind == EV_BOOL && (v.flags & EV_FLAG_BOOL_TRUE) != 0);
    parse_single_kv("b = false", &k, &v);
    CHECK(v.kind == EV_BOOL && (v.flags & EV_FLAG_BOOL_TRUE) == 0);
    CHECK(validate_cstr("b = True", NULL) == ERR_UNEXPECTED_TOKEN);
    CHECK(validate_cstr("b = FALSE", NULL) == ERR_UNEXPECTED_TOKEN);
    CHECK(validate_cstr("b = truefalse", NULL) == ERR_UNEXPECTED_TOKEN);

    /* Offset Date-Time (Z, z, +HH:MM, -HH:MM, -00:00, space sep, t sep, >9 frac digits) */
    parse_single_kv("d = 1979-05-27T07:32:00Z", &k, &v);
    CHECK(v.kind == EV_OFFSET_DATETIME && (v.flags & EV_FLAG_DT_UTC_Z) != 0);
    CHECK(v.dt.year == 1979 && v.dt.month == 5 && v.dt.day == 27);
    CHECK(v.dt.hour == 7 && v.dt.minute == 32 && v.dt.second == 0 && v.dt.nsec == 0);
    CHECK(v.dt.has_offset == 1 && v.dt.offset_minutes == 0);

    parse_single_kv("d = 1979-05-27 00:32:00.999999999999-07:00", &k, &v);
    CHECK(v.kind == EV_OFFSET_DATETIME);
    CHECK(v.dt.hour == 0 && v.dt.minute == 32 && v.dt.second == 0 && v.dt.nsec == 999999999u);
    CHECK(v.dt.has_offset == 1 && v.dt.offset_minutes == -420);

    parse_single_kv("d = 2024-02-29t23:59:59.05+05:30", &k, &v);
    CHECK(v.kind == EV_OFFSET_DATETIME && v.dt.year == 2024 && v.dt.month == 2 && v.dt.day == 29);
    CHECK(v.dt.nsec == 50000000u && v.dt.offset_minutes == 330);

    parse_single_kv("d = 2000-02-29T12:00:00-00:00", &k, &v);
    CHECK(v.kind == EV_OFFSET_DATETIME && (v.flags & EV_FLAG_DT_OFFSET_NEG0) != 0 && v.dt.offset_minutes == 0);

    /* Local Date-Time */
    parse_single_kv("d = 1979-05-27T07:32:00", &k, &v);
    CHECK(v.kind == EV_LOCAL_DATETIME && v.dt.has_offset == 0 && v.dt.hour == 7 && v.dt.minute == 32);

    parse_single_kv("d = 1979-05-27 07:32:00.5", &k, &v);
    CHECK(v.kind == EV_LOCAL_DATETIME && v.dt.nsec == 500000000u);

    /* Local Date */
    parse_single_kv("d = 1979-05-27 # comment", &k, &v);
    CHECK(v.kind == EV_LOCAL_DATE && v.dt.year == 1979 && v.dt.month == 5 && v.dt.day == 27);

    /* Local Time */
    parse_single_kv("d = 07:32:00.123456", &k, &v);
    CHECK(v.kind == EV_LOCAL_TIME && v.dt.hour == 7 && v.dt.minute == 32 && v.dt.second == 0 && v.dt.nsec == 123456000u);

    /* Invalid dates, times, leap years, and offsets */
    CHECK(validate_cstr("d = 2023-02-29", NULL) == ERR_INVALID_DATETIME);     /* non-leap year */
    CHECK(validate_cstr("d = 1900-02-29", NULL) == ERR_INVALID_DATETIME);     /* century non-leap */
    CHECK(validate_cstr("d = 2023-04-31", NULL) == ERR_INVALID_DATETIME);     /* April has 30 days */
    CHECK(validate_cstr("d = 2023-00-10", NULL) == ERR_INVALID_DATETIME);
    CHECK(validate_cstr("d = 2023-13-10", NULL) == ERR_INVALID_DATETIME);
    CHECK(validate_cstr("d = 2023-01-00", NULL) == ERR_INVALID_DATETIME);
    CHECK(validate_cstr("d = 2023-01-32", NULL) == ERR_INVALID_DATETIME);
    CHECK(validate_cstr("d = 24:00:00", NULL) == ERR_INVALID_DATETIME);
    CHECK(validate_cstr("d = 12:60:00", NULL) == ERR_INVALID_DATETIME);
    CHECK(validate_cstr("d = 12:00:60", NULL) == ERR_INVALID_DATETIME);
    CHECK(validate_cstr("d = 12:00:00.", NULL) == ERR_INVALID_DATETIME);      /* trailing dot */
    CHECK(validate_cstr("d = 12:00:00.1_2", NULL) == ERR_INVALID_DATETIME);   /* underscore in frac */
    CHECK(validate_cstr("d = 2023-01-01T12:00:00+24:00", NULL) == ERR_INVALID_DATETIME);
    CHECK(validate_cstr("d = 2023-01-01T12:00:00+00:60", NULL) == ERR_INVALID_DATETIME);
    CHECK(validate_cstr("d = 2023-01-01T", NULL) == ERR_INVALID_DATETIME);
    CHECK(validate_cstr("d = 2023-01-01  12:00:00", NULL) == ERR_UNEXPECTED_TOKEN); /* 2 spaces */
    CHECK(validate_cstr("d = 2023-01-01T12:00:00Zfoo", NULL) == ERR_INVALID_DATETIME);
}

static void test_arrays_inline_tables_depth_and_skip(void) {
    TomlScanStats st;
    TomlCursor cur;
    TomlEvent ev;

    /* Valid multiline array with trailing comma, comments, and inline tables */
    const char *doc =
        "arr = [\n"
        "  # comment\n"
        "  1,\n"
        "  { a = 1, b.c = [2, 3,], d = {} },\n"
        "  [],\n"
        "]\n"
        "after = true\n";
    CHECK(validate_cstr(doc, &st) == ERR_OK);
    CHECK(st.arrays == 3 && st.inline_tables == 2 && st.ints == 4 && st.bools == 1 && st.max_depth_seen == 3);

    /* Skip entire complex array value via rhn_toml_skip_value */
    const uint8_t *src = (const uint8_t *)doc;
    size_t len = strlen(doc);
    rhn_toml_cursor_init(&cur);
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_KEY);
    CHECK(rhn_toml_skip_value(src, len, &cur) == ERR_OK);
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_KEY && ev.span_len == 5);
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_BOOL && (ev.flags & EV_FLAG_BOOL_TRUE));
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_EOF);

    /* Skip scalar value via rhn_toml_skip_value */
    {
        const char *sd = "x = 123\ny = 456\n";
        rhn_toml_cursor_init(&cur);
        CHECK(rhn_toml_pull_next((const uint8_t *)sd, strlen(sd), &cur, &ev) == ERR_OK && ev.kind == EV_KEY);
        CHECK(rhn_toml_skip_value((const uint8_t *)sd, strlen(sd), &cur) == ERR_OK);
        CHECK(rhn_toml_pull_next((const uint8_t *)sd, strlen(sd), &cur, &ev) == ERR_OK && ev.kind == EV_KEY);
        CHECK(rhn_toml_pull_next((const uint8_t *)sd, strlen(sd), &cur, &ev) == ERR_OK && ev.kind == EV_INT && ev.i64_val == 456);
    }

    /* Invalid array & inline table forms per TOML v1.0.0 */
    CHECK(validate_cstr("a = [,]", NULL) == ERR_UNEXPECTED_TOKEN);
    CHECK(validate_cstr("a = [1,,2]", NULL) == ERR_UNEXPECTED_TOKEN);
    CHECK(validate_cstr("a = [1 2]", NULL) == ERR_UNEXPECTED_TOKEN);
    CHECK(validate_cstr("a = [1", NULL) == ERR_UNEXPECTED_EOF);
    CHECK(validate_cstr("a = { b = 1, }", NULL) == ERR_UNEXPECTED_TOKEN);     /* NO trailing comma! */
    CHECK(validate_cstr("a = {,}", NULL) == ERR_INVALID_KEY);
    CHECK(validate_cstr("a = {\nb = 1\n}", NULL) == ERR_UNEXPECTED_TOKEN);     /* NO newlines! */
    CHECK(validate_cstr("a = { b = 1,\nc = 2 }", NULL) == ERR_UNEXPECTED_TOKEN);
    CHECK(validate_cstr("a = { b = 1\n}", NULL) == ERR_UNEXPECTED_TOKEN);
    CHECK(validate_cstr("a = { b = 1 # comment\n}", NULL) == ERR_UNEXPECTED_TOKEN);
    CHECK(validate_cstr("a = { # comment\n}", NULL) == ERR_INVALID_KEY);
    CHECK(validate_cstr("a = { b = 1, # comment\n}", NULL) == ERR_INVALID_KEY);
    CHECK(validate_cstr("a = { b = 1 c = 2 }", NULL) == ERR_UNEXPECTED_TOKEN);
    CHECK(validate_cstr("a = { b = 1", NULL) == ERR_UNEXPECTED_EOF);
    /* Multiline string value inside inline table (valid per TOML v1.0.0; line advances inside string) */
    {
        const char *ml_itab = "a = { s = \"\"\"\nhi\"\"\", n = 2 }\nb = 3\n";
        CHECK(validate_cstr(ml_itab, &st) == ERR_OK && st.inline_tables == 1 && st.strings == 1 && st.ints == 2);
        rhn_toml_cursor_init(&cur);
        uint32_t rc = ERR_OK;
        while ((rc = rhn_toml_pull_next((const uint8_t *)ml_itab, strlen(ml_itab), &cur, &ev)) == ERR_OK) {}
        CHECK(rc == ERR_EOF && cur.line == 4);
    }

    /* Multi-line error_line & error_offset verification (LF and CRLF) */
    {
        const char *bad_lf = "a = 1\nb = 2\nc = 01\n";
        CHECK(validate_cstr(bad_lf, &st) == ERR_INVALID_NUMBER);
        CHECK(st.error_line == 3 && st.error_offset == 16);

        const char *bad_crlf = "a = 1\r\nb = 2\r\nc = true!\r\n";
        CHECK(validate_cstr(bad_crlf, &st) == ERR_UNEXPECTED_TOKEN);
        CHECK(st.error_line == 3 && st.error_offset == 18);

        const char *bad_crlf_eol = "a = 1\r\nb = 2\r\nc = true !\r\n";
        CHECK(validate_cstr(bad_crlf_eol, &st) == ERR_UNEXPECTED_TOKEN);
        CHECK(st.error_line == 3 && st.error_offset == 23);
    }

    /* Nesting depth exact boundary: 64 accepted, 65 rejected (arrays, inline tables, mixed) */
    {
        char d64[256];
        size_t p = 0;
        memcpy(d64 + p, "a = ", 4); p += 4;
        for (int i = 0; i < 64; i++) d64[p++] = '[';
        d64[p++] = '1';
        for (int i = 0; i < 64; i++) d64[p++] = ']';
        d64[p] = '\0';
        CHECK(validate_cstr(d64, &st) == ERR_OK && st.max_depth_seen == 64);

        char d65[256];
        p = 0;
        memcpy(d65 + p, "a = ", 4); p += 4;
        for (int i = 0; i < 65; i++) d65[p++] = '[';
        d65[p++] = '1';
        for (int i = 0; i < 65; i++) d65[p++] = ']';
        d65[p] = '\0';
        CHECK(validate_cstr(d65, &st) == ERR_DEPTH_LIMIT);

        /* Mixed array + inline table depth 64 OK, depth 65 rejected */
        char m64[512];
        p = 0;
        memcpy(m64 + p, "a = ", 4); p += 4;
        for (int i = 0; i < 64; i++) {
            if ((i & 1) == 0) {
                m64[p++] = '[';
            } else {
                memcpy(m64 + p, "{k=", 3); p += 3;
            }
        }
        m64[p++] = '0';
        for (int i = 63; i >= 0; i--) {
            m64[p++] = ((i & 1) == 0) ? ']' : '}';
        }
        m64[p] = '\0';
        CHECK(validate_cstr(m64, &st) == ERR_OK && st.max_depth_seen == 64 && st.arrays == 32 && st.inline_tables == 32);

        char m65[512];
        p = 0;
        memcpy(m65 + p, "a = ", 4); p += 4;
        for (int i = 0; i < 65; i++) {
            if ((i & 1) == 0) {
                m65[p++] = '[';
            } else {
                memcpy(m65 + p, "{k=", 3); p += 3;
            }
        }
        m65[p++] = '0';
        for (int i = 64; i >= 0; i--) {
            m65[p++] = ((i & 1) == 0) ? ']' : '}';
        }
        m65[p] = '\0';
        CHECK(validate_cstr(m65, &st) == ERR_DEPTH_LIMIT);
    }
}

static void test_checked_exports_and_defensive_state(void) {
    /* Exercise ALL 5 *_checked wrappers with uninitialized stack structs */
    TomlCursor cur;
    TomlEvent ev;
    TomlScanStats st;
    memset(&cur, 0xAA, sizeof(cur));
    memset(&ev, 0xAA, sizeof(ev));
    memset(&st, 0xAA, sizeof(st));

    const char *doc = "k = \"hi\\n\"\nm = [1, 2]\n";
    const uint8_t *src = (const uint8_t *)doc;
    size_t len = strlen(doc);
    uint32_t rc = 999;

    CHECK(rhn_toml_cursor_init_checked(&cur) == RHENIUM_CHECKED_OK);
    CHECK(rhn_toml_validate_checked(src, len, &st, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_toml_pull_next_checked(src, len, &cur, &ev, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && ev.kind == EV_KEY);
    CHECK(rhn_toml_pull_next_checked(src, len, &cur, &ev, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && ev.kind == EV_STRING);

    uint8_t dst[32];
    size_t ulen = 0;
    CHECK(rhn_toml_unescape_string_checked(src + ev.span_start, ev.span_len, ev.flags, UNESCAPE_NONE, dst, sizeof(dst), &ulen, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(ulen == 3 && memcmp(dst, "hi\n", 3) == 0);

    CHECK(rhn_toml_pull_next_checked(src, len, &cur, &ev, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && ev.kind == EV_KEY);
    CHECK(rhn_toml_skip_value_checked(src, len, &cur, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_toml_pull_next_checked(src, len, &cur, &ev, &rc) == RHENIUM_CHECKED_OK && rc == ERR_EOF);

    /* (NULL, 0) empty slices accepted by checked wrappers */
    CHECK(rhn_toml_validate_checked(NULL, 0, &st, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_toml_unescape_string_checked(NULL, 0, EV_FLAG_STR_BASIC, UNESCAPE_NONE, NULL, 0, &ulen, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && ulen == 0);

    /* Null pointer, overlap, and misalignment rejection across all 5 *_checked wrappers */
    CHECK(rhn_toml_cursor_init_checked(NULL) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_toml_validate_checked(NULL, 1, &st, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_toml_validate_checked(src, len, NULL, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_toml_validate_checked(src, len, &st, NULL) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_toml_pull_next_checked(NULL, 1, &cur, &ev, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_toml_pull_next_checked(src, len, NULL, &ev, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_toml_pull_next_checked(src, len, &cur, NULL, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_toml_pull_next_checked(src, len, &cur, &ev, NULL) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_toml_skip_value_checked(NULL, 1, &cur, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_toml_skip_value_checked(src, len, NULL, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_toml_skip_value_checked(src, len, &cur, NULL) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_toml_unescape_string_checked(NULL, 1, EV_FLAG_STR_BASIC, UNESCAPE_NONE, dst, sizeof(dst), &ulen, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_toml_unescape_string_checked(src, len, EV_FLAG_STR_BASIC, UNESCAPE_NONE, NULL, 1, &ulen, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_toml_unescape_string_checked(src, len, EV_FLAG_STR_BASIC, UNESCAPE_NONE, dst, sizeof(dst), NULL, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_toml_unescape_string_checked(src, len, EV_FLAG_STR_BASIC, UNESCAPE_NONE, dst, sizeof(dst), &ulen, NULL) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_toml_unescape_string_checked(dst, 4, EV_FLAG_STR_BASIC, UNESCAPE_NONE, dst + 2, 4, &ulen, &rc) == RHENIUM_CHECKED_ERR_OVERLAP);
    CHECK(rhn_toml_pull_next_checked((const uint8_t *)&cur, sizeof(cur), &cur, &ev, &rc) == RHENIUM_CHECKED_ERR_OVERLAP);
    {
        _Alignas(TomlCursor) uint8_t raw_unaligned[sizeof(TomlCursor) + 8];
        TomlCursor *bad_cur = (TomlCursor *)(raw_unaligned + 1);
        CHECK(rhn_toml_cursor_init_checked(bad_cur) == RHENIUM_CHECKED_ERR_MISALIGNED);
    }

    /* Defensive runtime checks: oversized input, corrupted cursor state, sticky error preservation, standalone unescape misuse */
    CHECK(rhn_toml_validate(src, 268435457u, &st) == ERR_INVALID_ARG);
    CHECK(rhn_toml_unescape_string(src, len, EV_FLAG_STR_BASIC, 99u, dst, sizeof(dst), &ulen) == ERR_INVALID_ARG);
    CHECK(rhn_toml_unescape_string(src, len, 0u, UNESCAPE_NONE, dst, sizeof(dst), &ulen) == ERR_INVALID_ARG);
    CHECK(rhn_toml_unescape_string(src, len, EV_FLAG_STR_BASIC | EV_FLAG_STR_LITERAL, UNESCAPE_NONE, dst, sizeof(dst), &ulen) == ERR_INVALID_ARG);
    /* Standalone unescape rejects unescaped " in basic and ' in literal */
    CHECK(rhn_toml_unescape_string((const uint8_t *)"a\"b", 3, EV_FLAG_STR_BASIC, UNESCAPE_NONE, dst, sizeof(dst), &ulen) == ERR_UNEXPECTED_TOKEN);
    CHECK(rhn_toml_unescape_string((const uint8_t *)"a'b", 3, EV_FLAG_STR_LITERAL, UNESCAPE_NONE, dst, sizeof(dst), &ulen) == ERR_UNEXPECTED_TOKEN);

    /* skip_value when not in ST_VALUE fails with ERR_INVALID_ARG */
    rhn_toml_cursor_init(&cur);
    CHECK(rhn_toml_skip_value(src, len, &cur) == ERR_INVALID_ARG);

    /* Corrupted cursor depth/pos/state/err */
    rhn_toml_cursor_init(&cur);
    cur.depth = 65;
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_INVALID_ARG);

    rhn_toml_cursor_init(&cur);
    cur.pos = len + 10;
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_INVALID_ARG);

    rhn_toml_cursor_init(&cur);
    cur.state = 99;
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_INVALID_ARG);

    /* Corrupted cur.err == ERR_EOF or out-of-range cannot fake clean EOF */
    rhn_toml_cursor_init(&cur);
    cur.err = ERR_EOF;
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_INVALID_ARG && cur.err == ERR_INVALID_ARG);
    rhn_toml_cursor_init(&cur);
    cur.err = 999u;
    CHECK(rhn_toml_skip_value(src, len, &cur) == ERR_INVALID_ARG && cur.err == ERR_INVALID_ARG);

    /* Corrupted depth > 0 array frame with ST_VALUE (9) or ST_KV_KEY_NEXT (8) rejected */
    rhn_toml_cursor_init(&cur);
    cur.depth = 1u;
    cur.container_bits = 0ULL;
    cur.state = 9u;
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_INVALID_ARG);
    rhn_toml_cursor_init(&cur);
    cur.depth = 1u;
    cur.container_bits = 0ULL;
    cur.state = 8u;
    CHECK(rhn_toml_pull_next(src, len, &cur, &ev) == ERR_INVALID_ARG);

    /* Existing sticky error preserved even if oversized src_len is passed */
    rhn_toml_cursor_init(&cur);
    const uint8_t bad_doc[4] = { 'a', '=', '"', '\n' };
    CHECK(rhn_toml_pull_next(bad_doc, 4, &cur, &ev) == ERR_OK);
    CHECK(rhn_toml_pull_next(bad_doc, 4, &cur, &ev) == ERR_INVALID_CONTROL);
    CHECK(rhn_toml_pull_next(bad_doc, 268435457u, &cur, &ev) == ERR_INVALID_CONTROL);
}

int main(void) {
    test_empty_comments_and_eol();
    test_keys_and_tables();
    test_strings_and_unescaping();
    test_integers_and_floats();
    test_booleans_and_datetimes();
    test_arrays_inline_tables_depth_and_skip();
    test_checked_exports_and_defensive_state();

    printf("PASS: toml.pull full TOML v1.0.0 valid+invalid+adversarial+--checked-exports suite (%" PRIu64 " assertions, 0 failures)\n",
           g_checks);
    return 0;
}
