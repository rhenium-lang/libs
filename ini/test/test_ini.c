/* Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Comprehensive C ABI + --checked-exports test suite for `ini.parser`:
 * covers standard INI, gitconfig `[section "subsection"]`, `.env` (`export`,
 * multiline quoted values, inline comments after whitespace, BOM), colon
 * delimiters, whitespace trimming vs preservation, value & subsection
 * unescaping, adversarial malformed inputs, writer->reader round-trips,
 * atomic capacity checks, and --checked-exports defensive boundary checks.
 */
#include "ini_parser.h"

#include <inttypes.h>
#include <stdalign.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    ERR_OK               = 0,
    ERR_EOF              = 1,
    ERR_UNCLOSED_SECTION = 2,
    ERR_EMPTY_SECTION    = 3,
    ERR_INVALID_SECTION  = 4,
    ERR_EMPTY_KEY        = 5,
    ERR_MISSING_DELIM    = 6,
    ERR_UNCLOSED_QUOTE   = 7,
    ERR_INVALID_ESCAPE   = 8,
    ERR_TRAILING_GARBAGE = 9,
    ERR_NUL_BYTE         = 10,
    ERR_BARE_CR          = 11,
    ERR_BUFFER_TOO_SMALL = 12,
    ERR_INVALID_ARG      = 13
};

enum {
    OPT_DEFAULT            = 0,
    OPT_ALLOW_COLON        = 1,
    OPT_ALLOW_SUBSECTION   = 2,
    OPT_ALLOW_EXPORT       = 4,
    OPT_NO_SECTIONS        = 8,
    OPT_NO_HASH_COMMENT    = 16,
    OPT_NO_SEMI_COMMENT    = 32,
    OPT_INLINE_COMMENTS    = 64,
    OPT_INLINE_COMMENTS_WS = 128,
    OPT_PRESERVE_WS        = 256,
    OPT_MULTILINE_QUOTED   = 512,
    OPT_ALLOW_BOM          = 1024,
    OPT_PRESET_DOTENV      = OPT_ALLOW_EXPORT | OPT_NO_SECTIONS | OPT_NO_SEMI_COMMENT
                           | OPT_INLINE_COMMENTS_WS | OPT_MULTILINE_QUOTED | OPT_ALLOW_BOM,
    OPT_PRESET_GITCONFIG   = OPT_ALLOW_SUBSECTION | OPT_INLINE_COMMENTS
};

enum {
    EV_EOF     = 0,
    EV_SECTION = 1,
    EV_KV      = 2
};

enum {
    EV_FLAG_SINGLE_QUOTED  = 1,
    EV_FLAG_DOUBLE_QUOTED  = 2,
    EV_FLAG_HAS_ESCAPE     = 4,
    EV_FLAG_HAS_CRLF       = 8,
    EV_FLAG_EXPORTED       = 16,
    EV_FLAG_HAS_SUBSECTION = 32,
    EV_FLAG_COLON_DELIM    = 64
};

enum {
    UNESCAPE_NONE          = 0,
    UNESCAPE_PRESERVE_CRLF = 1
};

enum {
    WOPT_DEFAULT       = 0,
    WOPT_CRLF          = 1,
    WOPT_COLON_DELIM   = 2,
    WOPT_COMPACT_DELIM = 4,
    WOPT_EXPORT        = 8,
    WOPT_ALWAYS_QUOTE  = 16
};

static uint64_t g_checks = 0;

#define CHECK(cond)                                                               \
    do {                                                                          \
        g_checks++;                                                               \
        if (!(cond)) {                                                            \
            fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            exit(1);                                                              \
        }                                                                         \
    } while (0)

static int span_eq(const char *doc, size_t start, size_t len, const char *expected) {
    size_t elen = strlen(expected);
    return len == elen && (elen == 0 || memcmp(doc + start, expected, elen) == 0);
}

static uint32_t validate_cstr(const char *s, uint32_t opts, IniScanStats *out) {
    IniScanStats local;
    IniScanStats *st = out ? out : &local;
    return rhn_ini_validate((const uint8_t *)s, strlen(s), opts, st);
}

static void test_standard_ini_and_comments(void) {
    IniScanStats st;
    IniCursor cur;
    IniEvent ev;

    /* Empty, whitespace-only, and comment-only documents */
    CHECK(validate_cstr("", OPT_DEFAULT, &st) == ERR_OK && st.sections == 0 && st.pairs == 0 && st.lines == 1);
    CHECK(validate_cstr("   \t \n\r\n; semi comment\n  # hash comment\r\n", OPT_DEFAULT, &st) == ERR_OK);
    CHECK(st.sections == 0 && st.pairs == 0 && st.lines == 5);

    /* Standard INI with sections, trimming, empty values, comments, and no inline comments by default */
    const char *doc =
        "; file header\n"
        "# second comment\r\n"
        "  global_key  =  value with spaces   \n"
        "color = #ff00aa\r\n"
        "paths = /bin;/usr/bin\n"
        "empty =\n"
        "empty_ws =   \t  \n"
        "  [  server.http  ]  \n"
        "host = 127.0.0.1\n"
        "my key = val:with:colons\n";
    CHECK(validate_cstr(doc, OPT_DEFAULT, &st) == ERR_OK);
    CHECK(st.sections == 1 && st.subsections == 0 && st.pairs == 7 && st.quoted_values == 0 && st.lines == 11);

    CHECK(rhn_ini_cursor_init(&cur, OPT_DEFAULT) == ERR_OK);
    const uint8_t *src = (const uint8_t *)doc;
    size_t len = strlen(doc);

    CHECK(rhn_ini_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_KV && ev.line == 3);
    CHECK(span_eq(doc, ev.key_start, ev.key_len, "global_key"));
    CHECK(span_eq(doc, ev.val_start, ev.val_len, "value with spaces"));

    CHECK(rhn_ini_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_KV && ev.line == 4);
    CHECK(span_eq(doc, ev.key_start, ev.key_len, "color"));
    CHECK(span_eq(doc, ev.val_start, ev.val_len, "#ff00aa"));

    CHECK(rhn_ini_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_KV && ev.line == 5);
    CHECK(span_eq(doc, ev.key_start, ev.key_len, "paths"));
    CHECK(span_eq(doc, ev.val_start, ev.val_len, "/bin;/usr/bin"));

    CHECK(rhn_ini_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_KV && ev.line == 6);
    CHECK(span_eq(doc, ev.key_start, ev.key_len, "empty") && ev.val_len == 0);

    CHECK(rhn_ini_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_KV && ev.line == 7);
    CHECK(span_eq(doc, ev.key_start, ev.key_len, "empty_ws") && ev.val_len == 0);

    CHECK(rhn_ini_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_SECTION && ev.line == 8);
    CHECK(span_eq(doc, ev.key_start, ev.key_len, "server.http") && (ev.flags & EV_FLAG_HAS_SUBSECTION) == 0);

    CHECK(rhn_ini_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_KV && ev.line == 9);
    CHECK(span_eq(doc, ev.key_start, ev.key_len, "host") && span_eq(doc, ev.val_start, ev.val_len, "127.0.0.1"));

    CHECK(rhn_ini_pull_next(src, len, &cur, &ev) == ERR_OK && ev.kind == EV_KV && ev.line == 10);
    CHECK(span_eq(doc, ev.key_start, ev.key_len, "my key") && span_eq(doc, ev.val_start, ev.val_len, "val:with:colons"));

    CHECK(rhn_ini_pull_next(src, len, &cur, &ev) == ERR_EOF && ev.kind == EV_EOF);
    /* Repeated calls after EOF remain clean ERR_EOF */
    CHECK(rhn_ini_pull_next(src, len, &cur, &ev) == ERR_EOF && ev.kind == EV_EOF);

    /* Colon delimiter mode */
    {
        const char *cdoc = "host: localhost\nport = 8080\n";
        CHECK(rhn_ini_cursor_init(&cur, OPT_ALLOW_COLON) == ERR_OK);
        CHECK(rhn_ini_pull_next((const uint8_t *)cdoc, strlen(cdoc), &cur, &ev) == ERR_OK);
        CHECK(ev.kind == EV_KV && (ev.flags & EV_FLAG_COLON_DELIM) != 0);
        CHECK(span_eq(cdoc, ev.key_start, ev.key_len, "host") && span_eq(cdoc, ev.val_start, ev.val_len, "localhost"));
        CHECK(rhn_ini_pull_next((const uint8_t *)cdoc, strlen(cdoc), &cur, &ev) == ERR_OK);
        CHECK(ev.kind == EV_KV && (ev.flags & EV_FLAG_COLON_DELIM) == 0);
        CHECK(span_eq(cdoc, ev.key_start, ev.key_len, "port") && span_eq(cdoc, ev.val_start, ev.val_len, "8080"));
        CHECK(rhn_ini_pull_next((const uint8_t *)cdoc, strlen(cdoc), &cur, &ev) == ERR_EOF);
    }

    /* Inline comment modes: OFF vs INLINE_COMMENTS vs INLINE_COMMENTS_WS */
    {
        const char *idoc = "a = 1;semi\nb = 2 # hash\nc = #color # trailing\n";
        /* OPT_INLINE_COMMENTS: strips both ;semi and #hash everywhere */
        CHECK(rhn_ini_cursor_init(&cur, OPT_INLINE_COMMENTS) == ERR_OK);
        CHECK(rhn_ini_pull_next((const uint8_t *)idoc, strlen(idoc), &cur, &ev) == ERR_OK && span_eq(idoc, ev.val_start, ev.val_len, "1"));
        CHECK(rhn_ini_pull_next((const uint8_t *)idoc, strlen(idoc), &cur, &ev) == ERR_OK && span_eq(idoc, ev.val_start, ev.val_len, "2"));
        CHECK(rhn_ini_pull_next((const uint8_t *)idoc, strlen(idoc), &cur, &ev) == ERR_OK && ev.val_len == 0);
        CHECK(rhn_ini_pull_next((const uint8_t *)idoc, strlen(idoc), &cur, &ev) == ERR_EOF);

        /* OPT_INLINE_COMMENTS_WS: only strips when preceded by whitespace */
        const char *wsdoc = "a=1;notcomment ; real\nb=#color # trailing\nc= # empty\nd=\"q\" # ok\n[sec] ; ok\n";
        CHECK(rhn_ini_cursor_init(&cur, OPT_INLINE_COMMENTS_WS) == ERR_OK);
        CHECK(rhn_ini_pull_next((const uint8_t *)wsdoc, strlen(wsdoc), &cur, &ev) == ERR_OK && span_eq(wsdoc, ev.val_start, ev.val_len, "1;notcomment"));
        CHECK(rhn_ini_pull_next((const uint8_t *)wsdoc, strlen(wsdoc), &cur, &ev) == ERR_OK && span_eq(wsdoc, ev.val_start, ev.val_len, "#color"));
        CHECK(rhn_ini_pull_next((const uint8_t *)wsdoc, strlen(wsdoc), &cur, &ev) == ERR_OK && ev.val_len == 0);
        CHECK(rhn_ini_pull_next((const uint8_t *)wsdoc, strlen(wsdoc), &cur, &ev) == ERR_OK && span_eq(wsdoc, ev.val_start, ev.val_len, "q"));
        CHECK(rhn_ini_pull_next((const uint8_t *)wsdoc, strlen(wsdoc), &cur, &ev) == ERR_OK && ev.kind == EV_SECTION && span_eq(wsdoc, ev.key_start, ev.key_len, "sec"));
        CHECK(rhn_ini_pull_next((const uint8_t *)wsdoc, strlen(wsdoc), &cur, &ev) == ERR_EOF);

        /* Without preceding space after ] or quote, OPT_INLINE_COMMENTS_WS rejects */
        CHECK(validate_cstr("[sec]#bad\n", OPT_INLINE_COMMENTS_WS, NULL) == ERR_TRAILING_GARBAGE);
        CHECK(validate_cstr("a = \"x\"#bad\n", OPT_INLINE_COMMENTS_WS, NULL) == ERR_TRAILING_GARBAGE);
        /* Without any inline comment flag, trailing comments after ] or quote are rejected */
        CHECK(validate_cstr("[sec] # disallowed\n", OPT_DEFAULT, NULL) == ERR_TRAILING_GARBAGE);
        CHECK(validate_cstr("a = \"x\" # disallowed\n", OPT_DEFAULT, NULL) == ERR_TRAILING_GARBAGE);
    }

    /* Disable # or ; comment markers selectively */
    CHECK(validate_cstr("# not a comment = 1\n", OPT_NO_HASH_COMMENT, &st) == ERR_OK && st.pairs == 1);
    CHECK(validate_cstr("; not a comment = 1\n", OPT_NO_SEMI_COMMENT, &st) == ERR_OK && st.pairs == 1);
    CHECK(validate_cstr("# comment without delim\n", OPT_NO_HASH_COMMENT, NULL) == ERR_MISSING_DELIM);

    /* OPT_PRESERVE_WS keeps leading/trailing spaces on unquoted values, while
     * STILL parsing quoted values after whitespace (H1: prevents key injection & truncation) */
    {
        const char *pdoc =
            "k=  padded  \n"
            "m = \"  quoted  \"\n"
            "s = 'single'\n"
            "inj = \"x\nADMIN=1\"\n"
            "hash = \"a # b\" # comment\n"
            "unq = val # comment\n";
        CHECK(rhn_ini_cursor_init(&cur, OPT_PRESERVE_WS | OPT_MULTILINE_QUOTED | OPT_INLINE_COMMENTS_WS) == ERR_OK);
        const uint8_t *psrc = (const uint8_t *)pdoc;
        size_t plen = strlen(pdoc);
        CHECK(rhn_ini_pull_next(psrc, plen, &cur, &ev) == ERR_OK && span_eq(pdoc, ev.val_start, ev.val_len, "  padded  "));
        CHECK(rhn_ini_pull_next(psrc, plen, &cur, &ev) == ERR_OK && (ev.flags & EV_FLAG_DOUBLE_QUOTED) != 0 && span_eq(pdoc, ev.val_start, ev.val_len, "  quoted  "));
        CHECK(rhn_ini_pull_next(psrc, plen, &cur, &ev) == ERR_OK && (ev.flags & EV_FLAG_SINGLE_QUOTED) != 0 && span_eq(pdoc, ev.val_start, ev.val_len, "single"));
        CHECK(rhn_ini_pull_next(psrc, plen, &cur, &ev) == ERR_OK && (ev.flags & EV_FLAG_DOUBLE_QUOTED) != 0 && span_eq(pdoc, ev.key_start, ev.key_len, "inj") && span_eq(pdoc, ev.val_start, ev.val_len, "x\nADMIN=1"));
        CHECK(rhn_ini_pull_next(psrc, plen, &cur, &ev) == ERR_OK && (ev.flags & EV_FLAG_DOUBLE_QUOTED) != 0 && span_eq(pdoc, ev.val_start, ev.val_len, "a # b"));
        CHECK(rhn_ini_pull_next(psrc, plen, &cur, &ev) == ERR_OK && span_eq(pdoc, ev.val_start, ev.val_len, " val "));
        CHECK(rhn_ini_pull_next(psrc, plen, &cur, &ev) == ERR_EOF);
    }

    /* M4: Inline comments before delimiter rejected with ERR_MISSING_DELIM */
    CHECK(validate_cstr("key # note = x\n", OPT_INLINE_COMMENTS, NULL) == ERR_MISSING_DELIM);
    CHECK(validate_cstr("key#note = x\n", OPT_INLINE_COMMENTS, NULL) == ERR_MISSING_DELIM);
    CHECK(validate_cstr("key ; note = x\n", OPT_INLINE_COMMENTS, NULL) == ERR_MISSING_DELIM);
    CHECK(validate_cstr("key # note = x\n", OPT_INLINE_COMMENTS_WS, NULL) == ERR_MISSING_DELIM);
    CHECK(validate_cstr("key#note = x\n", OPT_INLINE_COMMENTS_WS, &st) == ERR_OK && st.pairs == 1);
    CHECK(validate_cstr("key # note = x\n", OPT_DEFAULT, &st) == ERR_OK && st.pairs == 1);
}

static void test_gitconfig_and_dotenv_modes(void) {
    IniCursor cur;
    IniEvent ev;
    IniScanStats st;
    uint8_t out[256];
    size_t ulen = 0;

    /* Gitconfig mode: [section], [section "subsection"] with escapes, empty subsection, inline comments */
    const char *gitdoc =
        "[core]\n"
        "  editor = \"vim -u \\\"none\\\"\" ; inline\n"
        "[remote \"origin\\\\main\"] # comment\n"
        "  url = https://example.com/repo.git\n"
        "[branch \"\"]\n"
        "  merge = refs/heads/main\n";
    CHECK(validate_cstr(gitdoc, OPT_PRESET_GITCONFIG, &st) == ERR_OK);
    CHECK(st.sections == 3 && st.subsections == 2 && st.pairs == 3 && st.quoted_values == 1);

    CHECK(rhn_ini_cursor_init(&cur, OPT_PRESET_GITCONFIG) == ERR_OK);
    const uint8_t *gsrc = (const uint8_t *)gitdoc;
    size_t glen = strlen(gitdoc);

    CHECK(rhn_ini_pull_next(gsrc, glen, &cur, &ev) == ERR_OK && ev.kind == EV_SECTION && (ev.flags & EV_FLAG_HAS_SUBSECTION) == 0);
    CHECK(span_eq(gitdoc, ev.key_start, ev.key_len, "core"));

    CHECK(rhn_ini_pull_next(gsrc, glen, &cur, &ev) == ERR_OK && ev.kind == EV_KV && (ev.flags & (EV_FLAG_DOUBLE_QUOTED | EV_FLAG_HAS_ESCAPE)) == (EV_FLAG_DOUBLE_QUOTED | EV_FLAG_HAS_ESCAPE));
    CHECK(rhn_ini_unescape_value(gsrc + ev.val_start, ev.val_len, ev.flags, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_OK);
    CHECK(ulen == 13 && memcmp(out, "vim -u \"none\"", 13) == 0);

    CHECK(rhn_ini_pull_next(gsrc, glen, &cur, &ev) == ERR_OK && ev.kind == EV_SECTION);
    CHECK((ev.flags & (EV_FLAG_HAS_SUBSECTION | EV_FLAG_HAS_ESCAPE)) == (EV_FLAG_HAS_SUBSECTION | EV_FLAG_HAS_ESCAPE));
    CHECK(span_eq(gitdoc, ev.key_start, ev.key_len, "remote"));
    /* L2: passing ev.flags directly from EV_SECTION unescapes the subsection automatically */
    CHECK(rhn_ini_unescape_value(gsrc + ev.val_start, ev.val_len, ev.flags, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_OK);
    CHECK(ulen == 11 && memcmp(out, "origin\\main", 11) == 0);
    /* Explicit EV_FLAG_DOUBLE_QUOTED also works */
    CHECK(rhn_ini_unescape_value(gsrc + ev.val_start, ev.val_len, EV_FLAG_DOUBLE_QUOTED, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_OK);
    CHECK(ulen == 11 && memcmp(out, "origin\\main", 11) == 0);

    CHECK(rhn_ini_pull_next(gsrc, glen, &cur, &ev) == ERR_OK && ev.kind == EV_KV);
    CHECK(rhn_ini_pull_next(gsrc, glen, &cur, &ev) == ERR_OK && ev.kind == EV_SECTION && (ev.flags & EV_FLAG_HAS_SUBSECTION) != 0 && ev.val_len == 0);
    CHECK(rhn_ini_pull_next(gsrc, glen, &cur, &ev) == ERR_OK && ev.kind == EV_KV);
    CHECK(rhn_ini_pull_next(gsrc, glen, &cur, &ev) == ERR_EOF);

    /* Invalid gitconfig headers */
    CHECK(validate_cstr("[\"sub\"]\n", OPT_PRESET_GITCONFIG, NULL) == ERR_EMPTY_SECTION);
    CHECK(validate_cstr("[sec\"sub\"]\n", OPT_PRESET_GITCONFIG, NULL) == ERR_INVALID_SECTION);
    CHECK(validate_cstr("[sec name]\n", OPT_PRESET_GITCONFIG, NULL) == ERR_INVALID_SECTION);
    CHECK(validate_cstr("[sec \"a\" \"b\"]\n", OPT_PRESET_GITCONFIG, NULL) == ERR_INVALID_SECTION);
    CHECK(validate_cstr("[sec \"unclosed\n", OPT_PRESET_GITCONFIG, NULL) == ERR_UNCLOSED_QUOTE);
    CHECK(validate_cstr("[sec \"a\\x\"]\n", OPT_PRESET_GITCONFIG, NULL) == ERR_INVALID_ESCAPE);
    CHECK(validate_cstr("[sec \"a\"\n", OPT_PRESET_GITCONFIG, NULL) == ERR_UNCLOSED_SECTION);

    /* .env mode: UTF-8 BOM, export prefix, export as literal key, multiline quotes, ; preserved, # after ws */
    const char *envdoc =
        "\xEF\xBB\xBF"
        "# dotenv config\n"
        "export APP_ENV=production # inline comment\n"
        "export=literal_export_key\n"
        "export_dir=/tmp/out\n"
        "PATH=/a;/b;/c\n"
        "COLOR=#112233\n"
        "CERT=\"-----BEGIN-----\r\n"
        "line2\\t\\n\\r\\\\\\\"end\"\n"
        "RAW='line1\r\n"
        "\\n stays literal'\n";
    CHECK(validate_cstr(envdoc, OPT_PRESET_DOTENV, &st) == ERR_OK);
    CHECK(st.sections == 0 && st.pairs == 7 && st.exported_pairs == 1 && st.quoted_values == 2);

    CHECK(rhn_ini_cursor_init(&cur, OPT_PRESET_DOTENV) == ERR_OK);
    const uint8_t *esrc = (const uint8_t *)envdoc;
    size_t elen = strlen(envdoc);

    CHECK(rhn_ini_pull_next(esrc, elen, &cur, &ev) == ERR_OK && ev.kind == EV_KV && (ev.flags & EV_FLAG_EXPORTED) != 0);
    CHECK(span_eq(envdoc, ev.key_start, ev.key_len, "APP_ENV") && span_eq(envdoc, ev.val_start, ev.val_len, "production"));

    CHECK(rhn_ini_pull_next(esrc, elen, &cur, &ev) == ERR_OK && (ev.flags & EV_FLAG_EXPORTED) == 0);
    CHECK(span_eq(envdoc, ev.key_start, ev.key_len, "export") && span_eq(envdoc, ev.val_start, ev.val_len, "literal_export_key"));

    CHECK(rhn_ini_pull_next(esrc, elen, &cur, &ev) == ERR_OK && (ev.flags & EV_FLAG_EXPORTED) == 0);
    CHECK(span_eq(envdoc, ev.key_start, ev.key_len, "export_dir"));

    CHECK(rhn_ini_pull_next(esrc, elen, &cur, &ev) == ERR_OK && span_eq(envdoc, ev.val_start, ev.val_len, "/a;/b;/c"));
    CHECK(rhn_ini_pull_next(esrc, elen, &cur, &ev) == ERR_OK && span_eq(envdoc, ev.val_start, ev.val_len, "#112233"));

    /* Double-quoted multiline with raw CRLF + explicit escapes: default normalizes raw CRLF -> LF */
    CHECK(rhn_ini_pull_next(esrc, elen, &cur, &ev) == ERR_OK);
    CHECK((ev.flags & (EV_FLAG_DOUBLE_QUOTED | EV_FLAG_HAS_ESCAPE | EV_FLAG_HAS_CRLF)) == (EV_FLAG_DOUBLE_QUOTED | EV_FLAG_HAS_ESCAPE | EV_FLAG_HAS_CRLF));
    CHECK(rhn_ini_unescape_value(esrc + ev.val_start, ev.val_len, ev.flags, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_OK);
    const char *exp_lf = "-----BEGIN-----\nline2\t\n\r\\\"end";
    CHECK(ulen == strlen(exp_lf) && memcmp(out, exp_lf, ulen) == 0);
    CHECK(rhn_ini_unescape_value(esrc + ev.val_start, ev.val_len, ev.flags, UNESCAPE_PRESERVE_CRLF, out, sizeof(out), &ulen) == ERR_OK);
    const char *exp_crlf = "-----BEGIN-----\r\nline2\t\n\r\\\"end";
    CHECK(ulen == strlen(exp_crlf) && memcmp(out, exp_crlf, ulen) == 0);

    /* Single-quoted multiline literal */
    CHECK(rhn_ini_pull_next(esrc, elen, &cur, &ev) == ERR_OK);
    CHECK((ev.flags & (EV_FLAG_SINGLE_QUOTED | EV_FLAG_HAS_CRLF)) == (EV_FLAG_SINGLE_QUOTED | EV_FLAG_HAS_CRLF));
    CHECK(rhn_ini_unescape_value(esrc + ev.val_start, ev.val_len, ev.flags, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_OK);
    const char *exp_raw = "line1\n\\n stays literal";
    CHECK(ulen == strlen(exp_raw) && memcmp(out, exp_raw, ulen) == 0);
    CHECK(rhn_ini_pull_next(esrc, elen, &cur, &ev) == ERR_EOF);

    /* Sections rejected in .env preset; empty export rejected */
    CHECK(validate_cstr("[sec]\n", OPT_PRESET_DOTENV, NULL) == ERR_INVALID_SECTION);
    CHECK(validate_cstr("export = 1\n", OPT_PRESET_DOTENV, NULL) == ERR_EMPTY_KEY);
    CHECK(validate_cstr("export   \n", OPT_PRESET_DOTENV, NULL) == ERR_EMPTY_KEY);
    CHECK(validate_cstr("export # comment\n", OPT_PRESET_DOTENV, NULL) == ERR_EMPTY_KEY);
}

static void test_malformed_and_adversarial(void) {
    IniScanStats st;
    uint8_t out[64];
    size_t ulen = 0;

    /* Unclosed / empty / invalid sections */
    CHECK(validate_cstr("[unclosed", OPT_DEFAULT, &st) == ERR_UNCLOSED_SECTION && st.error_line == 1);
    CHECK(validate_cstr("[unclosed\nk=v\n", OPT_DEFAULT, &st) == ERR_UNCLOSED_SECTION && st.error_line == 1);
    CHECK(validate_cstr("[unclosed\r\n", OPT_DEFAULT, NULL) == ERR_UNCLOSED_SECTION);
    CHECK(validate_cstr("[]\n", OPT_DEFAULT, NULL) == ERR_EMPTY_SECTION);
    CHECK(validate_cstr("[   \t ]\n", OPT_DEFAULT, NULL) == ERR_EMPTY_SECTION);
    CHECK(validate_cstr("[[nested]]\n", OPT_DEFAULT, NULL) == ERR_INVALID_SECTION);
    CHECK(validate_cstr("[sec] junk\n", OPT_DEFAULT, &st) == ERR_TRAILING_GARBAGE && st.error_offset == 6);

    /* Empty keys & missing delimiters */
    CHECK(validate_cstr("= val\n", OPT_DEFAULT, NULL) == ERR_EMPTY_KEY);
    CHECK(validate_cstr("   = val\n", OPT_DEFAULT, NULL) == ERR_EMPTY_KEY);
    CHECK(validate_cstr(": val\n", OPT_ALLOW_COLON, NULL) == ERR_EMPTY_KEY);
    CHECK(validate_cstr("just_a_key\n", OPT_DEFAULT, &st) == ERR_MISSING_DELIM && st.error_line == 1);
    CHECK(validate_cstr("a = 1\nno_delim_line\n", OPT_DEFAULT, &st) == ERR_MISSING_DELIM && st.error_line == 2);

    /* Unclosed quotes, raw newlines in single-line quotes, invalid escapes, trailing garbage */
    CHECK(validate_cstr("a = \"unclosed", OPT_DEFAULT, NULL) == ERR_UNCLOSED_QUOTE);
    CHECK(validate_cstr("a = 'unclosed", OPT_DEFAULT, NULL) == ERR_UNCLOSED_QUOTE);
    CHECK(validate_cstr("a = \"line1\nline2\"\n", OPT_DEFAULT, NULL) == ERR_UNCLOSED_QUOTE);
    CHECK(validate_cstr("a = 'line1\r\nline2'\n", OPT_DEFAULT, NULL) == ERR_UNCLOSED_QUOTE);
    CHECK(validate_cstr("a = \"bad\\x\"\n", OPT_DEFAULT, NULL) == ERR_INVALID_ESCAPE);
    CHECK(validate_cstr("a = \"bad\\0\"\n", OPT_DEFAULT, NULL) == ERR_INVALID_ESCAPE);
    CHECK(validate_cstr("a = \"trail\\", OPT_DEFAULT, NULL) == ERR_INVALID_ESCAPE);
    CHECK(validate_cstr("a = \"ok\" junk\n", OPT_DEFAULT, NULL) == ERR_TRAILING_GARBAGE);
    CHECK(validate_cstr("a = 'ok' junk\n", OPT_DEFAULT, NULL) == ERR_TRAILING_GARBAGE);

    /* Bare CR rejected everywhere: blank line, comment, section, key, unquoted val, quoted val, multiline */
    CHECK(validate_cstr("a = 1\rb = 2\n", OPT_DEFAULT, &st) == ERR_BARE_CR && st.error_offset == 5);
    CHECK(validate_cstr("\r", OPT_DEFAULT, NULL) == ERR_BARE_CR);
    CHECK(validate_cstr("# comment\rnext\n", OPT_DEFAULT, NULL) == ERR_BARE_CR);
    CHECK(validate_cstr("[sec\r]\n", OPT_DEFAULT, NULL) == ERR_BARE_CR);
    CHECK(validate_cstr("[sec]\r", OPT_DEFAULT, NULL) == ERR_BARE_CR);
    CHECK(validate_cstr("key\r= 1\n", OPT_DEFAULT, NULL) == ERR_BARE_CR);
    CHECK(validate_cstr("a = \"hi\r\"\n", OPT_MULTILINE_QUOTED, NULL) == ERR_BARE_CR);
    CHECK(validate_cstr("a = 'hi\r'\n", OPT_MULTILINE_QUOTED, NULL) == ERR_BARE_CR);
    CHECK(validate_cstr("a = \"hi\\\r\"\n", OPT_DEFAULT, NULL) == ERR_BARE_CR);
    CHECK(validate_cstr("a = 1 # c\r", OPT_INLINE_COMMENTS, NULL) == ERR_BARE_CR);

    /* NUL bytes rejected everywhere */
    {
        const uint8_t n1[] = { 0x00 };
        const uint8_t n2[] = { '#', ' ', 0x00, '\n' };
        const uint8_t n3[] = { '[', 'a', 0x00, ']', '\n' };
        const uint8_t n4[] = { 'k', 0x00, '=', '1', '\n' };
        const uint8_t n5[] = { 'k', '=', 'a', 0x00, 'b', '\n' };
        const uint8_t n6[] = { 'k', '=', '"', 0x00, '"', '\n' };
        const uint8_t n7[] = { 'k', '=', '\'', 0x00, '\'', '\n' };
        const uint8_t n8[] = { 'k', '=', '"', '\\', 0x00, '"', '\n' };
        const uint8_t n9[] = { 'k', '=', '1', ' ', '#', 0x00, '\n' };
        CHECK(rhn_ini_validate(n1, sizeof(n1), OPT_DEFAULT, &st) == ERR_NUL_BYTE);
        CHECK(rhn_ini_validate(n2, sizeof(n2), OPT_DEFAULT, &st) == ERR_NUL_BYTE);
        CHECK(rhn_ini_validate(n3, sizeof(n3), OPT_DEFAULT, &st) == ERR_NUL_BYTE);
        CHECK(rhn_ini_validate(n4, sizeof(n4), OPT_DEFAULT, &st) == ERR_NUL_BYTE);
        CHECK(rhn_ini_validate(n5, sizeof(n5), OPT_DEFAULT, &st) == ERR_NUL_BYTE);
        CHECK(rhn_ini_validate(n6, sizeof(n6), OPT_DEFAULT, &st) == ERR_NUL_BYTE);
        CHECK(rhn_ini_validate(n7, sizeof(n7), OPT_DEFAULT, &st) == ERR_NUL_BYTE);
        CHECK(rhn_ini_validate(n8, sizeof(n8), OPT_DEFAULT, &st) == ERR_NUL_BYTE);
        CHECK(rhn_ini_validate(n9, sizeof(n9), OPT_INLINE_COMMENTS, &st) == ERR_NUL_BYTE);
    }

    /* Line numbers for errors occurring AFTER multiline quoted values (LF & CRLF) */
    CHECK(validate_cstr("a = \"l1\nl2\nl3\"\nbad_line\n", OPT_MULTILINE_QUOTED, &st) == ERR_MISSING_DELIM);
    CHECK(st.error_line == 4 && st.lines == 4);
    CHECK(validate_cstr("a = 'l1\r\nl2'\r\n[unclosed\r\n", OPT_MULTILINE_QUOTED, &st) == ERR_UNCLOSED_SECTION);
    CHECK(st.error_line == 3 && st.lines == 3);

    /* Standalone unescape_value edge cases */
    CHECK(rhn_ini_unescape_value((const uint8_t *)"abc", 3, 0, UNESCAPE_NONE, out, 2, &ulen) == ERR_BUFFER_TOO_SMALL && ulen == 0);
    CHECK(rhn_ini_unescape_value((const uint8_t *)"a\"b", 3, EV_FLAG_DOUBLE_QUOTED, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_UNCLOSED_QUOTE);
    CHECK(rhn_ini_unescape_value((const uint8_t *)"a'b", 3, EV_FLAG_SINGLE_QUOTED, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_UNCLOSED_QUOTE);
    CHECK(rhn_ini_unescape_value((const uint8_t *)"a\\x", 3, EV_FLAG_DOUBLE_QUOTED, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_INVALID_ESCAPE);
    CHECK(rhn_ini_unescape_value((const uint8_t *)"a\rb", 3, EV_FLAG_DOUBLE_QUOTED, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_BARE_CR);
    CHECK(rhn_ini_unescape_value((const uint8_t *)"a\nb", 3, 0, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_INVALID_ARG);
    CHECK(rhn_ini_unescape_value((const uint8_t *)"a", 1, EV_FLAG_SINGLE_QUOTED | EV_FLAG_DOUBLE_QUOTED, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_INVALID_ARG);
    CHECK(rhn_ini_unescape_value((const uint8_t *)"a", 1, EV_FLAG_SINGLE_QUOTED | EV_FLAG_HAS_SUBSECTION, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_INVALID_ARG);
    CHECK(rhn_ini_unescape_value((const uint8_t *)"a", 1, EV_FLAG_HAS_ESCAPE, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_INVALID_ARG);
    CHECK(rhn_ini_unescape_value((const uint8_t *)"a", 1, EV_FLAG_DOUBLE_QUOTED, 99, out, sizeof(out), &ulen) == ERR_INVALID_ARG);
    {
        const uint8_t nul_v[2] = { 'a', 0x00 };
        CHECK(rhn_ini_unescape_value(nul_v, 2, 0, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_NUL_BYTE);
        CHECK(rhn_ini_unescape_value(nul_v, 2, EV_FLAG_DOUBLE_QUOTED, UNESCAPE_NONE, out, sizeof(out), &ulen) == ERR_NUL_BYTE);
    }
}

static void test_writer_and_roundtrips(void) {
    uint8_t buf[2048];
    uint8_t unesc[512];
    size_t ulen = 0;
    IniWriter w;
    IniCursor cur;
    IniEvent ev;

    /* 1. Standard INI + gitconfig subsection round-trip across tricky values */
    const struct {
        const char *key;
        const char *val;
    } cases[] = {
        { "plain",      "hello_world" },
        { "empty",      "" },
        { "lead_ws",    "  leading" },
        { "trail_ws",   "trailing  " },
        { "tab_val",    "a\tb" },
        { "newlines",   "line1\nline2\r\nline3\rraw" },
        { "quotes",     "say \"hi\" and 'bye' \\ ok" },
        { "comments",   "val # hash ; semi" },
        { "hash_only",  "#ff00aa" },
        { "semi_only",  "a;b;c" }
    };

    /* Exhaustive round-trip across ALL 32 WOPT_* masks (0..31) with matching reader options */
    for (uint32_t wo = 0; wo < 32u; wo++) {
        uint32_t ro = OPT_ALLOW_SUBSECTION | OPT_INLINE_COMMENTS
                    | ((wo & WOPT_COLON_DELIM) ? OPT_ALLOW_COLON : 0u)
                    | ((wo & WOPT_EXPORT) ? OPT_ALLOW_EXPORT : 0u)
                    | (((wo & WOPT_COMPACT_DELIM) || (wo & WOPT_ALWAYS_QUOTE)) ? OPT_PRESERVE_WS : 0u);
        CHECK(rhn_ini_writer_init(&w, wo) == ERR_OK);
        CHECK(rhn_ini_writer_write_comment(&w, buf, sizeof(buf), (const uint8_t *)"generated", 9, '#') == ERR_OK);
        CHECK(rhn_ini_writer_write_comment(&w, buf, sizeof(buf), NULL, 0, ';') == ERR_OK);
        CHECK(rhn_ini_writer_write_subsection(&w, buf, sizeof(buf),
              (const uint8_t *)"remote", 6,
              (const uint8_t *)"origin \"a\\b\"\n\t", 14) == ERR_OK);
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            CHECK(rhn_ini_writer_write_kv(&w, buf, sizeof(buf),
                  (const uint8_t *)cases[i].key, strlen(cases[i].key),
                  (const uint8_t *)cases[i].val, strlen(cases[i].val)) == ERR_OK);
        }
        CHECK(rhn_ini_writer_write_blank_line(&w, buf, sizeof(buf)) == ERR_OK);
        CHECK(rhn_ini_writer_write_section(&w, buf, sizeof(buf), (const uint8_t *)"tail", 4) == ERR_OK);

        /* Parse back and verify exact losslessness */
        CHECK(rhn_ini_cursor_init(&cur, ro) == ERR_OK);
        CHECK(rhn_ini_pull_next(buf, w.pos, &cur, &ev) == ERR_OK && ev.kind == EV_SECTION);
        CHECK((ev.flags & EV_FLAG_HAS_SUBSECTION) != 0);
        CHECK(ev.key_len == 6 && memcmp(buf + ev.key_start, "remote", 6) == 0);
        CHECK(rhn_ini_unescape_value(buf + ev.val_start, ev.val_len, ev.flags, UNESCAPE_NONE, unesc, sizeof(unesc), &ulen) == ERR_OK);
        CHECK(ulen == 14 && memcmp(unesc, "origin \"a\\b\"\n\t", 14) == 0);

        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            CHECK(rhn_ini_pull_next(buf, w.pos, &cur, &ev) == ERR_OK && ev.kind == EV_KV);
            CHECK(((ev.flags & EV_FLAG_EXPORTED) != 0) == ((wo & WOPT_EXPORT) != 0));
            CHECK(ev.key_len == strlen(cases[i].key) && memcmp(buf + ev.key_start, cases[i].key, ev.key_len) == 0);
            CHECK(rhn_ini_unescape_value(buf + ev.val_start, ev.val_len, ev.flags, UNESCAPE_NONE, unesc, sizeof(unesc), &ulen) == ERR_OK);
            CHECK(ulen == strlen(cases[i].val) && (ulen == 0 || memcmp(unesc, cases[i].val, ulen) == 0));
        }
        CHECK(rhn_ini_pull_next(buf, w.pos, &cur, &ev) == ERR_OK && ev.kind == EV_SECTION);
        CHECK(ev.key_len == 4 && memcmp(buf + ev.key_start, "tail", 4) == 0);
        CHECK(rhn_ini_pull_next(buf, w.pos, &cur, &ev) == ERR_EOF);
    }

    /* 2. .env export writer -> OPT_PRESET_DOTENV round-trip (including literal key "export") */
    CHECK(rhn_ini_writer_init(&w, WOPT_EXPORT | WOPT_COMPACT_DELIM) == ERR_OK);
    CHECK(rhn_ini_writer_write_kv(&w, buf, sizeof(buf), (const uint8_t *)"DB_URL", 6, (const uint8_t *)"postgres://u:p@h/db?a=1#f", 25) == ERR_OK);
    CHECK(rhn_ini_writer_write_kv(&w, buf, sizeof(buf), (const uint8_t *)"EMPTY", 5, (const uint8_t *)"", 0) == ERR_OK);
    CHECK(rhn_ini_writer_write_kv(&w, buf, sizeof(buf), (const uint8_t *)"export", 6, (const uint8_t *)"ok", 2) == ERR_OK);
    CHECK(rhn_ini_cursor_init(&cur, OPT_PRESET_DOTENV) == ERR_OK);
    CHECK(rhn_ini_pull_next(buf, w.pos, &cur, &ev) == ERR_OK && (ev.flags & EV_FLAG_EXPORTED) != 0);
    CHECK(rhn_ini_unescape_value(buf + ev.val_start, ev.val_len, ev.flags, UNESCAPE_NONE, unesc, sizeof(unesc), &ulen) == ERR_OK);
    CHECK(ulen == 25 && memcmp(unesc, "postgres://u:p@h/db?a=1#f", 25) == 0);
    CHECK(rhn_ini_pull_next(buf, w.pos, &cur, &ev) == ERR_OK && (ev.flags & EV_FLAG_EXPORTED) != 0 && ev.val_len == 0);
    CHECK(rhn_ini_pull_next(buf, w.pos, &cur, &ev) == ERR_OK && (ev.flags & EV_FLAG_EXPORTED) != 0 && ev.key_len == 6 && memcmp(buf + ev.key_start, "export", 6) == 0);
    CHECK(rhn_ini_pull_next(buf, w.pos, &cur, &ev) == ERR_EOF);

    /* Literal key "export" also round-trips cleanly with WOPT_COMPACT_DELIM (no WOPT_EXPORT) */
    CHECK(rhn_ini_writer_init(&w, WOPT_COMPACT_DELIM) == ERR_OK);
    CHECK(rhn_ini_writer_write_kv(&w, buf, sizeof(buf), (const uint8_t *)"export", 6, (const uint8_t *)"val", 3) == ERR_OK);
    CHECK(rhn_ini_cursor_init(&cur, OPT_PRESET_DOTENV) == ERR_OK);
    CHECK(rhn_ini_pull_next(buf, w.pos, &cur, &ev) == ERR_OK && (ev.flags & EV_FLAG_EXPORTED) == 0);
    CHECK(ev.key_len == 6 && memcmp(buf + ev.key_start, "export", 6) == 0 && ev.val_len == 3 && memcmp(buf + ev.val_start, "val", 3) == 0);

    /* 3. Exact-fit AND 1-byte-short atomic capacity checks for ALL 5 writer_write_* functions,
     * verifying EVERY byte of the sentinel buffer remains untouched on ERR_BUFFER_TOO_SMALL */
    {
        uint8_t small[32];
        uint8_t sentinel[32];
        memset(sentinel, 0xCC, sizeof(sentinel));

        /* write_section: "[core]\n" = 7 bytes */
        memset(small, 0xCC, sizeof(small));
        CHECK(rhn_ini_writer_init(&w, WOPT_DEFAULT) == ERR_OK);
        CHECK(rhn_ini_writer_write_section(&w, small, 6, (const uint8_t *)"core", 4) == ERR_BUFFER_TOO_SMALL);
        CHECK(w.pos == 0 && memcmp(small, sentinel, sizeof(small)) == 0);
        CHECK(rhn_ini_writer_write_section(&w, small, 7, (const uint8_t *)"core", 4) == ERR_OK);
        CHECK(w.pos == 7 && memcmp(small, "[core]\n", 7) == 0 && small[7] == 0xCC);

        /* write_subsection: "[sec \"sub\\\"x\"]\n" = 15 bytes */
        memset(small, 0xCC, sizeof(small));
        CHECK(rhn_ini_writer_init(&w, WOPT_DEFAULT) == ERR_OK);
        CHECK(rhn_ini_writer_write_subsection(&w, small, 14, (const uint8_t *)"sec", 3, (const uint8_t *)"sub\"x", 5) == ERR_BUFFER_TOO_SMALL);
        CHECK(w.pos == 0 && memcmp(small, sentinel, sizeof(small)) == 0);
        CHECK(rhn_ini_writer_write_subsection(&w, small, 15, (const uint8_t *)"sec", 3, (const uint8_t *)"sub\"x", 5) == ERR_OK);
        CHECK(w.pos == 15 && memcmp(small, "[sec \"sub\\\"x\"]\n", 15) == 0 && small[15] == 0xCC);

        /* write_kv (unquoted): "k = v\n" = 6 bytes */
        memset(small, 0xCC, sizeof(small));
        CHECK(rhn_ini_writer_init(&w, WOPT_DEFAULT) == ERR_OK);
        CHECK(rhn_ini_writer_write_kv(&w, small, 5, (const uint8_t *)"k", 1, (const uint8_t *)"v", 1) == ERR_BUFFER_TOO_SMALL);
        CHECK(w.pos == 0 && memcmp(small, sentinel, sizeof(small)) == 0);
        CHECK(rhn_ini_writer_write_kv(&w, small, 6, (const uint8_t *)"k", 1, (const uint8_t *)"v", 1) == ERR_OK);
        CHECK(w.pos == 6 && memcmp(small, "k = v\n", 6) == 0 && small[6] == 0xCC);

        /* write_kv (quoted + escaped): "k = \"a\\n#\"\n" = 11 bytes */
        memset(small, 0xCC, sizeof(small));
        CHECK(rhn_ini_writer_init(&w, WOPT_DEFAULT) == ERR_OK);
        CHECK(rhn_ini_writer_write_kv(&w, small, 10, (const uint8_t *)"k", 1, (const uint8_t *)"a\n#", 3) == ERR_BUFFER_TOO_SMALL);
        CHECK(w.pos == 0 && memcmp(small, sentinel, sizeof(small)) == 0);
        CHECK(rhn_ini_writer_write_kv(&w, small, 11, (const uint8_t *)"k", 1, (const uint8_t *)"a\n#", 3) == ERR_OK);
        CHECK(w.pos == 11 && memcmp(small, "k = \"a\\n#\"\n", 11) == 0 && small[11] == 0xCC);

        /* write_comment (non-empty "# hi\n" = 5, empty ";\n" = 2) */
        memset(small, 0xCC, sizeof(small));
        CHECK(rhn_ini_writer_init(&w, WOPT_DEFAULT) == ERR_OK);
        CHECK(rhn_ini_writer_write_comment(&w, small, 4, (const uint8_t *)"hi", 2, '#') == ERR_BUFFER_TOO_SMALL);
        CHECK(w.pos == 0 && memcmp(small, sentinel, sizeof(small)) == 0);
        CHECK(rhn_ini_writer_write_comment(&w, small, 5, (const uint8_t *)"hi", 2, '#') == ERR_OK);
        CHECK(w.pos == 5 && memcmp(small, "# hi\n", 5) == 0 && small[5] == 0xCC);

        memset(small, 0xCC, sizeof(small));
        CHECK(rhn_ini_writer_init(&w, WOPT_DEFAULT) == ERR_OK);
        CHECK(rhn_ini_writer_write_comment(&w, small, 1, NULL, 0, ';') == ERR_BUFFER_TOO_SMALL);
        CHECK(w.pos == 0 && memcmp(small, sentinel, sizeof(small)) == 0);
        CHECK(rhn_ini_writer_write_comment(&w, small, 2, NULL, 0, ';') == ERR_OK);
        CHECK(w.pos == 2 && memcmp(small, ";\n", 2) == 0 && small[2] == 0xCC);

        /* write_blank_line (CRLF "\r\n" = 2 bytes) */
        memset(small, 0xCC, sizeof(small));
        CHECK(rhn_ini_writer_init(&w, WOPT_CRLF) == ERR_OK);
        CHECK(rhn_ini_writer_write_blank_line(&w, small, 1) == ERR_BUFFER_TOO_SMALL);
        CHECK(w.pos == 0 && memcmp(small, sentinel, sizeof(small)) == 0);
        CHECK(rhn_ini_writer_write_blank_line(&w, small, 2) == ERR_OK);
        CHECK(w.pos == 2 && memcmp(small, "\r\n", 2) == 0 && small[2] == 0xCC);

        /* w.pos > dst_len rejected across all 5 writer_write_* functions */
        CHECK(rhn_ini_writer_init(&w, WOPT_DEFAULT) == ERR_OK);
        w.pos = 100;
        CHECK(rhn_ini_writer_write_section(&w, small, sizeof(small), (const uint8_t *)"a", 1) == ERR_INVALID_ARG);
        CHECK(rhn_ini_writer_write_subsection(&w, small, sizeof(small), (const uint8_t *)"a", 1, (const uint8_t *)"b", 1) == ERR_INVALID_ARG);
        CHECK(rhn_ini_writer_write_kv(&w, small, sizeof(small), (const uint8_t *)"a", 1, (const uint8_t *)"b", 1) == ERR_INVALID_ARG);
        CHECK(rhn_ini_writer_write_comment(&w, small, sizeof(small), (const uint8_t *)"a", 1, '#') == ERR_INVALID_ARG);
        CHECK(rhn_ini_writer_write_blank_line(&w, small, sizeof(small)) == ERR_INVALID_ARG);
    }

    /* 4. Writer invalid argument, cross-mode key hardening (H2/L3), & NUL rejections (atomic) */
    CHECK(rhn_ini_writer_init(&w, WOPT_DEFAULT) == ERR_OK);
    CHECK(rhn_ini_writer_write_section(&w, buf, sizeof(buf), (const uint8_t *)"", 0) == ERR_INVALID_ARG);
    CHECK(rhn_ini_writer_write_section(&w, buf, sizeof(buf), (const uint8_t *)" a", 2) == ERR_INVALID_ARG);
    CHECK(rhn_ini_writer_write_section(&w, buf, sizeof(buf), (const uint8_t *)"a]b", 3) == ERR_INVALID_ARG);
    CHECK(rhn_ini_writer_write_section(&w, buf, sizeof(buf), (const uint8_t *)"a\nb", 3) == ERR_INVALID_ARG);
    CHECK(rhn_ini_writer_write_section(&w, buf, sizeof(buf), (const uint8_t *)"\xEF\xBB\xBFs", 4) == ERR_INVALID_ARG);
    CHECK(rhn_ini_writer_write_subsection(&w, buf, sizeof(buf), (const uint8_t *)"a b", 3, (const uint8_t *)"s", 1) == ERR_INVALID_ARG);
    CHECK(rhn_ini_writer_write_kv(&w, buf, sizeof(buf), (const uint8_t *)"", 0, (const uint8_t *)"v", 1) == ERR_INVALID_ARG);
    CHECK(rhn_ini_writer_write_kv(&w, buf, sizeof(buf), (const uint8_t *)"k=1", 3, (const uint8_t *)"v", 1) == ERR_INVALID_ARG);
    CHECK(rhn_ini_writer_write_kv(&w, buf, sizeof(buf), (const uint8_t *)"a:b", 3, (const uint8_t *)"v", 1) == ERR_INVALID_ARG);
    CHECK(rhn_ini_writer_write_kv(&w, buf, sizeof(buf), (const uint8_t *)"a#b", 3, (const uint8_t *)"v", 1) == ERR_INVALID_ARG);
    CHECK(rhn_ini_writer_write_kv(&w, buf, sizeof(buf), (const uint8_t *)"a;b", 3, (const uint8_t *)"v", 1) == ERR_INVALID_ARG);
    CHECK(rhn_ini_writer_write_kv(&w, buf, sizeof(buf), (const uint8_t *)"export FOO", 10, (const uint8_t *)"v", 1) == ERR_INVALID_ARG);
    CHECK(rhn_ini_writer_write_kv(&w, buf, sizeof(buf), (const uint8_t *)"export", 6, (const uint8_t *)"v", 1) == ERR_INVALID_ARG);
    CHECK(rhn_ini_writer_write_kv(&w, buf, sizeof(buf), (const uint8_t *)"\xEF\xBB\xBFk", 4, (const uint8_t *)"v", 1) == ERR_INVALID_ARG);
    CHECK(rhn_ini_writer_write_kv(&w, buf, sizeof(buf), (const uint8_t *)"#k", 2, (const uint8_t *)"v", 1) == ERR_INVALID_ARG);
    CHECK(rhn_ini_writer_write_kv(&w, buf, sizeof(buf), (const uint8_t *)"[k", 2, (const uint8_t *)"v", 1) == ERR_INVALID_ARG);
    CHECK(rhn_ini_writer_write_comment(&w, buf, sizeof(buf), (const uint8_t *)"a\nb", 3, '#') == ERR_INVALID_ARG);
    CHECK(rhn_ini_writer_write_comment(&w, buf, sizeof(buf), (const uint8_t *)"ok", 2, '/') == ERR_INVALID_ARG);
    {
        const uint8_t with_nul[2] = { 'a', 0x00 };
        CHECK(rhn_ini_writer_write_section(&w, buf, sizeof(buf), with_nul, 2) == ERR_NUL_BYTE);
        CHECK(rhn_ini_writer_write_subsection(&w, buf, sizeof(buf), (const uint8_t *)"s", 1, with_nul, 2) == ERR_NUL_BYTE);
        CHECK(rhn_ini_writer_write_kv(&w, buf, sizeof(buf), with_nul, 2, (const uint8_t *)"v", 1) == ERR_NUL_BYTE);
        CHECK(rhn_ini_writer_write_kv(&w, buf, sizeof(buf), (const uint8_t *)"k", 1, with_nul, 2) == ERR_NUL_BYTE);
        CHECK(rhn_ini_writer_write_comment(&w, buf, sizeof(buf), with_nul, 2, '#') == ERR_NUL_BYTE);
    }
    CHECK(w.pos == 0);
}

static void test_checked_exports_and_defensive_state(void) {
    IniCursor cur;
    IniEvent ev;
    IniScanStats st;
    IniWriter w;
    memset(&cur, 0xAA, sizeof(cur));
    memset(&ev, 0xAA, sizeof(ev));
    memset(&st, 0xAA, sizeof(st));
    memset(&w, 0xAA, sizeof(w));

    uint8_t buf[256];
    uint8_t dst[64];
    size_t ulen = 0;
    uint32_t rc = 999;

    /* Happy path across ALL 10 *_checked wrappers */
    CHECK(rhn_ini_writer_init_checked(&w, WOPT_DEFAULT, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_ini_writer_write_comment_checked(&w, buf, sizeof(buf), (const uint8_t *)"hi", 2, '#', &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_ini_writer_write_section_checked(&w, buf, sizeof(buf), (const uint8_t *)"s", 1, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_ini_writer_write_subsection_checked(&w, buf, sizeof(buf), (const uint8_t *)"r", 1, (const uint8_t *)"u", 1, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_ini_writer_write_kv_checked(&w, buf, sizeof(buf), (const uint8_t *)"k", 1, (const uint8_t *)"v\n1", 3, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_ini_writer_write_blank_line_checked(&w, buf, sizeof(buf), &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);

    CHECK(rhn_ini_validate_checked(buf, w.pos, OPT_PRESET_GITCONFIG, &st, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_ini_cursor_init_checked(&cur, OPT_PRESET_GITCONFIG, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_ini_pull_next_checked(buf, w.pos, &cur, &ev, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && ev.kind == EV_SECTION);
    CHECK(rhn_ini_pull_next_checked(buf, w.pos, &cur, &ev, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && ev.kind == EV_SECTION);
    CHECK(rhn_ini_pull_next_checked(buf, w.pos, &cur, &ev, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && ev.kind == EV_KV);
    CHECK(rhn_ini_unescape_value_checked(buf + ev.val_start, ev.val_len, ev.flags, UNESCAPE_NONE, dst, sizeof(dst), &ulen, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(ulen == 3 && memcmp(dst, "v\n1", 3) == 0);
    CHECK(rhn_ini_pull_next_checked(buf, w.pos, &cur, &ev, &rc) == RHENIUM_CHECKED_OK && rc == ERR_EOF);

    /* (NULL, 0) empty slices accepted */
    CHECK(rhn_ini_validate_checked(NULL, 0, OPT_DEFAULT, &st, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_ini_unescape_value_checked(NULL, 0, EV_FLAG_DOUBLE_QUOTED, UNESCAPE_NONE, NULL, 0, &ulen, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && ulen == 0);

    /* Null pointer, overlap, and misalignment rejection */
    CHECK(rhn_ini_cursor_init_checked(NULL, OPT_DEFAULT, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_ini_cursor_init_checked(&cur, OPT_DEFAULT, NULL) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_ini_pull_next_checked(NULL, 1, &cur, &ev, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_ini_pull_next_checked(buf, 1, NULL, &ev, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_ini_pull_next_checked(buf, 1, &cur, NULL, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_ini_pull_next_checked(buf, 1, &cur, &ev, NULL) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_ini_validate_checked(NULL, 1, OPT_DEFAULT, &st, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_ini_validate_checked(buf, 1, OPT_DEFAULT, NULL, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_ini_unescape_value_checked(NULL, 1, 0, UNESCAPE_NONE, dst, sizeof(dst), &ulen, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_ini_unescape_value_checked(dst, 4, 0, UNESCAPE_NONE, dst + 2, 4, &ulen, &rc) == RHENIUM_CHECKED_ERR_OVERLAP);
    CHECK(rhn_ini_writer_init_checked(NULL, WOPT_DEFAULT, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_ini_writer_write_kv_checked(&w, buf, sizeof(buf), buf, 2, (const uint8_t *)"v", 1, &rc) == RHENIUM_CHECKED_ERR_OVERLAP);
    {
        _Alignas(IniCursor) uint8_t raw_unaligned[sizeof(IniCursor) + 8];
        IniCursor *bad_cur = (IniCursor *)(raw_unaligned + 1);
        CHECK(rhn_ini_cursor_init_checked(bad_cur, OPT_DEFAULT, &rc) == RHENIUM_CHECKED_ERR_MISALIGNED);
    }

    /* Bad option masks, mutually exclusive inline comment flags, corrupted cursors/writers */
    CHECK(rhn_ini_cursor_init(&cur, 0xFFFFu) == ERR_INVALID_ARG);
    CHECK(rhn_ini_cursor_init(&cur, OPT_INLINE_COMMENTS | OPT_INLINE_COMMENTS_WS) == ERR_INVALID_ARG);
    CHECK(rhn_ini_writer_init(&w, 0xFFFFu) == ERR_INVALID_ARG);

    /* L11: Oversized buffer check using a real 256 MiB + 1 allocation (satisfies slice contract) */
    {
        uint8_t *big = (uint8_t *)malloc(268435457u);
        if (big != NULL) {
            CHECK(rhn_ini_validate_checked(big, 268435457u, OPT_DEFAULT, &st, &rc) == RHENIUM_CHECKED_OK && rc == ERR_INVALID_ARG);
            CHECK(rhn_ini_validate(big, 268435457u, OPT_DEFAULT, &st) == ERR_INVALID_ARG);
            CHECK(rhn_ini_cursor_init(&cur, OPT_DEFAULT) == ERR_OK);
            CHECK(rhn_ini_pull_next((const uint8_t *)"[]\n", 3, &cur, &ev) == ERR_EMPTY_SECTION);
            /* Sticky error preserved even if oversized src_len is later passed */
            CHECK(rhn_ini_pull_next_checked(big, 268435457u, &cur, &ev, &rc) == RHENIUM_CHECKED_OK && rc == ERR_EMPTY_SECTION);
            free(big);
        } else {
            fprintf(stderr, "NOTE: skipped 256 MiB+1 oversized-slice checks (malloc failed)\n");
        }
    }

    /* Corrupted cur.err == ERR_EOF or out-of-range coerced to ERR_INVALID_ARG */
    CHECK(rhn_ini_cursor_init(&cur, OPT_DEFAULT) == ERR_OK);
    cur.err = ERR_EOF;
    CHECK(rhn_ini_pull_next(buf, 1, &cur, &ev) == ERR_INVALID_ARG && cur.err == ERR_INVALID_ARG);

    CHECK(rhn_ini_cursor_init(&cur, OPT_DEFAULT) == ERR_OK);
    cur.err = 999u;
    CHECK(rhn_ini_pull_next(buf, 1, &cur, &ev) == ERR_INVALID_ARG && cur.err == ERR_INVALID_ARG);

    /* L4: Corrupted cur.line == 0 or started == 0 with pos > 0 rejected */
    CHECK(rhn_ini_cursor_init(&cur, OPT_DEFAULT) == ERR_OK);
    cur.line = 0;
    CHECK(rhn_ini_pull_next(buf, 1, &cur, &ev) == ERR_INVALID_ARG && cur.err == ERR_INVALID_ARG);

    CHECK(rhn_ini_cursor_init(&cur, OPT_DEFAULT) == ERR_OK);
    cur.started = 0;
    cur.pos = 1;
    CHECK(rhn_ini_pull_next(buf, 4, &cur, &ev) == ERR_INVALID_ARG && cur.err == ERR_INVALID_ARG);

    /* Uninitialized cursor / writer rejected */
    memset(&cur, 0, sizeof(cur));
    CHECK(rhn_ini_pull_next(buf, 1, &cur, &ev) == ERR_INVALID_ARG);
    memset(&w, 0, sizeof(w));
    CHECK(rhn_ini_writer_write_blank_line(&w, buf, sizeof(buf)) == ERR_INVALID_ARG);
}

int main(void) {
    test_standard_ini_and_comments();
    test_gitconfig_and_dotenv_modes();
    test_malformed_and_adversarial();
    test_writer_and_roundtrips();
    test_checked_exports_and_defensive_state();

    printf("PASS: ini.parser full INI + .env + gitconfig + writer round-trip + --checked-exports suite (%" PRIu64 " assertions, 0 failures)\n",
           g_checks);
    return 0;
}
