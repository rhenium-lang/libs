// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <stdalign.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "semver_v2.h"

#define ERR_OK               0
#define ERR_INVALID_ARG     -1
#define ERR_INVALID_SYNTAX  -2
#define ERR_OVERFLOW        -3
#define ERR_BUFFER_TOO_SMALL -4

#define MAX_VERSION_LEN ((size_t)4096u)
#define MAX_REQ_LEN     ((size_t)16384u)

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

static int32_t parse_s(const char *s, SemVer *v) {
    return rhn_semver_parse((const uint8_t *)s, strlen(s), v);
}

static int32_t cmp_s(const char *a, const char *b, int32_t *out_cmp) {
    return rhn_semver_cmp((const uint8_t *)a, strlen(a), (const uint8_t *)b, strlen(b), out_cmp);
}

static int32_t cmp_full_s(const char *a, const char *b, int32_t *out_cmp) {
    return rhn_semver_cmp_full((const uint8_t *)a, strlen(a), (const uint8_t *)b, strlen(b), out_cmp);
}

static int32_t match_s(const char *ver, const char *req, int32_t *out_m) {
    return rhn_semver_matches_req((const uint8_t *)ver, strlen(ver), (const uint8_t *)req, strlen(req), out_m);
}

// ============================================================================
// 1. Strict SemVer 2.0.0 Parser & Validator Tests
// ============================================================================

static void test_parse_and_validate(void) {
    int before = g_failures;

    static const struct {
        const char *str;
        uint64_t maj;
        uint64_t min;
        uint64_t pat;
        const char *pre;
        const char *bld;
    } valid_cases[] = {
        {"0.0.0", 0, 0, 0, "", ""},
        {"0.0.4", 0, 0, 4, "", ""},
        {"1.2.3", 1, 2, 3, "", ""},
        {"10.20.30", 10, 20, 30, "", ""},
        {"1.1.2-prerelease+meta", 1, 1, 2, "prerelease", "meta"},
        {"1.1.2+meta", 1, 1, 2, "", "meta"},
        {"1.1.2+meta-valid", 1, 1, 2, "", "meta-valid"},
        {"1.0.0-alpha", 1, 0, 0, "alpha", ""},
        {"1.0.0-beta", 1, 0, 0, "beta", ""},
        {"1.0.0-alpha.beta", 1, 0, 0, "alpha.beta", ""},
        {"1.0.0-alpha.beta.1", 1, 0, 0, "alpha.beta.1", ""},
        {"1.0.0-alpha.1", 1, 0, 0, "alpha.1", ""},
        {"1.0.0-alpha0.valid", 1, 0, 0, "alpha0.valid", ""},
        {"1.0.0-alpha.0valid", 1, 0, 0, "alpha.0valid", ""},
        {"1.0.0-01a", 1, 0, 0, "01a", ""},
        {"1.0.0-0-1", 1, 0, 0, "0-1", ""},
        {"1.0.0--", 1, 0, 0, "-", ""},
        {"1.0.0---.--", 1, 0, 0, "--.--", ""},
        {"1.0.0-0.0.0", 1, 0, 0, "0.0.0", ""},
        {"1.0.0-alpha-a.b-c-somethinglong+build.1-aef.1-its-okay", 1, 0, 0,
         "alpha-a.b-c-somethinglong", "build.1-aef.1-its-okay"},
        {"1.0.0-rc.1+build.1", 1, 0, 0, "rc.1", "build.1"},
        {"2.0.0-rc.1+build.123", 2, 0, 0, "rc.1", "build.123"},
        {"1.2.3-beta", 1, 2, 3, "beta", ""},
        {"10.2.3-DEV-SNAPSHOT", 10, 2, 3, "DEV-SNAPSHOT", ""},
        {"1.2.3-SNAPSHOT-123", 1, 2, 3, "SNAPSHOT-123", ""},
        {"1.0.0+0.build.1-rc.10000aaa-kk-0.1", 1, 0, 0, "", "0.build.1-rc.10000aaa-kk-0.1"},
        {"2.0.0+build.1848", 2, 0, 0, "", "build.1848"},
        {"2.0.1-alpha.1227", 2, 0, 1, "alpha.1227", ""},
        {"1.0.0-alpha+001", 1, 0, 0, "alpha", "001"},
        {"1.0.0+20130313144700", 1, 0, 0, "", "20130313144700"},
        {"1.0.0+00.01.000", 1, 0, 0, "", "00.01.000"},
        {"1.0.0-9999999999999999999999999999999999999999", 1, 0, 0,
         "9999999999999999999999999999999999999999", ""},
        {"18446744073709551615.18446744073709551615.18446744073709551615",
         UINT64_MAX, UINT64_MAX, UINT64_MAX, "", ""},
    };

    for (size_t i = 0; i < sizeof(valid_cases) / sizeof(valid_cases[0]); i++) {
        SemVer v;
        memset(&v, 0xCC, sizeof(v));
        const char *s = valid_cases[i].str;
        CHECK(parse_s(s, &v) == ERR_OK, "valid case %zu '%s'", i, s);
        CHECK(rhn_semver_validate((const uint8_t *)s, strlen(s)) == ERR_OK, "validate %zu", i);
        CHECK(v.major == valid_cases[i].maj && v.minor == valid_cases[i].min && v.patch == valid_cases[i].pat,
              "core mismatch '%s'", s);
        size_t want_pre = strlen(valid_cases[i].pre);
        size_t want_bld = strlen(valid_cases[i].bld);
        CHECK(v.pre_len == want_pre && v.build_len == want_bld, "span len '%s'", s);
        if (want_pre == 0) {
            CHECK(v.pre_off == 0, "empty pre_off == 0 '%s'", s);
        } else {
            CHECK(v.pre_off + v.pre_len <= strlen(s) &&
                      memcmp(s + v.pre_off, valid_cases[i].pre, want_pre) == 0,
                  "pre span '%s'", s);
        }
        if (want_bld == 0) {
            CHECK(v.build_off == 0, "empty build_off == 0 '%s'", s);
        } else {
            CHECK(v.build_off + v.build_len <= strlen(s) &&
                      memcmp(s + v.build_off, valid_cases[i].bld, want_bld) == 0,
                  "build span '%s'", s);
        }
    }

    // Malformed SemVer 2.0.0 strings (must return ERR_INVALID_SYNTAX and zero SemVer).
    static const char *invalid_syntax[] = {
        "",
        "1",
        "1.2",
        "1.2.3-0123",
        "1.2.3-0123.0123",
        "1.1.2+.123",
        "+invalid",
        "-invalid",
        "-invalid+invalid",
        "-invalid.01",
        "alpha",
        "alpha.beta",
        "alpha.beta.1",
        "alpha.1",
        "alpha+beta",
        "alpha_beta",
        "alpha.",
        "alpha..",
        "beta",
        "1.0.0-alpha_beta",
        "-alpha.",
        "1.0.0-alpha..",
        "1.0.0-alpha..1",
        "1.0.0-alpha...1",
        "1.0.0-alpha....1",
        "1.0.0-alpha.....1",
        "1.0.0-alpha......1",
        "1.0.0-alpha.......1",
        "01.1.1",
        "1.01.1",
        "1.1.01",
        "00.0.0",
        "0.00.0",
        "0.0.00",
        "1.2.3.DEV",
        "1.2-SNAPSHOT",
        "1.2.31.2.3----RC-SNAPSHOT.12.09.1--..12+788",
        "1.2-RC-SNAPSHOT",
        "-1.0.3-gamma+b7718",
        "+justmeta",
        "9.8.7+meta+meta",
        "9.8.7-whatever+meta+meta",
        "1.0.0-",
        "1.0.0+",
        "1.0.0-+",
        "1.0.0-+build",
        "1.0.0-alpha+",
        "1.0.0-.alpha",
        "1.0.0-alpha.",
        "1.0.0+build.",
        "1.0.0+build..1",
        "1.0.0-00",
        "1.0.0-a.01",
        "1.0.0-01.a",
        "v1.0.0",
        "V1.0.0",
        " 1.0.0",
        "1.0.0 ",
        "1.0.0\n",
        "1.0.0\t",
        "1. 0.0",
        "1.0.0-a b",
        "1.0.0+a b",
        "1.0.0-a/b",
        "1.0.0+a_b",
        "1.0.0.0",
        // Syntax errors MUST beat u64 overflow:
        "018446744073709551616.0.0",
        "18446744073709551616.0.0-01",
        "18446744073709551616.0.0+bad!",
        "18446744073709551616.0",
    };

    SemVer zero_v;
    memset(&zero_v, 0, sizeof(zero_v));

    for (size_t i = 0; i < sizeof(invalid_syntax) / sizeof(invalid_syntax[0]); i++) {
        SemVer v;
        memset(&v, 0xCC, sizeof(v));
        int32_t rc = parse_s(invalid_syntax[i], &v);
        CHECK(rc == ERR_INVALID_SYNTAX && memcmp(&v, &zero_v, sizeof(v)) == 0,
              "expected ERR_INVALID_SYNTAX+zero for '%s' (got %d)", invalid_syntax[i], rc);
        CHECK(rhn_semver_validate((const uint8_t *)invalid_syntax[i], strlen(invalid_syntax[i])) == ERR_INVALID_SYNTAX,
              "validate syntax '%s'", invalid_syntax[i]);
    }

    // Embedded NUL byte rejected cleanly.
    {
        const uint8_t with_nul[6] = {'1', '.', '0', '.', '0', '\0'};
        SemVer v;
        memset(&v, 0xCC, sizeof(v));
        CHECK(rhn_semver_parse(with_nul, 6, &v) == ERR_INVALID_SYNTAX && memcmp(&v, &zero_v, sizeof(v)) == 0,
              "embedded NUL rejected");
    }

    // Exhaustive 256-byte character classification oracle inside prerelease and build identifiers.
    for (uint32_t ch = 0; ch < 256; ch++) {
        int is_ident = ((ch >= '0' && ch <= '9') ||
                        (ch >= 'A' && ch <= 'Z') ||
                        (ch >= 'a' && ch <= 'z') ||
                        ch == '-');
        uint8_t pre_buf[8] = {'1', '.', '0', '.', '0', '-', 'a', (uint8_t)ch};
        uint8_t bld_buf[8] = {'1', '.', '0', '.', '0', '+', 'a', (uint8_t)ch};
        SemVer v;
        int32_t rcp = rhn_semver_parse(pre_buf, 8, &v);
        int32_t rcb = rhn_semver_parse(bld_buf, 8, &v);
        CHECK((rcp == ERR_OK) == is_ident, "pre 256-byte ch=0x%02x got %d", ch, rcp);
        CHECK((rcb == ERR_OK) == is_ident, "bld 256-byte ch=0x%02x got %d", ch, rcb);
    }

    // u64 core overflow cases (syntactically valid SemVer with core > u64::MAX -> ERR_OVERFLOW + zeroed).
    static const char *overflow_cases[] = {
        "18446744073709551616.0.0",
        "0.18446744073709551616.0",
        "0.0.18446744073709551616",
        "99999999999999999999999999999.0.0-alpha+001",
        "184467440737095516150.0.0",
    };
    for (size_t i = 0; i < sizeof(overflow_cases) / sizeof(overflow_cases[0]); i++) {
        SemVer v;
        memset(&v, 0xCC, sizeof(v));
        int32_t rc = parse_s(overflow_cases[i], &v);
        CHECK(rc == ERR_OVERFLOW && memcmp(&v, &zero_v, sizeof(v)) == 0,
              "expected ERR_OVERFLOW+zero for '%s' (got %d)", overflow_cases[i], rc);
    }

    // MAX_VERSION_LEN + 1 rejection (real allocation, zero out-of-bounds reads).
    {
        uint8_t *huge = (uint8_t *)malloc(MAX_VERSION_LEN + 1u);
        CHECK(huge != NULL, "malloc MAX_VERSION_LEN+1");
        memset(huge, 'a', MAX_VERSION_LEN + 1u);
        memcpy(huge, "1.0.0+", 6);
        SemVer v;
        memset(&v, 0xCC, sizeof(v));
        CHECK(rhn_semver_parse(huge, MAX_VERSION_LEN, &v) == ERR_OK && v.build_len == MAX_VERSION_LEN - 6u,
              "exact MAX_VERSION_LEN valid");
        memset(&v, 0xCC, sizeof(v));
        CHECK(rhn_semver_parse(huge, MAX_VERSION_LEN + 1u, &v) == ERR_INVALID_ARG &&
                  memcmp(&v, &zero_v, sizeof(v)) == 0,
              "MAX_VERSION_LEN + 1 rejected with ERR_INVALID_ARG");
        int32_t cmp = 99;
        CHECK(rhn_semver_cmp(huge, MAX_VERSION_LEN + 1u, (const uint8_t *)"1.0.0", 5, &cmp) == ERR_INVALID_ARG &&
                  cmp == 0, "cmp MAX_VERSION_LEN+1");
        CHECK(rhn_semver_cmp_parts(1, 0, 0, huge + 6, MAX_VERSION_LEN + 1u - 6u, 1, 0, 0, NULL, 0, &cmp) == ERR_OK,
              "cmp_parts <= MAX_VERSION_LEN ok");
        CHECK(rhn_semver_cmp_parts(1, 0, 0, huge, MAX_VERSION_LEN + 1u, 1, 0, 0, NULL, 0, &cmp) == ERR_INVALID_ARG &&
                  cmp == 0, "cmp_parts > MAX_VERSION_LEN rejected");
        free(huge);
    }

    // Left-to-right error validation documented contract (L2).
    {
        int32_t cmp = 99, m = 99;
        CHECK(cmp_s("18446744073709551616.0.0", "junk!", &cmp) == ERR_OVERFLOW && cmp == 0,
              "cmp validates a before b");
        CHECK(match_s("18446744073709551616.0.0", "junk!", &m) == ERR_OVERFLOW && m == 0,
              "matches_req validates ver before req");
    }

    if (g_failures == before) {
        printf("PASS: strict SemVer 2.0.0 parser, 256-byte charset oracle, overflow & MAX_INPUT_LEN\n");
    }
}

// ============================================================================
// 2. SemVer 2.0.0 §11 Precedence Comparator, Full Order & Fuzz Transitivity
// ============================================================================

static void test_precedence_and_comparison(void) {
    int before = g_failures;

    // Official SemVer 2.0.0 §11.4.4 precedence chain + tricky numeric/alphanumeric/huge-digit extensions.
    static const char *ordered[] = {
        "0.0.0-0",
        "0.0.0-1",
        "0.0.0-2",
        "0.0.0-10",
        "0.0.0-999999999999999999999999999999",
        "0.0.0-1000000000000000000000000000000",
        "0.0.0-1000000000000000000000000000001",
        "0.0.0--",
        "0.0.0-00a",
        "0.0.0-0A",
        "0.0.0-0a",
        "0.0.0-A",
        "0.0.0-Z",
        "0.0.0-a",
        "0.0.0-a.0",
        "0.0.0-a.0a",
        "0.0.0",
        "0.0.1",
        "0.1.0",
        "1.0.0-0",
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
        "1.0.1",
        "1.1.0",
        "2.0.0",
        "2.1.0",
        "2.1.1",
        "18446744073709551615.18446744073709551615.18446744073709551615-0",
        "18446744073709551615.18446744073709551615.18446744073709551615",
    };
    const size_t n = sizeof(ordered) / sizeof(ordered[0]);
    for (size_t i = 0; i < n; i++) {
        for (size_t j = 0; j < n; j++) {
            int32_t c = 99;
            int32_t want = (i < j) ? -1 : ((i > j) ? 1 : 0);
            CHECK(cmp_s(ordered[i], ordered[j], &c) == ERR_OK && c == want,
                  "cmp('%s', '%s') got %d want %d", ordered[i], ordered[j], c, want);
            int32_t cf = 99;
            CHECK(cmp_full_s(ordered[i], ordered[j], &cf) == ERR_OK && cf == want,
                  "cmp_full('%s', '%s') got %d want %d", ordered[i], ordered[j], cf, want);
        }
    }

    // Build metadata ignored by §11 `rhn_semver_cmp`, ordered by `rhn_semver_cmp_full`, distinguished by `eq_with_build`.
    {
        int32_t c = 99, cf = 99, eq = 99;
        CHECK(cmp_s("1.0.0+001", "1.0.0+20130313", &c) == ERR_OK && c == 0, "build ignored 1");
        CHECK(cmp_s("1.0.0-alpha+a", "1.0.0-alpha", &c) == ERR_OK && c == 0, "build ignored 2");
        CHECK(cmp_full_s("1.0.0", "1.0.0+001", &cf) == ERR_OK && cf == -1, "full no-build < build");
        CHECK(cmp_full_s("1.0.0+001", "1.0.0+01", &cf) == ERR_OK && cf == -1, "full ascii build");
        CHECK(cmp_full_s("1.0.0+a", "1.0.0+a", &cf) == ERR_OK && cf == 0, "full eq build");
        CHECK(rhn_semver_eq_with_build((const uint8_t *)"1.0.0+a", 7, (const uint8_t *)"1.0.0+b", 7, &eq) == ERR_OK && eq == 0,
              "eq_with_build diff");
        CHECK(rhn_semver_eq_with_build((const uint8_t *)"1.0.0+a", 7, (const uint8_t *)"1.0.0+a", 7, &eq) == ERR_OK && eq == 1,
              "eq_with_build same");
        CHECK(rhn_semver_eq_with_build((const uint8_t *)"1.0.0", 5, (const uint8_t *)"1.0.0+a", 7, &eq) == ERR_OK && eq == 0,
              "eq_with_build empty vs non-empty");
    }

    // `rhn_semver_cmp_parts` valid & invalid pre-release validation.
    {
        int32_t c = 99;
        CHECK(rhn_semver_cmp_parts(1, 0, 0, (const uint8_t *)"alpha.2", 7,
                                   1, 0, 0, (const uint8_t *)"alpha.11", 8, &c) == ERR_OK && c == -1,
              "cmp_parts numeric pre");
        CHECK(rhn_semver_cmp_parts(1, 0, 0, (const uint8_t *)"", 0,
                                   1, 0, 0, (const uint8_t *)"alpha", 5, &c) == ERR_OK && c == 1,
              "cmp_parts release > pre");
        c = 99;
        CHECK(rhn_semver_cmp_parts(1, 0, 0, (const uint8_t *)"01", 2,
                                   1, 0, 0, (const uint8_t *)"1", 1, &c) == ERR_INVALID_SYNTAX && c == 0,
              "cmp_parts rejects leading-zero numeric pre");
        c = 99;
        CHECK(rhn_semver_cmp_parts(1, 0, 0, (const uint8_t *)"1", 1,
                                   1, 0, 0, (const uint8_t *)"a..b", 4, &c) == ERR_INVALID_SYNTAX && c == 0,
              "cmp_parts rejects bad b_pre");
    }

    // Antisymmetry, reflexivity & transitivity fuzzing across 96 diverse generated SemVer strings!
    {
        char pool[96][96];
        uint64_t rng = 0x9e3779b97f4a7c15ULL;
        static const char *pre_tokens[] = {
            "0", "1", "2", "10", "99", "01a", "alpha", "beta", "rc", "-", "0-1",
            "999999999999999999999", "1000000000000000000000"
        };
        static const char *bld_tokens[] = {"", "001", "a.b", "01", "z"};
        for (size_t i = 0; i < 96; i++) {
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            uint64_t maj = rng % 3u;
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            uint64_t min = rng % 2u;
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            uint64_t pat = rng % 2u;
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            size_t npre = (size_t)(rng % 4u);
            char *p = pool[i];
            int w = snprintf(p, 96, "%llu.%llu.%llu",
                             (unsigned long long)maj, (unsigned long long)min, (unsigned long long)pat);
            for (size_t k = 0; k < npre; k++) {
                rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
                const char *tok = pre_tokens[rng % (sizeof(pre_tokens) / sizeof(pre_tokens[0]))];
                w += snprintf(p + w, (size_t)(96 - w), "%c%s", (k == 0 ? '-' : '.'), tok);
            }
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            const char *bld = bld_tokens[rng % (sizeof(bld_tokens) / sizeof(bld_tokens[0]))];
            if (bld[0] != '\0') {
                snprintf(p + w, (size_t)(96 - w), "+%s", bld);
            }
            CHECK(rhn_semver_validate((const uint8_t *)pool[i], strlen(pool[i])) == ERR_OK,
                  "fuzz pool[%zu]='%s' invalid", i, pool[i]);
        }

        int8_t mat[96][96];
        int8_t mat_f[96][96];
        for (size_t i = 0; i < 96; i++) {
            for (size_t j = 0; j < 96; j++) {
                int32_t c = 0, cf = 0;
                CHECK(cmp_s(pool[i], pool[j], &c) == ERR_OK, "fuzz cmp");
                CHECK(cmp_full_s(pool[i], pool[j], &cf) == ERR_OK, "fuzz cmp_full");
                mat[i][j] = (int8_t)c;
                mat_f[i][j] = (int8_t)cf;
            }
        }
        // Check reflexivity & antisymmetry on all 96*96 pairs, and transitivity on 10,000 triples!
        for (size_t i = 0; i < 96; i++) {
            CHECK(mat[i][i] == 0 && mat_f[i][i] == 0, "reflexivity %zu", i);
            for (size_t j = 0; j < 96; j++) {
                CHECK(mat[i][j] == -mat[j][i], "antisymmetry %zu,%zu", i, j);
                CHECK(mat_f[i][j] == -mat_f[j][i], "full antisymmetry %zu,%zu", i, j);
            }
        }
        for (size_t t = 0; t < 10000; t++) {
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            size_t a = (size_t)(rng % 96u);
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            size_t b = (size_t)(rng % 96u);
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            size_t c = (size_t)(rng % 96u);
            if (mat[a][b] <= 0 && mat[b][c] <= 0) {
                CHECK(mat[a][c] <= 0, "transitivity <= failed (%s, %s, %s)", pool[a], pool[b], pool[c]);
                if (mat[a][b] < 0 || mat[b][c] < 0) {
                    CHECK(mat[a][c] < 0, "strict transitivity < failed (%s, %s, %s)", pool[a], pool[b], pool[c]);
                }
            }
            if (mat_f[a][b] <= 0 && mat_f[b][c] <= 0) {
                CHECK(mat_f[a][c] <= 0, "full transitivity <= failed (%s, %s, %s)", pool[a], pool[b], pool[c]);
            }
        }
    }

    if (g_failures == before) {
        printf("PASS: SemVer 2.0.0 §11 precedence chain, huge numeric pre-releases, and 10,000-triple order fuzzing\n");
    }
}

// ============================================================================
// 3. Atomic SemVer 2.0.0 Formatter Tests
// ============================================================================

static void test_format(void) {
    int before = g_failures;

    static const struct {
        uint64_t maj;
        uint64_t min;
        uint64_t pat;
        const char *pre;
        const char *bld;
        const char *expected;
    } cases[] = {
        {0, 0, 0, "", "", "0.0.0"},
        {1, 2, 3, "", "", "1.2.3"},
        {1, 2, 3, "alpha.1", "", "1.2.3-alpha.1"},
        {1, 2, 3, "", "build.001", "1.2.3+build.001"},
        {1, 2, 3, "rc.1", "exp.sha.5114f85", "1.2.3-rc.1+exp.sha.5114f85"},
        {UINT64_MAX, UINT64_MAX, UINT64_MAX, "0a", "00",
         "18446744073709551615.18446744073709551615.18446744073709551615-0a+00"},
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t want_len = strlen(cases[i].expected);
        uint8_t buf[128];
        size_t out_len = 999;

        // Exact capacity + guard byte check.
        memset(buf, 0xAA, sizeof(buf));
        int32_t rc = rhn_semver_format(
            cases[i].maj, cases[i].min, cases[i].pat,
            (const uint8_t *)cases[i].pre, strlen(cases[i].pre),
            (const uint8_t *)cases[i].bld, strlen(cases[i].bld),
            buf, want_len, &out_len);
        CHECK(rc == ERR_OK && out_len == want_len &&
                  memcmp(buf, cases[i].expected, want_len) == 0 && buf[want_len] == 0xAA,
              "format exact case %zu", i);

        // Round-trip back through parser.
        SemVer rt;
        CHECK(rhn_semver_parse(buf, out_len, &rt) == ERR_OK &&
                  rt.major == cases[i].maj && rt.minor == cases[i].min && rt.patch == cases[i].pat,
              "format roundtrip %zu", i);

        // Buffer-too-small sweep (atomic: dst completely untouched, out_len == 0).
        for (size_t cap = 0; cap < want_len; cap++) {
            memset(buf, 0x5A, sizeof(buf));
            out_len = 999;
            rc = rhn_semver_format(
                cases[i].maj, cases[i].min, cases[i].pat,
                (const uint8_t *)cases[i].pre, strlen(cases[i].pre),
                (const uint8_t *)cases[i].bld, strlen(cases[i].bld),
                buf, cap, &out_len);
            CHECK(rc == ERR_BUFFER_TOO_SMALL && out_len == 0, "format small case %zu cap %zu", i, cap);
            for (size_t k = 0; k < sizeof(buf); k++) {
                CHECK(buf[k] == 0x5A, "format mutated dst on ERR_BUFFER_TOO_SMALL");
            }
        }
    }

    // Invalid prerelease / build & MAX_VERSION_LEN round-trip closure rejected atomically without touching ANY byte of dst.
    {
        uint8_t buf[64];
        size_t out_len = 999;
        memset(buf, 0x5A, sizeof(buf));
        CHECK(rhn_semver_format(1, 0, 0, (const uint8_t *)"01", 2, NULL, 0, buf, sizeof(buf), &out_len) == ERR_INVALID_SYNTAX &&
                  out_len == 0, "format bad pre");
        for (size_t k = 0; k < sizeof(buf); k++) CHECK(buf[k] == 0x5A, "format bad pre mutated dst");
        CHECK(rhn_semver_format(1, 0, 0, NULL, 0, (const uint8_t *)"a..b", 4, buf, sizeof(buf), &out_len) == ERR_INVALID_SYNTAX &&
                  out_len == 0, "format bad build");
        for (size_t k = 0; k < sizeof(buf); k++) CHECK(buf[k] == 0x5A, "format bad build mutated dst");
        CHECK(rhn_semver_format(1, 0, 0, NULL, 0, (const uint8_t *)"a!", 2, buf, sizeof(buf), &out_len) == ERR_INVALID_SYNTAX &&
                  out_len == 0, "format bad build char");
        for (size_t k = 0; k < sizeof(buf); k++) CHECK(buf[k] == 0x5A, "format bad build char mutated dst");

        // Round-trip closure: formatted total_len > MAX_VERSION_LEN must return ERR_INVALID_ARG!
        uint8_t *big_pre = (uint8_t *)malloc(MAX_VERSION_LEN);
        uint8_t *big_dst = (uint8_t *)malloc(MAX_VERSION_LEN + 64u);
        CHECK(big_pre != NULL && big_dst != NULL, "malloc format closure");
        memset(big_pre, 'a', MAX_VERSION_LEN);
        memset(big_dst, 0x5A, MAX_VERSION_LEN + 64u);
        // "1.0.0-" (6 bytes) + (MAX_VERSION_LEN - 6) == MAX_VERSION_LEN -> OK & parseable!
        CHECK(rhn_semver_format(1, 0, 0, big_pre, MAX_VERSION_LEN - 6u, NULL, 0,
                                big_dst, MAX_VERSION_LEN + 64u, &out_len) == ERR_OK &&
                  out_len == MAX_VERSION_LEN, "format exact MAX_VERSION_LEN closure");
        CHECK(rhn_semver_validate(big_dst, out_len) == ERR_OK, "formatted MAX_VERSION_LEN parses");
        // "1.0.0-" (6 bytes) + (MAX_VERSION_LEN - 5) == MAX_VERSION_LEN + 1 -> ERR_INVALID_ARG, dst untouched!
        memset(big_dst, 0x5A, MAX_VERSION_LEN + 64u);
        out_len = 999;
        CHECK(rhn_semver_format(1, 0, 0, big_pre, MAX_VERSION_LEN - 5u, NULL, 0,
                                big_dst, MAX_VERSION_LEN + 64u, &out_len) == ERR_INVALID_ARG &&
                  out_len == 0 && big_dst[0] == 0x5A && big_dst[MAX_VERSION_LEN] == 0x5A,
              "format total_len > MAX_VERSION_LEN rejected atomically");
        free(big_pre);
        free(big_dst);
    }

    if (g_failures == before) {
        printf("PASS: atomic SemVer 2.0.0 formatter (exact capacity, guard bytes, roundtrip, error atomicity)\n");
    }
}

// ============================================================================
// 4. Version Range / Requirement Matcher Tests (^, ~, *, x, <, <=, >, >=, =, -, ||, pre-release opt-in)
// ============================================================================

static void test_ranges_and_requirements(void) {
    int before = g_failures;

    static const struct {
        const char *ver;
        const char *req;
        int32_t want;
    } range_cases[] = {
        // Bare & exact (=)
        {"1.2.3", "1.2.3", 1},
        {"1.2.4", "1.2.3", 0},
        {"1.2.3+build.1", "=1.2.3+build.2", 1},
        {"1.2.3", "= 1.2.3", 1},
        {"1.2.3-alpha", "=1.2.3-alpha", 1},
        {"1.2.3-beta", "=1.2.3-alpha", 0},
        {"1.2.0", "1.2", 1},
        {"1.2.99", "1.2", 1},
        {"1.3.0", "1.2", 0},
        {"1.1.9", "1.2", 0},
        {"1.0.0", "1", 1},
        {"1.99.99", "1", 1},
        {"2.0.0", "1", 0},
        {"0.9.9", "1", 0},

        // Wildcards (*, x, X)
        {"0.0.0", "*", 1},
        {"99.88.77", "*", 1},
        {"1.2.3", "x", 1},
        {"1.2.3", "X", 1},
        {"1.2.3", "*.*", 1},
        {"1.2.3", "*.*.*", 1},
        {"1.2.3", "x.X.*", 1},
        {"1.0.0-alpha", "*", 0}, // pre-release opt-in required!
        {"1.2.3", "1.*", 1},
        {"1.2.3", "1.x", 1},
        {"1.2.3", "1.X.x", 1},
        {"2.0.0", "1.*", 0},
        {"1.2.0", "1.2.*", 1},
        {"1.2.9", "1.2.x", 1},
        {"1.3.0", "1.2.*", 0},
        {"1.2.3", "<*", 0},
        {"1.2.3", ">*", 0},
        {"1.2.3", ">=*", 1},
        {"1.2.3", "<=*", 1},
        {"1.2.3", "^*", 1},
        {"1.2.3", "~*", 1},

        // Caret (^): exact >=1.x.y, 0.x.y, 0.0.x, partial, and prerelease semantics
        {"1.2.3", "^1.2.3", 1},
        {"1.2.4", "^1.2.3", 1},
        {"1.99.0", "^1.2.3", 1},
        {"1.2.2", "^1.2.3", 0},
        {"2.0.0", "^1.2.3", 0},
        {"2.0.0-alpha", "^1.2.3", 0},
        {"0.2.3", "^0.2.3", 1},
        {"0.2.9", "^0.2.3", 1},
        {"0.2.2", "^0.2.3", 0},
        {"0.3.0", "^0.2.3", 0},
        {"0.3.0-alpha", "^0.2.3", 0},
        {"0.0.3", "^0.0.3", 1},
        {"0.0.4", "^0.0.3", 0},
        {"0.0.2", "^0.0.3", 0},
        {"0.0.0", "^0.0.0", 1},
        {"0.0.1", "^0.0.0", 0},
        {"0.0.3-beta", "^0.0.3-beta", 1},
        {"0.0.3-rc.1", "^0.0.3-beta", 1},
        {"0.0.3", "^0.0.3-beta", 1},
        {"0.0.3-alpha", "^0.0.3-beta", 0},
        {"0.0.4", "^0.0.3-beta", 0},
        {"1.2.3-beta.4", "^1.2.3-beta.2", 1},
        {"1.2.3", "^1.2.3-beta.2", 1},
        {"1.2.4", "^1.2.3-beta.2", 1},
        {"1.2.4-alpha", "^1.2.3-beta.2", 0}, // pre-release opt-in is ONLY on (1,2,3)!
        {"1.2.0", "^1.2", 1},
        {"1.9.0", "^1.2", 1},
        {"1.1.9", "^1.2", 0},
        {"2.0.0", "^1.2", 0},
        {"0.2.0", "^0.2", 1},
        {"0.2.9", "^0.2", 1},
        {"0.3.0", "^0.2", 0},
        {"0.0.0", "^0.0", 1},
        {"0.0.9", "^0.0", 1},
        {"0.1.0", "^0.0", 0},
        {"0.0.0", "^0", 1},
        {"0.9.9", "^0", 1},
        {"1.0.0", "^0", 0},
        {"1.0.0", "^1", 1},
        {"1.9.9", "^1", 1},
        {"2.0.0", "^1", 0},
        // Overflow-free caret at u64::MAX!
        {"18446744073709551615.9.9", "^18446744073709551615.1.0", 1},
        {"18446744073709551615.0.9", "^18446744073709551615.1.0", 0},
        {"0.18446744073709551615.9", "^0.18446744073709551615.1", 1},
        {"0.0.18446744073709551615", "^0.0.18446744073709551615", 1},

        // Tilde (~)
        {"1.2.3", "~1.2.3", 1},
        {"1.2.99", "~1.2.3", 1},
        {"1.2.2", "~1.2.3", 0},
        {"1.3.0", "~1.2.3", 0},
        {"0.2.3", "~0.2.3", 1},
        {"0.2.9", "~0.2.3", 1},
        {"0.3.0", "~0.2.3", 0},
        {"0.0.3", "~0.0.3", 1},
        {"0.0.9", "~0.0.3", 1},
        {"0.1.0", "~0.0.3", 0},
        {"1.2.0", "~1.2", 1},
        {"1.2.9", "~1.2", 1},
        {"1.3.0", "~1.2", 0},
        {"1.0.0", "~1", 1},
        {"1.9.9", "~1", 1},
        {"2.0.0", "~1", 0},
        {"0.0.0", "~0", 1},
        {"0.9.9", "~0", 1},
        {"1.0.0", "~0", 0},
        {"1.2.3-beta.4", "~1.2.3-beta.2", 1},
        {"1.2.4-alpha", "~1.2.3-beta.2", 0},
        {"1.2.4", "~1.2.3-beta.2", 1},
        {"0.18446744073709551615.5", "~0.18446744073709551615.2", 1},

        // Comparisons (<, <=, >, >=) + AND-clauses (whitespace and comma) + subtle pre-release edges
        {"1.5.0", ">=1.0.0, <2.0.0", 1},
        {"1.5.0", ">= 1.0.0 , < 2.0.0", 1},
        {"1.5.0", ">=1.0.0 <2.0.0", 1},
        {"1.5.0", "\t>=1.0.0\t<2.0.0\t", 1},
        {"2.0.0", ">=1.0.0, <2.0.0", 0},
        {"1.0.0-alpha", ">=1.0.0-alpha, <2.0.0", 1},
        {"1.0.0-beta", ">=1.0.0-alpha, <2.0.0", 1},
        {"1.0.1-alpha", ">=1.0.0-alpha, <2.0.0", 0},
        {"1.2.0-alpha", ">=1.2.0-alpha, <1.2", 0},   // <1.2 is <1.2.0-0
        {"1.0.0-alpha", ">=1.0.0-alpha, =1.0", 0},   // =1.0 is >=1.0.0
        {"1.0.0-alpha", ">=1.0.0-alpha, 1.*", 0},    // 1.* is >=1.0.0
        {"2.0.0-alpha", ">1, >=2.0.0-alpha", 0},     // >1 is >=2.0.0
        {"2.0.0", ">1", 1},
        {"1.9.9", ">1", 0},
        {"1.3.0-alpha", ">1.2, >=1.3.0-alpha", 0},   // >1.2 is >=1.3.0
        {"1.3.0", ">1.2", 1},
        {"1.2.99", ">1.2", 0},
        {"1.2.99", "<=1.2", 1},
        {"1.3.0", "<=1.2", 0},
        {"2.99.99", "<=2", 1},
        {"3.0.0", "<=2", 0},
        {"18446744073709551615.0.0", ">18446744073709551615", 0},
        {"18446744073709551615.9.9", "<=18446744073709551615", 1},

        // Hyphen ranges (A - B)
        {"1.2.3", "1.2.3 - 2.3.4", 1},
        {"2.3.4", "1.2.3 - 2.3.4", 1},
        {"1.2.2", "1.2.3 - 2.3.4", 0},
        {"2.3.5", "1.2.3 - 2.3.4", 0},
        {"1.2.0", "1.2 - 2.3.4", 1},
        {"1.1.9", "1.2 - 2.3.4", 0},
        {"2.3.99", "1.2.3 - 2.3", 1},
        {"2.4.0", "1.2.3 - 2.3", 0},
        {"2.99.99", "1.2.3 - 2", 1},
        {"3.0.0", "1.2.3 - 2", 0},
        {"1.2.3-beta", "1.2.3-alpha - 2.0.0-rc.1", 1},
        {"2.0.0-alpha", "1.2.3-alpha - 2.0.0-rc.1", 1},
        {"2.0.0-rc.2", "1.2.3-alpha - 2.0.0-rc.1", 0},
        {"1.5.0-alpha", "1.2.3-alpha - 2.0.0-rc.1", 0}, // no opt-in on (1,5,0)!
        {"1.5.0", "1.0.0 - 2.0.0, <1.8.0", 1},
        {"1.9.0", "1.0.0 - 2.0.0, <1.8.0", 0},

        // OR-clauses (||)
        {"1.2.7", "1.2.7 || >=1.2.9 <2.0.0", 1},
        {"1.2.8", "1.2.7 || >=1.2.9 <2.0.0", 0},
        {"1.2.9", "1.2.7 || >=1.2.9 <2.0.0", 1},
        {"1.4.6", "1.2.7 || >=1.2.9 <2.0.0", 1},
        {"2.0.0", "1.2.7 || >=1.2.9 <2.0.0", 0},
        {"2.0.0-alpha", "^1.0.0-alpha || ^2.0.0", 0}, // clause 1 opt-in doesn't leak to clause 2!
        {"2.0.0-beta", "^1.0.0-alpha || ^2.0.0-alpha", 1},
        {"3.1.0", "1.0.0 - 2.0.0 || 3.0.0 - 4.0.0", 1},
        {"2.5.0", "1.0.0 - 2.0.0 || 3.0.0 - 4.0.0", 0},
    };

    for (size_t i = 0; i < sizeof(range_cases) / sizeof(range_cases[0]); i++) {
        int32_t m = 99;
        int32_t rc = match_s(range_cases[i].ver, range_cases[i].req, &m);
        CHECK(rc == ERR_OK && m == range_cases[i].want,
              "range case %zu ('%s' vs '%s'): rc=%d got=%d want=%d",
              i, range_cases[i].ver, range_cases[i].req, rc, m, range_cases[i].want);
        CHECK(rhn_semver_validate_req((const uint8_t *)range_cases[i].req, strlen(range_cases[i].req)) == ERR_OK,
              "validate_req case %zu '%s'", i, range_cases[i].req);
    }

    // `rhn_semver_matches_req_parts` check (valid & invalid pre).
    {
        int32_t m = 99;
        CHECK(rhn_semver_matches_req_parts(1, 2, 3, (const uint8_t *)"beta.4", 6,
                                           (const uint8_t *)"^1.2.3-beta.2", 13, &m) == ERR_OK && m == 1,
              "matches_req_parts ok");
        m = 99;
        CHECK(rhn_semver_matches_req_parts(1, 2, 3, (const uint8_t *)"01", 2,
                                           (const uint8_t *)"*", 1, &m) == ERR_INVALID_SYNTAX && m == 0,
              "matches_req_parts bad pre");
    }

    // MUST NOT short-circuit past malformed later OR-clauses; overflow in hyphen & wildcard endpoints; MAX_REQ_LEN cap!
    {
        int32_t m = 99;
        CHECK(match_s("1.2.3", "^1.0.0 || garbage!!!", &m) == ERR_INVALID_SYNTAX && m == 0,
              "must validate all OR-clauses even after early match");
        m = 99;
        CHECK(match_s("1.2.3", "^1.0.0 || ^18446744073709551616.0.0", &m) == ERR_OVERFLOW && m == 0,
              "must catch overflow in later OR-clause");
        m = 99;
        CHECK(match_s("1.2.3", "^18446744073709551616.0.0 || garbage!!!", &m) == ERR_INVALID_SYNTAX && m == 0,
              "syntax beats overflow across OR-clauses");
        m = 99;
        CHECK(match_s("1.2.3", "1.0.0 - 18446744073709551616.0.0", &m) == ERR_OVERFLOW && m == 0,
              "overflow in hyphen upper bound");
        m = 99;
        CHECK(match_s("1.2.3", "18446744073709551616.0.0 - 2.0.0", &m) == ERR_OVERFLOW && m == 0,
              "overflow in hyphen lower bound");
        m = 99;
        CHECK(match_s("1.2.3", "18446744073709551616.*", &m) == ERR_OVERFLOW && m == 0,
              "overflow in wildcard token");

        // Exact MAX_REQ_LEN accepted; MAX_REQ_LEN + 1 rejected with ERR_INVALID_ARG!
        uint8_t *big_req = (uint8_t *)malloc(MAX_REQ_LEN + 1u);
        CHECK(big_req != NULL, "malloc MAX_REQ_LEN+1");
        memset(big_req, ' ', MAX_REQ_LEN + 1u);
        big_req[0] = '*';
        CHECK(rhn_semver_validate_req(big_req, MAX_REQ_LEN) == ERR_OK, "exact MAX_REQ_LEN valid");
        CHECK(rhn_semver_validate_req(big_req, MAX_REQ_LEN + 1u) == ERR_INVALID_ARG, "MAX_REQ_LEN+1 validate_req");
        m = 99;
        CHECK(rhn_semver_matches_req((const uint8_t *)"1.2.3", 5, big_req, MAX_REQ_LEN + 1u, &m) == ERR_INVALID_ARG &&
                  m == 0, "MAX_REQ_LEN+1 matches_req");
        free(big_req);
    }

    // Malformed requirement expressions (must return ERR_INVALID_SYNTAX and out_matches == 0).
    static const char *bad_reqs[] = {
        "",
        "   ",
        "\t  \t",
        "||",
        "|| ^1.0.0",
        "^1.0.0 ||",
        "^1.0.0 ||   ",
        "^1.0.0 || || ^2.0.0",
        "^1.0.0 | ^2.0.0",
        "^1.0.0 ||| ^2.0.0",
        "1.0.0|2.0.0",
        ",",
        ", >=1.0.0",
        ">=1.0.0,",
        ">=1.0.0, ",
        ">=1.0.0, , <2.0.0",
        ">=1.0.0, || ^2.0.0",
        ">=1.0.0<2.0.0",
        "==1.0.0",
        "~>1.0.0",
        "!=1.0.0",
        ">=",
        "^",
        "~",
        "=",
        "*.1",
        "x.2",
        "1.*.2",
        "1.x.0",
        "1.*.*.*",
        "*.*.*.*",
        "1.*-alpha",
        "1.2.*-alpha",
        "1.2-alpha",
        "1.2+build",
        "1-alpha",
        "*-alpha",
        "^01.0.0",
        "^1.01.0",
        "^1.0.01",
        "^1.0.0-01",
        "^1.0.0+bad!",
        ">=1.0.0 - 2.0.0",
        "1.0.0 - 2.0.0 - 3.0.0",
        "1.0.0 -2.0.0",
        "1.0.0- 2.0.0",
        "1.0.0 -",
        "1.0.0 - ",
        "- 2.0.0",
        "1.0.0 - *",
        "* - 2.0.0",
        "1.0.0 - <=2.0.0",
        "1.0.0 - - 2.0.0",
        "1.0.0\n2.0.0",
        "^1.0.0\r",
        "v1.0.0",
    };

    for (size_t i = 0; i < sizeof(bad_reqs) / sizeof(bad_reqs[0]); i++) {
        int32_t m = 99;
        int32_t rc = match_s("1.2.3", bad_reqs[i], &m);
        CHECK(rc == ERR_INVALID_SYNTAX && m == 0,
              "bad req '%s': got rc=%d m=%d", bad_reqs[i], rc, m);
        CHECK(rhn_semver_validate_req((const uint8_t *)bad_reqs[i], strlen(bad_reqs[i])) == ERR_INVALID_SYNTAX,
              "validate_req bad '%s'", bad_reqs[i]);
    }

    if (g_failures == before) {
        printf("PASS: version range/requirement matcher (^, ~, *, x, <, <=, >, >=, =, -, ||, pre-release opt-in, malformed)\n");
    }
}

// ============================================================================
// 5. Defensive `--checked-exports` C Boundary Wrapper Tests (ALL 10 wrappers!)
// ============================================================================

static void test_checked_exports_wrappers(void) {
    int before = g_failures;
    int32_t rc = -999;
    rhenium_checked_status_t st;

    const char *v1 = "1.2.3-alpha.1+build.42";
    const char *v2 = "1.2.3-beta.1+build.99";
    const char *req = "^1.2.3-alpha.1";
    SemVer sv;
    int32_t cmp = 0, eq = 0, m = 0;
    uint8_t dst[64];
    size_t len = 0;

    // Exercise ALL 10 `_checked` wrappers on valid calls.
    CHECK(rhn_semver_parse_checked((const uint8_t *)v1, strlen(v1), &sv, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK, "w1");
    CHECK(rhn_semver_validate_checked((const uint8_t *)v1, strlen(v1), &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK, "w2");
    CHECK(rhn_semver_cmp_checked((const uint8_t *)v1, strlen(v1), (const uint8_t *)v2, strlen(v2), &cmp, &rc) == RHENIUM_CHECKED_OK &&
              rc == ERR_OK && cmp == -1, "w3");
    CHECK(rhn_semver_cmp_full_checked((const uint8_t *)v1, strlen(v1), (const uint8_t *)v2, strlen(v2), &cmp, &rc) == RHENIUM_CHECKED_OK &&
              rc == ERR_OK && cmp == -1, "w4");
    CHECK(rhn_semver_eq_with_build_checked((const uint8_t *)v1, strlen(v1), (const uint8_t *)v1, strlen(v1), &eq, &rc) == RHENIUM_CHECKED_OK &&
              rc == ERR_OK && eq == 1, "w5 self-alias");
    CHECK(rhn_semver_cmp_parts_checked(1, 2, 3, (const uint8_t *)"alpha.1", 7,
                                       1, 2, 3, (const uint8_t *)"alpha.1", 7, &cmp, &rc) == RHENIUM_CHECKED_OK &&
              rc == ERR_OK && cmp == 0, "w6");
    CHECK(rhn_semver_format_checked(1, 2, 3, (const uint8_t *)"alpha.1", 7,
                                    (const uint8_t *)"build.42", 8, dst, sizeof(dst), &len, &rc) == RHENIUM_CHECKED_OK &&
              rc == ERR_OK && len == strlen(v1) && memcmp(dst, v1, len) == 0, "w7");
    CHECK(rhn_semver_validate_req_checked((const uint8_t *)req, strlen(req), &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK, "w8");
    CHECK(rhn_semver_matches_req_checked((const uint8_t *)v1, strlen(v1), (const uint8_t *)req, strlen(req), &m, &rc) == RHENIUM_CHECKED_OK &&
              rc == ERR_OK && m == 1, "w9");
    CHECK(rhn_semver_matches_req_parts_checked(1, 2, 3, (const uint8_t *)"alpha.1", 7,
                                               (const uint8_t *)req, strlen(req), &m, &rc) == RHENIUM_CHECKED_OK &&
              rc == ERR_OK && m == 1, "w10");

    // Self-aliasing of read-only slices MUST succeed under `_checked` (using single shared pointers)!
    {
        const char *same = "1.2.3";
        CHECK(rhn_semver_cmp_checked((const uint8_t *)v1, strlen(v1), (const uint8_t *)v1, strlen(v1), &cmp, &rc) == RHENIUM_CHECKED_OK &&
                  rc == ERR_OK && cmp == 0, "cmp self-alias ok");
        CHECK(rhn_semver_matches_req_checked((const uint8_t *)same, 5, (const uint8_t *)same, 5, &m, &rc) == RHENIUM_CHECKED_OK &&
                  rc == ERR_OK && m == 1, "matches_req self-alias ok");
        CHECK(rhn_semver_format_checked(1, 2, 3, (const uint8_t *)v1 + 6, 7, (const uint8_t *)v1 + 6, 7,
                                        dst, sizeof(dst), &len, &rc) == RHENIUM_CHECKED_OK &&
                  rc == ERR_OK, "format pre/build same read-only slice ok");
    }

    // Empty (NULL, 0) slices accepted gracefully.
    CHECK(rhn_semver_parse_checked(NULL, 0, &sv, &rc) == RHENIUM_CHECKED_OK && rc == ERR_INVALID_SYNTAX, "empty NULL parse");
    CHECK(rhn_semver_format_checked(1, 2, 3, NULL, 0, NULL, 0, dst, sizeof(dst), &len, &rc) == RHENIUM_CHECKED_OK &&
              rc == ERR_OK && len == 5 && memcmp(dst, "1.2.3", 5) == 0, "empty NULL pre/build format");
    CHECK(rhn_semver_format_checked(1, 2, 3, NULL, 0, NULL, 0, NULL, 0, &len, &rc) == RHENIUM_CHECKED_OK &&
              rc == ERR_BUFFER_TOO_SMALL && len == 0, "empty NULL dst format");

    // NULL pointer rejection + sentinel non-mutation!
    {
        SemVer sent_sv;
        memset(&sent_sv, 0xCC, sizeof(sent_sv));
        SemVer ref_sent = sent_sv;
        rc = 12345;
        CHECK(rhn_semver_validate_checked((const uint8_t *)v1, 5, NULL) == RHENIUM_CHECKED_ERR_NULL_POINTER, "null out_result");
        CHECK(rhn_semver_parse_checked(NULL, 5, &sent_sv, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER &&
                  rc == 12345 && memcmp(&sent_sv, &ref_sent, sizeof(sent_sv)) == 0,
              "null src leaves out_ver & rc untouched");
        CHECK(rhn_semver_parse_checked((const uint8_t *)v1, 5, NULL, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER &&
                  rc == 12345, "null out_ver leaves rc untouched");
        memset(dst, 0xCC, sizeof(dst));
        CHECK(rhn_semver_format_checked(1, 2, 3, NULL, 0, NULL, 0, dst, sizeof(dst), NULL, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER &&
                  rc == 12345 && dst[0] == 0xCC, "null out_len leaves dst untouched");
    }

    // Slice-slice, scalar-slice & output-output overlap rejection + sentinel non-mutation!
    {
        _Alignas(8) uint8_t ov[64];
        memcpy(ov, "alpha.1", 7);
        rc = 777;
        len = 888;
        st = rhn_semver_format_checked(1, 2, 3, ov, 7, NULL, 0, ov, sizeof(ov), &len, &rc);
        CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP && rc == 777 && len == 888 && memcmp(ov, "alpha.1", 7) == 0,
              "format pre/dst overlap rejected untouched, got %d", (int)st);
        st = rhn_semver_format_checked(1, 2, 3, NULL, 0, ov, 7, ov, sizeof(ov), &len, &rc);
        CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP && rc == 777 && len == 888 && memcmp(ov, "alpha.1", 7) == 0,
              "format build/dst overlap rejected untouched, got %d", (int)st);
        st = rhn_semver_format_checked(1, 2, 3, NULL, 0, NULL, 0, ov, sizeof(ov), (size_t *)(void *)ov, &rc);
        CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP && rc == 777,
              "format out_len/dst overlap rejected untouched, got %d", (int)st);
        st = rhn_semver_parse_checked(ov, sizeof(SemVer), (SemVer *)(void *)ov, &rc);
        CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP && rc == 777, "parse src/out_ver overlap, got %d", (int)st);
        st = rhn_semver_cmp_checked(ov, 8, (const uint8_t *)v1, 5, (int32_t *)(void *)ov, &rc);
        CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP && rc == 777, "cmp scalar out_cmp overlap, got %d", (int)st);
        st = rhn_semver_cmp_checked((const uint8_t *)v1, strlen(v1), (const uint8_t *)v2, strlen(v2), &cmp, &cmp);
        CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP, "cmp out_cmp/out_result overlap, got %d", (int)st);
        st = rhn_semver_matches_req_checked(ov, 8, (const uint8_t *)req, strlen(req), (int32_t *)(void *)ov, &rc);
        CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP && rc == 777, "matches_req scalar overlap, got %d", (int)st);
        st = rhn_semver_matches_req_checked((const uint8_t *)v1, strlen(v1), (const uint8_t *)req, strlen(req), &m, &m);
        CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP, "matches_req out_matches/out_result overlap, got %d", (int)st);
        st = rhn_semver_eq_with_build_checked(ov, 8, (const uint8_t *)v1, 5, (int32_t *)(void *)ov, &rc);
        CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP && rc == 777, "eq_with_build scalar overlap, got %d", (int)st);
        st = rhn_semver_cmp_parts_checked(1, 0, 0, ov, 7, 1, 0, 0, NULL, 0, (int32_t *)(void *)ov, &rc);
        CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP && rc == 777, "cmp_parts scalar overlap, got %d", (int)st);
        st = rhn_semver_matches_req_parts_checked(1, 0, 0, ov, 7, (const uint8_t *)req, strlen(req), (int32_t *)(void *)ov, &rc);
        CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP && rc == 777, "matches_req_parts scalar overlap, got %d", (int)st);
    }

    // Misaligned pointer rejection via uintptr_t (never dereferenced by test) + sentinel non-mutation.
    {
        _Alignas(8) uint8_t raw_align[sizeof(SemVer) + 8];
        memset(raw_align, 0xCC, sizeof(raw_align));
        uintptr_t mis_sv = (uintptr_t)(raw_align + 1);
        rc = 777;
        st = rhn_semver_parse_checked((const uint8_t *)v1, strlen(v1), (SemVer *)mis_sv, &rc);
        CHECK(st == RHENIUM_CHECKED_ERR_MISALIGNED && rc == 777 && raw_align[1] == 0xCC,
              "misaligned SemVer* rejected untouched, got %d", (int)st);
        uintptr_t mis_i32 = (uintptr_t)(raw_align + 1);
        st = rhn_semver_cmp_checked((const uint8_t *)v1, strlen(v1), (const uint8_t *)v2, strlen(v2), (int32_t *)mis_i32, &rc);
        CHECK(st == RHENIUM_CHECKED_ERR_MISALIGNED && rc == 777 && raw_align[1] == 0xCC,
              "misaligned int32_t* rejected untouched, got %d", (int)st);
    }

    if (g_failures == before) {
        printf("PASS: all 10 --checked-exports boundary wrappers (OK, self-alias, NULL, empty-NULL, OVERLAP, MISALIGNED)\n");
    }
}

int main(void) {
    test_parse_and_validate();
    test_precedence_and_comparison();
    test_format();
    test_ranges_and_requirements();
    test_checked_exports_wrappers();

    if (g_failures != 0) {
        fprintf(stderr, "FAILED: %d check(s) failed\n", g_failures);
        return 1;
    }
    printf("ALL semver.v2 TESTS PASSED!\n");
    return 0;
}
