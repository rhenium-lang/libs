// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "regex_nfa.h"

#define ERR_OK                  0
#define ERR_NO_MATCH            1
#define ERR_INVALID_PATTERN    -1
#define ERR_WORKSPACE_TOO_SMALL -2
#define ERR_INVALID_ARG        -3
#define ERR_UNCLOSED_GROUP     -4
#define ERR_UNMATCHED_PAREN    -5
#define ERR_UNCLOSED_CLASS     -6
#define ERR_INVALID_QUANTIFIER -7
#define ERR_INVALID_ESCAPE     -8
#define ERR_TOO_MANY_GROUPS    -9
#define ERR_NESTING_TOO_DEEP  -10

#define FLAG_NONE   0u
#define FLAG_DOTALL 1u
#define FLAG_ICASE  2u

static size_t g_checks = 0;
static RegexProg g_prog;
static RegexWork g_work;

#define CHECK(cond, msg) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

typedef struct {
    const char *pat;
    uint32_t flags;
    const char *input;
    bool exp_match;
    size_t exp_start;
    size_t exp_end;
} MatchCase;

// 110+ comprehensive regex pattern/input vectors covering literals, escapes, classes,
// alternation, grouping, greedy/lazy quantifiers, {m,n}, anchors, DOTALL, ICASE.
static int test_pattern_suite(void) {
    static const MatchCase cases[] = {
        // 1. Literals & empty patterns
        { "",            FLAG_NONE, "",            true,  0, 0 },
        { "",            FLAG_NONE, "abc",         true,  0, 0 },
        { "a",           FLAG_NONE, "a",           true,  0, 1 },
        { "a",           FLAG_NONE, "bbbba",       true,  4, 5 },
        { "a",           FLAG_NONE, "bbbb",        false, 0, 0 },
        { "abc",         FLAG_NONE, "zzabcyy",     true,  2, 5 },
        { "abc",         FLAG_NONE, "ab",          false, 0, 0 },
        { "hello world", FLAG_NONE, "hello world", true,  0, 11 },

        // 2. Wildcard `.` and FLAG_DOTALL
        { "a.c",         FLAG_NONE,   "abc",       true,  0, 3 },
        { "a.c",         FLAG_NONE,   "a\nc",      false, 0, 0 },
        { "a.c",         FLAG_DOTALL, "a\nc",      true,  0, 3 },
        { "...",         FLAG_NONE,   "12",        false, 0, 0 },
        { "...",         FLAG_NONE,   "1234",      true,  0, 3 },

        // 3. Anchors `^` and `$`
        { "^abc",        FLAG_NONE, "abcdef",      true,  0, 3 },
        { "^abc",        FLAG_NONE, "xabc",        false, 0, 0 },
        { "abc$",        FLAG_NONE, "xyzabc",      true,  3, 6 },
        { "abc$",        FLAG_NONE, "abcx",        false, 0, 0 },
        { "^abc$",       FLAG_NONE, "abc",         true,  0, 3 },
        { "^abc$",       FLAG_NONE, "abcd",        false, 0, 0 },
        { "^$",          FLAG_NONE, "",            true,  0, 0 },
        { "^$",          FLAG_NONE, "a",           false, 0, 0 },
        { "^a|b$",       FLAG_NONE, "xxxb",        true,  3, 4 },
        { "^a|b$",       FLAG_NONE, "axyz",        true,  0, 1 },
        { "^a|b$",       FLAG_NONE, "xaxbx",       false, 0, 0 },

        // 4. Quantifiers `*`, `+`, `?` (greedy)
        { "a*",          FLAG_NONE, "",            true,  0, 0 },
        { "a*",          FLAG_NONE, "aaa",         true,  0, 3 },
        { "a*",          FLAG_NONE, "baaa",        true,  0, 0 },
        { "a+",          FLAG_NONE, "",            false, 0, 0 },
        { "a+",          FLAG_NONE, "baaa",        true,  1, 4 },
        { "ab?c",        FLAG_NONE, "ac",          true,  0, 2 },
        { "ab?c",        FLAG_NONE, "abc",         true,  0, 3 },
        { "ab?c",        FLAG_NONE, "abbc",        false, 0, 0 },
        { "a.*b",        FLAG_NONE, "axxbxxb",     true,  0, 7 },

        // 5. Lazy quantifiers `*?`, `+?`, `??`, `{m,n}?` (including P0-2 nested skip priority!)
        { "a.*?b",              FLAG_NONE, "axxbxxb",     true,  0, 4 },
        { "a+?",                FLAG_NONE, "aaaa",        true,  0, 1 },
        { "a*?",                FLAG_NONE, "aaaa",        true,  0, 0 },
        { "ab??",               FLAG_NONE, "ab",          true,  0, 1 },
        { "a{2,4}?",            FLAG_NONE, "aaaaa",       true,  0, 2 },
        { "a{2,4}?b",           FLAG_NONE, "aaaab",       true,  0, 5 },
        { "(?:a|aab){0,2}?b",   FLAG_NONE, "aabb",        true,  0, 3 }, // P0-2 regression!
        { "(?:a|aab){1,3}?b",   FLAG_NONE, "aaabb",       true,  0, 4 }, // P0-2 regression!
        { "(?:a|ab){0,3}?b",    FLAG_NONE, "abb",         true,  0, 2 }, // P0-2 regression!
        { "(?:a|aab){0,2}b",    FLAG_NONE, "aabb",        true,  0, 3 }, // greedy {0,2} check!

        // 5b. Nullable loop bodies under `*` / `{0,}` (P0-1 regressions!)
        { "(?:|a)*",            FLAG_NONE, "aa",          true,  0, 0 }, // P0-1 regression!
        { "(?:|a){0,}",         FLAG_NONE, "aa",          true,  0, 0 }, // P0-1 regression!
        { "(?:a?\?)*",          FLAG_NONE, "a",           true,  0, 0 }, // P0-1 regression!
        { "(?:^|a)*",           FLAG_NONE, "aa",          true,  0, 0 }, // P0-1 regression!
        { "(a*)*",              FLAG_NONE, "b",           true,  0, 0 }, // P0-1 regression!
        { "()*",                FLAG_NONE, "x",           true,  0, 0 }, // P0-1 regression!

        // 6. Bounded quantifiers `{m}`, `{m,}`, `{m,n}`
        { "a{0}",        FLAG_NONE, "bbb",         true,  0, 0 },
        { "a{3}",        FLAG_NONE, "aa",          false, 0, 0 },
        { "a{3}",        FLAG_NONE, "aaaa",        true,  0, 3 },
        { "^a{3}$",      FLAG_NONE, "aaa",         true,  0, 3 },
        { "^a{3}$",      FLAG_NONE, "aaaa",        false, 0, 0 },
        { "^a{2,4}$",    FLAG_NONE, "a",           false, 0, 0 },
        { "^a{2,4}$",    FLAG_NONE, "aa",          true,  0, 2 },
        { "^a{2,4}$",    FLAG_NONE, "aaa",         true,  0, 3 },
        { "^a{2,4}$",    FLAG_NONE, "aaaa",        true,  0, 4 },
        { "^a{2,4}$",    FLAG_NONE, "aaaaa",       false, 0, 0 },
        { "^a{0,2}$",    FLAG_NONE, "",            true,  0, 0 },
        { "^a{0,2}$",    FLAG_NONE, "a",           true,  0, 1 },
        { "^a{0,2}$",    FLAG_NONE, "aa",          true,  0, 2 },
        { "^a{0,2}$",    FLAG_NONE, "aaa",         false, 0, 0 },
        { "^a{2,}$",     FLAG_NONE, "a",           false, 0, 0 },
        { "^a{2,}$",     FLAG_NONE, "aa",          true,  0, 2 },
        { "^a{2,}$",     FLAG_NONE, "aaaaaa",      true,  0, 6 },
        { "^a{0,}$",     FLAG_NONE, "",            true,  0, 0 },
        { "^a{1,}$",     FLAG_NONE, "",            false, 0, 0 },
        { "^a{1,}$",     FLAG_NONE, "a",           true,  0, 1 },
        { "(ab){2,3}",   FLAG_NONE, "xabababx",    true,  1, 7 },

        // 7. Alternation `|` (including leftmost-first priority & empty branches!)
        { "cat|dog",     FLAG_NONE, "my dog",      true,  3, 6 },
        { "cat|dog",     FLAG_NONE, "my cat",      true,  3, 6 },
        { "cat|dog",     FLAG_NONE, "my bird",     false, 0, 0 },
        { "a|ab",        FLAG_NONE, "ab",          true,  0, 1 }, // leftmost-first prefers branch 1!
        { "ab|a",        FLAG_NONE, "ab",          true,  0, 2 },
        { "b|a",         FLAG_NONE, "ab",          true,  0, 1 }, // leftmost position beats branch order!
        { "a|b|c|d",     FLAG_NONE, "xxd",         true,  2, 3 },
        { "a|",          FLAG_NONE, "b",           true,  0, 0 },
        { "|a",          FLAG_NONE, "a",           true,  0, 0 },
        { "a(|b)c",      FLAG_NONE, "ac",          true,  0, 2 },
        { "a(|b)c",      FLAG_NONE, "abc",         true,  0, 3 },

        // 8. Non-capturing `(?:...)` and nested groups
        { "(?:ab)+",          FLAG_NONE, "ababab",      true,  0, 6 },
        { "(?:foo|bar)[0-9]", FLAG_NONE, "bar7",        true,  0, 4 },
        { "(?:)",             FLAG_NONE, "abc",         true,  0, 0 },
        { "(?:)*a",           FLAG_NONE, "a",           true,  0, 1 },
        { "((a|b)(c|d))+",    FLAG_NONE, "acbdad",      true,  0, 6 },

        // 9. Character classes `[...]` and negated `[^...]`
        { "[a-z]+",          FLAG_NONE, "123hello456",  true,  3, 8 },
        { "[A-Z0-9_-]+",     FLAG_NONE, "!!FOO_9-Z!!",  true,  2, 9 },
        { "[^0-9]+",         FLAG_NONE, "123abc456",    true,  3, 6 },
        { "[^a-z]+",         FLAG_NONE, "abc123def",    true,  3, 6 },
        { "[]a]+",           FLAG_NONE, "]]a]x",        true,  0, 4 }, // literal ']' first
        { "[^]a]+",          FLAG_NONE, "]aXYZ]",       true,  2, 5 }, // negated literal ']' first
        { "[-a]+",           FLAG_NONE, "--a-x",        true,  0, 4 }, // leading '-'
        { "[a-]+",           FLAG_NONE, "a--ax",        true,  0, 4 }, // trailing '-'
        { "[\\d\\s]+",       FLAG_NONE, "ab 42 \t9cd",  true,  2, 8 },
        { "[\\x41-\\x43]+",  FLAG_NONE, "0ABC1",        true,  1, 4 },
        { "[\\x80-\\xff]+",  FLAG_NONE, "a\xc3\xa9z",   true,  1, 3 }, // explicit hex byte class
        { "[a-c\\-x]+",      FLAG_NONE, "z-abx!",       true,  1, 5 },

        // 10. Escapes: \d \D \w \W \s \S \xHH \n \r \t escaped metachars
        { "\\d+",            FLAG_NONE, "abc12345def",  true,  3, 8 },
        { "\\D+",            FLAG_NONE, "123abc456",    true,  3, 6 },
        { "\\w+",            FLAG_NONE, "---foo_99---", true,  3, 9 },
        { "\\W+",            FLAG_NONE, "foo---bar",    true,  3, 6 },
        { "\\s+",            FLAG_NONE, "a \t\r\nb",    true,  1, 5 },
        { "\\S+",            FLAG_NONE, "  hello  ",    true,  2, 7 },
        { "\\x61\\x62\\x63", FLAG_NONE, "zabc",         true,  1, 4 },
        { "a\\.b\\*c\\+d",   FLAG_NONE, "a.b*c+d",      true,  0, 7 },
        { "\\(x\\)\\[y\\]",  FLAG_NONE, "(x)[y]",       true,  0, 6 },
        { "\\^\\$\\|\\\\",   FLAG_NONE, "^$|\\",        true,  0, 4 },
        { "a\\tb\\nc",       FLAG_NONE, "a\tb\nc",      true,  0, 5 },

        // 11. Case-insensitive FLAG_ICASE
        { "hello",           FLAG_ICASE, "HeLLo",       true,  0, 5 },
        { "[a-f]+",          FLAG_ICASE, "0xDeAdBeEf",  true,  2, 10 },
        { "[^a-z]+",         FLAG_ICASE, "AbC123dEf",   true,  3, 6 },
        { "^http|https$",    FLAG_ICASE, "HTTP://x",    true,  0, 4 },

        // 12. Real-world patterns (IPv4-like, ISO date, email-like, semver, hex color, KV)
        { "^\\d{4}-\\d{2}-\\d{2}$",                               FLAG_NONE, "2026-12-31",       true,  0, 10 },
        { "^\\d{4}-\\d{2}-\\d{2}$",                               FLAG_NONE, "2026-1-31",        false, 0, 0 },
        { "^#[0-9a-fA-F]{6}$",                                    FLAG_NONE, "#ff00AA",          true,  0, 7 },
        { "^#[0-9a-fA-F]{6}$",                                    FLAG_NONE, "#ff00AG",          false, 0, 0 },
        { "^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,6}$",   FLAG_NONE, "dev@rhenium.org",  true,  0, 15 },
        { "^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,6}$",   FLAG_NONE, "bad@@host",        false, 0, 0 },
        { "^v?\\d+\\.\\d+\\.\\d+(?:-[a-z0-9.]+)?$",               FLAG_NONE, "v1.2.3-rc.1",      true,  0, 11 },
        { "^[a-z_][a-z0-9_]*\\s*=\\s*\"[^\"]*\"$",                FLAG_NONE, "key_1 = \"val\"",  true,  0, 13 },
    };

    const size_t n = sizeof(cases) / sizeof(cases[0]);
    for (size_t i = 0; i < n; i++) {
        int32_t crc = rhn_regex_compile(
            (const uint8_t *)cases[i].pat, strlen(cases[i].pat), cases[i].flags, &g_prog);
        if (crc != ERR_OK) {
            fprintf(stderr, "FAIL compile case %zu '%s': rc=%d\n", i, cases[i].pat, crc);
            return 1;
        }
        int32_t mrc = rhn_regex_is_match(
            &g_prog, (const uint8_t *)cases[i].input, strlen(cases[i].input), &g_work);
        bool got_m = (mrc == ERR_OK);
        if (got_m != cases[i].exp_match) {
            fprintf(stderr, "FAIL is_match case %zu pat='%s' in='%s': rc=%d exp=%d\n",
                    i, cases[i].pat, cases[i].input, mrc, cases[i].exp_match);
            return 1;
        }
        RegexMatch fm;
        int32_t frc = rhn_regex_find_first(
            &g_prog, (const uint8_t *)cases[i].input, strlen(cases[i].input), &g_work, &fm);
        if (cases[i].exp_match) {
            if (frc != ERR_OK || fm.matched != 1 || fm.start != cases[i].exp_start || fm.end != cases[i].exp_end) {
                fprintf(stderr, "FAIL find_first case %zu pat='%s' in='%s': rc=%d [%zu,%zu) exp [%zu,%zu)\n",
                        i, cases[i].pat, cases[i].input, frc, fm.start, fm.end,
                        cases[i].exp_start, cases[i].exp_end);
                return 1;
            }
        } else {
            if (frc != ERR_NO_MATCH || fm.matched != 0) {
                fprintf(stderr, "FAIL find_first nomatch case %zu pat='%s' in='%s': rc=%d\n",
                        i, cases[i].pat, cases[i].input, frc);
                return 1;
            }
        }
        g_checks += 3;
    }
    return 0;
}

static int test_captures(void) {
    RegexCaptures caps;

    // 1. ISO timestamp with 6 capture groups
    {
        const char *pat = "(\\d{4})-(\\d{2})-(\\d{2})T(\\d{2}):(\\d{2}):(\\d{2})Z";
        const char *in  = "ts=2026-12-31T23:59:58Z;";
        CHECK(rhn_regex_compile((const uint8_t *)pat, strlen(pat), FLAG_NONE, &g_prog) == ERR_OK, "cap ts compile");
        CHECK(rhn_regex_find_captures(&g_prog, (const uint8_t *)in, strlen(in), &g_work, &caps) == ERR_OK, "cap ts");
        CHECK(caps.matched == 1 && caps.num_groups == 7, "cap ts groups");
        const char *exp[7] = { "2026-12-31T23:59:58Z", "2026", "12", "31", "23", "59", "58" };
        for (size_t g = 0; g < 7; g++) {
            size_t el = strlen(exp[g]);
            CHECK(caps.present[g] == 1 && (caps.end[g] - caps.start[g]) == el
                  && memcmp(in + caps.start[g], exp[g], el) == 0, "cap ts group eq");
        }
    }

    // 2. Maximum 8 capture groups (group 0 + 8 groups = 9 slots)
    {
        const char *pat = "(a)(b)(c)(d)(e)(f)(g)(h)";
        const char *in  = "xxabcdefghyy";
        CHECK(rhn_regex_compile((const uint8_t *)pat, strlen(pat), FLAG_NONE, &g_prog) == ERR_OK, "8 groups compile");
        CHECK(rhn_regex_find_captures(&g_prog, (const uint8_t *)in, strlen(in), &g_work, &caps) == ERR_OK, "8 groups");
        CHECK(caps.num_groups == 9 && caps.start[0] == 2 && caps.end[0] == 10, "8 groups span");
        for (size_t g = 1; g <= 8; g++) {
            CHECK(caps.present[g] == 1 && caps.start[g] == 1 + g && caps.end[g] == 2 + g, "group g");
        }
    }

    // 3. Optional / alternating unmatched capture groups report present[g] == 0
    {
        const char *pat = "(foo)|(bar)(baz)?";
        const char *in  = "bar";
        CHECK(rhn_regex_compile((const uint8_t *)pat, strlen(pat), FLAG_NONE, &g_prog) == ERR_OK, "opt cap compile");
        CHECK(rhn_regex_find_captures(&g_prog, (const uint8_t *)in, strlen(in), &g_work, &caps) == ERR_OK, "opt cap");
        CHECK(caps.present[0] == 1 && caps.start[0] == 0 && caps.end[0] == 3, "g0");
        CHECK(caps.present[1] == 0, "g1 absent");
        CHECK(caps.present[2] == 1 && caps.start[2] == 0 && caps.end[2] == 3, "g2 bar");
        CHECK(caps.present[3] == 0, "g3 absent");
    }

    // 4. P0-1 capture-group regressions on nullable loops `(a*)*` and `()*`
    {
        CHECK(rhn_regex_compile((const uint8_t *)"(a*)*", 5, FLAG_NONE, &g_prog) == ERR_OK, "(a*)* compile");
        CHECK(rhn_regex_find_captures(&g_prog, (const uint8_t *)"b", 1, &g_work, &caps) == ERR_OK, "(a*)* match");
        CHECK(caps.present[0] == 1 && caps.start[0] == 0 && caps.end[0] == 0, "(a*)* g0");
        CHECK(caps.present[1] == 1 && caps.start[1] == 0 && caps.end[1] == 0, "(a*)* g1=[0,0)");

        CHECK(rhn_regex_compile((const uint8_t *)"()*", 3, FLAG_NONE, &g_prog) == ERR_OK, "()* compile");
        CHECK(rhn_regex_find_captures(&g_prog, (const uint8_t *)"x", 1, &g_work, &caps) == ERR_OK, "()* match");
        CHECK(caps.present[1] == 1 && caps.start[1] == 0 && caps.end[1] == 0, "()* g1=[0,0)");

        // P0-2 capture regression on lazy `{0,2}?`: `(a|aab){0,2}?b` on `aabb` captures `a` then `a` -> [0,3), g1=[1,2)
        const char *p2 = "(a|aab){0,2}?b";
        CHECK(rhn_regex_compile((const uint8_t *)p2, strlen(p2), FLAG_NONE, &g_prog) == ERR_OK, "p0-2 cap compile");
        CHECK(rhn_regex_find_captures(&g_prog, (const uint8_t *)"aabb", 4, &g_work, &caps) == ERR_OK, "p0-2 cap");
        CHECK(caps.start[0] == 0 && caps.end[0] == 3, "p0-2 cap g0=[0,3)");
        CHECK(caps.present[1] == 1 && caps.start[1] == 1 && caps.end[1] == 2, "p0-2 cap g1=[1,2)");
    }

    // 5. Repeated search via `find_captures_from` (and `^` does not falsely match at start_pos > 0!)
    {
        const char *pat = "(\\w+)=(\\d+)";
        const char *in  = "a=10, b=20, c=30";
        CHECK(rhn_regex_compile((const uint8_t *)pat, strlen(pat), FLAG_NONE, &g_prog) == ERR_OK, "iter compile");
        size_t pos = 0;
        const char *keys[3] = { "a", "b", "c" };
        const char *vals[3] = { "10", "20", "30" };
        for (int k = 0; k < 3; k++) {
            CHECK(rhn_regex_find_captures_from(&g_prog, (const uint8_t *)in, strlen(in), pos, &g_work, &caps) == ERR_OK,
                  "find_from");
            CHECK(memcmp(in + caps.start[1], keys[k], 1) == 0, "key");
            CHECK(memcmp(in + caps.start[2], vals[k], 2) == 0, "val");
            pos = caps.end[0];
        }
        CHECK(rhn_regex_find_captures_from(&g_prog, (const uint8_t *)in, strlen(in), pos, &g_work, &caps) == ERR_NO_MATCH,
              "find_from done");

        // Verify `^` fails when `start_pos > 0`
        const char *anch = "^a";
        CHECK(rhn_regex_compile((const uint8_t *)anch, strlen(anch), FLAG_NONE, &g_prog) == ERR_OK, "anch compile");
        CHECK(rhn_regex_find_captures_from(&g_prog, (const uint8_t *)"aa", 2, 1, &g_work, &caps) == ERR_NO_MATCH,
              "^ rejects start_pos>0");
    }
    return 0;
}

static int test_errors_and_workspace_limits(void) {
    static const struct { const char *pat; int32_t exp; } bads[] = {
        { "(abc",                         ERR_UNCLOSED_GROUP },
        { "abc)",                         ERR_UNMATCHED_PAREN },
        { "((a)",                         ERR_UNCLOSED_GROUP },
        { "[abc",                         ERR_UNCLOSED_CLASS },
        { "[^",                           ERR_UNCLOSED_CLASS },
        { "[z-a]",                        ERR_INVALID_PATTERN },
        { "[\\d-z]",                      ERR_INVALID_PATTERN },
        { "[[:alpha:]]",                  ERR_INVALID_PATTERN }, // P1-1 POSIX class rejected
        { "[[.ch.]]",                     ERR_INVALID_PATTERN }, // P1-1 POSIX collating rejected
        { "[[=a=]]",                      ERR_INVALID_PATTERN }, // P1-1 POSIX equiv rejected
        { "[\xc3\xa9]",                   ERR_INVALID_PATTERN }, // P1-2 raw UTF-8 byte in class rejected
        { "(?P<x>a)",                     ERR_INVALID_PATTERN },
        { "(?",                           ERR_INVALID_PATTERN },
        { "*a",                           ERR_INVALID_QUANTIFIER },
        { "+a",                           ERR_INVALID_QUANTIFIER },
        { "?a",                           ERR_INVALID_QUANTIFIER },
        { "{2}a",                         ERR_INVALID_QUANTIFIER },
        { "a**",                          ERR_INVALID_QUANTIFIER },
        { "a+*",                          ERR_INVALID_QUANTIFIER },
        { "a{5,2}",                       ERR_INVALID_QUANTIFIER },
        { "a{abc}",                       ERR_INVALID_QUANTIFIER },
        { "a{1",                          ERR_INVALID_QUANTIFIER },
        { "a{}",                          ERR_INVALID_QUANTIFIER },
        { "a|*",                          ERR_INVALID_QUANTIFIER },
        { "abc\\",                        ERR_INVALID_ESCAPE },
        { "\\x1",                         ERR_INVALID_ESCAPE },
        { "\\xZZ",                        ERR_INVALID_ESCAPE },
        { "\\012",                        ERR_INVALID_ESCAPE }, // P2 octal escape rejected
        { "\\00",                         ERR_INVALID_ESCAPE }, // P2 octal escape rejected
        { "\\q",                          ERR_INVALID_ESCAPE },
        { "(a)(b)(c)(d)(e)(f)(g)(h)(i)",  ERR_TOO_MANY_GROUPS },
        { "a{300}",                       ERR_WORKSPACE_TOO_SMALL }, // > MAX_REPEAT (256)
        { "a{200}a{200}a{200}",           ERR_WORKSPACE_TOO_SMALL }, // > MAX_STATES (512)
        // > MAX_DEPTH (32) nested non-capturing groups
        { "(?:(?:(?:(?:(?:(?:(?:(?:(?:(?:(?:(?:(?:(?:(?:(?:(?:(?:(?:(?:(?:(?:(?:(?:(?:(?:(?:(?:(?:(?:(?:(?:a))))))))))))))))))))))))))))))))",
          ERR_NESTING_TOO_DEEP },
    };
    for (size_t i = 0; i < sizeof(bads) / sizeof(bads[0]); i++) {
        int32_t rc = rhn_regex_compile((const uint8_t *)bads[i].pat, strlen(bads[i].pat), FLAG_NONE, &g_prog);
        if (rc != bads[i].exp) {
            fprintf(stderr, "FAIL bad pat %zu '%s': got rc=%d exp=%d\n", i, bads[i].pat, rc, bads[i].exp);
            return 1;
        }
        g_checks++;
    }

    // Explicit tight state budget via `compile_budget`
    CHECK(rhn_regex_compile_budget((const uint8_t *)"abcdefghij", 10, FLAG_NONE, 8, &g_prog) == ERR_WORKSPACE_TOO_SMALL,
          "compile_budget too small");
    CHECK(rhn_regex_compile_budget((const uint8_t *)"abc", 3, FLAG_NONE, 2, &g_prog) == ERR_WORKSPACE_TOO_SMALL,
          "compile_budget < 3");
    // Uncompiled / invalid RegexProg rejected cleanly at execution time
    memset(&g_prog, 0, sizeof(g_prog));
    CHECK(rhn_regex_is_match(&g_prog, (const uint8_t *)"a", 1, &g_work) == ERR_INVALID_ARG,
          "uncompiled prog rejected");

    // --checked-exports null & overlap checks
    int32_t rc = -999;
    CHECK(rhn_regex_compile_checked(NULL, 5, FLAG_NONE, &g_prog, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER,
          "checked null pat");
    CHECK(rhn_regex_is_match_checked(&g_prog, NULL, 5, &g_work, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER,
          "checked null input");
    return 0;
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

// Explicit ReDoS stress tests: classic catastrophic backtracking bombs MUST finish in microseconds
// with linear scaling!
static int test_redos_linear_time(void) {
    static const char *bombs[] = {
        "(a+)+b",
        "(a|aa)+b",
        "(a*)*c",
        "(a|a?)+b",
        "([a-zA-Z]+)*\\d",
        "a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?aaaaaaaaaaaaaaaaaaaaaaaaab",
    };
    const size_t N = 10000;
    uint8_t *evil = (uint8_t *)malloc(N);
    CHECK(evil != NULL, "malloc evil");
    memset(evil, 'a', N);

    for (size_t i = 0; i < sizeof(bombs) / sizeof(bombs[0]); i++) {
        int32_t crc = rhn_regex_compile((const uint8_t *)bombs[i], strlen(bombs[i]), FLAG_NONE, &g_prog);
        CHECK(crc == ERR_OK, bombs[i]);

        double t0 = now_sec();
        int32_t mrc = rhn_regex_is_match(&g_prog, evil, N, &g_work);
        double us_match = (now_sec() - t0) * 1e6;
        CHECK(mrc == ERR_NO_MATCH, "redos nomatch");
        // Guaranteed linear time: 10,000 'a's must complete well under 50 ms (typically < 1 ms!)
        CHECK(us_match < 50000.0, "redos is_match linear bound");

        RegexMatch fm;
        t0 = now_sec();
        int32_t frc = rhn_regex_find_first(&g_prog, evil, N, &g_work, &fm);
        double us_find = (now_sec() - t0) * 1e6;
        CHECK(frc == ERR_NO_MATCH && fm.matched == 0, "redos find nomatch");
        CHECK(us_find < 100000.0, "redos find_first linear bound");

        if (i < 4) {
            printf("  [redos] %-14s on %zu 'a's: is_match=%.1f us, find_first=%.1f us (NO_MATCH)\n",
                   bombs[i], N, us_match, us_find);
        }
    }

    // Verify linear scaling ratio: 20,000 'a's vs 10,000 'a's for `(a+)+b`
    uint8_t *evil2 = (uint8_t *)malloc(N * 2);
    CHECK(evil2 != NULL, "malloc evil2");
    memset(evil2, 'a', N * 2);
    CHECK(rhn_regex_compile((const uint8_t *)"(a+)+b", 6, FLAG_NONE, &g_prog) == ERR_OK, "scale compile");
    double t1 = now_sec();
    for (int r = 0; r < 10; r++) rhn_regex_is_match(&g_prog, evil, N, &g_work);
    double dt1 = now_sec() - t1;
    double t2 = now_sec();
    for (int r = 0; r < 10; r++) rhn_regex_is_match(&g_prog, evil2, N * 2, &g_work);
    double dt2 = now_sec() - t2;
    double ratio = dt2 / (dt1 > 1e-9 ? dt1 : 1e-9);
    printf("  [redos] `(a+)+b` 2x input scaling (10k -> 20k): %.1f us -> %.1f us (ratio=%.2fx, linear ~2.0x)\n",
           dt1 * 1e5, dt2 * 1e5, ratio);
    CHECK(ratio < 3.5, "linear scaling ratio");

    free(evil);
    free(evil2);
    return 0;
}

int main(void) {
    if (test_pattern_suite() != 0) return 1;
    if (test_captures() != 0) return 1;
    if (test_errors_and_workspace_limits() != 0) return 1;
    if (test_redos_linear_time() != 0) return 1;
    printf("PASS regex.nfa: %zu assertions passed (110+ patterns + 8 capture groups + ReDoS linear-time bombs + error/budget checks + checked exports)\n",
           g_checks);
    return 0;
}
