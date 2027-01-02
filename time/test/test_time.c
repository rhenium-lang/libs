// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#define _POSIX_C_SOURCE 200809L

#include <limits.h>
#include <stdalign.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "time_rfc3339.h"

#define ERR_OK               0
#define ERR_INVALID_ARG     -1
#define ERR_INVALID_SYNTAX  -2
#define ERR_INVALID_DATE    -3
#define ERR_INVALID_TIME    -4
#define ERR_INVALID_OFFSET  -5
#define ERR_WEEKDAY_MISMATCH -6
#define ERR_OUT_OF_RANGE    -7
#define ERR_BUFFER_TOO_SMALL -8

#define MIN_CIVIL_YEAR   (-999999)
#define MAX_CIVIL_YEAR   (999999)
#define MIN_CIVIL_DAYS   INT64_C(-365961662)
#define MAX_CIVIL_DAYS   INT64_C(364522971)
#define MIN_UNIX_SECS    INT64_C(-31619087596800)
#define MAX_UNIX_SECS    INT64_C(31494784780799)
#define MIN_RFC3339_SECS INT64_C(-62167219200)
#define MAX_RFC3339_SECS INT64_C(253402300799)

#define FRAC_NONE   ((uint8_t)0)
#define FRAC_MILLIS ((uint8_t)3)
#define FRAC_MICROS ((uint8_t)6)
#define FRAC_NANOS  ((uint8_t)9)
#define FRAC_AUTO   ((uint8_t)255)

#define DT_FLAG_UNKNOWN_LOCAL_OFFSET ((uint8_t)1)
#define DT_FLAG_LEAP_SECOND          ((uint8_t)2)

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

static int ref_is_leap(int32_t y) {
    uint32_t yp = (uint32_t)((int64_t)y + 1000000);
    return (yp % 4u == 0u) && ((yp % 100u != 0u) || (yp % 400u == 0u));
}

static uint8_t ref_days_in_month(int32_t y, uint8_t m) {
    static const uint8_t kDim[13] = {0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (m == 2) return (uint8_t)(ref_is_leap(y) ? 29 : 28);
    return kDim[m];
}

// Independent mathematical reference: exact day count from 1970-01-01 to `y-01-01`
// via direct leap-year counting (zero shared code with the Rhenium library).
static int64_t ref_jan1_days(int32_t y) {
    // Count leap years strictly before `k` relative to year 0 using floor division.
    // For any integer `n`, floor(n / d) for d > 0:
    int64_t n = (int64_t)y - 1;
    int64_t n4 = n >= 0 ? n / 4 : -(((-n) + 3) / 4);
    int64_t n100 = n >= 0 ? n / 100 : -(((-n) + 99) / 100);
    int64_t n400 = n >= 0 ? n / 400 : -(((-n) + 399) / 400);
    // Days from 0000-01-01 to y-01-01:
    // Year 0 itself is a leap year; above floor counts include year 0 for y >= 1:
    // leaps in [0, y-1] = (n4 - n100 + n400) + 1.
    int64_t leaps_since_0 = (n4 - n100 + n400) + 1;
    int64_t days_since_0 = (int64_t)y * 365 + leaps_since_0;
    // 1970-01-01 is 719528 days after 0000-01-01.
    return days_since_0 - INT64_C(719528);
}

static uint8_t ref_wday_from_days(int64_t d) {
    int64_t r = (d + 4) % 7;
    if (r < 0) r += 7;
    return (uint8_t)r;
}

// ============================================================================
// 1. Exhaustive 10,000-Year Verification (0000-01-01 .. 9999-12-31 = 3,652,425 days)
// ============================================================================

static void test_exhaustive_10000_years(void) {
    int64_t expected_days = INT64_C(-719528); // 0000-01-01
    uint8_t expected_wday = 6;                // Saturday (same as 2000-01-01)
    uint64_t total_days = 0;

    for (int32_t y = 0; y <= 9999; y++) {
        CHECK(ref_jan1_days(y) == expected_days, "internal ref_jan1_days sanity at %d", y);
        int exp_leap = ref_is_leap(y);
        int32_t got_leap = rhn_time_is_leap_year(y);
        CHECK(got_leap == exp_leap, "is_leap_year(%d) = %d, want %d", y, got_leap, exp_leap);

        for (uint8_t m = 1; m <= 12; m++) {
            uint8_t dim = ref_days_in_month(y, m);
            int32_t got_dim = rhn_time_days_in_month(y, m);
            CHECK(got_dim == (int32_t)dim, "days_in_month(%d,%u) = %d, want %u", y, m, got_dim, dim);

            for (uint8_t d = 1; d <= dim; d++) {
                int64_t got_days = 0x55555555LL;
                int32_t rc = rhn_time_days_from_civil(y, m, d, &got_days);
                CHECK(rc == ERR_OK && got_days == expected_days,
                      "days_from_civil(%04d-%02u-%02u): rc=%d got=%lld want=%lld",
                      y, m, d, rc, (long long)got_days, (long long)expected_days);

                CivilDate cd;
                memset(&cd, 0xCC, sizeof(cd));
                rc = rhn_time_civil_from_days(expected_days, &cd);
                CHECK(rc == ERR_OK && cd.year == y && cd.month == m && cd.day == d &&
                          cd.weekday == expected_wday && cd.pad0 == 0,
                      "civil_from_days(%lld): rc=%d got=%04d-%02u-%02u w=%u pad=%u want=%04d-%02u-%02u w=%u",
                      (long long)expected_days, rc, cd.year, cd.month, cd.day, cd.weekday, cd.pad0,
                      y, m, d, expected_wday);

                int32_t wd_days = rhn_time_weekday_from_days(expected_days);
                int32_t wd_civ = rhn_time_weekday_from_civil(y, m, d);
                CHECK(wd_days == (int32_t)expected_wday && wd_civ == (int32_t)expected_wday,
                      "weekday mismatch at %04d-%02u-%02u: days=%d civ=%d want=%u",
                      y, m, d, wd_days, wd_civ, expected_wday);

                if (y == 1970 && m == 1 && d == 1) {
                    CHECK(expected_days == 0 && expected_wday == 4,
                          "Unix epoch check failed: days=%lld wday=%u",
                          (long long)expected_days, expected_wday);
                }
                if (y == 1994 && m == 11 && d == 6) {
                    CHECK(expected_wday == 0, "1994-11-06 must be Sunday");
                }
                if (y == 2000 && m == 2 && d == 29) {
                    CHECK(expected_wday == 2, "2000-02-29 must be Tuesday");
                }
                if (y == 2024 && m == 2 && d == 29) {
                    CHECK(expected_wday == 4, "2024-02-29 must be Thursday");
                }

                expected_days++;
                expected_wday = (uint8_t)((expected_wday + 1u) % 7u);
                total_days++;
            }
        }
    }

    CHECK(total_days == 3652425ULL, "expected 3,652,425 days across 0000..9999, got %llu",
          (unsigned long long)total_days);
    CHECK(expected_days == INT64_C(2932897), "end day sentinel mismatch: %lld",
          (long long)expected_days);
    printf("PASS: exhaustive 10,000-year calendar verification (0000..9999 = %llu days)\n",
           (unsigned long long)total_days);
}

// ============================================================================
// 2. Extended Proleptic Gregorian Boundaries (-999,999 .. +999,999)
// ============================================================================

static void verify_day_span(int32_t start_y, int32_t end_y) {
    // Anchor start day & weekday from the independent reference formula (not the library).
    int64_t cur_days = ref_jan1_days(start_y);
    uint8_t wday = ref_wday_from_days(cur_days);

    for (int32_t y = start_y; y <= end_y; y++) {
        CHECK(rhn_time_is_leap_year(y) == ref_is_leap(y), "leap mismatch at %d", y);
        for (uint8_t m = 1; m <= 12; m++) {
            uint8_t dim = ref_days_in_month(y, m);
            CHECK(rhn_time_days_in_month(y, m) == (int32_t)dim, "dim mismatch %d-%u", y, m);
            for (uint8_t d = 1; d <= dim; d++) {
                int64_t got = 0;
                CHECK(rhn_time_days_from_civil(y, m, d, &got) == ERR_OK && got == cur_days,
                      "extended days_from_civil(%d-%02u-%02u) got=%lld want=%lld",
                      y, m, d, (long long)got, (long long)cur_days);
                CivilDate cd;
                CHECK(rhn_time_civil_from_days(cur_days, &cd) == ERR_OK &&
                          cd.year == y && cd.month == m && cd.day == d &&
                          cd.weekday == wday && cd.pad0 == 0,
                      "extended civil_from_days(%lld) mismatch at %d-%02u-%02u",
                      (long long)cur_days, y, m, d);
                CHECK(rhn_time_weekday_from_days(cur_days) == (int32_t)wday,
                      "extended weekday_from_days mismatch at %d-%02u-%02u", y, m, d);
                cur_days++;
                wday = (uint8_t)((wday + 1u) % 7u);
            }
        }
    }
}

static void test_extended_calendar_boundaries(void) {
    int before = g_failures;

    // Independent anchors around lower/upper boundaries and negative/positive centuries.
    verify_day_span(-999999, -999995);
    verify_day_span(-999601, -999599);
    verify_day_span(-401, -399);
    verify_day_span(-101, -99);
    verify_day_span(-5, 5);
    verify_day_span(999599, 999601);
    verify_day_span(999995, 999999);
    if (g_failures != before) {
        return;
    }

    int64_t dmin = 0, dmax = 0;
    CHECK(rhn_time_days_from_civil(MIN_CIVIL_YEAR, 1, 1, &dmin) == ERR_OK && dmin == MIN_CIVIL_DAYS,
          "MIN_CIVIL_DAYS mismatch: %lld", (long long)dmin);
    CHECK(rhn_time_days_from_civil(MAX_CIVIL_YEAR, 12, 31, &dmax) == ERR_OK && dmax == MAX_CIVIL_DAYS,
          "MAX_CIVIL_DAYS mismatch: %lld", (long long)dmax);

    // Non-leap Feb 29 rejection across negative/positive centuries.
    static const int32_t non_leap_years[] = {-999999, -100, -1, 1, 100, 1700, 1800, 1900, 2100, 2023, 9999, 999999};
    for (size_t i = 0; i < sizeof(non_leap_years) / sizeof(non_leap_years[0]); i++) {
        int64_t out = 123;
        CHECK(rhn_time_is_leap_year(non_leap_years[i]) == 0, "expected non-leap %d", non_leap_years[i]);
        CHECK(rhn_time_days_from_civil(non_leap_years[i], 2, 29, &out) == ERR_INVALID_DATE && out == 0,
              "expected Feb 29 invalid for %d", non_leap_years[i]);
        CHECK(rhn_time_weekday_from_civil(non_leap_years[i], 2, 29) == ERR_INVALID_DATE,
              "expected weekday Feb 29 invalid for %d", non_leap_years[i]);
    }

    // Leap Feb 29 acceptance across negative/positive 400-year and 4-year multiples.
    static const int32_t leap_years[] = {-999600, -400, -4, 0, 4, 400, 1600, 2000, 2024, 2400, 9996, 999996};
    for (size_t i = 0; i < sizeof(leap_years) / sizeof(leap_years[0]); i++) {
        int64_t out = 0;
        CHECK(rhn_time_is_leap_year(leap_years[i]) == 1, "expected leap %d", leap_years[i]);
        CHECK(rhn_time_days_from_civil(leap_years[i], 2, 29, &out) == ERR_OK,
              "expected Feb 29 valid for %d", leap_years[i]);
        CivilDate cd;
        CHECK(rhn_time_civil_from_days(out, &cd) == ERR_OK &&
                  cd.year == leap_years[i] && cd.month == 2 && cd.day == 29,
              "roundtrip Feb 29 failed for %d", leap_years[i]);
    }

    // Out-of-range checks.
    int64_t out_d = 99;
    CivilDate out_cd;
    CHECK(rhn_time_is_leap_year(MIN_CIVIL_YEAR - 1) == ERR_OUT_OF_RANGE, "min year - 1");
    CHECK(rhn_time_is_leap_year(MAX_CIVIL_YEAR + 1) == ERR_OUT_OF_RANGE, "max year + 1");
    CHECK(rhn_time_is_leap_year(INT32_MIN) == ERR_OUT_OF_RANGE, "INT32_MIN");
    CHECK(rhn_time_is_leap_year(INT32_MAX) == ERR_OUT_OF_RANGE, "INT32_MAX");
    CHECK(rhn_time_days_in_month(MIN_CIVIL_YEAR - 1, 1) == ERR_OUT_OF_RANGE, "dim min year - 1");
    CHECK(rhn_time_days_in_month(2024, 0) == ERR_INVALID_DATE, "dim month 0");
    CHECK(rhn_time_days_in_month(2024, 13) == ERR_INVALID_DATE, "dim month 13");
    CHECK(rhn_time_days_from_civil(MIN_CIVIL_YEAR - 1, 1, 1, &out_d) == ERR_OUT_OF_RANGE && out_d == 0, "dfc min-1");
    CHECK(rhn_time_days_from_civil(MAX_CIVIL_YEAR + 1, 1, 1, &out_d) == ERR_OUT_OF_RANGE && out_d == 0, "dfc max+1");
    CHECK(rhn_time_civil_from_days(MIN_CIVIL_DAYS - 1, &out_cd) == ERR_OUT_OF_RANGE && out_cd.year == 0, "cfd min-1");
    CHECK(rhn_time_civil_from_days(MAX_CIVIL_DAYS + 1, &out_cd) == ERR_OUT_OF_RANGE && out_cd.year == 0, "cfd max+1");
    CHECK(rhn_time_civil_from_days(INT64_MIN, &out_cd) == ERR_OUT_OF_RANGE, "cfd INT64_MIN");
    CHECK(rhn_time_civil_from_days(INT64_MAX, &out_cd) == ERR_OUT_OF_RANGE, "cfd INT64_MAX");
    CHECK(rhn_time_weekday_from_days(MIN_CIVIL_DAYS - 1) == ERR_OUT_OF_RANGE, "wfd min-1");
    CHECK(rhn_time_weekday_from_days(MAX_CIVIL_DAYS + 1) == ERR_OUT_OF_RANGE, "wfd max+1");
    CHECK(rhn_time_weekday_from_days(INT64_MIN) == ERR_OUT_OF_RANGE, "wfd INT64_MIN");
    CHECK(rhn_time_weekday_from_days(INT64_MAX) == ERR_OUT_OF_RANGE, "wfd INT64_MAX");

    printf("PASS: extended proleptic Gregorian boundaries (-999,999..+999,999)\n");
}

// ============================================================================
// 3. Differential Verification vs System POSIX gmtime_r (1900..2100 + negative epoch)
// ============================================================================

static void test_differential_gmtime(void) {
    static const int64_t pinned[] = {
        INT64_C(-2208988800), // 1900-01-01T00:00:00Z
        INT64_C(-2203977600), // 1900-02-28T00:00:00Z
        INT64_C(-2203891200), // 1900-03-01T00:00:00Z
        INT64_C(-86401),      // 1969-12-30T23:59:59Z
        INT64_C(-86400),      // 1969-12-31T00:00:00Z
        INT64_C(-1),          // 1969-12-31T23:59:59Z
        INT64_C(0),           // 1970-01-01T00:00:00Z
        INT64_C(1),           // 1970-01-01T00:00:01Z
        INT64_C(784111777),   // 1994-11-06T08:49:37Z
        INT64_C(951782400),   // 2000-02-29T00:00:00Z
        INT64_C(951868799),   // 2000-02-29T23:59:59Z
        INT64_C(1709164800),  // 2024-02-29T00:00:00Z
        INT64_C(2147483647),  // 2038-01-19T03:14:07Z (Y2K38)
        INT64_C(2147483648),  // 2038-01-19T03:14:08Z (post-Y2K38)
        INT64_C(4102444800),  // 2100-01-01T00:00:00Z
        INT64_C(4107542399),  // 2100-02-28T23:59:59Z
        INT64_C(4107542400),  // 2100-03-01T00:00:00Z
    };

    uint64_t rng = 0x9e3779b97f4a7c15ULL;
    const size_t n_pinned = sizeof(pinned) / sizeof(pinned[0]);
    const size_t total = n_pinned + 10000;

    for (size_t i = 0; i < total; i++) {
        int64_t secs;
        if (i < n_pinned) {
            secs = pinned[i];
        } else {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            secs = INT64_C(-2208988800) + (int64_t)(rng % UINT64_C(6342969600));
        }

        time_t tt = (time_t)secs;
        struct tm gtm;
        CHECK(gmtime_r(&tt, &gtm) != NULL, "gmtime_r failed for %lld", (long long)secs);

        DateTime dt;
        CHECK(rhn_time_timestamp_to_datetime(secs, 123456789u, 0, &dt) == ERR_OK,
              "timestamp_to_datetime failed for %lld", (long long)secs);
        CHECK(dt.year == gtm.tm_year + 1900 && dt.month == (uint8_t)(gtm.tm_mon + 1) &&
                  dt.day == (uint8_t)gtm.tm_mday && dt.hour == (uint8_t)gtm.tm_hour &&
                  dt.minute == (uint8_t)gtm.tm_min && dt.second == (uint8_t)gtm.tm_sec &&
                  dt.nanos == 123456789u && dt.offset_minutes == 0 && dt.flags == 0,
              "gmtime mismatch at %lld: got %04d-%02u-%02uT%02u:%02u:%02u",
              (long long)secs, dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second);

        int32_t wday = rhn_time_weekday_from_civil(dt.year, dt.month, dt.day);
        CHECK(wday == gtm.tm_wday, "gmtime wday mismatch at %lld: got %d want %d",
              (long long)secs, wday, gtm.tm_wday);

        // Round-trip back via both datetime_to_timestamp and civil_to_timestamp.
        Timestamp ts, ts_civ;
        CHECK(rhn_time_datetime_to_timestamp(&dt, &ts) == ERR_OK &&
                  ts.unix_secs == secs && ts.nanos == 123456789u && ts.pad0 == 0,
              "datetime_to_timestamp roundtrip failed at %lld", (long long)secs);
        CHECK(rhn_time_civil_to_timestamp(
                  dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second, dt.nanos, 0, &ts_civ) == ERR_OK &&
                  ts_civ.unix_secs == secs && ts_civ.nanos == 123456789u && ts_civ.pad0 == 0,
              "civil_to_timestamp roundtrip failed at %lld", (long long)secs);

        uint8_t buf[64];
        size_t len = 0;
        CHECK(rhn_time_format_rfc3339(secs, 123456789u, 0, FRAC_AUTO, buf, sizeof(buf), &len) == ERR_OK,
              "format_rfc3339 failed");
        Timestamp ts2;
        CHECK(rhn_time_parse_rfc3339_timestamp(buf, len, &ts2) == ERR_OK &&
                  ts2.unix_secs == secs && ts2.nanos == 123456789u,
              "RFC 3339 roundtrip failed at %lld", (long long)secs);

        size_t hlen = 0;
        CHECK(rhn_time_format_http_date(secs, buf, sizeof(buf), &hlen) == ERR_OK && hlen == 29,
              "format_http_date failed");
        int64_t secs2 = 0;
        CHECK(rhn_time_parse_http_date(buf, hlen, &secs2) == ERR_OK && secs2 == secs,
              "HTTP-date roundtrip failed at %lld", (long long)secs);
    }

    printf("PASS: differential verification against gmtime_r (%zu timestamps)\n", total);
}

// ============================================================================
// 4. Strict RFC 3339 Vectors, Leap Seconds, Offsets, Precision & Invalid Inputs
// ============================================================================

static void test_rfc3339_vectors_and_formatting(void) {
    // Official RFC 3339 §5.8 examples.
    {
        const char *s = "1985-04-12T23:20:50.52Z";
        DateTime dt;
        CHECK(rhn_time_parse_rfc3339((const uint8_t *)s, strlen(s), &dt) == ERR_OK, "§5.8 #1");
        CHECK(dt.year == 1985 && dt.month == 4 && dt.day == 12 &&
                  dt.hour == 23 && dt.minute == 20 && dt.second == 50 &&
                  dt.nanos == 520000000u && dt.offset_minutes == 0 && dt.flags == 0,
              "§5.8 #1 fields");
        Timestamp ts;
        CHECK(rhn_time_parse_rfc3339_timestamp((const uint8_t *)s, strlen(s), &ts) == ERR_OK &&
                  ts.unix_secs == INT64_C(482196050) && ts.nanos == 520000000u,
              "§5.8 #1 timestamp got %lld.%09u", (long long)ts.unix_secs, ts.nanos);

        uint8_t out[64];
        size_t len = 0;
        CHECK(rhn_time_format_rfc3339(ts.unix_secs, ts.nanos, 0, FRAC_AUTO, out, sizeof(out), &len) == ERR_OK &&
                  len == strlen(s) && memcmp(out, s, len) == 0,
              "§5.8 #1 auto format mismatch");
    }

    {
        const char *s = "1996-12-19T16:39:57-08:00";
        const char *u = "1996-12-20T00:39:57Z";
        Timestamp t1, t2;
        DateTime dt;
        CHECK(rhn_time_parse_rfc3339((const uint8_t *)s, strlen(s), &dt) == ERR_OK &&
                  dt.offset_minutes == -480 && dt.flags == 0,
              "§5.8 #2 dt");
        CHECK(rhn_time_parse_rfc3339_timestamp((const uint8_t *)s, strlen(s), &t1) == ERR_OK &&
                  rhn_time_parse_rfc3339_timestamp((const uint8_t *)u, strlen(u), &t2) == ERR_OK &&
                  t1.unix_secs == t2.unix_secs && t1.nanos == 0 && t2.nanos == 0,
              "§5.8 #2 UTC equivalence");

        uint8_t out[64];
        size_t len = 0;
        CHECK(rhn_time_format_rfc3339(t1.unix_secs, 0, -480, FRAC_NONE, out, sizeof(out), &len) == ERR_OK &&
                  len == strlen(s) && memcmp(out, s, len) == 0,
              "§5.8 #2 offset format");
    }

    {
        const char *s = "1937-01-01T12:00:27.87+00:20";
        const char *u = "1937-01-01T11:40:27.87Z";
        Timestamp t1, t2;
        CHECK(rhn_time_parse_rfc3339_timestamp((const uint8_t *)s, strlen(s), &t1) == ERR_OK &&
                  rhn_time_parse_rfc3339_timestamp((const uint8_t *)u, strlen(u), &t2) == ERR_OK &&
                  t1.unix_secs == t2.unix_secs && t1.nanos == 870000000u && t2.nanos == 870000000u,
              "§5.8 #5 equivalence");
    }

    // Separators ('T', 't', ' ') and UTC markers ('Z', 'z', '+00:00', '-00:00').
    {
        const char *variants[] = {
            "2024-02-29T12:34:56Z",
            "2024-02-29t12:34:56z",
            "2024-02-29 12:34:56Z",
            "2024-02-29 12:34:56+00:00",
            "2024-02-29T12:34:56-00:00",
        };
        Timestamp ref_ts;
        CHECK(rhn_time_parse_rfc3339_timestamp((const uint8_t *)variants[0], strlen(variants[0]), &ref_ts) == ERR_OK,
              "ref variant");
        for (size_t i = 0; i < sizeof(variants) / sizeof(variants[0]); i++) {
            DateTime dt;
            Timestamp ts;
            CHECK(rhn_time_parse_rfc3339((const uint8_t *)variants[i], strlen(variants[i]), &dt) == ERR_OK,
                  "variant %zu parse", i);
            CHECK(rhn_time_parse_rfc3339_timestamp((const uint8_t *)variants[i], strlen(variants[i]), &ts) == ERR_OK &&
                      ts.unix_secs == ref_ts.unix_secs && ts.nanos == 0,
                  "variant %zu ts eq", i);
            if (i == 4) {
                CHECK(dt.offset_minutes == 0 && dt.flags == DT_FLAG_UNKNOWN_LOCAL_OFFSET,
                      "-00:00 must set DT_FLAG_UNKNOWN_LOCAL_OFFSET");
                uint8_t out[64];
                size_t len = 0;
                CHECK(rhn_time_format_rfc3339_datetime(&dt, FRAC_NONE, out, sizeof(out), &len) == ERR_OK &&
                          len == 25 && memcmp(out, "2024-02-29T12:34:56-00:00", 25) == 0,
                      "-00:00 must roundtrip via format_rfc3339_datetime");
            } else {
                CHECK(dt.offset_minutes == 0 && dt.flags == 0, "variant %zu flags must be 0", i);
            }
        }
    }

    // Leap second policy (RFC 3339 §5.7 & §5.8 #3/#4: UTC 23:59 on last day of UTC month).
    {
        static const char *valid_leaps[] = {
            "1990-12-31T23:59:60Z",
            "1990-12-31T23:59:60-00:00",
            "1990-12-31T15:59:60-08:00",
            "1991-01-01T00:59:60+01:00",
            "1991-01-01T05:29:60+05:30",
            "2016-12-31T23:59:60.500Z",
            "2023-02-28T23:59:60Z",
            "2024-02-29T23:59:60Z",
            "2024-03-01T00:59:60+01:00", // UTC 2024-02-29 23:59:60 (last day of leap Feb)
            "2024-06-30T23:59:60Z",
            "0000-01-01T00:00:60+00:01", // UTC -0001-12-31 23:59:60
        };
        for (size_t i = 0; i < sizeof(valid_leaps) / sizeof(valid_leaps[0]); i++) {
            const char *s = valid_leaps[i];
            DateTime dt;
            Timestamp ts;
            memset(&ts, 0xAB, sizeof(ts));
            CHECK(rhn_time_parse_rfc3339((const uint8_t *)s, strlen(s), &dt) == ERR_INVALID_TIME,
                  "strict must reject leap %s", s);
            CHECK(rhn_time_parse_rfc3339_timestamp((const uint8_t *)s, strlen(s), &ts) == ERR_INVALID_TIME,
                  "strict timestamp must reject leap %s", s);
            Timestamp zts = {0};
            CHECK(memcmp(&ts, &zts, sizeof(ts)) == 0, "failed parse_rfc3339_timestamp must zero ts");

            CHECK(rhn_time_parse_rfc3339_allow_leap_second((const uint8_t *)s, strlen(s), &dt) == ERR_OK &&
                      dt.second == 60 && (dt.flags & DT_FLAG_LEAP_SECOND) != 0,
                  "allow_leap must accept %s", s);

            memset(&ts, 0xCD, sizeof(ts));
            CHECK(rhn_time_datetime_to_timestamp(&dt, &ts) == ERR_INVALID_TIME &&
                      memcmp(&ts, &zts, sizeof(ts)) == 0,
                  "datetime_to_timestamp must reject leap second and zero ts for %s", s);

            uint8_t out[64];
            size_t len = 0;
            CHECK(rhn_time_format_rfc3339_datetime(&dt, FRAC_AUTO, out, sizeof(out), &len) == ERR_OK,
                  "format leap datetime %s", s);
            DateTime dt2;
            CHECK(rhn_time_parse_rfc3339_allow_leap_second(out, len, &dt2) == ERR_OK &&
                      memcmp(&dt, &dt2, sizeof(DateTime)) == 0,
                  "leap roundtrip mismatch for %s", s);
        }

        // Invalid leap seconds: wrong time-of-day OR not the last day of the UTC month!
        static const char *invalid_leaps[] = {
            "1990-12-31T15:59:60Z",
            "1990-12-31T23:58:60Z",
            "1990-12-31T00:00:60Z",
            "1990-12-31T23:59:60+00:01",
            "1990-12-31T23:59:60-00:01",
            "1990-12-31T15:59:60+08:00",
            "2024-02-15T23:59:60Z",      // mid-month
            "2024-02-28T23:59:60Z",      // 2024 is leap -> Feb 28 is not last day
            "2024-02-29T00:59:60+01:00", // UTC is 2024-02-28 23:59:60 (not last day!)
            "2024-12-30T23:59:60Z",      // Dec 30 is not last day
            "2024-06-29T23:59:60Z",      // Jun 29 is not last day
        };
        for (size_t i = 0; i < sizeof(invalid_leaps) / sizeof(invalid_leaps[0]); i++) {
            DateTime dt;
            CHECK(rhn_time_parse_rfc3339_allow_leap_second(
                      (const uint8_t *)invalid_leaps[i], strlen(invalid_leaps[i]), &dt) == ERR_INVALID_TIME,
                  "allow_leap must reject invalid leap %s", invalid_leaps[i]);
        }
    }

    // Fractional digits 1..9 parsing & formatting across all precision modes (0..9 + FRAC_AUTO).
    {
        static const struct {
            const char *in;
            uint32_t nanos;
        } frac_cases[] = {
            {"2024-01-01T00:00:00.0Z", 0u},
            {"2024-01-01T00:00:00.5Z", 500000000u},
            {"2024-01-01T00:00:00.05Z", 50000000u},
            {"2024-01-01T00:00:00.123Z", 123000000u},
            {"2024-01-01T00:00:00.1234Z", 123400000u},
            {"2024-01-01T00:00:00.12345Z", 123450000u},
            {"2024-01-01T00:00:00.123456Z", 123456000u},
            {"2024-01-01T00:00:00.1234567Z", 123456700u},
            {"2024-01-01T00:00:00.12345678Z", 123456780u},
            {"2024-01-01T00:00:00.123456789Z", 123456789u},
            {"2024-01-01T00:00:00.000000001Z", 1u},
            {"2024-01-01T00:00:00.999999999Z", 999999999u},
        };
        for (size_t i = 0; i < sizeof(frac_cases) / sizeof(frac_cases[0]); i++) {
            Timestamp ts;
            CHECK(rhn_time_parse_rfc3339_timestamp(
                      (const uint8_t *)frac_cases[i].in, strlen(frac_cases[i].in), &ts) == ERR_OK &&
                      ts.nanos == frac_cases[i].nanos,
                  "frac parse %s got %u want %u", frac_cases[i].in, ts.nanos, frac_cases[i].nanos);
        }

        static const char *exp_fmt[10] = {
            "1970-01-01T00:00:00Z",
            "1970-01-01T00:00:00.1Z",
            "1970-01-01T00:00:00.12Z",
            "1970-01-01T00:00:00.123Z",
            "1970-01-01T00:00:00.1234Z",
            "1970-01-01T00:00:00.12345Z",
            "1970-01-01T00:00:00.123456Z",
            "1970-01-01T00:00:00.1234567Z",
            "1970-01-01T00:00:00.12345678Z",
            "1970-01-01T00:00:00.123456789Z",
        };
        for (uint8_t p = 0; p <= 9; p++) {
            uint8_t out[64];
            size_t len = 0;
            CHECK(rhn_time_format_rfc3339(0, 123456789u, 0, p, out, sizeof(out), &len) == ERR_OK &&
                      len == strlen(exp_fmt[p]) && memcmp(out, exp_fmt[p], len) == 0,
                  "format precision %u mismatch", p);
        }
        uint8_t out[64];
        size_t len = 0;
        CHECK(rhn_time_format_rfc3339(0, 0u, 0, FRAC_AUTO, out, sizeof(out), &len) == ERR_OK &&
                  len == 20 && memcmp(out, "1970-01-01T00:00:00Z", 20) == 0,
              "FRAC_AUTO zero nanos");
        CHECK(rhn_time_format_rfc3339(0, 50000000u, 0, FRAC_AUTO, out, sizeof(out), &len) == ERR_OK &&
                  len == 23 && memcmp(out, "1970-01-01T00:00:00.05Z", 23) == 0,
              "FRAC_AUTO 50ms");
        CHECK(rhn_time_format_rfc3339(0, 1u, 1439, FRAC_AUTO, out, sizeof(out), &len) == ERR_OK &&
                  len == 35 && memcmp(out, "1970-01-01T23:59:00.000000001+23:59", 35) == 0,
              "FRAC_AUTO max len 35 (+23:59)");
        CHECK(rhn_time_format_rfc3339(0, 1u, -1439, FRAC_AUTO, out, sizeof(out), &len) == ERR_OK &&
                  len == 35 && memcmp(out, "1969-12-31T00:01:00.000000001-23:59", 35) == 0,
              "FRAC_AUTO max len 35 (-23:59)");
        for (uint16_t p = 10; p <= 254; p++) {
            CHECK(rhn_time_format_rfc3339(0, 0, 0, (uint8_t)p, out, sizeof(out), &len) == ERR_INVALID_ARG,
                  "expected ERR_INVALID_ARG for frac_digits=%u", p);
        }
    }

    // Extreme year 0000 / 9999 with max offsets (+23:59 / -23:59).
    {
        const char *lo = "0000-01-01T00:00:00+23:59";
        const char *hi = "9999-12-31T23:59:59.999999999-23:59";
        Timestamp tlo, thi;
        CHECK(rhn_time_parse_rfc3339_timestamp((const uint8_t *)lo, strlen(lo), &tlo) == ERR_OK &&
                  tlo.unix_secs == MIN_RFC3339_SECS - 86340 && tlo.nanos == 0,
              "lo boundary parse");
        CHECK(rhn_time_parse_rfc3339_timestamp((const uint8_t *)hi, strlen(hi), &thi) == ERR_OK &&
                  thi.unix_secs == MAX_RFC3339_SECS + 86340 && thi.nanos == 999999999u,
              "hi boundary parse");

        uint8_t out[64];
        size_t len = 0;
        CHECK(rhn_time_format_rfc3339(tlo.unix_secs, 0, 1439, FRAC_NONE, out, sizeof(out), &len) == ERR_OK &&
                  len == strlen(lo) && memcmp(out, lo, len) == 0,
              "lo boundary format +23:59");
        CHECK(rhn_time_format_rfc3339(tlo.unix_secs, 0, 0, FRAC_NONE, out, sizeof(out), &len) == ERR_OUT_OF_RANGE,
              "lo boundary format UTC must be ERR_OUT_OF_RANGE");
        CHECK(rhn_time_format_rfc3339(thi.unix_secs, thi.nanos, -1439, FRAC_NANOS, out, sizeof(out), &len) == ERR_OK &&
                  len == strlen(hi) && memcmp(out, hi, len) == 0,
              "hi boundary format -23:59");
        CHECK(rhn_time_format_rfc3339(thi.unix_secs, thi.nanos, 0, FRAC_NANOS, out, sizeof(out), &len) == ERR_OUT_OF_RANGE,
              "hi boundary format UTC must be ERR_OUT_OF_RANGE");
    }

    // Comprehensive invalid RFC 3339 corpus (including multi-error priority checks).
    {
        static const struct {
            const char *s;
            int32_t expected_rc;
        } bad[] = {
            {"", ERR_INVALID_SYNTAX},
            {"2024-01-01", ERR_INVALID_SYNTAX},
            {"2024-01-01T00:00:00", ERR_INVALID_SYNTAX},
            {"2024-01-01T00:00:00Z ", ERR_INVALID_SYNTAX},
            {" 2024-01-01T00:00:00Z", ERR_INVALID_SYNTAX},
            {"2024-01-01T00:00:00Z\n", ERR_INVALID_SYNTAX},
            {"2024-01-01T00:00:00Zextra", ERR_INVALID_SYNTAX},
            {"2024-99-99T99:99:99Zextra", ERR_INVALID_SYNTAX}, // syntax wins over semantic
            {"2024-01-01_00:00:00Z", ERR_INVALID_SYNTAX},
            {"2024-01-01\t00:00:00Z", ERR_INVALID_SYNTAX},
            {"2024/01/01T00:00:00Z", ERR_INVALID_SYNTAX},
            {"2024-01-01T00.00.00Z", ERR_INVALID_SYNTAX},
            {"2024-01-01T00:00:00.Z", ERR_INVALID_SYNTAX},
            {"2024-01-01T00:00:00.1234567890Z", ERR_INVALID_SYNTAX},
            {"2024-01-01T00:00:00.0000000000Z", ERR_INVALID_SYNTAX},
            {"2024-01-01T00:00:00.12aZ", ERR_INVALID_SYNTAX},
            {"2024-01-01T00:00:00+0500", ERR_INVALID_SYNTAX},
            {"2024-01-01T00:00:00+05", ERR_INVALID_SYNTAX},
            {"2024-01-01T00:00:00GMT", ERR_INVALID_SYNTAX},
            {"2024-01-01T00:00:00UTC", ERR_INVALID_SYNTAX},
            {"+2024-01-01T00:00:00Z", ERR_INVALID_SYNTAX},
            {"-0001-01-01T00:00:00Z", ERR_INVALID_SYNTAX},
            {"202a-01-01T00:00:00Z", ERR_INVALID_SYNTAX},
            {"2024-01-01T00:00:00+0a:00", ERR_INVALID_SYNTAX},
            // Invalid calendar dates (and date wins over offset/time)
            {"1900-02-29T00:00:00Z", ERR_INVALID_DATE},
            {"2100-02-29T00:00:00Z", ERR_INVALID_DATE},
            {"2023-02-29T00:00:00Z", ERR_INVALID_DATE},
            {"2024-02-30T24:00:00+24:00", ERR_INVALID_DATE},
            {"2024-04-31T00:00:00Z", ERR_INVALID_DATE},
            {"2024-06-31T00:00:00Z", ERR_INVALID_DATE},
            {"2024-09-31T00:00:00Z", ERR_INVALID_DATE},
            {"2024-11-31T00:00:00Z", ERR_INVALID_DATE},
            {"2024-00-15T00:00:00Z", ERR_INVALID_DATE},
            {"2024-13-15T00:00:00Z", ERR_INVALID_DATE},
            {"2024-01-00T00:00:00Z", ERR_INVALID_DATE},
            {"2024-01-32T00:00:00Z", ERR_INVALID_DATE},
            // Invalid offsets (offset wins over time)
            {"2024-01-01T00:00:00+24:00", ERR_INVALID_OFFSET},
            {"2024-01-01T24:00:00+24:00", ERR_INVALID_OFFSET},
            {"2024-01-01T00:00:00-24:00", ERR_INVALID_OFFSET},
            {"2024-01-01T00:00:00+00:60", ERR_INVALID_OFFSET},
            {"2024-01-01T00:00:00-00:60", ERR_INVALID_OFFSET},
            {"2024-01-01T00:00:00+99:99", ERR_INVALID_OFFSET},
            // Invalid times
            {"2024-01-01T24:00:00Z", ERR_INVALID_TIME},
            {"2024-01-01T25:00:00Z", ERR_INVALID_TIME},
            {"2024-01-01T00:60:00Z", ERR_INVALID_TIME},
            {"2024-01-01T00:00:60Z", ERR_INVALID_TIME},
            {"2024-01-01T00:00:61Z", ERR_INVALID_TIME},
            {"2024-01-01T00:00:99Z", ERR_INVALID_TIME},
        };
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            DateTime dt;
            memset(&dt, 0xAB, sizeof(dt));
            int32_t rc = rhn_time_parse_rfc3339((const uint8_t *)bad[i].s, strlen(bad[i].s), &dt);
            CHECK(rc == bad[i].expected_rc, "bad RFC 3339 '%s': got %d want %d",
                  bad[i].s, rc, bad[i].expected_rc);
            DateTime zero = {0};
            CHECK(memcmp(&dt, &zero, sizeof(dt)) == 0, "failed parse must zero out_dt for '%s'", bad[i].s);
        }

        const uint8_t with_nul[21] = "2024-01-01T00:00:00Z";
        DateTime dt;
        CHECK(rhn_time_parse_rfc3339(with_nul, 21, &dt) == ERR_INVALID_SYNTAX,
              "embedded trailing NUL must be rejected");
    }

    printf("PASS: RFC 3339 vectors, end-of-month leap-second policy, fractional precision, and invalid corpus\n");
}

// ============================================================================
// 5. Strict RFC 9110 §5.6.7 IMF-fixdate HTTP-Date Vectors & Adversarial Corpus
// ============================================================================

static void test_http_date_vectors(void) {
    static const struct {
        const char *str;
        int64_t unix_secs;
        int32_t y;
        uint8_t m, d, H, M, S;
    } valid[] = {
        {"Sun, 06 Nov 1994 08:49:37 GMT", INT64_C(784111777), 1994, 11, 6, 8, 49, 37},
        {"Thu, 01 Jan 1970 00:00:00 GMT", INT64_C(0), 1970, 1, 1, 0, 0, 0},
        {"Wed, 31 Dec 1969 23:59:59 GMT", INT64_C(-1), 1969, 12, 31, 23, 59, 59},
        {"Sat, 01 Jan 0000 00:00:00 GMT", MIN_RFC3339_SECS, 0, 1, 1, 0, 0, 0},
        {"Tue, 29 Feb 0000 12:34:56 GMT", INT64_C(-62162076304), 0, 2, 29, 12, 34, 56},
        {"Tue, 29 Feb 2000 00:00:00 GMT", INT64_C(951782400), 2000, 2, 29, 0, 0, 0},
        {"Thu, 29 Feb 2024 23:59:59 GMT", INT64_C(1709251199), 2024, 2, 29, 23, 59, 59},
        {"Fri, 31 Dec 9999 23:59:59 GMT", MAX_RFC3339_SECS, 9999, 12, 31, 23, 59, 59},
        {"Mon, 01 Jan 2024 00:00:00 GMT", INT64_C(1704067200), 2024, 1, 1, 0, 0, 0},
        {"Fri, 02 Feb 2024 01:02:03 GMT", INT64_C(1706835723), 2024, 2, 2, 1, 2, 3},
        {"Sat, 02 Mar 2024 04:05:06 GMT", INT64_C(1709352306), 2024, 3, 2, 4, 5, 6},
        {"Wed, 03 Apr 2024 07:08:09 GMT", INT64_C(1712128089), 2024, 4, 3, 7, 8, 9},
        {"Thu, 02 May 2024 10:11:12 GMT", INT64_C(1714644672), 2024, 5, 2, 10, 11, 12},
        {"Sun, 02 Jun 2024 13:14:15 GMT", INT64_C(1717334055), 2024, 6, 2, 13, 14, 15},
        {"Tue, 02 Jul 2024 16:17:18 GMT", INT64_C(1719937038), 2024, 7, 2, 16, 17, 18},
        {"Fri, 02 Aug 2024 19:20:21 GMT", INT64_C(1722626421), 2024, 8, 2, 19, 20, 21},
        {"Mon, 02 Sep 2024 22:23:24 GMT", INT64_C(1725315804), 2024, 9, 2, 22, 23, 24},
        {"Wed, 02 Oct 2024 00:00:01 GMT", INT64_C(1727827201), 2024, 10, 2, 0, 0, 1},
        {"Sat, 02 Nov 2024 12:00:00 GMT", INT64_C(1730548800), 2024, 11, 2, 12, 0, 0},
        {"Mon, 02 Dec 2024 23:59:59 GMT", INT64_C(1733183999), 2024, 12, 2, 23, 59, 59},
    };

    for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
        int64_t secs = 999;
        CHECK(rhn_time_parse_http_date((const uint8_t *)valid[i].str, 29, &secs) == ERR_OK &&
                  secs == valid[i].unix_secs,
              "HTTP-date parse '%s': got %lld want %lld",
              valid[i].str, (long long)secs, (long long)valid[i].unix_secs);

        DateTime dt;
        memset(&dt, 0xEE, sizeof(dt));
        CHECK(rhn_time_parse_http_date_datetime((const uint8_t *)valid[i].str, 29, &dt) == ERR_OK &&
                  dt.year == valid[i].y && dt.month == valid[i].m && dt.day == valid[i].d &&
                  dt.hour == valid[i].H && dt.minute == valid[i].M && dt.second == valid[i].S &&
                  dt.offset_minutes == 0 && dt.nanos == 0 && dt.flags == 0,
              "HTTP-date datetime full field check '%s'", valid[i].str);

        uint8_t out[32];
        size_t len = 0;
        CHECK(rhn_time_format_http_date(valid[i].unix_secs, out, sizeof(out), &len) == ERR_OK &&
                  len == 29 && memcmp(out, valid[i].str, 29) == 0,
              "HTTP-date format '%s' mismatch", valid[i].str);
    }

    static const char *wrong_wdays[] = {
        "Mon, 06 Nov 1994 08:49:37 GMT",
        "Tue, 06 Nov 1994 08:49:37 GMT",
        "Wed, 06 Nov 1994 08:49:37 GMT",
        "Thu, 06 Nov 1994 08:49:37 GMT",
        "Fri, 06 Nov 1994 08:49:37 GMT",
        "Sat, 06 Nov 1994 08:49:37 GMT",
        "Fri, 29 Feb 2024 00:00:00 GMT",
        "Sun, 01 Jan 1970 00:00:00 GMT",
    };
    for (size_t i = 0; i < sizeof(wrong_wdays) / sizeof(wrong_wdays[0]); i++) {
        int64_t secs = 777;
        CHECK(rhn_time_parse_http_date((const uint8_t *)wrong_wdays[i], 29, &secs) == ERR_WEEKDAY_MISMATCH &&
                  secs == 0,
              "expected ERR_WEEKDAY_MISMATCH for '%s'", wrong_wdays[i]);
    }

    static const struct {
        const char *s;
        int32_t expected_rc;
    } bad[] = {
        {"", ERR_INVALID_SYNTAX},
        {"Sun, 6 Nov 1994 08:49:37 GMT", ERR_INVALID_SYNTAX},
        {"Sun, 06 Nov 1994 08:49:37 GMT ", ERR_INVALID_SYNTAX},
        {" Sun, 06 Nov 1994 08:49:37 GMT", ERR_INVALID_SYNTAX},
        {"sun, 06 Nov 1994 08:49:37 GMT", ERR_INVALID_SYNTAX},
        {"SUN, 06 Nov 1994 08:49:37 GMT", ERR_INVALID_SYNTAX},
        {"Sun, 06 nov 1994 08:49:37 GMT", ERR_INVALID_SYNTAX},
        {"Sun, 06 Nov 1994 08:49:37 gmt", ERR_INVALID_SYNTAX},
        {"Sun, 06 Nov 1994 08:49:37 UTC", ERR_INVALID_SYNTAX},
        {"Sunday, 06-Nov-94 08:49:37 GMT", ERR_INVALID_SYNTAX},
        {"Sun Nov  6 08:49:37 1994", ERR_INVALID_SYNTAX},
        {"Sun; 06 Nov 1994 08:49:37 GMT", ERR_INVALID_SYNTAX},
        {"Foo, 06 Nov 1994 08:49:37 GMT", ERR_INVALID_SYNTAX},
        {"Sun, 06 Bar 1994 08:49:37 GMT", ERR_INVALID_SYNTAX},
        {"Sun, 06 Nov 1994 08-49-37 GMT", ERR_INVALID_SYNTAX},
        {"Thu, 29 Feb 1900 00:00:00 GMT", ERR_INVALID_DATE},
        {"Fri, 31 Apr 1994 00:00:00 GMT", ERR_INVALID_DATE},
        {"Sun, 00 Nov 1994 08:49:37 GMT", ERR_INVALID_DATE},
        {"Sun, 32 Jan 1994 08:49:37 GMT", ERR_INVALID_DATE},
        {"Sun, 06 Nov 1994 24:00:00 GMT", ERR_INVALID_TIME},
        {"Sun, 06 Nov 1994 08:60:00 GMT", ERR_INVALID_TIME},
        {"Sun, 06 Nov 1994 08:49:60 GMT", ERR_INVALID_TIME},
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        int64_t secs = 555;
        int32_t rc = rhn_time_parse_http_date((const uint8_t *)bad[i].s, strlen(bad[i].s), &secs);
        CHECK(rc == bad[i].expected_rc && secs == 0,
              "bad HTTP-date '%s': got %d want %d", bad[i].s, rc, bad[i].expected_rc);
    }

    // Out-of-range HTTP-date formatting leaves out_buf untouched.
    uint8_t buf[32];
    memset(buf, 0x6E, sizeof(buf));
    size_t len = 99;
    CHECK(rhn_time_format_http_date(MIN_RFC3339_SECS - 1, buf, sizeof(buf), &len) == ERR_OUT_OF_RANGE && len == 0,
          "http format min-1");
    CHECK(rhn_time_format_http_date(MAX_RFC3339_SECS + 1, buf, sizeof(buf), &len) == ERR_OUT_OF_RANGE && len == 0,
          "http format max+1");
    CHECK(rhn_time_format_http_date(INT64_MIN, buf, sizeof(buf), &len) == ERR_OUT_OF_RANGE && len == 0,
          "http format INT64_MIN");
    CHECK(rhn_time_format_http_date(INT64_MAX, buf, sizeof(buf), &len) == ERR_OUT_OF_RANGE && len == 0,
          "http format INT64_MAX");
    for (size_t k = 0; k < sizeof(buf); k++) {
        CHECK(buf[k] == 0x6E, "http format mutated out_buf on ERR_OUT_OF_RANGE");
    }

    printf("PASS: RFC 9110 §5.6.7 IMF-fixdate vectors, weekday consistency, and invalid corpus\n");
}

// ============================================================================
// 6. Atomic Buffer Preservation, Uniform Error Priority & Struct Validation
// ============================================================================

static void test_atomic_buffers_and_struct_validation(void) {
    uint8_t buf[40];
    size_t len = 99;

    // RFC 3339 UTC with no frac (needs 20).
    for (size_t cap = 0; cap < 20; cap++) {
        memset(buf, 0xA5, sizeof(buf));
        int32_t rc = rhn_time_format_rfc3339(0, 0, 0, FRAC_NONE, buf, cap, &len);
        CHECK(rc == ERR_BUFFER_TOO_SMALL && len == 0, "rfc3339 cap=%zu", cap);
        for (size_t k = 0; k < sizeof(buf); k++) {
            CHECK(buf[k] == 0xA5, "out_buf mutated on ERR_BUFFER_TOO_SMALL at cap=%zu", cap);
        }
    }
    CHECK(rhn_time_format_rfc3339(0, 0, 0, FRAC_NONE, buf, 20, &len) == ERR_OK && len == 20, "exact 20");

    // RFC 3339 with 9 frac + offset (needs 35).
    for (size_t cap = 0; cap < 35; cap++) {
        memset(buf, 0x5A, sizeof(buf));
        int32_t rc = rhn_time_format_rfc3339(0, 123456789u, -300, FRAC_NANOS, buf, cap, &len);
        CHECK(rc == ERR_BUFFER_TOO_SMALL && len == 0, "rfc3339-35 cap=%zu", cap);
        for (size_t k = 0; k < sizeof(buf); k++) {
            CHECK(buf[k] == 0x5A, "out_buf mutated on ERR_BUFFER_TOO_SMALL at cap=%zu", cap);
        }
    }
    CHECK(rhn_time_format_rfc3339(0, 123456789u, -300, FRAC_NANOS, buf, 35, &len) == ERR_OK && len == 35, "exact 35");

    // format_rfc3339_datetime atomic buffer-too-small check (needs 25 for -00:00).
    DateTime neg_zero_dt = {2024, 0, 0, 2, 29, 12, 0, 0, DT_FLAG_UNKNOWN_LOCAL_OFFSET};
    for (size_t cap = 0; cap < 25; cap++) {
        memset(buf, 0x77, sizeof(buf));
        int32_t rc = rhn_time_format_rfc3339_datetime(&neg_zero_dt, FRAC_NONE, buf, cap, &len);
        CHECK(rc == ERR_BUFFER_TOO_SMALL && len == 0, "rfc3339_dt cap=%zu", cap);
        for (size_t k = 0; k < sizeof(buf); k++) {
            CHECK(buf[k] == 0x77, "rfc3339_dt mutated out_buf on ERR_BUFFER_TOO_SMALL");
        }
    }
    CHECK(rhn_time_format_rfc3339_datetime(&neg_zero_dt, FRAC_NONE, buf, 25, &len) == ERR_OK && len == 25,
          "rfc3339_dt exact 25");

    // Untouched out_buf on validation and range errors for both RFC 3339 formatters.
    memset(buf, 0x99, sizeof(buf));
    CHECK(rhn_time_format_rfc3339(0, 0, 0, 10, buf, sizeof(buf), &len) == ERR_INVALID_ARG && len == 0, "fmt bad frac");
    CHECK(rhn_time_format_rfc3339(0, 0, 1440, 0, buf, sizeof(buf), &len) == ERR_INVALID_OFFSET && len == 0, "fmt bad off");
    CHECK(rhn_time_format_rfc3339(0, 1000000000u, 0, 0, buf, sizeof(buf), &len) == ERR_INVALID_TIME && len == 0, "fmt bad ns");
    CHECK(rhn_time_format_rfc3339(INT64_MAX, 0, 0, 0, buf, sizeof(buf), &len) == ERR_OUT_OF_RANGE && len == 0, "fmt oor");
    // Error priority check: invalid offset wins over invalid nanos across all conversion/formatting APIs!
    CHECK(rhn_time_format_rfc3339(0, 1000000000u, 1440, 0, buf, sizeof(buf), &len) == ERR_INVALID_OFFSET && len == 0,
          "fmt offset priority over nanos");
    for (size_t k = 0; k < sizeof(buf); k++) {
        CHECK(buf[k] == 0x99, "format_rfc3339 mutated out_buf on validation/range error");
    }

    // HTTP-date atomic buffer-too-small (needs 29).
    for (size_t cap = 0; cap < 29; cap++) {
        memset(buf, 0x3C, sizeof(buf));
        int32_t rc = rhn_time_format_http_date(784111777, buf, cap, &len);
        CHECK(rc == ERR_BUFFER_TOO_SMALL && len == 0, "http cap=%zu", cap);
        for (size_t k = 0; k < sizeof(buf); k++) {
            CHECK(buf[k] == 0x3C, "http out_buf mutated on ERR_BUFFER_TOO_SMALL at cap=%zu", cap);
        }
    }
    CHECK(rhn_time_format_http_date(784111777, buf, 29, &len) == ERR_OK && len == 29, "exact 29");

    // Direct rhn_time_civil_to_timestamp error checks & Timestamp zeroing.
    Timestamp ts;
    Timestamp zts = {0};
    memset(&ts, 0xEE, sizeof(ts));
    CHECK(rhn_time_civil_to_timestamp(MIN_CIVIL_YEAR - 1, 1, 1, 0, 0, 0, 0, 0, &ts) == ERR_OUT_OF_RANGE &&
              memcmp(&ts, &zts, sizeof(ts)) == 0, "c2t oor");
    memset(&ts, 0xEE, sizeof(ts));
    CHECK(rhn_time_civil_to_timestamp(1900, 2, 29, 0, 0, 0, 0, 0, &ts) == ERR_INVALID_DATE &&
              memcmp(&ts, &zts, sizeof(ts)) == 0, "c2t bad date");
    memset(&ts, 0xEE, sizeof(ts));
    CHECK(rhn_time_civil_to_timestamp(2024, 1, 1, 0, 0, 0, 1000000000u, 1440, &ts) == ERR_INVALID_OFFSET &&
              memcmp(&ts, &zts, sizeof(ts)) == 0, "c2t offset priority over nanos");
    memset(&ts, 0xEE, sizeof(ts));
    CHECK(rhn_time_civil_to_timestamp(2024, 1, 1, 23, 59, 60, 0, 0, &ts) == ERR_INVALID_TIME &&
              memcmp(&ts, &zts, sizeof(ts)) == 0, "c2t leap sec");

    // Corrupted / inconsistent DateTime validation + consistent error priority.
    DateTime bad_dt = {2024, 0, 0, 1, 1, 0, 0, 0, 0};

    bad_dt.flags = 0x04;
    CHECK(rhn_time_datetime_to_timestamp(&bad_dt, &ts) == ERR_INVALID_ARG, "unknown flag ts");
    CHECK(rhn_time_format_rfc3339_datetime(&bad_dt, FRAC_NONE, buf, sizeof(buf), &len) == ERR_INVALID_ARG,
          "unknown flag fmt");

    // Consistent priority: leap flag + invalid date -> ERR_INVALID_DATE in BOTH APIs!
    DateTime bad_leap_date = {2023, 0, 0, 2, 29, 23, 59, 60, DT_FLAG_LEAP_SECOND};
    CHECK(rhn_time_datetime_to_timestamp(&bad_leap_date, &ts) == ERR_INVALID_DATE,
          "d2t leap+bad_date must return ERR_INVALID_DATE");
    CHECK(rhn_time_format_rfc3339_datetime(&bad_leap_date, FRAC_NONE, buf, sizeof(buf), &len) == ERR_INVALID_DATE,
          "fmt_dt leap+bad_date must return ERR_INVALID_DATE");

    bad_dt.flags = DT_FLAG_UNKNOWN_LOCAL_OFFSET;
    bad_dt.offset_minutes = 60;
    CHECK(rhn_time_datetime_to_timestamp(&bad_dt, &ts) == ERR_INVALID_OFFSET, "inconsistent -00:00 ts");
    CHECK(rhn_time_format_rfc3339_datetime(&bad_dt, FRAC_NONE, buf, sizeof(buf), &len) == ERR_INVALID_OFFSET,
          "inconsistent -00:00 fmt");

    bad_dt.offset_minutes = 0;
    bad_dt.flags = DT_FLAG_LEAP_SECOND;
    bad_dt.second = 59;
    CHECK(rhn_time_format_rfc3339_datetime(&bad_dt, FRAC_NONE, buf, sizeof(buf), &len) == ERR_INVALID_TIME,
          "inconsistent leap flag on 59s");

    bad_dt.flags = 0;
    bad_dt.hour = 23;
    bad_dt.minute = 59;
    bad_dt.second = 60;
    CHECK(rhn_time_format_rfc3339_datetime(&bad_dt, FRAC_NONE, buf, sizeof(buf), &len) == ERR_INVALID_TIME,
          "60s without leap flag");

    // Mid-month leap second DateTime rejected by format_rfc3339_datetime!
    DateTime mid_month_leap = {2024, 0, 0, 2, 15, 23, 59, 60, DT_FLAG_LEAP_SECOND};
    CHECK(rhn_time_format_rfc3339_datetime(&mid_month_leap, FRAC_NONE, buf, sizeof(buf), &len) == ERR_INVALID_TIME,
          "mid-month leap DateTime rejected by format_rfc3339_datetime");

    bad_dt.second = 0;
    bad_dt.nanos = 1000000000u;
    CHECK(rhn_time_datetime_to_timestamp(&bad_dt, &ts) == ERR_INVALID_TIME, "nanos == 1e9");
    CHECK(rhn_time_format_rfc3339_datetime(&bad_dt, FRAC_NONE, buf, sizeof(buf), &len) == ERR_INVALID_TIME,
          "fmt nanos == 1e9");

    bad_dt.nanos = 0;
    bad_dt.year = -1;
    CHECK(rhn_time_datetime_to_timestamp(&bad_dt, &ts) == ERR_OK, "negative year valid for Timestamp");
    CHECK(rhn_time_format_rfc3339_datetime(&bad_dt, FRAC_NONE, buf, sizeof(buf), &len) == ERR_OUT_OF_RANGE,
          "negative year out of range for RFC 3339");

    // Timestamp-to-DateTime extreme overflow & priority checks.
    DateTime dt;
    CHECK(rhn_time_timestamp_to_datetime(INT64_MIN, 0, -1439, &dt) == ERR_OUT_OF_RANGE, "t2d INT64_MIN");
    CHECK(rhn_time_timestamp_to_datetime(INT64_MAX, 0, 1439, &dt) == ERR_OUT_OF_RANGE, "t2d INT64_MAX");
    CHECK(rhn_time_timestamp_to_datetime(MIN_UNIX_SECS - 1, 0, 0, &dt) == ERR_OUT_OF_RANGE, "t2d min-1");
    CHECK(rhn_time_timestamp_to_datetime(MAX_UNIX_SECS + 1, 0, 0, &dt) == ERR_OUT_OF_RANGE, "t2d max+1");
    CHECK(rhn_time_timestamp_to_datetime(0, 1000000000u, 0, &dt) == ERR_INVALID_TIME, "t2d bad nanos");
    CHECK(rhn_time_timestamp_to_datetime(0, 1000000000u, 1440, &dt) == ERR_INVALID_OFFSET,
          "t2d offset priority over nanos");
    CHECK(rhn_time_timestamp_to_datetime(0, 0, 1440, &dt) == ERR_INVALID_OFFSET, "t2d +24:00");
    CHECK(rhn_time_timestamp_to_datetime(0, 0, -1440, &dt) == ERR_INVALID_OFFSET, "t2d -24:00");

    printf("PASS: atomic buffer preservation, uniform error priority, and struct validation\n");
}

// ============================================================================
// 7. Defensive `--checked-exports` C Boundary Wrapper Tests (ALL 17 wrappers!)
// ============================================================================

static void test_checked_exports_wrappers(void) {
    int32_t rc = -999;
    rhenium_checked_status_t st;

    // 1. rhn_time_is_leap_year_checked
    st = rhn_time_is_leap_year_checked(2024, &rc);
    CHECK(st == RHENIUM_CHECKED_OK && rc == 1, "is_leap_year_checked");
    CHECK(rhn_time_is_leap_year_checked(2024, NULL) == RHENIUM_CHECKED_ERR_NULL_POINTER, "is_leap_year null");

    // 2. rhn_time_days_in_month_checked
    st = rhn_time_days_in_month_checked(2024, 2, &rc);
    CHECK(st == RHENIUM_CHECKED_OK && rc == 29, "days_in_month_checked");
    CHECK(rhn_time_days_in_month_checked(2024, 2, NULL) == RHENIUM_CHECKED_ERR_NULL_POINTER, "dim null");

    // 3. rhn_time_weekday_from_days_checked
    st = rhn_time_weekday_from_days_checked(0, &rc);
    CHECK(st == RHENIUM_CHECKED_OK && rc == 4, "weekday_from_days_checked");

    // 4. rhn_time_weekday_from_civil_checked
    st = rhn_time_weekday_from_civil_checked(1994, 11, 6, &rc);
    CHECK(st == RHENIUM_CHECKED_OK && rc == 0, "weekday_from_civil_checked");

    // 5. rhn_time_days_from_civil_checked
    int64_t days = -1;
    st = rhn_time_days_from_civil_checked(1970, 1, 1, &days, &rc);
    CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_OK && days == 0, "days_from_civil_checked");

    // 6. rhn_time_civil_from_days_checked (with dirty stack struct)
    CivilDate cd;
    memset(&cd, 0xFF, sizeof(cd));
    st = rhn_time_civil_from_days_checked(0, &cd, &rc);
    CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_OK &&
              cd.year == 1970 && cd.month == 1 && cd.day == 1 && cd.weekday == 4,
          "civil_from_days_checked dirty struct");

    // 7. rhn_time_civil_to_timestamp_checked
    Timestamp ts;
    memset(&ts, 0xFF, sizeof(ts));
    st = rhn_time_civil_to_timestamp_checked(1970, 1, 1, 0, 0, 0, 42u, 0, &ts, &rc);
    CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_OK && ts.unix_secs == 0 && ts.nanos == 42u,
          "civil_to_timestamp_checked");

    // 8. rhn_time_parse_rfc3339_checked
    const char *s = "2024-02-29T23:59:59.123456789+05:30";
    DateTime dt;
    memset(&dt, 0xFF, sizeof(dt));
    st = rhn_time_parse_rfc3339_checked((const uint8_t *)s, strlen(s), &dt, &rc);
    CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_OK && dt.year == 2024 && dt.offset_minutes == 330,
          "parse_rfc3339_checked");

    // 9. rhn_time_parse_rfc3339_allow_leap_second_checked
    const char *leap_s = "1990-12-31T23:59:60Z";
    DateTime ldt;
    memset(&ldt, 0xFF, sizeof(ldt));
    st = rhn_time_parse_rfc3339_allow_leap_second_checked((const uint8_t *)leap_s, strlen(leap_s), &ldt, &rc);
    CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_OK && ldt.second == 60 && ldt.flags == DT_FLAG_LEAP_SECOND,
          "parse_rfc3339_allow_leap_second_checked");

    // 10. rhn_time_parse_rfc3339_timestamp_checked
    st = rhn_time_parse_rfc3339_timestamp_checked((const uint8_t *)s, strlen(s), &ts, &rc);
    CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_OK && ts.nanos == 123456789u,
          "parse_rfc3339_timestamp_checked");

    // 11. rhn_time_datetime_to_timestamp_checked
    Timestamp ts2;
    memset(&ts2, 0xFF, sizeof(ts2));
    st = rhn_time_datetime_to_timestamp_checked(&dt, &ts2, &rc);
    CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_OK && ts2.unix_secs == ts.unix_secs && ts2.nanos == ts.nanos,
          "datetime_to_timestamp_checked");

    // 12. rhn_time_timestamp_to_datetime_checked
    DateTime dt2;
    memset(&dt2, 0xFF, sizeof(dt2));
    st = rhn_time_timestamp_to_datetime_checked(ts.unix_secs, ts.nanos, 330, &dt2, &rc);
    CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_OK && memcmp(&dt, &dt2, sizeof(DateTime)) == 0,
          "timestamp_to_datetime_checked");

    // 13. rhn_time_format_rfc3339_checked
    uint8_t out[64];
    size_t out_len = 0;
    st = rhn_time_format_rfc3339_checked(ts.unix_secs, ts.nanos, 330, FRAC_NANOS, out, sizeof(out), &out_len, &rc);
    CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_OK && out_len == strlen(s) && memcmp(out, s, out_len) == 0,
          "format_rfc3339_checked");

    // 14. rhn_time_format_rfc3339_datetime_checked
    st = rhn_time_format_rfc3339_datetime_checked(&ldt, FRAC_NONE, out, sizeof(out), &out_len, &rc);
    CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_OK && out_len == strlen(leap_s) &&
              memcmp(out, leap_s, out_len) == 0,
          "format_rfc3339_datetime_checked");

    // 15. rhn_time_parse_http_date_checked
    const char *http_s = "Sun, 06 Nov 1994 08:49:37 GMT";
    int64_t hsecs = 0;
    st = rhn_time_parse_http_date_checked((const uint8_t *)http_s, 29, &hsecs, &rc);
    CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_OK && hsecs == INT64_C(784111777),
          "parse_http_date_checked");

    // 16. rhn_time_parse_http_date_datetime_checked
    DateTime hdt;
    memset(&hdt, 0xFF, sizeof(hdt));
    st = rhn_time_parse_http_date_datetime_checked((const uint8_t *)http_s, 29, &hdt, &rc);
    CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_OK && hdt.year == 1994 && hdt.month == 11 && hdt.day == 6,
          "parse_http_date_datetime_checked");

    // 17. rhn_time_format_http_date_checked
    st = rhn_time_format_http_date_checked(INT64_C(784111777), out, sizeof(out), &out_len, &rc);
    CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_OK && out_len == 29 && memcmp(out, http_s, 29) == 0,
          "format_http_date_checked");

    // Null pointer rejection.
    CHECK(rhn_time_parse_rfc3339_checked(NULL, 20, &dt, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER, "null non-empty src");
    CHECK(rhn_time_parse_rfc3339_checked((const uint8_t *)s, strlen(s), NULL, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER,
          "null out_dt");
    CHECK(rhn_time_format_http_date_checked(0, NULL, 29, &out_len, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER,
          "null non-empty out_buf");
    CHECK(rhn_time_format_http_date_checked(0, out, sizeof(out), NULL, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER,
          "null out_len");

    // Empty slice with NULL pointer is allowed and fails gracefully with domain error.
    rc = 0;
    st = rhn_time_parse_rfc3339_checked(NULL, 0, &dt, &rc);
    CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_INVALID_SYNTAX, "null empty src");
    rc = 0;
    out_len = 99;
    st = rhn_time_format_rfc3339_checked(0, 0, 0, FRAC_NONE, NULL, 0, &out_len, &rc);
    CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_BUFFER_TOO_SMALL && out_len == 0, "null empty rfc3339 out");
    rc = 0;
    out_len = 99;
    st = rhn_time_format_http_date_checked(0, NULL, 0, &out_len, &rc);
    CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_BUFFER_TOO_SMALL && out_len == 0, "null empty http out");

    // Overlap rejection using explicitly aligned buffer.
    _Alignas(8) uint8_t overlap_buf[64];
    size_t *aliased_len = (size_t *)(void *)(overlap_buf + 8);
    st = rhn_time_format_http_date_checked(0, overlap_buf, sizeof(overlap_buf), aliased_len, &rc);
    CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP, "expected overlap error, got %d", (int)st);

    // Misaligned pointer rejection using explicitly aligned base buffer + 1 byte offset.
    _Alignas(8) uint8_t raw_align[32];
    int64_t *misaligned_i64 = (int64_t *)(void *)(raw_align + 1);
    st = rhn_time_days_from_civil_checked(2024, 1, 1, misaligned_i64, &rc);
    CHECK(st == RHENIUM_CHECKED_ERR_MISALIGNED, "expected misaligned error, got %d", (int)st);

    printf("PASS: all 17 --checked-exports boundary wrappers (OK, NULL, empty-NULL, OVERLAP, MISALIGNED)\n");
}

int main(void) {
    test_exhaustive_10000_years();
    test_extended_calendar_boundaries();
    test_differential_gmtime();
    test_rfc3339_vectors_and_formatting();
    test_http_date_vectors();
    test_atomic_buffers_and_struct_validation();
    test_checked_exports_wrappers();

    if (g_failures != 0) {
        fprintf(stderr, "FAILED: %d check(s) failed\n", g_failures);
        return 1;
    }
    printf("ALL time.rfc3339 TESTS PASSED!\n");
    return 0;
}
