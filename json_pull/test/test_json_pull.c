// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "json_pull.h"

static int expect_doc_ok(const char *s, uint64_t exp_nums, uint64_t exp_strs, double exp_sum) {
    JsonScanStats st;
    uint32_t rc = rhn_json_pull_scan_doc((const uint8_t *)s, strlen(s), &st);
    if (rc != 0) {
        fprintf(stderr, "FAIL ok '%s': rc=%u err_off=%zu\n", s, rc, st.error_offset);
        return 1;
    }
    if (st.numbers != exp_nums || st.strings != exp_strs || fabs(st.f64_sum - exp_sum) > 1e-12) {
        fprintf(stderr, "FAIL stats '%s': nums=%llu/%llu strs=%llu/%llu sum=%.17g/%.17g\n",
                s, (unsigned long long)st.numbers, (unsigned long long)exp_nums,
                (unsigned long long)st.strings, (unsigned long long)exp_strs,
                st.f64_sum, exp_sum);
        return 1;
    }
    return 0;
}

static int expect_doc_err(const char *s, const char *why) {
    JsonScanStats st;
    uint32_t rc = rhn_json_pull_scan_doc((const uint8_t *)s, strlen(s), &st);
    if (rc == 0) {
        fprintf(stderr, "FAIL invalid (%s) '%s': unexpectedly accepted!\n", why, s);
        return 1;
    }
    return 0;
}

static int test_step_pull_api(void) {
    const char *doc = "{\"coords\":[-122.4194155,37.7749295],\"ok\":true,\"n\":null,\"s\":\"hello\\nworld\\uD83D\\uDE00\"}";
    JsonCursor cur;
    JsonEvent ev;
    rhn_json_pull_init(&cur);

    uint32_t expected_kinds[] = {
        8, // OBJECT_BEGIN
        5, // KEY "coords"
        6, // ARRAY_BEGIN
        3, // NUMBER -122.4194155
        3, // NUMBER 37.7749295
        7, // ARRAY_END
        5, // KEY "ok"
        2, // BOOL true
        5, // KEY "n"
        1, // NULL
        5, // KEY "s"
        4, // STRING
        9, // OBJECT_END
    };
    size_t n = sizeof(expected_kinds) / sizeof(expected_kinds[0]);
    for (size_t i = 0; i < n; i++) {
        uint32_t rc = rhn_json_pull_next((const uint8_t *)doc, strlen(doc), &cur, &ev);
        if (rc != 0 || ev.kind != expected_kinds[i]) {
            fprintf(stderr, "FAIL step %zu: rc=%u kind=%u expected=%u\n", i, rc, ev.kind, expected_kinds[i]);
            return 1;
        }
        if (i == 3 && fabs(ev.f64_val - (-122.4194155)) > 0.0) {
            fprintf(stderr, "FAIL step 3 f64=%.17g\n", ev.f64_val);
            return 1;
        }
        if (i == 4 && fabs(ev.f64_val - 37.7749295) > 0.0) {
            fprintf(stderr, "FAIL step 4 f64=%.17g\n", ev.f64_val);
            return 1;
        }
        if (i == 11 && (ev.flags & 1u) == 0) {
            fprintf(stderr, "FAIL step 11 expected FLAG_HAS_ESCAPE\n");
            return 1;
        }
    }
    uint32_t rc_eof = rhn_json_pull_next((const uint8_t *)doc, strlen(doc), &cur, &ev);
    if (rc_eof != 1 || ev.kind != 0) {
        fprintf(stderr, "FAIL EOF: rc=%u kind=%u\n", rc_eof, ev.kind);
        return 1;
    }

    // P2 regression: sticky error state after unescaped control character in `["abc\n1]`
    {
        const char *bad = "[\"abc\n1]";
        JsonCursor bcur;
        JsonEvent bev;
        rhn_json_pull_init(&bcur);
        if (rhn_json_pull_next((const uint8_t *)bad, strlen(bad), &bcur, &bev) != 0 || bev.kind != 6) return 1;
        uint32_t err1 = rhn_json_pull_next((const uint8_t *)bad, strlen(bad), &bcur, &bev);
        uint32_t err2 = rhn_json_pull_next((const uint8_t *)bad, strlen(bad), &bcur, &bev);
        if (err1 != 8 || err2 != 8) {
            fprintf(stderr, "FAIL sticky error: err1=%u err2=%u expected 8,8\n", err1, err2);
            return 1;
        }
    }

    // J01 regression: geometry-aware GeoJSON bbox ignores properties.id, properties.coordinates, and altitude!
    {
        const char *geo = "{\"type\":\"Feature\",\"properties\":{\"id\":7,\"coordinates\":[999,999]},\"geometry\":{\"type\":\"Point\",\"coordinates\":[12,34,99]}}";
        JsonBboxResult bb;
        uint32_t rc = rhn_json_pull_canada_bbox((const uint8_t *)geo, strlen(geo), &bb);
        if (rc != 0 || bb.coord_count != 2 || bb.min_lon != 12.0 || bb.max_lon != 12.0
            || bb.min_lat != 34.0 || bb.max_lat != 34.0) {
            fprintf(stderr, "FAIL J01 GeoJSON bbox: rc=%u cnt=%llu lon=[%.17g,%.17g] lat=[%.17g,%.17g]\n",
                    rc, (unsigned long long)bb.coord_count, bb.min_lon, bb.max_lon, bb.min_lat, bb.max_lat);
            return 1;
        }
        // Empty geometry returns zeroed bounds cleanly
        const char *empty_geo = "{\"type\":\"FeatureCollection\",\"features\":[]}";
        rc = rhn_json_pull_canada_bbox((const uint8_t *)empty_geo, strlen(empty_geo), &bb);
        if (rc != 0 || bb.coord_count != 0 || bb.min_lon != 0.0 || bb.max_lon != 0.0
            || bb.min_lat != 0.0 || bb.max_lat != 0.0) {
            fprintf(stderr, "FAIL J01 empty GeoJSON: rc=%u cnt=%llu\n", rc, (unsigned long long)bb.coord_count);
            return 1;
        }
        // RFC 8259 §8.3 escaped keys & RFC 7946 §6.1 foreign members & GeometryCollection!
        const char *geo_esc = "{\"type\":\"Feature\",\"propert\\u0069es\":{\"coordinates\":[999,888]},\"metadata\":{\"coordinates\":[777,666]},\"geometry\":{\"type\":\"GeometryCollection\",\"geometries\":[{\"type\":\"Point\",\"coordin\\u0061tes\":[12,34,56]}]}}";
        rc = rhn_json_pull_canada_bbox((const uint8_t *)geo_esc, strlen(geo_esc), &bb);
        if (rc != 0 || bb.coord_count != 2 || bb.min_lon != 12.0 || bb.max_lon != 12.0
            || bb.min_lat != 34.0 || bb.max_lat != 34.0) {
            fprintf(stderr, "FAIL J01 escaped/foreign GeoJSON: rc=%u cnt=%llu lon=[%.17g,%.17g] lat=[%.17g,%.17g]\n",
                    rc, (unsigned long long)bb.coord_count, bb.min_lon, bb.max_lon, bb.min_lat, bb.max_lat);
            return 1;
        }
        // Regression: fast coord ring path must leave coord_idx == 2 identically to generic path
        // when bare trailing numbers follow a committed `[lon, lat]` pair in the outer array.
        const char *geo_mixed1 = "{\"coordinates\":[[1,2],3,4]}";
        rc = rhn_json_pull_canada_bbox((const uint8_t *)geo_mixed1, strlen(geo_mixed1), &bb);
        if (rc != 0 || bb.coord_count != 2 || bb.min_lon != 1.0 || bb.max_lon != 1.0
            || bb.min_lat != 2.0 || bb.max_lat != 2.0 || bb.coord_sum != 3.0) {
            fprintf(stderr, "FAIL J02 mixed ring trailing numbers: rc=%u cnt=%llu lon=[%.17g,%.17g] lat=[%.17g,%.17g] sum=%.17g\n",
                    rc, (unsigned long long)bb.coord_count, bb.min_lon, bb.max_lon, bb.min_lat, bb.max_lat, bb.coord_sum);
            return 1;
        }
        const char *geo_mixed2 = "{\"coordinates\":[[1,2,0],3,4]}";
        rc = rhn_json_pull_canada_bbox((const uint8_t *)geo_mixed2, strlen(geo_mixed2), &bb);
        if (rc != 0 || bb.coord_count != 2 || bb.min_lon != 1.0 || bb.max_lon != 1.0
            || bb.min_lat != 2.0 || bb.max_lat != 2.0 || bb.coord_sum != 3.0) {
            fprintf(stderr, "FAIL J02 3D pos + trailing numbers: rc=%u cnt=%llu sum=%.17g\n",
                    rc, (unsigned long long)bb.coord_count, bb.coord_sum);
            return 1;
        }
        const char *geo_mixed3 = "{\"coordinates\":[[1,2],[3,4,5]]}";
        rc = rhn_json_pull_canada_bbox((const uint8_t *)geo_mixed3, strlen(geo_mixed3), &bb);
        if (rc != 0 || bb.coord_count != 4 || bb.min_lon != 1.0 || bb.max_lon != 3.0
            || bb.min_lat != 2.0 || bb.max_lat != 4.0 || bb.coord_sum != 10.0) {
            fprintf(stderr, "FAIL J02 2D pair then 3D pos: rc=%u cnt=%llu sum=%.17g\n",
                    rc, (unsigned long long)bb.coord_count, bb.coord_sum);
            return 1;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    int fails = 0;

    // 1. Valid RFC 8259 documents
    fails += expect_doc_ok("null", 0, 0, 0.0);
    fails += expect_doc_ok("true", 0, 0, 0.0);
    fails += expect_doc_ok("false", 0, 0, 0.0);
    fails += expect_doc_ok("0", 1, 0, 0.0);
    fails += expect_doc_ok("-0.0", 1, 0, 0.0);
    fails += expect_doc_ok("[]", 0, 0, 0.0);
    fails += expect_doc_ok("{}", 0, 0, 0.0);
    fails += expect_doc_ok("[1, 2.5, -3.5, 1e2]", 4, 0, 100.0);
    fails += expect_doc_ok("{\"a\":\"long ascii string exceeding 32 bytes for SIMD fast path!!\",\"b\":[1.25,2.75]}", 2, 1, 4.0);
    fails += expect_doc_ok("\"UTF-8: \xC3\xA9 \xE2\x82\xAC \xF0\x9F\x98\x80\"", 0, 1, 0.0);
    fails += expect_doc_ok("\"escapes: \\\"\\\\\\/\\b\\f\\n\\r\\t\\u0041\\uD83D\\uDE00\"", 0, 1, 0.0);

    // 2. Strict RFC 8259 rejections
    fails += expect_doc_err("", "empty");
    fails += expect_doc_err("   \t\r\n  ", "whitespace only");
    fails += expect_doc_err("[1,]", "trailing comma in array");
    fails += expect_doc_err("{\"a\":1,}", "trailing comma in object");
    fails += expect_doc_err("{a:1}", "unquoted key");
    fails += expect_doc_err("[01]", "leading zero");
    fails += expect_doc_err("[+1]", "leading plus");
    fails += expect_doc_err("[.5]", "leading dot");
    fails += expect_doc_err("[5.]", "trailing dot");
    fails += expect_doc_err("[1e]", "incomplete exponent");
    fails += expect_doc_err("[1e+]", "incomplete exponent sign");
    fails += expect_doc_err("true false", "trailing token");
    fails += expect_doc_err("tru", "truncated literal");
    fails += expect_doc_err("\"unescaped\nnewline\"", "unescaped control");
    fails += expect_doc_err("\"\\x20\"", "invalid escape");
    fails += expect_doc_err("\"\\uD800\"", "lone high surrogate");
    fails += expect_doc_err("\"\\uDC00\"", "lone low surrogate");
    fails += expect_doc_err("\"\\uD800\\u0041\"", "bad surrogate pair");
    fails += expect_doc_err("\"\xFF\"", "invalid utf8 byte");
    fails += expect_doc_err("\"\xC0\xAF\"", "overlong utf8");
    fails += expect_doc_err("\"\xED\xA0\x80\"", "utf8 surrogate");
    fails += expect_doc_err("[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[0]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]", "depth > 64");

    // 3. Step-by-step C pull API test
    fails += test_step_pull_api();

    // 4. Optional real JSON files passed on command line
    for (int a = 1; a < argc; a++) {
        FILE *f = fopen(argv[a], "rb");
        if (!f) {
            fprintf(stderr, "Cannot open %s\n", argv[a]);
            return 1;
        }
        fseek(f, 0, SEEK_END);
        long sz = ftell(f);
        fseek(f, 0, SEEK_SET);
        uint8_t *buf = (uint8_t *)malloc((size_t)sz);
        if (!buf || fread(buf, 1, (size_t)sz, f) != (size_t)sz) return 1;
        fclose(f);

        int is_ndjson = (strstr(argv[a], ".ndjson") != NULL);
        JsonScanStats st;
        uint32_t rc = is_ndjson
            ? rhn_json_pull_scan_ndjson(buf, (size_t)sz, &st)
            : rhn_json_pull_scan_doc(buf, (size_t)sz, &st);
        if (rc != 0) {
            fprintf(stderr, "FAIL file %s: rc=%u err_off=%zu\n", argv[a], rc, st.error_offset);
            fails++;
        } else {
            printf("  OK %-28s objs=%llu arrs=%llu keys=%llu strs=%llu nums=%llu sum=%.6g\n",
                   argv[a],
                   (unsigned long long)st.objects, (unsigned long long)st.arrays,
                   (unsigned long long)st.keys, (unsigned long long)st.strings,
                   (unsigned long long)st.numbers, st.f64_sum);
        }
        free(buf);
    }

    if (fails != 0) {
        fprintf(stderr, "FAILED with %d errors\n", fails);
        return 1;
    }

    // Verify --checked-exports C-boundary wrapper
    {
        const uint8_t doc[] = "{\"ok\":true}";
        JsonScanStats cst;
        uint32_t crc = 99;
        if (rhn_json_pull_scan_doc_checked(doc, sizeof(doc) - 1, &cst, &crc) != RHENIUM_CHECKED_OK ||
            crc != 0 || cst.objects != 1 || cst.bools != 1) {
            fprintf(stderr, "FAIL: rhn_json_pull_scan_doc_checked rc=%u\n", crc);
            return 1;
        }
        if (rhn_json_pull_scan_doc_checked(NULL, 4, &cst, &crc) != RHENIUM_CHECKED_ERR_NULL_POINTER) {
            fprintf(stderr, "FAIL: rhn_json_pull_scan_doc_checked NULL\n");
            return 1;
        }
    }

    printf("PASS: json.pull RFC 8259 + streaming pull + corpus tests passed (0 errors)\n");
    return 0;
}
