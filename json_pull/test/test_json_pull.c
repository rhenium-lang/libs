// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "json_pull.h"

static uint64_t f64_to_u64_bits(double v) {
    uint64_t b = 0;
    memcpy(&b, &v, sizeof(b));
    return b;
}

static int stats_all_zero(const JsonScanStats *st) {
    return st->objects == 0 && st->arrays == 0 && st->keys == 0 && st->strings == 0
        && st->numbers == 0 && st->bools == 0 && st->nulls == 0 && st->string_bytes == 0
        && st->f64_bits_xor == 0 && f64_to_u64_bits(st->f64_sum) == 0;
}

static int expect_doc_ok(const char *s, uint64_t exp_nums, uint64_t exp_strs, double exp_sum) {
    JsonScanStats st;
    uint32_t rc = rhn_json_pull_scan_doc((const uint8_t *)s, strlen(s), &st);
    if (rc != 0) {
        fprintf(stderr, "FAIL ok '%s': rc=%u err_off=%zu\n", s, rc, st.error_offset);
        return 1;
    }
    if (st.numbers != exp_nums || st.strings != exp_strs
        || f64_to_u64_bits(st.f64_sum) != f64_to_u64_bits(exp_sum)) {
        fprintf(stderr, "FAIL stats '%s': nums=%llu/%llu strs=%llu/%llu sum=%016llx/%016llx\n",
                s, (unsigned long long)st.numbers, (unsigned long long)exp_nums,
                (unsigned long long)st.strings, (unsigned long long)exp_strs,
                (unsigned long long)f64_to_u64_bits(st.f64_sum),
                (unsigned long long)f64_to_u64_bits(exp_sum));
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
    if (!stats_all_zero(&st)) {
        fprintf(stderr, "FAIL invalid (%s) '%s': non-zero stats on error!\n", why, s);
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
        if (i == 3 && f64_to_u64_bits(ev.f64_val) != f64_to_u64_bits(-122.4194155)) {
            fprintf(stderr, "FAIL step 3 f64=%.17g\n", ev.f64_val);
            return 1;
        }
        if (i == 4 && f64_to_u64_bits(ev.f64_val) != f64_to_u64_bits(37.7749295)) {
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

static int verify_parity_with_pull(const uint8_t *buf, size_t len, const char *label) {
    JsonScanStats st;
    uint32_t rc_scan = rhn_json_pull_scan_doc(buf, len, &st);

    JsonCursor cur;
    JsonEvent ev;
    rhn_json_pull_init(&cur);
    uint64_t objs = 0, arrs = 0, keys = 0, strs = 0, nums = 0, bools = 0, nulls = 0;
    uint64_t str_bytes = 0, fxor = 0;
    double fsum = 0.0;
    uint32_t rc_pull = 0;
    for (;;) {
        rc_pull = rhn_json_pull_next(buf, len, &cur, &ev);
        if (rc_pull == 1) { rc_pull = 0; break; }
        if (rc_pull != 0) break;
        switch (ev.kind) {
            case 1: nulls++; break;
            case 2: bools++; break;
            case 3: {
                nums++;
                uint64_t bits = 0;
                memcpy(&bits, &ev.f64_val, sizeof(bits));
                fxor ^= bits;
                fsum += ev.f64_val;
                break;
            }
            case 4: strs++; str_bytes += ev.span_len; break;
            case 5: keys++; str_bytes += ev.span_len; break;
            case 6: arrs++; break;
            case 8: objs++; break;
            default: break;
        }
    }
    if (rc_scan != rc_pull) {
        fprintf(stderr, "FAIL parity rc (%s): scan=%u pull=%u\n", label, rc_scan, rc_pull);
        return 1;
    }
    if (rc_scan != 0) {
        if (st.error_offset != cur.pos) {
            fprintf(stderr, "FAIL parity err_off (%s): scan=%zu pull=%zu\n", label, st.error_offset, cur.pos);
            return 1;
        }
        if (!stats_all_zero(&st)) {
            fprintf(stderr, "FAIL parity err_stats_zero (%s): non-zero stats on error\n", label);
            return 1;
        }
        return 0;
    }
    uint64_t sum_bits_s = 0, sum_bits_p = 0;
    memcpy(&sum_bits_s, &st.f64_sum, 8);
    memcpy(&sum_bits_p, &fsum, 8);
    if (st.objects != objs || st.arrays != arrs || st.keys != keys || st.strings != strs ||
        st.numbers != nums || st.bools != bools || st.nulls != nulls ||
        st.string_bytes != str_bytes || st.f64_bits_xor != fxor || sum_bits_s != sum_bits_p) {
        fprintf(stderr, "FAIL parity stats (%s): objs=%llu/%llu strs=%llu/%llu sb=%llu/%llu sum=%016llx/%016llx\n",
                label, (unsigned long long)st.objects, (unsigned long long)objs,
                (unsigned long long)st.strings, (unsigned long long)strs,
                (unsigned long long)st.string_bytes, (unsigned long long)str_bytes,
                (unsigned long long)sum_bits_s, (unsigned long long)sum_bits_p);
        return 1;
    }
    return 0;
}

static int test_avx2_64b_boundaries(void) {
    int fails = 0;
    uint8_t buf[1024];

    // 1. Backslash runs of length 63, 64, 65, 127, 128, 129 crossing 64B boundaries
    const size_t bs_lens[] = {62, 63, 64, 65, 127, 128, 129};
    for (size_t k = 0; k < sizeof(bs_lens) / sizeof(bs_lens[0]); k++) {
        size_t n = bs_lens[k];
        // Even backslash count before closing quote -> valid; odd -> invalid (escapes closing quote)
        buf[0] = '"';
        memset(buf + 1, '\\', n);
        buf[1 + n] = '"';
        size_t tot = 2 + n;
        fails += verify_parity_with_pull(buf, tot, "bs_run");
        JsonScanStats st;
        uint32_t rc = rhn_json_pull_scan_doc(buf, tot, &st);
        if ((n % 2 == 0) ? (rc != 0) : (rc == 0)) {
            fprintf(stderr, "FAIL bs_run len=%zu: rc=%u\n", n, rc);
            fails++;
        }
    }

    // 2. Multi-byte UTF-8 (2B, 3B, 4B) crossing byte 63->64, plus truncated/ASCII-corrupted at byte 64/65
    const uint8_t u2[2] = {0xC3, 0xA9};
    const uint8_t u3[3] = {0xE2, 0x82, 0xAC};
    const uint8_t u4[4] = {0xF0, 0x9F, 0x98, 0x80};
    for (size_t pad = 58; pad <= 64; pad++) {
        // Valid 2B, 3B, 4B across boundary
        const uint8_t *seqs[3] = {u2, u3, u4};
        const size_t slens[3] = {2, 3, 4};
        for (int s = 0; s < 3; s++) {
            buf[0] = '"';
            memset(buf + 1, 'a', pad);
            memcpy(buf + 1 + pad, seqs[s], slens[s]);
            memset(buf + 1 + pad + slens[s], 'z', 20);
            buf[21 + pad + slens[s]] = '"';
            size_t tot = 22 + pad + slens[s];
            fails += verify_parity_with_pull(buf, tot, "utf8_boundary_valid");
            // Corrupt continuation byte at boundary to ASCII 'x' -> must reject!
            buf[1 + pad + slens[s] - 1] = 'x';
            fails += verify_parity_with_pull(buf, tot, "utf8_boundary_bad_cont");
            // Exact truncation at byte 64 and byte 65 (inside multi-byte sequence!) -> must reject!
            if (1 + pad < 64 && 1 + pad + slens[s] > 64) {
                memcpy(buf + 1 + pad, seqs[s], slens[s]);
                fails += verify_parity_with_pull(buf, 64, "utf8_trunc64");
                if (1 + pad + slens[s] > 65) {
                    fails += verify_parity_with_pull(buf, 65, "utf8_trunc65");
                }
            }
        }
    }
    // Truncated 4-byte UTF-8 right before closing quote at byte 64 (valid JSON quotes, bad UTF-8!)
    {
        memset(buf, 'a', 68);
        buf[0] = '"';
        buf[62] = 0xF0; buf[63] = 0x9F; buf[64] = '"';
        fails += verify_parity_with_pull(buf, 65, "utf8_trunc_closed_quote_65");
    }

    // 3. Long ASCII strings (>= 256B) exercising skip_ascii_string_avx2 with \n/\r spanning byte 63->64,
    //    \\n, \u surrogate pairs across 64B, lone surrogates, and unescaped 0x0C/0x1A controls.
    for (size_t off = 124; off <= 132; off++) {
        memset(buf, 'a', 320);
        buf[0] = '"';
        buf[319] = '"';
        // `\n` and `\r` at boundary offsets
        buf[off] = '\\'; buf[off + 1] = 'n';
        buf[off + 64] = '\\'; buf[off + 65] = 'r';
        fails += verify_parity_with_pull(buf, 320, "long_str_nr_boundary");
        // `\\n` (escaped backslash followed by literal n)
        buf[off] = '\\'; buf[off + 1] = '\\'; buf[off + 2] = 'n';
        fails += verify_parity_with_pull(buf, 320, "long_str_bs_bs_n");
        // Invalid escape `\q` at boundary -> must reject
        buf[off] = '\\'; buf[off + 1] = 'q';
        fails += verify_parity_with_pull(buf, 320, "long_str_bad_esc");
        // Unescaped control 0x0C / 0x1A inside long string -> must reject
        buf[off] = 0x0C; buf[off + 1] = 'a';
        fails += verify_parity_with_pull(buf, 320, "long_str_ctrl_0c");
        buf[off] = 0x1A;
        fails += verify_parity_with_pull(buf, 320, "long_str_ctrl_1a");
        // Paired surrogate `\uD83D\uDE00` spanning 64B boundary -> valid; lone high -> invalid
        memcpy(buf + off, "\\uD83D\\uDE00", 12);
        fails += verify_parity_with_pull(buf, 320, "long_str_surr_pair");
        memcpy(buf + off, "\\uD83Daaaaaa", 12);
        fails += verify_parity_with_pull(buf, 320, "long_str_lone_high");
        memcpy(buf + off, "\\uDE00aaaaaa", 12);
        fails += verify_parity_with_pull(buf, 320, "long_str_lone_low");
    }

    // 4. Exact 64B and 128B documents + fused `},{` array-of-objects + signed-zero `-0.0 + 0` parity
    {
        const char *fused =
            "[{\"a\":-0.0,\"b\":0,\"c\":true,\"d\":false,\"e\":null,\"f\":[],\"g\":{}},"
            "{\"k\":123456789,\"m\":[],\"n\":\"hello world\"},"
            "{},"
            "{\"z\":987654321,\"nested\":{\"x\":1,\"y\":2}}]";
        fails += verify_parity_with_pull((const uint8_t *)fused, strlen(fused), "fused_obj_arr_signed_zero");
        // Pad to exact 64B and 128B multiples
        memset(buf, ' ', 128);
        memcpy(buf, "{\"a\":-0.0,\"b\":0}", 16);
        fails += verify_parity_with_pull(buf, 64, "exact_64b_doc");
        fails += verify_parity_with_pull(buf, 128, "exact_128b_doc");
    }

    // 5. Coordinate-ring rollback regressions (with/without 3 adjacent ops, strings after ring!)
    //    + both 40-byte coordinate shapes (-123.14d and -62.15d) + NDJSON dialect & error-offset tests
    {
        // Non-break chunk (`last_blk_rel` sentinel) with strings after ring
        const char *ring_nonbreak1 =
            "{\"type\":\"MultiPoint\",\"coordinates\": [[1,2]] , \"name\":\"Canada 1\"}";
        fails += verify_parity_with_pull((const uint8_t *)ring_nonbreak1, strlen(ring_nonbreak1), "ring_nonbreak_64b");
        const char *ring_nonbreak2 =
            "{\"a\": [[1,2] ], \"bb\": \"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\"}";
        fails += verify_parity_with_pull((const uint8_t *)ring_nonbreak2, strlen(ring_nonbreak2), "ring_nonbreak_85b");
        memset(buf, ' ', 64);
        memcpy(buf, "[[1,2],\"x\"]", 11);
        fails += verify_parity_with_pull(buf, 64, "ring_nonbreak_padded64");

        // Break chunk (`[[[` / `],[`) with strings AFTER the committed ring (exercises rollback!)
        const char *ring_break_after =
            "{\"type\":\"Feature\",\"geometry\":{\"type\":\"Polygon\",\"coordinates\":"
            "[[[-123.12345678901234,49.123456789012345],[-62.123456789012345,45.987654321098765],"
            "[-121.5,50.25,100.0],[-123.12345678901234,49.123456789012345]]]},"
            "\"properties\":{\"after_ring\":\"trailing string content for rollback check!\"}}";
        fails += verify_parity_with_pull((const uint8_t *)ring_break_after, strlen(ring_break_after), "ring_break_str_after");
        JsonBboxResult bb;
        uint32_t rc = rhn_json_pull_canada_bbox((const uint8_t *)ring_break_after, strlen(ring_break_after), &bb);
        if (rc != 0 || bb.coord_count != 8
            || f64_to_u64_bits(bb.min_lon) != f64_to_u64_bits(-123.12345678901234)
            || f64_to_u64_bits(bb.max_lon) != f64_to_u64_bits(-62.123456789012345)
            || f64_to_u64_bits(bb.min_lat) != f64_to_u64_bits(45.987654321098765)
            || f64_to_u64_bits(bb.max_lat) != f64_to_u64_bits(50.25)) {
            fprintf(stderr, "FAIL geojson_ring_bbox: rc=%u cnt=%llu\n", rc, (unsigned long long)bb.coord_count);
            fails++;
        }

        // NDJSON: empty/whitespace lines, CRLF, embedded \r, >=64B AVX2 ring line, unterminated final line
        const char *nd =
            "\n   \t\r\n"
            "{\"type\":\"MultiPoint\",\"coordinates\": [[1,2]] , \"name\":\"Canada 1\"}\r\n"
            "[1,\r2]\n"
            "\"ok\"";
        JsonScanStats ndst;
        if (rhn_json_pull_scan_ndjson((const uint8_t *)nd, strlen(nd), &ndst) != 0
            || ndst.numbers != 4 || ndst.strings != 3 || ndst.string_bytes != 39
            || f64_to_u64_bits(ndst.f64_sum) != f64_to_u64_bits(6.0)) {
            fprintf(stderr, "FAIL ndjson valid: nums=%llu strs=%llu sb=%llu sum=%.17g\n",
                    (unsigned long long)ndst.numbers, (unsigned long long)ndst.strings,
                    (unsigned long long)ndst.string_bytes, ndst.f64_sum);
            fails++;
        }
        // NDJSON error: exact document-relative error_offset and all-zero stats
        const char *nd_bad = "{\"a\":1}\n[1,2]\n{\"x\":bad}\n";
        JsonScanStats nderr;
        uint32_t rc_nd = rhn_json_pull_scan_ndjson((const uint8_t *)nd_bad, strlen(nd_bad), &nderr);
        if (rc_nd == 0 || nderr.error_offset != 19 || !stats_all_zero(&nderr)) {
            fprintf(stderr, "FAIL ndjson err: rc=%u off=%zu zero=%d\n",
                    rc_nd, nderr.error_offset, stats_all_zero(&nderr));
            fails++;
        }
    }

    // 6. Error-path stats-zeroing consistency (`[1`, `[1,`, `[1,]`, `1 2`)
    {
        const char *errs[] = {"[1", "[1,", "[1,]", "1 2"};
        for (size_t i = 0; i < 4; i++) {
            fails += verify_parity_with_pull((const uint8_t *)errs[i], strlen(errs[i]), "err_stats_zero");
        }
    }

    // 7. 16..20-digit integer halfway rounding parity (exact round-to-nearest-even & 19+ fallback)
    {
        const char *halfway =
            "{\"a\":9007199254740992,\"b\":9007199254740993,\"c\":9007199254740995,"
            "\"d\":999999999999999999,\"e\":1000000000000000000,\"f\":10000000000000000000}";
        fails += verify_parity_with_pull((const uint8_t *)halfway, strlen(halfway), "int18_halfway_parity");
    }

    // 8. UTF-8 and escape queue exhaustion (>64 non-ASCII blocks and >64 escape blocks in one doc)
    {
        size_t cap = 6000;
        uint8_t *big = (uint8_t *)malloc(cap);
        if (!big) return fails + 1;
        // 72 consecutive 64B blocks each containing multi-byte UTF-8 and \n/\u escapes
        size_t p = 0;
        big[p++] = '['; big[p++] = '"';
        for (int b = 0; b < 72; b++) {
            big[p++] = 0xC3; big[p++] = 0xA9; // U+00E9
            big[p++] = '\\'; big[p++] = 'n';
            big[p++] = '\\'; big[p++] = 'u'; big[p++] = '0'; big[p++] = '0'; big[p++] = '4'; big[p++] = '1';
            memset(big + p, 'x', 54); p += 54;
        }
        big[p++] = '"'; big[p++] = ']';
        fails += verify_parity_with_pull(big, p, "queue_exhaustion_72blks");
        // Corrupt last block's UTF-8 after queue rollover -> must reject!
        big[p - 10] = 0xFF;
        fails += verify_parity_with_pull(big, p, "queue_exhaustion_bad_utf8");
        free(big);
    }

    // 9. Depth 64 valid (exceeding 64B document length)
    {
        for (size_t i = 0; i < 64; i++) buf[i] = '[';
        buf[64] = '0';
        for (size_t i = 0; i < 64; i++) buf[65 + i] = ']';
        fails += verify_parity_with_pull(buf, 129, "depth_64_valid");
        JsonScanStats st;
        if (rhn_json_pull_scan_doc(buf, 129, &st) != 0 || st.arrays != 64 || st.numbers != 1) {
            fprintf(stderr, "FAIL depth_64_valid\n");
            fails++;
        }
    }

    // 10. Built-in deterministic randomized differential test (2,000 valid + mutated JSON documents)
    {
        uint64_t rng = 0x9e3779b97f4a7c15ULL;
        uint8_t rbuf[512];
        for (int t = 0; t < 1000; t++) {
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            size_t p = 0;
            rbuf[p++] = '{';
            int nfields = 2 + (int)(rng % 6);
            for (int f = 0; f < nfields && p + 72 < sizeof(rbuf); f++) {
                if (f > 0) rbuf[p++] = ',';
                if ((rng >> (f & 15)) & 1) rbuf[p++] = ' ';
                p += (size_t)snprintf((char *)rbuf + p, sizeof(rbuf) - p, "\"k%d\":", f);
                rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
                unsigned kind = (unsigned)(rng % 8);
                if (kind == 0) {
                    p += (size_t)snprintf((char *)rbuf + p, sizeof(rbuf) - p,
                        "[[%d,%d] ]", (int)(rng % 200) - 100, (int)((rng >> 8) % 180) - 90);
                } else if (kind == 1) {
                    p += (size_t)snprintf((char *)rbuf + p, sizeof(rbuf) - p,
                        "[[[-123.%014llu,49.%015llu]]]",
                        (unsigned long long)(rng % 100000000000000ULL),
                        (unsigned long long)((rng >> 4) % 1000000000000000ULL));
                } else if (kind == 2) {
                    p += (size_t)snprintf((char *)rbuf + p, sizeof(rbuf) - p,
                        "\"s_%llx\\n\xC3\xA9\\uD83D\\uDE00\"", (unsigned long long)(rng & 0xffff));
                } else if (kind == 3) {
                    p += (size_t)snprintf((char *)rbuf + p, sizeof(rbuf) - p,
                        "%llu", (unsigned long long)(rng % 999999999999999999ULL));
                } else if (kind == 4) {
                    memcpy(rbuf + p, "false", 5); p += 5;
                } else if (kind == 5) {
                    memcpy(rbuf + p, "null", 4); p += 4;
                } else if (kind == 6) {
                    memcpy(rbuf + p, "[]", 2); p += 2;
                } else {
                    memcpy(rbuf + p, "{\"x\":0,\"y\":-0.0}", 16); p += 16;
                }
            }
            rbuf[p++] = '}';
            while (p < 64) rbuf[p++] = ' ';
            fails += verify_parity_with_pull(rbuf, p, "rand_valid");
            // Single-byte mutation -> exact error code/offset/zero-stats parity
            size_t mpos = (size_t)(rng % p);
            rbuf[mpos] ^= (uint8_t)(1u + (rng % 255u));
            fails += verify_parity_with_pull(rbuf, p, "rand_mutated");
            if (fails > 5) break;
        }
    }

    return fails;
}

int main(int argc, char **argv) {
    int fails = 0;

    // 1. Valid RFC 8259 documents
    fails += expect_doc_ok("null", 0, 0, 0.0);
    fails += expect_doc_ok("true", 0, 0, 0.0);
    fails += expect_doc_ok("false", 0, 0, 0.0);
    fails += expect_doc_ok("0", 1, 0, 0.0);
    fails += expect_doc_ok("-0.0", 1, 0, 0.0); // 0.0 + (-0.0) == +0.0 per IEEE 754!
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

    // 3. Step-by-step C pull API + AVX2 64B boundary parity tests
    fails += test_step_pull_api();
    fails += test_avx2_64b_boundaries();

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
