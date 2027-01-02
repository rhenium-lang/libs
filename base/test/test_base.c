// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "base64.h"
#include "hex.h"
#include "percent.h"

#define B64_STD        0u
#define B64_STD_NO_PAD 1u
#define B64_URL        2u
#define B64_URL_NO_PAD 3u

#define ERR_OK               0
#define ERR_INVALID_ARG      (-1)
#define ERR_OUTPUT_TOO_SMALL (-2)
#define ERR_INVALID_LENGTH   (-3)
#define ERR_INVALID_CHAR     (-4)
#define ERR_INVALID_PADDING  (-5)
#define ERR_NON_CANONICAL    (-6)

#define PCT_UNRESERVED       0u
#define PCT_QUERY            1u
#define PCT_ERR_TRUNCATED    (-3)
#define PCT_ERR_INVALID      (-4)

static uint64_t g_checks = 0;
static uint64_t g_rng = 0x517cc1b727220a95ULL;

static uint64_t xrand(void) {
    uint64_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng = x;
    return x;
}

static void fill_rand(uint8_t *buf, size_t n) {
    for (size_t i = 0; i < n; i++) {
        buf[i] = (uint8_t)(xrand() & 0xffu);
    }
}

#define CHECK(cond, msg) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
        return 1; \
    } \
} while (0)

static int check_all_zero(const uint8_t *buf, size_t n, const char *label) {
    g_checks++;
    for (size_t i = 0; i < n; i++) {
        if (buf[i] != 0) {
            fprintf(stderr, "FAIL [%s]: expected zeroed buffer, got 0x%02x at %zu\n",
                    label, buf[i], i);
            return 1;
        }
    }
    return 0;
}

// ============================================================================
// 1. RFC 4648 Section 10 Official Base64 Test Vectors + All 4 Modes
// ============================================================================

static int test_rfc4648_base64_vectors(void) {
    typedef struct {
        const char *in;
        const char *std_pad;
        const char *std_nopad;
    } B64Vec;

    static const B64Vec vecs[] = {
        { "",       "",         "" },
        { "f",      "Zg==",     "Zg" },
        { "fo",     "Zm8=",     "Zm8" },
        { "foo",    "Zm9v",     "Zm9v" },
        { "foob",   "Zm9vYg==", "Zm9vYg" },
        { "fooba",  "Zm9vYmE=", "Zm9vYmE" },
        { "foobar", "Zm9vYmFy", "Zm9vYmFy" },
    };

    for (size_t i = 0; i < sizeof(vecs) / sizeof(vecs[0]); i++) {
        const uint8_t *in = (const uint8_t *)vecs[i].in;
        size_t in_len = strlen(vecs[i].in);

        const uint32_t modes[4] = { B64_STD, B64_STD_NO_PAD, B64_URL, B64_URL_NO_PAD };
        for (int m = 0; m < 4; m++) {
            uint32_t flags = modes[m];
            const char *exp = (flags & 1u) ? vecs[i].std_nopad : vecs[i].std_pad;
            size_t exp_len = strlen(exp);

            size_t calc_len = 9999;
            CHECK(rhn_base64_encoded_len(in_len, flags, &calc_len) == ERR_OK, "encoded_len rc");
            CHECK(calc_len == exp_len, "encoded_len value");

            uint8_t enc[64];
            size_t out_len = 9999;
            CHECK(rhn_base64_encode(in, in_len, flags, enc, exp_len, &out_len) == ERR_OK, "encode rc");
            CHECK(out_len == exp_len, "encode len");
            CHECK(exp_len == 0 || memcmp(enc, exp, exp_len) == 0, "encode bytes");

            // Secret encode parity
            uint8_t senc[64];
            size_t sout_len = 9999;
            CHECK(rhn_base64_encode_secret(in, in_len, flags, senc, exp_len, &sout_len) == ERR_OK, "secret encode rc");
            CHECK(sout_len == exp_len, "secret encode len");
            CHECK(exp_len == 0 || memcmp(senc, exp, exp_len) == 0, "secret encode bytes");

            // Exact decoded len helper
            size_t exact = 9999;
            CHECK(rhn_base64_decoded_exact_len(enc, out_len, flags, &exact) == ERR_OK, "exact_len rc");
            CHECK(exact == in_len, "exact_len value");

            // Public decode into exact-sized buffer
            uint8_t dec[64];
            size_t dec_len = 9999;
            CHECK(rhn_base64_decode(enc, out_len, flags, dec, in_len, &dec_len) == ERR_OK, "decode exact rc");
            CHECK(dec_len == in_len, "decode exact len");
            CHECK(in_len == 0 || memcmp(dec, in, in_len) == 0, "decode exact bytes");

            // Secret decode into exact-sized buffer
            uint8_t sdec[64];
            size_t sdec_len = 9999;
            CHECK(rhn_base64_decode_secret(senc, sout_len, flags, sdec, in_len, &sdec_len) == ERR_OK, "secret decode exact rc");
            CHECK(sdec_len == in_len, "secret decode exact len");
            CHECK(in_len == 0 || memcmp(sdec, in, in_len) == 0, "secret decode exact bytes");
        }
    }

    // Alphabet difference: 0xfb 0xff 0xfe -> "+//+" (STD) vs "-__-" (URL)
    const uint8_t special[3] = { 0xfbu, 0xffu, 0xfeu };
    uint8_t enc_std[8], enc_url[8], dec[8];
    size_t n = 0;
    CHECK(rhn_base64_encode(special, 3, B64_STD, enc_std, sizeof(enc_std), &n) == ERR_OK, "special std enc");
    CHECK(n == 4 && memcmp(enc_std, "+//+", 4) == 0, "special std bytes");
    CHECK(rhn_base64_encode(special, 3, B64_URL, enc_url, sizeof(enc_url), &n) == ERR_OK, "special url enc");
    CHECK(n == 4 && memcmp(enc_url, "-__-", 4) == 0, "special url bytes");

    // Cross-alphabet rejection
    CHECK(rhn_base64_decode(enc_url, 4, B64_STD, dec, sizeof(dec), &n) == ERR_INVALID_CHAR, "url rejected by std");
    CHECK(rhn_base64_decode(enc_std, 4, B64_URL, dec, sizeof(dec), &n) == ERR_INVALID_CHAR, "std rejected by url");
    memset(dec, 0xaa, sizeof(dec));
    CHECK(rhn_base64_decode_secret(enc_url, 4, B64_STD, dec, sizeof(dec), &n) == ERR_INVALID_CHAR, "secret url rejected by std");
    if (check_all_zero(dec, sizeof(dec), "secret url rejected wipe") != 0) return 1;

    return 0;
}

static int test_base64_canonical_and_adversarial(void) {
    uint8_t out[64];
    size_t out_len = 999;

    // 1. Exhaustive non-canonical trailing 4 pad bits for 1-byte quantum ("Zh==" .. "Zv==").
    // Valid 1-byte quantum for 'f' (0x66 = 011001_10) has sextet0 = 25 ('Z'), sextet1 = 32 ('g' = 100000).
    // Any non-zero low 4 bits in sextet1 (33..47) MUST be rejected as ERR_NON_CANONICAL!
    static const char B64_ALPHA[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (int low = 1; low < 16; low++) {
        uint8_t bad_pad[4] = { 'Z', (uint8_t)B64_ALPHA[32 + low], '=', '=' };
        CHECK(rhn_base64_decode(bad_pad, 4, B64_STD, out, sizeof(out), &out_len) == ERR_NON_CANONICAL,
              "reject non-canonical == pad bits");
        CHECK(out_len == 0, "non-canonical out_len=0");
        CHECK(rhn_base64_decode(bad_pad, 2, B64_STD_NO_PAD, out, sizeof(out), &out_len) == ERR_NON_CANONICAL,
              "reject non-canonical unpadded 2-char");

        memset(out, 0x55, sizeof(out));
        CHECK(rhn_base64_decode_secret(bad_pad, 4, B64_STD, out, sizeof(out), &out_len) == ERR_INVALID_CHAR,
              "secret reject non-canonical == pad bits");
        if (check_all_zero(out, sizeof(out), "secret non-canonical == wipe") != 0) return 1;

        memset(out, 0x55, sizeof(out));
        CHECK(rhn_base64_decode_secret(bad_pad, 2, B64_STD_NO_PAD, out, sizeof(out), &out_len) == ERR_INVALID_CHAR,
              "secret reject non-canonical unpadded 2-char");
        if (check_all_zero(out, sizeof(out), "secret non-canonical 2-char wipe") != 0) return 1;
    }

    // 2. Exhaustive non-canonical trailing 2 pad bits for 2-byte quantum ("Zm8=" -> sextet2 = 60 ('8')).
    for (int low = 1; low < 4; low++) {
        uint8_t bad_pad[4] = { 'Z', 'm', (uint8_t)B64_ALPHA[60 + low], '=' };
        CHECK(rhn_base64_decode(bad_pad, 4, B64_STD, out, sizeof(out), &out_len) == ERR_NON_CANONICAL,
              "reject non-canonical = pad bits");
        CHECK(rhn_base64_decode(bad_pad, 3, B64_STD_NO_PAD, out, sizeof(out), &out_len) == ERR_NON_CANONICAL,
              "reject non-canonical unpadded 3-char");

        memset(out, 0x55, sizeof(out));
        CHECK(rhn_base64_decode_secret(bad_pad, 4, B64_STD, out, sizeof(out), &out_len) == ERR_INVALID_CHAR,
              "secret reject non-canonical = pad bits");
        if (check_all_zero(out, sizeof(out), "secret non-canonical = wipe") != 0) return 1;
    }

    // 3. Invalid lengths, bad padding, whitespace/control chars, mid-stream `=` in SIMD block.
    const char *bad_pad_cases[] = { "====", "A===", "AB=C", "Zg==Zg==", "AAAAAAAAAAAAAAAA====" };
    for (size_t i = 0; i < sizeof(bad_pad_cases) / sizeof(bad_pad_cases[0]); i++) {
        const uint8_t *s = (const uint8_t *)bad_pad_cases[i];
        size_t slen = strlen(bad_pad_cases[i]);
        int32_t rc = rhn_base64_decode(s, slen, B64_STD, out, sizeof(out), &out_len);
        CHECK(rc == ERR_INVALID_PADDING, "reject malformed padding");
        memset(out, 0x77, sizeof(out));
        CHECK(rhn_base64_decode_secret(s, slen, B64_STD, out, sizeof(out), &out_len) == ERR_INVALID_CHAR,
              "secret reject malformed padding");
        if (check_all_zero(out, sizeof(out), "secret bad pad wipe") != 0) return 1;
    }

    // `=` inside SIMD block (bytes 0..15 of a 24-byte padded input)
    const char *simd_mid_eq = "AAAA=AAAAAAAAAAAAAAA====";
    CHECK(rhn_base64_decode((const uint8_t *)simd_mid_eq, 24, B64_STD, out, sizeof(out), &out_len) == ERR_INVALID_PADDING,
          "reject mid-SIMD =");
    // Bad non-alphabet byte in SIMD block
    const char *simd_bad_ch = "AAAA\nAAAAAAAAAAAAAAA";
    CHECK(rhn_base64_decode((const uint8_t *)simd_bad_ch, 20, B64_STD, out, sizeof(out), &out_len) == ERR_INVALID_CHAR,
          "reject whitespace in SIMD block");
    // `=` rejected in unpadded mode
    CHECK(rhn_base64_decode((const uint8_t *)"Zg==", 4, B64_STD_NO_PAD, out, sizeof(out), &out_len) == ERR_INVALID_PADDING,
          "reject = in unpadded");
    // Invalid lengths
    CHECK(rhn_base64_decode((const uint8_t *)"A", 1, B64_STD, out, sizeof(out), &out_len) == ERR_INVALID_LENGTH,
          "reject len 1 padded");
    CHECK(rhn_base64_decode((const uint8_t *)"A", 1, B64_STD_NO_PAD, out, sizeof(out), &out_len) == ERR_INVALID_LENGTH,
          "reject len 1 unpadded");
    CHECK(rhn_base64_decode((const uint8_t *)"AAAAA", 5, B64_STD_NO_PAD, out, sizeof(out), &out_len) == ERR_INVALID_LENGTH,
          "reject len 5 unpadded");
    // Undersized dst
    CHECK(rhn_base64_decode((const uint8_t *)"Zm8=", 4, B64_STD, out, 1, &out_len) == ERR_OUTPUT_TOO_SMALL,
          "reject undersized dst");
    memset(out, 0x33, 4);
    CHECK(rhn_base64_decode_secret((const uint8_t *)"Zm8=", 4, B64_STD, out, 1, &out_len) == ERR_OUTPUT_TOO_SMALL,
          "secret reject undersized dst");
    if (check_all_zero(out, 1, "secret undersized wipe") != 0) return 1;
    // Bad non-alphabet byte before `=` inside SIMD block: must report FIRST error (ERR_INVALID_CHAR)
    const char *simd_char_before_eq = "AAAA!AAA=AAAAAAAAAAA";
    CHECK(rhn_base64_decode((const uint8_t *)simd_char_before_eq, 20, B64_STD, out, sizeof(out), &out_len) == ERR_INVALID_CHAR,
          "SIMD block reports first error (char before =)");
    // Invalid flags & undersized dst on secret encoders/decoders MUST wipe dst
    memset(out, 0xaa, 8);
    CHECK(rhn_base64_encode_secret((const uint8_t *)"abc", 3, 4u, out, 8, &out_len) == ERR_INVALID_ARG,
          "secret b64 encode invalid flags");
    if (check_all_zero(out, 8, "secret b64 encode invalid flags wipe") != 0) return 1;
    memset(out, 0xaa, 2);
    CHECK(rhn_base64_encode_secret((const uint8_t *)"abc", 3, B64_STD, out, 2, &out_len) == ERR_OUTPUT_TOO_SMALL,
          "secret b64 encode undersized");
    if (check_all_zero(out, 2, "secret b64 encode undersized wipe") != 0) return 1;
    memset(out, 0xaa, 8);
    CHECK(rhn_base64_decode_secret((const uint8_t *)"AAAA", 4, 4u, out, 8, &out_len) == ERR_INVALID_ARG,
          "secret b64 decode invalid flags");
    if (check_all_zero(out, 8, "secret b64 decode invalid flags wipe") != 0) return 1;
    memset(out, 0xaa, 2);
    CHECK(rhn_hex_encode_secret((const uint8_t *)"abc", 3, false, out, 2, &out_len) == ERR_OUTPUT_TOO_SMALL,
          "secret hex encode undersized");
    if (check_all_zero(out, 2, "secret hex encode undersized wipe") != 0) return 1;
    // Invalid flags
    CHECK(rhn_base64_encode((const uint8_t *)"a", 1, 4u, out, sizeof(out), &out_len) == ERR_INVALID_ARG,
          "reject invalid flags");

    return 0;
}

static int test_base64_random_simd_roundtrips(void) {
    // Sweep every length 0..160 (exercises scalar, boundary 12/15/16/17/18/19/20, and SIMD chunks)
    // plus larger buffers 1024 and 16384.
    const size_t large_lens[] = { 255, 256, 257, 1023, 1024, 1025, 16384 };
    uint8_t *raw = (uint8_t *)malloc(16384);
    uint8_t *enc_pub = (uint8_t *)malloc(24000);
    uint8_t *enc_sec = (uint8_t *)malloc(24000);
    uint8_t *dec_pub = (uint8_t *)malloc(16384);
    uint8_t *dec_sec = (uint8_t *)malloc(16384);
    CHECK(raw && enc_pub && enc_sec && dec_pub && dec_sec, "malloc buffers");

    for (size_t idx = 0; idx < 161 + sizeof(large_lens) / sizeof(large_lens[0]); idx++) {
        size_t len = (idx <= 160) ? idx : large_lens[idx - 161];
        fill_rand(raw, len);
        for (uint32_t flags = 0; flags <= 3u; flags++) {
            size_t elen = 0, ep = 0, es = 0, dp = 0, ds = 0;
            CHECK(rhn_base64_encoded_len(len, flags, &elen) == ERR_OK, "rt encoded_len");
            CHECK(rhn_base64_encode(raw, len, flags, enc_pub, elen, &ep) == ERR_OK && ep == elen, "rt pub enc");
            CHECK(rhn_base64_encode_secret(raw, len, flags, enc_sec, elen, &es) == ERR_OK && es == elen, "rt sec enc");
            CHECK(elen == 0 || memcmp(enc_pub, enc_sec, elen) == 0, "rt pub==sec enc");

            CHECK(rhn_base64_decode(enc_pub, elen, flags, dec_pub, len, &dp) == ERR_OK && dp == len, "rt pub dec");
            CHECK(rhn_base64_decode_secret(enc_sec, elen, flags, dec_sec, len, &ds) == ERR_OK && ds == len, "rt sec dec");
            CHECK(len == 0 || memcmp(dec_pub, raw, len) == 0, "rt pub dec bytes");
            CHECK(len == 0 || memcmp(dec_sec, raw, len) == 0, "rt sec dec bytes");
        }
    }

    free(raw);
    free(enc_pub);
    free(enc_sec);
    free(dec_pub);
    free(dec_sec);
    return 0;
}

// ============================================================================
// 2. RFC 4648 Section 10 Base16 / Hex Vectors + SIMD + Secret CT
// ============================================================================

static int test_rfc4648_hex(void) {
    typedef struct {
        const char *in;
        const char *upper;
        const char *lower;
    } HexVec;

    static const HexVec vecs[] = {
        { "",       "",             "" },
        { "f",      "66",           "66" },
        { "fo",     "666F",         "666f" },
        { "foo",    "666F6F",       "666f6f" },
        { "foob",   "666F6F62",     "666f6f62" },
        { "fooba",  "666F6F6261",   "666f6f6261" },
        { "foobar", "666F6F626172", "666f6f626172" },
    };

    for (size_t i = 0; i < sizeof(vecs) / sizeof(vecs[0]); i++) {
        const uint8_t *in = (const uint8_t *)vecs[i].in;
        size_t in_len = strlen(vecs[i].in);
        size_t calc = 0;
        CHECK(rhn_hex_encoded_len(in_len, &calc) == ERR_OK && calc == in_len * 2, "hex encoded_len");

        uint8_t up[32], lo[32], sup[32], slo[32], dec[32], sdec[32];
        size_t n = 0;
        CHECK(rhn_hex_encode_upper(in, in_len, up, calc, &n) == ERR_OK && n == calc, "hex upper");
        CHECK(calc == 0 || memcmp(up, vecs[i].upper, calc) == 0, "hex upper bytes");
        CHECK(rhn_hex_encode_lower(in, in_len, lo, calc, &n) == ERR_OK && n == calc, "hex lower");
        CHECK(calc == 0 || memcmp(lo, vecs[i].lower, calc) == 0, "hex lower bytes");

        CHECK(rhn_hex_encode_secret(in, in_len, true, sup, calc, &n) == ERR_OK && n == calc, "hex sec upper");
        CHECK(calc == 0 || memcmp(sup, up, calc) == 0, "hex sec upper parity");
        CHECK(rhn_hex_encode_secret(in, in_len, false, slo, calc, &n) == ERR_OK && n == calc, "hex sec lower");
        CHECK(calc == 0 || memcmp(slo, lo, calc) == 0, "hex sec lower parity");

        CHECK(rhn_hex_decode(up, calc, dec, in_len, &n) == ERR_OK && n == in_len, "hex dec upper");
        CHECK(in_len == 0 || memcmp(dec, in, in_len) == 0, "hex dec upper bytes");
        CHECK(rhn_hex_decode(lo, calc, dec, in_len, &n) == ERR_OK && n == in_len, "hex dec lower");
        CHECK(in_len == 0 || memcmp(dec, in, in_len) == 0, "hex dec lower bytes");

        CHECK(rhn_hex_decode_secret(up, calc, sdec, in_len, &n) == ERR_OK && n == in_len, "hex sec dec");
        CHECK(in_len == 0 || memcmp(sdec, in, in_len) == 0, "hex sec dec bytes");
    }

    // All 256 byte values roundtrip + mixed case decode (exercises SIMD + tail)
    uint8_t all_bytes[256], hex_lo[512], hex_up[512], hex_mix[512], dec[256], sdec[256];
    for (int i = 0; i < 256; i++) all_bytes[i] = (uint8_t)i;
    size_t n = 0;
    CHECK(rhn_hex_encode_lower(all_bytes, 256, hex_lo, sizeof(hex_lo), &n) == ERR_OK && n == 512, "hex 256 lo");
    CHECK(rhn_hex_encode_upper(all_bytes, 256, hex_up, sizeof(hex_up), &n) == ERR_OK && n == 512, "hex 256 up");
    for (size_t i = 0; i < 512; i++) hex_mix[i] = (i & 1u) ? hex_up[i] : hex_lo[i];
    CHECK(rhn_hex_decode(hex_mix, 512, dec, 256, &n) == ERR_OK && n == 256 && memcmp(dec, all_bytes, 256) == 0,
          "hex 256 mixed dec");
    CHECK(rhn_hex_decode_secret(hex_mix, 512, sdec, 256, &n) == ERR_OK && n == 256 && memcmp(sdec, all_bytes, 256) == 0,
          "hex 256 sec mixed dec");

    // Odd length & boundary invalid characters ('/', ':', '@', 'G', '`', 'g', 0x00, 0xff)
    CHECK(rhn_hex_decoded_len(3, &n) == ERR_INVALID_LENGTH, "hex decoded_len odd");
    CHECK(rhn_hex_decode((const uint8_t *)"abc", 3, dec, sizeof(dec), &n) == ERR_INVALID_LENGTH, "hex dec odd");
    const uint8_t bad_chars[] = { '/', ':', '@', 'G', '`', 'g', ' ', '\n', 0x00u, 0x80u, 0xffu };
    for (size_t i = 0; i < sizeof(bad_chars); i++) {
        // Test both inside SIMD 16-byte chunk and in scalar tail
        uint8_t buf[18];
        memset(buf, 'a', sizeof(buf));
        buf[5] = bad_chars[i];
        CHECK(rhn_hex_decode(buf, 18, dec, sizeof(dec), &n) == ERR_INVALID_CHAR, "hex reject bad in SIMD");
        memset(sdec, 0x44, 16);
        CHECK(rhn_hex_decode_secret(buf, 18, sdec, 16, &n) == ERR_INVALID_CHAR, "hex sec reject bad in SIMD");
        if (check_all_zero(sdec, 16, "hex sec SIMD wipe") != 0) return 1;

        memset(buf, 'a', sizeof(buf));
        buf[17] = bad_chars[i];
        CHECK(rhn_hex_decode(buf, 18, dec, sizeof(dec), &n) == ERR_INVALID_CHAR, "hex reject bad in tail");
        memset(sdec, 0x44, 16);
        CHECK(rhn_hex_decode_secret(buf, 18, sdec, 16, &n) == ERR_INVALID_CHAR, "hex sec reject bad in tail");
        if (check_all_zero(sdec, 16, "hex sec tail wipe") != 0) return 1;
    }

    // Sweep lengths 0..64 random
    uint8_t rraw[64], renc[128], rsec[128], rdec[64], rsdec[64];
    for (size_t len = 0; len <= 64; len++) {
        fill_rand(rraw, len);
        size_t el = 0, dl = 0;
        CHECK(rhn_hex_encode(rraw, len, (len & 1u) != 0, renc, len * 2, &el) == ERR_OK && el == len * 2, "hex sweep pub enc");
        CHECK(rhn_hex_encode_secret(rraw, len, (len & 1u) != 0, rsec, len * 2, &el) == ERR_OK && el == len * 2, "hex sweep sec enc");
        CHECK(el == 0 || memcmp(renc, rsec, el) == 0, "hex sweep enc parity");
        CHECK(rhn_hex_decode(renc, el, rdec, len, &dl) == ERR_OK && dl == len, "hex sweep pub dec");
        CHECK(rhn_hex_decode_secret(rsec, el, rsdec, len, &dl) == ERR_OK && dl == len, "hex sweep sec dec");
        CHECK(len == 0 || (memcmp(rdec, rraw, len) == 0 && memcmp(rsdec, rraw, len) == 0), "hex sweep rt");
    }

    return 0;
}

// ============================================================================
// 3. RFC 3986 Percent-Encoding (Unreserved & Form-Query)
// ============================================================================

static bool ref_unreserved(uint8_t c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
        || c == '-' || c == '.' || c == '_' || c == '~';
}

static int test_rfc3986_percent(void) {
    // Exhaustive all-256 byte check in both PERCENT_UNRESERVED and PERCENT_QUERY
    for (int b = 0; b < 256; b++) {
        uint8_t in[1] = { (uint8_t)b };
        uint8_t enc[8], dec[8];
        size_t elen = 0, out_len = 0, dlen = 0;

        // Unreserved mode
        CHECK(rhn_percent_encoded_len(in, 1, PCT_UNRESERVED, &elen) == ERR_OK, "pct unres elen");
        CHECK(rhn_percent_encode(in, 1, PCT_UNRESERVED, enc, elen, &out_len) == ERR_OK && out_len == elen, "pct unres enc");
        if (ref_unreserved((uint8_t)b)) {
            CHECK(out_len == 1 && enc[0] == (uint8_t)b, "pct unres literal");
        } else {
            char exp[4];
            snprintf(exp, sizeof(exp), "%%%02X", b);
            CHECK(out_len == 3 && memcmp(enc, exp, 3) == 0, "pct unres %HH uppercase");
        }
        CHECK(rhn_percent_decoded_len(enc, out_len, PCT_UNRESERVED, &dlen) == ERR_OK && dlen == 1, "pct unres dlen");
        CHECK(rhn_percent_decode(enc, out_len, PCT_UNRESERVED, dec, 1, &dlen) == ERR_OK && dlen == 1 && dec[0] == (uint8_t)b,
              "pct unres dec");

        // Query mode
        CHECK(rhn_percent_encoded_len(in, 1, PCT_QUERY, &elen) == ERR_OK, "pct query elen");
        CHECK(rhn_percent_encode(in, 1, PCT_QUERY, enc, elen, &out_len) == ERR_OK && out_len == elen, "pct query enc");
        if (b == ' ') {
            CHECK(out_len == 1 && enc[0] == '+', "pct query space->+");
        } else if (ref_unreserved((uint8_t)b)) {
            CHECK(out_len == 1 && enc[0] == (uint8_t)b, "pct query unres literal");
        } else {
            char exp[4];
            snprintf(exp, sizeof(exp), "%%%02X", b);
            CHECK(out_len == 3 && memcmp(enc, exp, 3) == 0, "pct query %HH");
        }
        CHECK(rhn_percent_decoded_len(enc, out_len, PCT_QUERY, &dlen) == ERR_OK && dlen == 1, "pct query dlen");
        CHECK(rhn_percent_decode(enc, out_len, PCT_QUERY, dec, 1, &dlen) == ERR_OK && dlen == 1 && dec[0] == (uint8_t)b,
              "pct query dec");
    }

    // Specific RFC 3986 + query vectors + lowercase/mixed %hh decoding + long SIMD ASCII run
    const char *raw_q = "hello world+a/b?c=1&d=~._-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    uint8_t enc[256], dec[256];
    size_t elen = 0, dlen = 0;
    CHECK(rhn_percent_encode((const uint8_t *)raw_q, strlen(raw_q), PCT_UNRESERVED, enc, sizeof(enc), &elen) == ERR_OK,
          "pct long unres enc");
    const char *exp_unres = "hello%20world%2Ba%2Fb%3Fc%3D1%26d%3D~._-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    CHECK(elen == strlen(exp_unres) && memcmp(enc, exp_unres, elen) == 0, "pct long unres bytes");
    CHECK(rhn_percent_decode(enc, elen, PCT_UNRESERVED, dec, sizeof(dec), &dlen) == ERR_OK &&
          dlen == strlen(raw_q) && memcmp(dec, raw_q, dlen) == 0, "pct long unres dec");

    // Lowercase & mixed hex escapes + `+` semantics
    const char *mixed = "0123456789abcdef+hello%20%2f%2F%aB%cd";
    CHECK(rhn_percent_decode((const uint8_t *)mixed, strlen(mixed), PCT_UNRESERVED, dec, sizeof(dec), &dlen) == ERR_OK,
          "pct mixed unres");
    const uint8_t exp_m_unres[] = "0123456789abcdef+hello //\xab\xcd";
    CHECK(dlen == sizeof(exp_m_unres) - 1 && memcmp(dec, exp_m_unres, dlen) == 0, "pct mixed unres bytes");

    CHECK(rhn_percent_decode((const uint8_t *)mixed, strlen(mixed), PCT_QUERY, dec, sizeof(dec), &dlen) == ERR_OK,
          "pct mixed query");
    const uint8_t exp_m_query[] = "0123456789abcdef hello //\xab\xcd";
    CHECK(dlen == sizeof(exp_m_query) - 1 && memcmp(dec, exp_m_query, dlen) == 0, "pct mixed query bytes");

    // Strict rejection of truncated and non-hex escapes (both short and >16 byte SIMD prefixes)
    const char *trunc_cases[] = {
        "%", "%2", "abc%", "abc%f",
        "0123456789abcdef%", "0123456789abcdef%A"
    };
    for (size_t i = 0; i < sizeof(trunc_cases) / sizeof(trunc_cases[0]); i++) {
        size_t l = strlen(trunc_cases[i]);
        CHECK(rhn_percent_decoded_len((const uint8_t *)trunc_cases[i], l, PCT_UNRESERVED, &dlen) == PCT_ERR_TRUNCATED,
              "pct reject truncated len");
        CHECK(rhn_percent_decode((const uint8_t *)trunc_cases[i], l, PCT_UNRESERVED, dec, sizeof(dec), &dlen) == PCT_ERR_TRUNCATED,
              "pct reject truncated dec");
    }

    const char *invalid_cases[] = {
        "%GG", "%2G", "%G2", "% 0", "%0 ", "%\x00\x00",
        "0123456789abcdef%ZZ", "0123456789abcdef%0g", "abc%2Zxyz"
    };
    for (size_t i = 0; i < sizeof(invalid_cases) / sizeof(invalid_cases[0]); i++) {
        size_t l = (i == 5) ? 3 : strlen(invalid_cases[i]);
        CHECK(rhn_percent_decoded_len((const uint8_t *)invalid_cases[i], l, PCT_UNRESERVED, &dlen) == PCT_ERR_INVALID,
              "pct reject invalid hex len");
        CHECK(rhn_percent_decode((const uint8_t *)invalid_cases[i], l, PCT_UNRESERVED, dec, sizeof(dec), &dlen) == PCT_ERR_INVALID,
              "pct reject invalid hex dec");
    }

    // Undersized output buffer
    CHECK(rhn_percent_encode((const uint8_t *)"a b", 3, PCT_UNRESERVED, enc, 4, &elen) == ERR_OUTPUT_TOO_SMALL,
          "pct enc undersized");
    CHECK(rhn_percent_decode((const uint8_t *)"a%20b", 5, PCT_UNRESERVED, dec, 2, &dlen) == ERR_OUTPUT_TOO_SMALL,
          "pct dec undersized");

    return 0;
}

// ============================================================================
// 4. --checked-exports C Boundary Wrapper Validation
// ============================================================================

static int test_checked_exports(void) {
    uint8_t buf[32] = "foobar";
    uint8_t out[32];
    size_t out_len = 0;
    int32_t rc = -99;

    // Valid call
    rhenium_checked_status_t st = rhn_base64_encode_checked(
        buf, 6, B64_STD, out, sizeof(out), &out_len, &rc
    );
    CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_OK && out_len == 8 && memcmp(out, "Zm9vYmFy", 8) == 0,
          "base64 checked ok");

    // Overlap rejected
    st = rhn_base64_encode_checked(buf, 6, B64_STD, buf, sizeof(buf), &out_len, &rc);
    CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP, "base64 checked overlap");

    // Null pointer rejected
    st = rhn_hex_encode_checked(NULL, 4, false, out, sizeof(out), &out_len, &rc);
    CHECK(st == RHENIUM_CHECKED_ERR_NULL_POINTER, "hex checked null");

    st = rhn_percent_decode_checked(buf, 6, PCT_UNRESERVED, buf, sizeof(buf), &out_len, &rc);
    CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP, "percent checked overlap");

    return 0;
}

int main(void) {
    if (test_rfc4648_base64_vectors() != 0) return 1;
    if (test_base64_canonical_and_adversarial() != 0) return 1;
    if (test_base64_random_simd_roundtrips() != 0) return 1;
    if (test_rfc4648_hex() != 0) return 1;
    if (test_rfc3986_percent() != 0) return 1;
    if (test_checked_exports() != 0) return 1;

    printf("PASS: base/ suite (%llu assertions passed: Base64 + Hex + Percent + secret CT + checked exports)\n",
           (unsigned long long)g_checks);
    return 0;
}
