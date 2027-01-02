// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: (Apache-2.0 OR MIT) AND BSD-2-Clause AND MIT
//
// Third-party test vectors embedded in this file:
//   - BIP-173 Bech32 & SegWit test vectors (Pieter Wuille, Greg Maxwell; BSD-2-Clause)
//   - BIP-350 Bech32m & SegWit v1+ test vectors (Pieter Wuille; BSD-2-Clause)
//   - Bitcoin Core Base58 test vectors (The Bitcoin Core developers; MIT)
//   See `../../THIRD_PARTY_NOTICES.md` for full copyright and license texts.
#include <stdalign.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bech32_codec.h"

#define ERR_OK               0
#define ERR_INVALID_ARG     -1
#define ERR_INVALID_SYNTAX  -2
#define ERR_INVALID_CHECKSUM -3
#define ERR_INVALID_PADDING -4
#define ERR_BUFFER_TOO_SMALL -5

#define BECH32_VARIANT_BECH32  1u
#define BECH32_VARIANT_BECH32M 2u
#define BECH32_DEFAULT_MAX_LEN 90u
#define BECH32_EXTENDED_MAX_LEN 4096u

#define BASE32_STD       0u
#define BASE32_HEX       1u
#define BASE32_CROCKFORD 2u
#define BASE32_FLAG_PADDED      1u
#define BASE32_FLAG_IGNORE_CASE 2u
#define BASE32_FLAG_FORGIVING   4u

#define MAX_BASE32_RAW_LEN 1048576u
#define MAX_BASE32_ENC_LEN 1677728u
#define MAX_BASE58_RAW_LEN 1024u
#define MAX_BASE58_ENC_LEN 1400u
#define MAX_BASE58CHECK_PAYLOAD_LEN 1020u

static int g_failures = 0;

static int buf_all_eq(const uint8_t *buf, size_t len, uint8_t val) {
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != val) return 0;
    }
    return 1;
}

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

static int hex_to_bytes(const char *hex, uint8_t *out, size_t max_out, size_t *out_len) {
    size_t n = strlen(hex);
    if ((n & 1u) != 0u || (n / 2u) > max_out) return -1;
    for (size_t i = 0; i < n / 2u; i++) {
        unsigned v = 0;
        for (size_t k = 0; k < 2; k++) {
            char c = hex[i * 2u + k];
            unsigned nib = 0;
            if (c >= '0' && c <= '9') nib = (unsigned)(c - '0');
            else if (c >= 'a' && c <= 'f') nib = (unsigned)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') nib = (unsigned)(c - 'A' + 10);
            else return -1;
            v = (v << 4) | nib;
        }
        out[i] = (uint8_t)v;
    }
    *out_len = n / 2u;
    return 0;
}

static void to_lower_copy(const char *src, uint8_t *dst, size_t len) {
    for (size_t i = 0; i < len; i++) {
        uint8_t c = (uint8_t)src[i];
        if (c >= 'A' && c <= 'Z') c = (uint8_t)(c - 'A' + 'a');
        dst[i] = c;
    }
}

// ============================================================================
// 1. Official BIP-173 Bech32 & BIP-350 Bech32m Checksum & SegWit Vectors
// ============================================================================

static void test_bech32_and_segwit(void) {
    int before = g_failures;

    // Official BIP-173 valid Bech32 strings.
    static const char *valid_bech32[] = {
        "A12UEL5L",
        "a12uel5l",
        "an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1tt5tgs",
        "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
        "11qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc8247j",
        "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
        "?1ezyfcl",
    };
    for (size_t i = 0; i < sizeof(valid_bech32) / sizeof(valid_bech32[0]); i++) {
        uint8_t hrp[90], data[90], reenc[128], want_lc[128];
        size_t hrp_len = 0, data_len = 0, reenc_len = 0;
        uint8_t var = 0;
        size_t slen = strlen(valid_bech32[i]);
        CHECK(rhn_bech32_decode((const uint8_t *)valid_bech32[i], slen, BECH32_DEFAULT_MAX_LEN,
                                hrp, sizeof(hrp), &hrp_len, data, sizeof(data), &data_len, &var) == ERR_OK &&
                  var == BECH32_VARIANT_BECH32,
              "BIP-173 valid[%zu] '%s'", i, valid_bech32[i]);
        CHECK(rhn_bech32_encode(hrp, hrp_len, data, data_len, BECH32_VARIANT_BECH32,
                                BECH32_DEFAULT_MAX_LEN, reenc, sizeof(reenc), &reenc_len) == ERR_OK &&
                  reenc_len == slen,
              "BIP-173 reencode[%zu]", i);
        to_lower_copy(valid_bech32[i], want_lc, slen);
        CHECK(memcmp(reenc, want_lc, slen) == 0, "BIP-173 roundtrip[%zu]", i);
    }

    // Official BIP-350 valid Bech32m strings.
    static const char *valid_bech32m[] = {
        "A1LQFN3A",
        "a1lqfn3a",
        "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
        "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
        "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
        "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
        "?1v759aa",
    };
    for (size_t i = 0; i < sizeof(valid_bech32m) / sizeof(valid_bech32m[0]); i++) {
        uint8_t hrp[90], data[90], reenc[128], want_lc[128];
        size_t hrp_len = 0, data_len = 0, reenc_len = 0;
        uint8_t var = 0;
        size_t slen = strlen(valid_bech32m[i]);
        CHECK(rhn_bech32_decode((const uint8_t *)valid_bech32m[i], slen, BECH32_DEFAULT_MAX_LEN,
                                hrp, sizeof(hrp), &hrp_len, data, sizeof(data), &data_len, &var) == ERR_OK &&
                  var == BECH32_VARIANT_BECH32M,
              "BIP-350 valid[%zu] '%s'", i, valid_bech32m[i]);
        CHECK(rhn_bech32_encode(hrp, hrp_len, data, data_len, BECH32_VARIANT_BECH32M,
                                BECH32_DEFAULT_MAX_LEN, reenc, sizeof(reenc), &reenc_len) == ERR_OK &&
                  reenc_len == slen,
              "BIP-350 reencode[%zu]", i);
        to_lower_copy(valid_bech32m[i], want_lc, slen);
        CHECK(memcmp(reenc, want_lc, slen) == 0, "BIP-350 roundtrip[%zu]", i);
    }

    // Official BIP-173 & BIP-350 invalid strings with exact expected error codes
    // and full-buffer sentinel atomicity verification.
    static const struct {
        const char *str;
        int32_t expected_rc;
    } invalid_bech32[] = {
        {"\x20" "1nwldj5", ERR_INVALID_SYNTAX},
        {"\x7f" "1axkwrx", ERR_INVALID_SYNTAX},
        {"\x80" "1eym55h", ERR_INVALID_SYNTAX},
        {"an84characterslonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1569pvx", ERR_INVALID_SYNTAX},
        {"pzry9x0s0muk", ERR_INVALID_SYNTAX},
        {"1pzry9x0s0muk", ERR_INVALID_SYNTAX},
        {"x1b4n0q5v", ERR_INVALID_SYNTAX},
        {"li1dgmt3", ERR_INVALID_SYNTAX},
        {"de1lg7wt\xff", ERR_INVALID_SYNTAX},
        {"A1G7SGD8", ERR_INVALID_CHECKSUM},
        {"10a06t8", ERR_INVALID_SYNTAX},
        {"1qzzfhee", ERR_INVALID_SYNTAX},
        {"\x20" "1xj0phk", ERR_INVALID_SYNTAX},
        {"\x7f" "1g6xzxy", ERR_INVALID_SYNTAX},
        {"\x80" "1vctc34", ERR_INVALID_SYNTAX},
        {"an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4", ERR_INVALID_SYNTAX},
        {"qyrz8wqd2c9m", ERR_INVALID_SYNTAX},
        {"1qyrz8wqd2c9m", ERR_INVALID_SYNTAX},
        {"y1b0jsk6g", ERR_INVALID_SYNTAX},
        {"lt1igcx5c0", ERR_INVALID_SYNTAX},
        {"in1muywd", ERR_INVALID_SYNTAX},
        {"mm1crxm3i", ERR_INVALID_SYNTAX},
        {"au1s5cgom", ERR_INVALID_SYNTAX},
        {"M1VUXWEZ", ERR_INVALID_CHECKSUM},
        {"16plkw9", ERR_INVALID_SYNTAX},
        {"1p2gdwpf", ERR_INVALID_SYNTAX},
        {"A12uel5l", ERR_INVALID_SYNTAX}, // mixed case
        {"a12UEL5L", ERR_INVALID_SYNTAX}, // mixed case
        {"", ERR_INVALID_SYNTAX},
    };
    for (size_t i = 0; i < sizeof(invalid_bech32) / sizeof(invalid_bech32[0]); i++) {
        uint8_t hrp[90], data[90];
        memset(hrp, 0xCC, sizeof(hrp));
        memset(data, 0xCC, sizeof(data));
        size_t hrp_len = 77, data_len = 88;
        uint8_t var = 99;
        int32_t rc = rhn_bech32_decode((const uint8_t *)invalid_bech32[i].str, strlen(invalid_bech32[i].str),
                                       BECH32_DEFAULT_MAX_LEN, hrp, sizeof(hrp), &hrp_len,
                                       data, sizeof(data), &data_len, &var);
        CHECK(rc == invalid_bech32[i].expected_rc && hrp_len == 0 && data_len == 0 && var == 0 &&
                  buf_all_eq(hrp, sizeof(hrp), 0xCC) && buf_all_eq(data, sizeof(data), 0xCC),
              "invalid bech32[%zu] got rc=%d want=%d", i, rc, invalid_bech32[i].expected_rc);
    }

    // Official BIP-173 & BIP-350 valid SegWit vectors.
    static const struct {
        const char *hrp;
        const char *addr;
        uint8_t witver;
        const char *prog_hex;
    } valid_segwit[] = {
        {"bc", "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", 0,
         "751e76e8199196d454941c45d1b3a323f1433bd6"},
        {"tb", "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7", 0,
         "1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"},
        {"bc", "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y", 1,
         "751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6"},
        {"bc", "BC1SW50QGDZ25J", 16, "751e"},
        {"bc", "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs", 2,
         "751e76e8199196d454941c45d1b3a323"},
        {"tb", "tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy", 0,
         "000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"},
        {"tb", "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c", 1,
         "000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"},
        {"bc", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", 1,
         "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"},
    };
    for (size_t i = 0; i < sizeof(valid_segwit) / sizeof(valid_segwit[0]); i++) {
        uint8_t want_prog[40], dec_prog[48], reenc[128], want_lc[128];
        size_t want_len = 0, dec_len = 0, reenc_len = 0;
        uint8_t dec_ver = 99;
        CHECK(hex_to_bytes(valid_segwit[i].prog_hex, want_prog, sizeof(want_prog), &want_len) == 0, "hex");
        size_t alen = strlen(valid_segwit[i].addr);
        memset(dec_prog, 0xAA, sizeof(dec_prog));
        CHECK(rhn_bech32_decode_segwit((const uint8_t *)valid_segwit[i].hrp, strlen(valid_segwit[i].hrp),
                                       (const uint8_t *)valid_segwit[i].addr, alen,
                                       &dec_ver, dec_prog, want_len, &dec_len) == ERR_OK &&
                  dec_ver == valid_segwit[i].witver && dec_len == want_len &&
                  memcmp(dec_prog, want_prog, want_len) == 0 && dec_prog[want_len] == 0xAA,
              "segwit decode[%zu] '%s'", i, valid_segwit[i].addr);
        memset(reenc, 0xAA, sizeof(reenc));
        CHECK(rhn_bech32_encode_segwit((const uint8_t *)valid_segwit[i].hrp, strlen(valid_segwit[i].hrp),
                                       valid_segwit[i].witver, want_prog, want_len,
                                       reenc, alen, &reenc_len) == ERR_OK &&
                  reenc_len == alen && reenc[alen] == 0xAA,
              "segwit encode[%zu]", i);
        to_lower_copy(valid_segwit[i].addr, want_lc, alen);
        CHECK(memcmp(reenc, want_lc, alen) == 0, "segwit roundtrip[%zu]", i);
    }

    // Official BIP-173 & BIP-350 invalid SegWit addresses with exact expected error codes.
    static const struct {
        const char *hrp;
        const char *addr;
        int32_t expected_rc;
    } invalid_segwit[] = {
        {"bc", "tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut", ERR_INVALID_SYNTAX}, // wrong HRP
        {"bc", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd", ERR_INVALID_CHECKSUM}, // v1 with Bech32
        {"tb", "tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf", ERR_INVALID_CHECKSUM}, // v2 with Bech32
        {"bc", "BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL", ERR_INVALID_CHECKSUM}, // v16 with Bech32
        {"bc", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh", ERR_INVALID_CHECKSUM},                      // v0 with Bech32m
        {"tb", "tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47", ERR_INVALID_CHECKSUM}, // v0 with Bech32m
        {"bc", "bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4", ERR_INVALID_SYNTAX}, // invalid data char 'o'
        {"bc", "BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R", ERR_INVALID_SYNTAX}, // witver 17
        {"bc", "bc1pw5dgrnzv", ERR_INVALID_SYNTAX},                                                     // 1-byte program (official BIP-350)
        {"bc", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav", ERR_INVALID_SYNTAX}, // 41-byte prog
        {"bc", "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P", ERR_INVALID_SYNTAX},                           // v0 16-byte prog
        {"tb", "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq", ERR_INVALID_SYNTAX}, // mixed case
        {"bc", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf", ERR_INVALID_PADDING}, // zero pad > 4 bits
        {"tb", "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j", ERR_INVALID_PADDING}, // non-zero padding
        {"bc", "bc1gmk9yu", ERR_INVALID_SYNTAX},                                                      // empty data
    };
    for (size_t i = 0; i < sizeof(invalid_segwit) / sizeof(invalid_segwit[0]); i++) {
        uint8_t prog[48];
        memset(prog, 0xCC, sizeof(prog));
        size_t plen = 77;
        uint8_t ver = 99;
        int32_t rc = rhn_bech32_decode_segwit((const uint8_t *)invalid_segwit[i].hrp, strlen(invalid_segwit[i].hrp),
                                              (const uint8_t *)invalid_segwit[i].addr, strlen(invalid_segwit[i].addr),
                                              &ver, prog, sizeof(prog), &plen);
        CHECK(rc == invalid_segwit[i].expected_rc && ver == 0 && plen == 0 && buf_all_eq(prog, sizeof(prog), 0xCC),
              "invalid segwit[%zu] '%s' got rc=%d want=%d", i, invalid_segwit[i].addr, rc, invalid_segwit[i].expected_rc);
    }

    // max_len boundary checks (0, 7, 8, 4096, 4097).
    {
        uint8_t hrp[16], data[16], enc[32];
        size_t hrp_len = 0, data_len = 0, enc_len = 0;
        uint8_t var = 0;
        CHECK(rhn_bech32_encode((const uint8_t *)"a", 1, NULL, 0, BECH32_VARIANT_BECH32, 0, enc, sizeof(enc), &enc_len) == ERR_INVALID_ARG, "enc max_len=0");
        CHECK(rhn_bech32_encode((const uint8_t *)"a", 1, NULL, 0, BECH32_VARIANT_BECH32, 7, enc, sizeof(enc), &enc_len) == ERR_INVALID_ARG, "enc max_len=7");
        CHECK(rhn_bech32_encode((const uint8_t *)"a", 1, NULL, 0, BECH32_VARIANT_BECH32, 8, enc, sizeof(enc), &enc_len) == ERR_OK && enc_len == 8, "enc max_len=8");
        CHECK(rhn_bech32_encode((const uint8_t *)"a", 1, NULL, 0, BECH32_VARIANT_BECH32, BECH32_EXTENDED_MAX_LEN + 1u, enc, sizeof(enc), &enc_len) == ERR_INVALID_ARG, "enc max_len=4097");
        CHECK(rhn_bech32_decode((const uint8_t *)"a12uel5l", 8, 0, hrp, sizeof(hrp), &hrp_len, data, sizeof(data), &data_len, &var) == ERR_INVALID_ARG, "dec max_len=0");
        CHECK(rhn_bech32_decode((const uint8_t *)"a12uel5l", 8, 7, hrp, sizeof(hrp), &hrp_len, data, sizeof(data), &data_len, &var) == ERR_INVALID_ARG, "dec max_len=7");
        CHECK(rhn_bech32_decode((const uint8_t *)"a12uel5l", 8, 8, hrp, sizeof(hrp), &hrp_len, data, sizeof(data), &data_len, &var) == ERR_OK && hrp_len == 1 && data_len == 0, "dec max_len=8");
        CHECK(rhn_bech32_decode((const uint8_t *)"a12uel5l", 8, BECH32_EXTENDED_MAX_LEN + 1u, hrp, sizeof(hrp), &hrp_len, data, sizeof(data), &data_len, &var) == ERR_INVALID_ARG, "dec max_len=4097");
    }

    // Extended-length Bech32/Bech32m (e.g. BOLT11/Nostr/Age > 90 chars) + single-char corruption detection!
    {
        uint8_t payload5[180];
        for (size_t i = 0; i < sizeof(payload5); i++) payload5[i] = (uint8_t)(i & 31u);
        uint8_t enc[256], hrp[16], dec[200];
        size_t enc_len = 0, hrp_len = 0, dec_len = 0;
        uint8_t var = 0;
        // Must fail under 90-char BIP-173 default.
        CHECK(rhn_bech32_encode((const uint8_t *)"lnbc", 4, payload5, sizeof(payload5),
                                BECH32_VARIANT_BECH32M, BECH32_DEFAULT_MAX_LEN,
                                enc, sizeof(enc), &enc_len) == ERR_INVALID_SYNTAX && enc_len == 0,
              "extended rejected under max_len=90");
        // Must succeed under max_len=4096.
        CHECK(rhn_bech32_encode((const uint8_t *)"lnbc", 4, payload5, sizeof(payload5),
                                BECH32_VARIANT_BECH32M, BECH32_EXTENDED_MAX_LEN,
                                enc, sizeof(enc), &enc_len) == ERR_OK && enc_len == 4 + 1 + 180 + 6,
              "extended encode ok");
        CHECK(rhn_bech32_decode(enc, enc_len, BECH32_DEFAULT_MAX_LEN,
                                hrp, sizeof(hrp), &hrp_len, dec, sizeof(dec), &dec_len, &var) == ERR_INVALID_SYNTAX,
              "extended decode rejected under max_len=90");
        CHECK(rhn_bech32_decode(enc, enc_len, BECH32_EXTENDED_MAX_LEN,
                                hrp, sizeof(hrp), &hrp_len, dec, sizeof(dec), &dec_len, &var) == ERR_OK &&
                  var == BECH32_VARIANT_BECH32M && hrp_len == 4 && memcmp(hrp, "lnbc", 4) == 0 &&
                  dec_len == sizeof(payload5) && memcmp(dec, payload5, sizeof(payload5)) == 0,
              "extended decode ok");

        // Single-char corruption at EVERY data/checksum position of a valid Taproot address MUST fail!
        const char *tap = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
        const char *alph = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        size_t tlen = strlen(tap);
        uint8_t mut[90];
        for (size_t pos = 3; pos < tlen; pos++) {
            memcpy(mut, tap, tlen);
            mut[pos] = (uint8_t)(mut[pos] == 'q' ? 'p' : 'q');
            CHECK(rhn_bech32_decode(mut, tlen, BECH32_DEFAULT_MAX_LEN,
                                    hrp, sizeof(hrp), &hrp_len, dec, sizeof(dec), &dec_len, &var) == ERR_INVALID_CHECKSUM,
                  "single-char flip at pos %zu must fail checksum", pos);
            // Also test two-char corruption!
            if (pos + 5 < tlen) {
                mut[pos + 5] = (uint8_t)alph[(pos * 7u + 3u) & 31u];
                if (mut[pos + 5] == (uint8_t)tap[pos + 5]) mut[pos + 5] = (uint8_t)'l';
                CHECK(rhn_bech32_decode(mut, tlen, BECH32_DEFAULT_MAX_LEN,
                                        hrp, sizeof(hrp), &hrp_len, dec, sizeof(dec), &dec_len, &var) == ERR_INVALID_CHECKSUM,
                      "two-char flip at pos %zu must fail checksum", pos);
            }
        }
    }

    // General convert_bits checks: all 64 (from_bits, to_bits) pairs in 1..=8 x 1..=8
    // verified against an independent bit-stream oracle, plus excess-zero and non-zero pad rejection!
    {
        uint8_t raw[17], g5[32], rt[32];
        for (size_t i = 0; i < sizeof(raw); i++) raw[i] = (uint8_t)(i * 19u + 7u);
        size_t l5 = 0, lrt = 0;
        CHECK(rhn_bech32_convert_bits(raw, sizeof(raw), 8, 5, 1, g5, sizeof(g5), &l5) == ERR_OK, "8->5");
        CHECK(rhn_bech32_convert_bits(g5, l5, 5, 8, 0, rt, sizeof(rt), &lrt) == ERR_OK &&
                  lrt == sizeof(raw) && memcmp(rt, raw, sizeof(raw)) == 0, "5->8 rt");
        // Corrupt trailing pad bit -> ERR_INVALID_PADDING!
        g5[l5 - 1] ^= 1u;
        memset(rt, 0x5A, sizeof(rt));
        CHECK(rhn_bech32_convert_bits(g5, l5, 5, 8, 0, rt, sizeof(rt), &lrt) == ERR_INVALID_PADDING &&
                  lrt == 0 && buf_all_eq(rt, sizeof(rt), 0x5A), "non-zero pad bit rejected atomically");
        // Direct excess-zero-padding check: 3 x 5-bit zeros = 15 bits = 1 byte + 7 leftover bits (>= from_bits=5)!
        const uint8_t excess_z[3] = {0u, 0u, 0u};
        memset(rt, 0x5A, sizeof(rt));
        CHECK(rhn_bech32_convert_bits(excess_z, 3, 5, 8, 0, rt, sizeof(rt), &lrt) == ERR_INVALID_PADDING &&
                  lrt == 0 && buf_all_eq(rt, sizeof(rt), 0x5A), "excess zero pad rejected atomically");
        // Invalid bit widths & out-of-range symbols.
        CHECK(rhn_bech32_convert_bits(raw, 1, 0, 5, 1, g5, sizeof(g5), &l5) == ERR_INVALID_ARG, "from=0");
        CHECK(rhn_bech32_convert_bits(raw, 1, 8, 9, 1, g5, sizeof(g5), &l5) == ERR_INVALID_ARG, "to=9");
        uint8_t bad5[1] = {32u};
        CHECK(rhn_bech32_convert_bits(bad5, 1, 5, 8, 0, rt, sizeof(rt), &lrt) == ERR_INVALID_ARG, "sym>=32");

        // Exhaustive 64-pair (1..=8 x 1..=8) differential oracle test!
        for (uint8_t fb = 1u; fb <= 8u; fb++) {
            uint8_t in[13];
            uint8_t fmask = (uint8_t)((1u << fb) - 1u);
            for (size_t k = 0; k < sizeof(in); k++) {
                in[k] = (uint8_t)(((k * 73u) ^ 0x5au) & fmask);
            }
            for (uint8_t tb = 1u; tb <= 8u; tb++) {
                // Independent bit-array reference oracle for pad=1.
                uint8_t bits_buf[128];
                size_t total_bits = 0;
                for (size_t k = 0; k < sizeof(in); k++) {
                    for (int b = (int)fb - 1; b >= 0; b--) {
                        bits_buf[total_bits++] = (uint8_t)((in[k] >> b) & 1u);
                    }
                }
                uint8_t exp_out[128];
                size_t exp_len = 0;
                for (size_t pos = 0; pos < total_bits; pos += tb) {
                    uint8_t val = 0u;
                    for (uint8_t b = 0u; b < tb; b++) {
                        val = (uint8_t)((val << 1u) | (pos + b < total_bits ? bits_buf[pos + b] : 0u));
                    }
                    exp_out[exp_len++] = val;
                }
                uint8_t got_out[128], back[128];
                size_t got_len = 0, back_len = 0;
                CHECK(rhn_bech32_convert_bits(in, sizeof(in), fb, tb, 1, got_out, sizeof(got_out), &got_len) == ERR_OK &&
                          got_len == exp_len && memcmp(got_out, exp_out, exp_len) == 0,
                      "convert_bits(%u->%u) oracle mismatch", fb, tb);
                // Reverse convert (tb -> fb, pad=0) always succeeds for all 64 pairs:
                // recovers `in` exactly plus `pad_bits / fb` trailing zero symbols.
                size_t rem_bits = total_bits % tb;
                size_t pad_bits = rem_bits == 0 ? 0 : (tb - rem_bits);
                size_t extra_zeros = pad_bits / fb;
                CHECK(rhn_bech32_convert_bits(got_out, got_len, tb, fb, 0, back, sizeof(back), &back_len) == ERR_OK &&
                          back_len == sizeof(in) + extra_zeros && memcmp(back, in, sizeof(in)) == 0 &&
                          buf_all_eq(back + sizeof(in), extra_zeros, 0u),
                      "convert_bits(%u->%u->%u) roundtrip mismatch (got %zu want %zu)",
                      fb, tb, fb, back_len, sizeof(in) + extra_zeros);
            }
        }
    }

    if (g_failures == before) {
        printf("PASS: BIP-173 Bech32, BIP-350 Bech32m, SegWit v0..v16, extended max_len, corruption & convert_bits\n");
    }
}

// ============================================================================
// 2. Official RFC 4648 §10 Base32 & Base32hex + Crockford Base32 Tests
// ============================================================================

static void test_base32(void) {
    int before = g_failures;

    static const struct {
        const char *raw;
        const char *std_pad;
        const char *std_nopad;
        const char *hex_pad;
        const char *hex_nopad;
    } rfc_vecs[] = {
        {"", "", "", "", ""},
        {"f", "MY======", "MY", "CO======", "CO"},
        {"fo", "MZXQ====", "MZXQ", "CPNG====", "CPNG"},
        {"foo", "MZXW6===", "MZXW6", "CPNMU===", "CPNMU"},
        {"foob", "MZXW6YQ=", "MZXW6YQ", "CPNMUOG=", "CPNMUOG"},
        {"fooba", "MZXW6YTB", "MZXW6YTB", "CPNMUOJ1", "CPNMUOJ1"},
        {"foobar", "MZXW6YTBOI======", "MZXW6YTBOI", "CPNMUOJ1E8======", "CPNMUOJ1E8"},
    };

    for (size_t i = 0; i < sizeof(rfc_vecs) / sizeof(rfc_vecs[0]); i++) {
        const uint8_t *raw = (const uint8_t *)rfc_vecs[i].raw;
        size_t rlen = strlen(rfc_vecs[i].raw);
        uint8_t enc[32], dec[32];
        size_t elen = 0, dlen = 0, calc_len = 0;

        // STD padded
        size_t want_len = strlen(rfc_vecs[i].std_pad);
        CHECK(rhn_base32_encoded_len(rlen, BASE32_STD, BASE32_FLAG_PADDED, &calc_len) == ERR_OK &&
                  calc_len == want_len, "std pad len %zu", i);
        memset(enc, 0xAA, sizeof(enc));
        CHECK(rhn_base32_encode(raw, rlen, BASE32_STD, BASE32_FLAG_PADDED, enc, want_len, &elen) == ERR_OK &&
                  elen == want_len && memcmp(enc, rfc_vecs[i].std_pad, want_len) == 0 && enc[want_len] == 0xAA,
              "std pad enc %zu", i);
        memset(dec, 0xAA, sizeof(dec));
        CHECK(rhn_base32_decode(enc, elen, BASE32_STD, BASE32_FLAG_PADDED, dec, rlen, &dlen) == ERR_OK &&
                  dlen == rlen && memcmp(dec, raw, rlen) == 0 && dec[rlen] == 0xAA,
              "std pad dec %zu", i);

        // STD unpadded
        want_len = strlen(rfc_vecs[i].std_nopad);
        CHECK(rhn_base32_encode(raw, rlen, BASE32_STD, 0, enc, want_len, &elen) == ERR_OK &&
                  elen == want_len && memcmp(enc, rfc_vecs[i].std_nopad, want_len) == 0,
              "std nopad enc %zu", i);
        CHECK(rhn_base32_decode(enc, elen, BASE32_STD, 0, dec, rlen, &dlen) == ERR_OK &&
                  dlen == rlen && memcmp(dec, raw, rlen) == 0,
              "std nopad dec %zu", i);

        // HEX padded & unpadded
        want_len = strlen(rfc_vecs[i].hex_pad);
        CHECK(rhn_base32_encode(raw, rlen, BASE32_HEX, BASE32_FLAG_PADDED, enc, want_len, &elen) == ERR_OK &&
                  elen == want_len && memcmp(enc, rfc_vecs[i].hex_pad, want_len) == 0,
              "hex pad enc %zu", i);
        CHECK(rhn_base32_decode(enc, elen, BASE32_HEX, BASE32_FLAG_PADDED, dec, rlen, &dlen) == ERR_OK &&
                  dlen == rlen && memcmp(dec, raw, rlen) == 0,
              "hex pad dec %zu", i);
        want_len = strlen(rfc_vecs[i].hex_nopad);
        CHECK(rhn_base32_encode(raw, rlen, BASE32_HEX, 0, enc, want_len, &elen) == ERR_OK &&
                  elen == want_len && memcmp(enc, rfc_vecs[i].hex_nopad, want_len) == 0,
              "hex nopad enc %zu", i);
        CHECK(rhn_base32_decode(enc, elen, BASE32_HEX, 0, dec, rlen, &dlen) == ERR_OK &&
                  dlen == rlen && memcmp(dec, raw, rlen) == 0,
              "hex nopad dec %zu", i);
    }

    // Crockford Base32 known-answer vector + case-insensitive & forgiving + invalid flag combinations.
    {
        const uint8_t raw[7] = {0x00, 0x01, 0x02, 0xab, 0xcd, 0xef, 0x55};
        const char *want_crock = "000G5AYDXXAG";
        uint8_t enc[32], dec[32];
        size_t elen = 0, dlen = 0, calc_len = 0;
        CHECK(rhn_base32_encode(raw, sizeof(raw), BASE32_CROCKFORD, BASE32_FLAG_PADDED,
                                enc, sizeof(enc), &elen) == ERR_INVALID_ARG, "crockford rejects padded");
        CHECK(rhn_base32_encode(raw, sizeof(raw), BASE32_CROCKFORD, 0, enc, sizeof(enc), &elen) == ERR_OK &&
                  elen == 12 && memcmp(enc, want_crock, 12) == 0, "crockford KAT enc");
        CHECK(rhn_base32_decode(enc, elen, BASE32_CROCKFORD, 0, dec, sizeof(dec), &dlen) == ERR_OK &&
                  dlen == sizeof(raw) && memcmp(dec, raw, sizeof(raw)) == 0, "crockford KAT dec");
        uint8_t want5[5] = {0x00, 0x00, 0x00, 0x00, 0x21};
        CHECK(rhn_base32_decode((const uint8_t *)"Oo00o0Il", 8, BASE32_CROCKFORD,
                                BASE32_FLAG_IGNORE_CASE, dec, sizeof(dec), &dlen) == ERR_INVALID_SYNTAX,
              "crockford strict rejects O/I/L");
        // FORGIVING alone accepts uppercase O/I/L, rejects lowercase o/l.
        CHECK(rhn_base32_decode((const uint8_t *)"OO00O0IL", 8, BASE32_CROCKFORD,
                                BASE32_FLAG_FORGIVING, dec, sizeof(dec), &dlen) == ERR_OK &&
                  dlen == 5 && memcmp(dec, want5, 5) == 0, "crockford forgiving uppercase O/I/L ok");
        CHECK(rhn_base32_decode((const uint8_t *)"Oo00o0Il", 8, BASE32_CROCKFORD,
                                BASE32_FLAG_FORGIVING, dec, sizeof(dec), &dlen) == ERR_INVALID_SYNTAX,
              "crockford forgiving without IGNORE_CASE rejects lowercase o/l");
        CHECK(rhn_base32_decode((const uint8_t *)"Oo00o0Il", 8, BASE32_CROCKFORD,
                                BASE32_FLAG_IGNORE_CASE | BASE32_FLAG_FORGIVING, dec, sizeof(dec), &dlen) == ERR_OK &&
                  dlen == 5 && memcmp(dec, want5, 5) == 0, "crockford forgiving+ignore_case ok");
        CHECK(rhn_base32_decode((const uint8_t *)"0000000U", 8, BASE32_CROCKFORD,
                                BASE32_FLAG_IGNORE_CASE | BASE32_FLAG_FORGIVING, dec, sizeof(dec), &dlen) == ERR_INVALID_SYNTAX,
              "crockford always rejects U");
        // Invalid variants, flags, and size cap boundaries.
        CHECK(rhn_base32_encoded_len(5, 3u, 0, &calc_len) == ERR_INVALID_ARG, "len variant=3");
        CHECK(rhn_base32_encode(raw, 5, 3u, 0, enc, sizeof(enc), &elen) == ERR_INVALID_ARG, "enc variant=3");
        CHECK(rhn_base32_encode(raw, 5, BASE32_STD, BASE32_FLAG_IGNORE_CASE, enc, sizeof(enc), &elen) == ERR_INVALID_ARG, "enc flag=2");
        CHECK(rhn_base32_decode(enc, 8, 3u, 0, dec, sizeof(dec), &dlen) == ERR_INVALID_ARG, "dec variant=3");
        CHECK(rhn_base32_decode(enc, 8, BASE32_STD, 8u, dec, sizeof(dec), &dlen) == ERR_INVALID_ARG, "dec flags=8");
        CHECK(rhn_base32_decode(enc, 8, BASE32_STD, BASE32_FLAG_FORGIVING, dec, sizeof(dec), &dlen) == ERR_INVALID_ARG, "std forgiving rejected");
        CHECK(rhn_base32_decode(enc, 8, BASE32_HEX, BASE32_FLAG_FORGIVING, dec, sizeof(dec), &dlen) == ERR_INVALID_ARG, "hex forgiving rejected");
        CHECK(rhn_base32_encoded_len(MAX_BASE32_RAW_LEN, BASE32_STD, BASE32_FLAG_PADDED, &calc_len) == ERR_OK &&
                  calc_len == MAX_BASE32_ENC_LEN, "b32 max raw len");
        CHECK(rhn_base32_encoded_len(MAX_BASE32_RAW_LEN + 1u, BASE32_STD, BASE32_FLAG_PADDED, &calc_len) == ERR_INVALID_ARG &&
                  calc_len == 0, "b32 max raw len + 1");
        uint8_t *big = (uint8_t *)malloc(MAX_BASE32_ENC_LEN + 1u);
        CHECK(big != NULL, "malloc big");
        memset(big, 'A', MAX_BASE32_ENC_LEN + 1u);
        CHECK(rhn_base32_encode(big, MAX_BASE32_RAW_LEN + 1u, BASE32_STD, 0, enc, sizeof(enc), &elen) == ERR_INVALID_ARG && elen == 0,
              "b32 enc cap+1 rejected");
        CHECK(rhn_base32_decode(big, MAX_BASE32_ENC_LEN + 1u, BASE32_STD, 0, dec, sizeof(dec), &dlen) == ERR_INVALID_ARG && dlen == 0,
              "b32 dec cap+1 rejected");
        free(big);
    }

    // Strict canonical non-zero trailing pad bits rejection across ALL 4 tail remainders (rem = 2, 4, 5, 7)!
    {
        static const char *non_canon_padded[] = {
            "MZ======", // rem=2: 'Z'=25 (low 2 bits = 01 != 0)
            "MZXR====", // rem=4: 'R'=17 (low 4 bits = 0001 != 0)
            "MZXW7===", // rem=5: '7'=31 (low 1 bit  = 1 != 0)
            "MZXW6YR=", // rem=7: 'R'=17 (low 3 bits = 001 != 0)
        };
        uint8_t dec[16];
        size_t dlen = 99;
        for (size_t i = 0; i < 4; i++) {
            memset(dec, 0x5A, sizeof(dec));
            CHECK(rhn_base32_decode((const uint8_t *)non_canon_padded[i], 8, BASE32_STD,
                                    BASE32_FLAG_PADDED, dec, sizeof(dec), &dlen) == ERR_INVALID_PADDING &&
                      dlen == 0 && dec[0] == 0x5A,
                  "non-canonical pad bits[%zu] '%s'", i, non_canon_padded[i]);
        }
        // Invalid lengths & misplaced/invalid padding counts.
        static const char *bad_b32_pad[] = {
            "MY",       // unpadded when PADDED required
            "========", // 8 pad chars
            "M=======", // 7 pad chars
            "MZX=====", // 5 pad chars
            "MZXW6Y==", // 2 pad chars
            "M=XW6YTB", // '=' in middle
            "mzxw6ytb", // lowercase without IGNORE_CASE
        };
        for (size_t i = 0; i < sizeof(bad_b32_pad) / sizeof(bad_b32_pad[0]); i++) {
            CHECK(rhn_base32_decode((const uint8_t *)bad_b32_pad[i], strlen(bad_b32_pad[i]), BASE32_STD,
                                    BASE32_FLAG_PADDED, dec, sizeof(dec), &dlen) == ERR_INVALID_SYNTAX,
                  "bad b32 pad[%zu] '%s'", i, bad_b32_pad[i]);
        }
        // Unpadded invalid lengths mod 8 in {1, 3, 6} and '=' rejected in unpadded mode.
        CHECK(rhn_base32_decode((const uint8_t *)"M", 1, BASE32_STD, 0, dec, sizeof(dec), &dlen) == ERR_INVALID_SYNTAX, "len 1");
        CHECK(rhn_base32_decode((const uint8_t *)"MZX", 3, BASE32_STD, 0, dec, sizeof(dec), &dlen) == ERR_INVALID_SYNTAX, "len 3");
        CHECK(rhn_base32_decode((const uint8_t *)"MZXW6Y", 6, BASE32_STD, 0, dec, sizeof(dec), &dlen) == ERR_INVALID_SYNTAX, "len 6");
        CHECK(rhn_base32_decode((const uint8_t *)"MY======", 8, BASE32_STD, 0, dec, sizeof(dec), &dlen) == ERR_INVALID_SYNTAX, "pad in nopad");
    }

    if (g_failures == before) {
        printf("PASS: RFC 4648 §10 Base32, Base32hex, Crockford Base32 & strict canonical padding\n");
    }
}

// ============================================================================
// 3. Bitcoin Base58 & Base58Check (via certified `crypto.sha256`) Tests
// ============================================================================

static void test_base58_and_base58check(void) {
    int before = g_failures;

    // Official Bitcoin Base58 vectors (including empty, leading 0x00 preservation, and ASCII text).
    static const struct {
        const char *hex;
        const char *b58;
    } b58_vecs[] = {
        {"", ""},
        {"00", "1"},
        {"000000", "111"},
        {"61", "2g"},
        {"626262", "a3gV"},
        {"636363", "aPEr"},
        {"73696d706c792061206c6f6e6720737472696e67", "2cFupjhnEsSn59qHXstmK2ffpLv2"},
        {"00eb15231dfceb60925886b67d065299925915aeb172c06647", "1NS17iag9jJgTHD1VXjvLCEnZuQ3rJDE9L"},
        {"516b6fcd0f", "ABnLTmg"},
        {"bf4f89001e670274dd", "3SEo3LWLoPntC"},
        {"572e4794", "3EFU7m"},
        {"ecac89cad93923c02321", "EJDM8drfXA6uyA"},
        {"10c8511e", "Rt5zm"},
        {"00000000000000000000", "1111111111"},
        {"0000287fb4cd", "11233QC4"},
    };
    for (size_t i = 0; i < sizeof(b58_vecs) / sizeof(b58_vecs[0]); i++) {
        uint8_t raw[64], enc[128], dec[64];
        size_t rlen = 0, elen = 0, dlen = 0;
        CHECK(hex_to_bytes(b58_vecs[i].hex, raw, sizeof(raw), &rlen) == 0, "b58 hex %zu", i);
        size_t want_len = strlen(b58_vecs[i].b58);
        memset(enc, 0xAA, sizeof(enc));
        CHECK(rhn_base58_encode(raw, rlen, enc, want_len, &elen) == ERR_OK &&
                  elen == want_len && memcmp(enc, b58_vecs[i].b58, want_len) == 0 && enc[want_len] == 0xAA,
              "b58 enc[%zu]", i);
        memset(dec, 0xAA, sizeof(dec));
        CHECK(rhn_base58_decode(enc, elen, dec, rlen, &dlen) == ERR_OK &&
                  dlen == rlen && memcmp(dec, raw, rlen) == 0 && dec[rlen] == 0xAA,
              "b58 dec[%zu]", i);
    }

    // Invalid Base58 chars (0, O, I, l, space, non-ASCII).
    static const char *bad_b58[] = {"0", "O", "I", "l", "1A1z ", " 1A1z", "1A\n1z", "1A+1z"};
    for (size_t i = 0; i < sizeof(bad_b58) / sizeof(bad_b58[0]); i++) {
        uint8_t dec[32];
        memset(dec, 0x5A, sizeof(dec));
        size_t dlen = 99;
        CHECK(rhn_base58_decode((const uint8_t *)bad_b58[i], strlen(bad_b58[i]), dec, sizeof(dec), &dlen) == ERR_INVALID_SYNTAX &&
                  dlen == 0 && dec[0] == 0x5A,
              "bad b58[%zu] '%s'", i, bad_b58[i]);
    }

    // Exact MAX_BASE58_RAW_LEN = 1,024 bytes of 0xFF round-trip closure (encodes to 1,399 <= 1,400 chars)!
    {
        uint8_t raw[MAX_BASE58_RAW_LEN + 1u];
        uint8_t enc[MAX_BASE58_ENC_LEN + 8u];
        uint8_t dec[MAX_BASE58_RAW_LEN + 8u];
        memset(raw, 0xff, sizeof(raw));
        size_t elen = 0, dlen = 0;
        CHECK(rhn_base58_encode(raw, MAX_BASE58_RAW_LEN, enc, sizeof(enc), &elen) == ERR_OK &&
                  elen == 1399u, "1024x0xff encodes to exact 1399 chars (got %zu)", elen);
        CHECK(rhn_base58_decode(enc, elen, dec, sizeof(dec), &dlen) == ERR_OK &&
                  dlen == MAX_BASE58_RAW_LEN && memcmp(dec, raw, MAX_BASE58_RAW_LEN) == 0,
              "1024x0xff round-trip closure");
        CHECK(rhn_base58_encode(raw, MAX_BASE58_RAW_LEN + 1u, enc, sizeof(enc), &elen) == ERR_INVALID_ARG && elen == 0,
              "1025 raw rejected");
        uint8_t big_enc[MAX_BASE58_ENC_LEN + 1u];
        uint8_t big_dec[MAX_BASE58_ENC_LEN + 8u];
        memset(big_enc, 'z', MAX_BASE58_ENC_LEN);
        CHECK(rhn_base58_decode(big_enc, MAX_BASE58_ENC_LEN, big_dec, sizeof(big_dec), &dlen) == ERR_OK &&
                  dlen == 1026u, "1400x'z' decodes to exact 1026 bytes (got %zu)", dlen);
        memset(big_enc, '1', sizeof(big_enc));
        CHECK(rhn_base58_decode(big_enc, MAX_BASE58_ENC_LEN, big_dec, sizeof(big_dec), &dlen) == ERR_OK &&
                  dlen == MAX_BASE58_ENC_LEN && buf_all_eq(big_dec, MAX_BASE58_ENC_LEN, 0u),
              "1400x'1' decodes to 1400 zero bytes");
        CHECK(rhn_base58_decode(big_enc, MAX_BASE58_ENC_LEN + 1u, dec, sizeof(dec), &dlen) == ERR_INVALID_ARG && dlen == 0,
              "1401 enc rejected");
    }

    // Official Bitcoin Base58Check vectors (double-SHA256 via certified `crypto.sha256`)!
    static const struct {
        const char *payload_hex;
        const char *addr;
    } b58c_vecs[] = {
        // Satoshi Genesis P2PKH (version 0x00 + 20-byte HASH160)
        {"0062e907b15cbf27d5425399ebf6f0fb50ebb88f18", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"},
        // Classic Bitcoin all-zero P2PKH burn address (21 zero bytes -> 21 leading '1's + checksum)
        {"000000000000000000000000000000000000000000", "1111111111111111111114oLvT2"},
        // Empty payload Base58Check (SHA256(SHA256(""))[:4] = 5df6e0e2)
        {"", "3QJmnh"},
        // P2SH (version 0x05 + 20 zero bytes)
        {"050000000000000000000000000000000000000000", "31h1vYVSYuKP6AhS86fbRdMw9XHieotbST"},
    };
    for (size_t i = 0; i < sizeof(b58c_vecs) / sizeof(b58c_vecs[0]); i++) {
        uint8_t payload[64], enc[128], dec[64];
        size_t plen = 0, elen = 0, dlen = 0;
        CHECK(hex_to_bytes(b58c_vecs[i].payload_hex, payload, sizeof(payload), &plen) == 0, "b58c hex %zu", i);
        size_t want_len = strlen(b58c_vecs[i].addr);
        memset(enc, 0xAA, sizeof(enc));
        CHECK(rhn_base58check_encode(payload, plen, enc, want_len, &elen) == ERR_OK &&
                  elen == want_len && memcmp(enc, b58c_vecs[i].addr, want_len) == 0 && enc[want_len] == 0xAA,
              "b58c enc[%zu]", i);
        memset(dec, 0xAA, sizeof(dec));
        CHECK(rhn_base58check_decode(enc, elen, dec, plen, &dlen) == ERR_OK &&
                  dlen == plen && memcmp(dec, payload, plen) == 0 && dec[plen] == 0xAA,
              "b58c dec[%zu]", i);
    }

    // Single-character corruption at EVERY position of Satoshi Genesis address MUST fail checksum!
    {
        const char *gen = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
        size_t glen = strlen(gen);
        uint8_t mut[64], dec[64];
        size_t dlen = 99;
        for (size_t pos = 0; pos < glen; pos++) {
            memcpy(mut, gen, glen);
            mut[pos] = (uint8_t)(mut[pos] == '1' ? '2' : '1');
            memset(dec, 0x5A, sizeof(dec));
            CHECK(rhn_base58check_decode(mut, glen, dec, sizeof(dec), &dlen) == ERR_INVALID_CHECKSUM &&
                      dlen == 0 && dec[0] == 0x5A,
                  "b58c corruption at pos %zu must fail checksum atomically", pos);
        }
        // Too-short decoded Base58Check (< 4 bytes) -> ERR_INVALID_SYNTAX.
        CHECK(rhn_base58check_decode((const uint8_t *)"111", 3, dec, sizeof(dec), &dlen) == ERR_INVALID_SYNTAX,
              "b58c < 4 bytes");
        // Max payload closure: 1,020 bytes of 0xFF round-trips cleanly; 1,021 rejected!
        uint8_t big_p[MAX_BASE58CHECK_PAYLOAD_LEN + 1u];
        uint8_t big_e[MAX_BASE58_ENC_LEN + 8u];
        uint8_t big_d[MAX_BASE58CHECK_PAYLOAD_LEN + 8u];
        memset(big_p, 0xff, sizeof(big_p));
        size_t elen = 0;
        CHECK(rhn_base58check_encode(big_p, MAX_BASE58CHECK_PAYLOAD_LEN, big_e, sizeof(big_e), &elen) == ERR_OK &&
                  elen <= MAX_BASE58_ENC_LEN, "b58c max 1020 enc");
        CHECK(rhn_base58check_decode(big_e, elen, big_d, sizeof(big_d), &dlen) == ERR_OK &&
                  dlen == MAX_BASE58CHECK_PAYLOAD_LEN && memcmp(big_d, big_p, MAX_BASE58CHECK_PAYLOAD_LEN) == 0,
              "b58c max 1020 rt");
        CHECK(rhn_base58check_encode(big_p, MAX_BASE58CHECK_PAYLOAD_LEN + 1u, big_e, sizeof(big_e), &elen) == ERR_INVALID_ARG,
              "b58c 1021 rejected");
    }

    if (g_failures == before) {
        printf("PASS: Bitcoin Base58 & Base58Check (crypto.sha256 double-SHA256, leading zeros, corruption, 1024B closure)\n");
    }
}

// ============================================================================
// 4. Exhaustive ERR_BUFFER_TOO_SMALL Atomicity Tests (ALL 11 Buffer Writers!)
// ============================================================================

static void test_buffer_too_small_atomicity(void) {
    int before = g_failures;
    const uint8_t hrp[2] = {'b', 'c'};
    const uint8_t d5[3] = {0, 1, 2};
    const uint8_t prog20[20] = {
        0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4, 0x54, 0x94,
        0x1c, 0x45, 0xd1, 0xb3, 0xa3, 0x23, 0xf1, 0x43, 0x3b, 0xd6,
    };
    const char *seg_addr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
    const uint8_t raw6[6] = {'f', 'o', 'o', 'b', 'a', 'r'};
    const char *b32_pad = "MZXW6YTBOI======";
    const char *b32_nopad = "MZXW6YTBOI";
    const uint8_t b58_p[21] = {
        0x00, 0x62, 0xe9, 0x07, 0xb1, 0x5c, 0xbf, 0x27, 0xd5, 0x42, 0x53,
        0x99, 0xeb, 0xf6, 0xf0, 0xfb, 0x50, 0xeb, 0xb8, 0x8f, 0x18,
    };
    const char *b58c_addr = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";

    uint8_t buf[64], buf2[64];
    size_t len = 99, len2 = 99;
    uint8_t u8v = 99;

    // 1. rhn_bech32_encode (needed = 2+1+3+6 = 12 -> test 11 & 0)
    memset(buf, 0xA5, sizeof(buf));
    len = 99;
    CHECK(rhn_bech32_encode(hrp, 2, d5, 3, BECH32_VARIANT_BECH32M, 90, buf, 11, &len) == ERR_BUFFER_TOO_SMALL &&
              len == 0 && buf_all_eq(buf, sizeof(buf), 0xA5), "atomic bech32_encode cap-1");
    CHECK(rhn_bech32_encode(hrp, 2, d5, 3, BECH32_VARIANT_BECH32M, 90, buf, 0, &len) == ERR_BUFFER_TOO_SMALL &&
              len == 0 && buf_all_eq(buf, sizeof(buf), 0xA5), "atomic bech32_encode cap=0");

    // 2. rhn_bech32_decode: short hrp_dst (needed=2 -> 1) AND short data_dst (needed=33 -> 32) separately!
    memset(buf, 0xA5, sizeof(buf));
    memset(buf2, 0x5A, sizeof(buf2));
    len = 99; len2 = 99; u8v = 99;
    CHECK(rhn_bech32_decode((const uint8_t *)seg_addr, strlen(seg_addr), 90,
                            buf, 1, &len, buf2, sizeof(buf2), &len2, &u8v) == ERR_BUFFER_TOO_SMALL &&
              len == 0 && len2 == 0 && u8v == 0 &&
              buf_all_eq(buf, sizeof(buf), 0xA5) && buf_all_eq(buf2, sizeof(buf2), 0x5A),
          "atomic bech32_decode short hrp_dst");
    len = 99; len2 = 99; u8v = 99;
    CHECK(rhn_bech32_decode((const uint8_t *)seg_addr, strlen(seg_addr), 90,
                            buf, sizeof(buf), &len, buf2, 32, &len2, &u8v) == ERR_BUFFER_TOO_SMALL &&
              len == 0 && len2 == 0 && u8v == 0 &&
              buf_all_eq(buf, sizeof(buf), 0xA5) && buf_all_eq(buf2, sizeof(buf2), 0x5A),
          "atomic bech32_decode short data_dst");

    // 3. rhn_bech32_convert_bits (6 bytes 8->5 needs 10 -> test 9)
    memset(buf, 0xA5, sizeof(buf));
    len = 99;
    CHECK(rhn_bech32_convert_bits(raw6, 6, 8, 5, 1, buf, 9, &len) == ERR_BUFFER_TOO_SMALL &&
              len == 0 && buf_all_eq(buf, sizeof(buf), 0xA5), "atomic convert_bits cap-1");

    // 4. rhn_bech32_encode_segwit (needed=42 -> test 41)
    memset(buf, 0xA5, sizeof(buf));
    len = 99;
    CHECK(rhn_bech32_encode_segwit(hrp, 2, 0, prog20, 20, buf, 41, &len) == ERR_BUFFER_TOO_SMALL &&
              len == 0 && buf_all_eq(buf, sizeof(buf), 0xA5), "atomic encode_segwit cap-1");

    // 5. rhn_bech32_decode_segwit (needed=20 -> test 19)
    memset(buf, 0xA5, sizeof(buf));
    len = 99; u8v = 99;
    CHECK(rhn_bech32_decode_segwit(hrp, 2, (const uint8_t *)seg_addr, strlen(seg_addr),
                                   &u8v, buf, 19, &len) == ERR_BUFFER_TOO_SMALL &&
              len == 0 && u8v == 0 && buf_all_eq(buf, sizeof(buf), 0xA5), "atomic decode_segwit cap-1");

    // 6. rhn_base32_encode (padded needed=16 -> 15; unpadded needed=10 -> 9)
    memset(buf, 0xA5, sizeof(buf));
    len = 99;
    CHECK(rhn_base32_encode(raw6, 6, BASE32_STD, BASE32_FLAG_PADDED, buf, 15, &len) == ERR_BUFFER_TOO_SMALL &&
              len == 0 && buf_all_eq(buf, sizeof(buf), 0xA5), "atomic base32_encode padded cap-1");
    len = 99;
    CHECK(rhn_base32_encode(raw6, 6, BASE32_STD, 0, buf, 9, &len) == ERR_BUFFER_TOO_SMALL &&
              len == 0 && buf_all_eq(buf, sizeof(buf), 0xA5), "atomic base32_encode unpadded cap-1");

    // 7. rhn_base32_decode (padded & unpadded needed=6 -> 5)
    memset(buf, 0xA5, sizeof(buf));
    len = 99;
    CHECK(rhn_base32_decode((const uint8_t *)b32_pad, 16, BASE32_STD, BASE32_FLAG_PADDED, buf, 5, &len) == ERR_BUFFER_TOO_SMALL &&
              len == 0 && buf_all_eq(buf, sizeof(buf), 0xA5), "atomic base32_decode padded cap-1");
    len = 99;
    CHECK(rhn_base32_decode((const uint8_t *)b32_nopad, 10, BASE32_STD, 0, buf, 5, &len) == ERR_BUFFER_TOO_SMALL &&
              len == 0 && buf_all_eq(buf, sizeof(buf), 0xA5), "atomic base32_decode unpadded cap-1");

    // 8. rhn_base58_encode (21 bytes -> 28 chars -> test 27)
    memset(buf, 0xA5, sizeof(buf));
    size_t b58_need = 0;
    CHECK(rhn_base58_encode(b58_p, 21, buf2, sizeof(buf2), &b58_need) == ERR_OK && b58_need > 1, "b58 need");
    len = 99;
    CHECK(rhn_base58_encode(b58_p, 21, buf, b58_need - 1u, &len) == ERR_BUFFER_TOO_SMALL &&
              len == 0 && buf_all_eq(buf, sizeof(buf), 0xA5), "atomic base58_encode cap-1");

    // 9. rhn_base58_decode (34 chars -> 25 bytes -> test 24)
    memset(buf, 0xA5, sizeof(buf));
    len = 99;
    CHECK(rhn_base58_decode((const uint8_t *)b58c_addr, strlen(b58c_addr), buf, 24, &len) == ERR_BUFFER_TOO_SMALL &&
              len == 0 && buf_all_eq(buf, sizeof(buf), 0xA5), "atomic base58_decode cap-1");

    // 10. rhn_base58check_encode (needed=34 -> test 33)
    memset(buf, 0xA5, sizeof(buf));
    len = 99;
    CHECK(rhn_base58check_encode(b58_p, 21, buf, 33, &len) == ERR_BUFFER_TOO_SMALL &&
              len == 0 && buf_all_eq(buf, sizeof(buf), 0xA5), "atomic base58check_encode cap-1");

    // 11. rhn_base58check_decode (needed=21 -> test 20)
    memset(buf, 0xA5, sizeof(buf));
    len = 99;
    CHECK(rhn_base58check_decode((const uint8_t *)b58c_addr, strlen(b58c_addr), buf, 20, &len) == ERR_BUFFER_TOO_SMALL &&
              len == 0 && buf_all_eq(buf, sizeof(buf), 0xA5), "atomic base58check_decode cap-1");

    if (g_failures == before) {
        printf("PASS: ERR_BUFFER_TOO_SMALL full-buffer atomicity across all 11 buffer-writing APIs\n");
    }
}

// ============================================================================
// 5. Defensive `--checked-exports` C Boundary Wrapper Tests (ALL 12 wrappers!)
// ============================================================================

static void test_checked_exports_wrappers(void) {
    int before = g_failures;
    int32_t rc = -999;
    rhenium_checked_status_t st;

    const uint8_t hrp[2] = {'b', 'c'};
    const uint8_t d5[3] = {0, 1, 2};
    const uint8_t prog20[20] = {
        0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4, 0x54, 0x94,
        0x1c, 0x45, 0xd1, 0xb3, 0xa3, 0x23, 0xf1, 0x43, 0x3b, 0xd6,
    };
    const uint8_t raw5[5] = {'f', 'o', 'o', 'b', 'a'};
    uint8_t out[128], out2[128], hrp_out[16];
    size_t len = 0, len2 = 0;
    uint8_t var = 0, witver = 0;

    // Exercise ALL 12 `_checked` wrappers on valid inputs.
    CHECK(rhn_bech32_encode_checked(hrp, 2, d5, 3, BECH32_VARIANT_BECH32M, 90, out, sizeof(out), &len, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK, "w1");
    CHECK(rhn_bech32_decode_checked(out, len, 90, hrp_out, sizeof(hrp_out), &len2, out2, sizeof(out2), &len, &var, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && var == BECH32_VARIANT_BECH32M, "w2");
    CHECK(rhn_bech32_convert_bits_checked(raw5, 5, 8, 5, 1, out, sizeof(out), &len, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && len == 8, "w3");
    CHECK(rhn_bech32_encode_segwit_checked(hrp, 2, 0, prog20, 20, out, sizeof(out), &len, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK, "w4");
    CHECK(rhn_bech32_decode_segwit_checked(hrp, 2, out, len, &witver, out2, sizeof(out2), &len2, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && witver == 0 && len2 == 20, "w5");
    CHECK(rhn_base32_encoded_len_checked(5, BASE32_STD, BASE32_FLAG_PADDED, &len, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && len == 8, "w6");
    CHECK(rhn_base32_encode_checked(raw5, 5, BASE32_STD, BASE32_FLAG_PADDED, out, sizeof(out), &len, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && len == 8, "w7");
    CHECK(rhn_base32_decode_checked(out, len, BASE32_STD, BASE32_FLAG_PADDED, out2, sizeof(out2), &len2, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && len2 == 5, "w8");
    CHECK(rhn_base58_encode_checked(raw5, 5, out, sizeof(out), &len, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK, "w9");
    CHECK(rhn_base58_decode_checked(out, len, out2, sizeof(out2), &len2, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && len2 == 5, "w10");
    CHECK(rhn_base58check_encode_checked(raw5, 5, out, sizeof(out), &len, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK, "w11");
    CHECK(rhn_base58check_decode_checked(out, len, out2, sizeof(out2), &len2, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && len2 == 5, "w12");

    // Empty (NULL, 0) slices accepted gracefully.
    CHECK(rhn_base32_encode_checked(NULL, 0, BASE32_STD, 0, NULL, 0, &len, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && len == 0, "empty b32");
    CHECK(rhn_base58_encode_checked(NULL, 0, NULL, 0, &len, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && len == 0, "empty b58");
    CHECK(rhn_base58check_encode_checked(NULL, 0, out, sizeof(out), &len, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && len == 6, "empty b58c");

    // NULL pointer rejections with sentinel non-mutation.
    rc = 12345;
    len = 888;
    memset(out, 0xCC, sizeof(out));
    CHECK(rhn_base58_encode_checked(NULL, 5, out, sizeof(out), &len, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER &&
              rc == 12345 && len == 888 && out[0] == 0xCC, "null src untouched");
    CHECK(rhn_base58_encode_checked(raw5, 5, out, sizeof(out), NULL, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER &&
              rc == 12345 && out[0] == 0xCC, "null out_len untouched");
    CHECK(rhn_base32_encoded_len_checked(5, BASE32_STD, 0, &len, NULL) == RHENIUM_CHECKED_ERR_NULL_POINTER &&
              len == 888, "null out_result untouched");

    // Overlap rejection (slice-slice, scalar-slice, output-output) with sentinel non-mutation!
    _Alignas(8) uint8_t ov[128];
    memcpy(ov, raw5, 5);
    rc = 777;
    len = 888;
    st = rhn_base32_encode_checked(ov, 5, BASE32_STD, BASE32_FLAG_PADDED, ov, sizeof(ov), &len, &rc);
    CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP && rc == 777 && len == 888 && memcmp(ov, raw5, 5) == 0,
          "b32 overlap rejected untouched, got %d", (int)st);
    st = rhn_base58_encode_checked(ov, 5, ov, sizeof(ov), &len, &rc);
    CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP && rc == 777 && len == 888, "b58 overlap rejected, got %d", (int)st);
    st = rhn_base58check_encode_checked(ov, 5, ov, sizeof(ov), &len, &rc);
    CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP && rc == 777 && len == 888, "b58c overlap rejected, got %d", (int)st);
    st = rhn_bech32_decode_checked((const uint8_t *)"a12uel5l", 8, 90, ov, 16, &len, ov, 16, &len2, &var, &rc);
    CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP && rc == 777 && len == 888, "bech32 hrp/data dst overlap, got %d", (int)st);
    st = rhn_base32_encode_checked(raw5, 5, BASE32_STD, 0, ov, sizeof(ov), (size_t *)(void *)ov, &rc);
    CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP && rc == 777, "b32 scalar out_len overlap, got %d", (int)st);

    // Misaligned pointer rejection via uintptr_t (never dereferenced by test) + sentinel non-mutation.
    _Alignas(8) uint8_t raw_align[32];
    memset(raw_align, 0xCC, sizeof(raw_align));
    uintptr_t mis_sz = (uintptr_t)(raw_align + 1);
    rc = 777;
    st = rhn_base32_encoded_len_checked(5, BASE32_STD, 0, (size_t *)mis_sz, &rc);
    CHECK(st == RHENIUM_CHECKED_ERR_MISALIGNED && rc == 777 && raw_align[1] == 0xCC,
          "misaligned size_t* rejected untouched, got %d", (int)st);

    if (g_failures == before) {
        printf("PASS: all 12 --checked-exports boundary wrappers (OK, NULL, empty-NULL, OVERLAP, MISALIGNED)\n");
    }
}

int main(void) {
    test_bech32_and_segwit();
    test_base32();
    test_base58_and_base58check();
    test_buffer_too_small_atomicity();
    test_checked_exports_wrappers();

    if (g_failures != 0) {
        fprintf(stderr, "FAILED: %d check(s) failed\n", g_failures);
        return 1;
    }
    printf("ALL bech32.codec TESTS PASSED!\n");
    return 0;
}
