// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sha512.h"
#include "aes_gcm.h"
#include "x25519.h"
#include "ed25519.h"

#ifdef WITH_OPENSSL
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#endif

static uint64_t g_rng = 0xd1b54a32d192ed03ULL;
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

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t parse_hex(const char *hex, uint8_t *out, size_t max_out) {
    size_t n = 0;
    while (*hex) {
        if (*hex == ' ' || *hex == ':' || *hex == '\n') { hex++; continue; }
        int hi = hex_nibble(hex[0]);
        int lo = hex_nibble(hex[1]);
        if (hi < 0 || lo < 0 || n >= max_out) {
            fprintf(stderr, "INTERNAL ERROR: bad hex string\n");
            exit(2);
        }
        out[n++] = (uint8_t)((hi << 4) | lo);
        hex += 2;
    }
    return n;
}

static int expect_eq(const char *label, const uint8_t *got, const uint8_t *exp, size_t n) {
    if (n > 0 && memcmp(got, exp, n) != 0) {
        fprintf(stderr, "FAIL [%s]: mismatch over %zu bytes\n  got: ", label, n);
        for (size_t i = 0; i < (n < 32 ? n : 32); i++) fprintf(stderr, "%02x", got[i]);
        fprintf(stderr, "\n  exp: ");
        for (size_t i = 0; i < (n < 32 ? n : 32); i++) fprintf(stderr, "%02x", exp[i]);
        fprintf(stderr, "\n");
        return 1;
    }
    return 0;
}

static int expect_all_zero(const char *label, const uint8_t *buf, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (buf[i] != 0) {
            fprintf(stderr, "FAIL [%s]: non-zero byte 0x%02x at offset %zu\n", label, buf[i], i);
            return 1;
        }
    }
    return 0;
}

// ============================================================================
// 1. FIPS 180-4 SHA-512 & SHA-384 + RFC 4231 HMAC-SHA512/384 + RFC 5869 HKDF
// ============================================================================

static int test_fips180_4_sha512_sha384(void) {
    static const struct {
        const char *name;
        const char *msg;
        const char *sha512_hex;
        const char *sha384_hex;
    } vecs[] = {
        {
            "FIPS 180-4 empty", "",
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
            "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da"
            "274edebfe76f65fbd51ad2f14898b95b"
        },
        {
            "FIPS 180-4 abc", "abc",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
            "8086072ba1e7cc2358baeca134c825a7"
        },
        {
            "FIPS 180-4 112B",
            "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
            "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
            "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
            "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712"
            "fcc7c71a557e2db966c3e9fa91746039"
        },
    };

    const size_t chunks[] = { 1, 7, 15, 111, 112, 113, 127, 128, 129 };
    for (size_t i = 0; i < sizeof(vecs) / sizeof(vecs[0]); i++) {
        uint8_t exp512[64], exp384[48], got512[64], got384[48];
        parse_hex(vecs[i].sha512_hex, exp512, 64);
        parse_hex(vecs[i].sha384_hex, exp384, 48);
        size_t len = strlen(vecs[i].msg);

        if (rhn_sha512((const uint8_t *)vecs[i].msg, len, got512, 64) != 0) return 1;
        if (expect_eq(vecs[i].name, got512, exp512, 64)) return 1;
        if (rhn_sha384((const uint8_t *)vecs[i].msg, len, got384, 48) != 0) return 1;
        if (expect_eq(vecs[i].name, got384, exp384, 48)) return 1;

        for (size_t c = 0; c < sizeof(chunks) / sizeof(chunks[0]); c++) {
            Sha512State s5;
            Sha384State s3;
            rhn_sha512_init(&s5);
            rhn_sha384_init(&s3);
            size_t pos = 0;
            while (pos < len) {
                size_t step = len - pos;
                if (step > chunks[c]) step = chunks[c];
                if (rhn_sha512_update(&s5, (const uint8_t *)vecs[i].msg + pos, step) != 0) return 1;
                if (rhn_sha384_update(&s3, (const uint8_t *)vecs[i].msg + pos, step) != 0) return 1;
                pos += step;
            }
            if (rhn_sha512_final(&s5, got512, 64) != 0) return 1;
            if (rhn_sha384_final(&s3, got384, 48) != 0) return 1;
            if (expect_eq("SHA-512 streaming", got512, exp512, 64)) return 1;
            if (expect_eq("SHA-384 streaming", got384, exp384, 48)) return 1;
            if (expect_all_zero("sha512_final zeroize", (const uint8_t *)&s5, sizeof(s5))) return 1;
            if (expect_all_zero("sha384_final zeroize", (const uint8_t *)&s3, sizeof(s3))) return 1;
            // Use-after-final must return -1
            uint8_t dummy = 0;
            if (rhn_sha512_update(&s5, &dummy, 1) != -1 || rhn_sha512_final(&s5, got512, 64) != -1) return 1;
            if (rhn_sha384_update(&s3, &dummy, 1) != -1 || rhn_sha384_final(&s3, got384, 48) != -1) return 1;
        }
    }

    // 1,000,000 'a' bytes
    {
        uint8_t blk[1000];
        memset(blk, 'a', sizeof(blk));
        Sha512State s5;
        Sha384State s3;
        rhn_sha512_init(&s5);
        rhn_sha384_init(&s3);
        for (int i = 0; i < 1000; i++) {
            if (rhn_sha512_update(&s5, blk, sizeof(blk)) != 0) return 1;
            if (rhn_sha384_update(&s3, blk, sizeof(blk)) != 0) return 1;
        }
        uint8_t got5[64], exp5[64], got3[48], exp3[48];
        parse_hex("e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb"
                  "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b", exp5, 64);
        parse_hex("9d0e1809716474cb086e834e310a4a1ced149e9c00f248527972cec5704c2a5b"
                  "07b8b3dc38ecc4ebae97ddd87f3d8985", exp3, 48);
        if (rhn_sha512_final(&s5, got5, 64) != 0) return 1;
        if (rhn_sha384_final(&s3, got3, 48) != 0) return 1;
        if (expect_eq("SHA-512 1M 'a'", got5, exp5, 64)) return 1;
        if (expect_eq("SHA-384 1M 'a'", got3, exp3, 48)) return 1;
    }

    // Synthetic 2^125-byte overflow guard & corrupted state rejection
    {
        Sha512State st;
        uint8_t out[64];
        uint8_t b = 0x42;
        rhn_sha512_init(&st);
        st.total_hi = 0x1fffffffffffffffULL; // 2^61 - 1
        st.total_lo = 0xffffffffffffffffULL; // total = 2^125 - 1 bytes (max valid!)
        st.buf_len = 127;                    // (2^64 - 1) % 128 == 127
        if (rhn_sha512_update(&st, &b, 0) != 0) return 1;
        // Adding 1 byte crosses 2^125 bytes -> sticky ERR_MSG_TOO_LONG (-3)
        if (rhn_sha512_update(&st, &b, 1) != -3) return 1;
        if (rhn_sha512_update(&st, &b, 0) != -3) return 1;
        if (rhn_sha512_final(&st, out, 64) != -3) return 1;
        if (expect_all_zero("sha512 overflow final zeroize", (const uint8_t *)&st, sizeof(st))) return 1;

        // Uninitialized zero state rejected (-1)
        memset(&st, 0, sizeof(st));
        if (rhn_sha512_update(&st, &b, 1) != -1 || rhn_sha512_final(&st, out, 64) != -1) return 1;

        // Corrupted buf_len mismatch rejected (-1) + fail-closed digest zeroing
        rhn_sha512_init(&st);
        st.buf_len = 5;
        memset(out, 0xCC, 64);
        if (rhn_sha512_update(&st, &b, 1) != -1 || rhn_sha512_final(&st, out, 64) != -1) return 1;
        if (expect_all_zero("sha512_final error zeroize out", out, 64)) return 1;
        rhn_sha512_zeroize(&st);

        // Sha384State, HmacSha512State, HmacSha384State overflow (-3) & corruption (-1)
        Sha384State st3;
        uint8_t out48[48];
        rhn_sha384_init(&st3);
        st3.inner.total_hi = 0x1fffffffffffffffULL;
        st3.inner.total_lo = 0xffffffffffffffffULL;
        st3.inner.buf_len = 127;
        if (rhn_sha384_update(&st3, &b, 1) != -3) return 1;
        memset(out48, 0xAA, 48);
        if (rhn_sha384_final(&st3, out48, 48) != -3) return 1;
        if (expect_all_zero("sha384 overflow out zeroize", out48, 48)) return 1;
        memset(&st3, 0, sizeof(st3));
        if (rhn_sha384_update(&st3, &b, 1) != -1 || rhn_sha384_final(&st3, out48, 48) != -1) return 1;

        HmacSha512State h5;
        uint8_t key8[8] = {1,2,3,4,5,6,7,8};
        if (rhn_hmac_sha512_init(&h5, key8, 8) != 0) return 1;
        h5.inner.total_hi = 0x1fffffffffffffffULL;
        h5.inner.total_lo = 0xffffffffffffffffULL;
        h5.inner.buf_len = 127;
        if (rhn_hmac_sha512_update(&h5, &b, 1) != -3) return 1;
        memset(out, 0xBB, 64);
        if (rhn_hmac_sha512_final(&h5, out, 64) != -3) return 1;
        if (expect_all_zero("hmac_sha512 overflow out zeroize", out, 64)) return 1;
        memset(&h5, 0, sizeof(h5));
        if (rhn_hmac_sha512_update(&h5, &b, 1) != -1 || rhn_hmac_sha512_final(&h5, out, 64) != -1) return 1;

        HmacSha384State h3;
        if (rhn_hmac_sha384_init(&h3, key8, 8) != 0) return 1;
        h3.inner.inner.total_hi = 0x1fffffffffffffffULL;
        h3.inner.inner.total_lo = 0xffffffffffffffffULL;
        h3.inner.inner.buf_len = 127;
        if (rhn_hmac_sha384_update(&h3, &b, 1) != -3) return 1;
        memset(out48, 0xDD, 48);
        if (rhn_hmac_sha384_final(&h3, out48, 48) != -3) return 1;
        if (expect_all_zero("hmac_sha384 overflow out zeroize", out48, 48)) return 1;
        memset(&h3, 0, sizeof(h3));
        if (rhn_hmac_sha384_update(&h3, &b, 1) != -1 || rhn_hmac_sha384_final(&h3, out48, 48) != -1) return 1;
    }

    printf("PASS: FIPS 180-4 SHA-512 & SHA-384 (incl. 1M 'a', streaming splits, 2^125 overflow, state checks)\n");
    return 0;
}

static int test_rfc4231_hmac_sha384_sha512(void) {
    uint8_t k1[20], k3[20], k4[25], k5[20], k6[131], d3[50], d4[50];
    memset(k1, 0x0b, 20);
    memset(k3, 0xaa, 20);
    for (size_t i = 0; i < 25; i++) k4[i] = (uint8_t)(i + 1);
    memset(k5, 0x0c, 20);
    memset(k6, 0xaa, 131);
    memset(d3, 0xdd, 50);
    memset(d4, 0xcd, 50);

    const char *m1 = "Hi There";
    const char *k2 = "Jefe";
    const char *m2 = "what do ya want for nothing?";
    const char *m5 = "Test With Truncation";
    const char *m6 = "Test Using Larger Than Block-Size Key - Hash Key First";
    const char *m7 = "This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";

    const struct {
        const char *name;
        const uint8_t *key; size_t klen;
        const uint8_t *msg; size_t mlen;
        const char *exp384;
        const char *exp512;
    } vecs[] = {
        { "RFC 4231 TC1", k1, 20, (const uint8_t *)m1, strlen(m1),
          "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
          "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854" },
        { "RFC 4231 TC2", (const uint8_t *)k2, 4, (const uint8_t *)m2, strlen(m2),
          "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
          "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737" },
        { "RFC 4231 TC3", k3, 20, d3, 50,
          "88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9febe83ef4e55966144b2a5ab39dc13814b94e3ab6e101a34f27",
          "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb" },
        { "RFC 4231 TC4", k4, 25, d4, 50,
          "3e8a69b7783c25851933ab6290af6ca77a9981480850009cc5577c6e1f573b4e6801dd23c4a7d679ccf8a386c674cffb",
          "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd" },
        { "RFC 4231 TC5", k5, 20, (const uint8_t *)m5, strlen(m5),
          "3abf34c3503b2a23a46efc619baef897f4c8e42c934ce55ccbae9740fcbc1af4ca62269e2a37cd88ba926341efe4aeea",
          "415fad6271580a531d4179bc891d87a650188707922a4fbb36663a1eb16da008711c5b50ddd0fc235084eb9d3364a1454fb2ef67cd1d29fe6773068ea266e96b" },
        { "RFC 4231 TC6", k6, 131, (const uint8_t *)m6, strlen(m6),
          "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952",
          "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598" },
        { "RFC 4231 TC7", k6, 131, (const uint8_t *)m7, strlen(m7),
          "6617178e941f020d351e2f254e8fd32c602420feb0b8fb9adccebb82461e99c5a678cc31e799176d3860e6110c46523e",
          "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58" },
    };

    for (size_t i = 0; i < sizeof(vecs) / sizeof(vecs[0]); i++) {
        uint8_t exp3[48], exp5[64], got3[48], got5[64], bad3[48], bad5[64];
        parse_hex(vecs[i].exp384, exp3, 48);
        parse_hex(vecs[i].exp512, exp5, 64);

        if (rhn_hmac_sha384(vecs[i].key, vecs[i].klen, vecs[i].msg, vecs[i].mlen, got3, 48) != 0) return 1;
        if (expect_eq(vecs[i].name, got3, exp3, 48)) return 1;
        if (rhn_hmac_sha384_verify(vecs[i].key, vecs[i].klen, vecs[i].msg, vecs[i].mlen, exp3, 48) != 0) return 1;
        memcpy(bad3, exp3, 48); bad3[i % 48] ^= 0x80;
        if (rhn_hmac_sha384_verify(vecs[i].key, vecs[i].klen, vecs[i].msg, vecs[i].mlen, bad3, 48) != -2) return 1;

        if (rhn_hmac_sha512(vecs[i].key, vecs[i].klen, vecs[i].msg, vecs[i].mlen, got5, 64) != 0) return 1;
        if (expect_eq(vecs[i].name, got5, exp5, 64)) return 1;
        if (rhn_hmac_sha512_verify(vecs[i].key, vecs[i].klen, vecs[i].msg, vecs[i].mlen, exp5, 64) != 0) return 1;
        memcpy(bad5, exp5, 64); bad5[i % 64] ^= 0x01;
        if (rhn_hmac_sha512_verify(vecs[i].key, vecs[i].klen, vecs[i].msg, vecs[i].mlen, bad5, 64) != -2) return 1;

        // Streaming check with 7-byte chunks + state wipe
        HmacSha384State h3;
        HmacSha512State h5;
        if (rhn_hmac_sha384_init(&h3, vecs[i].key, vecs[i].klen) != 0) return 1;
        if (rhn_hmac_sha512_init(&h5, vecs[i].key, vecs[i].klen) != 0) return 1;
        for (size_t pos = 0; pos < vecs[i].mlen; pos += 7) {
            size_t step = vecs[i].mlen - pos;
            if (step > 7) step = 7;
            if (rhn_hmac_sha384_update(&h3, vecs[i].msg + pos, step) != 0) return 1;
            if (rhn_hmac_sha512_update(&h5, vecs[i].msg + pos, step) != 0) return 1;
        }
        if (rhn_hmac_sha384_final(&h3, got3, 48) != 0) return 1;
        if (rhn_hmac_sha512_final(&h5, got5, 64) != 0) return 1;
        if (expect_eq("HMAC-SHA384 streaming", got3, exp3, 48)) return 1;
        if (expect_eq("HMAC-SHA512 streaming", got5, exp5, 64)) return 1;
        if (expect_all_zero("hmac_sha384_final zeroize", (const uint8_t *)&h3, sizeof(h3))) return 1;
        if (expect_all_zero("hmac_sha512_final zeroize", (const uint8_t *)&h5, sizeof(h5))) return 1;
    }

    printf("PASS: RFC 4231 HMAC-SHA384 & HMAC-SHA512 TC1-TC7 (one-shot, streaming, CT verify, zeroize)\n");
    return 0;
}

static int test_rfc5869_hkdf(void) {
    // TC1
    {
        uint8_t ikm[22], salt[13], info[10], exp_prk[32], exp_okm[42], prk[32], okm[42];
        memset(ikm, 0x0b, 22);
        parse_hex("000102030405060708090a0b0c", salt, 13);
        parse_hex("f0f1f2f3f4f5f6f7f8f9", info, 10);
        parse_hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5", exp_prk, 32);
        parse_hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", exp_okm, 42);
        if (rhn_hkdf_sha256_extract(salt, 13, ikm, 22, prk, 32) != 0) return 1;
        if (expect_eq("RFC 5869 TC1 PRK", prk, exp_prk, 32)) return 1;
        if (rhn_hkdf_sha256_expand(prk, 32, info, 10, okm, 42) != 0) return 1;
        if (expect_eq("RFC 5869 TC1 OKM", okm, exp_okm, 42)) return 1;
        memset(okm, 0, sizeof(okm));
        if (rhn_hkdf_sha256(salt, 13, ikm, 22, info, 10, okm, 42) != 0) return 1;
        if (expect_eq("RFC 5869 TC1 one-shot", okm, exp_okm, 42)) return 1;
    }
    // TC2
    {
        uint8_t ikm[80], salt[80], info[80], exp_prk[32], exp_okm[82], prk[32], okm[82];
        for (int i = 0; i < 80; i++) {
            ikm[i] = (uint8_t)i;
            salt[i] = (uint8_t)(0x60 + i);
            info[i] = (uint8_t)(0xb0 + i);
        }
        parse_hex("06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244", exp_prk, 32);
        parse_hex("b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
                  "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
                  "cc30c58179ec3e87c14c01d5c1f3434f1d87", exp_okm, 82);
        if (rhn_hkdf_sha256_extract(salt, 80, ikm, 80, prk, 32) != 0) return 1;
        if (expect_eq("RFC 5869 TC2 PRK", prk, exp_prk, 32)) return 1;
        if (rhn_hkdf_sha256_expand(prk, 32, info, 80, okm, 82) != 0) return 1;
        if (expect_eq("RFC 5869 TC2 OKM", okm, exp_okm, 82)) return 1;
    }
    // TC3 (zero-length salt and info)
    {
        uint8_t ikm[22], dummy = 0, exp_prk[32], exp_okm[42], prk[32], okm[42];
        memset(ikm, 0x0b, 22);
        parse_hex("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04", exp_prk, 32);
        parse_hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8", exp_okm, 42);
        if (rhn_hkdf_sha256_extract(&dummy, 0, ikm, 22, prk, 32) != 0) return 1;
        if (expect_eq("RFC 5869 TC3 PRK", prk, exp_prk, 32)) return 1;
        if (rhn_hkdf_sha256_expand(prk, 32, &dummy, 0, okm, 42) != 0) return 1;
        if (expect_eq("RFC 5869 TC3 OKM", okm, exp_okm, 42)) return 1;
    }
    // Standalone OpenSSL-independent HKDF-SHA512 KAT (RFC 5869 TC1 inputs under SHA-512)
    {
        uint8_t ikm[22], salt[13], info[10], exp_prk[64], exp_okm[80], prk[64], okm[80];
        memset(ikm, 0x0b, 22);
        parse_hex("000102030405060708090a0b0c", salt, 13);
        parse_hex("f0f1f2f3f4f5f6f7f8f9", info, 10);
        parse_hex("665799823737ded04a88e47e54a5890bb2c3d247c7a4254a8e61350723590a26"
                  "c36238127d8661b88cf80ef802d57e2f7cebcf1e00e083848be19929c61b4237", exp_prk, 64);
        parse_hex("832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c14815793"
                  "38da362cb8d9f925d7cbcce0dff7098769cf15959867d571c1715450cb530137"
                  "be3fb62f3cf32b84feba8f1eb1b563e2", exp_okm, 80);
        if (rhn_hkdf_sha512_extract(salt, 13, ikm, 22, prk, 64) != 0) return 1;
        if (expect_eq("HKDF-SHA512 KAT PRK", prk, exp_prk, 64)) return 1;
        if (rhn_hkdf_sha512_expand(prk, 64, info, 10, okm, 80) != 0) return 1;
        if (expect_eq("HKDF-SHA512 KAT OKM", okm, exp_okm, 80)) return 1;
        memset(okm, 0, sizeof(okm));
        if (rhn_hkdf_sha512(salt, 13, ikm, 22, info, 10, okm, 80) != 0) return 1;
        if (expect_eq("HKDF-SHA512 KAT one-shot", okm, exp_okm, 80)) return 1;
    }

    // Max-length (255 * HashLen) bounds & invalid args
    {
        uint8_t prk[64] = {1}, info[4] = {1,2,3,4};
        uint8_t *big = (uint8_t *)malloc(16321);
        if (!big) return 1;
        if (rhn_hkdf_sha256_expand(prk, 32, info, 4, big, 0) != 0) return 1;
        if (rhn_hkdf_sha256_expand(prk, 32, info, 4, big, 8160) != 0) return 1;
        if (rhn_hkdf_sha256_expand(prk, 32, info, 4, big, 8161) != -1) return 1;
        if (rhn_hkdf_sha256_expand(prk, 31, info, 4, big, 32) != -1) return 1;

        if (rhn_hkdf_sha512_expand(prk, 64, info, 4, big, 0) != 0) return 1;
        if (rhn_hkdf_sha512_expand(prk, 64, info, 4, big, 16320) != 0) return 1;
        if (rhn_hkdf_sha512_expand(prk, 64, info, 4, big, 16321) != -1) return 1;
        if (rhn_hkdf_sha512_expand(prk, 63, info, 4, big, 64) != -1) return 1;
        free(big);
    }

    printf("PASS: RFC 5869 HKDF-SHA256 TC1-TC3 + HKDF-SHA256/512 max-length (255*HashLen) boundary checks\n");
    return 0;
}

#ifdef WITH_OPENSSL
static int ossl_hkdf(const char *md_name, const uint8_t *salt, size_t slen,
                     const uint8_t *ikm, size_t ilen, const uint8_t *info, size_t infolen,
                     uint8_t *out, size_t outlen) {
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!kdf) return 0;
    EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!ctx) return 0;
    OSSL_PARAM params[5];
    size_t idx = 0;
    params[idx++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)md_name, 0);
    params[idx++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm, ilen);
    if (slen > 0) {
        params[idx++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, slen);
    }
    if (infolen > 0) {
        params[idx++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, infolen);
    }
    params[idx] = OSSL_PARAM_construct_end();
    int ok = (EVP_KDF_derive(ctx, out, outlen, params) == 1);
    EVP_KDF_CTX_free(ctx);
    return ok;
}

static int test_sha512_hmac_hkdf_vs_openssl(void) {
    uint8_t *buf = (uint8_t *)malloc(16384);
    uint8_t *okm_rhn = (uint8_t *)malloc(16320);
    uint8_t *okm_ossl = (uint8_t *)malloc(16320);
    uint8_t key[300], salt[160], info[160];
    if (!buf || !okm_rhn || !okm_ossl) return 1;

    static const size_t edges[] = { 0, 1, 63, 64, 111, 112, 113, 127, 128, 129, 255, 256, 512, 4096, 16384 };
    const size_t n_edges = sizeof(edges) / sizeof(edges[0]);
    for (size_t iter = 0; iter < n_edges + 500; iter++) {
        size_t mlen = (iter < n_edges) ? edges[iter] : (size_t)(xrand() % 8193);
        size_t klen = (iter < n_edges) ? ((iter * 29) % 280) : (size_t)(xrand() % 281);
        fill_rand(buf, mlen);
        fill_rand(key, klen);

        uint8_t r5[64], o5[64], r3[48], o3[48];
        unsigned int olen = 0;
        if (rhn_sha512(buf, mlen, r5, 64) != 0) return 1;
        if (EVP_Digest(buf, mlen, o5, &olen, EVP_sha512(), NULL) != 1 || olen != 64) return 1;
        if (expect_eq("SHA-512 vs OpenSSL", r5, o5, 64)) return 1;

        if (rhn_sha384(buf, mlen, r3, 48) != 0) return 1;
        if (EVP_Digest(buf, mlen, o3, &olen, EVP_sha384(), NULL) != 1 || olen != 48) return 1;
        if (expect_eq("SHA-384 vs OpenSSL", r3, o3, 48)) return 1;

        if (rhn_hmac_sha512(key, klen, buf, mlen, r5, 64) != 0) return 1;
        if (!HMAC(EVP_sha512(), key, (int)klen, buf, mlen, o5, &olen) || olen != 64) return 1;
        if (expect_eq("HMAC-SHA512 vs OpenSSL", r5, o5, 64)) return 1;

        if (rhn_hmac_sha384(key, klen, buf, mlen, r3, 48) != 0) return 1;
        if (!HMAC(EVP_sha384(), key, (int)klen, buf, mlen, o3, &olen) || olen != 48) return 1;
        if (expect_eq("HMAC-SHA384 vs OpenSSL", r3, o3, 48)) return 1;
    }

    // HKDF-SHA256 & HKDF-SHA512 differential vs OpenSSL (300 cases including empty salt/info & boundary lengths)
    const size_t okm_edges[] = { 1, 16, 31, 32, 33, 48, 63, 64, 65, 128, 255, 1024, 8160 };
    for (size_t iter = 0; iter < 300; iter++) {
        size_t slen = (iter % 5 == 0) ? 0 : (size_t)(xrand() % 150);
        size_t ilen = 1 + (size_t)(xrand() % 150);
        size_t infolen = (iter % 7 == 0) ? 0 : (size_t)(xrand() % 150);
        size_t olen256 = (iter < sizeof(okm_edges)/sizeof(okm_edges[0])) ? okm_edges[iter] : (1 + (size_t)(xrand() % 512));
        size_t olen512 = (iter == 0) ? 16320 : (1 + (size_t)(xrand() % 768));
        fill_rand(salt, slen);
        fill_rand(key, ilen);
        fill_rand(info, infolen);

        if (rhn_hkdf_sha256(salt, slen, key, ilen, info, infolen, okm_rhn, olen256) != 0) return 1;
        if (!ossl_hkdf("SHA256", salt, slen, key, ilen, info, infolen, okm_ossl, olen256)) return 1;
        if (expect_eq("HKDF-SHA256 vs OpenSSL", okm_rhn, okm_ossl, olen256)) return 1;

        if (rhn_hkdf_sha512(salt, slen, key, ilen, info, infolen, okm_rhn, olen512) != 0) return 1;
        if (!ossl_hkdf("SHA512", salt, slen, key, ilen, info, infolen, okm_ossl, olen512)) return 1;
        if (expect_eq("HKDF-SHA512 vs OpenSSL", okm_rhn, okm_ossl, olen512)) return 1;
    }

    free(buf); free(okm_rhn); free(okm_ossl);
    printf("PASS: SHA-512/384 + HMAC-SHA512/384 (%zu cases) & HKDF-SHA256/512 (300 cases) differential vs OpenSSL\n", n_edges + 500);
    return 0;
}
#endif

// ============================================================================
// 2. NIST FIPS 197 + SP 800-38D AES-128-GCM & AES-256-GCM + Wycheproof + OpenSSL
// ============================================================================

static int test_aes_gcm_official_and_adversarial(void) {
    // FIPS 197 Appendix C.1 (AES-128) & C.3 (AES-256) single-block vectors
    {
        uint8_t k128[16], k256[32], pt[16], ct[16], exp128[16], exp256[16];
        parse_hex("000102030405060708090a0b0c0d0e0f", k128, 16);
        parse_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", k256, 32);
        parse_hex("00112233445566778899aabbccddeeff", pt, 16);
        parse_hex("69c4e0d86a7b0430d8cdb78070b4c55a", exp128, 16);
        parse_hex("8ea2b7ca516745bfeafc49904b496089", exp256, 16);

        if (rhn_aes128_encrypt_block(k128, 16, pt, 16, ct, 16) != 0) return 1;
        if (expect_eq("FIPS 197 App C.1 AES-128", ct, exp128, 16)) return 1;
        if (rhn_aes256_encrypt_block(k256, 32, pt, 16, ct, 16) != 0) return 1;
        if (expect_eq("FIPS 197 App C.3 AES-256", ct, exp256, 16)) return 1;
    }

    // NIST SP 800-38D / McGrew-Viega AES-128-GCM TC1-TC6 & AES-256-GCM TC13-TC18
    static const struct {
        const char *name;
        int is256;
        const char *key;
        const char *iv;
        const char *aad;
        const char *pt;
        const char *ct;
        const char *tag;
    } vecs[] = {
        { "SP800-38D AES-128 TC1", 0,
          "00000000000000000000000000000000", "000000000000000000000000", "", "", "",
          "58e2fccefa7e3061367f1d57a4e7455a" },
        { "SP800-38D AES-128 TC2", 0,
          "00000000000000000000000000000000", "000000000000000000000000", "",
          "00000000000000000000000000000000",
          "0388dace60b6a392f328c2b971b2fe78",
          "ab6e47d42cec13bdf53a67b21257bddf" },
        { "SP800-38D AES-128 TC3", 0,
          "feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888", "",
          "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
          "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
          "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
          "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
          "4d5c2af327cd64a62cf35abd2ba6fab4" },
        { "SP800-38D AES-128 TC4", 0,
          "feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888",
          "feedfacedeadbeeffeedfacedeadbeefabaddad2",
          "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
          "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
          "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
          "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
          "5bc94fbc3221a5db94fae95ae7121a47" },
        { "SP800-38D AES-128 TC5 (8B IV)", 0,
          "feffe9928665731c6d6a8f9467308308", "cafebabefacedbad",
          "feedfacedeadbeeffeedfacedeadbeefabaddad2",
          "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
          "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
          "61353b4c2806934a777ff51fa22a4755699b2a714fcdc6f83766e5f97b6c7423"
          "73806900e49f24b22b097544d4896b424989b5e1ebac0f07c23f4598",
          "3612d2e79e3b0785561be14aaca2fccb" },
        { "SP800-38D AES-128 TC6 (60B IV)", 0,
          "feffe9928665731c6d6a8f9467308308",
          "9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728"
          "c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b",
          "feedfacedeadbeeffeedfacedeadbeefabaddad2",
          "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
          "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
          "8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cca7e2ca7"
          "01e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034c34aee5",
          "619cc5aefffe0bfa462af43c1699d050" },
        { "SP800-38D AES-256 TC13", 1,
          "0000000000000000000000000000000000000000000000000000000000000000",
          "000000000000000000000000", "", "", "",
          "530f8afbc74536b9a963b4f1c4cb738b" },
        { "SP800-38D AES-256 TC14", 1,
          "0000000000000000000000000000000000000000000000000000000000000000",
          "000000000000000000000000", "",
          "00000000000000000000000000000000",
          "cea7403d4d606b6e074ec5d3baf39d18",
          "d0d1c8a799996bf0265b98b5d48ab919" },
        { "SP800-38D AES-256 TC15", 1,
          "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
          "cafebabefacedbaddecaf888", "",
          "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
          "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
          "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
          "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
          "b094dac5d93471bdec1a502270e3cc6c" },
        { "SP800-38D AES-256 TC16", 1,
          "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
          "cafebabefacedbaddecaf888",
          "feedfacedeadbeeffeedfacedeadbeefabaddad2",
          "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
          "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
          "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
          "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
          "76fc6ece0f4e1768cddf8853bb2d551b" },
        { "SP800-38D AES-256 TC17 (8B IV)", 1,
          "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
          "cafebabefacedbad",
          "feedfacedeadbeeffeedfacedeadbeefabaddad2",
          "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
          "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
          "c3762df1ca787d32ae47c13bf19844cbaf1ae14d0b976afac52ff7d79bba9de0"
          "feb582d33934a4f0954cc2363bc73f7862ac430e64abe499f47c9b1f",
          "3a337dbf46a792c45e454913fe2ea8f2" },
        { "SP800-38D AES-256 TC18 (60B IV)", 1,
          "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
          "9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728"
          "c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b",
          "feedfacedeadbeeffeedfacedeadbeefabaddad2",
          "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
          "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
          "5a8def2f0c9e53f1f75d7853659e2a20eeb2b22aafde6419a058ab4f6f746bf4"
          "0fc0c3b780f244452da3ebf1c5d82cdea2418997200ef82e44ae7e3f",
          "a44a8266ee1c8eb0c8b5d4cf5ae9f19a" },
    };

    for (size_t i = 0; i < sizeof(vecs) / sizeof(vecs[0]); i++) {
        uint8_t key[32], iv[64], aad[64], pt[64], exp_ct[64], exp_tag[16], ct[64], tag[16], dec[64];
        size_t klen = parse_hex(vecs[i].key, key, 32);
        size_t ivlen = parse_hex(vecs[i].iv, iv, 64);
        size_t aadlen = parse_hex(vecs[i].aad, aad, 64);
        size_t ptlen = parse_hex(vecs[i].pt, pt, 64);
        size_t ctlen = parse_hex(vecs[i].ct, exp_ct, 64);
        parse_hex(vecs[i].tag, exp_tag, 16);
        if (ctlen != ptlen) return 1;

        int32_t rc = vecs[i].is256
            ? rhn_aes256_gcm_seal(key, klen, iv, ivlen, aad, aadlen, pt, ptlen, ct, ptlen, tag, 16)
            : rhn_aes128_gcm_seal(key, klen, iv, ivlen, aad, aadlen, pt, ptlen, ct, ptlen, tag, 16);
        if (rc != 0) return 1;
        if (expect_eq(vecs[i].name, ct, exp_ct, ptlen)) return 1;
        if (expect_eq(vecs[i].name, tag, exp_tag, 16)) return 1;

        memset(dec, 0xAA, sizeof(dec));
        rc = vecs[i].is256
            ? rhn_aes256_gcm_open(key, klen, iv, ivlen, aad, aadlen, ct, ptlen, tag, 16, dec, ptlen)
            : rhn_aes128_gcm_open(key, klen, iv, ivlen, aad, aadlen, ct, ptlen, tag, 16, dec, ptlen);
        if (rc != 0) return 1;
        if (expect_eq(vecs[i].name, dec, pt, ptlen)) return 1;

        // Adversarial tag bit-flip -> -2 AND fail-closed zeroization of `dec`
        uint8_t bad_tag[16];
        memcpy(bad_tag, tag, 16);
        bad_tag[i % 16] ^= (uint8_t)(1u << (i % 8));
        memset(dec, 0x5A, ptlen);
        rc = vecs[i].is256
            ? rhn_aes256_gcm_open(key, klen, iv, ivlen, aad, aadlen, ct, ptlen, bad_tag, 16, dec, ptlen)
            : rhn_aes128_gcm_open(key, klen, iv, ivlen, aad, aadlen, ct, ptlen, bad_tag, 16, dec, ptlen);
        if (rc != -2) return 1;
        if (expect_all_zero("AES-GCM auth fail zeroize", dec, ptlen)) return 1;

        // Adversarial ciphertext bit-flip (when non-empty)
        if (ptlen > 0) {
            uint8_t bad_ct[64];
            memcpy(bad_ct, ct, ptlen);
            bad_ct[ptlen - 1] ^= 0x01;
            memset(dec, 0xA5, ptlen);
            rc = vecs[i].is256
                ? rhn_aes256_gcm_open(key, klen, iv, ivlen, aad, aadlen, bad_ct, ptlen, tag, 16, dec, ptlen)
                : rhn_aes128_gcm_open(key, klen, iv, ivlen, aad, aadlen, bad_ct, ptlen, tag, 16, dec, ptlen);
            if (rc != -2) return 1;
            if (expect_all_zero("AES-GCM ct flip zeroize", dec, ptlen)) return 1;
        }
        // Adversarial AAD bit-flip (when non-empty)
        if (aadlen > 0) {
            uint8_t bad_aad[64];
            memcpy(bad_aad, aad, aadlen);
            bad_aad[0] ^= 0x01;
            memset(dec, 0x3C, ptlen);
            rc = vecs[i].is256
                ? rhn_aes256_gcm_open(key, klen, iv, ivlen, bad_aad, aadlen, ct, ptlen, tag, 16, dec, ptlen)
                : rhn_aes128_gcm_open(key, klen, iv, ivlen, bad_aad, aadlen, ct, ptlen, tag, 16, dec, ptlen);
            if (rc != -2) return 1;
            if (expect_all_zero("AES-GCM aad flip zeroize", dec, ptlen)) return 1;
        }
        // Adversarial nonce tampering -> -2 AND fail-closed zeroization
        {
            uint8_t bad_iv[64];
            memcpy(bad_iv, iv, ivlen);
            bad_iv[ivlen - 1] ^= 0x01;
            memset(dec, 0x77, ptlen);
            rc = vecs[i].is256
                ? rhn_aes256_gcm_open(key, klen, bad_iv, ivlen, aad, aadlen, ct, ptlen, tag, 16, dec, ptlen)
                : rhn_aes128_gcm_open(key, klen, bad_iv, ivlen, aad, aadlen, ct, ptlen, tag, 16, dec, ptlen);
            if (rc != -2) return 1;
            if (expect_all_zero("AES-GCM nonce flip zeroize", dec, ptlen)) return 1;
        }
    }

    // SP 800-38D J0 32-bit counter wraparound tests (16-byte IVs producing J0 low32 = 0xFFFFFFFF / 0xFFFFFFFA)
    // Exercises wrap across the 8-block (128B) SIMD GCTR loop over 144 bytes (9 blocks).
    {
        static const struct {
            const char *name;
            int is256;
            const char *iv_hex;
            const char *tag_hex;
        } wrap_vecs[] = {
            { "AES-128-GCM J0=0xFFFFFFFF wrap", 0, "a87eafcaa3147a499821cd34f920ab91", "fde7a32ec2de56d95ab4946c46b10000" },
            { "AES-128-GCM J0=0xFFFFFFFA wrap", 0, "068ed66e3e91918a0fb0f392ae8d640a", "136dee2a91d9d1e9c05f2daa2e32ac35" },
            { "AES-256-GCM J0=0xFFFFFFFF wrap", 1, "15316b6dc8251865bf54f98a24e2eb9e", "92d7842ad9ce287d5354796b1c0c85c2" },
            { "AES-256-GCM J0=0xFFFFFFFA wrap", 1, "a9987b0dd8de80c084d8d5d943383db1", "54e02a64237799ca097a087350d4930e" },
        };
        uint8_t key[32], pt[144], ct[144], dec[144], iv[16], tag[16], exp_tag[16], dummy = 0;
        for (int i = 0; i < 32; i++) key[i] = (uint8_t)i;
        for (int i = 0; i < 144; i++) pt[i] = (uint8_t)i;
        for (size_t i = 0; i < sizeof(wrap_vecs) / sizeof(wrap_vecs[0]); i++) {
            parse_hex(wrap_vecs[i].iv_hex, iv, 16);
            parse_hex(wrap_vecs[i].tag_hex, exp_tag, 16);
            int32_t rc = wrap_vecs[i].is256
                ? rhn_aes256_gcm_seal(key, 32, iv, 16, &dummy, 0, pt, 144, ct, 144, tag, 16)
                : rhn_aes128_gcm_seal(key, 16, iv, 16, &dummy, 0, pt, 144, ct, 144, tag, 16);
            if (rc != 0) return 1;
            if (expect_eq(wrap_vecs[i].name, tag, exp_tag, 16)) return 1;
            memset(dec, 0xFF, 144);
            rc = wrap_vecs[i].is256
                ? rhn_aes256_gcm_open(key, 32, iv, 16, &dummy, 0, ct, 144, tag, 16, dec, 144)
                : rhn_aes128_gcm_open(key, 16, iv, 16, &dummy, 0, ct, 144, tag, 16, dec, 144);
            if (rc != 0) return 1;
            if (expect_eq("AES-GCM wrap round-trip", dec, pt, 144)) return 1;
        }
    }

    // Wrong-length rejection + fail-closed plaintext zeroization on -1 open error
    {
        uint8_t k[32] = {0}, iv[12] = {0}, aad[4] = {0}, pt[16], ct[16] = {0}, tag[16] = {0};
        memset(pt, 0x99, 16);
        if (rhn_aes128_gcm_seal(k, 16, iv, 0, aad, 4, pt, 16, ct, 16, tag, 16) != -1) return 1;
        if (rhn_aes256_gcm_seal(k, 32, iv, 0, aad, 4, pt, 16, ct, 16, tag, 16) != -1) return 1;
        if (rhn_aes128_gcm_seal(k, 32, iv, 12, aad, 4, pt, 16, ct, 16, tag, 16) != -1) return 1;
        if (rhn_aes256_gcm_seal(k, 16, iv, 12, aad, 4, pt, 16, ct, 16, tag, 16) != -1) return 1;
        if (rhn_aes128_gcm_seal(k, 16, iv, 12, aad, 4, pt, 16, ct, 15, tag, 16) != -1) return 1;
        if (rhn_aes128_gcm_seal(k, 16, iv, 12, aad, 4, pt, 16, ct, 16, tag, 12) != -1) return 1;
        if (rhn_aes128_gcm_open(k, 16, iv, 0, aad, 4, ct, 16, tag, 16, pt, 16) != -1) return 1;
        if (expect_all_zero("aes128_gcm_open -1 zeroize", pt, 16)) return 1;
        memset(pt, 0x88, 16);
        if (rhn_aes256_gcm_open(k, 31, iv, 12, aad, 4, ct, 16, tag, 16, pt, 16) != -1) return 1;
        if (expect_all_zero("aes256_gcm_open -1 zeroize", pt, 16)) return 1;
    }

    printf("PASS: FIPS 197 (App C.1/C.3) & NIST SP 800-38D AES-128/256-GCM (TC1-6, TC13-18, J0 counter wraps) + fail-closed zeroize\n");
    return 0;
}

#ifdef WITH_OPENSSL
static int test_aes_gcm_vs_openssl(void) {
    const size_t max_len = 65536;
    uint8_t *pt = (uint8_t *)malloc(max_len);
    uint8_t *ct_rhn = (uint8_t *)malloc(max_len);
    uint8_t *ct_ossl = (uint8_t *)malloc(max_len);
    uint8_t *dec = (uint8_t *)malloc(max_len);
    uint8_t aad[512], key[32], iv[128], tag_rhn[16], tag_ossl[16];
    if (!pt || !ct_rhn || !ct_ossl || !dec) return 1;

    static const size_t edge_lens[] = {
        0, 1, 15, 16, 17, 31, 32, 63, 64, 65, 127, 128, 129, 191, 192, 255, 256, 257, 512, 1024, 4096, 16384, 65536
    };
    static const size_t iv_lens[] = { 12, 12, 12, 1, 7, 8, 11, 13, 15, 16, 17, 32, 60, 128 };
    const size_t n_edges = sizeof(edge_lens) / sizeof(edge_lens[0]);
    const size_t total = n_edges + 1000;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return 1;

    for (size_t iter = 0; iter < total; iter++) {
        int is256 = (int)(iter & 1u);
        size_t ptlen = (iter < n_edges) ? edge_lens[iter] : (size_t)(xrand() % 4097);
        size_t aadlen = (iter % 5 == 0) ? 0 : (size_t)(xrand() % 300);
        size_t ivlen = (iter % 4 == 0) ? iv_lens[iter % (sizeof(iv_lens)/sizeof(iv_lens[0]))] : 12;
        size_t klen = is256 ? 32 : 16;

        fill_rand(key, klen);
        fill_rand(iv, ivlen);
        fill_rand(aad, aadlen);
        fill_rand(pt, ptlen);

        int32_t rc = is256
            ? rhn_aes256_gcm_seal(key, klen, iv, ivlen, aad, aadlen, pt, ptlen, ct_rhn, ptlen, tag_rhn, 16)
            : rhn_aes128_gcm_seal(key, klen, iv, ivlen, aad, aadlen, pt, ptlen, ct_rhn, ptlen, tag_rhn, 16);
        if (rc != 0) return 1;

        int outl = 0, tmpl = 0;
        const EVP_CIPHER *ciph = is256 ? EVP_aes_256_gcm() : EVP_aes_128_gcm();
        if (EVP_EncryptInit_ex(ctx, ciph, NULL, NULL, NULL) != 1) return 1;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)ivlen, NULL) != 1) return 1;
        if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) != 1) return 1;
        if (aadlen > 0 && EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int)aadlen) != 1) return 1;
        if (ptlen > 0 && EVP_EncryptUpdate(ctx, ct_ossl, &outl, pt, (int)ptlen) != 1) return 1;
        if (EVP_EncryptFinal_ex(ctx, ct_ossl + outl, &tmpl) != 1) return 1;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag_ossl) != 1) return 1;

        if (expect_eq("AES-GCM CT vs OpenSSL", ct_rhn, ct_ossl, ptlen)) return 1;
        if (expect_eq("AES-GCM tag vs OpenSSL", tag_rhn, tag_ossl, 16)) return 1;

        rc = is256
            ? rhn_aes256_gcm_open(key, klen, iv, ivlen, aad, aadlen, ct_ossl, ptlen, tag_ossl, 16, dec, ptlen)
            : rhn_aes128_gcm_open(key, klen, iv, ivlen, aad, aadlen, ct_ossl, ptlen, tag_ossl, 16, dec, ptlen);
        if (rc != 0) return 1;
        if (expect_eq("AES-GCM open round-trip", dec, pt, ptlen)) return 1;
    }

    EVP_CIPHER_CTX_free(ctx);
    free(pt); free(ct_rhn); free(ct_ossl); free(dec);
    printf("PASS: AES-128-GCM & AES-256-GCM differential vs OpenSSL (%zu cases, 0..65536 B, 96-bit & arbitrary IVs)\n", total);
    return 0;
}
#endif

// ============================================================================
// 3. RFC 7748 X25519 + Low-Order Points + OpenSSL Differential Fuzzing
// ============================================================================

static int test_rfc7748_x25519(void) {
    // §5.2 Vector 1 & Vector 2
    {
        uint8_t k[32], u[32], exp[32], out[32];
        parse_hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", k, 32);
        parse_hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", u, 32);
        parse_hex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", exp, 32);
        if (rhn_x25519(k, 32, u, 32, out, 32) != 0) return 1;
        if (expect_eq("RFC 7748 §5.2 #1", out, exp, 32)) return 1;

        // Also test MSB masking: setting bit 255 of u must yield the exact same shared secret!
        u[31] |= 0x80;
        if (rhn_x25519(k, 32, u, 32, out, 32) != 0) return 1;
        if (expect_eq("RFC 7748 §5.2 #1 (MSB=1)", out, exp, 32)) return 1;

        parse_hex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d", k, 32);
        parse_hex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493", u, 32);
        parse_hex("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957", exp, 32);
        if (rhn_x25519(k, 32, u, 32, out, 32) != 0) return 1;
        if (expect_eq("RFC 7748 §5.2 #2", out, exp, 32)) return 1;
    }

    // §5.2 Iterated test vector (1 and 1,000 iterations starting at k = u = 9)
    {
        uint8_t k[32] = {9}, u[32] = {9}, out[32], exp1[32], exp1000[32];
        parse_hex("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079", exp1, 32);
        parse_hex("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51", exp1000, 32);
        for (int it = 1; it <= 1000; it++) {
            if (rhn_x25519(k, 32, u, 32, out, 32) != 0) return 1;
            memcpy(u, k, 32);
            memcpy(k, out, 32);
            if (it == 1 && expect_eq("RFC 7748 §5.2 iter=1", k, exp1, 32)) return 1;
            if (it == 1000 && expect_eq("RFC 7748 §5.2 iter=1000", k, exp1000, 32)) return 1;
        }
    }

    // §6.1 Alice / Bob Diffie-Hellman
    {
        uint8_t a_sk[32], b_sk[32], a_pk[32], b_pk[32], exp_apk[32], exp_bpk[32], exp_sh[32], sh1[32], sh2[32];
        parse_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", a_sk, 32);
        parse_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", b_sk, 32);
        parse_hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", exp_apk, 32);
        parse_hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", exp_bpk, 32);
        parse_hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", exp_sh, 32);
        if (rhn_x25519_basepoint(a_sk, 32, a_pk, 32) != 0) return 1;
        if (rhn_x25519_basepoint(b_sk, 32, b_pk, 32) != 0) return 1;
        if (expect_eq("RFC 7748 §6.1 Alice PK", a_pk, exp_apk, 32)) return 1;
        if (expect_eq("RFC 7748 §6.1 Bob PK", b_pk, exp_bpk, 32)) return 1;
        if (rhn_x25519(a_sk, 32, b_pk, 32, sh1, 32) != 0) return 1;
        if (rhn_x25519(b_sk, 32, a_pk, 32, sh2, 32) != 0) return 1;
        if (expect_eq("RFC 7748 §6.1 Alice shared", sh1, exp_sh, 32)) return 1;
        if (expect_eq("RFC 7748 §6.1 Bob shared", sh2, exp_sh, 32)) return 1;
    }

    // Wycheproof-style 13 low-order / non-canonical small-order Curve25519 u-coordinates
    // MUST return ERR_LOW_ORDER (-4) and output all-zero shared secret!
    {
        static const char *low_order_hex[] = {
            "0000000000000000000000000000000000000000000000000000000000000000", // 0
            "0100000000000000000000000000000000000000000000000000000000000000", // 1
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", // order 8 (1)
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157", // order 8 (2)
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p - 1
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p (== 0 mod p)
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p + 1 (== 1 mod p)
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880", // order 8 (1) | MSB
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7", // order 8 (2) | MSB
            "0000000000000000000000000000000000000000000000000000000000000080", // 0 + MSB
            "0100000000000000000000000000000000000000000000000000000000000080", // 1 + MSB
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", // p - 1 + MSB
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", // p + MSB
        };
        uint8_t sk[32], u[32], shared[32];
        parse_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", sk, 32);
        for (size_t i = 0; i < sizeof(low_order_hex) / sizeof(low_order_hex[0]); i++) {
            parse_hex(low_order_hex[i], u, 32);
            memset(shared, 0xCC, 32);
            if (rhn_x25519(sk, 32, u, 32, shared, 32) != -4) {
                fprintf(stderr, "FAIL: X25519 did not return -4 on low-order point #%zu\n", i);
                return 1;
            }
            if (expect_all_zero("X25519 low-order zero output", shared, 32)) return 1;
        }
        // Invalid lengths -> -1
        if (rhn_x25519(sk, 31, u, 32, shared, 32) != -1) return 1;
        if (rhn_x25519(sk, 32, u, 33, shared, 32) != -1) return 1;
        if (rhn_x25519_basepoint(sk, 32, shared, 31) != -1) return 1;
    }

    printf("PASS: RFC 7748 X25519 (§5.2 #1/#2/iter=1/iter=1000, §6.1 Alice/Bob, 13 low-order points)\n");
    return 0;
}

#ifdef WITH_OPENSSL
static int test_x25519_vs_openssl(void) {
    const size_t cases = 300;
    for (size_t i = 0; i < cases; i++) {
        uint8_t ska[32], skb[32], pka_r[32], pkb_r[32], pka_o[32], pkb_o[32], sh_r[32], sh_o[32];
        fill_rand(ska, 32);
        fill_rand(skb, 32);

        if (rhn_x25519_basepoint(ska, 32, pka_r, 32) != 0) return 1;
        if (rhn_x25519_basepoint(skb, 32, pkb_r, 32) != 0) return 1;
        if (rhn_x25519(ska, 32, pkb_r, 32, sh_r, 32) != 0) return 1;

        EVP_PKEY *ea = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, ska, 32);
        EVP_PKEY *eb = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, skb, 32);
        if (!ea || !eb) return 1;
        size_t len = 32;
        if (EVP_PKEY_get_raw_public_key(ea, pka_o, &len) != 1 || len != 32) return 1;
        len = 32;
        if (EVP_PKEY_get_raw_public_key(eb, pkb_o, &len) != 1 || len != 32) return 1;
        if (expect_eq("X25519 PK A vs OpenSSL", pka_r, pka_o, 32)) return 1;
        if (expect_eq("X25519 PK B vs OpenSSL", pkb_r, pkb_o, 32)) return 1;

        EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new(ea, NULL);
        if (!pctx) return 1;
        len = 32;
        if (EVP_PKEY_derive_init(pctx) != 1 || EVP_PKEY_derive_set_peer(pctx, eb) != 1 ||
            EVP_PKEY_derive(pctx, sh_o, &len) != 1 || len != 32) return 1;
        if (expect_eq("X25519 shared vs OpenSSL", sh_r, sh_o, 32)) return 1;

        EVP_PKEY_CTX_free(pctx);
        EVP_PKEY_free(ea);
        EVP_PKEY_free(eb);
    }
    printf("PASS: X25519 differential vs OpenSSL (%zu randomized DH exchanges)\n", cases);
    return 0;
}
#endif

// ============================================================================
// 4. RFC 8032 Ed25519 + Wycheproof Adversarial + OpenSSL Differential Fuzzing
// ============================================================================

static int test_rfc8032_ed25519_and_wycheproof(void) {
    // RFC 8032 §7.1 official test vectors (TEST 1, TEST 2, TEST 3, TEST SHA(abc))
    static const struct {
        const char *name;
        const char *seed;
        const char *pk;
        const char *msg;
        const char *sig;
    } vecs[] = {
        { "RFC 8032 TEST 1 (empty)",
          "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
          "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
          "",
          "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
          "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b" },
        { "RFC 8032 TEST 2 (1B)",
          "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
          "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
          "72",
          "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
          "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00" },
        { "RFC 8032 TEST 3 (2B)",
          "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
          "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
          "af82",
          "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
          "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a" },
        { "RFC 8032 TEST SHA(abc)",
          "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
          "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
          "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
          "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
          "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589"
          "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704" },
    };

    uint8_t good_pk[32], good_sig[64], good_msg[2];
    for (size_t i = 0; i < sizeof(vecs) / sizeof(vecs[0]); i++) {
        uint8_t seed[32], exp_pk[32], exp_sig[64], msg[128], pk[32], sk[64], sig[64];
        parse_hex(vecs[i].seed, seed, 32);
        parse_hex(vecs[i].pk, exp_pk, 32);
        size_t mlen = parse_hex(vecs[i].msg, msg, 128);
        parse_hex(vecs[i].sig, exp_sig, 64);

        if (rhn_ed25519_keypair(seed, 32, pk, 32, sk, 64) != 0) return 1;
        if (expect_eq(vecs[i].name, pk, exp_pk, 32)) return 1;
        if (expect_eq("Ed25519 sk seed prefix", sk, seed, 32)) return 1;
        if (expect_eq("Ed25519 sk pk suffix", sk + 32, exp_pk, 32)) return 1;

        if (rhn_ed25519_sign(seed, 32, msg, mlen, sig, 64) != 0) return 1;
        if (expect_eq(vecs[i].name, sig, exp_sig, 64)) return 1;
        if (rhn_ed25519_verify(pk, 32, msg, mlen, sig, 64) != 0) return 1;

        // Flip every byte of signature (0..63) and verify rejection
        if (i == 0) {
            for (size_t b = 0; b < 64; b++) {
                uint8_t bad_sig[64];
                memcpy(bad_sig, sig, 64);
                bad_sig[b] ^= 0x01;
                if (rhn_ed25519_verify(pk, 32, msg, mlen, bad_sig, 64) != -2) return 1;
            }
        } else {
            uint8_t bad_sig[64];
            memcpy(bad_sig, sig, 64);
            bad_sig[i] ^= 0x01;
            if (rhn_ed25519_verify(pk, 32, msg, mlen, bad_sig, 64) != -2) return 1;
            memcpy(bad_sig, sig, 64);
            bad_sig[32 + i] ^= 0x01;
            if (rhn_ed25519_verify(pk, 32, msg, mlen, bad_sig, 64) != -2) return 1;
        }

        if (i == 2) {
            memcpy(good_pk, pk, 32);
            memcpy(good_sig, sig, 64);
            memcpy(good_msg, msg, 2);
        }
    }

    // Wycheproof-style adversarial & isolating Ed25519 verification tests:
    // 1. Non-canonical S >= L (S = L, S = L+1, S = S_valid + L, S = 2^256 - 1)
    {
        static const uint8_t L_bytes[32] = {
            0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
            0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10
        };
        uint8_t mal_sig[64];
        // S = S_valid + L (classic signature malleability!)
        memcpy(mal_sig, good_sig, 64);
        uint16_t carry = 0;
        for (int b = 0; b < 32; b++) {
            uint16_t s = (uint16_t)mal_sig[32 + b] + (uint16_t)L_bytes[b] + carry;
            mal_sig[32 + b] = (uint8_t)(s & 0xffu);
            carry = s >> 8;
        }
        if (rhn_ed25519_verify(good_pk, 32, good_msg, 2, mal_sig, 64) != -2) {
            fprintf(stderr, "FAIL: Ed25519 accepted malleable S + L!\n");
            return 1;
        }
        // S == L exactly and S == L + 1
        memcpy(mal_sig, good_sig, 32);
        memcpy(mal_sig + 32, L_bytes, 32);
        if (rhn_ed25519_verify(good_pk, 32, good_msg, 2, mal_sig, 64) != -2) return 1;
        mal_sig[32] = 0xee; // L + 1
        if (rhn_ed25519_verify(good_pk, 32, good_msg, 2, mal_sig, 64) != -2) return 1;
        // S == 0xFF...FF
        memset(mal_sig + 32, 0xff, 32);
        if (rhn_ed25519_verify(good_pk, 32, good_msg, 2, mal_sig, 64) != -2) return 1;
    }

    // 2. Isolating vectors for ALL 8 small-order / torsion public keys:
    //    Each message byte satisfies k = SHA-512(R_id || A || m) mod L == 0 (mod 8), so
    //    [0]B == R_id + [k]A WOULD HOLD if the small-order public-key check were omitted!
    {
        static const struct { const char *pk_hex; uint8_t msg_byte; } torsion_vecs[8] = {
            { "0000000000000000000000000000000000000000000000000000000000000000", 0x04 },
            { "0000000000000000000000000000000000000000000000000000000000000080", 0x07 },
            { "0100000000000000000000000000000000000000000000000000000000000000", 0x06 },
            { "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", 0x08 },
            { "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85", 0x02 },
            { "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", 0x0d },
            { "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", 0x00 },
            { "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", 0x01 },
        };
        uint8_t pk_t[32], sig_id[64] = {0};
        sig_id[0] = 1; // R = (0, 1) identity, S = 0
        for (int i = 0; i < 8; i++) {
            parse_hex(torsion_vecs[i].pk_hex, pk_t, 32);
            if (rhn_ed25519_verify(pk_t, 32, &torsion_vecs[i].msg_byte, 1, sig_id, 64) != -2) {
                fprintf(stderr, "FAIL: Ed25519 accepted isolating small-order public key #%d!\n", i);
                return 1;
            }
        }
    }

    // 3. Isolating strict-verification vectors on TEST 3 (each would pass if its check were deleted):
    //    (a) R+T cofactored malleability (passes [8][S]B == [8]R + [8][k]A, rejected by strict [S]B == R + [k]A)
    //    (b) Non-canonical R with y = p + 1 and algebraically valid S (isolates y >= p rejection)
    //    (c) Non-canonical R with x = 0, sign = 1 (-0) and algebraically valid S (isolates -0 rejection)
    //    (d) Small-order R = identity with algebraically valid S = k*s mod L (isolates small-order R rejection)
    {
        static const char *isolating_sigs[4] = {
            "430b864a8788e314036e5f3436ee53c9d299b2224cd7aca53f8d9334779689a8"
            "864f6d5705daeb1594cebb52ac7d70f656526fcb656e91d9e8ee681b695b070b", // R + T
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
            "620ae1280170f1ff1b92660606e73b8834b78fac04b1f3d6e438a19ae49b220f", // y = p + 1
            "0100000000000000000000000000000000000000000000000000000000000080"
            "1808450be2d3a8564655d9ab6b7d251e87f1272b4ba03f8caabdc1422c12e70a", // -0
            "0100000000000000000000000000000000000000000000000000000000000000"
            "89653588ead4771e2326253c8cc167ed5f891f0c238314c9d136bb6e54f2f206", // small-order R = id
        };
        uint8_t iso_sig[64];
        for (int i = 0; i < 4; i++) {
            parse_hex(isolating_sigs[i], iso_sig, 64);
            if (rhn_ed25519_verify(good_pk, 32, good_msg, 2, iso_sig, 64) != -2) {
                fprintf(stderr, "FAIL: Ed25519 accepted isolating strict-check vector #%d!\n", i);
                return 1;
            }
        }
    }

    // 4. Non-canonical y >= p and -0 in pk, plus invalid lengths -> -1
    {
        uint8_t bad_pt[32], bad_sig[64];
        memset(bad_pt, 0xff, 32); bad_pt[0] = 0xed; bad_pt[31] = 0x7f; // y = p
        if (rhn_ed25519_verify(bad_pt, 32, good_msg, 2, good_sig, 64) != -2) return 1;
        memset(bad_pt, 0, 32); bad_pt[0] = 1; bad_pt[31] = 0x80; // y = 1, sign = 1 (-0)
        if (rhn_ed25519_verify(bad_pt, 32, good_msg, 2, good_sig, 64) != -2) return 1;
        memset(bad_pt, 0xff, 32); bad_pt[0] = 0xec; bad_pt[31] = 0xff; // y = p-1, sign = 1 (-0)
        if (rhn_ed25519_verify(bad_pt, 32, good_msg, 2, good_sig, 64) != -2) return 1;

        if (rhn_ed25519_public_key(good_pk, 31, bad_pt, 32) != -1) return 1;
        if (rhn_ed25519_sign(good_pk, 32, good_msg, 2, bad_sig, 63) != -1) return 1;
        if (rhn_ed25519_verify(good_pk, 31, good_msg, 2, good_sig, 64) != -1) return 1;
        if (rhn_ed25519_verify(good_pk, 32, good_msg, 2, good_sig, 65) != -1) return 1;
    }

    printf("PASS: RFC 8032 Ed25519 (§7.1 TEST 1/2/3/SHA(abc)) + isolating strict checks (S>=L, 8 torsion keys, R+T, y>=p, -0, small-order R)\n");
    return 0;
}

#ifdef WITH_OPENSSL
static int test_ed25519_vs_openssl(void) {
    uint8_t *msg = (uint8_t *)malloc(8192);
    if (!msg) return 1;
    const size_t cases = 200;

    for (size_t i = 0; i < cases; i++) {
        uint8_t seed[32], pk_r[32], pk_o[32], sig_r[64], sig_o[64];
        size_t mlen = (i == 0) ? 0 : (i == 1) ? 1 : (i == 2) ? 128 : (size_t)(xrand() % 2049);
        fill_rand(seed, 32);
        fill_rand(msg, mlen);

        if (rhn_ed25519_public_key(seed, 32, pk_r, 32) != 0) return 1;
        if (rhn_ed25519_sign(seed, 32, msg, mlen, sig_r, 64) != 0) return 1;

        EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, 32);
        if (!pkey) return 1;
        size_t pklen = 32;
        if (EVP_PKEY_get_raw_public_key(pkey, pk_o, &pklen) != 1 || pklen != 32) return 1;
        if (expect_eq("Ed25519 PK vs OpenSSL", pk_r, pk_o, 32)) return 1;

        EVP_MD_CTX *mctx = EVP_MD_CTX_new();
        size_t siglen = 64;
        if (EVP_DigestSignInit(mctx, NULL, NULL, NULL, pkey) != 1 ||
            EVP_DigestSign(mctx, sig_o, &siglen, msg, mlen) != 1 || siglen != 64) return 1;
        if (expect_eq("Ed25519 Sig vs OpenSSL", sig_r, sig_o, 64)) return 1;

        // Cross-verify: Rhenium verifies OpenSSL sig, OpenSSL verifies Rhenium sig
        if (rhn_ed25519_verify(pk_o, 32, msg, mlen, sig_o, 64) != 0) return 1;
        if (EVP_DigestVerifyInit(mctx, NULL, NULL, NULL, pkey) != 1 ||
            EVP_DigestVerify(mctx, sig_r, 64, msg, mlen) != 1) return 1;

        // Mutated message rejected by both
        if (mlen > 0) {
            msg[mlen / 2] ^= 0x01;
            if (rhn_ed25519_verify(pk_r, 32, msg, mlen, sig_r, 64) != -2) return 1;
        }

        EVP_MD_CTX_free(mctx);
        EVP_PKEY_free(pkey);
    }

    free(msg);
    printf("PASS: Ed25519 differential vs OpenSSL (%zu randomized keypairs/signatures, bit-exact cross-verify)\n", cases);
    return 0;
}
#endif

// ============================================================================
// 5. `--checked-exports` Boundary Wrapper Tests across ALL 4 New Modules
// ============================================================================

static int test_modern_checked_exports(void) {
    uint8_t key[32] = {7}, nonce[12] = {3}, aad[8] = {1}, pt[32] = {9}, ct[32] = {0}, tag[16] = {0}, dec[32] = {0};
    uint8_t d64[64] = {0}, pk[32] = {0}, sig[64] = {0}, sh[32] = {0};
    int32_t rc = -99;

    // 1. SHA-512 / SHA-384 / HMAC / HKDF checked exports
    if (rhn_sha512_checked(pt, 32, d64, 64, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_sha384_checked(pt, 32, d64, 48, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_hmac_sha512_checked(key, 32, pt, 32, d64, 64, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_hmac_sha512_verify_checked(key, 32, pt, 32, d64, 64, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_hmac_sha384_checked(key, 32, pt, 32, d64, 48, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_hmac_sha384_verify_checked(key, 32, pt, 32, d64, 48, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_sha512_checked(pt, 32, pt, 32, &rc) != RHENIUM_CHECKED_ERR_OVERLAP) return 1;
    if (rhn_sha512_init_checked(NULL) != RHENIUM_CHECKED_ERR_NULL_POINTER) return 1;
    {
        _Alignas(16) uint8_t raw[sizeof(Sha512State) + 16];
        Sha512State *misaligned = (Sha512State *)(uintptr_t)(raw + 1);
        if (rhn_sha512_init_checked(misaligned) != RHENIUM_CHECKED_ERR_MISALIGNED) return 1;
    }
    if (rhn_hkdf_sha256_extract_checked(aad, 8, key, 32, dec, 32, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_hkdf_sha256_expand_checked(dec, 32, nonce, 12, ct, 32, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_hkdf_sha256_checked(aad, 8, key, 32, nonce, 12, dec, 32, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_hkdf_sha512_extract_checked(aad, 8, key, 32, d64, 64, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_hkdf_sha512_expand_checked(d64, 64, nonce, 12, ct, 32, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_hkdf_sha512_checked(aad, 8, key, 32, nonce, 12, d64, 64, NULL) != RHENIUM_CHECKED_ERR_NULL_POINTER) return 1;

    // 2. AES-GCM checked exports (OK, auth fail -2 + zeroize, overlap, NULL, size overflow)
    if (rhn_aes256_gcm_seal_checked(key, 32, nonce, 12, aad, 8, pt, 32, ct, 32, tag, 16, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_aes256_gcm_seal_checked(key, 32, nonce, 12, aad, 8, pt, 32, pt, 32, tag, 16, &rc) != RHENIUM_CHECKED_ERR_OVERLAP) return 1;
    if (rhn_aes256_gcm_seal_checked(NULL, 32, nonce, 12, aad, 8, pt, 32, ct, 32, tag, 16, &rc) != RHENIUM_CHECKED_ERR_NULL_POINTER) return 1;
    if (rhn_aes128_gcm_seal_checked(key, 16, nonce, 12, aad, 8, pt, SIZE_MAX, ct, SIZE_MAX, tag, 16, &rc) != RHENIUM_CHECKED_ERR_SIZE_OVERFLOW) return 1;
    {
        uint8_t bad_tag[16];
        memcpy(bad_tag, tag, 16); bad_tag[0] ^= 1;
        memset(dec, 0xEE, 32);
        if (rhn_aes256_gcm_open_checked(key, 32, nonce, 12, aad, 8, ct, 32, bad_tag, 16, dec, 32, &rc) != RHENIUM_CHECKED_OK || rc != -2) return 1;
        if (expect_all_zero("aes256_gcm_open_checked zeroize", dec, 32)) return 1;
    }

    // 3. X25519 checked exports (OK, low-order -4, overlap, NULL)
    if (rhn_x25519_basepoint_checked(key, 32, pk, 32, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_x25519_checked(key, 32, pk, 32, sh, 32, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    {
        uint8_t zero_pk[32] = {0};
        if (rhn_x25519_checked(key, 32, zero_pk, 32, sh, 32, &rc) != RHENIUM_CHECKED_OK || rc != -4) return 1;
    }
    if (rhn_x25519_checked(key, 32, pk, 32, key, 32, &rc) != RHENIUM_CHECKED_ERR_OVERLAP) return 1;
    if (rhn_x25519_checked(NULL, 32, pk, 32, sh, 32, &rc) != RHENIUM_CHECKED_ERR_NULL_POINTER) return 1;

    // 4. Ed25519 checked exports (OK, auth fail -2, overlap, NULL)
    if (rhn_ed25519_public_key_checked(key, 32, pk, 32, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_ed25519_sign_checked(key, 32, pt, 32, sig, 64, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_ed25519_verify_checked(pk, 32, pt, 32, sig, 64, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    sig[0] ^= 1;
    if (rhn_ed25519_verify_checked(pk, 32, pt, 32, sig, 64, &rc) != RHENIUM_CHECKED_OK || rc != -2) return 1;
    if (rhn_ed25519_sign_checked(key, 32, pt, 32, key, 32, &rc) != RHENIUM_CHECKED_ERR_OVERLAP) return 1;
    if (rhn_ed25519_verify_checked(NULL, 32, pt, 32, sig, 64, &rc) != RHENIUM_CHECKED_ERR_NULL_POINTER) return 1;

    // 5. Regression: read-only input slice aliasing across sha512/hkdf/aes_block/x25519
    if (rhn_hmac_sha512_checked(key, 32, key, 32, d64, 64, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_hmac_sha512_verify_checked(key, 32, key, 32, d64, 64, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_hmac_sha384_checked(key, 32, key, 32, d64, 48, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_hmac_sha384_verify_checked(key, 32, key, 32, d64, 48, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_hkdf_sha256_extract_checked(key, 16, key, 16, dec, 32, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_hkdf_sha256_expand_checked(key, 32, key, 16, ct, 32, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_hkdf_sha256_checked(key, 16, key, 16, key, 16, dec, 32, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_hkdf_sha512_extract_checked(key, 16, key, 16, d64, 64, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_hkdf_sha512_expand_checked(d64, 64, d64, 16, ct, 32, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_hkdf_sha512_checked(key, 16, key, 16, key, 16, d64, 64, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_aes128_encrypt_block_checked(key, 16, key, 16, ct, 16, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_aes256_encrypt_block_checked(key, 32, key, 16, ct, 16, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    if (rhn_x25519_checked(key, 32, key, 32, sh, 32, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
    // Output slice MUST still reject overlap with read-only inputs
    if (rhn_hkdf_sha512_checked(d64, 16, d64, 16, d64, 16, d64, 64, &rc) != RHENIUM_CHECKED_ERR_OVERLAP) return 1;
    if (rhn_hkdf_sha256_checked(dec, 16, dec, 16, dec, 16, dec, 32, &rc) != RHENIUM_CHECKED_ERR_OVERLAP) return 1;
    if (rhn_aes256_encrypt_block_checked(d64, 32, d64, 16, d64, 16, &rc) != RHENIUM_CHECKED_ERR_OVERLAP) return 1;
    if (rhn_x25519_checked(sh, 32, key, 32, sh, 32, &rc) != RHENIUM_CHECKED_ERR_OVERLAP) return 1;

    printf("PASS: --checked-exports boundary wrapper tests across sha512, aes_gcm, x25519, ed25519\n");
    return 0;
}

int main(void) {
    if (test_fips180_4_sha512_sha384()) return 1;
    if (test_rfc4231_hmac_sha384_sha512()) return 1;
    if (test_rfc5869_hkdf()) return 1;
#ifdef WITH_OPENSSL
    if (test_sha512_hmac_hkdf_vs_openssl()) return 1;
#endif

    if (test_aes_gcm_official_and_adversarial()) return 1;
#ifdef WITH_OPENSSL
    if (test_aes_gcm_vs_openssl()) return 1;
#endif

    if (test_rfc7748_x25519()) return 1;
#ifdef WITH_OPENSSL
    if (test_x25519_vs_openssl()) return 1;
#endif

    if (test_rfc8032_ed25519_and_wycheproof()) return 1;
#ifdef WITH_OPENSSL
    if (test_ed25519_vs_openssl()) return 1;
#endif

    if (test_modern_checked_exports()) return 1;
    printf("ALL MODERN CRYPTO TESTS PASSED!\n");
    return 0;
}
