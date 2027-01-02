// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "chacha20_poly1305.h"
#include "sha256.h"
#include "blake3.h"
#include "blake3_official_vectors.h"

#ifdef WITH_OPENSSL
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/opensslv.h>
#endif

static uint64_t g_rng = 0x9e3779b97f4a7c15ULL;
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
// 1. RFC 8439 ChaCha20, Poly1305, and AEAD Official Test Vectors
// ============================================================================

static int test_rfc8439_chacha20_blocks(void) {
    typedef struct {
        const char *name;
        const char *key;
        const char *nonce;
        uint32_t counter;
        const char *expected;
    } BlockVec;

    static const BlockVec vecs[] = {
        {
            "RFC 8439 §2.3.2",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "000000090000004a00000000", 1,
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
            "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
        },
        {
            "RFC 8439 App A.1 #1",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000", 0,
            "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"
            "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586"
        },
        {
            "RFC 8439 App A.1 #2",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000", 1,
            "9f07e7be5551387a98ba977c732d080dcb0f29a048e3656912c6533e32ee7aed"
            "29b721769ce64e43d57133b074d839d531ed1f28510afb45ace10a1f4b794d6f"
        },
        {
            "RFC 8439 App A.1 #3",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "000000000000000000000000", 1,
            "3aeb5224ecf849929b9d828db1ced4dd832025e8018b8160b82284f3c949aa5a"
            "8eca00bbb4a73bdad192b5c42f73f2fd4e273644c8b36125a64addeb006c13a0"
        },
        {
            "RFC 8439 App A.1 #4",
            "00ff000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000", 2,
            "72d54dfbf12ec44b362692df94137f328fea8da73990265ec1bbbea1ae9af0ca"
            "13b25aa26cb4a648cb9b9d1be65b2c0924a66c54d545ec1b7374f4872e99f096"
        },
        {
            "RFC 8439 App A.1 #5",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000002", 0,
            "c2c64d378cd536374ae204b9ef933fcd1a8b2288b3dfa49672ab765b54ee27c7"
            "8a970e0e955c14f3a88e741b97c286f75f8fc299e8148362fa198a39531bed6d"
        },
        {
            "RFC 8439 App A.4 #1 (OTK)",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000", 0,
            "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"
            "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586"
        },
        {
            "RFC 8439 App A.4 #2 (OTK prefix)",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "000000000000000000000002", 0,
            "ecfa254f845f647473d3cb140da9e87606cb33066c447b87bc2666dde3fbb739"
        },
        {
            "RFC 8439 App A.4 #3 (OTK prefix)",
            "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
            "000000000000000000000002", 0,
            "965e3bc6f9ec7ed9560808f4d229f94b137ff275ca9b3fcbdd59deaad23310ae"
        },
    };

    for (size_t i = 0; i < sizeof(vecs) / sizeof(vecs[0]); i++) {
        uint8_t key[32], nonce[12], exp[64], out[64];
        parse_hex(vecs[i].key, key, 32);
        parse_hex(vecs[i].nonce, nonce, 12);
        size_t exp_len = parse_hex(vecs[i].expected, exp, 64);
        if (rhn_chacha20_block(key, 32, vecs[i].counter, nonce, 12, out, 64) != 0) {
            fprintf(stderr, "FAIL [%s]: rhn_chacha20_block returned error\n", vecs[i].name);
            return 1;
        }
        if (expect_eq(vecs[i].name, out, exp, exp_len)) return 1;
    }
    return 0;
}

static int test_rfc8439_chacha20_encrypt(void) {
    // §2.4.2
    {
        uint8_t key[32], nonce[12], exp[114], out[114], rt[114];
        parse_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", key, 32);
        parse_hex("000000000000004a00000000", nonce, 12);
        const char *pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        parse_hex(
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
            "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
            "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
            "5af90bbf74a35be6b40b8eedf2785e42874d", exp, 114);
        if (rhn_chacha20_xor(key, 32, 1, nonce, 12, (const uint8_t *)pt, 114, out, 114) != 0) return 1;
        if (expect_eq("RFC 8439 §2.4.2", out, exp, 114)) return 1;
        if (rhn_chacha20_xor(key, 32, 1, nonce, 12, out, 114, rt, 114) != 0) return 1;
        if (expect_eq("RFC 8439 §2.4.2 decrypt", rt, (const uint8_t *)pt, 114)) return 1;
    }
    // Appendix A.2 #1 (64 zero bytes)
    {
        uint8_t key[32] = {0}, nonce[12] = {0}, pt[64] = {0}, out[64], exp[64];
        parse_hex(
            "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"
            "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586", exp, 64);
        if (rhn_chacha20_xor(key, 32, 0, nonce, 12, pt, 64, out, 64) != 0) return 1;
        if (expect_eq("RFC 8439 App A.2 #1", out, exp, 64)) return 1;
    }
    // Appendix A.2 #2 (375 bytes -> exercises 4-block portable SIMD!)
    {
        uint8_t key[32], nonce[12], exp[375], out[375];
        parse_hex("0000000000000000000000000000000000000000000000000000000000000001", key, 32);
        parse_hex("000000000000000000000002", nonce, 12);
        const char *pt =
            "Any submission to the IETF intended by the Contributor for publication as all or part of an IETF Internet-Draft or RFC and any statement made within the context of an IETF activity is considered an \"IETF Contribution\". Such statements include oral statements in IETF sessions, as well as written and electronic communications made at any time or place, which are addressed to";
        if (strlen(pt) != 375) { fprintf(stderr, "bad A.2 #2 pt len %zu\n", strlen(pt)); return 1; }
        parse_hex(
            "a3fbf07df3fa2fde4f376ca23e82737041605d9f4f4f57bd8cff2c1d4b7955ec"
            "2a97948bd3722915c8f3d337f7d370050e9e96d647b7c39f56e031ca5eb6250d"
            "4042e02785ececfa4b4bb5e8ead0440e20b6e8db09d881a7c6132f420e527950"
            "42bdfa7773d8a9051447b3291ce1411c680465552aa6c405b7764d5e87bea85a"
            "d00f8449ed8f72d0d662ab052691ca66424bc86d2df80ea41f43abf937d3259d"
            "c4b2d0dfb48a6c9139ddd7f76966e928e635553ba76c5c879d7b35d49eb2e62b"
            "0871cdac638939e25e8a1e0ef9d5280fa8ca328b351c3c765989cbcf3daa8b6c"
            "cc3aaf9f3979c92b3720fc88dc95ed84a1be059c6499b9fda236e7e818b04b0b"
            "c39c1e876b193bfe5569753f88128cc08aaa9b63d1a16f80ef2554d7189c411f"
            "5869ca52c5b83fa36ff216b9c1d30062bebcfd2dc5bce0911934fda79a86f6e6"
            "98ced759c3ff9b6477338f3da4f9cd8514ea9982ccafb341b2384dd902f3d1ab"
            "7ac61dd29c6f21ba5b862f3730e37cfdc4fd806c22f221", exp, 375);
        if (rhn_chacha20_xor(key, 32, 1, nonce, 12, (const uint8_t *)pt, 375, out, 375) != 0) return 1;
        if (expect_eq("RFC 8439 App A.2 #2", out, exp, 375)) return 1;
    }
    // Appendix A.2 #3 (127 bytes, ctr=42)
    {
        uint8_t key[32], nonce[12], exp[127], out[127];
        parse_hex("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0", key, 32);
        parse_hex("000000000000000000000002", nonce, 12);
        const char *pt =
            "'Twas brillig, and the slithy toves\n"
            "Did gyre and gimble in the wabe:\n"
            "All mimsy were the borogoves,\n"
            "And the mome raths outgrabe.";
        if (strlen(pt) != 127) { fprintf(stderr, "bad A.2 #3 pt len %zu\n", strlen(pt)); return 1; }
        parse_hex(
            "62e6347f95ed87a45ffae7426f27a1df5fb69110044c0d73118effa95b01e5cf"
            "166d3df2d721caf9b21e5fb14c616871fd84c54f9d65b283196c7fe4f60553eb"
            "f39c6402c42234e32a356b3e764312a61a5532055716ead6962568f87d3f3f77"
            "04c6a8d1bcd1bf4d50d6154b6da731b187b58dfd728afa36757a797ac188d1", exp, 127);
        if (rhn_chacha20_xor(key, 32, 42, nonce, 12, (const uint8_t *)pt, 127, out, 127) != 0) return 1;
        if (expect_eq("RFC 8439 App A.2 #3", out, exp, 127)) return 1;
    }
    return 0;
}

static int check_poly1305_vec(const char *name, const char *key_hex, const uint8_t *msg, size_t msg_len, const char *tag_hex) {
    uint8_t key[32], exp[16], tag[16];
    parse_hex(key_hex, key, 32);
    parse_hex(tag_hex, exp, 16);
    if (rhn_poly1305_mac(key, 32, msg, msg_len, tag, 16) != 0) {
        fprintf(stderr, "FAIL [%s]: rhn_poly1305_mac error\n", name);
        return 1;
    }
    if (expect_eq(name, tag, exp, 16)) return 1;
    if (rhn_poly1305_verify(key, 32, msg, msg_len, exp, 16) != 0) {
        fprintf(stderr, "FAIL [%s]: rhn_poly1305_verify rejected valid tag\n", name);
        return 1;
    }
    uint8_t bad[16];
    memcpy(bad, exp, 16);
    bad[15] ^= 0x01;
    if (rhn_poly1305_verify(key, 32, msg, msg_len, bad, 16) != -2) {
        fprintf(stderr, "FAIL [%s]: rhn_poly1305_verify accepted tampered tag\n", name);
        return 1;
    }
    // Streaming with varied chunk sizes (1, 3, 7, 16, 17).
    const size_t chunks[] = { 1, 3, 7, 15, 16, 17 };
    for (size_t c = 0; c < sizeof(chunks) / sizeof(chunks[0]); c++) {
        Poly1305State st;
        if (rhn_poly1305_init(&st, key, 32) != 0) return 1;
        size_t pos = 0;
        while (pos < msg_len) {
            size_t step = msg_len - pos;
            if (step > chunks[c]) step = chunks[c];
            if (rhn_poly1305_update(&st, msg + pos, step) != 0) return 1;
            pos += step;
        }
        if (rhn_poly1305_final(&st, tag, 16) != 0) return 1;
        if (expect_eq(name, tag, exp, 16)) return 1;
        if (expect_all_zero("poly1305_final zeroize", (const uint8_t *)&st, sizeof(st))) return 1;
    }
    return 0;
}

static int test_rfc8439_poly1305(void) {
    // §2.5.2
    {
        const char *msg = "Cryptographic Forum Research Group";
        if (check_poly1305_vec("RFC 8439 §2.5.2",
            "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
            (const uint8_t *)msg, 34,
            "a8061dc1305136c6c22b8baf0c0127a9")) return 1;
    }
    // Appendix A.3 #1
    {
        uint8_t zeros[64] = {0};
        if (check_poly1305_vec("RFC 8439 App A.3 #1",
            "0000000000000000000000000000000000000000000000000000000000000000",
            zeros, 64, "00000000000000000000000000000000")) return 1;
    }
    // Appendix A.3 #2 & #3
    {
        const char *msg =
            "Any submission to the IETF intended by the Contributor for publication as all or part of an IETF Internet-Draft or RFC and any statement made within the context of an IETF activity is considered an \"IETF Contribution\". Such statements include oral statements in IETF sessions, as well as written and electronic communications made at any time or place, which are addressed to";
        if (check_poly1305_vec("RFC 8439 App A.3 #2",
            "0000000000000000000000000000000036e5f6b5c5e06070f0efca96227a863e",
            (const uint8_t *)msg, 375, "36e5f6b5c5e06070f0efca96227a863e")) return 1;
        if (check_poly1305_vec("RFC 8439 App A.3 #3",
            "36e5f6b5c5e06070f0efca96227a863e00000000000000000000000000000000",
            (const uint8_t *)msg, 375, "f3477e7cd95417af89a6b8794c310cf0")) return 1;
    }
    // Appendix A.3 #4
    {
        const char *msg =
            "'Twas brillig, and the slithy toves\n"
            "Did gyre and gimble in the wabe:\n"
            "All mimsy were the borogoves,\n"
            "And the mome raths outgrabe.";
        if (check_poly1305_vec("RFC 8439 App A.3 #4",
            "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
            (const uint8_t *)msg, 127, "4541669a7eaaee61e708dc7cbcc5eb62")) return 1;
    }
    // Appendix A.3 #5..#11 (critical modular reduction & carry edge cases!)
    {
        uint8_t msg[64];
        size_t n;
        n = parse_hex("ffffffffffffffffffffffffffffffff", msg, 64);
        if (check_poly1305_vec("RFC 8439 App A.3 #5",
            "0200000000000000000000000000000000000000000000000000000000000000",
            msg, n, "03000000000000000000000000000000")) return 1;
        n = parse_hex("02000000000000000000000000000000", msg, 64);
        if (check_poly1305_vec("RFC 8439 App A.3 #6",
            "02000000000000000000000000000000ffffffffffffffffffffffffffffffff",
            msg, n, "03000000000000000000000000000000")) return 1;
        n = parse_hex(
            "ffffffffffffffffffffffffffffffff"
            "f0ffffffffffffffffffffffffffffff"
            "11000000000000000000000000000000", msg, 64);
        if (check_poly1305_vec("RFC 8439 App A.3 #7",
            "0100000000000000000000000000000000000000000000000000000000000000",
            msg, n, "05000000000000000000000000000000")) return 1;
        n = parse_hex(
            "ffffffffffffffffffffffffffffffff"
            "fbfefefefefefefefefefefefefefefe"
            "01010101010101010101010101010101", msg, 64);
        if (check_poly1305_vec("RFC 8439 App A.3 #8 (exact 2^130-5)",
            "0100000000000000000000000000000000000000000000000000000000000000",
            msg, n, "00000000000000000000000000000000")) return 1;
        n = parse_hex("fdffffffffffffffffffffffffffffff", msg, 64);
        if (check_poly1305_vec("RFC 8439 App A.3 #9 (exact 2^130-6)",
            "0200000000000000000000000000000000000000000000000000000000000000",
            msg, n, "faffffffffffffffffffffffffffffff")) return 1;
        n = parse_hex(
            "e33594d7505e43b90000000000000000"
            "3394d7505e4379cd0100000000000000"
            "00000000000000000000000000000000"
            "01000000000000000000000000000000", msg, 64);
        if (check_poly1305_vec("RFC 8439 App A.3 #10 (131-bit intermediate)",
            "0100000000000000040000000000000000000000000000000000000000000000",
            msg, n, "14000000000000005500000000000000")) return 1;
        n = parse_hex(
            "e33594d7505e43b90000000000000000"
            "3394d7505e4379cd0100000000000000"
            "00000000000000000000000000000000", msg, 64);
        if (check_poly1305_vec("RFC 8439 App A.3 #11 (131-bit final)",
            "0100000000000000040000000000000000000000000000000000000000000000",
            msg, n, "13000000000000000000000000000000")) return 1;
    }
    return 0;
}

static int test_rfc8439_aead(void) {
    // §2.8.2
    {
        uint8_t key[32], nonce[12], aad[12], exp_ct[114], exp_tag[16], ct[114], tag[16], pt_out[114];
        parse_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", key, 32);
        parse_hex("070000004041424344454647", nonce, 12);
        parse_hex("50515253c0c1c2c3c4c5c6c7", aad, 12);
        const char *pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        parse_hex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
            "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
            "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
            "3ff4def08e4b7a9de576d26586cec64b6116", exp_ct, 114);
        parse_hex("1ae10b594f09e26a7e902ecbd0600691", exp_tag, 16);

        if (rhn_chacha20_poly1305_seal(key, 32, nonce, 12, aad, 12, (const uint8_t *)pt, 114, ct, 114, tag, 16) != 0) return 1;
        if (expect_eq("RFC 8439 §2.8.2 ct", ct, exp_ct, 114)) return 1;
        if (expect_eq("RFC 8439 §2.8.2 tag", tag, exp_tag, 16)) return 1;

        memset(pt_out, 0xA5, sizeof(pt_out));
        if (rhn_chacha20_poly1305_open(key, 32, nonce, 12, aad, 12, ct, 114, tag, 16, pt_out, 114) != 0) return 1;
        if (expect_eq("RFC 8439 §2.8.2 open", pt_out, (const uint8_t *)pt, 114)) return 1;

        // Tamper every byte of tag, aad, ciphertext -> MUST reject (-2) AND zeroize pt_out!
        for (size_t i = 0; i < 16; i++) {
            uint8_t bad_tag[16];
            memcpy(bad_tag, tag, 16);
            bad_tag[i] ^= 0x80;
            memset(pt_out, 0xA5, sizeof(pt_out));
            if (rhn_chacha20_poly1305_open(key, 32, nonce, 12, aad, 12, ct, 114, bad_tag, 16, pt_out, 114) != -2) return 1;
            if (expect_all_zero("open tampered tag zeroize", pt_out, 114)) return 1;
        }
        for (size_t i = 0; i < 12; i++) {
            uint8_t bad_aad[12];
            memcpy(bad_aad, aad, 12);
            bad_aad[i] ^= 0x01;
            memset(pt_out, 0xA5, sizeof(pt_out));
            if (rhn_chacha20_poly1305_open(key, 32, nonce, 12, bad_aad, 12, ct, 114, tag, 16, pt_out, 114) != -2) return 1;
            if (expect_all_zero("open tampered aad zeroize", pt_out, 114)) return 1;
        }
        for (size_t i = 0; i < 114; i += 19) {
            uint8_t bad_ct[114];
            memcpy(bad_ct, ct, 114);
            bad_ct[i] ^= 0x40;
            memset(pt_out, 0xA5, sizeof(pt_out));
            if (rhn_chacha20_poly1305_open(key, 32, nonce, 12, aad, 12, bad_ct, 114, tag, 16, pt_out, 114) != -2) return 1;
            if (expect_all_zero("open tampered ct zeroize", pt_out, 114)) return 1;
        }
    }
    // Appendix A.5 (265-byte message + 12-byte AAD)
    {
        uint8_t key[32], nonce[12], aad[12], ct[265], tag[16], exp_pt[265], pt_out[265], seal_ct[265], seal_tag[16];
        parse_hex("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0", key, 32);
        parse_hex("000000000102030405060708", nonce, 12);
        parse_hex("f33388860000000000004e91", aad, 12);
        parse_hex("eead9d67890cbb22392336fea1851f38", tag, 16);
        parse_hex(
            "64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb2"
            "4c6cfc18755d43eea09ee94e382d26b0bdb7b73c321b0100d4f03b7f355894cf"
            "332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855"
            "9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4"
            "b9166c767b804d46a59b5216cde7a4e99040c5a40433225ee282a1b0a06c523e"
            "af4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a"
            "0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a10"
            "49e617d91d361094fa68f0ff77987130305beaba2eda04df997b714d6c6f2c29"
            "a6ad5cb4022b02709b", ct, 265);
        parse_hex(
            "496e7465726e65742d4472616674732061726520647261667420646f63756d65"
            "6e74732076616c696420666f722061206d6178696d756d206f6620736978206d"
            "6f6e74687320616e64206d617920626520757064617465642c207265706c6163"
            "65642c206f72206f62736f6c65746564206279206f7468657220646f63756d65"
            "6e747320617420616e792074696d652e20497420697320696e617070726f7072"
            "6961746520746f2075736520496e7465726e65742d4472616674732061732072"
            "65666572656e6365206d6174657269616c206f7220746f206369746520746865"
            "6d206f74686572207468616e206173202fe2809c776f726b20696e2070726f67"
            "726573732e2fe2809d", exp_pt, 265);

        if (rhn_chacha20_poly1305_open(key, 32, nonce, 12, aad, 12, ct, 265, tag, 16, pt_out, 265) != 0) return 1;
        if (expect_eq("RFC 8439 App A.5 open", pt_out, exp_pt, 265)) return 1;
        if (rhn_chacha20_poly1305_seal(key, 32, nonce, 12, aad, 12, exp_pt, 265, seal_ct, 265, seal_tag, 16) != 0) return 1;
        if (expect_eq("RFC 8439 App A.5 seal ct", seal_ct, ct, 265)) return 1;
        if (expect_eq("RFC 8439 App A.5 seal tag", seal_tag, tag, 16)) return 1;
    }
    return 0;
}

static int test_chacha20_counter_boundaries(void) {
    uint8_t key[32], nonce[12], in[1025], out[1025], blk[64];
    fill_rand(key, 32);
    fill_rand(nonce, 12);
    fill_rand(in, sizeof(in));

    // init_counter = 0xFFFFFFFF: len=0, 1, 64 succeed; len=65 rejects with -3!
    if (rhn_chacha20_xor(key, 32, 0xFFFFFFFFu, nonce, 12, in, 0, out, 0) != 0) return 1;
    if (rhn_chacha20_xor(key, 32, 0xFFFFFFFFu, nonce, 12, in, 1, out, 1) != 0) return 1;
    if (rhn_chacha20_block(key, 32, 0xFFFFFFFFu, nonce, 12, blk, 64) != 0) return 1;
    if (out[0] != (uint8_t)(in[0] ^ blk[0])) return 1;
    if (rhn_chacha20_xor(key, 32, 0xFFFFFFFFu, nonce, 12, in, 64, out, 64) != 0) return 1;
    for (size_t i = 0; i < 64; i++) {
        if (out[i] != (uint8_t)(in[i] ^ blk[i])) return 1;
    }
    if (rhn_chacha20_xor(key, 32, 0xFFFFFFFFu, nonce, 12, in, 65, out, 65) != -3) {
        fprintf(stderr, "FAIL: expected counter overflow at 0xFFFFFFFF + 65B\n");
        return 1;
    }

    // init_counter = 0xFFFFFFFE: len=128 succeeds; len=129 rejects with -3!
    if (rhn_chacha20_xor(key, 32, 0xFFFFFFFEu, nonce, 12, in, 128, out, 128) != 0) return 1;
    if (rhn_chacha20_xor(key, 32, 0xFFFFFFFEu, nonce, 12, in, 129, out, 129) != -3) return 1;

    // init_counter = 0xFFFFFFF0: len=1024 succeeds (hits 16-block AVX-512 / 8-block AVX2 / 4-block!);
    // verify block-by-block parity; len=1025 rejects with -3!
    if (rhn_chacha20_xor(key, 32, 0xFFFFFFF0u, nonce, 12, in, 1024, out, 1024) != 0) return 1;
    for (uint32_t b = 0; b < 16; b++) {
        if (rhn_chacha20_block(key, 32, 0xFFFFFFF0u + b, nonce, 12, blk, 64) != 0) return 1;
        for (size_t j = 0; j < 64; j++) {
            if (out[b * 64 + j] != (uint8_t)(in[b * 64 + j] ^ blk[j])) {
                fprintf(stderr, "FAIL: counter boundary 0xFFFFFFF0 mismatch at blk=%u byte=%zu\n", b, j);
                return 1;
            }
        }
    }
    if (rhn_chacha20_xor(key, 32, 0xFFFFFFF0u, nonce, 12, in, 1025, out, 1025) != -3) return 1;
    return 0;
}

static int test_poly1305_state_lifecycle(void) {
    uint8_t key[32], msg[32], tag[16];
    fill_rand(key, 32);
    fill_rand(msg, 32);

    // Zero-initialized (uninitialized) state must be rejected (-1).
    Poly1305State st;
    memset(&st, 0, sizeof(st));
    if (rhn_poly1305_update(&st, msg, 16) != -1) return 1;
    if (rhn_poly1305_final(&st, tag, 16) != -1) return 1;

    // Valid init -> update -> final, then use-after-final must be rejected (-1).
    if (rhn_poly1305_init(&st, key, 32) != 0) return 1;
    if (rhn_poly1305_update(&st, msg, 32) != 0) return 1;
    if (rhn_poly1305_final(&st, tag, 16) != 0) return 1;
    if (expect_all_zero("poly1305 lifecycle zeroize", (const uint8_t *)&st, sizeof(st))) return 1;
    if (rhn_poly1305_update(&st, msg, 1) != -1) return 1;
    if (rhn_poly1305_final(&st, tag, 16) != -1) return 1;

    // Corrupted buf_len / active flags must be rejected (-1).
    if (rhn_poly1305_init(&st, key, 32) != 0) return 1;
    st.buf_len = 16;
    if (rhn_poly1305_update(&st, msg, 1) != -1) return 1;
    if (rhn_poly1305_final(&st, tag, 16) != -1) return 1;
    st.buf_len = 0;
    st.active = 2;
    if (rhn_poly1305_update(&st, msg, 1) != -1) return 1;
    if (rhn_poly1305_final(&st, tag, 16) != -1) return 1;
    rhn_poly1305_zeroize(&st);
    return 0;
}

// OpenSSL-independent large-input AEAD + SIMD parity test (always runs even with HAVE_OPENSSL=0):
// cross-checks rhn_chacha20_poly1305_seal/open against block-by-block RFC 8439 reference construction
// using rhn_chacha20_block + streaming rhn_poly1305_* across 4/8/16-block SIMD and 4 KiB / 8 KiB pipelined boundaries.
static int test_aead_self_consistency(void) {
    static const size_t lens[] = {
        0, 1, 15, 16, 17, 63, 64, 65, 255, 256, 257, 511, 512, 513,
        1023, 1024, 1025, 4095, 4096, 4097, 8191, 8192, 8193, 16384, 32768
    };
    const size_t max_len = 32768;
    uint8_t *pt = (uint8_t *)malloc(max_len);
    uint8_t *ct = (uint8_t *)malloc(max_len);
    uint8_t *ref_ct = (uint8_t *)malloc(max_len);
    uint8_t *pt_out = (uint8_t *)malloc(max_len);
    uint8_t aad[100];
    if (!pt || !ct || !ref_ct || !pt_out) return 1;

    for (size_t i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
        size_t pt_len = lens[i];
        size_t aad_len = (i * 19) % 101;
        uint8_t key[32], nonce[12], tag[16], ref_tag[16], otk[64], blk[64];
        fill_rand(key, 32);
        fill_rand(nonce, 12);
        fill_rand(pt, pt_len);
        fill_rand(aad, aad_len);

        if (rhn_chacha20_poly1305_seal(key, 32, nonce, 12, aad, aad_len, pt, pt_len, ct, pt_len, tag, 16) != 0) {
            fprintf(stderr, "FAIL: self-consistency seal len=%zu\n", pt_len);
            return 1;
        }
        // Independent block-by-block encryption (counter 1..)
        for (size_t off = 0; off < pt_len; off += 64) {
            uint32_t ctr = (uint32_t)(1u + off / 64u);
            if (rhn_chacha20_block(key, 32, ctr, nonce, 12, blk, 64) != 0) return 1;
            size_t rem = pt_len - off;
            if (rem > 64) rem = 64;
            for (size_t j = 0; j < rem; j++) ref_ct[off + j] = (uint8_t)(pt[off + j] ^ blk[j]);
        }
        if (expect_eq("AEAD SIMD vs block-by-block ct", ct, ref_ct, pt_len)) return 1;

        // Independent RFC 8439 §2.8 Poly1305 framing using counter=0 OTK
        if (rhn_chacha20_block(key, 32, 0u, nonce, 12, otk, 64) != 0) return 1;
        Poly1305State pst;
        if (rhn_poly1305_init(&pst, otk, 32) != 0) return 1;
        static const uint8_t zeros16[16] = {0};
        if (aad_len > 0 && rhn_poly1305_update(&pst, aad, aad_len) != 0) return 1;
        size_t aad_pad = (16 - (aad_len % 16)) % 16;
        if (aad_pad > 0 && rhn_poly1305_update(&pst, zeros16, aad_pad) != 0) return 1;
        if (pt_len > 0 && rhn_poly1305_update(&pst, ref_ct, pt_len) != 0) return 1;
        size_t ct_pad = (16 - (pt_len % 16)) % 16;
        if (ct_pad > 0 && rhn_poly1305_update(&pst, zeros16, ct_pad) != 0) return 1;
        uint8_t lens_le[16];
        for (int b = 0; b < 8; b++) {
            lens_le[b] = (uint8_t)(((uint64_t)aad_len >> (b * 8)) & 0xffu);
            lens_le[8 + b] = (uint8_t)(((uint64_t)pt_len >> (b * 8)) & 0xffu);
        }
        if (rhn_poly1305_update(&pst, lens_le, 16) != 0) return 1;
        if (rhn_poly1305_final(&pst, ref_tag, 16) != 0) return 1;
        if (expect_eq("AEAD pipelined vs framing tag", tag, ref_tag, 16)) return 1;

        memset(pt_out, 0x5A, pt_len);
        if (rhn_chacha20_poly1305_open(key, 32, nonce, 12, aad, aad_len, ct, pt_len, tag, 16, pt_out, pt_len) != 0) return 1;
        if (expect_eq("AEAD open roundtrip", pt_out, pt, pt_len)) return 1;
    }

    free(pt); free(ct); free(ref_ct); free(pt_out);
    printf("PASS: ChaCha20-Poly1305 OpenSSL-independent SIMD & 4 KiB / 8 KiB pipeline parity (%zu sizes up to 32 KiB)\n",
           sizeof(lens) / sizeof(lens[0]));
    return 0;
}

#ifdef WITH_OPENSSL
static int test_aead_vs_openssl(void) {
    const size_t max_len = 65536;
    uint8_t *pt = (uint8_t *)malloc(max_len);
    uint8_t *aad = (uint8_t *)malloc(4096);
    uint8_t *rhn_ct = (uint8_t *)malloc(max_len);
    uint8_t *ossl_ct = (uint8_t *)malloc(max_len);
    uint8_t *pt_out = (uint8_t *)malloc(max_len);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!pt || !aad || !rhn_ct || !ossl_ct || !pt_out || !ctx) return 1;

    static const size_t edge_lens[] = {
        0, 1, 2, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129,
        255, 256, 257, 511, 512, 513, 1023, 1024, 1025, 1536, 2048,
        4095, 4096, 4097, 8191, 8192, 8193, 16384, 32768, 65536
    };
    const size_t n_edges = sizeof(edge_lens) / sizeof(edge_lens[0]);
    const size_t total_iters = n_edges + 1050;

    for (size_t iter = 0; iter < total_iters; iter++) {
        size_t pt_len = (iter < n_edges) ? edge_lens[iter] : (size_t)(xrand() % (max_len + 1));
        size_t aad_len = (iter < n_edges) ? (iter * 13 % 257) : (size_t)(xrand() % 513);
        uint8_t key[32], nonce[12], rhn_tag[16], ossl_tag[16];
        fill_rand(key, 32);
        fill_rand(nonce, 12);
        fill_rand(pt, pt_len);
        fill_rand(aad, aad_len);

        if (rhn_chacha20_poly1305_seal(key, 32, nonce, 12, aad, aad_len, pt, pt_len, rhn_ct, pt_len, rhn_tag, 16) != 0) {
            fprintf(stderr, "FAIL: rhn seal failed at iter=%zu pt=%zu aad=%zu\n", iter, pt_len, aad_len);
            return 1;
        }
        int outl = 0, tmpl = 0;
        if (EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL) != 1 ||
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1 ||
            EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) return 1;
        if (aad_len > 0 && EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int)aad_len) != 1) return 1;
        if (pt_len > 0 && EVP_EncryptUpdate(ctx, ossl_ct, &outl, pt, (int)pt_len) != 1) return 1;
        if (EVP_EncryptFinal_ex(ctx, ossl_ct + outl, &tmpl) != 1) return 1;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, ossl_tag) != 1) return 1;

        if (expect_eq("AEAD vs OpenSSL ct", rhn_ct, ossl_ct, pt_len)) return 1;
        if (expect_eq("AEAD vs OpenSSL tag", rhn_tag, ossl_tag, 16)) return 1;

        if (rhn_chacha20_poly1305_open(key, 32, nonce, 12, aad, aad_len, ossl_ct, pt_len, ossl_tag, 16, pt_out, pt_len) != 0) {
            fprintf(stderr, "FAIL: rhn open failed on OpenSSL output at iter=%zu\n", iter);
            return 1;
        }
        if (expect_eq("AEAD open parity", pt_out, pt, pt_len)) return 1;
    }

    EVP_CIPHER_CTX_free(ctx);
    free(pt); free(aad); free(rhn_ct); free(ossl_ct); free(pt_out);
    printf("PASS: ChaCha20-Poly1305 differential vs OpenSSL (%zu cases, 0..65536 B)\n", total_iters);
    return 0;
}

static int ossl_chacha20_xor(
    EVP_CIPHER_CTX *cctx,
    const uint8_t key[32],
    uint32_t counter,
    const uint8_t nonce[12],
    const uint8_t *in,
    size_t len,
    uint8_t *out
) {
    uint8_t iv16[16];
    iv16[0] = (uint8_t)(counter & 0xffu);
    iv16[1] = (uint8_t)((counter >> 8) & 0xffu);
    iv16[2] = (uint8_t)((counter >> 16) & 0xffu);
    iv16[3] = (uint8_t)((counter >> 24) & 0xffu);
    memcpy(iv16 + 4, nonce, 12);
    int outl = 0, tmpl = 0;
    if (EVP_EncryptInit_ex(cctx, EVP_chacha20(), NULL, key, iv16) != 1) return 1;
    if (len > 0 && EVP_EncryptUpdate(cctx, out, &outl, in, (int)len) != 1) return 1;
    if (EVP_EncryptFinal_ex(cctx, out + outl, &tmpl) != 1) return 1;
    return 0;
}

static int ossl_aead_seal(
    EVP_CIPHER_CTX *ectx,
    const uint8_t key[32],
    const uint8_t nonce[12],
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *pt,
    size_t pt_len,
    uint8_t *ct,
    uint8_t tag[16]
) {
    int outl = 0, tmpl = 0;
    if (EVP_EncryptInit_ex(ectx, EVP_chacha20_poly1305(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(ectx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1 ||
        EVP_EncryptInit_ex(ectx, NULL, NULL, key, nonce) != 1) return 1;
    if (aad_len > 0 && EVP_EncryptUpdate(ectx, NULL, &outl, aad, (int)aad_len) != 1) return 1;
    if (pt_len > 0 && EVP_EncryptUpdate(ectx, ct, &outl, pt, (int)pt_len) != 1) return 1;
    if (EVP_EncryptFinal_ex(ectx, ct + outl, &tmpl) != 1) return 1;
    if (EVP_CIPHER_CTX_ctrl(ectx, EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1) return 1;
    return 0;
}

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
static int ossl_poly1305_mac(
    EVP_MAC *poly_mac,
    const uint8_t key[32],
    const uint8_t *msg,
    size_t msg_len,
    uint8_t tag[16]
) {
    EVP_MAC_CTX *mctx = EVP_MAC_CTX_new(poly_mac);
    if (!mctx) return 1;
    size_t outl = 0;
    int ok = EVP_MAC_init(mctx, key, 32, NULL) == 1 &&
             (msg_len == 0 || EVP_MAC_update(mctx, msg, msg_len) == 1) &&
             EVP_MAC_final(mctx, tag, &outl, 16) == 1 &&
             outl == 16;
    EVP_MAC_CTX_free(mctx);
    return ok ? 0 : 1;
}
#endif
#endif

// Exhaustive exact 0..4096 B byte-by-byte sweep across AEAD, ChaCha20, Poly1305, and SHA-256.
static int test_exhaustive_0_4096(void) {
    const size_t max_len = 4096;
    const size_t max_aad = 260;
    uint8_t *pt = (uint8_t *)malloc(max_len);
    uint8_t *aad = (uint8_t *)malloc(max_aad);
    uint8_t *ct = (uint8_t *)malloc(max_len);
    uint8_t *dec = (uint8_t *)malloc(max_len);
    uint8_t *rt = (uint8_t *)malloc(max_len);
    if (!pt || !aad || !ct || !dec || !rt) return 1;

    fill_rand(pt, max_len);
    fill_rand(aad, max_aad);

#ifdef WITH_OPENSSL
    uint8_t *ref_ct = (uint8_t *)malloc(max_len);
    EVP_CIPHER_CTX *aead_ctx = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX *cc_ctx = EVP_CIPHER_CTX_new();
    EVP_MD_CTX *md_ctx = EVP_MD_CTX_new();
    const EVP_MD *sha_md = EVP_sha256();
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    EVP_MAC *poly_mac = EVP_MAC_fetch(NULL, "POLY1305", NULL);
    if (!poly_mac) return 1;
#endif
    if (!ref_ct || !aead_ctx || !cc_ctx || !md_ctx) return 1;
#endif

    for (size_t len = 0; len <= max_len; len++) {
        uint8_t key[32], nonce[12], tag[16], d_rhn[32];
        for (size_t i = 0; i < 32; i++) key[i] = (uint8_t)((len * 31u + i * 7u + 3u) & 0xffu);
        for (size_t i = 0; i < 12; i++) nonce[i] = (uint8_t)((len * 17u + i * 13u + 5u) & 0xffu);
        size_t aad_len = (len * 19u) % (max_aad + 1u);
        uint32_t ctr = (uint32_t)(len & 7u);

        // 1. AEAD seal + open roundtrip
        if (rhn_chacha20_poly1305_seal(key, 32, nonce, 12, aad, aad_len, pt, len, ct, len, tag, 16) != 0) {
            fprintf(stderr, "FAIL: 0..4096 seal failed at len=%zu aad=%zu\n", len, aad_len);
            return 1;
        }
        if (rhn_chacha20_poly1305_open(key, 32, nonce, 12, aad, aad_len, ct, len, tag, 16, dec, len) != 0) {
            fprintf(stderr, "FAIL: 0..4096 open failed at len=%zu aad=%zu\n", len, aad_len);
            return 1;
        }
        if (expect_eq("0..4096 AEAD roundtrip", dec, pt, len)) return 1;

        // 2. Standalone ChaCha20 xor + roundtrip
        if (rhn_chacha20_xor(key, 32, ctr, nonce, 12, pt, len, dec, len) != 0) return 1;
        if (rhn_chacha20_xor(key, 32, ctr, nonce, 12, dec, len, rt, len) != 0) return 1;
        if (expect_eq("0..4096 ChaCha20 roundtrip", rt, pt, len)) return 1;

        // 3. Standalone Poly1305 one-shot + verify (valid & tampered)
        uint8_t ptag[16];
        if (rhn_poly1305_mac(key, 32, pt, len, ptag, 16) != 0) return 1;
        if (rhn_poly1305_verify(key, 32, pt, len, ptag, 16) != 0) return 1;
        uint8_t bad_ptag[16];
        memcpy(bad_ptag, ptag, 16);
        bad_ptag[len & 15u] ^= 0x01;
        if (rhn_poly1305_verify(key, 32, pt, len, bad_ptag, 16) != -2) return 1;

        // 4. SHA-256 one-shot (+ streaming parity at key lengths even without OpenSSL)
        if (rhn_sha256(pt, len, d_rhn, 32) != 0) return 1;
        if (len <= 257 || (len & 63u) == 0 || (len & 63u) == 63) {
            Sha256State sst;
            uint8_t d_str[32];
            size_t half = len / 2;
            rhn_sha256_init(&sst);
            if (half > 0 && rhn_sha256_update(&sst, pt, half) != 0) return 1;
            if (len > half && rhn_sha256_update(&sst, pt + half, len - half) != 0) return 1;
            if (rhn_sha256_final(&sst, d_str, 32) != 0) return 1;
            if (expect_eq("0..4096 SHA-256 streaming parity", d_str, d_rhn, 32)) return 1;
        }

#ifdef WITH_OPENSSL
        uint8_t ref_tag[16];
        if (ossl_aead_seal(aead_ctx, key, nonce, aad, aad_len, pt, len, ref_ct, ref_tag) != 0) return 1;
        if (expect_eq("0..4096 AEAD ct vs OpenSSL", ct, ref_ct, len)) {
            fprintf(stderr, "  at len=%zu aad=%zu\n", len, aad_len);
            return 1;
        }
        if (expect_eq("0..4096 AEAD tag vs OpenSSL", tag, ref_tag, 16)) {
            fprintf(stderr, "  at len=%zu aad=%zu\n", len, aad_len);
            return 1;
        }
        if (ossl_chacha20_xor(cc_ctx, key, ctr, nonce, pt, len, ref_ct) != 0) return 1;
        if (expect_eq("0..4096 ChaCha20 vs OpenSSL", dec, ref_ct, len)) {
            fprintf(stderr, "  at len=%zu ctr=%u\n", len, ctr);
            return 1;
        }
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
        if (ossl_poly1305_mac(poly_mac, key, pt, len, ref_tag) != 0) return 1;
        if (expect_eq("0..4096 Poly1305 vs OpenSSL", ptag, ref_tag, 16)) {
            fprintf(stderr, "  at len=%zu\n", len);
            return 1;
        }
#endif
        uint8_t d_ossl[32];
        unsigned int olen = 0;
        if (EVP_DigestInit_ex(md_ctx, sha_md, NULL) != 1 ||
            (len > 0 && EVP_DigestUpdate(md_ctx, pt, len) != 1) ||
            EVP_DigestFinal_ex(md_ctx, d_ossl, &olen) != 1 || olen != 32) return 1;
        if (expect_eq("0..4096 SHA-256 vs OpenSSL", d_rhn, d_ossl, 32)) {
            fprintf(stderr, "  at len=%zu\n", len);
            return 1;
        }
#endif
    }

#ifdef WITH_OPENSSL
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    EVP_MAC_free(poly_mac);
#endif
    EVP_CIPHER_CTX_free(aead_ctx);
    EVP_CIPHER_CTX_free(cc_ctx);
    EVP_MD_CTX_free(md_ctx);
    free(ref_ct);
#endif
    free(pt); free(aad); free(ct); free(dec); free(rt);
    printf("PASS: exhaustive 0..4096 B sweep (4097 sizes) for AEAD, ChaCha20, Poly1305, and SHA-256\n");
    return 0;
}

// AAD x ciphertext cross-product matrix hitting 4/8/16-way SIMD and 8 KiB pipeline stitch boundaries.
static int test_aead_stitch_boundaries(void) {
    static const size_t aad_lens[] = {
        0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 255, 256, 257,
        511, 512, 513, 1024, 1025, 8192, 8193
    };
    static const size_t ct_lens[] = {
        0, 1, 15, 16, 31, 32, 63, 64, 65, 127, 128, 129, 255, 256, 257,
        511, 512, 513, 1023, 1024, 1025, 2048, 4096, 8191, 8192, 8193, 16384, 16513
    };
    const size_t max_aad = 8193;
    const size_t max_ct = 16513;
    uint8_t *aad = (uint8_t *)malloc(max_aad);
    uint8_t *pt = (uint8_t *)malloc(max_ct);
    uint8_t *ct = (uint8_t *)malloc(max_ct);
    uint8_t *dec = (uint8_t *)malloc(max_ct);
    if (!aad || !pt || !ct || !dec) return 1;
    fill_rand(aad, max_aad);
    fill_rand(pt, max_ct);

#ifdef WITH_OPENSSL
    uint8_t *ref_ct = (uint8_t *)malloc(max_ct);
    EVP_CIPHER_CTX *ectx = EVP_CIPHER_CTX_new();
    if (!ref_ct || !ectx) return 1;
#endif

    size_t cases = 0;
    for (size_t ai = 0; ai < sizeof(aad_lens) / sizeof(aad_lens[0]); ai++) {
        for (size_t ci = 0; ci < sizeof(ct_lens) / sizeof(ct_lens[0]); ci++) {
            size_t al = aad_lens[ai];
            size_t cl = ct_lens[ci];
            uint8_t key[32], nonce[12], tag[16];
            for (size_t k = 0; k < 32; k++) key[k] = (uint8_t)((ai * 29u + ci * 11u + k) & 0xffu);
            for (size_t k = 0; k < 12; k++) nonce[k] = (uint8_t)((ai * 7u + ci * 19u + k) & 0xffu);

            if (rhn_chacha20_poly1305_seal(key, 32, nonce, 12, aad, al, pt, cl, ct, cl, tag, 16) != 0) return 1;
            if (rhn_chacha20_poly1305_open(key, 32, nonce, 12, aad, al, ct, cl, tag, 16, dec, cl) != 0) return 1;
            if (expect_eq("stitch matrix open", dec, pt, cl)) return 1;

            uint8_t bad_tag[16];
            memcpy(bad_tag, tag, 16);
            bad_tag[(ai + ci) & 15u] ^= 0x01;
            if (rhn_chacha20_poly1305_open(key, 32, nonce, 12, aad, al, ct, cl, bad_tag, 16, dec, cl) != -2) return 1;
            if (cl > 0 && expect_all_zero("stitch matrix tamper zeroize", dec, cl)) return 1;

#ifdef WITH_OPENSSL
            uint8_t ref_tag[16];
            if (ossl_aead_seal(ectx, key, nonce, aad, al, pt, cl, ref_ct, ref_tag) != 0) return 1;
            if (expect_eq("stitch matrix ct vs OpenSSL", ct, ref_ct, cl)) {
                fprintf(stderr, "  at aad=%zu ct=%zu\n", al, cl);
                return 1;
            }
            if (expect_eq("stitch matrix tag vs OpenSSL", tag, ref_tag, 16)) {
                fprintf(stderr, "  at aad=%zu ct=%zu\n", al, cl);
                return 1;
            }
#endif
            cases++;
        }
    }

#ifdef WITH_OPENSSL
    EVP_CIPHER_CTX_free(ectx);
    free(ref_ct);
#endif
    free(aad); free(pt); free(ct); free(dec);
    printf("PASS: AEAD AAD x CT stitch boundary matrix (%zu combinations up to 8 KiB AAD x 16 KiB CT)\n", cases);
    return 0;
}

// 1 MiB + non-aligned (1 MiB + 137 B) differential test for AEAD, ChaCha20, Poly1305, and SHA-256.
static int test_large_1mib_differential(void) {
    static const size_t lens[] = { 1048576, 1048576 + 137 };
    static const size_t aads[] = { 0, 12, 1025, 8205 };
    const size_t max_len = 1048576 + 137;
    const size_t max_aad = 8205;
    uint8_t *pt = (uint8_t *)malloc(max_len);
    uint8_t *ct = (uint8_t *)malloc(max_len);
    uint8_t *dec = (uint8_t *)malloc(max_len);
    uint8_t *aad = (uint8_t *)malloc(max_aad);
    if (!pt || !ct || !dec || !aad) return 1;
    fill_rand(pt, max_len);
    fill_rand(aad, max_aad);

#ifdef WITH_OPENSSL
    uint8_t *ref_ct = (uint8_t *)malloc(max_len);
    EVP_CIPHER_CTX *aead_ctx = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX *cc_ctx = EVP_CIPHER_CTX_new();
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    EVP_MAC *poly_mac = EVP_MAC_fetch(NULL, "POLY1305", NULL);
    if (!poly_mac) return 1;
#endif
    if (!ref_ct || !aead_ctx || !cc_ctx) return 1;
#endif

    for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
        size_t len = lens[li];
        uint8_t key[32], nonce[12], tag[16];
        fill_rand(key, 32);
        fill_rand(nonce, 12);

        for (size_t ai = 0; ai < sizeof(aads) / sizeof(aads[0]); ai++) {
            size_t al = aads[ai];
            if (rhn_chacha20_poly1305_seal(key, 32, nonce, 12, aad, al, pt, len, ct, len, tag, 16) != 0) return 1;
            if (rhn_chacha20_poly1305_open(key, 32, nonce, 12, aad, al, ct, len, tag, 16, dec, len) != 0) return 1;
            if (expect_eq("1 MiB AEAD roundtrip", dec, pt, len)) return 1;

            // Tamper near the tail -> must reject (-2) and zero all `len` bytes.
            ct[len - 1] ^= 0x01;
            memset(dec, 0xA5, len);
            if (rhn_chacha20_poly1305_open(key, 32, nonce, 12, aad, al, ct, len, tag, 16, dec, len) != -2) return 1;
            if (expect_all_zero("1 MiB AEAD tamper zeroize", dec, len)) return 1;
            ct[len - 1] ^= 0x01;

#ifdef WITH_OPENSSL
            uint8_t ref_tag[16];
            if (ossl_aead_seal(aead_ctx, key, nonce, aad, al, pt, len, ref_ct, ref_tag) != 0) return 1;
            if (expect_eq("1 MiB AEAD ct vs OpenSSL", ct, ref_ct, len)) return 1;
            if (expect_eq("1 MiB AEAD tag vs OpenSSL", tag, ref_tag, 16)) return 1;
#endif
        }

        // Standalone 1 MiB ChaCha20
        if (rhn_chacha20_xor(key, 32, 7u, nonce, 12, pt, len, ct, len) != 0) return 1;
        if (rhn_chacha20_xor(key, 32, 7u, nonce, 12, ct, len, dec, len) != 0) return 1;
        if (expect_eq("1 MiB ChaCha20 roundtrip", dec, pt, len)) return 1;
#ifdef WITH_OPENSSL
        if (ossl_chacha20_xor(cc_ctx, key, 7u, nonce, pt, len, ref_ct) != 0) return 1;
        if (expect_eq("1 MiB ChaCha20 vs OpenSSL", ct, ref_ct, len)) return 1;
#endif

        // Standalone 1 MiB Poly1305 (one-shot vs streaming vs OpenSSL)
        uint8_t ptag[16], stag[16];
        if (rhn_poly1305_mac(key, 32, pt, len, ptag, 16) != 0) return 1;
        {
            Poly1305State pst;
            if (rhn_poly1305_init(&pst, key, 32) != 0) return 1;
            size_t pos = 0;
            const size_t pattern[] = { 13, 64, 127, 256, 1025, 8192, 16385, 65536 };
            size_t pi = 0;
            while (pos < len) {
                size_t step = pattern[pi++ % (sizeof(pattern) / sizeof(pattern[0]))];
                if (step > len - pos) step = len - pos;
                if (rhn_poly1305_update(&pst, pt + pos, step) != 0) return 1;
                pos += step;
            }
            if (rhn_poly1305_final(&pst, stag, 16) != 0) return 1;
            if (expect_eq("1 MiB Poly1305 streaming vs one-shot", stag, ptag, 16)) return 1;
        }
#if defined(WITH_OPENSSL) && OPENSSL_VERSION_NUMBER >= 0x30000000L
        {
            uint8_t ref_ptag[16];
            if (ossl_poly1305_mac(poly_mac, key, pt, len, ref_ptag) != 0) return 1;
            if (expect_eq("1 MiB Poly1305 vs OpenSSL", ptag, ref_ptag, 16)) return 1;
        }
#endif

        // 1 MiB SHA-256 (one-shot vs streaming vs OpenSSL)
        uint8_t d_one[32], d_str[32];
        if (rhn_sha256(pt, len, d_one, 32) != 0) return 1;
        {
            Sha256State sst;
            rhn_sha256_init(&sst);
            size_t pos = 0;
            const size_t pattern[] = { 1, 63, 64, 127, 128, 129, 255, 513, 4096, 16384, 65537 };
            size_t pi = 0;
            while (pos < len) {
                size_t step = pattern[pi++ % (sizeof(pattern) / sizeof(pattern[0]))];
                if (step > len - pos) step = len - pos;
                if (rhn_sha256_update(&sst, pt + pos, step) != 0) return 1;
                pos += step;
            }
            if (rhn_sha256_final(&sst, d_str, 32) != 0) return 1;
            if (expect_eq("1 MiB SHA-256 streaming vs one-shot", d_str, d_one, 32)) return 1;
        }
#ifdef WITH_OPENSSL
        uint8_t d_ossl[32];
        unsigned int olen = 0;
        if (EVP_Digest(pt, len, d_ossl, &olen, EVP_sha256(), NULL) != 1 || olen != 32) return 1;
        if (expect_eq("1 MiB SHA-256 vs OpenSSL", d_one, d_ossl, 32)) return 1;
#endif
    }

#ifdef WITH_OPENSSL
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    EVP_MAC_free(poly_mac);
#endif
    EVP_CIPHER_CTX_free(aead_ctx);
    EVP_CIPHER_CTX_free(cc_ctx);
    free(ref_ct);
#endif
    free(pt); free(ct); free(dec); free(aad);
    printf("PASS: 1 MiB & 1 MiB + 137 B differential + tamper + streaming checks (AEAD, ChaCha20, Poly1305, SHA-256)\n");
    return 0;
}

// Multi-chunk streaming SHA-256 & Poly1305 across exact SIMD & block boundary splits.
static int test_streaming_boundaries(void) {
    const size_t total_len = 32768 + 37;
    uint8_t *buf = (uint8_t *)malloc(total_len);
    if (!buf) return 1;
    fill_rand(buf, total_len);
    uint8_t key[32];
    fill_rand(key, 32);

    uint8_t sha_ref[32], poly_ref[16];
    if (rhn_sha256(buf, total_len, sha_ref, 32) != 0) return 1;
    if (rhn_poly1305_mac(key, 32, buf, total_len, poly_ref, 16) != 0) return 1;

    static const size_t splits[] = {
        1, 7, 15, 16, 17, 63, 64, 65, 127, 128, 129, 255, 256, 257,
        511, 512, 513, 1023, 1024, 1025, 4096, 8191, 8192, 8193
    };
    for (size_t s = 0; s < sizeof(splits) / sizeof(splits[0]); s++) {
        size_t chunk = splits[s];
        Sha256State sst;
        Poly1305State pst;
        rhn_sha256_init(&sst);
        if (rhn_poly1305_init(&pst, key, 32) != 0) return 1;
        size_t pos = 0;
        while (pos < total_len) {
            size_t step = total_len - pos;
            if (step > chunk) step = chunk;
            if (rhn_sha256_update(&sst, buf + pos, step) != 0) return 1;
            if (rhn_poly1305_update(&pst, buf + pos, step) != 0) return 1;
            pos += step;
        }
        uint8_t sha_got[32], poly_got[16];
        if (rhn_sha256_final(&sst, sha_got, 32) != 0) return 1;
        if (rhn_poly1305_final(&pst, poly_got, 16) != 0) return 1;
        if (expect_eq("SHA-256 streaming split", sha_got, sha_ref, 32)) {
            fprintf(stderr, "  at split=%zu\n", chunk);
            return 1;
        }
        if (expect_eq("Poly1305 streaming split", poly_got, poly_ref, 16)) {
            fprintf(stderr, "  at split=%zu\n", chunk);
            return 1;
        }
    }

    free(buf);
    printf("PASS: multi-chunk streaming SHA-256 & Poly1305 parity across %zu boundary splits (32805 B)\n",
           sizeof(splits) / sizeof(splits[0]));
    return 0;
}

// ============================================================================
// 2. FIPS 180-4 SHA-256 & RFC 4231 HMAC-SHA256 Test Vectors & Differential
// ============================================================================

static int test_sha256_official_vectors(void) {
    typedef struct {
        const char *name;
        const char *msg;
        const char *expected_hex;
    } ShaVec;

    static const ShaVec vecs[] = {
        { "FIPS 180-4 empty", "",
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
        { "FIPS 180-4 'abc'", "abc",
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
        { "FIPS 180-4 56B (2-block pad)", "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" },
        { "FIPS 180-4 112B",
          "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
          "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1" },
    };

    for (size_t i = 0; i < sizeof(vecs) / sizeof(vecs[0]); i++) {
        uint8_t exp[32], got[32];
        parse_hex(vecs[i].expected_hex, exp, 32);
        size_t len = strlen(vecs[i].msg);
        if (rhn_sha256((const uint8_t *)vecs[i].msg, len, got, 32) != 0) return 1;
        if (expect_eq(vecs[i].name, got, exp, 32)) return 1;

        // Streaming 1-byte and 7-byte splits
        const size_t steps[] = { 1, 7, 13, 64 };
        for (size_t s = 0; s < sizeof(steps) / sizeof(steps[0]); s++) {
            Sha256State st;
            rhn_sha256_init(&st);
            size_t pos = 0;
            while (pos < len) {
                size_t k = len - pos;
                if (k > steps[s]) k = steps[s];
                if (rhn_sha256_update(&st, (const uint8_t *)vecs[i].msg + pos, k) != 0) return 1;
                pos += k;
            }
            if (rhn_sha256_final(&st, got, 32) != 0) return 1;
            if (expect_eq(vecs[i].name, got, exp, 32)) return 1;
            if (expect_all_zero("sha256_final zeroize", (const uint8_t *)&st, sizeof(st))) return 1;
        }
    }

    // FIPS 180-4 million 'a' vector
    {
        uint8_t *buf = (uint8_t *)malloc(1000000);
        if (!buf) return 1;
        memset(buf, 'a', 1000000);
        uint8_t exp[32], got[32];
        parse_hex("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0", exp, 32);
        if (rhn_sha256(buf, 1000000, got, 32) != 0) return 1;
        if (expect_eq("FIPS 180-4 1,000,000 x 'a' one-shot", got, exp, 32)) return 1;

        Sha256State st;
        rhn_sha256_init(&st);
        for (size_t off = 0; off < 1000000; off += 1000) {
            if (rhn_sha256_update(&st, buf + off, 1000) != 0) return 1;
        }
        if (rhn_sha256_final(&st, got, 32) != 0) return 1;
        if (expect_eq("FIPS 180-4 1,000,000 x 'a' streaming", got, exp, 32)) return 1;
        free(buf);
    }

    // FIPS 180-4 bit-length overflow test (2^61 bytes limit) with structurally consistent state
    {
        Sha256State st;
        rhn_sha256_init(&st);
        st.total_bytes = (1ULL << 61) - 1ULL;
        st.buf_len = 63; // consistent: total_bytes % 64 == 63
        uint8_t b = 0x42;
        if (rhn_sha256_update(&st, &b, 0) != 0) return 1; // 0 bytes still fits
        if (rhn_sha256_update(&st, &b, 1) != -3) {
            fprintf(stderr, "FAIL: expected ERR_MSG_TOO_LONG (-3) at 2^61 bytes\n");
            return 1;
        }
        // Sticky error: subsequent 0-byte update and final must fail with -3
        if (rhn_sha256_update(&st, &b, 0) != -3) return 1;
        uint8_t out[32];
        memset(out, 0xCC, 32);
        if (rhn_sha256_final(&st, out, 32) != -3) return 1;
        if (expect_all_zero("sha256 overflow final zeroize state", (const uint8_t *)&st, sizeof(st))) return 1;
        // After final, state is inactive -> subsequent calls return -1
        if (rhn_sha256_update(&st, &b, 0) != -1) return 1;
        if (rhn_sha256_final(&st, out, 32) != -1) return 1;
    }

    // Corrupted / uninitialized / use-after-final Sha256State rejection tests
    {
        Sha256State st;
        uint8_t b = 0x11, out[32];
        // Uninitialized zeroed state (state_status == 0)
        memset(&st, 0, sizeof(st));
        if (rhn_sha256_update(&st, &b, 1) != -1) return 1;
        if (rhn_sha256_final(&st, out, 32) != -1) return 1;

        // Use-after-final
        rhn_sha256_init(&st);
        if (rhn_sha256_final(&st, out, 32) != 0) return 1;
        if (rhn_sha256_update(&st, &b, 1) != -1) return 1;
        if (rhn_sha256_final(&st, out, 32) != -1) return 1;

        // Inconsistent total_bytes % 64 != buf_len
        rhn_sha256_init(&st);
        st.total_bytes = 64;
        st.buf_len = 1;
        if (rhn_sha256_update(&st, &b, 1) != -1) return 1;
        if (rhn_sha256_final(&st, out, 32) != -1) return 1;

        // buf_len == 64 (invalid for Sha256State, which flushes eagerly)
        rhn_sha256_init(&st);
        st.buf_len = 64;
        if (rhn_sha256_update(&st, &b, 0) != -1) return 1;
        if (rhn_sha256_final(&st, out, 32) != -1) return 1;

        // Unknown state_status value
        rhn_sha256_init(&st);
        st.state_status = 3;
        if (rhn_sha256_update(&st, &b, 0) != -1) return 1;
        if (rhn_sha256_final(&st, out, 32) != -1) return 1;

        // Active state with total_bytes >= 2^61
        rhn_sha256_init(&st);
        st.total_bytes = (1ULL << 61);
        st.buf_len = 0;
        if (rhn_sha256_update(&st, &b, 0) != -1) return 1;
        if (rhn_sha256_final(&st, out, 32) != -1) return 1;
        rhn_sha256_zeroize(&st);
    }

    return 0;
}

static int test_rfc4231_hmac_sha256(void) {
    uint8_t key[131], data[152], exp[32], got[32];

    // TC1
    memset(key, 0x0b, 20);
    parse_hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", exp, 32);
    if (rhn_hmac_sha256(key, 20, (const uint8_t *)"Hi There", 8, got, 32) != 0) return 1;
    if (expect_eq("RFC 4231 TC1", got, exp, 32)) return 1;
    if (rhn_hmac_sha256_verify(key, 20, (const uint8_t *)"Hi There", 8, exp, 32) != 0) return 1;

    // TC2
    parse_hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", exp, 32);
    if (rhn_hmac_sha256((const uint8_t *)"Jefe", 4, (const uint8_t *)"what do ya want for nothing?", 28, got, 32) != 0) return 1;
    if (expect_eq("RFC 4231 TC2", got, exp, 32)) return 1;

    // TC3
    memset(key, 0xaa, 20);
    memset(data, 0xdd, 50);
    parse_hex("773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe", exp, 32);
    if (rhn_hmac_sha256(key, 20, data, 50, got, 32) != 0) return 1;
    if (expect_eq("RFC 4231 TC3", got, exp, 32)) return 1;

    // TC4
    for (size_t i = 0; i < 25; i++) key[i] = (uint8_t)(i + 1);
    memset(data, 0xcd, 50);
    parse_hex("82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b", exp, 32);
    if (rhn_hmac_sha256(key, 25, data, 50, got, 32) != 0) return 1;
    if (expect_eq("RFC 4231 TC4", got, exp, 32)) return 1;

    // TC5 (full 32B digest; first 16B = a3b6167473100ee06e0c796c2955552b)
    memset(key, 0x0c, 20);
    parse_hex("a3b6167473100ee06e0c796c2955552bfa6f7c0a6a8aef8b93f860aab0cd20c5", exp, 32);
    if (rhn_hmac_sha256(key, 20, (const uint8_t *)"Test With Truncation", 20, got, 32) != 0) return 1;
    if (expect_eq("RFC 4231 TC5", got, exp, 32)) return 1;

    // TC6 (131-byte key > 64B block!)
    memset(key, 0xaa, 131);
    const char *m6 = "Test Using Larger Than Block-Size Key - Hash Key First";
    parse_hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", exp, 32);
    if (rhn_hmac_sha256(key, 131, (const uint8_t *)m6, strlen(m6), got, 32) != 0) return 1;
    if (expect_eq("RFC 4231 TC6", got, exp, 32)) return 1;

    // TC7 (131-byte key + 152-byte message, one-shot + streaming + verify)
    const char *m7 = "This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
    parse_hex("9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2", exp, 32);
    if (rhn_hmac_sha256(key, 131, (const uint8_t *)m7, strlen(m7), got, 32) != 0) return 1;
    if (expect_eq("RFC 4231 TC7 one-shot", got, exp, 32)) return 1;
    {
        HmacSha256State hst;
        if (rhn_hmac_sha256_init(&hst, key, 131) != 0) return 1;
        size_t len = strlen(m7);
        for (size_t i = 0; i < len; i += 11) {
            size_t step = len - i;
            if (step > 11) step = 11;
            if (rhn_hmac_sha256_update(&hst, (const uint8_t *)m7 + i, step) != 0) return 1;
        }
        if (rhn_hmac_sha256_final(&hst, got, 32) != 0) return 1;
        if (expect_eq("RFC 4231 TC7 streaming", got, exp, 32)) return 1;
        if (expect_all_zero("hmac_sha256_final zeroize", (const uint8_t *)&hst, sizeof(hst))) return 1;
    }
    // Tamper every byte of TC7 MAC
    for (size_t i = 0; i < 32; i++) {
        uint8_t bad[32];
        memcpy(bad, exp, 32);
        bad[i] ^= 0x01;
        if (rhn_hmac_sha256_verify(key, 131, (const uint8_t *)m7, strlen(m7), bad, 32) != -2) return 1;
    }

    // HMAC state validation & use-after-final tests
    {
        HmacSha256State hst;
        uint8_t b = 0x22, mac[32];
        // Uninitialized zeroed state
        memset(&hst, 0, sizeof(hst));
        if (rhn_hmac_sha256_update(&hst, &b, 1) != -1) return 1;
        if (rhn_hmac_sha256_final(&hst, mac, 32) != -1) return 1;

        // Use-after-final
        if (rhn_hmac_sha256_init(&hst, key, 20) != 0) return 1;
        if (rhn_hmac_sha256_final(&hst, mac, 32) != 0) return 1;
        if (rhn_hmac_sha256_update(&hst, &b, 1) != -1) return 1;
        if (rhn_hmac_sha256_final(&hst, mac, 32) != -1) return 1;

        // Corrupted outer.total_bytes != 64
        if (rhn_hmac_sha256_init(&hst, key, 20) != 0) return 1;
        hst.outer.total_bytes = 0;
        if (rhn_hmac_sha256_update(&hst, &b, 1) != -1) return 1;
        if (rhn_hmac_sha256_final(&hst, mac, 32) != -1) return 1;

        // Corrupted inner.total_bytes < 64
        if (rhn_hmac_sha256_init(&hst, key, 20) != 0) return 1;
        hst.inner.total_bytes = 0;
        if (rhn_hmac_sha256_update(&hst, &b, 1) != -1) return 1;
        if (rhn_hmac_sha256_final(&hst, mac, 32) != -1) return 1;

        // HMAC inner-hash 2^61-byte overflow (-3 sticky, then zeroized & inactive on final)
        if (rhn_hmac_sha256_init(&hst, key, 20) != 0) return 1;
        hst.inner.total_bytes = (1ULL << 61) - 1ULL;
        hst.inner.buf_len = 63;
        if (rhn_hmac_sha256_update(&hst, &b, 0) != 0) return 1;
        if (rhn_hmac_sha256_update(&hst, &b, 1) != -3) return 1;
        if (rhn_hmac_sha256_update(&hst, &b, 0) != -3) return 1;
        if (rhn_hmac_sha256_final(&hst, mac, 32) != -3) return 1;
        if (expect_all_zero("hmac overflow final zeroize", (const uint8_t *)&hst, sizeof(hst))) return 1;
        if (rhn_hmac_sha256_update(&hst, &b, 0) != -1) return 1;
        if (rhn_hmac_sha256_final(&hst, mac, 32) != -1) return 1;
        rhn_hmac_sha256_zeroize(&hst);
    }
    return 0;
}

#ifdef WITH_OPENSSL
static int test_sha256_hmac_vs_openssl(void) {
    uint8_t *buf = (uint8_t *)malloc(16384);
    uint8_t key[256];
    if (!buf) return 1;

    static const size_t lens[] = { 0, 1, 54, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 512, 4096, 16384 };
    const size_t n_edges = sizeof(lens) / sizeof(lens[0]);
    for (size_t iter = 0; iter < n_edges + 500; iter++) {
        size_t mlen = (iter < n_edges) ? lens[iter] : (size_t)(xrand() % 8193);
        size_t klen = (iter < n_edges) ? (iter * 17 % 200) : (size_t)(xrand() % 201);
        fill_rand(buf, mlen);
        fill_rand(key, klen);

        uint8_t rhn_d[32], ossl_d[32];
        unsigned int olen = 0;
        if (rhn_sha256(buf, mlen, rhn_d, 32) != 0) return 1;
        if (EVP_Digest(buf, mlen, ossl_d, &olen, EVP_sha256(), NULL) != 1 || olen != 32) return 1;
        if (expect_eq("SHA-256 vs OpenSSL", rhn_d, ossl_d, 32)) return 1;

        if (rhn_hmac_sha256(key, klen, buf, mlen, rhn_d, 32) != 0) return 1;
        if (!HMAC(EVP_sha256(), key, (int)klen, buf, mlen, ossl_d, &olen) || olen != 32) return 1;
        if (expect_eq("HMAC-SHA256 vs OpenSSL", rhn_d, ossl_d, 32)) return 1;
    }
    free(buf);
    printf("PASS: SHA-256 + HMAC-SHA256 differential vs OpenSSL (%zu cases)\n", n_edges + 500);
    return 0;
}
#endif

// ============================================================================
// 3. BLAKE3 ALL 35 Official Test Vectors (131-byte XOF x 3 modes + streaming + seek)
// ============================================================================

static int test_blake3_official_vectors(void) {
    const size_t max_in = 102400;
    uint8_t *input = (uint8_t *)malloc(max_in);
    if (!input) return 1;
    for (size_t i = 0; i < max_in; i++) {
        input[i] = (uint8_t)(i % 251);
    }

    for (size_t idx = 0; idx < BLAKE3_OFFICIAL_VECTOR_COUNT; idx++) {
        const Blake3Vector *v = &BLAKE3_OFFICIAL_VECTORS[idx];
        uint8_t exp_h[131], exp_k[131], exp_d[131], got[131];
        parse_hex(v->hash_hex, exp_h, 131);
        parse_hex(v->keyed_hex, exp_k, 131);
        parse_hex(v->derive_hex, exp_d, 131);

        // 1. One-shot standard hash (131B XOF)
        if (rhn_blake3_hash(input, v->input_len, got, 131) != 0) return 1;
        if (expect_eq("BLAKE3 hash 131B", got, exp_h, 131)) {
            fprintf(stderr, "  at input_len=%zu\n", v->input_len);
            return 1;
        }
        // 2. One-shot keyed hash (131B XOF) + keyed verify (32B)
        if (rhn_blake3_keyed_hash((const uint8_t *)BLAKE3_TV_KEY, 32, input, v->input_len, got, 131) != 0) return 1;
        if (expect_eq("BLAKE3 keyed_hash 131B", got, exp_k, 131)) {
            fprintf(stderr, "  at input_len=%zu\n", v->input_len);
            return 1;
        }
        if (rhn_blake3_keyed_verify((const uint8_t *)BLAKE3_TV_KEY, 32, input, v->input_len, exp_k, 32) != 0) return 1;
        uint8_t bad_k[32];
        memcpy(bad_k, exp_k, 32);
        bad_k[idx % 32] ^= 0x01;
        if (rhn_blake3_keyed_verify((const uint8_t *)BLAKE3_TV_KEY, 32, input, v->input_len, bad_k, 32) != -2) return 1;

        // 3. One-shot derive_key (131B XOF)
        if (rhn_blake3_derive_key((const uint8_t *)BLAKE3_TV_CTX, strlen(BLAKE3_TV_CTX),
                                  input, v->input_len, got, 131) != 0) return 1;
        if (expect_eq("BLAKE3 derive_key 131B", got, exp_d, 131)) {
            fprintf(stderr, "  at input_len=%zu\n", v->input_len);
            return 1;
        }

        // 4. Streaming splits + seekable XOF + non-mutating finalize check
        const size_t split_sizes[] = { 1, 63, 64, 65, 1023, 1024, 1025, 4096, 16384 };
        for (size_t s = 0; s < sizeof(split_sizes) / sizeof(split_sizes[0]); s++) {
            size_t step_max = split_sizes[s];
            if (step_max == 1 && v->input_len > 2049) continue; // keep test fast on 100 KiB
            Blake3Hasher h;
            rhn_blake3_init(&h);
            size_t pos = 0;
            while (pos < v->input_len) {
                size_t take = v->input_len - pos;
                if (take > step_max) take = step_max;
                if (rhn_blake3_update(&h, input + pos, take) != 0) return 1;
                pos += take;
            }
            if (rhn_blake3_finalize(&h, got, 131) != 0) return 1;
            if (expect_eq("BLAKE3 streaming hash", got, exp_h, 131)) {
                fprintf(stderr, "  at input_len=%zu split=%zu\n", v->input_len, step_max);
                return 1;
            }
            // Test seekable XOF at unaligned offsets (0, 1, 31, 63, 64, 65, 100)
            static const uint64_t seeks[] = { 0, 1, 31, 63, 64, 65, 100 };
            for (size_t sk = 0; sk < sizeof(seeks) / sizeof(seeks[0]); sk++) {
                uint64_t off = seeks[sk];
                size_t rem = 131 - (size_t)off;
                uint8_t sbuf[131];
                if (rhn_blake3_finalize_seek(&h, off, sbuf, rem) != 0) return 1;
                if (expect_eq("BLAKE3 finalize_seek", sbuf, exp_h + off, rem)) return 1;
            }
            rhn_blake3_zeroize(&h);
            if (expect_all_zero("blake3_zeroize", (const uint8_t *)&h, sizeof(h))) return 1;
        }
    }

    // Verify finalize is non-mutating: finalize at 1024B, then append 1024B, finalize at 2048B!
    {
        Blake3Hasher h;
        rhn_blake3_init(&h);
        if (rhn_blake3_update(&h, input, 1024) != 0) return 1;
        uint8_t d1[131], d2[131], exp1[131], exp2[131];
        if (rhn_blake3_finalize(&h, d1, 131) != 0) return 1;
        if (rhn_blake3_update(&h, input + 1024, 1024) != 0) return 1;
        if (rhn_blake3_finalize(&h, d2, 131) != 0) return 1;
        for (size_t idx = 0; idx < BLAKE3_OFFICIAL_VECTOR_COUNT; idx++) {
            if (BLAKE3_OFFICIAL_VECTORS[idx].input_len == 1024) {
                parse_hex(BLAKE3_OFFICIAL_VECTORS[idx].hash_hex, exp1, 131);
                if (expect_eq("BLAKE3 non-mutating finalize @1024", d1, exp1, 131)) return 1;
            }
            if (BLAKE3_OFFICIAL_VECTORS[idx].input_len == 2048) {
                parse_hex(BLAKE3_OFFICIAL_VECTORS[idx].hash_hex, exp2, 131);
                if (expect_eq("BLAKE3 non-mutating finalize @2048", d2, exp2, 131)) return 1;
            }
        }
        rhn_blake3_zeroize(&h);
    }

    // Verify SIMD boundary lengths (32768, 65536, 102400) with unaligned streaming prefix (37B + rest)!
    {
        const size_t big_lens[] = { 4096, 8192, 16384, 32768, 65536, 102400 };
        for (size_t i = 0; i < sizeof(big_lens) / sizeof(big_lens[0]); i++) {
            size_t len = big_lens[i];
            uint8_t d_oneshot[64], d_stream[64];
            if (rhn_blake3_hash(input, len, d_oneshot, 64) != 0) return 1;
            Blake3Hasher h;
            rhn_blake3_init(&h);
            if (rhn_blake3_update(&h, input, 37) != 0) return 1;
            if (rhn_blake3_update(&h, input + 37, len - 37) != 0) return 1;
            if (rhn_blake3_finalize(&h, d_stream, 64) != 0) return 1;
            if (expect_eq("BLAKE3 unaligned prefix vs one-shot", d_stream, d_oneshot, 64)) return 1;
            rhn_blake3_zeroize(&h);
        }
    }

    // Streaming keyed BLAKE3 on both <= 1024B and > 1024B vectors + re-init cv_stack scrubbing
    {
        Blake3Hasher h;
        rhn_blake3_init(&h);
        if (rhn_blake3_update(&h, input, 4096) != 0) return 1;
        // Re-initializing must wipe stale cv_stack from previous 4 KiB hash!
        if (rhn_blake3_init_keyed(&h, (const uint8_t *)BLAKE3_TV_KEY, 32) != 0) return 1;
        if (expect_all_zero("blake3 re-init cv_stack scrub", (const uint8_t *)h.cv_stack, sizeof(h.cv_stack))) return 1;
        uint8_t got[131], exp[131];
        for (size_t idx = 0; idx < BLAKE3_OFFICIAL_VECTOR_COUNT; idx++) {
            if (BLAKE3_OFFICIAL_VECTORS[idx].input_len == 65 ||
                BLAKE3_OFFICIAL_VECTORS[idx].input_len == 1024 ||
                BLAKE3_OFFICIAL_VECTORS[idx].input_len == 4096) {
                size_t len = BLAKE3_OFFICIAL_VECTORS[idx].input_len;
                parse_hex(BLAKE3_OFFICIAL_VECTORS[idx].keyed_hex, exp, 131);
                if (rhn_blake3_init_keyed(&h, (const uint8_t *)BLAKE3_TV_KEY, 32) != 0) return 1;
                if (rhn_blake3_update(&h, input, len) != 0) return 1;
                if (rhn_blake3_finalize(&h, got, 131) != 0) return 1;
                if (expect_eq("BLAKE3 streaming keyed", got, exp, 131)) return 1;
            }
        }
        rhn_blake3_zeroize(&h);
    }

    // Derive-key with multi-chunk context (> 1024 B): one-shot vs streaming parity
    {
        uint8_t ctx_big[2048];
        for (size_t i = 0; i < sizeof(ctx_big); i++) ctx_big[i] = (uint8_t)((i * 7 + 3) & 0xffu);
        uint8_t d1[64], d2[64];
        if (rhn_blake3_derive_key(ctx_big, sizeof(ctx_big), input, 2500, d1, 64) != 0) return 1;
        Blake3Hasher h;
        if (rhn_blake3_init_derive_key(&h, ctx_big, sizeof(ctx_big)) != 0) return 1;
        if (rhn_blake3_update(&h, input, 1000) != 0) return 1;
        if (rhn_blake3_update(&h, input + 1000, 1500) != 0) return 1;
        if (rhn_blake3_finalize(&h, d2, 64) != 0) return 1;
        if (expect_eq("BLAKE3 derive_key >1024B context parity", d1, d2, 64)) return 1;
        rhn_blake3_zeroize(&h);
    }

    // Strict < 2^64 bytes limit, tail near 2^64-1 without premature SIMD overflow,
    // seek near UINT64_MAX, 2^32 chunk_counter crossing, and corrupted state rejection!
    {
        const uint64_t MAX_CC = 18014398509481983ULL; // 2^54 - 1
        Blake3Hasher h;
        uint8_t out[64];
        uint8_t b = 0x55;

        // 1) Exact 2^64 - 1 bytes is valid; +0 bytes OK; +1 byte -> -3 (sticky!)
        rhn_blake3_init(&h);
        h.chunk_counter = MAX_CC;
        h.cv_stack_len = 54; // popcount(2^54 - 1) == 54
        h.blocks_compressed = 15;
        h.buf_len = 63;
        if (rhn_blake3_update(&h, &b, 0) != 0) return 1;
        if (rhn_blake3_finalize(&h, out, 32) != 0) return 1;
        if (rhn_blake3_update(&h, &b, 1) != -3) {
            fprintf(stderr, "FAIL: expected ERR_MSG_TOO_LONG (-3) at exact 2^64 bytes\n");
            return 1;
        }
        if (rhn_blake3_update(&h, &b, 0) != -3) return 1;
        if (rhn_blake3_finalize(&h, out, 32) != -3) return 1;

        // 2) Pre-corrupted exact 2^64 bytes state (buf_len=64 at MAX_CC, blocks=15) -> -1
        rhn_blake3_init(&h);
        h.chunk_counter = MAX_CC;
        h.cv_stack_len = 54;
        h.blocks_compressed = 15;
        h.buf_len = 64;
        if (rhn_blake3_update(&h, &b, 0) != -1) return 1;
        if (rhn_blake3_finalize(&h, out, 32) != -1) return 1;

        // 3) Tail near 2^64 - 1 (16382 bytes remaining from 2^54 - 16 + 1B):
        //    must succeed without premature 16-chunk SIMD overflow, then reject +1B with -3!
        rhn_blake3_init(&h);
        h.chunk_counter = (1ULL << 54) - 16ULL;
        h.cv_stack_len = 50; // popcount((1ULL<<54)-16) == 50
        h.blocks_compressed = 0;
        h.buf_len = 1;
        if (rhn_blake3_update(&h, input, 16382) != 0) {
            fprintf(stderr, "FAIL: blake3 update of 16382B reaching 2^64-1 failed\n");
            return 1;
        }
        if (h.chunk_counter != MAX_CC || h.blocks_compressed != 15 || h.buf_len != 63) {
            fprintf(stderr, "FAIL: unexpected final state at 2^64-1\n");
            return 1;
        }
        if (rhn_blake3_finalize(&h, out, 32) != 0) return 1;
        if (rhn_blake3_update(&h, &b, 1) != -3) return 1;

        // 4) Seek near UINT64_MAX: offset UINT64_MAX - 10, len=10 OK; len=11 -> -3
        rhn_blake3_init(&h);
        if (rhn_blake3_update(&h, input, 100) != 0) return 1;
        if (rhn_blake3_finalize_seek(&h, UINT64_MAX - 10ULL, out, 10) != 0) return 1;
        if (rhn_blake3_finalize_seek(&h, UINT64_MAX - 10ULL, out, 11) != -3) return 1;

        // 5) Synthetic intra-batch 2^32 chunk_counter rollover (low 32-bit word wrap -> t_hi++):
        //    start one chunk before 0xFFFFFFF8 / 0xFFFFFFFC / 0xFFFFFFFE with a full 1024B buffered
        //    chunk so flushing the first byte aligns SIMD batches to cross 0xFFFFFFFF -> 0x100000000
        //    MID-BATCH across 16-chunk (AVX-512), 8-chunk (AVX2), and 4-chunk (portable) paths,
        //    then verify exact parity against 64-byte incremental streaming!
        {
            static const struct {
                uint64_t prev_cc;
                uint8_t prev_popcnt;
                size_t bulk_len;
            } crossings[] = {
                { 0xFFFFFFF7ULL, 31, 17 * 1024 + 13 }, // flushes to 0xFFFFFFF8 -> 16-chunk crosses 2^32 mid-batch
                { 0xFFFFFFFBULL, 31,  9 * 1024 + 13 }, // flushes to 0xFFFFFFFC ->  8-chunk crosses 2^32 mid-batch
                { 0xFFFFFFFDULL, 31,  5 * 1024 + 13 }, // flushes to 0xFFFFFFFE ->  4-chunk crosses 2^32 mid-batch
            };
            for (size_t c = 0; c < sizeof(crossings) / sizeof(crossings[0]); c++) {
                Blake3Hasher h_bulk, h_step;
                rhn_blake3_init(&h_bulk);
                h_bulk.chunk_counter = crossings[c].prev_cc;
                h_bulk.cv_stack_len = crossings[c].prev_popcnt;
                h_bulk.blocks_compressed = 15;
                h_bulk.buf_len = 64;
                h_step = h_bulk;
                size_t total = crossings[c].bulk_len;
                if (rhn_blake3_update(&h_bulk, input, total) != 0) return 1;
                for (size_t off = 0; off < total; off += 64) {
                    size_t step = total - off;
                    if (step > 64) step = 64;
                    if (rhn_blake3_update(&h_step, input + off, step) != 0) return 1;
                }
                uint8_t d_bulk[64], d_step[64];
                if (rhn_blake3_finalize(&h_bulk, d_bulk, 64) != 0) return 1;
                if (rhn_blake3_finalize(&h_step, d_step, 64) != 0) return 1;
                if (expect_eq("BLAKE3 intra-batch 2^32 rollover SIMD vs 64B", d_bulk, d_step, 64)) return 1;
                rhn_blake3_zeroize(&h_bulk);
                rhn_blake3_zeroize(&h_step);
            }
        }

        // 6) Uninitialized zero-filled & post-zeroize Blake3Hasher must be rejected (-1)
        memset(&h, 0, sizeof(h));
        if (rhn_blake3_update(&h, &b, 1) != -1 || rhn_blake3_finalize(&h, out, 32) != -1 ||
            rhn_blake3_finalize_seek(&h, 0, out, 32) != -1) return 1;
        rhn_blake3_init(&h);
        rhn_blake3_zeroize(&h);
        if (rhn_blake3_update(&h, &b, 1) != -1 || rhn_blake3_finalize(&h, out, 32) != -1 ||
            rhn_blake3_finalize_seek(&h, 0, out, 32) != -1) return 1;

        // 7) Corrupted Blake3Hasher states rejected with -1
        rhn_blake3_init(&h);
        h.chunk_counter = 1; h.cv_stack_len = 0; h.buf_len = 1; // popcount mismatch
        if (rhn_blake3_update(&h, &b, 1) != -1 || rhn_blake3_finalize(&h, out, 32) != -1) return 1;

        rhn_blake3_init(&h);
        h.chunk_counter = 0; h.cv_stack_len = 1; // popcount mismatch
        if (rhn_blake3_update(&h, &b, 1) != -1 || rhn_blake3_finalize(&h, out, 32) != -1) return 1;

        rhn_blake3_init(&h);
        h.chunk_counter = MAX_CC + 1ULL; h.cv_stack_len = 1; h.buf_len = 1; // > MAX_CC
        if (rhn_blake3_update(&h, &b, 1) != -1 || rhn_blake3_finalize(&h, out, 32) != -1) return 1;

        rhn_blake3_init(&h);
        h.flags = 8; // FLAG_ROOT forbidden in public state
        if (rhn_blake3_update(&h, &b, 1) != -1 || rhn_blake3_finalize(&h, out, 32) != -1) return 1;

        rhn_blake3_init(&h);
        h.flags = 32; // FLAG_DERIVE_KEY_CONTEXT internal only
        if (rhn_blake3_update(&h, &b, 1) != -1 || rhn_blake3_finalize(&h, out, 32) != -1) return 1;

        rhn_blake3_init(&h);
        h.blocks_compressed = 1; h.buf_len = 0; // lazy-buffer invariant violated
        if (rhn_blake3_update(&h, &b, 1) != -1 || rhn_blake3_finalize(&h, out, 32) != -1) return 1;

        rhn_blake3_init(&h);
        h.chunk_counter = 1; h.cv_stack_len = 1; h.buf_len = 0; // lazy-buffer invariant violated
        if (rhn_blake3_update(&h, &b, 1) != -1 || rhn_blake3_finalize(&h, out, 32) != -1) return 1;

        rhn_blake3_init(&h);
        h.state_status = 3; // invalid state_status enum
        if (rhn_blake3_update(&h, &b, 1) != -1 || rhn_blake3_finalize(&h, out, 32) != -1) return 1;

        rhn_blake3_zeroize(&h);
    }

    free(input);
    printf("PASS: BLAKE3 all %zu official test vectors x 3 modes x 131B XOF + streaming + seek + bounds/state checks\n",
           BLAKE3_OFFICIAL_VECTOR_COUNT);
    return 0;
}

// ============================================================================
// 4. `--checked-exports` C-Boundary Wrapper Tests across ALL 3 Modules
// ============================================================================

static int test_checked_exports(void) {
    uint8_t key[32] = {0}, nonce[12] = {0}, aad[8] = {0}, buf[64] = {0}, out[64] = {0}, tag[16] = {0};
    int32_t rc = -99;

    // Valid calls -> RHENIUM_CHECKED_OK and inner rc == 0
    if (rhn_chacha20_poly1305_seal_checked(key, 32, nonce, 12, aad, 8, buf, 32, out, 32, tag, 16, &rc) != RHENIUM_CHECKED_OK || rc != 0) {
        fprintf(stderr, "FAIL: seal_checked valid call\n");
        return 1;
    }
    // Two-level contract: valid pointers but auth failure -> RHENIUM_CHECKED_OK with rc == -2 + plaintext zeroed!
    {
        uint8_t bad_tag[16], pt_out[32];
        memcpy(bad_tag, tag, 16);
        bad_tag[0] ^= 0x01;
        memset(pt_out, 0xCC, sizeof(pt_out));
        rc = 99;
        if (rhn_chacha20_poly1305_open_checked(key, 32, nonce, 12, aad, 8, out, 32, bad_tag, 16, pt_out, 32, &rc) != RHENIUM_CHECKED_OK || rc != -2) {
            fprintf(stderr, "FAIL: open_checked auth failure contract\n");
            return 1;
        }
        if (expect_all_zero("open_checked auth failure zeroize", pt_out, 32)) return 1;
    }
    // Two-level contract: valid pointers but invalid key length -> RHENIUM_CHECKED_OK with rc == -1
    rc = 99;
    if (rhn_chacha20_poly1305_seal_checked(key, 31, nonce, 12, aad, 8, buf, 32, out, 32, tag, 16, &rc) != RHENIUM_CHECKED_OK || rc != -1) {
        fprintf(stderr, "FAIL: seal_checked bad key len contract\n");
        return 1;
    }
    // Two-level contract: valid pointers but counter overflow -> RHENIUM_CHECKED_OK with rc == -3
    {
        uint8_t big_in[65] = {0}, big_out[65] = {0};
        rc = 99;
        if (rhn_chacha20_xor_checked(key, 32, 0xFFFFFFFFu, nonce, 12, big_in, 65, big_out, 65, &rc) != RHENIUM_CHECKED_OK || rc != -3) {
            fprintf(stderr, "FAIL: chacha20_xor_checked counter overflow contract\n");
            return 1;
        }
    }
    // Two-level contract: MAC verify wrappers returning RHENIUM_CHECKED_OK with rc == -2 on tampered tag
    {
        uint8_t mac32[32] = {0};
        rc = 99;
        if (rhn_poly1305_verify_checked(key, 32, buf, 32, tag, 16, &rc) != RHENIUM_CHECKED_OK || rc != -2) return 1;
        rc = 99;
        if (rhn_hmac_sha256_verify_checked(key, 32, buf, 32, mac32, 32, &rc) != RHENIUM_CHECKED_OK || rc != -2) return 1;
        rc = 99;
        if (rhn_blake3_keyed_verify_checked(key, 32, buf, 32, mac32, 32, &rc) != RHENIUM_CHECKED_OK || rc != -2) return 1;
    }
    // NULL out_result -> RHENIUM_CHECKED_ERR_NULL_POINTER
    if (rhn_chacha20_poly1305_seal_checked(key, 32, nonce, 12, aad, 8, buf, 32, out, 32, tag, 16, NULL) != RHENIUM_CHECKED_ERR_NULL_POINTER) {
        fprintf(stderr, "FAIL: seal_checked NULL out_result\n");
        return 1;
    }
    // NULL non-empty slice -> RHENIUM_CHECKED_ERR_NULL_POINTER
    if (rhn_chacha20_poly1305_seal_checked(NULL, 32, nonce, 12, aad, 8, buf, 32, out, 32, tag, 16, &rc) != RHENIUM_CHECKED_ERR_NULL_POINTER) {
        fprintf(stderr, "FAIL: seal_checked NULL key\n");
        return 1;
    }
    // Overlapping plaintext & ciphertext -> RHENIUM_CHECKED_ERR_OVERLAP
    if (rhn_chacha20_poly1305_seal_checked(key, 32, nonce, 12, aad, 8, buf, 32, buf + 16, 32, tag, 16, &rc) != RHENIUM_CHECKED_ERR_OVERLAP) {
        fprintf(stderr, "FAIL: seal_checked overlapping buffers\n");
        return 1;
    }
    // Size overflow -> RHENIUM_CHECKED_ERR_SIZE_OVERFLOW
    if (rhn_chacha20_xor_checked(key, 32, 1, nonce, 12, buf, SIZE_MAX, out, SIZE_MAX, &rc) != RHENIUM_CHECKED_ERR_SIZE_OVERFLOW) {
        fprintf(stderr, "FAIL: chacha20_xor_checked size overflow\n");
        return 1;
    }
    // SHA-256 checked exports: valid, NULL state, overlap, misaligned state
    {
        uint8_t digest[32];
        if (rhn_sha256_checked(buf, 32, digest, 32, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
        if (rhn_sha256_checked(buf, 32, buf, 32, &rc) != RHENIUM_CHECKED_ERR_OVERLAP) return 1;
        if (rhn_sha256_init_checked(NULL) != RHENIUM_CHECKED_ERR_NULL_POINTER) return 1;
        _Alignas(16) uint8_t raw[sizeof(Sha256State) + 16];
        Sha256State *misaligned = (Sha256State *)(uintptr_t)(raw + 1);
        if (rhn_sha256_init_checked(misaligned) != RHENIUM_CHECKED_ERR_MISALIGNED) {
            fprintf(stderr, "FAIL: sha256_init_checked misaligned\n");
            return 1;
        }
    }
    // BLAKE3 checked exports: valid, NULL, overlap, misaligned
    {
        uint8_t digest[32];
        if (rhn_blake3_hash_checked(buf, 32, digest, 32, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
        if (rhn_blake3_hash_checked(buf, 32, buf + 8, 32, &rc) != RHENIUM_CHECKED_ERR_OVERLAP) return 1;
        if (rhn_blake3_init_checked(NULL) != RHENIUM_CHECKED_ERR_NULL_POINTER) return 1;
        _Alignas(16) uint8_t raw[sizeof(Blake3Hasher) + 16];
        Blake3Hasher *misaligned = (Blake3Hasher *)(uintptr_t)(raw + 1);
        if (rhn_blake3_init_checked(misaligned) != RHENIUM_CHECKED_ERR_MISALIGNED) {
            fprintf(stderr, "FAIL: blake3_init_checked misaligned\n");
            return 1;
        }
    }
    // Regression: read-only input slice aliasing MUST be allowed by --checked-exports
    {
        uint8_t d32[32], blk64[64], mac16[16];
        if (rhn_hmac_sha256_checked(key, 32, key, 32, d32, 32, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
        if (rhn_hmac_sha256_verify_checked(key, 32, key, 32, d32, 32, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
        if (rhn_blake3_keyed_hash_checked(key, 32, key, 32, d32, 32, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
        if (rhn_blake3_keyed_verify_checked(key, 32, key, 32, d32, 32, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
        if (rhn_blake3_derive_key_checked(key, 16, key, 16, d32, 32, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
        if (rhn_chacha20_block_checked(key, 32, 0, key, 12, blk64, 64, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
        if (rhn_chacha20_xor_checked(key, 32, 1, key, 12, key, 16, out, 16, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
        if (rhn_poly1305_mac_checked(key, 32, key, 16, mac16, 16, &rc) != RHENIUM_CHECKED_OK || rc != 0) return 1;
        // Output slice MUST still reject overlap with read-only inputs
        if (rhn_hmac_sha256_checked(d32, 32, d32, 32, d32, 32, &rc) != RHENIUM_CHECKED_ERR_OVERLAP) return 1;
        if (rhn_blake3_keyed_hash_checked(d32, 32, d32, 32, d32, 32, &rc) != RHENIUM_CHECKED_ERR_OVERLAP) return 1;
        if (rhn_chacha20_xor_checked(blk64, 32, 1, blk64, 12, blk64, 16, blk64, 16, &rc) != RHENIUM_CHECKED_ERR_OVERLAP) return 1;
        if (rhn_poly1305_mac_checked(blk64, 32, blk64, 16, blk64, 16, &rc) != RHENIUM_CHECKED_ERR_OVERLAP) return 1;
    }
    printf("PASS: --checked-exports boundary wrapper tests (OK / -1 / -2 / -3 / NULL / OVERLAP / MISALIGNED / SIZE_OVERFLOW)\n");
    return 0;
}

int main(void) {
    if (test_rfc8439_chacha20_blocks()) return 1;
    if (test_rfc8439_chacha20_encrypt()) return 1;
    if (test_rfc8439_poly1305()) return 1;
    if (test_rfc8439_aead()) return 1;
    if (test_chacha20_counter_boundaries()) return 1;
    if (test_poly1305_state_lifecycle()) return 1;
    if (test_aead_self_consistency()) return 1;
    printf("PASS: RFC 8439 all official vectors (§2.3.2, §2.4.2, §2.5.2, §2.8.2, App A.1-A.5) + counter bounds + auth zeroize\n");
#ifdef WITH_OPENSSL
    if (test_aead_vs_openssl()) return 1;
#endif
    if (test_exhaustive_0_4096()) return 1;
    if (test_aead_stitch_boundaries()) return 1;
    if (test_large_1mib_differential()) return 1;
    if (test_streaming_boundaries()) return 1;

    if (test_sha256_official_vectors()) return 1;
    if (test_rfc4231_hmac_sha256()) return 1;
    printf("PASS: FIPS 180-4 SHA-256 (incl. 1M 'a' + 2^61 overflow) & RFC 4231 HMAC-SHA256 TC1-TC7\n");
#ifdef WITH_OPENSSL
    if (test_sha256_hmac_vs_openssl()) return 1;
#endif

    if (test_blake3_official_vectors()) return 1;
    if (test_checked_exports()) return 1;

    printf("ALL CRYPTO TESTS PASSED!\n");
    return 0;
}
