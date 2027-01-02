// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crc32c.h"
#include "xxh64.h"
#include "siphash.h"

static uint32_t g_checks = 0;

static void check_u32(const char *label, uint32_t got, uint32_t exp) {
    g_checks++;
    if (got != exp) {
        fprintf(stderr, "FAIL [%s]: got 0x%08x, expected 0x%08x\n", label, got, exp);
        exit(1);
    }
}

static void check_u64(const char *label, uint64_t got, uint64_t exp) {
    g_checks++;
    if (got != exp) {
        fprintf(stderr, "FAIL [%s]: got 0x%016llx, expected 0x%016llx\n",
                label, (unsigned long long)got, (unsigned long long)exp);
        exit(1);
    }
}

static void check_i32(const char *label, int32_t got, int32_t exp) {
    g_checks++;
    if (got != exp) {
        fprintf(stderr, "FAIL [%s]: got %d, expected %d\n", label, got, exp);
        exit(1);
    }
}

// Bit-by-bit CRC-32C reference (Castagnoli reflected polynomial 0x82F63B78).
static uint32_t ref_crc32c(const uint8_t *data, size_t len) {
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        c ^= data[i];
        for (int b = 0; b < 8; b++) {
            c = (c & 1u) ? ((c >> 1) ^ 0x82F63B78u) : (c >> 1);
        }
    }
    return c ^ 0xFFFFFFFFu;
}

static void test_crc32c(void) {
    // 1. Official RFC 3720 Section B.4 test vectors
    const uint8_t empty[1] = { 0 };
    check_u32("crc32c/empty", rhn_crc32c(empty, 0), 0x00000000u);

    const uint8_t digits[] = "123456789";
    check_u32("crc32c/123456789", rhn_crc32c(digits, 9), 0xE3069283u);

    uint8_t zeros[32];
    memset(zeros, 0x00, sizeof(zeros));
    check_u32("crc32c/rfc3720_32x00", rhn_crc32c(zeros, 32), 0x8A9136AAu);

    uint8_t ones[32];
    memset(ones, 0xFF, sizeof(ones));
    check_u32("crc32c/rfc3720_32xff", rhn_crc32c(ones, 32), 0x62A8AB43u);

    uint8_t inc[32];
    uint8_t dec[32];
    for (size_t i = 0; i < 32; i++) {
        inc[i] = (uint8_t)i;
        dec[i] = (uint8_t)(31u - i);
    }
    check_u32("crc32c/rfc3720_inc32", rhn_crc32c(inc, 32), 0x46DD794Eu);
    check_u32("crc32c/rfc3720_dec32", rhn_crc32c(dec, 32), 0x113FDB5Cu);

    // RFC 3720 Section B.4 48-byte iSCSI Read Command PDU
    const uint8_t iscsi_pdu[48] = {
        0x01, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00,
        0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x18,
        0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    check_u32("crc32c/rfc3720_iscsi_pdu", rhn_crc32c(iscsi_pdu, 48), 0xD9963A56u);

    // 2. Streaming init/update/final + extend + reference parity across lengths 0..1024
    uint8_t buf[1024];
    uint32_t rng = 0x12345678u;
    for (size_t i = 0; i < sizeof(buf); i++) {
        rng = rng * 1664525u + 1013904223u;
        buf[i] = (uint8_t)(rng >> 24);
    }

    for (size_t n = 0; n <= 128; n++) {
        uint32_t expected = ref_crc32c(buf, n);
        uint32_t got = rhn_crc32c(buf, n);
        check_u32("crc32c/oneshot_ref", got, expected);

        // Byte-by-byte streaming
        uint32_t st = rhn_crc32c_init();
        for (size_t i = 0; i < n; i++) {
            st = rhn_crc32c_update(st, buf + i, 1);
        }
        check_u32("crc32c/stream_1b", rhn_crc32c_final(st), expected);

        // Two-way split via crc32c_extend
        size_t split = n / 3;
        uint32_t c1 = rhn_crc32c(buf, split);
        uint32_t c2 = rhn_crc32c_extend(c1, buf + split, n - split);
        check_u32("crc32c/extend_split", c2, expected);
    }

    // Odd chunk sizes across 1024 bytes
    uint32_t ref_1k = ref_crc32c(buf, sizeof(buf));
    check_u32("crc32c/1024_oneshot", rhn_crc32c(buf, sizeof(buf)), ref_1k);
    static const size_t chunks[] = { 1, 3, 7, 8, 9, 13, 16, 31, 64, 127 };
    for (size_t ci = 0; ci < sizeof(chunks) / sizeof(chunks[0]); ci++) {
        uint32_t st = rhn_crc32c_init();
        size_t pos = 0;
        while (pos < sizeof(buf)) {
            size_t step = chunks[ci];
            if (step > sizeof(buf) - pos) step = sizeof(buf) - pos;
            st = rhn_crc32c_update(st, buf + pos, step);
            pos += step;
        }
        check_u32("crc32c/chunked_1024", rhn_crc32c_final(st), ref_1k);
    }

    // 3. Checked-export wrapper verification
    uint32_t checked_out = 0;
    rhenium_checked_status_t st_ok = rhn_crc32c_checked(digits, 9, &checked_out);
    check_i32("crc32c/checked_ok", (int32_t)st_ok, (int32_t)RHENIUM_CHECKED_OK);
    check_u32("crc32c/checked_val", checked_out, 0xE3069283u);

    rhenium_checked_status_t st_null = rhn_crc32c_checked(NULL, 4, &checked_out);
    check_i32("crc32c/checked_null", (int32_t)st_null, (int32_t)RHENIUM_CHECKED_ERR_NULL_POINTER);
}

static void test_xxh64(void) {
    // 1. Official xxHash64 sanity buffer (PRIME32_1 = 2654435761, PRIME64_GEN = 0x9E3779B185EBCA8D)
    const uint64_t PRIME32 = 2654435761ULL;
    const uint64_t PRIME64_GEN = 0x9E3779B185EBCA8DULL;
    uint8_t sanity[256];
    uint64_t bg = PRIME32;
    for (size_t i = 0; i < sizeof(sanity); i++) {
        sanity[i] = (uint8_t)(bg >> 56);
        bg *= PRIME64_GEN;
    }

    typedef struct {
        size_t len;
        uint64_t seed;
        uint64_t expected;
    } Xxh64Vec;

    static const Xxh64Vec official[] = {
        {   0, 0ULL,        0xEF46DB3751D8E999ULL },
        {   0, 2654435761ULL, 0xAC75FDA2929B17EFULL },
        {   1, 0ULL,        0xE934A84ADB052768ULL },
        {   1, 2654435761ULL, 0x5014607643A9B4C3ULL },
        {   4, 0ULL,        0x9136A0DCA57457EEULL },
        {   4, 2654435761ULL, 0xCAAB286BD8E9FDB5ULL },
        {  14, 0ULL,        0x8282DCC4994E35C8ULL },
        {  14, 2654435761ULL, 0xC3BD6BF63DEB6DF0ULL },
        {  31, 0ULL,        0x299B39A290E6D783ULL },
        {  32, 0ULL,        0x18B216492BB44B70ULL },
        {  33, 0ULL,        0x55C8DC3E578F5B59ULL },
        {  64, 0ULL,        0xEF558F8ACAC2B5CDULL },
        { 100, 0ULL,        0x4BFE019CD91D9EA4ULL },
        { 222, 0ULL,        0xB641AE8CB691C174ULL },
        { 222, 2654435761ULL, 0x20CB8AB7AE10C14AULL },
    };

    for (size_t i = 0; i < sizeof(official) / sizeof(official[0]); i++) {
        size_t n = official[i].len;
        uint64_t seed = official[i].seed;
        uint64_t exp = official[i].expected;

        // One-shot
        check_u64("xxh64/official_oneshot", rhn_xxh64(sanity, n, seed), exp);

        // Byte-by-byte streaming + intermediate non-destructive digest check
        Xxh64State st;
        rhn_xxh64_init(&st, seed);
        for (size_t p = 0; p < n; p++) {
            check_i32("xxh64/stream_1b_upd", rhn_xxh64_update(&st, sanity + p, 1), 0);
            uint64_t mid = 0;
            check_i32("xxh64/stream_1b_mid", rhn_xxh64_digest(&st, &mid), 0);
            check_u64("xxh64/stream_1b_mid_eq", mid, rhn_xxh64(sanity, p + 1, seed));
        }
        uint64_t d1 = 0, d2 = 0;
        check_i32("xxh64/stream_1b_fin1", rhn_xxh64_digest(&st, &d1), 0);
        check_i32("xxh64/stream_1b_fin2", rhn_xxh64_digest(&st, &d2), 0);
        check_u64("xxh64/stream_1b_eq", d1, exp);
        check_u64("xxh64/stream_nondestructive", d2, exp);
    }

    // 2. Famous string vectors
    const uint8_t s_spam[] = "Nobody inspects the spammish repetition";
    check_u64("xxh64/spam", rhn_xxh64(s_spam, sizeof(s_spam) - 1, 0), 0xFBCEA83C8A378BF1ULL);
    check_u64("xxh64/abc", rhn_xxh64((const uint8_t *)"abc", 3, 0), 0x44BC2CF5AD770999ULL);

    // 3. Chunk-boundary sweep across 512 bytes with varied seeds
    uint8_t big[512];
    for (size_t i = 0; i < sizeof(big); i++) big[i] = (uint8_t)((i * 73u + 19u) & 0xFFu);
    static const uint64_t seeds[] = { 0ULL, 1ULL, 0x0123456789ABCDEFULL, 0xFFFFFFFFFFFFFFFFULL };
    static const size_t steps[] = { 1, 2, 3, 7, 15, 16, 31, 32, 33, 63, 64, 100 };
    for (size_t si = 0; si < sizeof(seeds) / sizeof(seeds[0]); si++) {
        uint64_t ref = rhn_xxh64(big, sizeof(big), seeds[si]);
        for (size_t ci = 0; ci < sizeof(steps) / sizeof(steps[0]); ci++) {
            Xxh64State st;
            rhn_xxh64_init(&st, seeds[si]);
            size_t pos = 0;
            while (pos < sizeof(big)) {
                size_t k = steps[ci];
                if (k > sizeof(big) - pos) k = sizeof(big) - pos;
                check_i32("xxh64/chunk_upd", rhn_xxh64_update(&st, big + pos, k), 0);
                pos += k;
            }
            uint64_t out = 0;
            check_i32("xxh64/chunk_dig", rhn_xxh64_digest(&st, &out), 0);
            check_u64("xxh64/chunk_eq", out, ref);
        }
    }

    // 4. Negative C ABI state validation (zeroed / corrupted state)
    Xxh64State bad;
    memset(&bad, 0, sizeof(bad));
    uint64_t out = 0;
    check_i32("xxh64/uninit_upd", rhn_xxh64_update(&bad, sanity, 4), -1);
    check_i32("xxh64/uninit_dig", rhn_xxh64_digest(&bad, &out), -1);

    rhn_xxh64_init(&bad, 0);
    bad.memsize = 32; // corrupt memsize
    check_i32("xxh64/corrupt_memsize", rhn_xxh64_digest(&bad, &out), -1);

    // 5. Checked-export wrapper
    uint64_t chk = 0;
    rhenium_checked_status_t cst = rhn_xxh64_checked(sanity, 222, 0, &chk);
    check_i32("xxh64/checked_ok", (int32_t)cst, (int32_t)RHENIUM_CHECKED_OK);
    check_u64("xxh64/checked_val", chk, 0xB641AE8CB691C174ULL);
}

static void test_siphash(void) {
    // Official Aumasson & Bernstein 64-vector table for SipHash-2-4
    // (key = 00 01 .. 0f, msg_len = 0..63 with bytes 00 01 .. msg_len-1)
    static const uint64_t vec_2_4[64] = {
        0x726fdb47dd0e0e31ULL, 0x74f839c593dc67fdULL, 0x0d6c8009d9a94f5aULL, 0x85676696d7fb7e2dULL,
        0xcf2794e0277187b7ULL, 0x18765564cd99a68dULL, 0xcbc9466e58fee3ceULL, 0xab0200f58b01d137ULL,
        0x93f5f5799a932462ULL, 0x9e0082df0ba9e4b0ULL, 0x7a5dbbc594ddb9f3ULL, 0xf4b32f46226bada7ULL,
        0x751e8fbc860ee5fbULL, 0x14ea5627c0843d90ULL, 0xf723ca908e7af2eeULL, 0xa129ca6149be45e5ULL,
        0x3f2acc7f57c29bdbULL, 0x699ae9f52cbe4794ULL, 0x4bc1b3f0968dd39cULL, 0xbb6dc91da77961bdULL,
        0xbed65cf21aa2ee98ULL, 0xd0f2cbb02e3b67c7ULL, 0x93536795e3a33e88ULL, 0xa80c038ccd5ccec8ULL,
        0xb8ad50c6f649af94ULL, 0xbce192de8a85b8eaULL, 0x17d835b85bbb15f3ULL, 0x2f2e6163076bcfadULL,
        0xde4daaaca71dc9a5ULL, 0xa6a2506687956571ULL, 0xad87a3535c49ef28ULL, 0x32d892fad841c342ULL,
        0x7127512f72f27cceULL, 0xa7f32346f95978e3ULL, 0x12e0b01abb051238ULL, 0x15e034d40fa197aeULL,
        0x314dffbe0815a3b4ULL, 0x027990f029623981ULL, 0xcadcd4e59ef40c4dULL, 0x9abfd8766a33735cULL,
        0x0e3ea96b5304a7d0ULL, 0xad0c42d6fc585992ULL, 0x187306c89bc215a9ULL, 0xd4a60abcf3792b95ULL,
        0xf935451de4f21df2ULL, 0xa9538f0419755787ULL, 0xdb9acddff56ca510ULL, 0xd06c98cd5c0975ebULL,
        0xe612a3cb9ecba951ULL, 0xc766e62cfcadaf96ULL, 0xee64435a9752fe72ULL, 0xa192d576b245165aULL,
        0x0a8787bf8ecb74b2ULL, 0x81b3e73d20b49b6fULL, 0x7fa8220ba3b2eceaULL, 0x245731c13ca42499ULL,
        0xb78dbfaf3a8d83bdULL, 0xea1ad565322a1a0bULL, 0x60e61c23a3795013ULL, 0x6606d7e446282b93ULL,
        0x6ca4ecb15c5f91e1ULL, 0x9f626da15c9625f3ULL, 0xe51b38608ef25f57ULL, 0x958a324ceb064572ULL,
    };

    // Official 64-vector table for SipHash-1-3
    static const uint64_t vec_1_3[64] = {
        0xabac0158050fc4dcULL, 0xc9f49bf37d57ca93ULL, 0x82cb9b024dc7d44dULL, 0x8bf80ab8e7ddf7fbULL,
        0xcf75576088d38328ULL, 0xdef9d52f49533b67ULL, 0xc50d2b50c59f22a7ULL, 0xd3927d989bb11140ULL,
        0x369095118d299a8eULL, 0x25a48eb36c063de4ULL, 0x79de85ee92ff097fULL, 0x70c118c1f94dc352ULL,
        0x78a384b157b4d9a2ULL, 0x306f760c1229ffa7ULL, 0x605aa111c0f95d34ULL, 0xd320d86d2a519956ULL,
        0xcc4fdd1a7d908b66ULL, 0x9cf2689063dbd80cULL, 0x8ffc389cb473e63eULL, 0xf21f9de58d297d1cULL,
        0xc0dc2f46a6cce040ULL, 0xb992abfe2b45f844ULL, 0x7ffe7b9ba320872eULL, 0x525a0e7fdae6c123ULL,
        0xf464aeb267349c8cULL, 0x45cd5928705b0979ULL, 0x3a3e35e3ca9913a5ULL, 0xa91dc74e4ade3b35ULL,
        0xfb0bed02ef6cd00dULL, 0x88d93cb44ab1e1f4ULL, 0x540f11d643c5e663ULL, 0x2370dd1f8c21d1bcULL,
        0x81157b6c16a7b60dULL, 0x4d54b9e57a8ff9bfULL, 0x759f12781f2a753eULL, 0xcea1a3bebf186b91ULL,
        0x2cf508d3ada26206ULL, 0xb6101c2da3c33057ULL, 0xb3f47496ae3a36a1ULL, 0x626b57547b108392ULL,
        0xc1d2363299e41531ULL, 0x667cc1923f1ad944ULL, 0x65704ffec8138825ULL, 0x24f280d1c28949a6ULL,
        0xc2ca1cedfaf8876bULL, 0xc2164bfc9f042196ULL, 0xa16e9c9368b1d623ULL, 0x49fb169c8b5114fdULL,
        0x9f3143f8df074c46ULL, 0xc6fdaf2412cc86b3ULL, 0x7eaf49d10a52098fULL, 0x1cf313559d292f9aULL,
        0xc44a30dda2f41f12ULL, 0x36fae98943a71ed0ULL, 0x318fb34c73f0bce6ULL, 0xa27abf3670a7e980ULL,
        0xb4bcc0db243c6d75ULL, 0x23f8d852fdb71513ULL, 0x8f035f4da67d8a08ULL, 0xd89cd0e5b7e8f148ULL,
        0xf6f4e6bcf7a644eeULL, 0xaec59ad80f1837f2ULL, 0xc3b2f6154b6694e0ULL, 0x9d199062b7bbb3a8ULL,
    };

    uint8_t key[16];
    uint8_t msg[64];
    for (size_t i = 0; i < 16; i++) key[i] = (uint8_t)i;
    for (size_t i = 0; i < 64; i++) msg[i] = (uint8_t)i;
    const uint64_t k0 = 0x0706050403020100ULL;
    const uint64_t k1 = 0x0f0e0d0c0b0a0908ULL;

    for (size_t n = 0; n < 64; n++) {
        uint64_t h24 = 0, h24k = 0, h13 = 0, h13k = 0;
        check_i32("sip24/oneshot_rc", rhn_siphash24(key, 16, msg, n, &h24), 0);
        check_u64("sip24/oneshot_val", h24, vec_2_4[n]);
        check_i32("sip24/keys_rc", rhn_siphash24_keys(k0, k1, msg, n, &h24k), 0);
        check_u64("sip24/keys_val", h24k, vec_2_4[n]);

        check_i32("sip13/oneshot_rc", rhn_siphash13(key, 16, msg, n, &h13), 0);
        check_u64("sip13/oneshot_val", h13, vec_1_3[n]);
        check_i32("sip13/keys_rc", rhn_siphash13_keys(k0, k1, msg, n, &h13k), 0);
        check_u64("sip13/keys_val", h13k, vec_1_3[n]);

        // Constant-time verify (pass + bit-flipped fail)
        check_i32("sip24/verify_ok", rhn_siphash24_verify(key, 16, msg, n, vec_2_4[n]), 0);
        check_i32("sip24/verify_bad", rhn_siphash24_verify(key, 16, msg, n, vec_2_4[n] ^ 1ULL), -2);
        check_i32("sip13/verify_ok", rhn_siphash13_verify(key, 16, msg, n, vec_1_3[n]), 0);
        check_i32("sip13/verify_bad", rhn_siphash13_verify(key, 16, msg, n, vec_1_3[n] ^ (1ULL << 63)), -2);

        // Byte-by-byte streaming for both SipHash-2-4 and SipHash-1-3
        SipHashState st24, st13;
        check_i32("sip24/stream_init", rhn_siphash24_init(&st24, key, 16), 0);
        check_i32("sip13/stream_init", rhn_siphash13_init(&st13, key, 16), 0);
        for (size_t p = 0; p < n; p++) {
            check_i32("sip24/stream_upd", rhn_siphash_update(&st24, msg + p, 1), 0);
            check_i32("sip13/stream_upd", rhn_siphash_update(&st13, msg + p, 1), 0);
        }
        uint64_t sh24 = 0, sh13 = 0;
        check_i32("sip24/stream_fin", rhn_siphash_final(&st24, &sh24), 0);
        check_u64("sip24/stream_val", sh24, vec_2_4[n]);
        check_i32("sip13/stream_fin", rhn_siphash_final(&st13, &sh13), 0);
        check_u64("sip13/stream_val", sh13, vec_1_3[n]);

        // Use-after-final must fail cleanly and state must be zeroized
        check_i32("sip24/use_after_fin_upd", rhn_siphash_update(&st24, msg, 1), -1);
        check_i32("sip24/use_after_fin_fin", rhn_siphash_final(&st24, &sh24), -1);
        check_u64("sip24/zeroized_v0", st24.v0, 0ULL);
        check_u64("sip24/zeroized_v3", st24.v3, 0ULL);
    }

    // Multi-chunk streaming (>= 8-byte fast loop + partial buffer fill + tail boundaries)
    const size_t sip_chunks[] = { 3, 5, 7, 8, 11, 16, 23, 64 };
    for (size_t ci = 0; ci < sizeof(sip_chunks) / sizeof(sip_chunks[0]); ci++) {
        const size_t csz = sip_chunks[ci];
        for (size_t n = 0; n < 64; n++) {
            SipHashState s24, s13;
            check_i32("sip24/mc_init", rhn_siphash24_init(&s24, key, 16), 0);
            check_i32("sip13/mc_init", rhn_siphash13_init(&s13, key, 16), 0);
            for (size_t pos = 0; pos < n; ) {
                size_t take = (n - pos < csz) ? (n - pos) : csz;
                check_i32("sip24/mc_upd", rhn_siphash_update(&s24, msg + pos, take), 0);
                check_i32("sip13/mc_upd", rhn_siphash_update(&s13, msg + pos, take), 0);
                pos += take;
            }
            uint64_t o24 = 0, o13 = 0;
            check_i32("sip24/mc_fin", rhn_siphash_final(&s24, &o24), 0);
            check_i32("sip13/mc_fin", rhn_siphash_final(&s13, &o13), 0);
            check_u64("sip24/mc_val", o24, vec_2_4[n]);
            check_u64("sip13/mc_val", o13, vec_1_3[n]);
        }
    }

    // Invalid key length & uninitialized state checks
    uint64_t out = 0;
    check_i32("sip24/bad_keylen", rhn_siphash24(key, 15, msg, 4, &out), -1);
    check_i32("sip13/bad_keylen", rhn_siphash13(key, 17, msg, 4, &out), -1);
    check_i32("sip24/verify_bad_keylen", rhn_siphash24_verify(key, 8, msg, 4, 0), -1);

    SipHashState uninit;
    memset(&uninit, 0, sizeof(uninit));
    check_i32("sip/uninit_upd", rhn_siphash_update(&uninit, msg, 4), -1);
    check_i32("sip/uninit_fin", rhn_siphash_final(&uninit, &out), -1);

    // Checked-export wrapper
    int32_t rc = -99;
    uint64_t ch = 0;
    rhenium_checked_status_t cst = rhn_siphash24_checked(key, 16, msg, 15, &ch, &rc);
    check_i32("sip24/checked_st", (int32_t)cst, (int32_t)RHENIUM_CHECKED_OK);
    check_i32("sip24/checked_rc", rc, 0);
    check_u64("sip24/checked_val", ch, 0xa129ca6149be45e5ULL);

    // Regression: read-only key==data aliasing under --checked-exports
    uint64_t ch2 = 0, ch13 = 0;
    check_i32("sip24/checked_alias_st", (int32_t)rhn_siphash24_checked(key, 16, key, 16, &ch2, &rc), (int32_t)RHENIUM_CHECKED_OK);
    check_i32("sip24/checked_alias_rc", rc, 0);
    check_i32("sip24/checked_verify_alias_st", (int32_t)rhn_siphash24_verify_checked(key, 16, key, 16, ch2, &rc), (int32_t)RHENIUM_CHECKED_OK);
    check_i32("sip24/checked_verify_alias_rc", rc, 0);
    check_i32("sip13/checked_alias_st", (int32_t)rhn_siphash13_checked(key, 16, key, 16, &ch13, &rc), (int32_t)RHENIUM_CHECKED_OK);
    check_i32("sip13/checked_alias_rc", rc, 0);
    check_i32("sip13/checked_verify_alias_st", (int32_t)rhn_siphash13_verify_checked(key, 16, key, 16, ch13, &rc), (int32_t)RHENIUM_CHECKED_OK);
    check_i32("sip13/checked_verify_alias_rc", rc, 0);
    // Output out_hash MUST still reject overlap with key/data
    _Alignas(8) uint8_t aligned_key[16];
    memcpy(aligned_key, key, 16);
    check_i32("sip24/checked_out_overlap",
              (int32_t)rhn_siphash24_checked(aligned_key, 16, msg, 16, (uint64_t *)(void *)aligned_key, &rc),
              (int32_t)RHENIUM_CHECKED_ERR_OVERLAP);
    check_i32("sip13/checked_out_overlap",
              (int32_t)rhn_siphash13_checked(aligned_key, 16, msg, 16, (uint64_t *)(void *)aligned_key, &rc),
              (int32_t)RHENIUM_CHECKED_ERR_OVERLAP);
}

int main(void) {
    test_crc32c();
    test_xxh64();
    test_siphash();
    printf("PASS: hash suite (%u checks passed across CRC32C, xxHash64, SipHash-2-4, SipHash-1-3)\n", g_checks);
    return 0;
}
