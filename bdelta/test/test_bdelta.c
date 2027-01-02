/* Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */
#if defined(__linux__) || defined(__unix__) || defined(__APPLE__)
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <sys/mman.h>
#include <unistd.h>
#if !defined(MAP_ANONYMOUS) && defined(MAP_ANON)
#define MAP_ANONYMOUS MAP_ANON
#endif
#define BDELTA_HAS_MMAP 1
#else
#define BDELTA_HAS_MMAP 0
#endif

#include "bdelta_codec.h"
#include "bdelta_range.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define STATUS_OK 0
#define STATUS_INVALID_PATCH (-1)
#define STATUS_BASE_MISMATCH (-2)
#define STATUS_TARGET_CORRUPT (-3)
#define STATUS_OUTPUT_TOO_LARGE (-4)
#define STATUS_COMPRESSION_FAILED (-5)
#define STATUS_BUFFER_TOO_SMALL (-6)
#define STATUS_WORKSPACE_TOO_SMALL (-7)
#define STATUS_UNSUPPORTED_CODEC (-8)

#define MODE_AUTO 0u
#define MODE_GENERAL 1u
#define MODE_INPLACE_XOR 2u

#define ENTROPY_NONE 0u
#define ENTROPY_LZ4 1u
#define ENTROPY_EXTERNAL 2u
#define ENTROPY_RANGE 3u

#define HEADER_SIZE 40u

static int g_failures = 0;

#define CHECK(cond, ...)                                                       \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__);             \
            fprintf(stderr, __VA_ARGS__);                                      \
            fprintf(stderr, "\n");                                             \
            g_failures++;                                                      \
        }                                                                      \
    } while (0)

static void fill_prng(uint8_t* dst, size_t n, uint32_t seed) {
    uint32_t s = seed;
    for (size_t i = 0; i < n; ++i) {
        s ^= s << 13;
        s ^= s >> 17;
        s ^= s << 5;
        dst[i] = (uint8_t)(s & 0xFFu);
    }
}

static size_t fill_structured_text(uint8_t* dst, size_t cap, size_t lines) {
    size_t pos = 0;
    for (size_t i = 0; i < lines; ++i) {
        char buf[96];
        int n = snprintf(buf, sizeof(buf),
                         "node_%04zu:x:%zu:%zu:Service Node %zu:/srv/u%zu:/bin/sh\n",
                         i, 1000u + i, 1000u + i, i, i);
        if (n <= 0 || pos + (size_t)n > cap) {
            break;
        }
        memcpy(dst + pos, buf, (size_t)n);
        pos += (size_t)n;
    }
    return pos;
}

static void fill_soa_periodic(uint8_t* b0, uint8_t* b1, size_t num_floats, size_t stride) {
    for (size_t i = 0; i < num_floats; ++i) {
        float v0 = 100.0f + (float)((i * 37u) % 2000u) * 0.25f;
        float v1 = (i % stride == 0) ? (v0 + 0.016f * (float)(1u + (i % 7u))) : v0;
        memcpy(b0 + i * 4u, &v0, 4u);
        memcpy(b1 + i * 4u, &v1, 4u);
    }
}

static void fill_soa_chaotic(uint8_t* b0, uint8_t* b1, size_t num_floats, uint32_t mask, uint32_t seed) {
    uint32_t rng = seed;
    for (size_t i = 0; i < num_floats; ++i) {
        rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
        float v0 = -500.0f + (float)(rng & 0xFFFFFu) * 0.001f;
        rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
        float v1 = v0;
        if ((rng & mask) == 0u) {
            rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
            v1 = v0 + (float)((int32_t)(rng & 0xFFu) - 128) * 0.0005f;
        }
        memcpy(b0 + i * 4u, &v0, 4u);
        memcpy(b1 + i * 4u, &v1, 4u);
    }
}

typedef struct TestWorkspace {
    uint8_t* scratch_a;
    uint8_t* scratch_b;
    uint8_t* patch;
    uint8_t* patch_scalar;
    uint8_t* decoded;
    uint32_t* ws;
    size_t byte_cap;
    size_t ws_cap;
    uint32_t epoch;
} TestWorkspace;

static void ws_init(TestWorkspace* tw, size_t byte_cap, size_t ws_cap) {
    tw->byte_cap = byte_cap;
    tw->ws_cap = ws_cap;
    tw->epoch = 0u;
    tw->scratch_a = (uint8_t*)malloc(byte_cap);
    tw->scratch_b = (uint8_t*)malloc(byte_cap);
    tw->patch = (uint8_t*)malloc(byte_cap);
    tw->patch_scalar = (uint8_t*)malloc(byte_cap);
    tw->decoded = (uint8_t*)malloc(byte_cap);
    tw->ws = (uint32_t*)calloc(ws_cap, sizeof(uint32_t));
    if (!tw->scratch_a || !tw->scratch_b || !tw->patch || !tw->patch_scalar || !tw->decoded || !tw->ws) {
        fprintf(stderr, "OOM allocating test workspace\n");
        exit(2);
    }
}

static void ws_free(TestWorkspace* tw) {
    free(tw->scratch_a);
    free(tw->scratch_b);
    free(tw->patch);
    free(tw->patch_scalar);
    free(tw->decoded);
    free(tw->ws);
}

static void check_roundtrip_pair(TestWorkspace* tw,
                                 const char* label,
                                 const uint8_t* old_b,
                                 size_t old_len,
                                 const uint8_t* new_b,
                                 size_t new_len,
                                 uint32_t mode,
                                 uint32_t entropy) {
    static const uint8_t kEmpty = 0u;
    const uint8_t* op = old_len ? old_b : &kEmpty;
    const uint8_t* np = new_len ? new_b : &kEmpty;

    size_t p_len = 0;
    int32_t rc = rhn_bdelta_encode(op, old_len, np, new_len,
                                   mode, entropy, 12u, 15u, 6u, 0u,
                                   tw->scratch_a, tw->byte_cap,
                                   tw->scratch_b, tw->byte_cap,
                                   tw->ws, tw->ws_cap, &tw->epoch,
                                   tw->patch, tw->byte_cap, &p_len);
    CHECK(rc == STATUS_OK, "%s mode=%u ent=%u: encode failed rc=%d", label, mode, entropy, rc);
    if (rc != STATUS_OK) return;

    /* Scalar vs active SIMD parity check */
    size_t ps_len = 0;
    rc = rhn_bdelta_encode(op, old_len, np, new_len,
                           mode, entropy, 12u, 15u, 6u, 1u,
                           tw->scratch_a, tw->byte_cap,
                           tw->scratch_b, tw->byte_cap,
                           tw->ws, tw->ws_cap, &tw->epoch,
                           tw->patch_scalar, tw->byte_cap, &ps_len);
    CHECK(rc == STATUS_OK, "%s mode=%u ent=%u: scalar encode failed rc=%d", label, mode, entropy, rc);
    CHECK(ps_len == p_len && memcmp(tw->patch, tw->patch_scalar, p_len) == 0,
          "%s mode=%u ent=%u: scalar vs active SIMD patch mismatch (%zu vs %zu)",
          label, mode, entropy, ps_len, p_len);

    BdeltaPatchHeader hdr;
    rc = rhn_bdelta_inspect_header(tw->patch, p_len, &hdr);
    CHECK(rc == STATUS_OK, "%s: inspect_header failed rc=%d", label, rc);
    CHECK(hdr.version == 1u && hdr.old_size == old_len && hdr.new_size == new_len,
          "%s: header size/version mismatch", label);
    CHECK(hdr.old_xxh64 == rhn_bdelta_hash64(op, old_len), "%s: old hash mismatch", label);
    CHECK(hdr.new_xxh64 == rhn_bdelta_hash64(np, new_len), "%s: new hash mismatch", label);

    for (uint32_t dec_scalar = 0u; dec_scalar <= 1u; ++dec_scalar) {
        size_t dec_len = 0;
        rc = rhn_bdelta_decode(op, old_len, tw->patch, p_len,
                               tw->byte_cap, dec_scalar,
                               tw->scratch_a, tw->byte_cap,
                               tw->decoded, tw->byte_cap, &dec_len);
        CHECK(rc == STATUS_OK, "%s mode=%u ent=%u dec_scalar=%u: decode failed rc=%d",
              label, mode, entropy, dec_scalar, rc);
        CHECK(dec_len == new_len, "%s: decoded len %zu != %zu", label, dec_len, new_len);
        if (new_len > 0 && dec_len == new_len) {
            CHECK(memcmp(tw->decoded, new_b, new_len) == 0,
                  "%s mode=%u ent=%u dec_scalar=%u: decoded bytes mismatch",
                  label, mode, entropy, dec_scalar);
        }
    }
}

static void test_roundtrip_matrix(TestWorkspace* tw) {
    static const uint32_t modes[3] = {MODE_AUTO, MODE_GENERAL, MODE_INPLACE_XOR};
    static const uint32_t ents[3] = {ENTROPY_NONE, ENTROPY_LZ4, ENTROPY_RANGE};

    /* 1. Edge cases: empty, 1-byte, identical */
    uint8_t small[8] = {'B', 'D', 'E', 'L', 'T', 'A', '!', '\0'};
    uint8_t one_a[1] = {0x41u}, one_b[1] = {0x42u};
    for (size_t ei = 0; ei < 3; ++ei) {
        check_roundtrip_pair(tw, "empty_empty", NULL, 0, NULL, 0, MODE_AUTO, ents[ei]);
        check_roundtrip_pair(tw, "empty_small", NULL, 0, small, 8, MODE_AUTO, ents[ei]);
        check_roundtrip_pair(tw, "small_empty", small, 8, NULL, 0, MODE_AUTO, ents[ei]);
        check_roundtrip_pair(tw, "one_same", one_a, 1, one_a, 1, MODE_AUTO, ents[ei]);
        check_roundtrip_pair(tw, "one_diff", one_a, 1, one_b, 1, MODE_AUTO, ents[ei]);
        check_roundtrip_pair(tw, "one_diff_xor", one_a, 1, one_b, 1, MODE_INPLACE_XOR, ents[ei]);
    }

    /* 2. Structured text edits (General insert/delete/move + append across lit_bytes=96 boundary) */
    uint8_t* cfg0 = (uint8_t*)malloc(65536);
    uint8_t* cfg1 = (uint8_t*)malloc(65536);
    size_t cfg0_len = fill_structured_text(cfg0, 65536, 450);

    for (size_t mi = 0; mi < 3; ++mi) {
        for (size_t ei = 0; ei < 3; ++ei) {
            check_roundtrip_pair(tw, "identical_cfg", cfg0, cfg0_len, cfg0, cfg0_len, modes[mi], ents[ei]);
        }
    }

    /* Edit with insert + delete + move */
    const char* ins = "injected_record:x:0:0:root:/root:/bin/sh\n";
    size_t ins_len = strlen(ins);
    size_t mid = cfg0_len / 2u;
    memcpy(cfg1, cfg0, 300u);
    memcpy(cfg1 + 300u, cfg0 + 500u, mid - 500u);
    size_t p = mid - 200u;
    memcpy(cfg1 + p, ins, ins_len);
    p += ins_len;
    memcpy(cfg1 + p, cfg0 + mid, cfg0_len - mid);
    p += cfg0_len - mid;
    memcpy(cfg1 + p, cfg0 + 4096u, 512u);
    p += 512u;

    for (size_t mi = 0; mi < 3; ++mi) {
        for (size_t ei = 0; ei < 3; ++ei) {
            check_roundtrip_pair(tw, "general_edit", cfg0, cfg0_len, cfg1, p, modes[mi], ents[ei]);
        }
    }

    /* 3. Pure appends & KnownAppend bit-exactness across lit_bytes < 96 and >= 96 */
    const size_t tail_sizes[5] = {0u, 1u, 48u, 96u, 320u};
    for (size_t ti = 0; ti < 5; ++ti) {
        size_t tlen = tail_sizes[ti];
        memcpy(cfg1, cfg0, cfg0_len);
        fill_structured_text(cfg1 + cfg0_len, 4096u, 20u);
        size_t new_len = cfg0_len + tlen;
        uint64_t h_old = rhn_bdelta_hash64(cfg0, cfg0_len);
        uint64_t h_new = rhn_bdelta_hash64(cfg1, new_len);

        for (size_t ei = 0; ei < 3; ++ei) {
            size_t p_auto = 0, p_ka = 0;
            int32_t rc1 = rhn_bdelta_encode(cfg0, cfg0_len, cfg1, new_len,
                                            MODE_AUTO, ents[ei], 12u, 15u, 6u, 0u,
                                            tw->scratch_a, tw->byte_cap,
                                            tw->scratch_b, tw->byte_cap,
                                            tw->ws, tw->ws_cap, &tw->epoch,
                                            tw->patch, tw->byte_cap, &p_auto);
            static const uint8_t kEmpty = 0u;
            int32_t rc2 = rhn_bdelta_encode_known_append(cfg0_len, h_old,
                                                         tlen ? (cfg1 + cfg0_len) : &kEmpty, tlen,
                                                         h_new, ents[ei],
                                                         tw->scratch_a, tw->byte_cap,
                                                         tw->scratch_b, tw->byte_cap,
                                                         tw->ws, tw->ws_cap, &tw->epoch,
                                                         tw->patch_scalar, tw->byte_cap, &p_ka);
            CHECK(rc1 == STATUS_OK && rc2 == STATUS_OK,
                  "known_append tail=%zu ent=%u failed (%d, %d)", tlen, ents[ei], rc1, rc2);
            CHECK(p_auto == p_ka && memcmp(tw->patch, tw->patch_scalar, p_auto) == 0,
                  "known_append tail=%zu ent=%u not bit-exact (%zu vs %zu)", tlen, ents[ei], p_ka, p_auto);

            size_t dec_len = 0;
            int32_t rc3 = rhn_bdelta_decode(cfg0, cfg0_len, tw->patch_scalar, p_ka,
                                            tw->byte_cap, 0u,
                                            tw->scratch_a, tw->byte_cap,
                                            tw->decoded, tw->byte_cap, &dec_len);
            CHECK(rc3 == STATUS_OK && dec_len == new_len && memcmp(tw->decoded, cfg1, new_len) == 0,
                  "known_append decode failed tail=%zu ent=%u", tlen, ents[ei]);
        }
    }

    /* 4. Float32 SoA: periodic (Range+Split) and chaotic (direct XorRange) + ext/shrink */
    uint8_t* soa0 = (uint8_t*)malloc(32768);
    uint8_t* soa1 = (uint8_t*)malloc(32768);
    fill_soa_periodic(soa0, soa1, 4096u, 16u);
    for (size_t mi = 0; mi < 3; ++mi) {
        for (size_t ei = 0; ei < 3; ++ei) {
            check_roundtrip_pair(tw, "soa_periodic_16k", soa0, 16384u, soa1, 16384u, modes[mi], ents[ei]);
        }
    }
    /* Periodic with appended tail & shrink */
    memcpy(soa1 + 16384u, "TRAILING_META_0123456789ABCDEF", 30u);
    for (size_t ei = 0; ei < 3; ++ei) {
        check_roundtrip_pair(tw, "soa_periodic_ext", soa0, 16384u, soa1, 16414u, MODE_INPLACE_XOR, ents[ei]);
        check_roundtrip_pair(tw, "soa_periodic_shrink", soa0, 16384u, soa1, 15800u, MODE_INPLACE_XOR, ents[ei]);
    }

    fill_soa_chaotic(soa0, soa1, 6144u, 3u, 0x13579BDFu);
    for (size_t ei = 0; ei < 3; ++ei) {
        check_roundtrip_pair(tw, "soa_chaotic_24k", soa0, 24576u, soa1, 24576u, MODE_INPLACE_XOR, ents[ei]);
        check_roundtrip_pair(tw, "soa_chaotic_24k_auto", soa0, 24576u, soa1, 24576u, MODE_AUTO, ents[ei]);
    }

    /* 5. 100% replacement (triggers Raw fallback) */
    uint8_t r0[4096], r1[4096];
    fill_prng(r0, sizeof(r0), 0xAAA1u);
    fill_prng(r1, sizeof(r1), 0xBBB2u);
    for (size_t ei = 0; ei < 3; ++ei) {
        check_roundtrip_pair(tw, "raw_replace", r0, sizeof(r0), r1, sizeof(r1), MODE_GENERAL, ents[ei]);
    }

    /* 6. Composable prepare_split_payload / decode_delta_payload round-trip */
    {
        uint8_t codec = 0u;
        size_t flat_len = 0, split_len = 0;
        int32_t rc = rhn_bdelta_prepare_split_payload(
            soa0, 24576u, soa1, 24576u, MODE_INPLACE_XOR, 12u, 15u, 6u, 0u,
            tw->ws, tw->ws_cap, tw->scratch_a, tw->byte_cap, tw->scratch_b, tw->byte_cap,
            &codec, &flat_len, &split_len);
        CHECK(rc == STATUS_OK && codec == 2u && flat_len > 0 && split_len > 0,
              "prepare_split_payload failed rc=%d", rc);
        rc = rhn_bdelta_decode_delta_payload(soa0, 24576u, tw->scratch_a, flat_len, codec, false, 0u,
                                             24576u, tw->decoded, tw->byte_cap);
        CHECK(rc == STATUS_OK && memcmp(tw->decoded, soa1, 24576u) == 0,
              "decode_delta_payload flat failed rc=%d", rc);
        rc = rhn_bdelta_decode_delta_payload(soa0, 24576u, tw->scratch_b, split_len, codec, true, 0u,
                                             24576u, tw->decoded, tw->byte_cap);
        CHECK(rc == STATUS_OK && memcmp(tw->decoded, soa1, 24576u) == 0,
              "decode_delta_payload split failed rc=%d", rc);
    }

    free(cfg0);
    free(cfg1);
    free(soa0);
    free(soa1);
    printf("PASS: test_roundtrip_matrix (active_simd=%u)\n", rhn_bdelta_active_simd_kind());
}

static void test_compress_buffer_and_lzma(TestWorkspace* tw) {
    uint8_t* text = (uint8_t*)malloc(80000);
    size_t text_len = fill_structured_text(text, 65536, 400);
    uint8_t rnd[2048];
    fill_prng(rnd, sizeof(rnd), 0xDEADBEEFu);

    static const uint32_t ents[3] = {ENTROPY_NONE, ENTROPY_LZ4, ENTROPY_RANGE};
    for (size_t ei = 0; ei < 3; ++ei) {
        size_t comp_len = 0, dec_len = 0;
        int32_t rc = rhn_bdelta_compress_buffer(text, text_len, ents[ei],
                                                tw->scratch_a, tw->byte_cap,
                                                tw->ws, tw->ws_cap, &tw->epoch,
                                                tw->patch, tw->byte_cap, &comp_len);
        CHECK(rc == STATUS_OK, "compress_buffer text ent=%u failed rc=%d", ents[ei], rc);
        if (ents[ei] == ENTROPY_RANGE) {
            CHECK(comp_len < text_len / 10u, "range ratio expected <10%%, got %zu/%zu", comp_len, text_len);
        }
        rc = rhn_bdelta_decompress_buffer(tw->patch, comp_len, tw->byte_cap,
                                          tw->decoded, tw->byte_cap, &dec_len);
        CHECK(rc == STATUS_OK && dec_len == text_len && memcmp(tw->decoded, text, text_len) == 0,
              "decompress_buffer text ent=%u mismatch", ents[ei]);

        /* Incompressible random data must fall back to None and never blow up */
        rc = rhn_bdelta_compress_buffer(rnd, sizeof(rnd), ents[ei],
                                        tw->scratch_a, tw->byte_cap,
                                        tw->ws, tw->ws_cap, &tw->epoch,
                                        tw->patch, tw->byte_cap, &comp_len);
        CHECK(rc == STATUS_OK && comp_len <= sizeof(rnd) + 16u,
              "compress_buffer rnd ent=%u expanded (%zu)", ents[ei], comp_len);
        rc = rhn_bdelta_decompress_buffer(tw->patch, comp_len, tw->byte_cap,
                                          tw->decoded, tw->byte_cap, &dec_len);
        CHECK(rc == STATUS_OK && dec_len == sizeof(rnd) && memcmp(tw->decoded, rnd, sizeof(rnd)) == 0,
              "decompress_buffer rnd ent=%u mismatch", ents[ei]);

        /* Empty buffer */
        static const uint8_t kEmpty = 0u;
        rc = rhn_bdelta_compress_buffer(&kEmpty, 0u, ents[ei],
                                        tw->scratch_a, tw->byte_cap,
                                        tw->ws, tw->ws_cap, &tw->epoch,
                                        tw->patch, tw->byte_cap, &comp_len);
        CHECK(rc == STATUS_OK && comp_len == 6u, "compress_buffer empty ent=%u failed", ents[ei]);
        rc = rhn_bdelta_decompress_buffer(tw->patch, comp_len, tw->byte_cap,
                                          tw->decoded, tw->byte_cap, &dec_len);
        CHECK(rc == STATUS_OK && dec_len == 0u, "decompress_buffer empty ent=%u failed", ents[ei]);
    }

    /* Far-distance (> 64 KiB) LZMA-lite & epoch reuse stress */
    fill_prng(text, 70000u, 0x99887766u);
    memcpy(text + 66000u, text + 123u, 400u);
    memcpy(text + 67000u, text + 123u, 19u);
    memcpy(text + 68000u, text + 50000u, 35u);
    size_t c1 = 0, c2 = 0, d1 = 0;
    int32_t r1 = rhn_bdelta_rc_lzma_compress(text, 70000u, tw->patch, tw->byte_cap, tw->ws, tw->ws_cap, &c1);
    tw->epoch = 0u;
    int32_t r2 = rhn_bdelta_rc_lzma_compress_reuse(text, 70000u, tw->patch_scalar, tw->byte_cap, tw->ws, tw->ws_cap, &tw->epoch, &c2);
    CHECK(r1 == 0 && r2 == 0 && c1 == c2 && memcmp(tw->patch, tw->patch_scalar, c1) == 0,
          "lzma far70k compress vs reuse mismatch (%d, %d, %zu, %zu)", r1, r2, c1, c2);
    int32_t r3 = rhn_bdelta_rc_lzma_decompress(tw->patch, c1, 70000u, tw->decoded, tw->byte_cap, &d1);
    CHECK(r3 == 0 && d1 == 70000u && memcmp(tw->decoded, text, 70000u) == 0,
          "lzma far70k decompress mismatch");

    /* Cost transition boundary spot checks: returns (next_packed << 16) | cost_q8 */
    CHECK(rhn_bdelta_rc_cost_transition(0u, 0u) == 0u, "cost_transition(p0=0) must be 0");
    {
        uint32_t t0 = rhn_bdelta_rc_cost_transition(1024u, 0u);
        uint32_t t1 = rhn_bdelta_rc_cost_transition(1024u, 1u);
        uint32_t tf0 = rhn_bdelta_rc_cost_transition((uint16_t)(1024u | 2048u), 0u);
        uint32_t tf1 = rhn_bdelta_rc_cost_transition((uint16_t)(1024u | 2048u), 1u);
        CHECK((t0 & 0xFFFFu) == 256u && (t0 >> 16) == 1056u, "cost_transition(half, 0) mismatch: 0x%x", t0);
        CHECK((t1 & 0xFFFFu) == 256u && (t1 >> 16) == 992u, "cost_transition(half, 1) mismatch: 0x%x", t1);
        CHECK((tf0 & 0xFFFFu) == 256u && (tf0 >> 16) == (1088u | 2048u), "cost_transition(fast half, 0) mismatch: 0x%x", tf0);
        CHECK((tf1 & 0xFFFFu) == 256u && (tf1 >> 16) == (960u | 2048u), "cost_transition(fast half, 1) mismatch: 0x%x", tf1);
    }

    free(text);
    printf("PASS: test_compress_buffer_and_lzma\n");
}

static void test_adversarial_and_corrupt(TestWorkspace* tw) {
    uint8_t base[8192], target[8192], wrong_base[8192];
    fill_soa_periodic(base, target, 2048u, 16u);
    memcpy(wrong_base, base, sizeof(base));
    wrong_base[17] ^= 1u;

    static const uint32_t ents[3] = {ENTROPY_NONE, ENTROPY_LZ4, ENTROPY_RANGE};
    for (size_t ei = 0; ei < 3; ++ei) {
        size_t p_len = 0, dec_len = 0;
        int32_t rc = rhn_bdelta_encode(base, sizeof(base), target, sizeof(target),
                                       MODE_INPLACE_XOR, ents[ei], 12u, 15u, 6u, 0u,
                                       tw->scratch_a, tw->byte_cap,
                                       tw->scratch_b, tw->byte_cap,
                                       tw->ws, tw->ws_cap, &tw->epoch,
                                       tw->patch, tw->byte_cap, &p_len);
        CHECK(rc == STATUS_OK, "adv setup encode failed");

        /* Base mismatch (content & length) */
        CHECK(rhn_bdelta_decode(wrong_base, sizeof(wrong_base), tw->patch, p_len,
                                tw->byte_cap, 0u, tw->scratch_a, tw->byte_cap,
                                tw->decoded, tw->byte_cap, &dec_len) == STATUS_BASE_MISMATCH,
              "expected BASE_MISMATCH on modified base");
        CHECK(rhn_bdelta_decode(base, sizeof(base) - 1u, tw->patch, p_len,
                                tw->byte_cap, 0u, tw->scratch_a, tw->byte_cap,
                                tw->decoded, tw->byte_cap, &dec_len) == STATUS_BASE_MISMATCH,
              "expected BASE_MISMATCH on short base");

        /* OutputTooLarge */
        CHECK(rhn_bdelta_decode(base, sizeof(base), tw->patch, p_len,
                                1024u, 0u, tw->scratch_a, tw->byte_cap,
                                tw->decoded, tw->byte_cap, &dec_len) == STATUS_OUTPUT_TOO_LARGE,
              "expected OUTPUT_TOO_LARGE");

        /* BufferTooSmall */
        CHECK(rhn_bdelta_decode(base, sizeof(base), tw->patch, p_len,
                                tw->byte_cap, 0u, tw->scratch_a, tw->byte_cap,
                                tw->decoded, 1024u, &dec_len) == STATUS_BUFFER_TOO_SMALL,
              "expected BUFFER_TOO_SMALL");

        /* TargetCorrupt (flip target hash in header) */
        memcpy(tw->patch_scalar, tw->patch, p_len);
        tw->patch_scalar[32] ^= 0x01u;
        CHECK(rhn_bdelta_decode(base, sizeof(base), tw->patch_scalar, p_len,
                                tw->byte_cap, 0u, tw->scratch_a, tw->byte_cap,
                                tw->decoded, tw->byte_cap, &dec_len) == STATUS_TARGET_CORRUPT,
              "expected TARGET_CORRUPT");

        /* Every truncated prefix 0..p_len-1 must fail cleanly */
        for (size_t trunc = 0; trunc < p_len; ++trunc) {
            static const uint8_t kEmpty = 0u;
            int32_t trc = rhn_bdelta_decode(base, sizeof(base),
                                            trunc ? tw->patch : &kEmpty, trunc,
                                            tw->byte_cap, 0u, tw->scratch_a, tw->byte_cap,
                                            tw->decoded, tw->byte_cap, &dec_len);
            CHECK(trc != STATUS_OK, "truncation %zu/%zu unexpectedly succeeded (ent=%u)", trunc, p_len, ents[ei]);
        }

        /* Corrupted last byte */
        memcpy(tw->patch_scalar, tw->patch, p_len);
        tw->patch_scalar[p_len - 1u] ^= 0xFFu;
        CHECK(rhn_bdelta_decode(base, sizeof(base), tw->patch_scalar, p_len,
                                tw->byte_cap, 0u, tw->scratch_a, tw->byte_cap,
                                tw->decoded, tw->byte_cap, &dec_len) != STATUS_OK,
              "corrupted tail byte unexpectedly succeeded (ent=%u)", ents[ei]);
    }

    /* Unsupported external codec rejection */
    {
        size_t w = 0;
        CHECK(rhn_bdelta_encode(base, 64u, target, 64u, MODE_AUTO, ENTROPY_EXTERNAL, 12u, 15u, 6u, 0u,
                                tw->scratch_a, tw->byte_cap, tw->scratch_b, tw->byte_cap,
                                tw->ws, tw->ws_cap, &tw->epoch, tw->patch, tw->byte_cap, &w) == STATUS_UNSUPPORTED_CODEC,
              "expected UNSUPPORTED_CODEC for encode ENTROPY_EXTERNAL");
        CHECK(rhn_bdelta_compress_buffer(base, 64u, ENTROPY_EXTERNAL,
                                         tw->scratch_a, tw->byte_cap, tw->ws, tw->ws_cap, &tw->epoch,
                                         tw->patch, tw->byte_cap, &w) == STATUS_UNSUPPORTED_CODEC,
              "expected UNSUPPORTED_CODEC for compress_buffer ENTROPY_EXTERNAL");
        CHECK(rhn_bdelta_compress_buffer(base, 64u, ENTROPY_LZ4,
                                         tw->scratch_a, tw->byte_cap, tw->ws, 16u, &tw->epoch,
                                         tw->patch, tw->byte_cap, &w) == STATUS_WORKSPACE_TOO_SMALL,
              "expected WORKSPACE_TOO_SMALL for tiny lz4 ws");
        CHECK(rhn_bdelta_compress_buffer(base, 64u, ENTROPY_RANGE,
                                         tw->scratch_a, tw->byte_cap, tw->ws, 16u, &tw->epoch,
                                         tw->patch, tw->byte_cap, &w) == STATUS_WORKSPACE_TOO_SMALL,
              "expected WORKSPACE_TOO_SMALL for tiny range ws");
    }

    /* Crafted malicious BDLT flat patches: overflowing varint, negative zigzag offset, OOB COPY, bad op tag */
    {
        uint64_t h_old = rhn_bdelta_hash64(base, 64u);
        uint64_t h_new = rhn_bdelta_hash64(target, 64u);
        size_t dec_len = 0;

        /* 1) Overflowing 10-byte varint (> UINT64_MAX) */
        uint8_t bad_varint[HEADER_SIZE + 12];
        rhn_bdelta_write_header(bad_varint, sizeof(bad_varint), 0x01u, 64u, 64u, h_old, h_new);
        bad_varint[HEADER_SIZE] = 0x00u; /* COPY with varint length */
        for (int i = 0; i < 9; ++i) bad_varint[HEADER_SIZE + 1 + i] = 0xFFu;
        bad_varint[HEADER_SIZE + 10] = 0x02u; /* bit 64 set -> overflow */
        bad_varint[HEADER_SIZE + 11] = 0x00u;
        CHECK(rhn_bdelta_decode(base, 64u, bad_varint, sizeof(bad_varint), tw->byte_cap, 0u,
                                tw->scratch_a, tw->byte_cap, tw->decoded, tw->byte_cap, &dec_len) == STATUS_INVALID_PATCH,
              "overflowing varint must be rejected");

        /* 2) Negative zigzag COPY offset underflowing base=0 */
        uint8_t bad_neg[HEADER_SIZE + 2];
        rhn_bdelta_write_header(bad_neg, sizeof(bad_neg), 0x01u, 64u, 64u, h_old, h_new);
        bad_neg[HEADER_SIZE] = 0x00u | 16u; /* COPY 16 */
        bad_neg[HEADER_SIZE + 1] = 0x01u;   /* zigzag(-1) */
        CHECK(rhn_bdelta_decode(base, 64u, bad_neg, sizeof(bad_neg), tw->byte_cap, 0u,
                                tw->scratch_a, tw->byte_cap, tw->decoded, tw->byte_cap, &dec_len) == STATUS_INVALID_PATCH,
              "negative COPY offset must be rejected");

        /* 3) Unknown op tag 0xC0 in General flat */
        uint8_t bad_op[HEADER_SIZE + 1];
        rhn_bdelta_write_header(bad_op, sizeof(bad_op), 0x01u, 64u, 64u, h_old, h_new);
        bad_op[HEADER_SIZE] = 0xC1u;
        CHECK(rhn_bdelta_decode(base, 64u, bad_op, sizeof(bad_op), tw->byte_cap, 0u,
                                tw->scratch_a, tw->byte_cap, tw->decoded, tw->byte_cap, &dec_len) == STATUS_INVALID_PATCH,
              "unknown op tag must be rejected");

        /* 4) BDC1 bad magic, trailing garbage on raw_size==0, and max_output_bytes exceeded */
        uint8_t bdc_bad[8] = {'B', 'D', 'C', '0', 0u, 0u, 0u, 0u};
        CHECK(rhn_bdelta_decompress_buffer(bdc_bad, sizeof(bdc_bad), 1024u,
                                           tw->decoded, tw->byte_cap, &dec_len) == STATUS_INVALID_PATCH,
              "bad BDC1 magic must fail");
        uint8_t bdc_trail[7] = {'B', 'D', 'C', '1', 0u, 0u, 0xAAu};
        CHECK(rhn_bdelta_decompress_buffer(bdc_trail, sizeof(bdc_trail), 1024u,
                                           tw->decoded, tw->byte_cap, &dec_len) == STATUS_INVALID_PATCH,
              "BDC1 empty with trailing byte must fail");
        uint8_t bdc_huge[8] = {'B', 'D', 'C', '1', 0u, 0x80u, 0x80u, 0x04u}; /* raw_size=65536 */
        CHECK(rhn_bdelta_decompress_buffer(bdc_huge, sizeof(bdc_huge), 1024u,
                                           tw->decoded, tw->byte_cap, &dec_len) == STATUS_OUTPUT_TOO_LARGE,
              "BDC1 > max_output_bytes must return OUTPUT_TOO_LARGE");
    }

    printf("PASS: test_adversarial_and_corrupt\n");
}

#if BDELTA_HAS_MMAP
static void test_guard_page_truncation(TestWorkspace* tw) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) ps = 4096;
    size_t page_size = (size_t)ps;
    size_t map_len = 2u * page_size;

    uint8_t* region = (uint8_t*)mmap(NULL, map_len, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(region != MAP_FAILED, "mmap failed");
    if (region == MAP_FAILED) return;

    CHECK(mprotect(region + page_size, page_size, PROT_NONE) == 0, "mprotect(PROT_NONE) failed");
    uint8_t* guard = region + page_size;

    /* Prepare valid patches for None, LZ4, direct Range (XorRange), and Range+Split (periodic) */
    uint8_t base[2048], target[2048];
    fill_soa_chaotic(base, target, 512u, 31u, 0x2468ACE1u);

    static const uint32_t ents[3] = {ENTROPY_NONE, ENTROPY_LZ4, ENTROPY_RANGE};
    for (size_t ei = 0; ei < 3; ++ei) {
        size_t p_len = 0;
        int32_t rc = rhn_bdelta_encode(base, sizeof(base), target, sizeof(target),
                                       MODE_INPLACE_XOR, ents[ei], 12u, 15u, 6u, 0u,
                                       tw->scratch_a, tw->byte_cap,
                                       tw->scratch_b, tw->byte_cap,
                                       tw->ws, tw->ws_cap, &tw->epoch,
                                       tw->patch, tw->byte_cap, &p_len);
        CHECK(rc == STATUS_OK && p_len <= page_size, "guard encode failed");

        /* Place full patch flush against PROT_NONE page -> must decode cleanly */
        uint8_t* flush = guard - p_len;
        memcpy(flush, tw->patch, p_len);
        size_t dec_len = 0;
        rc = rhn_bdelta_decode(base, sizeof(base), flush, p_len, tw->byte_cap, 0u,
                               tw->scratch_a, tw->byte_cap, tw->decoded, tw->byte_cap, &dec_len);
        CHECK(rc == STATUS_OK && dec_len == sizeof(target) && memcmp(tw->decoded, target, sizeof(target)) == 0,
              "guard-page full decode failed ent=%u", ents[ei]);

        /* Place every truncated prefix flush against PROT_NONE page -> zero 1-byte over-reads */
        for (size_t trunc = 1u; trunc < p_len; ++trunc) {
            uint8_t* tptr = guard - trunc;
            memcpy(tptr, tw->patch, trunc);
            BdeltaPatchHeader hdr;
            (void)rhn_bdelta_inspect_header(tptr, trunc, &hdr);
            int32_t trc = rhn_bdelta_decode(base, sizeof(base), tptr, trunc, tw->byte_cap, 0u,
                                            tw->scratch_a, tw->byte_cap, tw->decoded, tw->byte_cap, &dec_len);
            CHECK(trc != STATUS_OK, "guard-page trunc %zu/%zu unexpectedly succeeded", trunc, p_len);
        }
    }

    /* Guard-page test on BDC1 decompress_buffer & LZMA-lite decompress */
    {
        uint8_t text[2048];
        size_t tlen = fill_structured_text(text, sizeof(text), 30u);
        size_t clen = 0;
        CHECK(rhn_bdelta_compress_buffer(text, tlen, ENTROPY_RANGE,
                                         tw->scratch_a, tw->byte_cap,
                                         tw->ws, tw->ws_cap, &tw->epoch,
                                         tw->patch, tw->byte_cap, &clen) == STATUS_OK,
              "guard BDC1 compress failed");
        CHECK(clen <= page_size, "guard BDC1 too big");

        uint8_t* flush = guard - clen;
        memcpy(flush, tw->patch, clen);
        size_t dlen = 0;
        CHECK(rhn_bdelta_decompress_buffer(flush, clen, tw->byte_cap,
                                           tw->decoded, tw->byte_cap, &dlen) == STATUS_OK &&
              dlen == tlen && memcmp(tw->decoded, text, tlen) == 0,
              "guard BDC1 full decode failed");

        for (size_t trunc = 1u; trunc < clen; ++trunc) {
            uint8_t* tptr = guard - trunc;
            memcpy(tptr, tw->patch, trunc);
            int32_t trc = rhn_bdelta_decompress_buffer(tptr, trunc, tw->byte_cap,
                                                       tw->decoded, tw->byte_cap, &dlen);
            CHECK(trc != STATUS_OK, "guard BDC1 trunc %zu/%zu succeeded", trunc, clen);
        }

        /* Also direct LZMA-lite guard-page truncation sweep */
        size_t lclen = 0;
        CHECK(rhn_bdelta_rc_lzma_compress(text, tlen, tw->patch, tw->byte_cap,
                                          tw->ws, tw->ws_cap, &lclen) == 0,
              "guard lzma compress failed");
        uint8_t* lflush = guard - lclen;
        memcpy(lflush, tw->patch, lclen);
        CHECK(rhn_bdelta_rc_lzma_decompress(lflush, lclen, tlen, tw->decoded, tw->byte_cap, &dlen) == 0 &&
              dlen == tlen && memcmp(tw->decoded, text, tlen) == 0,
              "guard lzma full decode failed");
        for (size_t trunc = 1u; trunc < lclen; ++trunc) {
            uint8_t* tptr = guard - trunc;
            memcpy(tptr, tw->patch, trunc);
            (void)rhn_bdelta_rc_lzma_decompress(tptr, trunc, tlen, tw->decoded, tw->byte_cap, &dlen);
        }
    }

    munmap(region, map_len);
    printf("PASS: test_guard_page_truncation (PROT_NONE mmap verified)\n");
}
#endif

static void test_checked_exports(TestWorkspace* tw) {
    uint8_t a[256], b[256];
    fill_prng(a, sizeof(a), 11u);
    memcpy(b, a, sizeof(a));
    b[40] ^= 0x55u;

    /* Valid checked hash64 & inspect_header */
    uint64_t h_checked = 0;
    CHECK(rhn_bdelta_hash64_checked(a, sizeof(a), &h_checked) == RHENIUM_CHECKED_OK,
          "hash64_checked valid failed");
    CHECK(h_checked == rhn_bdelta_hash64(a, sizeof(a)), "hash64_checked mismatch");

    /* NULL pointer rejection */
    CHECK(rhn_bdelta_hash64_checked(NULL, 16u, &h_checked) == RHENIUM_CHECKED_ERR_NULL_POINTER,
          "hash64_checked NULL data must fail");
    CHECK(rhn_bdelta_hash64_checked(a, sizeof(a), NULL) == RHENIUM_CHECKED_ERR_NULL_POINTER,
          "hash64_checked NULL out_result must fail");

    BdeltaPatchHeader hdr;
    int32_t res = 0;
    CHECK(rhn_bdelta_inspect_header_checked(NULL, 40u, &hdr, &res) == RHENIUM_CHECKED_ERR_NULL_POINTER,
          "inspect_header_checked NULL patch must fail");

    /* Overlap rejection on noalias scratch_a == dst in encode_checked */
    size_t written = 0;
    rhenium_checked_status_t cst = rhn_bdelta_encode_checked(
        a, sizeof(a), b, sizeof(b), MODE_AUTO, ENTROPY_RANGE, 12u, 15u, 6u, 0u,
        tw->scratch_a, tw->byte_cap,
        tw->scratch_b, tw->byte_cap,
        tw->ws, tw->ws_cap, &tw->epoch,
        tw->scratch_a, tw->byte_cap, /* overlaps scratch_a! */
        &written, &res);
    CHECK(cst == RHENIUM_CHECKED_ERR_OVERLAP, "encode_checked overlap expected ERR_OVERLAP, got %d", (int)cst);

    /* Valid checked encode + decode round-trip */
    cst = rhn_bdelta_encode_checked(
        a, sizeof(a), b, sizeof(b), MODE_AUTO, ENTROPY_RANGE, 12u, 15u, 6u, 0u,
        tw->scratch_a, tw->byte_cap,
        tw->scratch_b, tw->byte_cap,
        tw->ws, tw->ws_cap, &tw->epoch,
        tw->patch, tw->byte_cap,
        &written, &res);
    CHECK(cst == RHENIUM_CHECKED_OK && res == STATUS_OK, "encode_checked valid failed (%d, %d)", (int)cst, res);

    size_t dlen = 0;
    cst = rhn_bdelta_decode_checked(
        a, sizeof(a), tw->patch, written, tw->byte_cap, 0u,
        tw->scratch_a, tw->byte_cap,
        tw->decoded, tw->byte_cap,
        &dlen, &res);
    CHECK(cst == RHENIUM_CHECKED_OK && res == STATUS_OK && dlen == sizeof(b) &&
          memcmp(tw->decoded, b, sizeof(b)) == 0,
          "decode_checked valid failed (%d, %d)", (int)cst, res);

    /* Overlap rejection on decode_checked (scratch_raw == dst) */
    cst = rhn_bdelta_decode_checked(
        a, sizeof(a), tw->patch, written, tw->byte_cap, 0u,
        tw->decoded, tw->byte_cap,
        tw->decoded, tw->byte_cap,
        &dlen, &res);
    CHECK(cst == RHENIUM_CHECKED_ERR_OVERLAP, "decode_checked overlap expected ERR_OVERLAP, got %d", (int)cst);

    /* Checked lzma_compress / decompress */
    size_t clen = 0;
    cst = rhn_bdelta_rc_lzma_compress_checked(a, sizeof(a), tw->patch, tw->byte_cap,
                                              tw->ws, tw->ws_cap, &clen, &res);
    CHECK(cst == RHENIUM_CHECKED_OK && res == 0, "lzma_compress_checked failed");
    cst = rhn_bdelta_rc_lzma_decompress_checked(tw->patch, clen, sizeof(a),
                                                tw->patch, tw->byte_cap, /* overlaps comp! */
                                                &dlen, &res);
    CHECK(cst == RHENIUM_CHECKED_ERR_OVERLAP, "lzma_decompress_checked overlap expected ERR_OVERLAP, got %d", (int)cst);

    printf("PASS: test_checked_exports\n");
}

static void test_golden_vectors_and_regressions(TestWorkspace* tw) {
    /* Pinned BDLT v1 / BDC1 golden reference vectors */
    static const uint8_t kGoldenGenNone[53] = {
        0x42u, 0x44u, 0x4cu, 0x54u, 0x01u, 0x01u, 0x00u, 0x00u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
        0x44u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x4eu, 0x9au, 0x51u, 0x24u, 0x1au, 0xbfu, 0x98u, 0x43u,
        0x16u, 0x81u, 0x93u, 0xd9u, 0x9bu, 0x2du, 0x53u, 0x8au, 0x18u, 0x00u, 0x48u, 0x50u, 0x41u, 0x54u, 0x43u, 0x48u,
        0x45u, 0x44u, 0x21u, 0x24u, 0x08u
    };
    static const uint8_t kGoldenXorDirectRange[96] = {
        0x42u, 0x44u, 0x4cu, 0x54u, 0x01u, 0x0eu, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
        0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xb2u, 0x9du, 0xbeu, 0x1bu, 0x38u, 0x2fu, 0x4eu, 0x76u,
        0x18u, 0xeau, 0x35u, 0x44u, 0x79u, 0x5fu, 0xa9u, 0xf1u, 0x1cu, 0x28u, 0xe4u, 0x89u, 0x9eu, 0x6bu, 0x53u, 0x3fu,
        0xe2u, 0xabu, 0x53u, 0x05u, 0x79u, 0xd1u, 0x4cu, 0xe0u, 0xa5u, 0x54u, 0xbfu, 0x15u, 0x14u, 0xfeu, 0x83u, 0x87u,
        0x02u, 0x11u, 0x77u, 0x8bu, 0x8eu, 0x0eu, 0x98u, 0xb6u, 0x56u, 0xdcu, 0x5du, 0x05u, 0x41u, 0x67u, 0xceu, 0x0du,
        0x46u, 0x35u, 0x0au, 0xfeu, 0x4bu, 0xc0u, 0x4cu, 0xbcu, 0x5eu, 0x3au, 0xa3u, 0x11u, 0xadu, 0x9eu, 0x06u, 0x48u
    };
    static const uint8_t kGoldenAppendRangeSplit[60] = {
        0x42u, 0x44u, 0x4cu, 0x54u, 0x01u, 0x2du, 0x00u, 0x00u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
        0xc0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x4eu, 0x9au, 0x51u, 0x24u, 0x1au, 0xbfu, 0x98u, 0x43u,
        0x5bu, 0x42u, 0xb1u, 0x1au, 0x86u, 0xadu, 0x93u, 0x45u, 0x86u, 0x01u, 0x01u, 0x70u, 0xfcu, 0x00u, 0x90u, 0x80u,
        0x87u, 0x98u, 0x18u, 0x0au, 0xceu, 0xbfu, 0x0du, 0x70u, 0xa1u, 0xe4u, 0x1au, 0x4au
    };
    static const uint8_t kGoldenBdc1Range[19] = {
        0x42u, 0x44u, 0x43u, 0x31u, 0x03u, 0x80u, 0x01u, 0x20u, 0x90u, 0x84u, 0x88u, 0xa9u, 0x2eu, 0x47u, 0x70u, 0xb1u,
        0xfcu, 0x23u, 0x12u
    };

    uint8_t b[64], t_gen[68], tail[128], t_app[192];
    for (size_t i = 0; i < 64u; ++i) b[i] = (uint8_t)((i * 17u + 3u) & 0xFFu);
    memcpy(t_gen, b, 24u);
    memcpy(t_gen + 24u, "PATCHED!", 8u);
    memcpy(t_gen + 32u, b + 28u, 36u);
    for (size_t i = 0; i < 128u; ++i) tail[i] = (uint8_t)"ABCD0123"[i & 7u];
    memcpy(t_app, b, 64u);
    memcpy(t_app + 64u, tail, 128u);

    size_t w = 0, d = 0;
    /* 1. General None golden encode + decode */
    CHECK(rhn_bdelta_encode(b, 64u, t_gen, 68u, MODE_GENERAL, ENTROPY_NONE, 12u, 15u, 6u, 0u,
                            tw->scratch_a, tw->byte_cap, tw->scratch_b, tw->byte_cap,
                            tw->ws, tw->ws_cap, &tw->epoch, tw->patch, tw->byte_cap, &w) == STATUS_OK &&
          w == sizeof(kGoldenGenNone) && memcmp(tw->patch, kGoldenGenNone, w) == 0,
          "golden General+None encode mismatch (w=%zu)", w);
    CHECK(rhn_bdelta_decode(b, 64u, kGoldenGenNone, sizeof(kGoldenGenNone), tw->byte_cap, 0u,
                            tw->scratch_a, tw->byte_cap, tw->decoded, tw->byte_cap, &d) == STATUS_OK &&
          d == 68u && memcmp(tw->decoded, t_gen, 68u) == 0,
          "golden General+None decode mismatch");

    /* 2. Direct XorRange (flags=0x0e) golden encode + decode */
    {
        uint8_t x0[256], x1[256];
        uint32_t rng = 0x2468ACE1u;
        for (size_t i = 0; i < 64u; ++i) {
            rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
            /* Avoid FMA contraction (e.g. aarch64 fmadd under -ffp-contract=on) so golden inputs stay bit-exact across architectures. */
            volatile float d0 = (float)(rng & 0xFFFFu) * 0.002f;
            float v0 = 128.0f + d0;
            rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
            float v1 = v0;
            if ((rng & 3u) == 0u) {
                rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
                volatile float d1 = (float)((int32_t)(rng & 0x7Fu) - 64) * 0.0004f;
                v1 = v0 + d1;
            }
            memcpy(x0 + i * 4u, &v0, 4u);
            memcpy(x1 + i * 4u, &v1, 4u);
        }
        CHECK(rhn_bdelta_encode(x0, 256u, x1, 256u, MODE_INPLACE_XOR, ENTROPY_RANGE, 12u, 15u, 6u, 0u,
                                tw->scratch_a, tw->byte_cap, tw->scratch_b, tw->byte_cap,
                                tw->ws, tw->ws_cap, &tw->epoch, tw->patch, tw->byte_cap, &w) == STATUS_OK &&
              w == sizeof(kGoldenXorDirectRange) && memcmp(tw->patch, kGoldenXorDirectRange, w) == 0,
              "golden XorRange encode mismatch (w=%zu)", w);
        CHECK(rhn_bdelta_decode(x0, 256u, kGoldenXorDirectRange, sizeof(kGoldenXorDirectRange), tw->byte_cap, 0u,
                                tw->scratch_a, tw->byte_cap, tw->decoded, tw->byte_cap, &d) == STATUS_OK &&
              d == 256u && memcmp(tw->decoded, x1, 256u) == 0,
              "golden XorRange decode mismatch");
    }

    /* 3. KnownAppend Range+Split (flags=0x2d) golden encode + decode */
    CHECK(rhn_bdelta_encode_known_append(64u, rhn_bdelta_hash64(b, 64u), tail, 128u,
                                         rhn_bdelta_hash64(t_app, 192u), ENTROPY_RANGE,
                                         tw->scratch_a, tw->byte_cap, tw->scratch_b, tw->byte_cap,
                                         tw->ws, tw->ws_cap, &tw->epoch, tw->patch, tw->byte_cap, &w) == STATUS_OK &&
          w == sizeof(kGoldenAppendRangeSplit) && memcmp(tw->patch, kGoldenAppendRangeSplit, w) == 0,
          "golden Append+Range+Split encode mismatch (w=%zu)", w);
    CHECK(rhn_bdelta_decode(b, 64u, kGoldenAppendRangeSplit, sizeof(kGoldenAppendRangeSplit), tw->byte_cap, 0u,
                            tw->scratch_a, tw->byte_cap, tw->decoded, tw->byte_cap, &d) == STATUS_OK &&
          d == 192u && memcmp(tw->decoded, t_app, 192u) == 0,
          "golden Append+Range+Split decode mismatch");

    /* 4. BDC1 Range golden encode + decode */
    CHECK(rhn_bdelta_compress_buffer(tail, 128u, ENTROPY_RANGE, tw->scratch_a, tw->byte_cap,
                                     tw->ws, tw->ws_cap, &tw->epoch, tw->patch, tw->byte_cap, &w) == STATUS_OK &&
          w == sizeof(kGoldenBdc1Range) && memcmp(tw->patch, kGoldenBdc1Range, w) == 0,
          "golden BDC1+Range encode mismatch (w=%zu)", w);
    CHECK(rhn_bdelta_decompress_buffer(kGoldenBdc1Range, sizeof(kGoldenBdc1Range), tw->byte_cap,
                                       tw->decoded, tw->byte_cap, &d) == STATUS_OK &&
          d == 128u && memcmp(tw->decoded, tail, 128u) == 0,
          "golden BDC1+Range decode mismatch");

    /* Regression 1: workspace_u32_len across 256 KiB prefix-trim step boundary */
    {
        const size_t old_sz = 262200u;
        const size_t new_sz = 4300u;
        uint8_t* old_big = (uint8_t*)malloc(old_sz);
        uint8_t* new_sm = (uint8_t*)malloc(new_sz);
        fill_prng(old_big, old_sz, 0x12345678u);
        memcpy(new_sm, old_big, 4200u);
        fill_prng(new_sm + 4200u, 100u, 0x87654321u);

        const size_t exact_ws = rhn_bdelta_workspace_u32_len(old_sz, new_sz, 15u);
        uint32_t* ws_exact = (uint32_t*)calloc(exact_ws, sizeof(uint32_t));
        uint8_t codec = 0u;
        size_t flen = 0u, slen = 0u;
        int32_t rc = rhn_bdelta_prepare_split_payload(
            old_big, old_sz, new_sm, new_sz, MODE_GENERAL, 12u, 15u, 6u, 0u,
            ws_exact, exact_ws, tw->scratch_a, tw->byte_cap, tw->scratch_b, tw->byte_cap,
            &codec, &flen, &slen);
        CHECK(rc == STATUS_OK, "workspace_u32_len boundary regression failed rc=%d (exact_ws=%zu)", rc, exact_ws);
        uint32_t ep = 0u;
        rc = rhn_bdelta_encode(old_big, old_sz, new_sm, new_sz, MODE_GENERAL, ENTROPY_RANGE, 12u, 15u, 6u, 0u,
                               tw->scratch_a, tw->byte_cap, tw->scratch_b, tw->byte_cap,
                               ws_exact, exact_ws, &ep, tw->patch, tw->byte_cap, &w);
        CHECK(rc == STATUS_OK, "encode with exact workspace_u32_len failed rc=%d", rc);
        CHECK(rhn_bdelta_decode(old_big, old_sz, tw->patch, w, tw->byte_cap, 0u,
                                tw->scratch_a, tw->byte_cap, tw->decoded, tw->byte_cap, &d) == STATUS_OK &&
              d == new_sz && memcmp(tw->decoded, new_sm, new_sz) == 0,
              "decode after exact workspace_u32_len failed");
        free(ws_exact);
        free(old_big);
        free(new_sm);
    }

    /* Regression 2: encode_known_append rejects old_size > MAX_INPUT_SIZE (round-trip closure) */
    {
        int32_t rc = rhn_bdelta_encode_known_append(
            1073741824ull, 0ull, tail, 128u, 0ull, ENTROPY_RANGE,
            tw->scratch_a, tw->byte_cap, tw->scratch_b, tw->byte_cap,
            tw->ws, tw->ws_cap, &tw->epoch, tw->patch, tw->byte_cap, &w);
        CHECK(rc == STATUS_OUTPUT_TOO_LARGE, "known_append(1GiB) expected OUTPUT_TOO_LARGE, got %d", rc);
    }

    /* Regression 3: undersized workspace in Range encode returns WORKSPACE_TOO_SMALL, not silent fallback */
    {
        uint32_t ep = 0u;
        int32_t rc = rhn_bdelta_encode_known_append(
            64u, rhn_bdelta_hash64(b, 64u), tail, 128u, rhn_bdelta_hash64(t_app, 192u), ENTROPY_RANGE,
            tw->scratch_a, tw->byte_cap, tw->scratch_b, tw->byte_cap,
            tw->ws, 4096u, &ep, tw->patch, tw->byte_cap, &w);
        CHECK(rc == STATUS_WORKSPACE_TOO_SMALL, "undersized Range ws expected WORKSPACE_TOO_SMALL, got %d", rc);
    }

    printf("PASS: test_golden_vectors_and_regressions\n");
}

int main(void) {
    TestWorkspace tw;
    ws_init(&tw, 262144u, 262144u);

    test_roundtrip_matrix(&tw);
    test_compress_buffer_and_lzma(&tw);
    test_adversarial_and_corrupt(&tw);
#if BDELTA_HAS_MMAP
    test_guard_page_truncation(&tw);
#endif
    test_checked_exports(&tw);
    test_golden_vectors_and_regressions(&tw);

    ws_free(&tw);
    if (g_failures != 0) {
        fprintf(stderr, "FAILED: %d failure(s)\n", g_failures);
        return 1;
    }
    printf("ALL bdelta TESTS PASSED!\n");
    return 0;
}
