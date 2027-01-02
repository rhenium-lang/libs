// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "snappy_codec.h"

enum {
    ERR_OK = 0,
    ERR_OUTPUT_TOO_SMALL = -1,
    ERR_TRUNCATED = -2,
    ERR_CORRUPT = -3,
    ERR_VARINT_OVERFLOW = -4,
    ERR_OVERLONG_VARINT = -5,
    ERR_INVALID_OFFSET = -6,
    ERR_INPUT_TOO_LARGE = -7,
    ERR_WORKSPACE_TOO_SMALL = -8,
    ERR_INVALID_MAGIC = -9,
    ERR_CHECKSUM_MISMATCH = -10,
    ERR_UNSKIPPABLE_CHUNK = -11,
    ERR_CHUNK_TOO_LARGE = -12,
    ERR_TRAILING_DATA = -13
};

#define MAX_BLOCK_SIZE 268435456u
#define FRAME_MAX_CHUNK 65536u
#define GUARD_CANARY 0xA5u
#define GUARD_LEN 64u

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond, ...)                                                       \
    do {                                                                       \
        g_checks++;                                                            \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__);             \
            fprintf(stderr, __VA_ARGS__);                                      \
            fprintf(stderr, "\n");                                             \
            g_failures++;                                                      \
        }                                                                      \
    } while (0)

// Optional dynamic bindings to system libsnappy.so.1 for bidirectional differential tests.
typedef int (*snappy_compress_fn)(const char *, size_t, char *, size_t *);
typedef int (*snappy_uncompress_fn)(const char *, size_t, char *, size_t *);
typedef size_t (*snappy_max_compressed_length_fn)(size_t);
typedef int (*snappy_uncompressed_length_fn)(const char *, size_t, size_t *);
typedef int (*snappy_validate_fn)(const char *, size_t);

typedef struct {
    void *handle;
    snappy_compress_fn compress;
    snappy_uncompress_fn uncompress;
    snappy_max_compressed_length_fn max_compressed_length;
    snappy_uncompressed_length_fn uncompressed_length;
    snappy_validate_fn validate;
} LibSnappy;

static LibSnappy g_libsnappy;

static void try_load_libsnappy(void) {
    memset(&g_libsnappy, 0, sizeof(g_libsnappy));
    const char *candidates[] = { "libsnappy.so.1", "/usr/lib64/libsnappy.so.1", "libsnappy.so" };
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        void *h = dlopen(candidates[i], RTLD_LAZY);
        if (!h) continue;
        union { void *p; snappy_compress_fn f; } u_c;
        union { void *p; snappy_uncompress_fn f; } u_u;
        union { void *p; snappy_max_compressed_length_fn f; } u_m;
        union { void *p; snappy_uncompressed_length_fn f; } u_l;
        union { void *p; snappy_validate_fn f; } u_v;
        u_c.p = dlsym(h, "snappy_compress");
        u_u.p = dlsym(h, "snappy_uncompress");
        u_m.p = dlsym(h, "snappy_max_compressed_length");
        u_l.p = dlsym(h, "snappy_uncompressed_length");
        u_v.p = dlsym(h, "snappy_validate_compressed_buffer");
        if (u_c.f && u_u.f && u_m.f && u_l.f && u_v.f) {
            g_libsnappy.handle = h;
            g_libsnappy.compress = u_c.f;
            g_libsnappy.uncompress = u_u.f;
            g_libsnappy.max_compressed_length = u_m.f;
            g_libsnappy.uncompressed_length = u_l.f;
            g_libsnappy.validate = u_v.f;
            return;
        }
        dlclose(h);
    }
}

static uint64_t g_rng = 0x9e3779b97f4a7c15ULL;
static uint64_t xrand64(void) {
    uint64_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng = x;
    return x;
}

static void poison_ws(uint16_t *ws, size_t n, uint16_t seed) {
    for (size_t i = 0; i < n; i++) {
        ws[i] = (uint16_t)(seed ^ (uint16_t)(i * 251u + 17u));
    }
}

static void put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void put_le24(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
}

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static size_t put_varint(uint8_t *p, uint32_t v) {
    size_t n = 0;
    while (v >= 0x80u) {
        p[n++] = (uint8_t)((v & 0x7fu) | 0x80u);
        v >>= 7;
    }
    p[n++] = (uint8_t)v;
    return n;
}

static const uint8_t kStreamId[10] = {
    0xff, 0x06, 0x00, 0x00, 's', 'N', 'a', 'P', 'p', 'Y'
};

static void check_guard(const char *label, const uint8_t *buf, size_t offset) {
    for (size_t g = 0; g < GUARD_LEN; g++) {
        if (buf[offset + g] != GUARD_CANARY) {
            CHECK(0, "[%s] clobbered guard byte +%zu (got 0x%02x)", label, g, buf[offset + g]);
            return;
        }
    }
}

// ============================================================================
// 1. CRC-32C (RFC 3720) & Snappy Masking Tests
// ============================================================================

static void test_crc32c_and_mask(void) {
    const uint8_t empty[1] = { 0 };
    CHECK(rhn_snappy_crc32c(empty, 0) == 0x00000000u, "crc32c empty");
    CHECK(rhn_snappy_mask_crc32c(0x00000000u) == 0xa282ead8u, "mask(0)");
    CHECK(rhn_snappy_unmask_crc32c(0xa282ead8u) == 0x00000000u, "unmask(mask(0))");

    const uint8_t digits[] = "123456789";
    uint32_t c_dig = rhn_snappy_crc32c(digits, 9);
    CHECK(c_dig == 0xe3069283u, "crc32c 123456789 got 0x%08x", c_dig);
    CHECK(rhn_snappy_mask_crc32c(c_dig) == 0xc78ab0e5u, "mask(123456789)");

    uint8_t z32[32], f32[32], asc32[32], desc32[32];
    memset(z32, 0x00, 32);
    memset(f32, 0xff, 32);
    for (size_t i = 0; i < 32; i++) {
        asc32[i] = (uint8_t)i;
        desc32[i] = (uint8_t)(31 - i);
    }
    CHECK(rhn_snappy_crc32c(z32, 32) == 0x8a9136aau, "crc32c 32x00");
    CHECK(rhn_snappy_crc32c(f32, 32) == 0x62a8ab43u, "crc32c 32xFF");
    CHECK(rhn_snappy_crc32c(asc32, 32) == 0x46dd794eu, "crc32c 00..1F");
    CHECK(rhn_snappy_crc32c(desc32, 32) == 0x113fdb5cu, "crc32c 1F..00");

    // Incremental update invariance across every split point.
    uint8_t seq[137];
    for (size_t i = 0; i < sizeof(seq); i++) seq[i] = (uint8_t)((i * 73u + 19u) & 0xffu);
    uint32_t full = rhn_snappy_crc32c(seq, sizeof(seq));
    for (size_t split = 0; split <= sizeof(seq); split++) {
        uint32_t p1 = rhn_snappy_crc32c_update(0u, seq, split);
        uint32_t p2 = rhn_snappy_crc32c_update(p1, seq + split, sizeof(seq) - split);
        CHECK(p2 == full, "crc32c incremental split=%zu", split);
    }

    // Mask/unmask bijectivity across corner values + 256 random u32s.
    const uint32_t corners[] = { 0u, 1u, 0x7fffffffu, 0x80000000u, 0xffffffffu, 0xa282ead8u, 0xdeadbeefu };
    for (size_t i = 0; i < sizeof(corners) / sizeof(corners[0]); i++) {
        uint32_t m = rhn_snappy_mask_crc32c(corners[i]);
        CHECK(rhn_snappy_unmask_crc32c(m) == corners[i], "mask/unmask corner 0x%08x", corners[i]);
    }
    for (int i = 0; i < 256; i++) {
        uint32_t v = (uint32_t)xrand64();
        CHECK(rhn_snappy_unmask_crc32c(rhn_snappy_mask_crc32c(v)) == v, "mask/unmask rand");
    }
}

// ============================================================================
// 2. Bounds & Workspace Helpers
// ============================================================================

static void test_bounds_and_workspace(void) {
    CHECK(rhn_snappy_workspace_u16_len() == 8192u, "workspace_u16_len");
    const size_t sizes[] = { 0, 1, 5, 6, 7, 60, 61, 65535, 65536, 65537, 131072, MAX_BLOCK_SIZE };
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        size_t n = sizes[i];
        size_t got = rhn_snappy_max_compressed_length(n);
        size_t exp = 32u + n + n / 6u;
        CHECK(got == exp, "max_compressed_length(%zu)=%zu expected %zu", n, got, exp);
        if (g_libsnappy.max_compressed_length) {
            CHECK(got == g_libsnappy.max_compressed_length(n),
                  "libsnappy max_compressed_length mismatch at %zu", n);
        }
    }
    CHECK(rhn_snappy_max_compressed_length((size_t)MAX_BLOCK_SIZE + 1u) == 0u, "max_compressed_length overflow");
    CHECK(rhn_snappy_max_compressed_length(SIZE_MAX) == 0u, "max_compressed_length SIZE_MAX");

    CHECK(rhn_snappy_frame_compress_bound(0) == 10u, "frame_bound(0)");
    CHECK(rhn_snappy_frame_compress_bound(1) == 19u, "frame_bound(1)");
    CHECK(rhn_snappy_frame_compress_bound(65536) == 10u + 65536u + 8u, "frame_bound(65536)");
    CHECK(rhn_snappy_frame_compress_bound(65537) == 10u + 65537u + 16u, "frame_bound(65537)");
    CHECK(rhn_snappy_frame_compress_bound((size_t)MAX_BLOCK_SIZE + 1u) == 0u, "frame_bound overflow");
    CHECK(rhn_snappy_frame_compress_bound(SIZE_MAX) == 0u, "frame_bound SIZE_MAX");
}

// ============================================================================
// 3. Round-Trip + Differential + Canary Guard Harness
// ============================================================================

static void test_roundtrip(const char *label, const uint8_t *src, size_t n, uint16_t *ws, size_t ws_len) {
    size_t bcap = rhn_snappy_max_compressed_length(n);
    size_t fcap = rhn_snappy_frame_compress_bound(n);
    uint8_t *cbuf = (uint8_t *)malloc(bcap + GUARD_LEN);
    uint8_t *fbuf = (uint8_t *)malloc(fcap + GUARD_LEN);
    uint8_t *dbuf = (uint8_t *)malloc(n + GUARD_LEN + 64u);
    CHECK(cbuf && fbuf && dbuf, "[%s] malloc", label);
    if (!cbuf || !fbuf || !dbuf) {
        free(cbuf); free(fbuf); free(dbuf);
        return;
    }

    // --- A. Raw Block Compress + Validate + Decompress (dirty workspace + compressor guard!) ---
    poison_ws(ws, ws_len, (uint16_t)(n ^ 0xBEEFu));
    memset(cbuf, GUARD_CANARY, bcap + GUARD_LEN);
    size_t clen = 999999u;
    int32_t rc = rhn_snappy_compress_block(src, n, cbuf, bcap, ws, ws_len, &clen);
    CHECK(rc == ERR_OK, "[%s] compress_block rc=%d", label, rc);
    CHECK(clen <= bcap, "[%s] clen=%zu > bcap=%zu", label, clen, bcap);
    check_guard(label, cbuf, bcap);

    uint32_t ulen = 0;
    CHECK(rhn_snappy_uncompressed_length(cbuf, clen, &ulen) == ERR_OK && ulen == (uint32_t)n,
          "[%s] uncompressed_length got %u expected %zu", label, ulen, n);

    uint32_t vlen = 0;
    CHECK(rhn_snappy_validate_compressed_block(cbuf, clen, &vlen) == ERR_OK && vlen == (uint32_t)n,
          "[%s] validate_compressed_block got %u expected %zu", label, vlen, n);

    memset(dbuf, GUARD_CANARY, n + GUARD_LEN);
    size_t dlen = 999999u;
    rc = rhn_snappy_decompress_block(cbuf, clen, dbuf, n + GUARD_LEN, &dlen);
    CHECK(rc == ERR_OK && dlen == n, "[%s] decompress_block rc=%d dlen=%zu/%zu", label, rc, dlen, n);
    if (n > 0) {
        CHECK(memcmp(src, dbuf, n) == 0, "[%s] block data mismatch", label);
    }
    check_guard(label, dbuf, n);

    // Exact-size dst buffer (zero slack + guard check past n!).
    memset(dbuf, GUARD_CANARY, n + GUARD_LEN);
    dlen = 999999u;
    rc = rhn_snappy_decompress_block(cbuf, clen, dbuf, n, &dlen);
    CHECK(rc == ERR_OK && dlen == n, "[%s] exact-dst decompress rc=%d", label, rc);
    if (n > 0) {
        CHECK(memcmp(src, dbuf, n) == 0, "[%s] exact-dst mismatch", label);
    }
    check_guard(label, dbuf, n);

    // --- B. Bidirectional Differential Verification vs libsnappy.so.1 ---
    if (g_libsnappy.compress) {
        CHECK(g_libsnappy.validate((const char *)cbuf, clen) == 0,
              "[%s] libsnappy rejected our compressed block!", label);
        size_t lib_ulen = 0;
        CHECK(g_libsnappy.uncompressed_length((const char *)cbuf, clen, &lib_ulen) == 0 && lib_ulen == n,
              "[%s] libsnappy uncompressed_length mismatch", label);
        memset(dbuf, 0x33, n + 16u);
        size_t lib_out = n + 16u;
        int lrc = g_libsnappy.uncompress((const char *)cbuf, clen, (char *)dbuf, &lib_out);
        CHECK(lrc == 0 && lib_out == n && (n == 0 || memcmp(src, dbuf, n) == 0),
              "[%s] rhn -> libsnappy uncompress failed lrc=%d out=%zu/%zu", label, lrc, lib_out, n);

        // libsnappy compress -> Rhenium validate + decompress!
        size_t lib_clen = bcap;
        lrc = g_libsnappy.compress((const char *)src, n, (char *)cbuf, &lib_clen);
        CHECK(lrc == 0, "[%s] libsnappy compress failed lrc=%d", label, lrc);
        vlen = 0;
        CHECK(rhn_snappy_validate_compressed_block(cbuf, lib_clen, &vlen) == ERR_OK && vlen == (uint32_t)n,
              "[%s] rhn validate rejected libsnappy block!", label);
        memset(dbuf, GUARD_CANARY, n + GUARD_LEN);
        dlen = 999999u;
        rc = rhn_snappy_decompress_block(cbuf, lib_clen, dbuf, n + GUARD_LEN, &dlen);
        CHECK(rc == ERR_OK && dlen == n && (n == 0 || memcmp(src, dbuf, n) == 0),
              "[%s] libsnappy -> rhn decompress failed rc=%d dlen=%zu/%zu", label, rc, dlen, n);
        check_guard(label, dbuf, n);
    }

    // --- C. Framing Format Round-Trip (exact bound + guard check!) ---
    poison_ws(ws, ws_len, (uint16_t)(n ^ 0xCAFEu));
    memset(fbuf, GUARD_CANARY, fcap + GUARD_LEN);
    size_t flen = 999999u;
    rc = rhn_snappy_frame_compress(src, n, fbuf, fcap, ws, ws_len, &flen);
    CHECK(rc == ERR_OK && flen >= 10u && flen <= fcap,
          "[%s] frame_compress rc=%d flen=%zu fcap=%zu", label, rc, flen, fcap);
    CHECK(memcmp(fbuf, kStreamId, 10u) == 0, "[%s] frame stream id header mismatch", label);
    check_guard(label, fbuf, fcap);

    size_t f_expected_len = 999999u;
    rc = rhn_snappy_frame_uncompressed_length(fbuf, flen, &f_expected_len);
    CHECK(rc == ERR_OK && f_expected_len == n,
          "[%s] frame_uncompressed_length rc=%d got=%zu/%zu", label, rc, f_expected_len, n);

    memset(dbuf, GUARD_CANARY, n + GUARD_LEN);
    size_t fdlen = 999999u;
    rc = rhn_snappy_frame_decompress(fbuf, flen, dbuf, n + GUARD_LEN, &fdlen);
    CHECK(rc == ERR_OK && fdlen == n && (n == 0 || memcmp(src, dbuf, n) == 0),
          "[%s] frame_decompress rc=%d fdlen=%zu/%zu", label, rc, fdlen, n);
    check_guard(label, dbuf, n);

    free(cbuf);
    free(fbuf);
    free(dbuf);
}

// ============================================================================
// 4. Golden Spec Vectors (Literals 1/2/3/4B, Copy-1/2/4, RLE, Framing Chunks)
// ============================================================================

static void test_golden_vectors(void) {
    uint8_t dst[75000];
    size_t dlen = 0;
    uint32_t vlen = 0;

    // 4a. Empty block: single byte 0x00
    {
        const uint8_t b[] = { 0x00 };
        CHECK(rhn_snappy_validate_compressed_block(b, 1, &vlen) == ERR_OK && vlen == 0, "golden empty validate");
        CHECK(rhn_snappy_decompress_block(b, 1, dst, sizeof(dst), &dlen) == ERR_OK && dlen == 0, "golden empty decode");
    }

    // 4b. Non-minimal 1/2/3/4-byte extended literal encodings for "A"
    {
        const uint8_t l1[] = { 0x01, 0xf0, 0x00, 'A' };
        const uint8_t l2[] = { 0x01, 0xf4, 0x00, 0x00, 'A' };
        const uint8_t l3[] = { 0x01, 0xf8, 0x00, 0x00, 0x00, 'A' };
        const uint8_t l4[] = { 0x01, 0xfc, 0x00, 0x00, 0x00, 0x00, 'A' };
        const uint8_t *vecs[] = { l1, l2, l3, l4 };
        const size_t lens[] = { sizeof(l1), sizeof(l2), sizeof(l3), sizeof(l4) };
        for (size_t i = 0; i < 4; i++) {
            CHECK(rhn_snappy_validate_compressed_block(vecs[i], lens[i], &vlen) == ERR_OK && vlen == 1,
                  "golden lit ext %zu validate", i + 1);
            dst[0] = 0;
            CHECK(rhn_snappy_decompress_block(vecs[i], lens[i], dst, sizeof(dst), &dlen) == ERR_OK
                  && dlen == 1 && dst[0] == 'A', "golden lit ext %zu decode", i + 1);
        }
    }

    // 4c. Genuine 3-byte extended literal (`0xF8`) with non-zero bytes in all 3 LE length positions!
    // len = 66051 = 0x010203 -> len - 1 = 0x010202 -> bytes 0x02, 0x02, 0x01 (tests every shift!)
    {
        const size_t lit_n = 66051u;
        uint8_t *blk = (uint8_t *)malloc(lit_n + 32u);
        uint8_t *out = (uint8_t *)malloc(lit_n + GUARD_LEN);
        CHECK(blk && out, "malloc 3B-lit test");
        if (blk && out) {
            size_t p = put_varint(blk, (uint32_t)lit_n);
            blk[p++] = 0xf8; // 3-byte extended literal
            put_le24(blk + p, (uint32_t)(lit_n - 1u)); // 0x02, 0x02, 0x01
            p += 3;
            for (size_t i = 0; i < lit_n; i++) blk[p + i] = (uint8_t)((i * 19u + 5u) & 0xffu);
            p += lit_n;

            CHECK(rhn_snappy_validate_compressed_block(blk, p, &vlen) == ERR_OK && vlen == (uint32_t)lit_n,
                  "golden 3B-lit (66051B) validate");
            memset(out, GUARD_CANARY, lit_n + GUARD_LEN);
            CHECK(rhn_snappy_decompress_block(blk, p, out, lit_n + GUARD_LEN, &dlen) == ERR_OK
                  && dlen == lit_n, "golden 3B-lit (66051B) decode");
            CHECK(memcmp(out, blk + (p - lit_n), lit_n) == 0, "golden 3B-lit payload match");
            check_guard("golden_3B_lit", out, lit_n);
            if (g_libsnappy.validate) {
                CHECK(g_libsnappy.validate((const char *)blk, p) == 0, "libsnappy validate 3B-lit");
            }
        }
        free(blk);
        free(out);
    }

    // 4d. Genuine 4-byte extended literal (70000 bytes) + COPY_4 offset > 65535!
    {
        const size_t lit_n = 70000u;
        const size_t total_n = lit_n + 64u;
        uint8_t *blk = (uint8_t *)malloc(lit_n + 64u);
        uint8_t *out = (uint8_t *)malloc(total_n + GUARD_LEN);
        CHECK(blk && out, "malloc copy4 test");
        if (blk && out) {
            size_t p = put_varint(blk, (uint32_t)total_n);
            blk[p++] = 0xfc; // 4-byte extended literal
            put_le32(blk + p, (uint32_t)(lit_n - 1u));
            p += 4;
            for (size_t i = 0; i < lit_n; i++) blk[p + i] = (uint8_t)((i * 29u + 7u) & 0xffu);
            p += lit_n;
            // COPY_4 with len=64 ((63<<2)|3 = 0xFF) and offset=70000 (exact start of buffer!)
            blk[p++] = 0xff;
            put_le32(blk + p, (uint32_t)lit_n);
            p += 4;

            CHECK(rhn_snappy_validate_compressed_block(blk, p, &vlen) == ERR_OK && vlen == (uint32_t)total_n,
                  "golden 4B-lit + COPY_4(offset=70000) validate");
            memset(out, GUARD_CANARY, total_n + GUARD_LEN);
            CHECK(rhn_snappy_decompress_block(blk, p, out, total_n + GUARD_LEN, &dlen) == ERR_OK
                  && dlen == total_n, "golden 4B-lit + COPY_4(offset=70000) decode");
            CHECK(memcmp(out, out + lit_n, 64u) == 0, "COPY_4 payload match");
            check_guard("golden_4B_copy4", out, total_n);
            if (g_libsnappy.validate) {
                CHECK(g_libsnappy.validate((const char *)blk, p) == 0, "libsnappy validate COPY_4");
            }
        }
        free(blk);
        free(out);
    }

    // 4e. Explicit COPY_1 max offset = 2047 (0x7FF), len = 11 (tag = 0xFD, next = 0xFF)
    {
        const size_t lit_n = 2047u;
        const size_t total_n = lit_n + 11u;
        uint8_t blk[2100];
        size_t p = put_varint(blk, (uint32_t)total_n);
        blk[p++] = 0xf4;
        put_le16(blk + p, (uint16_t)(lit_n - 1u));
        p += 2;
        for (size_t i = 0; i < lit_n; i++) blk[p + i] = (uint8_t)((i * 13u + 3u) & 0xffu);
        p += lit_n;
        blk[p++] = 0xfd; // (7<<5) | (7<<2) | 1 => offset_hi=7, len=11
        blk[p++] = 0xff; // offset_lo=0xff => offset=2047
        CHECK(rhn_snappy_decompress_block(blk, p, dst, total_n, &dlen) == ERR_OK && dlen == total_n,
              "golden COPY_1 max offset=2047 len=11");
        CHECK(memcmp(dst, dst + lit_n, 11u) == 0, "COPY_1 max offset payload");
    }

    // 4f. Exhaustive overlapping RLE matrix across COPY_1, COPY_2, AND COPY_4:
    //     offsets 1..18, varied copy lengths, and slacks 0,1,7,8,15,16,17,32!
    {
        const size_t slacks[] = { 0, 1, 7, 8, 15, 16, 17, 32 };
        const size_t copy_lens[] = { 4, 7, 11, 16, 33, 64 };
        for (size_t off = 1; off <= 18; off++) {
            for (size_t li = 0; li < sizeof(copy_lens) / sizeof(copy_lens[0]); li++) {
                size_t copy_len = copy_lens[li];
                for (int tag_kind = 1; tag_kind <= 3; tag_kind++) {
                    if (tag_kind == 1 && (copy_len < 4 || copy_len > 11)) continue;
                    for (size_t si = 0; si < sizeof(slacks) / sizeof(slacks[0]); si++) {
                        size_t tail = slacks[si];
                        size_t total = off + copy_len + tail;
                        uint8_t blk[256];
                        size_t p = put_varint(blk, (uint32_t)total);
                        blk[p++] = (uint8_t)((off - 1u) << 2);
                        for (size_t k = 0; k < off; k++) blk[p++] = (uint8_t)('A' + k);
                        if (tag_kind == 1) {
                            blk[p++] = (uint8_t)(((off >> 8) << 5) | ((copy_len - 4u) << 2) | 1u);
                            blk[p++] = (uint8_t)(off & 0xffu);
                        } else if (tag_kind == 2) {
                            blk[p++] = (uint8_t)(((copy_len - 1u) << 2) | 2u);
                            put_le16(blk + p, (uint16_t)off);
                            p += 2;
                        } else {
                            blk[p++] = (uint8_t)(((copy_len - 1u) << 2) | 3u);
                            put_le32(blk + p, (uint32_t)off);
                            p += 4;
                        }
                        if (tail > 0) {
                            blk[p++] = (uint8_t)((tail - 1u) << 2);
                            for (size_t k = 0; k < tail; k++) blk[p++] = (uint8_t)('0' + (k % 10u));
                        }
                        memset(dst, GUARD_CANARY, total + GUARD_LEN);
                        int32_t rc = rhn_snappy_decompress_block(blk, p, dst, total + GUARD_LEN, &dlen);
                        if (rc != ERR_OK || dlen != total) {
                            CHECK(0, "RLE kind=%d off=%zu len=%zu slack=%zu failed rc=%d",
                                  tag_kind, off, copy_len, tail, rc);
                            continue;
                        }
                        int ok = 1;
                        for (size_t k = 0; k < off + copy_len; k++) {
                            if (dst[k] != (uint8_t)('A' + (k % off))) { ok = 0; break; }
                        }
                        for (size_t k = 0; k < tail; k++) {
                            if (dst[off + copy_len + k] != (uint8_t)('0' + (k % 10u))) { ok = 0; break; }
                        }
                        CHECK(ok, "RLE kind=%d off=%zu len=%zu slack=%zu mismatch", tag_kind, off, copy_len, tail);
                        check_guard("RLE_matrix", dst, total);
                    }
                }
            }
        }
    }

    // 4g. Golden Framing Stream: stream ID + skippable 0x80 + uncompressed 0x01 + empty 0x01 +
    //     empty 0x00 + padding 0xFE + repeated stream ID 0xFF + compressed 0x00 + skippable 0xFD!
    {
        uint8_t stream[512];
        size_t p = 0;
        memcpy(stream + p, kStreamId, 10); p += 10;
        stream[p++] = 0x80; put_le24(stream + p, 3); p += 3;
        stream[p++] = 0xde; stream[p++] = 0xad; stream[p++] = 0xbe;
        const uint8_t part1[] = "Hello, ";
        uint32_t crc1 = rhn_snappy_mask_crc32c(rhn_snappy_crc32c(part1, 7));
        stream[p++] = 0x01; put_le24(stream + p, 4 + 7); p += 3;
        put_le32(stream + p, crc1); p += 4;
        memcpy(stream + p, part1, 7); p += 7;
        stream[p++] = 0x01; put_le24(stream + p, 4); p += 3;
        put_le32(stream + p, rhn_snappy_mask_crc32c(0u)); p += 4;
        stream[p++] = 0x00; put_le24(stream + p, 5); p += 3;
        put_le32(stream + p, rhn_snappy_mask_crc32c(0u)); p += 4;
        stream[p++] = 0x00;
        stream[p++] = 0xfe; put_le24(stream + p, 5); p += 3;
        memset(stream + p, 0, 5); p += 5;
        memcpy(stream + p, kStreamId, 10); p += 10;
        const uint8_t part2[] = "Snappy!!";
        const uint8_t blk2[] = { 0x08, (6u << 2), 'S', 'n', 'a', 'p', 'p', 'y', '!', 0x02, 0x01, 0x00 };
        uint32_t crc2 = rhn_snappy_mask_crc32c(rhn_snappy_crc32c(part2, 8));
        stream[p++] = 0x00; put_le24(stream + p, 4u + (uint32_t)sizeof(blk2)); p += 3;
        put_le32(stream + p, crc2); p += 4;
        memcpy(stream + p, blk2, sizeof(blk2)); p += sizeof(blk2);
        stream[p++] = 0xfd; put_le24(stream + p, 0); p += 3;

        size_t flen_est = 0;
        CHECK(rhn_snappy_frame_uncompressed_length(stream, p, &flen_est) == ERR_OK && flen_est == 15u,
              "golden multi-chunk framing length got %zu", flen_est);
        memset(dst, GUARD_CANARY, 15u + GUARD_LEN);
        CHECK(rhn_snappy_frame_decompress(stream, p, dst, 15u + GUARD_LEN, &dlen) == ERR_OK && dlen == 15u,
              "golden multi-chunk framing decode dlen=%zu", dlen);
        CHECK(memcmp(dst, "Hello, Snappy!!", 15u) == 0, "golden multi-chunk framing content");
        check_guard("golden_framing", dst, 15u);
    }
}

// ============================================================================
// 5. 60+ Adversarial Malformed Stream Tests + Checked-Exports + Fuzzing
// ============================================================================

static void expect_block_err(const char *name, const uint8_t *buf, size_t len, int32_t expected_err) {
    uint8_t dst[4096 + GUARD_LEN];
    memset(dst, GUARD_CANARY, sizeof(dst));
    size_t dlen = 777u;
    uint32_t vlen = 777u;
    int32_t vrc = rhn_snappy_validate_compressed_block(buf, len, &vlen);
    int32_t drc = rhn_snappy_decompress_block(buf, len, dst, 4096u, &dlen);
    CHECK(vrc == expected_err && vlen == 0u,
          "adversarial block [%s] validate got %d (vlen=%u) expected %d", name, vrc, vlen, expected_err);
    CHECK(drc == expected_err && dlen == 0u,
          "adversarial block [%s] decompress got %d (dlen=%zu) expected %d", name, drc, dlen, expected_err);
    check_guard(name, dst, 4096u);
}

static void expect_frame_err(const char *name, const uint8_t *buf, size_t len, int32_t expected_err, int check_ulen) {
    uint8_t dst[4096 + GUARD_LEN];
    memset(dst, GUARD_CANARY, sizeof(dst));
    size_t dlen = 777u;
    int32_t rc = rhn_snappy_frame_decompress(buf, len, dst, 4096u, &dlen);
    CHECK(rc == expected_err && dlen == 0u,
          "adversarial frame [%s] decompress got %d (dlen=%zu) expected %d", name, rc, dlen, expected_err);
    check_guard(name, dst, 4096u);
    if (check_ulen) {
        size_t fl = 777u;
        int32_t urc = rhn_snappy_frame_uncompressed_length(buf, len, &fl);
        CHECK(urc == expected_err && fl == 0u,
              "adversarial frame [%s] frame_uncompressed_length got %d (fl=%zu) expected %d",
              name, urc, fl, expected_err);
    }
}

static void test_adversarial(uint16_t *ws, size_t ws_len) {
    uint8_t dummy[64];
    memset(dummy, 0, sizeof(dummy));

    // --- Raw Block Varint Failures (14 cases) ---
    expect_block_err("empty_src", dummy, 0, ERR_TRUNCATED);
    { const uint8_t b[] = { 0x80 }; expect_block_err("trunc_varint_1", b, sizeof(b), ERR_TRUNCATED); }
    { const uint8_t b[] = { 0x80, 0x80 }; expect_block_err("trunc_varint_2", b, sizeof(b), ERR_TRUNCATED); }
    { const uint8_t b[] = { 0x80, 0x80, 0x80 }; expect_block_err("trunc_varint_3", b, sizeof(b), ERR_TRUNCATED); }
    { const uint8_t b[] = { 0x80, 0x80, 0x80, 0x80 }; expect_block_err("trunc_varint_4", b, sizeof(b), ERR_TRUNCATED); }
    { const uint8_t b[] = { 0x80, 0x80, 0x80, 0x80, 0x10 }; expect_block_err("varint_overflow_b4_0x10", b, sizeof(b), ERR_VARINT_OVERFLOW); }
    { const uint8_t b[] = { 0xff, 0xff, 0xff, 0xff, 0x7f }; expect_block_err("varint_overflow_b4_0x7f", b, sizeof(b), ERR_VARINT_OVERFLOW); }
    { const uint8_t b[] = { 0x80, 0x80, 0x80, 0x80, 0x80 }; expect_block_err("varint_overflow_b4_0x80", b, sizeof(b), ERR_VARINT_OVERFLOW); }
    { const uint8_t b[] = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x01 }; expect_block_err("varint_overflow_6bytes", b, sizeof(b), ERR_VARINT_OVERFLOW); }
    { const uint8_t b[] = { 0x80, 0x00 }; expect_block_err("overlong_varint_2B_zero", b, sizeof(b), ERR_OVERLONG_VARINT); }
    { const uint8_t b[] = { 0x81, 0x00, 0x00, 'A' }; expect_block_err("overlong_varint_2B_one", b, sizeof(b), ERR_OVERLONG_VARINT); }
    { const uint8_t b[] = { 0x80, 0x80, 0x00 }; expect_block_err("overlong_varint_3B", b, sizeof(b), ERR_OVERLONG_VARINT); }
    { const uint8_t b[] = { 0x80, 0x80, 0x80, 0x00 }; expect_block_err("overlong_varint_4B", b, sizeof(b), ERR_OVERLONG_VARINT); }
    { const uint8_t b[] = { 0x80, 0x80, 0x80, 0x80, 0x00 }; expect_block_err("overlong_varint_5B", b, sizeof(b), ERR_OVERLONG_VARINT); }

    // --- ERR_INPUT_TOO_LARGE consistency across validate_compressed_block, decompress_block, uncompressed_length ---
    {
        uint8_t b[8];
        size_t vl = put_varint(b, MAX_BLOCK_SIZE + 1u); // 256 MiB + 1
        b[vl] = 0x00;
        // Header-only reader accepts full u32 range:
        uint32_t ul = 0u;
        CHECK(rhn_snappy_uncompressed_length(b, vl + 1u, &ul) == ERR_OK && ul == MAX_BLOCK_SIZE + 1u,
              "uncompressed_length > 256 MiB header-only");
        // Both validate_compressed_block and decompress_block consistently return ERR_INPUT_TOO_LARGE!
        expect_block_err("block_ulen_gt_256m", b, vl + 1u, ERR_INPUT_TOO_LARGE);
        // Max u32 (0xFFFFFFFF):
        vl = put_varint(b, 0xffffffffu);
        CHECK(rhn_snappy_uncompressed_length(b, vl, &ul) == ERR_OK && ul == 0xffffffffu,
              "uncompressed_length u32::MAX");
        expect_block_err("block_ulen_u32max", b, vl, ERR_INPUT_TOO_LARGE);
    }

    {
        uint32_t ul = 123u;
        const uint8_t ov[] = { 0x80, 0x00 };
        const uint8_t of[] = { 0x80, 0x80, 0x80, 0x80, 0x10 };
        CHECK(rhn_snappy_uncompressed_length(ov, sizeof(ov), &ul) == ERR_OVERLONG_VARINT && ul == 0u, "ulen overlong");
        CHECK(rhn_snappy_uncompressed_length(of, sizeof(of), &ul) == ERR_VARINT_OVERFLOW && ul == 0u, "ulen overflow");
        CHECK(rhn_snappy_uncompressed_length(dummy, 0, &ul) == ERR_TRUNCATED && ul == 0u, "ulen empty");
    }

    // --- Raw Block Literal & Length/Trailing Failures (11 cases) ---
    { const uint8_t b[] = { 0x05, (4u << 2), 'A', 'B', 'C', 'D' }; expect_block_err("trunc_short_lit", b, sizeof(b), ERR_TRUNCATED); }
    { const uint8_t b[] = { 0x05, 0xf0 }; expect_block_err("trunc_ext1_hdr", b, sizeof(b), ERR_TRUNCATED); }
    { const uint8_t b[] = { 0x05, 0xf4, 0x01 }; expect_block_err("trunc_ext2_hdr", b, sizeof(b), ERR_TRUNCATED); }
    { const uint8_t b[] = { 0x05, 0xf8, 0x01, 0x00 }; expect_block_err("trunc_ext3_hdr", b, sizeof(b), ERR_TRUNCATED); }
    { const uint8_t b[] = { 0x05, 0xfc, 0x01, 0x00, 0x00 }; expect_block_err("trunc_ext4_hdr", b, sizeof(b), ERR_TRUNCATED); }
    { const uint8_t b[] = { 0x05, 0xfc, 0xff, 0xff, 0xff, 0xff, 'A' }; expect_block_err("ext4_u32max_overflow", b, sizeof(b), ERR_TRUNCATED); }
    { const uint8_t b[] = { 0x40, 0xf0, 0x3f, 'A', 'B' }; expect_block_err("trunc_ext1_payload", b, sizeof(b), ERR_TRUNCATED); }
    { const uint8_t b[] = { 0x02, (2u << 2), 'A', 'B', 'C' }; expect_block_err("lit_exceeds_ulen", b, sizeof(b), ERR_CORRUPT); }
    { const uint8_t b[] = { 0x05, (1u << 2), 'A', 'B' }; expect_block_err("short_of_ulen_eof", b, sizeof(b), ERR_TRUNCATED); }
    { const uint8_t b[] = { 0x00, 0x00 }; expect_block_err("trailing_after_empty", b, sizeof(b), ERR_TRAILING_DATA); }
    { const uint8_t b[] = { 0x01, 0x00, 'A', 0x00 }; expect_block_err("trailing_after_1B", b, sizeof(b), ERR_TRAILING_DATA); }

    // --- Raw Block Copy-1 / Copy-2 / Copy-4 Failures (15 cases) ---
    { const uint8_t b[] = { 0x05, 0x00, 'A', 0x01 }; expect_block_err("copy1_trunc", b, sizeof(b), ERR_TRUNCATED); }
    { const uint8_t b[] = { 0x04, 0x01, 0x00 }; expect_block_err("copy1_off0_at_op0", b, sizeof(b), ERR_INVALID_OFFSET); }
    { const uint8_t b[] = { 0x05, 0x00, 'A', 0x01, 0x00 }; expect_block_err("copy1_off0_at_op1", b, sizeof(b), ERR_INVALID_OFFSET); }
    { const uint8_t b[] = { 0x05, 0x00, 'A', 0x01, 0x02 }; expect_block_err("copy1_off_gt_op", b, sizeof(b), ERR_INVALID_OFFSET); }
    { const uint8_t b[] = { 0x08, (3u << 2), 'A', 'B', 'C', 'D', 0x21, 0x00 }; expect_block_err("copy1_hi_off_gt_op", b, sizeof(b), ERR_INVALID_OFFSET); }
    { const uint8_t b[] = { 0x04, 0x00, 'A', 0x01, 0x01 }; expect_block_err("copy1_exceeds_ulen", b, sizeof(b), ERR_CORRUPT); }

    { const uint8_t b[] = { 0x05, 0x00, 'A', 0x0e, 0x01 }; expect_block_err("copy2_trunc", b, sizeof(b), ERR_TRUNCATED); }
    { const uint8_t b[] = { 0x05, 0x00, 'A', 0x0e, 0x00, 0x00 }; expect_block_err("copy2_off0", b, sizeof(b), ERR_INVALID_OFFSET); }
    { const uint8_t b[] = { 0x05, 0x00, 'A', 0x0e, 0xff, 0xff }; expect_block_err("copy2_off65535_gt_op", b, sizeof(b), ERR_INVALID_OFFSET); }
    { const uint8_t b[] = { 0x04, 0x00, 'A', 0x0e, 0x01, 0x00 }; expect_block_err("copy2_exceeds_ulen", b, sizeof(b), ERR_CORRUPT); }

    { const uint8_t b[] = { 0x05, 0x00, 'A', 0x0f, 0x01, 0x00, 0x00 }; expect_block_err("copy4_trunc", b, sizeof(b), ERR_TRUNCATED); }
    { const uint8_t b[] = { 0x05, 0x00, 'A', 0x0f, 0x00, 0x00, 0x00, 0x00 }; expect_block_err("copy4_off0", b, sizeof(b), ERR_INVALID_OFFSET); }
    { const uint8_t b[] = { 0x05, 0x00, 'A', 0x0f, 0xff, 0xff, 0xff, 0xff }; expect_block_err("copy4_off_u32max", b, sizeof(b), ERR_INVALID_OFFSET); }
    { const uint8_t b[] = { 0x05, 0x00, 'A', 0x0f, 0x02, 0x00, 0x00, 0x00 }; expect_block_err("copy4_off_plus1", b, sizeof(b), ERR_INVALID_OFFSET); }
    { const uint8_t b[] = { 0x04, 0x00, 'A', 0x0f, 0x01, 0x00, 0x00, 0x00 }; expect_block_err("copy4_exceeds_ulen", b, sizeof(b), ERR_CORRUPT); }

    // --- Raw Block Buffer / Workspace Failures (4 cases + guard check on error!) ---
    {
        const uint8_t ok[] = { 0x04, (3u << 2), 'A', 'B', 'C', 'D' };
        uint8_t small[3 + GUARD_LEN];
        memset(small, GUARD_CANARY, sizeof(small));
        size_t out_n = 99u;
        CHECK(rhn_snappy_decompress_block(ok, sizeof(ok), small, 3, &out_n) == ERR_OUTPUT_TOO_SMALL
              && out_n == 0u, "block dst 1B too small");
        check_guard("err_block_dst_small", small, 3);
        const uint8_t src[] = "hello world";
        CHECK(rhn_snappy_compress_block(src, 11, small, 3, ws, 8191u, &out_n) == ERR_WORKSPACE_TOO_SMALL
              && out_n == 0u, "block ws too small");
        CHECK(rhn_snappy_compress_block(src, 11, small, 3, ws, ws_len, &out_n) == ERR_OUTPUT_TOO_SMALL
              && out_n == 0u, "block compress dst too small");
        check_guard("err_block_comp_small", small, 3);
        CHECK(rhn_snappy_compress_block(src, 0, small, 0, ws, ws_len, &out_n) == ERR_OUTPUT_TOO_SMALL
              && out_n == 0u, "block compress empty into 0B dst");
    }

    // --- Framing Format Adversarial Failures (23 cases) ---
    expect_frame_err("frame_empty", dummy, 0, ERR_TRUNCATED, 1);
    expect_frame_err("frame_trunc_stream_id", kStreamId, 9, ERR_TRUNCATED, 1);
    {
        uint8_t b[10]; memcpy(b, kStreamId, 10); b[0] = 0x01;
        expect_frame_err("frame_wrong_first_type", b, 10, ERR_INVALID_MAGIC, 1);
    }
    {
        uint8_t b[10]; memcpy(b, kStreamId, 10); b[1] = 0x05;
        expect_frame_err("frame_wrong_id_len", b, 10, ERR_INVALID_MAGIC, 1);
    }
    {
        uint8_t b[10]; memcpy(b, kStreamId, 10); b[9] = 'X';
        expect_frame_err("frame_wrong_magic_bytes", b, 10, ERR_INVALID_MAGIC, 1);
    }
    {
        uint8_t b[20]; memcpy(b, kStreamId, 10); memcpy(b + 10, kStreamId, 10); b[19] = 'Z';
        expect_frame_err("frame_bad_repeated_stream_id", b, 20, ERR_INVALID_MAGIC, 1);
    }
    {
        uint8_t b[14]; memcpy(b, kStreamId, 10); b[10] = 0xff; put_le24(b + 11, 7);
        expect_frame_err("frame_bad_repeated_stream_id_len", b, 14, ERR_INVALID_MAGIC, 1);
    }
    {
        uint8_t b[13]; memcpy(b, kStreamId, 10); b[10] = 0x01; b[11] = 0x04; b[12] = 0x00;
        expect_frame_err("frame_trunc_chunk_hdr_3B", b, 13, ERR_TRUNCATED, 1);
    }
    {
        uint8_t b[18]; memcpy(b, kStreamId, 10);
        b[10] = 0x00; put_le24(b + 11, 4); put_le32(b + 14, 0xa282ead8u);
        expect_frame_err("frame_compressed_clen4", b, 18, ERR_CORRUPT, 1);
    }
    {
        uint8_t b[18]; memcpy(b, kStreamId, 10);
        b[10] = 0x00; put_le24(b + 11, 10); put_le32(b + 14, 0xa282ead8u);
        expect_frame_err("frame_compressed_trunc_payload", b, 18, ERR_TRUNCATED, 1);
    }
    {
        uint8_t b[22]; memcpy(b, kStreamId, 10);
        const uint8_t payload[1] = { 'A' };
        uint32_t raw_crc = rhn_snappy_crc32c(payload, 1);
        b[10] = 0x00; put_le24(b + 11, 7); put_le32(b + 14, raw_crc);
        b[18] = 0x01; b[19] = 0x00; b[20] = 'A';
        expect_frame_err("frame_compressed_unmasked_crc", b, 21, ERR_CHECKSUM_MISMATCH, 0);
    }
    {
        uint8_t b[22]; memcpy(b, kStreamId, 10);
        const uint8_t payload[1] = { 'A' };
        uint32_t bad_crc = rhn_snappy_mask_crc32c(rhn_snappy_crc32c(payload, 1)) ^ 1u;
        b[10] = 0x00; put_le24(b + 11, 7); put_le32(b + 14, bad_crc);
        b[18] = 0x01; b[19] = 0x00; b[20] = 'A';
        expect_frame_err("frame_compressed_bad_crc", b, 21, ERR_CHECKSUM_MISMATCH, 0);
    }
    {
        uint8_t b[24]; memcpy(b, kStreamId, 10);
        b[10] = 0x00; put_le24(b + 11, 8); put_le32(b + 14, 0u);
        size_t vl = put_varint(b + 18, 65537u);
        b[18 + vl] = 0x00;
        expect_frame_err("frame_compressed_chunk_gt_64k", b, 18 + vl + 1, ERR_CHUNK_TOO_LARGE, 1);
    }
    {
        uint8_t b[22]; memcpy(b, kStreamId, 10);
        b[10] = 0x00; put_le24(b + 11, 6); put_le32(b + 14, 0xa282ead8u);
        b[18] = 0x80; b[19] = 0x00;
        expect_frame_err("frame_compressed_overlong_varint", b, 20, ERR_OVERLONG_VARINT, 1);
    }
    {
        uint8_t b[17]; memcpy(b, kStreamId, 10);
        b[10] = 0x01; put_le24(b + 11, 3); b[14] = 0; b[15] = 0; b[16] = 0;
        expect_frame_err("frame_uncompressed_clen3", b, 17, ERR_CORRUPT, 1);
    }
    {
        uint8_t *b = (uint8_t *)calloc(1, 10 + 4 + 4 + 65537);
        CHECK(b != NULL, "calloc >64k uncompressed test");
        if (b) {
            memcpy(b, kStreamId, 10);
            b[10] = 0x01; put_le24(b + 11, 4 + 65537);
            expect_frame_err("frame_uncompressed_chunk_gt_64k", b, 10 + 4 + 4 + 65537, ERR_CHUNK_TOO_LARGE, 1);
            free(b);
        }
    }
    {
        uint8_t b[20]; memcpy(b, kStreamId, 10);
        b[10] = 0x01; put_le24(b + 11, 6); put_le32(b + 14, 0x12345678u);
        b[18] = 'H'; b[19] = 'i';
        expect_frame_err("frame_uncompressed_bad_crc", b, 20, ERR_CHECKSUM_MISMATCH, 0);
    }
    {
        uint8_t b[19]; memcpy(b, kStreamId, 10);
        b[10] = 0x01; put_le24(b + 11, 6); put_le32(b + 14, 0x12345678u);
        b[18] = 'H';
        expect_frame_err("frame_uncompressed_trunc", b, 19, ERR_TRUNCATED, 1);
    }
    {
        // Multi-chunk framing stream whose total uncompressed length exceeds 256 MiB (4097 x 64 KiB)!
        // Each compressed chunk is only 11 bytes (4B hdr + 4B crc + 3B varint(65536))!
        const size_t nchunks = 4097u;
        size_t flen = 10u + nchunks * 11u;
        uint8_t *b = (uint8_t *)malloc(flen);
        CHECK(b != NULL, "malloc 4097-chunk frame >256MiB test");
        if (b) {
            memcpy(b, kStreamId, 10);
            size_t p = 10u;
            for (size_t i = 0; i < nchunks; i++) {
                b[p++] = 0x00; put_le24(b + p, 7); p += 3;
                put_le32(b + p, 0u); p += 4;
                p += put_varint(b + p, 65536u); // 3 bytes: 80 80 04
            }
            size_t fl = 777u;
            CHECK(rhn_snappy_frame_uncompressed_length(b, p, &fl) == ERR_INPUT_TOO_LARGE && fl == 0u,
                  "frame_uncompressed_length >256MiB returns ERR_INPUT_TOO_LARGE");
            free(b);
        }
    }
    {
        const uint8_t bad_types[] = { 0x02, 0x10, 0x7e, 0x7f };
        for (size_t i = 0; i < sizeof(bad_types); i++) {
            uint8_t b[16]; memcpy(b, kStreamId, 10);
            b[10] = bad_types[i]; put_le24(b + 11, 2); b[14] = 0; b[15] = 0;
            expect_frame_err("frame_unskippable_chunk", b, 16, ERR_UNSKIPPABLE_CHUNK, 1);
        }
    }
    {
        uint8_t b[16]; memcpy(b, kStreamId, 10);
        b[10] = 0x80; put_le24(b + 11, 10); b[14] = 0; b[15] = 0;
        expect_frame_err("frame_trunc_skippable_0x80", b, 16, ERR_TRUNCATED, 1);
        b[10] = 0xfe;
        expect_frame_err("frame_trunc_padding_0xfe", b, 16, ERR_TRUNCATED, 1);
    }
    {
        const uint8_t src[] = "abcdef";
        uint8_t fbuf[64], small[5 + GUARD_LEN];
        memset(small, GUARD_CANARY, sizeof(small));
        size_t flen = 0, out_n = 99u;
        CHECK(rhn_snappy_frame_compress(src, 6, fbuf, sizeof(fbuf), ws, 8191u, &flen) == ERR_WORKSPACE_TOO_SMALL,
              "frame_compress ws too small");
        CHECK(rhn_snappy_frame_compress(src, 6, small, 5, ws, ws_len, &flen) == ERR_OUTPUT_TOO_SMALL,
              "frame_compress dst < 10B");
        check_guard("err_frame_comp_small", small, 5);
        CHECK(rhn_snappy_frame_compress(src, 6, fbuf, 14, ws, ws_len, &flen) == ERR_OUTPUT_TOO_SMALL,
              "frame_compress dst too small for chunk");
        CHECK(rhn_snappy_frame_compress(src, 6, fbuf, sizeof(fbuf), ws, ws_len, &flen) == ERR_OK,
              "frame_compress valid");
        CHECK(rhn_snappy_frame_decompress(fbuf, flen, small, 5, &out_n) == ERR_OUTPUT_TOO_SMALL && out_n == 0u,
              "frame_decompress dst 1B too small");
        check_guard("err_frame_decomp_small", small, 5);
    }

    // --- `--checked-exports` C Boundary Wrapper Tests ---
    {
        uint8_t buf[128], cbuf[256], dbuf[128];
        for (size_t i = 0; i < sizeof(buf); i++) buf[i] = (uint8_t)('a' + (i % 13u));
        size_t clen = 0, dlen = 0;
        int32_t rc = -999;

        // 1. NULL pointer with non-zero length rejected
        rhenium_checked_status_t st = rhn_snappy_compress_block_checked(
            NULL, 10, cbuf, sizeof(cbuf), ws, ws_len, &clen, &rc);
        CHECK(st == RHENIUM_CHECKED_ERR_NULL_POINTER, "checked NULL src(len=10) got %d", (int)st);

        // 2. NULL pointer with zero length (checked wrapper accepts empty slice or reports exact contract)
        st = rhn_snappy_compress_block_checked(
            NULL, 0, cbuf, sizeof(cbuf), ws, ws_len, &clen, &rc);
        CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_OK && clen == 1 && cbuf[0] == 0x00,
              "checked NULL src(len=0) st=%d rc=%d clen=%zu", (int)st, rc, clen);

        // 3. Overlapping src and dst rejected (`noalias`)
        st = rhn_snappy_compress_block_checked(
            cbuf, 64, cbuf + 16, 128, ws, ws_len, &clen, &rc);
        CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP, "checked overlap src/dst got %d", (int)st);

        // 4. Overlapping dst and ws rejected (`noalias`)
        st = rhn_snappy_compress_block_checked(
            buf, 64, (uint8_t *)ws, 128, ws, ws_len, &clen, &rc);
        CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP, "checked overlap dst/ws got %d", (int)st);

        // 5. Misaligned uint16_t* ws rejected
        uint8_t unaligned_ws_backing[8192 * 2 + 4];
        uint16_t *misaligned_ws = (uint16_t *)(void *)(unaligned_ws_backing + 1);
        st = rhn_snappy_compress_block_checked(
            buf, 64, cbuf, sizeof(cbuf), misaligned_ws, 8192, &clen, &rc);
        CHECK(st == RHENIUM_CHECKED_ERR_MISALIGNED, "checked misaligned ws got %d", (int)st);

        // 6. Valid checked block roundtrip
        st = rhn_snappy_compress_block_checked(buf, sizeof(buf), cbuf, sizeof(cbuf), ws, ws_len, &clen, &rc);
        CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_OK && clen > 0, "checked block compress");
        st = rhn_snappy_decompress_block_checked(cbuf, clen, dbuf, sizeof(dbuf), &dlen, &rc);
        CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_OK && dlen == sizeof(buf)
              && memcmp(buf, dbuf, sizeof(buf)) == 0, "checked block decompress");

        // 7. Valid checked framing roundtrip + two-level contract on corrupt input
        st = rhn_snappy_frame_compress_checked(buf, sizeof(buf), cbuf, sizeof(cbuf), ws, ws_len, &clen, &rc);
        CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_OK, "checked frame compress");
        st = rhn_snappy_frame_decompress_checked(cbuf, clen, dbuf, sizeof(dbuf), &dlen, &rc);
        CHECK(st == RHENIUM_CHECKED_OK && rc == ERR_OK && dlen == sizeof(buf)
              && memcmp(buf, dbuf, sizeof(buf)) == 0, "checked frame decompress");

        cbuf[clen - 1] ^= 0xff;
        rc = 0;
        st = rhn_snappy_frame_decompress_checked(cbuf, clen, dbuf, sizeof(dbuf), &dlen, &rc);
        CHECK(st == RHENIUM_CHECKED_OK && rc < 0, "checked corrupt frame two-level contract st=%d rc=%d", (int)st, rc);
    }

    // --- Deterministic 500-case Mutation Fuzz Suite (Block + Framing) ---
    {
        uint8_t src[512];
        for (size_t i = 0; i < sizeof(src); i++) {
            src[i] = (uint8_t)((i < 256) ? ('A' + (i % 7u)) : ((i * 37u) & 0xffu));
        }
        uint8_t cblk[1024], cfrm[1024], mut[1024], out[4096 + GUARD_LEN];
        size_t clen = 0, flen = 0;
        CHECK(rhn_snappy_compress_block(src, sizeof(src), cblk, sizeof(cblk), ws, ws_len, &clen) == ERR_OK,
              "fuzz seed compress_block");
        CHECK(rhn_snappy_frame_compress(src, sizeof(src), cfrm, sizeof(cfrm), ws, ws_len, &flen) == ERR_OK,
              "fuzz seed frame_compress");

        for (int iter = 0; iter < 500; iter++) {
            // Mutate raw block
            size_t mlen = clen;
            memcpy(mut, cblk, mlen);
            int mode = iter % 4;
            if (mode == 0 && mlen > 0) {
                mut[xrand64() % mlen] ^= (uint8_t)(1u << (xrand64() & 7u));
            } else if (mode == 1 && mlen > 1) {
                mlen = (size_t)(xrand64() % mlen);
            } else if (mode == 2 && mlen + 4 < sizeof(mut)) {
                mut[mlen++] = (uint8_t)(xrand64() & 0xffu);
            } else {
                for (int b = 0; b < 3 && mlen > 0; b++) {
                    mut[xrand64() % mlen] = (uint8_t)(xrand64() & 0xffu);
                }
            }
            uint32_t vlen = 0;
            size_t dlen = 0;
            memset(out, GUARD_CANARY, sizeof(out));
            int32_t vrc = rhn_snappy_validate_compressed_block(mut, mlen, &vlen);
            int32_t drc = rhn_snappy_decompress_block(mut, mlen, out, 4096u, &dlen);
            check_guard("fuzz_block", out, 4096u);
            if (vrc == ERR_OK && vlen <= 4096u) {
                CHECK(drc == ERR_OK && dlen == vlen,
                      "fuzz block iter=%d validate OK (vlen=%u) but decompress rc=%d dlen=%zu",
                      iter, vlen, drc, dlen);
            } else if (vrc != ERR_OK && drc == ERR_OK) {
                CHECK(0, "fuzz block iter=%d validate err=%d but decompress OK!", iter, vrc);
            }

            // Mutate framed stream
            mlen = flen;
            memcpy(mut, cfrm, mlen);
            if (mode == 0 && mlen > 0) {
                mut[xrand64() % mlen] ^= (uint8_t)(1u << (xrand64() & 7u));
            } else if (mode == 1 && mlen > 1) {
                mlen = (size_t)(xrand64() % mlen);
            } else if (mode == 2 && mlen + 4 < sizeof(mut)) {
                mut[mlen++] = (uint8_t)(xrand64() & 0xffu);
            } else {
                for (int b = 0; b < 3 && mlen > 0; b++) {
                    mut[xrand64() % mlen] = (uint8_t)(xrand64() & 0xffu);
                }
            }
            memset(out, GUARD_CANARY, sizeof(out));
            size_t fdlen = 0;
            (void)rhn_snappy_frame_decompress(mut, mlen, out, 4096u, &fdlen);
            check_guard("fuzz_frame", out, 4096u);
            CHECK(fdlen <= 4096u, "fuzz frame iter=%d fdlen OOB", iter);
        }
    }
}

int main(void) {
    try_load_libsnappy();
    printf("libsnappy.so.1 differential oracle: %s\n",
           g_libsnappy.compress ? "ENABLED (bidirectional)" : "not found (golden vectors only)");

    test_crc32c_and_mask();
    test_bounds_and_workspace();
    test_golden_vectors();

    const size_t ws_len = rhn_snappy_workspace_u16_len();
    uint16_t *ws = (uint16_t *)malloc(ws_len * sizeof(uint16_t));
    CHECK(ws != NULL, "malloc ws");
    if (!ws) return 1;

    // 1. Edge sizes: 0..64 + literal/table/chunk boundaries
    const size_t edge_sizes[] = {
        0, 1, 2, 3, 4, 5, 6, 7, 8, 15, 16, 31, 32,
        59, 60, 61, 62, 63, 64, 127, 128, 255, 256, 257,
        511, 512, 513, 1024, 4095, 4096, 16383, 16384,
        65534, 65535, 65536, 65537, 65540, 131072, 196609
    };
    for (size_t i = 0; i < sizeof(edge_sizes) / sizeof(edge_sizes[0]); i++) {
        size_t n = edge_sizes[i];
        uint8_t *buf = (uint8_t *)malloc(n + 1u);
        CHECK(buf != NULL, "malloc edge %zu", n);
        if (!buf) continue;
        for (size_t k = 0; k < n; k++) {
            buf[k] = (uint8_t)((k & 32u) ? (k % 17u) : ((k * 31u + 7u) & 0xffu));
        }
        char label[64];
        snprintf(label, sizeof(label), "edge_mixed_%zu", n);
        test_roundtrip(label, buf, n, ws, ws_len);
        free(buf);
    }

    // 2. Pure RLE / overlapping copy patterns across periods 1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 64, 257, 2047, 2048
    const size_t periods[] = { 1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 64, 257, 2047, 2048 };
    for (size_t pi = 0; pi < sizeof(periods) / sizeof(periods[0]); pi++) {
        size_t p = periods[pi];
        size_t n = 100000u;
        uint8_t *buf = (uint8_t *)malloc(n);
        CHECK(buf != NULL, "malloc period %zu", p);
        if (!buf) continue;
        for (size_t k = 0; k < n; k++) {
            buf[k] = (uint8_t)((k % p) * 37u + 11u);
        }
        char label[64];
        snprintf(label, sizeof(label), "rle_period_%zu", p);
        test_roundtrip(label, buf, n, ws, ws_len);
        free(buf);
    }

    // 3. High-entropy incompressible random data (> 64 KiB, verifying framing 0x01 uncompressed fallback!)
    {
        const size_t n = 200000u;
        uint8_t *buf = (uint8_t *)malloc(n);
        CHECK(buf != NULL, "malloc random");
        if (buf) {
            for (size_t k = 0; k < n; k++) buf[k] = (uint8_t)(xrand64() >> 56);
            test_roundtrip("random_200k", buf, n, ws, ws_len);

            size_t fcap = rhn_snappy_frame_compress_bound(n);
            uint8_t *fbuf = (uint8_t *)malloc(fcap);
            size_t flen = 0;
            if (fbuf) {
                CHECK(rhn_snappy_frame_compress(buf, n, fbuf, fcap, ws, ws_len, &flen) == ERR_OK,
                      "random_200k frame_compress");
                CHECK(flen > 10u && fbuf[10] == 0x01u, "random_200k expected uncompressed 0x01 chunk");
                free(fbuf);
            }
            free(buf);
        }
    }

    // 4. Multi-chunk mixed framing: chunk 0 compressible, chunk 1 random (0x01), chunk 2 RLE, chunk 3 short!
    {
        const size_t n = 65536u * 3u + 1234u;
        uint8_t *buf = (uint8_t *)malloc(n);
        CHECK(buf != NULL, "malloc multi_chunk_mixed");
        if (buf) {
            const char *tmpl = "{\"id\":12345,\"name\":\"snappy-verified\",\"ok\":true,\"tags\":[\"a\",\"b\"]}\n";
            size_t tlen = strlen(tmpl);
            for (size_t k = 0; k < 65536u; k++) buf[k] = (uint8_t)tmpl[k % tlen];
            for (size_t k = 65536u; k < 131072u; k++) buf[k] = (uint8_t)(xrand64() >> 56);
            memset(buf + 131072u, 0x00, 32768u);
            for (size_t k = 163840u; k < 196608u; k++) buf[k] = (uint8_t)((k % 3u) + 'X');
            for (size_t k = 196608u; k < n; k++) buf[k] = (uint8_t)(k & 0xffu);

            test_roundtrip("multi_chunk_mixed_198k", buf, n, ws, ws_len);
            free(buf);
        }
    }

    // 5. All adversarial malformed stream + checked-export boundary + mutation fuzz tests
    test_adversarial(ws, ws_len);

    free(ws);
    if (g_libsnappy.handle) {
        dlclose(g_libsnappy.handle);
    }

    if (g_failures != 0) {
        fprintf(stderr, "FAILED: %d failure(s) out of %d checks\n", g_failures, g_checks);
        return 1;
    }
    printf("PASS: all %d Snappy block, framing, CRC-32C, differential, adversarial, and fuzz checks passed!\n", g_checks);
    return 0;
}
