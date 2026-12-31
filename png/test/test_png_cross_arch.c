// SPDX-License-Identifier: Apache-2.0 OR MIT
// Self-contained cross-architecture (x86-64 vs AArch64) bit-exact parity test for the
// 5-module pure-Rhenium PNG/Zlib codec. Zero external libpng/zlib runtime dependencies so
// it links statically for AArch64 QEMU verification alongside native x86-64.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "png_codec.h"
#include "zlib_checksum.h"
#include "zlib_deflate.h"
#include "zlib_inflate.h"

#define CHECK(cond)                                                                       \
    do {                                                                                  \
        if (!(cond)) {                                                                    \
            fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            exit(1);                                                                      \
        }                                                                                 \
    } while (0)

static uint64_t g_digest = 14695981039346656037ULL;

static void mix_u64(uint64_t v) {
    g_digest = (g_digest ^ v) * 1099511628211ULL;
}

static void mix_bytes(const uint8_t* p, size_t n) {
    mix_u64((uint64_t)n);
    for (size_t i = 0; i < n; ++i) {
        g_digest = (g_digest ^ p[i]) * 1099511628211ULL;
    }
}

static uint32_t xorshift32(uint32_t* s) {
    uint32_t x = *s;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *s = x;
    return x;
}

static void test_checksums_and_zlib(void) {
    static const size_t kLens[] = { 0, 1, 7, 15, 16, 17, 31, 32, 63, 64, 65, 128, 513, 4096, 16384 };
    uint32_t rng = 0x12345678u;
    for (size_t li = 0; li < sizeof(kLens) / sizeof(kLens[0]); ++li) {
        size_t n = kLens[li];
        uint8_t* src = (uint8_t*)malloc(n > 0 ? n : 1);
        CHECK(src != NULL);
        for (size_t i = 0; i < n; ++i) {
            src[i] = (i % 5 == 0) ? (uint8_t)(i & 31) : (uint8_t)(xorshift32(&rng) & 255);
        }
        uint32_t c = rhn_crc32(src, n);
        uint32_t a = rhn_adler32(src, n);
        mix_u64(c);
        mix_u64(a);

        size_t bound = rhn_zlib_compress_bound(n) + 64;
        uint8_t* cmp = (uint8_t*)malloc(bound);
        uint8_t* dec = (uint8_t*)malloc(n > 0 ? n : 1);
        CHECK(cmp != NULL && dec != NULL);

        static const uint8_t kLevels[] = { 0, 1, 6, 9 };
        for (size_t k = 0; k < sizeof(kLevels); ++k) {
            int64_t clen = rhn_zlib_compress(src, n, cmp, bound, kLevels[k]);
            CHECK(clen > 0);
            mix_bytes(cmp, (size_t)clen);
            int64_t dlen = rhn_zlib_decompress(cmp, (size_t)clen, dec, n);
            CHECK(dlen == (int64_t)n);
            if (n > 0) CHECK(memcmp(src, dec, n) == 0);
        }
        int64_t flen = rhn_zlib_compress_fast(src, n, cmp, bound, 6, 0);
        CHECK(flen > 0);
        mix_bytes(cmp, (size_t)flen);
        int64_t fdlen = rhn_zlib_decompress(cmp, (size_t)flen, dec, n);
        CHECK(fdlen == (int64_t)n);
        if (n > 0) CHECK(memcmp(src, dec, n) == 0);

        free(src);
        free(cmp);
        free(dec);
    }
}

static void test_png_matrix(void) {
    struct Mode { uint8_t ct; uint8_t bd; };
    static const struct Mode kModes[] = {
        {0, 1}, {0, 2}, {0, 4}, {0, 8}, {0, 16},
        {2, 8}, {2, 16},
        {3, 1}, {3, 2}, {3, 4}, {3, 8},
        {4, 8}, {4, 16},
        {6, 8}, {6, 16},
    };
    struct Dim { uint32_t w; uint32_t h; };
    static const struct Dim kDims[] = {
        {1, 1}, {1, 7}, {7, 1}, {9, 9}, {17, 13}, {33, 29},
    };

    uint8_t palette[768];
    uint8_t trns[256];
    for (size_t i = 0; i < 256; ++i) {
        palette[i * 3 + 0] = (uint8_t)((i * 37) & 255);
        palette[i * 3 + 1] = (uint8_t)((i * 73 + 19) & 255);
        palette[i * 3 + 2] = (uint8_t)((i * 113 + 7) & 255);
        trns[i] = (uint8_t)(255 - i);
    }

    uint32_t rng = 0xCAFEBABEu;
    int cases = 0;
    for (size_t mi = 0; mi < sizeof(kModes) / sizeof(kModes[0]); ++mi) {
        uint8_t ct = kModes[mi].ct;
        uint8_t bd = kModes[mi].bd;
        for (size_t di = 0; di < sizeof(kDims) / sizeof(kDims[0]); ++di) {
            uint32_t w = kDims[di].w;
            uint32_t h = kDims[di].h;
            size_t raw_sz = rhn_png_raw_size(w, h, ct, bd);
            CHECK(raw_sz > 0);
            uint8_t* raw = (uint8_t*)malloc(raw_sz);
            uint8_t* dec = (uint8_t*)malloc(raw_sz);
            CHECK(raw != NULL && dec != NULL);
            for (size_t i = 0; i < raw_sz; ++i) {
                raw[i] = (uint8_t)((xorshift32(&rng) + (uint32_t)i * 7u) & 255u);
            }
            // PNG sub-byte scanlines (<8 bpp) zero unused trailing padding bits in the final byte of each row.
            if (bd < 8) {
                size_t row_bits = (size_t)w * (size_t)bd;
                size_t row_bytes = (row_bits + 7u) / 8u;
                size_t rem_bits = row_bits % 8u;
                if (rem_bits != 0) {
                    uint8_t mask = (uint8_t)(0xFFu << (8u - rem_bits));
                    for (uint32_t y = 0; y < h; ++y) {
                        raw[y * row_bytes + row_bytes - 1u] &= mask;
                    }
                }
            }
            size_t pal_len = (ct == 3) ? ((size_t)(1u << bd) * 3u) : 0u;
            size_t trns_len = (ct == 3) ? (size_t)(1u << bd) : 0u;
            uint8_t empty[1] = {0};

            for (uint8_t interlace = 0; interlace <= 1; ++interlace) {
                uint8_t fmode = (uint8_t)((mi + di + interlace) % 6);
                size_t bound = rhn_png_encode_bound(w, h, ct, bd, interlace) + 1024;
                uint8_t* png = (uint8_t*)malloc(bound);
                CHECK(png != NULL);

                int64_t plen = (((mi + di + interlace) & 1) == 0)
                    ? rhn_png_encode(raw, raw_sz, w, h, ct, bd, interlace, fmode, 6,
                                     pal_len ? palette : empty, pal_len,
                                     trns_len ? trns : empty, trns_len,
                                     empty, 0, png, bound)
                    : rhn_png_encode_fast(raw, raw_sz, w, h, ct, bd, interlace, fmode, 6,
                                          pal_len ? palette : empty, pal_len,
                                          trns_len ? trns : empty, trns_len,
                                          empty, 0, png, bound);
                CHECK(plen > 0);
                mix_bytes(png, (size_t)plen);

                uint32_t probe_meta[16];
                memset(probe_meta, 0, sizeof(probe_meta));
                int64_t probe_n = rhn_png_probe(png, (size_t)plen, probe_meta, 16);
                CHECK(probe_n == (int64_t)raw_sz);
                CHECK(probe_meta[0] == w && probe_meta[1] == h && probe_meta[2] == ct && probe_meta[3] == bd);

                uint32_t meta[16];
                uint8_t dec_pal[768];
                uint8_t dec_trns[256];
                memset(meta, 0, sizeof(meta));
                int64_t dlen = rhn_png_decode(png, (size_t)plen, dec, raw_sz,
                                              meta, 16, dec_pal, 768, dec_trns, 256);
                CHECK(dlen == (int64_t)raw_sz);
                CHECK(memcmp(raw, dec, raw_sz) == 0);
                CHECK(meta[0] == w && meta[1] == h && meta[2] == ct && meta[3] == bd);
                if (pal_len > 0) CHECK(memcmp(palette, dec_pal, pal_len) == 0);
                if (trns_len > 0) CHECK(memcmp(trns, dec_trns, trns_len) == 0);

                // Sampled truncated prefixes (every 17th byte for the first 8 cases) must fail cleanly.
                if (cases < 8) {
                    for (size_t t = 0; t < (size_t)plen; t += 17) {
                        int64_t bad = rhn_png_decode(png, t, dec, raw_sz,
                                                     meta, 16, dec_pal, 768, dec_trns, 256);
                        CHECK(bad < 0);
                    }
                }
                free(png);
                ++cases;
            }
            free(raw);
            free(dec);
        }
    }

    // All 4 12-bit sBIT modes x (non-interlaced + Adam7)
    static const uint8_t k12Modes[] = { 0, 2, 4, 6 };
    static const uint8_t k12Chans[] = { 1, 3, 2, 4 };
    for (size_t i = 0; i < 4; ++i) {
        uint32_t w = 19, h = 15;
        size_t ns = (size_t)w * (size_t)h * k12Chans[i];
        uint16_t* samples = (uint16_t*)malloc(ns * sizeof(uint16_t));
        uint16_t* dec_s = (uint16_t*)malloc(ns * sizeof(uint16_t));
        CHECK(samples != NULL && dec_s != NULL);
        for (size_t k = 0; k < ns; ++k) {
            samples[k] = (uint16_t)(xorshift32(&rng) & 4095u);
        }
        for (uint8_t interlace = 0; interlace <= 1; ++interlace) {
            size_t bound = rhn_png_encode_bound(w, h, k12Modes[i], 16, interlace) + 1024;
            uint8_t* png = (uint8_t*)malloc(bound);
            CHECK(png != NULL);
            int64_t plen = rhn_png_encode_12bit(samples, ns, w, h, k12Modes[i], interlace, 5, 6, png, bound);
            CHECK(plen > 0);
            mix_bytes(png, (size_t)plen);
            uint32_t meta[16];
            int64_t ds = rhn_png_decode_12bit(png, (size_t)plen, dec_s, ns, meta, 16);
            CHECK(ds == (int64_t)ns);
            CHECK(memcmp(samples, dec_s, ns * sizeof(uint16_t)) == 0);
            free(png);
            ++cases;
        }
        free(samples);
        free(dec_s);
    }
    printf("PNG_CROSS_ARCH_CASES=%d DIGEST=%016llx\n", cases, (unsigned long long)g_digest);
    const char* expected = getenv("EXPECTED_DIGEST");
    if (expected && expected[0] != '\0') {
        char got[17];
        snprintf(got, sizeof(got), "%016llx", (unsigned long long)g_digest);
        if (strcmp(got, expected) != 0) {
            fprintf(stderr, "DIGEST MISMATCH: got=%s expected=%s\n", got, expected);
            exit(1);
        }
    }
}

int main(void) {
    test_checksums_and_zlib();
    test_png_matrix();
    return 0;
}
