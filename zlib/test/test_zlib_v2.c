// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#include "zlib_checksum.h"
#include "zlib_deflate_v2.h"
#include "zlib_inflate_v2.h"

#ifdef WITH_LIBDEFLATE
#include "libdeflate.h"
#endif

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        if (!(cond)) {                                                                   \
            fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            exit(1);                                                                     \
        }                                                                                \
    } while (0)

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
static uint64_t xrand(void) {
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}

static uint8_t *sys_zlib_compress(const uint8_t *src, size_t n, int level, int strat, size_t *out_n) {
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    CHECK(deflateInit2(&zs, level, Z_DEFLATED, 15, 8, strat) == Z_OK);
    size_t cap = deflateBound(&zs, (uLong)n) + 128;
    uint8_t *dst = (uint8_t *)malloc(cap);
    CHECK(dst != NULL);
    zs.next_in = (Bytef *)src;
    zs.avail_in = (uInt)n;
    zs.next_out = dst;
    zs.avail_out = (uInt)cap;
    CHECK(deflate(&zs, Z_FINISH) == Z_STREAM_END);
    *out_n = (size_t)zs.total_out;
    deflateEnd(&zs);
    return dst;
}

static void verify_payload(const char *name, const uint8_t *data, size_t len,
                           uint32_t *inf_ws, size_t inf_ws_len,
                           uint32_t *def_ws, size_t def_ws_len) {
    size_t dec_cap = len + 64;
    uint8_t *dec = (uint8_t *)malloc(dec_cap);
    CHECK(dec != NULL);

    // 1. System zlib (L0, L1, L6, L9 x all 5 strategies) -> Rhenium Inflate v2
    const int levels[] = {0, 1, 6, 9};
    const int strats[] = {Z_DEFAULT_STRATEGY, Z_FILTERED, Z_HUFFMAN_ONLY, Z_RLE, Z_FIXED};
    for (size_t li = 0; li < 4; li++) {
        for (size_t si = 0; si < 5; si++) {
            size_t clen = 0;
            uint8_t *cbuf = sys_zlib_compress(data, len, levels[li], strats[si], &clen);
            memset(dec, 0xA5, len);
            int64_t r = rhn_zlib_v2_decompress_ws(cbuf, clen, dec, len, inf_ws, inf_ws_len);
            if (r != (int64_t)len || (len > 0 && memcmp(dec, data, len) != 0)) {
                fprintf(stderr, "FAIL sys_zlib(L=%d,S=%d)->inflate_v2 on %s: rc=%lld exp=%zu\n",
                        levels[li], strats[si], name, (long long)r, len);
                exit(1);
            }
            free(cbuf);
        }
    }

    // 2. Rhenium Deflate v2 (L0, L1, L6, L9) -> system zlib + Rhenium Inflate v2 (+ libdeflate)
    size_t bound = rhn_zlib_v2_compress_bound(len);
    CHECK(bound > 0);
    uint8_t *comp = (uint8_t *)malloc(bound);
    CHECK(comp != NULL);

    const uint8_t v2_levels[] = {0, 1, 6, 9};
    size_t sz_l1 = 0, sz_l6 = 0;
    for (size_t li = 0; li < 4; li++) {
        uint8_t lvl = v2_levels[li];
        int64_t clen = rhn_zlib_v2_compress_ws(data, len, comp, bound, lvl, def_ws, def_ws_len);
        if (clen < 6) {
            fprintf(stderr, "FAIL deflate_v2(L=%u) on %s: rc=%lld\n", (unsigned)lvl, name, (long long)clen);
            exit(1);
        }
        if (lvl == 1) sz_l1 = (size_t)clen;
        if (lvl == 6) sz_l6 = (size_t)clen;

        // Verify with system zlib uncompress()
        memset(dec, 0x5A, len);
        uLongf zout = (uLongf)dec_cap;
        int zrc = uncompress(dec, &zout, comp, (uLong)clen);
        if (zrc != Z_OK || zout != len || (len > 0 && memcmp(dec, data, len) != 0)) {
            fprintf(stderr, "FAIL deflate_v2(L=%u)->sys_zlib on %s: zrc=%d zout=%lu exp=%zu\n",
                    (unsigned)lvl, name, zrc, (unsigned long)zout, len);
            exit(1);
        }

        // Verify with Rhenium Inflate v2
        memset(dec, 0x3C, len);
        int64_t r = rhn_zlib_v2_decompress_ws(comp, (size_t)clen, dec, len, inf_ws, inf_ws_len);
        if (r != (int64_t)len || (len > 0 && memcmp(dec, data, len) != 0)) {
            fprintf(stderr, "FAIL deflate_v2(L=%u)->inflate_v2 on %s: rc=%lld exp=%zu\n",
                    (unsigned)lvl, name, (long long)r, len);
            exit(1);
        }

#ifdef WITH_LIBDEFLATE
        struct libdeflate_decompressor *ld = libdeflate_alloc_decompressor();
        CHECK(ld != NULL);
        size_t actual_out = 0;
        memset(dec, 0x77, len);
        enum libdeflate_result lres = libdeflate_zlib_decompress(ld, comp, (size_t)clen, dec, len, &actual_out);
        if (lres != LIBDEFLATE_SUCCESS || actual_out != len || (len > 0 && memcmp(dec, data, len) != 0)) {
            fprintf(stderr, "FAIL deflate_v2(L=%u)->libdeflate on %s: res=%d out=%zu exp=%zu\n",
                    (unsigned)lvl, name, (int)lres, actual_out, len);
            exit(1);
        }
        libdeflate_free_decompressor(ld);
#endif

        // Raw deflate round-trip (L1 and L6)
        if (lvl == 1 || lvl == 6) {
            int64_t rlen = rhn_deflate_v2_compress_ws(data, len, comp, bound, lvl, def_ws, def_ws_len);
            CHECK(rlen > 0);
            memset(dec, 0x99, len);
            int64_t rd = rhn_deflate_v2_decompress_ws(comp, (size_t)rlen, dec, len, inf_ws, inf_ws_len);
            if (rd != (int64_t)len || (len > 0 && memcmp(dec, data, len) != 0)) {
                fprintf(stderr, "FAIL raw deflate_v2(L=%u)->inflate_v2 on %s: rc=%lld exp=%zu\n",
                        (unsigned)lvl, name, (long long)rd, len);
                exit(1);
            }
        }
    }

#ifdef WITH_LIBDEFLATE
    // 3. libdeflate L6 -> Rhenium Inflate v2!
    {
        struct libdeflate_compressor *lc = libdeflate_alloc_compressor(6);
        CHECK(lc != NULL);
        size_t lcap = libdeflate_zlib_compress_bound(lc, len);
        uint8_t *lbuf = (uint8_t *)malloc(lcap);
        CHECK(lbuf != NULL);
        size_t lclen = libdeflate_zlib_compress(lc, data, len, lbuf, lcap);
        CHECK(lclen > 0);
        memset(dec, 0xEE, len);
        int64_t r = rhn_zlib_v2_decompress_ws(lbuf, lclen, dec, len, inf_ws, inf_ws_len);
        if (r != (int64_t)len || (len > 0 && memcmp(dec, data, len) != 0)) {
            fprintf(stderr, "FAIL libdeflate(L6)->inflate_v2 on %s: rc=%lld exp=%zu\n",
                    name, (long long)r, len);
            exit(1);
        }
        printf("  [PASS] %-24s raw=%8zu | v2_L1=%8zu | v2_L6=%8zu | libdef_L6=%8zu\n",
               name, len, sz_l1, sz_l6, lclen);
        free(lbuf);
        libdeflate_free_compressor(lc);
    }
#else
    printf("  [PASS] %-24s raw=%8zu | v2_L1=%8zu | v2_L6=%8zu\n", name, len, sz_l1, sz_l6);
#endif

    free(comp);
    free(dec);
}

static void verify_large_file(const char *path,
                              uint32_t *inf_ws, size_t inf_ws_len,
                              uint32_t *def_ws, size_t def_ws_len) {
    FILE *f = fopen(path, "rb");
    CHECK(f != NULL);
    CHECK(fseek(f, 0, SEEK_END) == 0);
    long sz = ftell(f);
    CHECK(sz >= 0);
    size_t n = (size_t)sz;
    CHECK(fseek(f, 0, SEEK_SET) == 0);
    uint8_t *buf = (uint8_t *)malloc(n > 0 ? n : 1);
    CHECK(buf != NULL);
    if (n > 0) CHECK(fread(buf, 1, n, f) == n);
    fclose(f);

    size_t bound = rhn_zlib_v2_compress_bound(n);
    CHECK(bound > 0);
    uint8_t *comp = (uint8_t *)malloc(bound);
    uint8_t *dec = (uint8_t *)malloc(n + 64);
    CHECK(comp != NULL && dec != NULL);

    // L6 compress -> system zlib uncompress + Rhenium inflate v2!
    int64_t clen = rhn_zlib_v2_compress_ws(buf, n, comp, bound, 6, def_ws, def_ws_len);
    CHECK(clen > 6);
    uLongf zout = (uLongf)(n + 64);
    CHECK(uncompress(dec, &zout, comp, (uLong)clen) == Z_OK);
    CHECK(zout == n && memcmp(dec, buf, n) == 0);

    memset(dec, 0, n);
    int64_t dlen = rhn_zlib_v2_decompress_ws(comp, (size_t)clen, dec, n, inf_ws, inf_ws_len);
    CHECK(dlen == (int64_t)n && memcmp(dec, buf, n) == 0);

    // Also L1 compress -> Rhenium inflate v2!
    int64_t c1 = rhn_zlib_v2_compress_ws(buf, n, comp, bound, 1, def_ws, def_ws_len);
    CHECK(c1 > 6);
    memset(dec, 0, n);
    dlen = rhn_zlib_v2_decompress_ws(comp, (size_t)c1, dec, n, inf_ws, inf_ws_len);
    CHECK(dlen == (int64_t)n && memcmp(dec, buf, n) == 0);

    printf("  [PASS LARGE] %-32s raw=%8zu | v2_L1=%8lld | v2_L6=%8lld\n",
           path, n, (long long)c1, (long long)clen);
    free(dec);
    free(comp);
    free(buf);
}

static void test_adversarial_v2(uint32_t *inf_ws, size_t inf_ws_len) {
    uint8_t out[4096];
    const uint8_t tiny[3] = {0x78, 0x9c, 0x03};
    CHECK(rhn_zlib_v2_decompress_ws(tiny, 3, out, sizeof(out), inf_ws, inf_ws_len) < 0);
    const uint8_t bad_hdr[6] = {0x78, 0x9d, 0x03, 0x00, 0x00, 0x01};
    CHECK(rhn_zlib_v2_decompress_ws(bad_hdr, 6, out, sizeof(out), inf_ws, inf_ws_len) < 0);
    const uint8_t fdict[10] = {0x78, 0xbb, 0, 0, 0, 0, 0x03, 0x00, 0, 1};
    CHECK(rhn_zlib_v2_decompress_ws(fdict, 10, out, sizeof(out), inf_ws, inf_ws_len) == -2);
    const uint8_t bad_btype[7] = {0x78, 0x9c, 0x07, 0x00, 0x00, 0x00, 0x01};
    CHECK(rhn_zlib_v2_decompress_ws(bad_btype, 7, out, sizeof(out), inf_ws, inf_ws_len) < 0);
    const uint8_t bad_stored[11] = {0x78, 0x01, 0x01, 0x02, 0x00, 0x00, 0x00, 'a', 'b', 0, 0};
    CHECK(rhn_zlib_v2_decompress_ws(bad_stored, 11, out, sizeof(out), inf_ws, inf_ws_len) < 0);

    const char *msg = "Rhenium verified Zlib v2 adversarial truncation and bit-flip test! Repeat Repeat Repeat!";
    size_t mlen = strlen(msg);
    size_t clen = 0;
    uint8_t *valid = sys_zlib_compress((const uint8_t *)msg, mlen, 6, Z_DEFAULT_STRATEGY, &clen);
    for (size_t t = 0; t < clen; t++) {
        CHECK(rhn_zlib_v2_decompress_ws(valid, t, out, sizeof(out), inf_ws, inf_ws_len) < 0);
    }
    CHECK(rhn_zlib_v2_decompress_ws(valid, clen, out, mlen - 1, inf_ws, inf_ws_len) < 0);
    // Bit-flip Adler-32 trailer
    valid[clen - 1] ^= 0x01;
    CHECK(rhn_zlib_v2_decompress_ws(valid, clen, out, sizeof(out), inf_ws, inf_ws_len) == -10);
    valid[clen - 1] ^= 0x01;
    // Trailing byte after valid Adler-32 trailer must be rejected with ERR_INVALID_HEADER (-1)
    uint8_t *with_trail = (uint8_t *)malloc(clen + 1u);
    CHECK(with_trail != NULL);
    memcpy(with_trail, valid, clen);
    with_trail[clen] = 0x00u;
    CHECK(rhn_zlib_v2_decompress_ws(with_trail, clen + 1u, out, sizeof(out), inf_ws, inf_ws_len) == -1);
    free(with_trail);

    // 2000 mutated / random fuzz inputs against both zlib and raw deflate decoders
    uint8_t fuzz[256];
    for (int it = 0; it < 2000; it++) {
        size_t flen = (size_t)(xrand() % sizeof(fuzz));
        if (it % 2 == 0 && clen <= sizeof(fuzz)) {
            memcpy(fuzz, valid, clen);
            flen = clen;
            size_t pos = (size_t)(xrand() % flen);
            fuzz[pos] ^= (uint8_t)(1u << (xrand() & 7));
        } else {
            for (size_t j = 0; j < flen; j++) fuzz[j] = (uint8_t)xrand();
        }
        (void)rhn_zlib_v2_decompress_ws(fuzz, flen, out, sizeof(out), inf_ws, inf_ws_len);
        (void)rhn_deflate_v2_decompress_ws(fuzz, flen, out, sizeof(out), inf_ws, inf_ws_len);
    }
    free(valid);

    // Degenerate tree regression: empty dynamic-Huffman stream with sole 1-bit EOB symbol (accepted by zlib & libdeflate)
    {
        // Build raw deflate stream:
        // BFINAL=1, BTYPE=2 (10b -> 3 bits: 1,0,1 = 0x5)
        // HLIT=0 (257), HDIST=0 (1), HCLEN=15 (19 code lengths)
        // CL lengths: sym 0 = 2, sym 1 = 2, sym 18 = 1 (kraft: 1/4 + 1/4 + 1/2 = 1 -> codes: 18->0, 0->10, 1->11)
        // Note kCodeLenOrder: [16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15]
        // Emit 256 zeros (138 + 118 via sym 18), then sym 256 = len 1 (sym 1), then 1 dist = len 0 (sym 0)
        // Then EOB codeword = 0 (1 bit).
        uint8_t bits_buf[64];
        memset(bits_buf, 0, sizeof(bits_buf));
        uint64_t bb = 0;
        unsigned bc = 0;
        size_t bp = 0;
#define PUTB(v, n) do { bb |= ((uint64_t)(v) << bc); bc += (n); while (bc >= 8) { bits_buf[bp++] = (uint8_t)(bb & 0xff); bb >>= 8; bc -= 8; } } while (0)
        PUTB(1, 1); PUTB(2, 2); // BFINAL=1, BTYPE=2
        PUTB(0, 5); PUTB(0, 5); PUTB(15, 4); // HLIT=257, HDIST=1, HCLEN=19
        const unsigned cl_order[19] = {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
        for (int i = 0; i < 19; i++) {
            unsigned l = (cl_order[i] == 18) ? 1u : ((cl_order[i] == 0 || cl_order[i] == 1) ? 2u : 0u);
            PUTB(l, 3);
        }
        // Canonical CL codes (MSB-first -> reversed LSB-first):
        // len 1: sym 18 -> 0 (1b)
        // len 2: sym 0 -> 10 (rev 01 = 1), sym 1 -> 11 (rev 11 = 3)
        PUTB(0, 1); PUTB(138 - 11, 7); // 138 zeros
        PUTB(0, 1); PUTB(118 - 11, 7); // 118 zeros (total 256 zeros)
        PUTB(3, 2);                    // sym 256 = length 1
        PUTB(1, 2);                    // dist 0 = length 0
        PUTB(0, 1);                    // EOB codeword '0'
        if (bc > 0) bits_buf[bp++] = (uint8_t)(bb & 0xff);

        // Wrap in zlib header (78 9c) + Adler-32(empty) = 00 00 00 01
        uint8_t zstream[80];
        zstream[0] = 0x78; zstream[1] = 0x9c;
        memcpy(zstream + 2, bits_buf, bp);
        zstream[2 + bp + 0] = 0x00; zstream[2 + bp + 1] = 0x00;
        zstream[2 + bp + 2] = 0x00; zstream[2 + bp + 3] = 0x01;
        size_t zlen = bp + 6;

        uLongf zout = sizeof(out);
        CHECK(uncompress(out, &zout, zstream, (uLong)zlen) == Z_OK && zout == 0);
        int64_t rhn_r = rhn_zlib_v2_decompress_ws(zstream, zlen, out, sizeof(out), inf_ws, inf_ws_len);
        CHECK(rhn_r == 0);

        // Invalid 1-bit EOB stream with unused bit '1' must be rejected!
        bb = 0; bc = 0; bp = 0;
        PUTB(1, 1); PUTB(2, 2);
        PUTB(0, 5); PUTB(0, 5); PUTB(15, 4);
        for (int i = 0; i < 19; i++) {
            unsigned l = (cl_order[i] == 18) ? 1u : ((cl_order[i] == 0 || cl_order[i] == 1) ? 2u : 0u);
            PUTB(l, 3);
        }
        PUTB(0, 1); PUTB(138 - 11, 7);
        PUTB(0, 1); PUTB(118 - 11, 7);
        PUTB(3, 2);
        PUTB(1, 2);
        PUTB(1, 1); // INVALID unused codeword '1'!
        if (bc > 0) bits_buf[bp++] = (uint8_t)(bb & 0xff);
        CHECK(rhn_deflate_v2_decompress_ws(bits_buf, bp, out, sizeof(out), inf_ws, inf_ws_len) < 0);

        // Single 2-bit distance code must be rejected (matches zlib inftrees.c)!
        bb = 0; bc = 0; bp = 0;
        PUTB(1, 1); PUTB(2, 2);
        PUTB(0, 5); PUTB(0, 5); PUTB(15, 4);
        // CL: sym 18=1, sym 0=3, sym 1=3, sym 2=2 (kraft: 1/2 + 1/4 + 1/8 + 1/8 = 1)
        // Canonical CL: 18->0(1b), 2->10(rev 01=1,2b), 0->110(rev 011=3,3b), 1->111(rev 111=7,3b)
        for (int i = 0; i < 19; i++) {
            unsigned s = cl_order[i];
            unsigned l = (s == 18) ? 1u : ((s == 2) ? 2u : ((s == 0 || s == 1) ? 3u : 0u));
            PUTB(l, 3);
        }
        PUTB(0, 1); PUTB(138 - 11, 7);
        PUTB(0, 1); PUTB(118 - 11, 7);
        PUTB(7, 3); // sym 256 = length 1
        PUTB(1, 2); // dist 0 = length 2 (INVALID single 2-bit code!)
        PUTB(0, 1);
        if (bc > 0) bits_buf[bp++] = (uint8_t)(bb & 0xff);
        CHECK(rhn_deflate_v2_decompress_ws(bits_buf, bp, out, sizeof(out), inf_ws, inf_ws_len) < 0);
#undef PUTB
    }

    // Fixed-table caching regression: 20,000 back-to-back empty fixed blocks
    {
        const size_t nblocks = 20000;
        size_t cap = (nblocks * 10 + 7) / 8 + 16;
        uint8_t *many = (uint8_t *)calloc(cap, 1);
        CHECK(many != NULL);
        uint64_t bb = 0;
        unsigned bc = 0;
        size_t bp = 0;
        for (size_t i = 0; i < nblocks; i++) {
            uint64_t hdr = (i + 1 == nblocks) ? 3ULL : 2ULL; // BFINAL=0/1, BTYPE=1 (fixed)
            // 3-bit header + 7-bit EOB (code 0) = 10 bits
            bb |= (hdr << bc);
            bc += 10;
            while (bc >= 8) {
                many[bp++] = (uint8_t)(bb & 0xff);
                bb >>= 8;
                bc -= 8;
            }
        }
        if (bc > 0) many[bp++] = (uint8_t)(bb & 0xff);
        int64_t r = rhn_deflate_v2_decompress_ws(many, bp, out, sizeof(out), inf_ws, inf_ws_len);
        CHECK(r == 0);
        free(many);
    }

    printf("  [PASS] adversarial/corrupt + degenerate 1-bit trees + 20k fixed blocks + 2000 fuzz inputs\n");
}

static void test_256mib_and_stored_selection_regressions(uint32_t *inf_ws, size_t inf_ws_len,
                                                         uint32_t *def_ws, size_t def_ws_len) {
    // Exact stored-block selection: 36 distinct bytes (144..179) must choose exact 47-byte stored block, not 48-byte fixed block.
    uint8_t distinct36[36];
    for (int i = 0; i < 36; i++) distinct36[i] = (uint8_t)(144 + i);
    uint8_t csmall[128], dsmall[64];
    int64_t c36 = rhn_zlib_v2_compress_ws(distinct36, 36, csmall, sizeof(csmall), 1, def_ws, def_ws_len);
    CHECK(c36 == 47);
    int64_t d36 = rhn_zlib_v2_decompress_ws(csmall, (size_t)c36, dsmall, sizeof(dsmall), inf_ws, inf_ws_len);
    CHECK(d36 == 36 && memcmp(dsmall, distinct36, 36) == 0);

    // Max-size L0 round-trip: 256 MiB raw input compressed at L0 (>256 MiB encoded stream) must round-trip.
    const size_t raw_len = 256u * 1024u * 1024u; // 268,435,456 B
    size_t bound = rhn_zlib_v2_compress_bound(raw_len);
    CHECK(bound > raw_len);
    uint8_t *raw = (uint8_t *)malloc(raw_len);
    uint8_t *comp = (uint8_t *)malloc(bound);
    uint8_t *dec = (uint8_t *)malloc(raw_len);
    CHECK(raw != NULL && comp != NULL && dec != NULL);
    // Fast deterministic pattern across 256 MiB (verify start, middle, end + Adler-32)
    memset(raw, 0x5A, raw_len);
    raw[0] = 0x11;
    raw[raw_len / 2] = 0x22;
    raw[raw_len - 1] = 0x33;

    int64_t clen = rhn_zlib_v2_compress_ws(raw, raw_len, comp, bound, 0, def_ws, def_ws_len);
    CHECK(clen > (int64_t)raw_len && (size_t)clen <= bound);
    int64_t dlen = rhn_zlib_v2_decompress_ws(comp, (size_t)clen, dec, raw_len, inf_ws, inf_ws_len);
    CHECK(dlen == (int64_t)raw_len);
    CHECK(dec[0] == 0x11 && dec[raw_len / 2] == 0x22 && dec[raw_len - 1] == 0x33);
    CHECK(memcmp(dec, raw, raw_len) == 0);

    free(dec);
    free(comp);
    free(raw);
    printf("  [PASS] 256 MiB L0 round-trip (comp=%lld B > 256 MiB) + exact stored-block selection (47 B)\n",
           (long long)clen);
}

typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t len;
    uint64_t bitbuf;
    unsigned bitcnt;
} TestBitWriter;

static void tbw_put_bits(TestBitWriter *w, uint32_t val, unsigned nbits) {
    w->bitbuf |= ((uint64_t)val) << w->bitcnt;
    w->bitcnt += nbits;
    while (w->bitcnt >= 8u) {
        CHECK(w->len < w->cap);
        w->buf[w->len++] = (uint8_t)(w->bitbuf & 0xffu);
        w->bitbuf >>= 8u;
        w->bitcnt -= 8u;
    }
}

static void tbw_put_huff_msb(TestBitWriter *w, uint32_t code, unsigned nbits) {
    uint32_t rev = 0;
    for (unsigned i = 0; i < nbits; i++) {
        rev = (rev << 1u) | ((code >> i) & 1u);
    }
    tbw_put_bits(w, rev, nbits);
}

static void tbw_flush(TestBitWriter *w) {
    if (w->bitcnt > 0u) {
        CHECK(w->len < w->cap);
        w->buf[w->len++] = (uint8_t)(w->bitbuf & 0xffu);
        w->bitbuf = 0;
        w->bitcnt = 0;
    }
}

// Build a dynamic DEFLATE block declaring `hdist` distance entries (30, 31, or 32).
// When `!emit_reserved`, encodes a single literal 'A' + EOB; if `reserved_nonzero` is set
// (requires hdist == 32), symbols 30 & 31 get code length 1 (complete Kraft tree, unused).
// When `emit_reserved` is set (requires reserved_nonzero && hdist == 32), declares HLIT=258
// ('A'@2b, EOB@2b, len-3 sym 257@1b) and emits 'A' + len-3 + reserved distance sym 30 + EOB.
static size_t build_hdist_dynamic_block(uint8_t *out, size_t cap, unsigned hdist,
                                        int reserved_nonzero, int emit_reserved) {
    TestBitWriter w = { out, cap, 0, 0, 0 };
    tbw_put_bits(&w, 1u, 1u);                        // BFINAL = 1
    tbw_put_bits(&w, 2u, 2u);                        // BTYPE = 2 (dynamic)
    tbw_put_bits(&w, emit_reserved ? 1u : 0u, 5u);   // HLIT = 258 (emit_reserved) or 257
    tbw_put_bits(&w, hdist - 1u, 5u);                // HDIST = hdist - 1
    // HCLEN = 19 - 4 = 15. Assign 4-bit canonical codes to code-length syms 0..15 (exact Kraft=1),
    // and 0 to syms 16..18: every code-length value c in 0..15 encodes directly as 4-bit MSB `c`.
    tbw_put_bits(&w, 15u, 4u);
    static const unsigned cl_order[19] = {
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
    };
    for (int i = 0; i < 19; i++) {
        tbw_put_bits(&w, cl_order[i] <= 15u ? 4u : 0u, 3u);
    }
    unsigned hlit = emit_reserved ? 258u : 257u;
    for (unsigned s = 0; s < hlit; s++) {
        unsigned l = 0u;
        if (emit_reserved) {
            if (s == 'A' || s == 256u) l = 2u;
            else if (s == 257u) l = 1u;
        } else {
            if (s == 'A' || s == 256u) l = 1u;
        }
        tbw_put_huff_msb(&w, l, 4u);
    }
    for (unsigned d = 0; d < hdist; d++) {
        unsigned l = (reserved_nonzero && (d == 30u || d == 31u)) ? 1u : 0u;
        tbw_put_huff_msb(&w, l, 4u);
    }
    if (emit_reserved) {
        CHECK(reserved_nonzero && hdist == 32u);
        // Canonical litlen codes: sym 257 -> 0 (1b), 'A' -> 10 (2b), EOB -> 11 (2b)
        // Canonical dist codes:   sym 30  -> 0 (1b), sym 31 -> 1 (1b)
        tbw_put_huff_msb(&w, 2u, 2u); // literal 'A'
        tbw_put_huff_msb(&w, 0u, 1u); // length 3 (sym 257)
        tbw_put_huff_msb(&w, 0u, 1u); // reserved distance sym 30 -> MUST reject (-8)
        tbw_put_huff_msb(&w, 3u, 2u); // EOB
    } else {
        tbw_put_bits(&w, 0u, 1u);     // literal 'A' (code 0, 1b)
        tbw_put_bits(&w, 1u, 1u);     // EOB (code 1, 1b)
    }
    tbw_flush(&w);
    return w.len;
}

// Build a fixed-Huffman zlib stream with CINFO=0 (256-byte advertised window).
// Emits `prefix_len` literals ('A'), then a length-3 match at `dist` (256 or 257),
// then `suffix_len` literals ('B'), then EOB, wrapped in zlib CMF=0x08 FLG=0x1d + Adler-32.
static size_t build_cinfo0_zlib_stream(uint8_t *out, size_t cap,
                                       unsigned prefix_len, unsigned dist, unsigned suffix_len,
                                       uint8_t *expected, size_t *expected_len) {
    CHECK(dist == 256u || dist == 257u);
    CHECK(prefix_len >= dist);
    uint8_t raw[1024];
    TestBitWriter w = { raw, sizeof(raw), 0, 0, 0 };
    tbw_put_bits(&w, 1u, 1u); // BFINAL = 1
    tbw_put_bits(&w, 1u, 2u); // BTYPE = 1 (fixed)
    size_t pos = 0;
    for (unsigned i = 0; i < prefix_len; i++) {
        tbw_put_huff_msb(&w, 0x30u + 'A', 8u);
        expected[pos++] = 'A';
    }
    // Length 3 (sym 257 -> 7-bit fixed code 0x01, 0 extra bits)
    tbw_put_huff_msb(&w, 0x01u, 7u);
    if (dist == 256u) {
        // sym 15 (base 193, 6 extra bits = 63)
        tbw_put_huff_msb(&w, 15u, 5u);
        tbw_put_bits(&w, 63u, 6u);
    } else {
        // sym 16 (base 257, 7 extra bits = 0)
        tbw_put_huff_msb(&w, 16u, 5u);
        tbw_put_bits(&w, 0u, 7u);
    }
    for (unsigned i = 0; i < 3u; i++) {
        expected[pos] = expected[pos - dist];
        pos++;
    }
    for (unsigned i = 0; i < suffix_len; i++) {
        tbw_put_huff_msb(&w, 0x30u + 'B', 8u);
        expected[pos++] = 'B';
    }
    // EOB (sym 256 -> 7-bit fixed code 0x00)
    tbw_put_huff_msb(&w, 0x00u, 7u);
    tbw_flush(&w);

    *expected_len = pos;
    uLong ad = adler32(1L, expected, (uInt)pos);
    CHECK(w.len + 6u <= cap);
    out[0] = 0x08u; // CM=8, CINFO=0 (window = 256 bytes)
    out[1] = 0x1du; // (0x081d % 31) == 0, FDICT=0
    memcpy(out + 2, raw, w.len);
    out[2 + w.len + 0] = (uint8_t)((ad >> 24) & 0xffu);
    out[2 + w.len + 1] = (uint8_t)((ad >> 16) & 0xffu);
    out[2 + w.len + 2] = (uint8_t)((ad >> 8) & 0xffu);
    out[2 + w.len + 3] = (uint8_t)(ad & 0xffu);
    return w.len + 6u;
}

static void test_rfc1951_hdist_and_rfc1950_cinfo_regressions(uint32_t *inf_ws, size_t inf_ws_len) {
    uint8_t out[2048];
    uint8_t exp[2048];
    uint8_t stream[2048];

    // 1. RFC 1951 §3.2.7: HDIST up to 32 (exact reproducer + 30/31/32 + reserved-nonzero unused)
    static const uint8_t hdist32_repro[15] = {
        0x05, 0xff, 0x81, 0x08, 0x00, 0x00, 0x00, 0x00,
        0x20, 0xb0, 0xed, 0x2f, 0xf5, 0x9b, 0x08
    };
    int64_t r = rhn_deflate_v2_decompress_ws(hdist32_repro, sizeof(hdist32_repro),
                                             out, sizeof(out), inf_ws, inf_ws_len);
    CHECK(r == 1 && out[0] == 'A');

    for (unsigned hd = 30u; hd <= 32u; hd++) {
        size_t slen = build_hdist_dynamic_block(stream, sizeof(stream), hd, 0, 0);
        r = rhn_deflate_v2_decompress_ws(stream, slen, out, sizeof(out), inf_ws, inf_ws_len);
        CHECK(r == 1 && out[0] == 'A');
    }
    // Reserved distance symbols 30 & 31 declared non-zero in complete Kraft tree, never emitted:
    {
        size_t slen = build_hdist_dynamic_block(stream, sizeof(stream), 32u, 1, 0);
        r = rhn_deflate_v2_decompress_ws(stream, slen, out, sizeof(out), inf_ws, inf_ws_len);
        CHECK(r == 1 && out[0] == 'A');
    }
    // Reserved distance symbol 30 actually emitted in a DYNAMIC Huffman stream -> MUST reject (-8):
    {
        size_t slen = build_hdist_dynamic_block(stream, sizeof(stream), 32u, 1, 1);
        r = rhn_deflate_v2_decompress_ws(stream, slen, out, sizeof(out), inf_ws, inf_ws_len);
        CHECK(r == -8);
    }
    // Reserved distance symbol 30 actually emitted in a fixed-Huffman stream -> MUST reject (-8):
    {
        TestBitWriter w = { stream, sizeof(stream), 0, 0, 0 };
        tbw_put_bits(&w, 1u, 1u);             // BFINAL=1
        tbw_put_bits(&w, 1u, 2u);             // BTYPE=1 (fixed)
        tbw_put_huff_msb(&w, 0x30u + 'A', 8u); // lit 'A'
        tbw_put_huff_msb(&w, 0x01u, 7u);      // length 3 (sym 257)
        tbw_put_huff_msb(&w, 30u, 5u);        // reserved distance symbol 30!
        tbw_put_huff_msb(&w, 0x00u, 7u);      // EOB
        tbw_flush(&w);
        r = rhn_deflate_v2_decompress_ws(stream, w.len, out, sizeof(out), inf_ws, inf_ws_len);
        CHECK(r == -8);
    }

    // 2. RFC 1950 §§2.2-2.3: CINFO window-size enforcement on both tail and fast paths!
    // Exact reproducer: CMF=0x08 (256B window), distance-257 match -> MUST reject with -8!
    static const uint8_t cinfo0_repro[13] = {
        0x08, 0x1d, 0x73, 0x1c, 0xe9, 0x00, 0x18, 0x00,
        0x00, 0xa9, 0xfd, 0x42, 0x05
    };
    r = rhn_zlib_v2_decompress_ws(cinfo0_repro, sizeof(cinfo0_repro),
                                  out, sizeof(out), inf_ws, inf_ws_len);
    CHECK(r == -8); // -ERR_INVALID_DISTANCE
    // Same raw DEFLATE payload (without zlib CINFO=0 header) MUST succeed (32 KiB raw window):
    r = rhn_deflate_v2_decompress_ws(cinfo0_repro + 2, sizeof(cinfo0_repro) - 6,
                                     out, sizeof(out), inf_ws, inf_ws_len);
    CHECK(r == 260);
    for (int i = 0; i < 260; i++) CHECK(out[i] == 'A');

    // Tail path & fast path boundary tests: dist=256 MUST pass, dist=257 MUST fail (-8) in zlib
    // and pass in raw DEFLATE!
    const unsigned suffixes[2] = { 4u, 520u }; // 4 -> tail path; 520 -> fast path (dst.len >= 352, in >= 32)
    for (int mode = 0; mode < 2; mode++) {
        size_t elen = 0;
        // Boundary dist = 256 (within 256B window) -> PASS
        size_t slen = build_cinfo0_zlib_stream(stream, sizeof(stream), 260u, 256u, suffixes[mode], exp, &elen);
        r = rhn_zlib_v2_decompress_ws(stream, slen, out, sizeof(out), inf_ws, inf_ws_len);
        CHECK(r == (int64_t)elen && memcmp(out, exp, elen) == 0);

        // One byte beyond window: dist = 257 -> FAIL (-8) in zlib, PASS in raw DEFLATE
        slen = build_cinfo0_zlib_stream(stream, sizeof(stream), 260u, 257u, suffixes[mode], exp, &elen);
        r = rhn_zlib_v2_decompress_ws(stream, slen, out, sizeof(out), inf_ws, inf_ws_len);
        CHECK(r == -8);
        r = rhn_deflate_v2_decompress_ws(stream + 2, slen - 6, out, sizeof(out), inf_ws, inf_ws_len);
        CHECK(r == (int64_t)elen && memcmp(out, exp, elen) == 0);
    }

    printf("  [PASS] RFC 1951 HDIST=30..32 + RFC 1950 CINFO window-size (256 vs 257, tail & fast path) regressions\n");
}

static void put_fixed_len(TestBitWriter *w, unsigned len) {
    static const uint16_t kLB[29] = {
        3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258
    };
    static const uint8_t kLE[29] = {
        0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0
    };
    unsigned sym = 28;
    for (unsigned i = 0; i < 29; i++) {
        unsigned hi = (i == 28) ? 258u : (unsigned)(kLB[i + 1] - 1u);
        if (len >= kLB[i] && len <= hi) { sym = i; break; }
    }
    unsigned code_sym = 257u + sym;
    if (code_sym <= 279u) {
        tbw_put_huff_msb(w, code_sym - 256u, 7u);
    } else {
        tbw_put_huff_msb(w, 0xC0u + (code_sym - 280u), 8u);
    }
    if (kLE[sym] > 0) tbw_put_bits(w, len - kLB[sym], kLE[sym]);
}

static void put_fixed_dist(TestBitWriter *w, unsigned dist) {
    static const uint16_t kDB[30] = {
        1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,
        1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
    };
    static const uint8_t kDE[30] = {
        0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13
    };
    unsigned sym = 29;
    for (unsigned i = 0; i < 30; i++) {
        unsigned hi = (i == 29) ? 32768u : (unsigned)(kDB[i + 1] - 1u);
        if (dist >= kDB[i] && dist <= hi) { sym = i; break; }
    }
    tbw_put_huff_msb(w, sym, 5u);
    if (kDE[sym] > 0) tbw_put_bits(w, dist - kDB[sym], kDE[sym]);
}

// Exhaustive match-copy matrix: dist 1..65 x 23 key lengths (3..258), both minimal prefix
// (`prefix = dist`, exercising near-start `out0 < 16` for `dist <= 15`) and deep fast-path
// (`prefix = dist + 64`) with >460B trailing literals.
static void test_match_copy_matrix_v2(uint32_t *inf_ws, size_t inf_ws_len) {
    static const unsigned kLens[] = {
        3, 4, 5, 7, 8, 9, 15, 16, 17, 23, 24, 31, 32, 33, 47, 48, 63, 64, 65, 127, 128, 257, 258
    };
    uint8_t stream[4096], expected[4096], out[4096];
    for (unsigned dist = 1u; dist <= 65u; dist++) {
        for (size_t li = 0; li < sizeof(kLens) / sizeof(kLens[0]); li++) {
            unsigned mlen = kLens[li];
            for (int near_start = 0; near_start < 2; near_start++) {
                unsigned prefix = near_start ? dist : (dist + 64u);
                unsigned suffix = near_start ? 460u : 520u;
                TestBitWriter w = { stream, sizeof(stream), 0, 0, 0 };
                tbw_put_bits(&w, 1u, 1u); // BFINAL=1
                tbw_put_bits(&w, 1u, 2u); // BTYPE=1 (fixed)
                size_t pos = 0;
                for (unsigned i = 0; i < prefix; i++) {
                    uint8_t b = (uint8_t)(33u + ((i * 7u + dist * 13u) % 90u));
                    tbw_put_huff_msb(&w, 0x30u + b, 8u);
                    expected[pos++] = b;
                }
                put_fixed_len(&w, mlen);
                put_fixed_dist(&w, dist);
                for (unsigned i = 0; i < mlen; i++) {
                    expected[pos] = expected[pos - dist];
                    pos++;
                }
                for (unsigned i = 0; i < suffix; i++) {
                    uint8_t b = (uint8_t)(48u + (i % 64u));
                    tbw_put_huff_msb(&w, 0x30u + b, 8u);
                    expected[pos++] = b;
                }
                tbw_put_huff_msb(&w, 0x00u, 7u); // EOB
                tbw_flush(&w);

                memset(out, 0xCC, pos);
                int64_t r = rhn_deflate_v2_decompress_ws(stream, w.len, out, pos, inf_ws, inf_ws_len);
                if (r != (int64_t)pos || memcmp(out, expected, pos) != 0) {
                    fprintf(stderr, "FAIL match_copy_matrix dist=%u len=%u near=%d: rc=%lld exp=%zu\n",
                            dist, mlen, near_start, (long long)r, pos);
                    exit(1);
                }
            }
        }
    }
    printf("  [PASS] match-copy matrix (dist=1..65 x 23 lengths x near/far = 2,990 streams)\n");
}

// Stress-tests 64B/iter adler32_v2_avx2 across exact NMAX=5504 boundaries, all-0xFF worst-case bytes,
// and L2-hot 64 KiB incremental Adler-32 chunk boundaries (both L1 and L6 multi-chunk zlib streams).
static void test_adler32_v2_boundaries(uint32_t *inf_ws, size_t inf_ws_len,
                                       uint32_t *def_ws, size_t def_ws_len) {
    static const size_t kSizes[] = {
        0, 1, 15, 16, 31, 32, 63, 64, 65, 127, 128, 255,
        5503, 5504, 5505, 5552, 5553, 11008, 11104, 16512,
        65535, 65536, 65537, 131072, 196608, 210000
    };
    const size_t max_n = 210000;
    uint8_t *src = (uint8_t *)malloc(max_n);
    size_t bound = rhn_zlib_v2_compress_bound(max_n);
    uint8_t *comp = (uint8_t *)malloc(bound);
    uint8_t *dec = (uint8_t *)malloc(max_n + 64);
    CHECK(src && comp && dec);

    for (int pat = 0; pat < 2; pat++) {
        for (size_t i = 0; i < max_n; i++) {
            src[i] = (pat == 0) ? 0xFFu
                                : (((i & 15u) == 0u) ? (uint8_t)((i >> 4) * 131u + 17u)
                                                     : (uint8_t)("the quick brown fox "[i % 20u]));
        }
        for (size_t si = 0; si < sizeof(kSizes) / sizeof(kSizes[0]); si++) {
            size_t n = kSizes[si];
            uLong ref_adler = adler32(1L, src, (uInt)n);
            uint8_t level = (n >= 65535 && pat == 1) ? 6u : 1u;
            int64_t clen = rhn_zlib_v2_compress_ws(src, n, comp, bound, level, def_ws, def_ws_len);
            CHECK(clen >= 6);
            uint32_t got_adler = ((uint32_t)comp[clen - 4] << 24) |
                                 ((uint32_t)comp[clen - 3] << 16) |
                                 ((uint32_t)comp[clen - 2] << 8)  |
                                 ((uint32_t)comp[clen - 1]);
            if (got_adler != (uint32_t)ref_adler) {
                fprintf(stderr, "FAIL adler32_v2 pat=%d n=%zu: got=0x%08x exp=0x%08x\n",
                        pat, n, got_adler, (unsigned)ref_adler);
                exit(1);
            }
            memset(dec, 0xCC, n + 64u);
            int64_t dlen = rhn_zlib_v2_decompress_ws(comp, (size_t)clen, dec, n, inf_ws, inf_ws_len);
            CHECK(dlen == (int64_t)n && (n == 0 || memcmp(dec, src, n) == 0));
            for (size_t k = 0; k < 64u; k++) CHECK(dec[n + k] == 0xCCu);
            // Flip 1 bit in trailer -> must fail with ERR_CHECKSUM_MISMATCH (-10).
            comp[clen - 1] ^= 0x80u;
            CHECK(rhn_zlib_v2_decompress_ws(comp, (size_t)clen, dec, n, inf_ws, inf_ws_len) == -10);
        }
    }
    free(dec);
    free(comp);
    free(src);
    printf("  [PASS] adler32_v2 (AVX2/SSE2) NMAX=5504 & 64 KiB incremental chunk boundaries (52 streams)\n");
}

// Canonical MSB-first Huffman code builder + dynamic-block header emitter for deterministic engine tests.
static void build_canon_msb(const uint8_t *lens, unsigned n, uint16_t *codes) {
    unsigned bl_count[16] = {0}, next_code[16] = {0};
    for (unsigned i = 0; i < n; i++) bl_count[lens[i]]++;
    unsigned code = 0;
    for (unsigned bits = 1; bits <= 15; bits++) {
        code = (code + bl_count[bits - 1]) << 1u;
        next_code[bits] = code;
    }
    for (unsigned i = 0; i < n; i++) {
        codes[i] = lens[i] ? (uint16_t)(next_code[lens[i]]++) : 0u;
    }
}

static void put_dynamic_hdr_raw4(TestBitWriter *w, const uint8_t *ll, unsigned hlit,
                                 const uint8_t *dl, unsigned hdist) {
    tbw_put_bits(w, 1u, 1u);          // BFINAL=1
    tbw_put_bits(w, 2u, 2u);          // BTYPE=2 (dynamic)
    tbw_put_bits(w, hlit - 257u, 5u);
    tbw_put_bits(w, hdist - 1u, 5u);
    tbw_put_bits(w, 15u, 4u);         // HCLEN=19 (4-bit uniform codes for 0..15)
    static const unsigned cl_order[19] = {
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
    };
    for (int i = 0; i < 19; i++) {
        tbw_put_bits(w, cl_order[i] <= 15u ? 4u : 0u, 3u);
    }
    for (unsigned i = 0; i < hlit; i++) tbw_put_huff_msb(w, ll[i], 4u);
    for (unsigned i = 0; i < hdist; i++) tbw_put_huff_msb(w, dl[i], 4u);
}

static void put_dyn_dist(TestBitWriter *w, const uint8_t *dl, const uint16_t *dc, unsigned dist) {
    static const uint16_t kDB[30] = {
        1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,
        1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
    };
    static const uint8_t kDE[30] = {
        0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13
    };
    unsigned sym = 29;
    for (unsigned i = 0; i < 30; i++) {
        unsigned hi = (i == 29) ? 32768u : (unsigned)(kDB[i + 1] - 1u);
        if (dist >= kDB[i] && dist <= hi) { sym = i; break; }
    }
    CHECK(dl[sym] > 0);
    tbw_put_huff_msb(w, dc[sym], dl[sym]);
    if (kDE[sym] > 0) tbw_put_bits(w, dist - kDB[sym], kDE[sym]);
}

typedef struct {
    unsigned c_lit1;        // ENG_COMPOUND12 single literal (C_LIT set, C_DOUBLE_LIT clear)
    unsigned c_lit2;        // ENG_COMPOUND12 2-literal compound (C_LIT | C_DOUBLE_LIT)
    unsigned c_litlen;      // ENG_COMPOUND12 fused 1-lit + len (C_LIT==0, C_EXC==0, C_LIT_LEN!=0)
    unsigned c_litlen_ex;   // ENG_COMPOUND12 fused 1-lit + len WITH extra bits (tot_b > cl)
    unsigned c_len;         // ENG_COMPOUND12 standalone length (C_LIT==0, C_EXC==0, C_LIT_LEN==0)
    unsigned c_exc;         // ENG_COMPOUND12 exceptional (EOB/SUB/invalid)
    unsigned b_lit;         // ENG_BRL_LD literal (B_LIT set)
    unsigned b_fused_ld11;  // ENG_BRL_LD single-lookup fused len+dist ((e & 0xC0000000u) == 0 && e != 0)
} WsEngineStats;

static WsEngineStats inspect_ws_compound12(const uint32_t *ws, unsigned root_size) {
    WsEngineStats st;
    memset(&st, 0, sizeof(st));
    for (unsigned i = 0; i < root_size; i++) {
        uint32_t e = ws[i];
        if ((e & 0x80000000u) != 0u) {
            if ((e & 0x1000u) != 0u) st.c_lit2++;
            else st.c_lit1++;
        } else if ((e & 0x8000u) != 0u) {
            st.c_exc++;
        } else if ((e & 0x2000u) != 0u) {
            st.c_litlen++;
            unsigned tot_b = e & 31u;
            unsigned cl = (e >> 8u) & 31u;
            if (tot_b > cl) st.c_litlen_ex++;
        } else {
            st.c_len++;
        }
    }
    return st;
}

static WsEngineStats inspect_ws_brl_ld(const uint32_t *ws) {
    WsEngineStats st;
    memset(&st, 0, sizeof(st));
    for (unsigned i = 0; i < 2048u; i++) {
        uint32_t e = ws[i];
        if ((e & 0x80000000u) != 0u) {
            st.b_lit++;
        } else if ((e & 0xC0000000u) == 0u && e != 0u) {
            st.b_fused_ld11++;
        }
    }
    return st;
}

static void put_dyn_len(TestBitWriter *w, const uint8_t *ll, const uint16_t *lc, unsigned mlen) {
    static const uint16_t kLB[29] = {
        3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258
    };
    static const uint8_t kLE[29] = {
        0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0
    };
    unsigned sym = 28;
    for (unsigned i = 0; i < 29; i++) {
        unsigned hi = (i == 28) ? 258u : (unsigned)(kLB[i + 1] - 1u);
        if (mlen >= kLB[i] && mlen <= hi) { sym = i; break; }
    }
    CHECK(ll[257u + sym] > 0);
    tbw_put_huff_msb(w, lc[257u + sym], ll[257u + sym]);
    if (kLE[sym] > 0) tbw_put_bits(w, mlen - kLB[sym], kLE[sym]);
}

static void poison_ws(uint32_t *ws, size_t ws_len) {
    for (size_t i = 0; i < ws_len; i++) ws[i] = 0xDEADBEEFu;
}

// Deterministic dynamic-Huffman fixtures explicitly forcing and observing via workspace LUT
// inspection BOTH v2 engines:
//   0. ENG_COMPOUND12 non-compound dynamic root (table_bits=9, rem_out < 4096) + CINFO=0 256/257
//   1. ENG_COMPOUND12 compound (1-lit, 2-lit, fused 1-lit+len with 0..4 extra bits,
//      checked<32K -> unchecked>=32K crossing 32,768, dist=1..65 & 32,768, dist subtables) + CINFO=0
//   2. ENG_BRL_LD (11-bit FUSED_LD11, checked<32K -> unchecked>=32K, short history out0<16,
//      dist=1..65 & 32,768) + CINFO=0 256/257
//   3. Exhaustive 966-case short-suffix tail matrix (copy_match_exact + copy_match_slow)
static void test_inflate_engines_and_cinfo_v2(uint32_t *inf_ws, size_t inf_ws_len) {
    const size_t max_stream = 65536;
    const size_t max_out = 131072;
    uint8_t *stream = (uint8_t *)malloc(max_stream);
    uint8_t *zbuf = (uint8_t *)malloc(max_stream + 16);
    uint8_t *exp = (uint8_t *)malloc(max_out);
    uint8_t *out = (uint8_t *)malloc(max_out);
    CHECK(stream && zbuf && exp && out);

    // --- 0. ENG_COMPOUND12 (non-compound dynamic root, table_bits=9, rem_out < 4096) + CINFO=0 ---
    for (int test_cinfo = 0; test_cinfo < 3; test_cinfo++) {
        uint8_t ll[286] = {0}, dl[32] = {0};
        uint16_t lc[286] = {0}, dc[32] = {0};
        for (unsigned i = 0; i < 255; i++) ll[i] = 8;
        ll[256] = 9;
        ll[257] = 9; // len 3
        for (unsigned i = 0; i < 15; i++) dl[i] = 4;
        dl[15] = 5; dl[16] = 5;
        build_canon_msb(ll, 258, lc);
        build_canon_msb(dl, 17, dc);

        TestBitWriter w = { stream, max_stream, 0, 0, 0 };
        put_dynamic_hdr_raw4(&w, ll, 258, dl, 17);
        size_t pos = 0;
        for (unsigned i = 0; i < 400u; i++) {
            uint8_t b = (uint8_t)((i * 37u + 11u) % 255u);
            tbw_put_huff_msb(&w, lc[b], ll[b]);
            exp[pos++] = b;
        }
        if (test_cinfo == 0) {
            for (unsigned d = 1u; d <= 65u; d++) {
                tbw_put_huff_msb(&w, lc[257u], ll[257u]);
                put_dyn_dist(&w, dl, dc, d);
                for (unsigned k = 0; k < 3u; k++) { exp[pos] = exp[pos - d]; pos++; }
            }
            tbw_put_huff_msb(&w, lc[257u], ll[257u]);
            put_dyn_dist(&w, dl, dc, 256u);
            for (unsigned k = 0; k < 3u; k++) { exp[pos] = exp[pos - 256u]; pos++; }
        } else {
            unsigned d = (test_cinfo == 1) ? 256u : 257u;
            tbw_put_huff_msb(&w, lc[257u], ll[257u]);
            put_dyn_dist(&w, dl, dc, d);
            for (unsigned k = 0; k < 3u; k++) { exp[pos] = exp[pos - d]; pos++; }
        }
        for (unsigned s = 0; s < 512u; s++) {
            uint8_t b = (uint8_t)((s * 17u + 3u) % 255u);
            tbw_put_huff_msb(&w, lc[b], ll[b]);
            exp[pos++] = b;
        }
        tbw_put_huff_msb(&w, lc[256u], ll[256u]);
        tbw_flush(&w);
        CHECK(pos < 8192u);

        poison_ws(inf_ws, inf_ws_len);
        if (test_cinfo == 0) {
            memset(out, 0xCC, pos);
            int64_t r = rhn_deflate_v2_decompress_ws(stream, w.len, out, pos, inf_ws, inf_ws_len);
            CHECK(r == (int64_t)pos && memcmp(out, exp, pos) == 0);
        } else {
            uLong ad = adler32(1L, exp, (uInt)pos);
            zbuf[0] = 0x08u; zbuf[1] = 0x1du; // CINFO=0 (256B window)
            memcpy(zbuf + 2, stream, w.len);
            zbuf[2 + w.len + 0] = (uint8_t)((ad >> 24) & 0xffu);
            zbuf[2 + w.len + 1] = (uint8_t)((ad >> 16) & 0xffu);
            zbuf[2 + w.len + 2] = (uint8_t)((ad >> 8) & 0xffu);
            zbuf[2 + w.len + 3] = (uint8_t)(ad & 0xffu);
            int64_t rz = rhn_zlib_v2_decompress_ws(zbuf, w.len + 6u, out, pos, inf_ws, inf_ws_len);
            if (test_cinfo == 1) {
                CHECK(rz == (int64_t)pos && memcmp(out, exp, pos) == 0);
            } else {
                CHECK(rz == -8);
            }
        }
        WsEngineStats st = inspect_ws_compound12(inf_ws, 512u);
        CHECK(st.c_lit1 == 510u && st.c_lit2 == 0u && st.c_litlen == 0u && st.c_len == 1u && st.c_exc == 1u);
        if (test_cinfo == 2) {
            poison_ws(inf_ws, inf_ws_len);
            int64_t rr = rhn_deflate_v2_decompress_ws(stream, w.len, out, pos, inf_ws, inf_ws_len);
            CHECK(rr == (int64_t)pos && memcmp(out, exp, pos) == 0);
        }
    }

    // --- 1. ENG_COMPOUND12 12-bit compound + checked<32K -> unchecked>=32K + extra-bit fused 1-lit+len ---
    for (int test_cinfo = 0; test_cinfo < 3; test_cinfo++) {
        uint8_t ll[286] = {0}, dl[32] = {0};
        uint16_t lc[286] = {0}, dc[32] = {0};
        // Exact Kraft (scale 64): 3*(8) + 8*(4) + 3*(2) + 2*(1) = 24 + 32 + 6 + 2 = 64.
        // Short lits: 'A'(3), 'B'(3), 0x80(3), 0xFF(4), 'X'(4), 'Y'(4)
        // Lengths: 257(4, len3, ex0), 258(4, len4, ex0), 265(4, len11..12, ex1), 269(6, len19..22, ex2),
        //          273(4, len35..42, ex3), 277(4, len67..82, ex4), 280(5, len115..130, ex4), 285(5, len258, ex0)
        // Plus EOB 256(5) and extra lit 'Z'(6).
        ll['A'] = 3; ll['B'] = 3; ll[0x80] = 3; ll[0xFF] = 4; ll['X'] = 4; ll['Y'] = 4;
        ll[257] = 4; ll[258] = 4; ll[265] = 4; ll[269] = 6; ll[273] = 4; ll[277] = 4;
        ll[280] = 5; ll[285] = 5; ll[256] = 5; ll['Z'] = 6;
        // 30 distance codes with 9-bit subtable entries on codes 28 and 29.
        // Kraft sum (scale 512): 14*32 (4b) + 2*8 (6b) + 11*4 (7b) + 1*2 (8b) + 2*1 (9b) = 512.
        for (unsigned i = 0; i < 14; i++) dl[i] = 4;      // 14*32 = 448
        for (unsigned i = 14; i < 25; i++) dl[i] = 7;     // 11*4  = 44
        dl[25] = 6; dl[26] = 6;                           // 2*8   = 16
        dl[27] = 8;                                       // 1*2   = 2
        dl[28] = 9; dl[29] = 9;                           // 2*1   = 2 (9-bit dist subtable)
        build_canon_msb(ll, 286, lc);
        build_canon_msb(dl, 30, dc);

        TestBitWriter w = { stream, max_stream, 0, 0, 0 };
        put_dynamic_hdr_raw4(&w, ll, 286, dl, 30);
        size_t pos = 0;
        const uint8_t syms5[5] = {'A', 'B', 0x80u, 0xFFu, 'Z'};
        for (unsigned i = 0; i < 600u; i++) {
            uint8_t b = syms5[i % 5u];
            tbw_put_huff_msb(&w, lc[b], ll[b]);
            exp[pos++] = b;
        }
        if (test_cinfo == 0) {
            // Emit > 40 KiB mixing 2-lit, fused 1-lit+len (ex=0,1,2,3,4), standalone len=258,
            // crossing 32,768 (checked -> unchecked fastloop!), plus 9-bit dist subtable (dist=32768)!
            unsigned iter = 0;
            while (pos < 42000u) {
                // 2-lit compound pairs
                tbw_put_huff_msb(&w, lc['A'], ll['A']); exp[pos++] = 'A';
                tbw_put_huff_msb(&w, lc['B'], ll['B']); exp[pos++] = 'B';
                tbw_put_huff_msb(&w, lc[0x80u], ll[0x80u]); exp[pos++] = 0x80u;
                tbw_put_huff_msb(&w, lc[0xFFu], ll[0xFFu]); exp[pos++] = 0xFFu;
                // Fused 1-lit + len across all fused extra-bit widths 0..4 (3, 4, 12, 21, 39, 75, 120)
                static const unsigned kLens[] = {3, 4, 12, 21, 39, 75, 120};
                unsigned ml = kLens[iter % 7u];
                unsigned d = (pos >= 32768u && (iter % 7u == 0u)) ? 32768u
                           : (pos >= 20000u && (iter % 7u == 1u)) ? 19000u
                           : (1u + (iter % 65u));
                tbw_put_huff_msb(&w, lc['A'], ll['A']); exp[pos++] = 'A';
                put_dyn_len(&w, ll, lc, ml);
                put_dyn_dist(&w, dl, dc, d);
                for (unsigned k = 0; k < ml; k++) { exp[pos] = exp[pos - d]; pos++; }
                // Standalone len=258 every 16 iters (exercises >48B copy loop!)
                if ((iter & 15u) == 0u && pos >= 256u) {
                    put_dyn_len(&w, ll, lc, 258u);
                    unsigned d2 = (iter & 16u) ? 1u : ((iter & 32u) ? 7u : 193u);
                    put_dyn_dist(&w, dl, dc, d2);
                    for (unsigned k = 0; k < 258u; k++) { exp[pos] = exp[pos - d2]; pos++; }
                }
                iter++;
            }
        } else {
            unsigned d = (test_cinfo == 1) ? 256u : 257u;
            tbw_put_huff_msb(&w, lc['A'], ll['A']); exp[pos++] = 'A';
            put_dyn_len(&w, ll, lc, 12u); // fused 1-lit + 1-extra-bit len!
            put_dyn_dist(&w, dl, dc, d);
            for (unsigned k = 0; k < 12u; k++) { exp[pos] = exp[pos - d]; pos++; }
            while (pos < 10000u) {
                tbw_put_huff_msb(&w, lc['B'], ll['B']); exp[pos++] = 'B';
                tbw_put_huff_msb(&w, lc['A'], ll['A']); exp[pos++] = 'A';
            }
        }
        for (unsigned s = 0; s < 512u; s++) {
            tbw_put_huff_msb(&w, lc['A'], ll['A']); exp[pos++] = 'A';
        }
        tbw_put_huff_msb(&w, lc[256u], ll[256u]);
        tbw_flush(&w);
        CHECK(pos >= 10000u && w.len >= 512u);

        poison_ws(inf_ws, inf_ws_len);
        if (test_cinfo == 0) {
            memset(out, 0xDD, pos + 64u);
            int64_t r = rhn_deflate_v2_decompress_ws(stream, w.len, out, pos, inf_ws, inf_ws_len);
            CHECK(r == (int64_t)pos && memcmp(out, exp, pos) == 0);
            for (size_t k = 0; k < 64u; k++) CHECK(out[pos + k] == 0xDDu);
            // Also verify padded +64B capacity leaves bytes [pos+48..pos+63] untouched
            memset(out, 0xAA, pos + 64u);
            int64_t rp = rhn_deflate_v2_decompress_ws(stream, w.len, out, pos + 64u, inf_ws, inf_ws_len);
            CHECK(rp == (int64_t)pos && memcmp(out, exp, pos) == 0);
            for (size_t k = 48u; k < 64u; k++) CHECK(out[pos + k] == 0xAAu);
        } else {
            uLong ad = adler32(1L, exp, (uInt)pos);
            zbuf[0] = 0x08u; zbuf[1] = 0x1du; // CINFO=0 (256B window)
            memcpy(zbuf + 2, stream, w.len);
            zbuf[2 + w.len + 0] = (uint8_t)((ad >> 24) & 0xffu);
            zbuf[2 + w.len + 1] = (uint8_t)((ad >> 16) & 0xffu);
            zbuf[2 + w.len + 2] = (uint8_t)((ad >> 8) & 0xffu);
            zbuf[2 + w.len + 3] = (uint8_t)(ad & 0xffu);
            int64_t rz = rhn_zlib_v2_decompress_ws(zbuf, w.len + 6u, out, pos, inf_ws, inf_ws_len);
            if (test_cinfo == 1) {
                CHECK(rz == (int64_t)pos && memcmp(out, exp, pos) == 0);
            } else {
                CHECK(rz == -8);
            }
        }
        // Directly observe compound 2-lit + fused 1-lit+len (including extra-bit len) across the 12-bit root.
        WsEngineStats st = inspect_ws_compound12(inf_ws, 4096u);
        CHECK(st.c_lit2 > 0u && st.c_litlen > 0u && st.c_litlen_ex > 0u && st.c_len > 0u);
        if (test_cinfo == 2) {
            poison_ws(inf_ws, inf_ws_len);
            int64_t rr = rhn_deflate_v2_decompress_ws(stream, w.len, out, pos, inf_ws, inf_ws_len);
            CHECK(rr == (int64_t)pos && memcmp(out, exp, pos) == 0);
        }
    }

    // --- 2. ENG_BRL_LD (Engine 1): lit5_mass=0 <= 200, len_mass=512 >= 500, ld11_mass=512 (100%), rem_in >= 2048 ---
    for (int test_cinfo = 0; test_cinfo < 3; test_cinfo++) {
        uint8_t ll[286] = {0}, dl[32] = {0};
        uint16_t lc[286] = {0}, dc[32] = {0};
        for (unsigned i = 0; i < 191; i++) ll[i] = 8;
        ll[256] = 8;
        for (unsigned i = 257; i <= 264; i++) ll[i] = 5; // len 3..10
        dl[0] = 4; dl[1] = 4;
        for (unsigned i = 2; i < 30; i++) dl[i] = 5;     // ALL 30 dist codes (1..32768), max 5+5=10 <= 11!
        build_canon_msb(ll, 265, lc);
        build_canon_msb(dl, 30, dc);

        TestBitWriter w = { stream, max_stream, 0, 0, 0 };
        put_dynamic_hdr_raw4(&w, ll, 265, dl, 30);
        size_t pos = 0;
        for (unsigned d = 1u; d <= 15u; d++) {
            uint8_t b = (uint8_t)(32u + d);
            tbw_put_huff_msb(&w, lc[b], ll[b]);
            exp[pos++] = b;
            unsigned ml = 3u + (d % 8u);
            tbw_put_huff_msb(&w, lc[257u + (ml - 3u)], ll[257u + (ml - 3u)]);
            put_dyn_dist(&w, dl, dc, d);
            for (unsigned k = 0; k < ml; k++) { exp[pos] = exp[pos - d]; pos++; }
        }
        unsigned target_hist = (test_cinfo == 0) ? 33000u : 400u;
        while (pos < target_hist) {
            uint8_t b = (uint8_t)((pos * 29u + 7u) % 191u);
            tbw_put_huff_msb(&w, lc[b], ll[b]);
            exp[pos++] = b;
        }
        if (test_cinfo == 0) {
            static const unsigned kExtraD[] = {128, 256, 512, 1024, 4096, 16384, 32767, 32768};
            for (unsigned d = 1u; d <= 65u; d++) {
                for (unsigned ml = 3u; ml <= 10u; ml++) {
                    tbw_put_huff_msb(&w, lc[257u + (ml - 3u)], ll[257u + (ml - 3u)]);
                    put_dyn_dist(&w, dl, dc, d);
                    for (unsigned k = 0; k < ml; k++) { exp[pos] = exp[pos - d]; pos++; }
                }
            }
            for (size_t di = 0; di < sizeof(kExtraD) / sizeof(kExtraD[0]); di++) {
                unsigned d = kExtraD[di];
                unsigned ml = 3u + (unsigned)(di % 8u);
                tbw_put_huff_msb(&w, lc[257u + (ml - 3u)], ll[257u + (ml - 3u)]);
                put_dyn_dist(&w, dl, dc, d);
                for (unsigned k = 0; k < ml; k++) { exp[pos] = exp[pos - d]; pos++; }
            }
            for (unsigned s = 0; s < 512u; s++) {
                uint8_t b = (uint8_t)((s * 19u + 3u) % 191u);
                tbw_put_huff_msb(&w, lc[b], ll[b]);
                exp[pos++] = b;
            }
        } else {
            unsigned d = (test_cinfo == 1) ? 256u : 257u;
            tbw_put_huff_msb(&w, lc[257u + 5u], ll[257u + 5u]); // len 8
            put_dyn_dist(&w, dl, dc, d);
            for (unsigned k = 0; k < 8u; k++) { exp[pos] = exp[pos - d]; pos++; }
        }
        while (w.len < 3000u) {
            uint8_t b = (uint8_t)((pos * 13u + 5u) % 191u);
            tbw_put_huff_msb(&w, lc[b], ll[b]);
            exp[pos++] = b;
            tbw_put_huff_msb(&w, lc[257u + (pos % 8u)], ll[257u + (pos % 8u)]);
            unsigned d = 1u + (unsigned)(pos % 64u);
            put_dyn_dist(&w, dl, dc, d);
            unsigned ml = 3u + (unsigned)(pos % 8u);
            for (unsigned k = 0; k < ml; k++) { exp[pos] = exp[pos - d]; pos++; }
        }
        if (test_cinfo == 0) {
            // Extend past 105,000 bytes so the zlib decode exercises >64 KiB incremental Adler-32
            // and the >98,656-byte sliced resume path in ENG_BRL_LD.
            while (pos < 105000u) {
                uint8_t b = (uint8_t)((pos * 13u + 5u) % 191u);
                tbw_put_huff_msb(&w, lc[b], ll[b]);
                exp[pos++] = b;
                tbw_put_huff_msb(&w, lc[257u + (pos % 8u)], ll[257u + (pos % 8u)]);
                unsigned d = 1u + (unsigned)(pos % 64u);
                put_dyn_dist(&w, dl, dc, d);
                unsigned ml = 3u + (unsigned)(pos % 8u);
                for (unsigned k = 0; k < ml; k++) { exp[pos] = exp[pos - d]; pos++; }
            }
        }
        tbw_put_huff_msb(&w, lc[256u], ll[256u]);
        tbw_flush(&w);
        CHECK(w.len >= 2400u);

        poison_ws(inf_ws, inf_ws_len);
        if (test_cinfo == 0) {
            memset(out, 0xEE, pos + 64u);
            int64_t r = rhn_deflate_v2_decompress_ws(stream, w.len, out, pos, inf_ws, inf_ws_len);
            CHECK(r == (int64_t)pos && memcmp(out, exp, pos) == 0);
            for (size_t k = 0; k < 64u; k++) CHECK(out[pos + k] == 0xEEu);
            // Also verify ENG_BRL_LD zlib wrapper with >64 KiB incremental Adler-32 + trailer mismatch.
            uLong ad = adler32(1L, exp, (uInt)pos);
            zbuf[0] = 0x78u; zbuf[1] = 0x9cu;
            memcpy(zbuf + 2, stream, w.len);
            zbuf[2 + w.len + 0] = (uint8_t)((ad >> 24) & 0xffu);
            zbuf[2 + w.len + 1] = (uint8_t)((ad >> 16) & 0xffu);
            zbuf[2 + w.len + 2] = (uint8_t)((ad >> 8) & 0xffu);
            zbuf[2 + w.len + 3] = (uint8_t)(ad & 0xffu);
            memset(out, 0xDD, pos + 64u);
            int64_t rz = rhn_zlib_v2_decompress_ws(zbuf, w.len + 6u, out, pos, inf_ws, inf_ws_len);
            CHECK(rz == (int64_t)pos && memcmp(out, exp, pos) == 0);
            for (size_t k = 0; k < 64u; k++) CHECK(out[pos + k] == 0xDDu);
            zbuf[2 + w.len + 3] ^= 1u;
            CHECK(rhn_zlib_v2_decompress_ws(zbuf, w.len + 6u, out, pos, inf_ws, inf_ws_len) == -10);
        } else {
            uLong ad = adler32(1L, exp, (uInt)pos);
            zbuf[0] = 0x08u; zbuf[1] = 0x1du; // CINFO=0 (256B window)
            memcpy(zbuf + 2, stream, w.len);
            zbuf[2 + w.len + 0] = (uint8_t)((ad >> 24) & 0xffu);
            zbuf[2 + w.len + 1] = (uint8_t)((ad >> 16) & 0xffu);
            zbuf[2 + w.len + 2] = (uint8_t)((ad >> 8) & 0xffu);
            zbuf[2 + w.len + 3] = (uint8_t)(ad & 0xffu);
            int64_t rz = rhn_zlib_v2_decompress_ws(zbuf, w.len + 6u, out, pos, inf_ws, inf_ws_len);
            if (test_cinfo == 1) {
                CHECK(rz == (int64_t)pos && memcmp(out, exp, pos) == 0);
            } else {
                CHECK(rz == -8);
            }
        }
        WsEngineStats st = inspect_ws_brl_ld(inf_ws);
        unsigned exp_fused = (test_cinfo == 0) ? 512u : 288u;
        CHECK(st.b_fused_ld11 == exp_fused && st.b_lit > 0u);
        if (test_cinfo == 2) {
            poison_ws(inf_ws, inf_ws_len);
            int64_t rr = rhn_deflate_v2_decompress_ws(stream, w.len, out, pos, inf_ws, inf_ws_len);
            CHECK(rr == (int64_t)pos && memcmp(out, exp, pos) == 0);
            WsEngineStats st_raw = inspect_ws_brl_ld(inf_ws);
            CHECK(st_raw.b_fused_ld11 == 512u && st_raw.b_lit > 0u);
        }
    }

    // --- 3. Exhaustive short-suffix tail matrix: ALL dist=1..65 + {128,256,1024,32768} x 7 lengths ---
    // Tests BOTH exact capacity (`copy_match_exact`) AND padded +64B capacity (`copy_match_slow`)!
    {
        unsigned tail_dists[69];
        for (unsigned d = 1u; d <= 65u; d++) tail_dists[d - 1u] = d;
        tail_dists[65] = 128u;
        tail_dists[66] = 256u;
        tail_dists[67] = 1024u;
        tail_dists[68] = 32768u;
        static const unsigned kTailLens[] = {3, 4, 8, 16, 32, 65, 258};
        for (size_t di = 0; di < 69u; di++) {
            unsigned dist = tail_dists[di];
            for (size_t li = 0; li < sizeof(kTailLens) / sizeof(kTailLens[0]); li++) {
                unsigned mlen = kTailLens[li];
                TestBitWriter w = { stream, max_stream, 0, 0, 0 };
                tbw_put_bits(&w, 1u, 1u);
                tbw_put_bits(&w, 1u, 2u); // fixed
                size_t pos = 0;
                for (unsigned i = 0; i < dist; i++) {
                    uint8_t b = (uint8_t)(33u + ((i * 11u + dist) % 90u));
                    tbw_put_huff_msb(&w, 0x30u + b, 8u);
                    exp[pos++] = b;
                }
                put_fixed_len(&w, mlen);
                put_fixed_dist(&w, dist);
                for (unsigned k = 0; k < mlen; k++) { exp[pos] = exp[pos - dist]; pos++; }
                // Tiny 2B suffix (< 32B input margin) -> guaranteed tail path (`inflate_one_step_compound_v2`).
                tbw_put_huff_msb(&w, 0x30u + 'X', 8u); exp[pos++] = 'X';
                tbw_put_huff_msb(&w, 0x30u + 'Y', 8u); exp[pos++] = 'Y';
                tbw_put_huff_msb(&w, 0x00u, 7u);
                tbw_flush(&w);

                // (a) Exact output capacity (`dst.len - out_pos < match_len + 32` -> `copy_match_exact`)
                memset(out, 0xAA, pos + 64u);
                int64_t r_exact = rhn_deflate_v2_decompress_ws(stream, w.len, out, pos, inf_ws, inf_ws_len);
                CHECK(r_exact == (int64_t)pos && memcmp(out, exp, pos) == 0);
                for (size_t k = 0; k < 64u; k++) CHECK(out[pos + k] == 0xAAu);

                // (b) Padded +64B output capacity (`dst.len - out_pos >= match_len + 32` -> `copy_match_slow`)
                memset(out, 0xAA, pos + 64u);
                int64_t r_slow = rhn_deflate_v2_decompress_ws(stream, w.len, out, pos + 64u, inf_ws, inf_ws_len);
                CHECK(r_slow == (int64_t)pos && memcmp(out, exp, pos) == 0);
                // Verify tail copy leaves bytes [pos+40..pos+63] untouched (fastloop <= 48B checked above)
                for (size_t k = 40u; k < 64u; k++) CHECK(out[pos + k] == 0xAAu);
            }
        }
    }

    free(out);
    free(exp);
    free(zbuf);
    free(stream);
    printf("  [PASS] deterministic 2-engine (ENG_COMPOUND12 9b/12b compound+ex-litlen + ENG_BRL_LD + checked/unchecked >32K + CINFO=0 256/257 + 966 tail exact/slow)\n");
}

// Exercises all Deflate v2 levels 0..9 across a 220 KiB multi-regime payload crossing 5 32 KiB
// `rebase_hc4_v2` boundaries, small-alphabet adaptive min_len regimes, dirty-workspace
// bit-exact determinism, and entropy-drift block splits.
static void test_deflate_v2_all_levels_multirebase(uint32_t *inf_ws, size_t inf_ws_len,
                                                   uint32_t *def_ws, size_t def_ws_len) {
    const size_t n = 220 * 1024;
    uint8_t *src = (uint8_t *)malloc(n);
    size_t bound = rhn_zlib_v2_compress_bound(n);
    uint8_t *comp = (uint8_t *)malloc(bound);
    uint8_t *comp2 = (uint8_t *)malloc(bound);
    uint8_t *dec = (uint8_t *)malloc(n + 64);
    CHECK(src && comp && comp2 && dec);

    // 5 distinct entropy & alphabet regimes (4-symbol DNA, XML, prose, random, binary)
    // crossing 5 32 KiB HC4hop rebase boundaries:
    const char *tags[4] = {"<record id=\"0123\">alpha_beta_gamma</record>\n",
                           "<item key=\"xyz\">000000000000000000</item>\n",
                           "<node val=\"4567\">delta_epsilon</node>\n",
                           "<entry>rhenium_verified_zlib_v2</entry>\n"};
    size_t p = 0;
    const char dna[4] = {'A', 'C', 'G', 'T'};
    while (p < 30 * 1024) {
        src[p] = (uint8_t)dna[(p * 7u + (p >> 5)) & 3u];
        p++;
    }
    while (p < 65 * 1024) {
        const char *s = tags[(p / 37) & 3];
        size_t l = strlen(s);
        if (p + l > 65 * 1024) l = 65 * 1024 - p;
        memcpy(src + p, s, l);
        p += l;
    }
    // Copied 512-byte region across a rebase boundary
    for (size_t k = 0; k < 512 && p < n; k++, p++) {
        src[p] = src[p - 4096];
    }
    for (; p < 115 * 1024; p++) {
        if ((p & 255) < 40 && p >= 20000) src[p] = src[p - 19997];
        else src[p] = (uint8_t)('a' + ((p * 29u + (p >> 7)) % 26u));
    }
    for (; p < 165 * 1024; p++) {
        src[p] = (uint8_t)xrand();
    }
    for (; p < n; p++) {
        size_t r = p - 165 * 1024;
        src[p] = (r % 32 < 20) ? (uint8_t)((r % 5) * 41u + (r / 1024)) : (uint8_t)((r * 17u) ^ (r >> 3));
    }

    for (uint8_t lvl = 0; lvl <= 9; lvl++) {
        memset(def_ws, 0, def_ws_len * sizeof(uint32_t));
        int64_t clen = rhn_zlib_v2_compress_ws(src, n, comp, bound, lvl, def_ws, def_ws_len);
        CHECK(clen > 6);
        // Dirty-workspace bit-exact determinism check (verifies output is independent of prior ws contents)
        poison_ws(def_ws, def_ws_len);
        int64_t clen2 = rhn_zlib_v2_compress_ws(src, n, comp2, bound, lvl, def_ws, def_ws_len);
        CHECK(clen2 == clen && memcmp(comp, comp2, (size_t)clen) == 0);

        uLongf zout = (uLongf)(n + 64);
        CHECK(uncompress(dec, &zout, comp, (uLong)clen) == Z_OK);
        CHECK(zout == n && memcmp(dec, src, n) == 0);

        memset(dec, 0x55, n);
        int64_t dlen = rhn_zlib_v2_decompress_ws(comp, (size_t)clen, dec, n, inf_ws, inf_ws_len);
        CHECK(dlen == (int64_t)n && memcmp(dec, src, n) == 0);
    }

    // Also test system zlib L9 -> inflate_v2 on the same multi-regime payload
    size_t zclen = 0;
    uint8_t *zcomp = sys_zlib_compress(src, n, 9, Z_DEFAULT_STRATEGY, &zclen);
    memset(dec, 0xAA, n);
    int64_t zdlen = rhn_zlib_v2_decompress_ws(zcomp, zclen, dec, n, inf_ws, inf_ws_len);
    CHECK(zdlen == (int64_t)n && memcmp(dec, src, n) == 0);
    free(zcomp);

    free(dec);
    free(comp2);
    free(comp);
    free(src);
    printf("  [PASS] Deflate v2 levels 0..9 + HC4hop dirty-ws determinism + multi-rebase 220 KiB round-trip\n");
}

// Helper emitting a dynamic-block precode header with all 19 precode symbols (0..18) active:
// `0..12` at 4 bits (13 codes) + `13..18` at 5 bits (6 codes): Kraft = 13/16 + 6/32 = 1.
static void put_dynamic_precode_all19(TestBitWriter *w, unsigned hlit, unsigned hdist,
                                      uint8_t cl_len[19], uint16_t cl_code[19]) {
    tbw_put_bits(w, 1u, 1u); // BFINAL=1
    tbw_put_bits(w, 2u, 2u); // BTYPE=2
    tbw_put_bits(w, hlit - 257u, 5u);
    tbw_put_bits(w, hdist - 1u, 5u);
    tbw_put_bits(w, 15u, 4u); // HCLEN=19
    static const unsigned cl_order[19] = {
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
    };
    for (unsigned i = 0; i < 19u; i++) cl_len[i] = (i <= 12u) ? 4u : 5u;
    build_canon_msb(cl_len, 19u, cl_code);
    for (unsigned i = 0; i < 19u; i++) tbw_put_bits(w, cl_len[cl_order[i]], 3u);
}

// Exercises adaptive 3-tier ENG_COMPOUND12 selection (comp_bits = 0, 11, 12 observed in ws),
// dynamic-header RLE syms 16 (rep 3,4,5,6), 17 (rep 3..10), 18 (rep 11..138) + overflow/truncation
// rejection, 15-bit canonical bit-reversal across all lengths 1..15, and copy_match_rep16_tail
// across all short distances 1..15 at lengths 65 and 258.
static void test_inflate_adaptive_tiers_rle_and_15bit_v2(uint32_t *inf_ws, size_t inf_ws_len) {
    const size_t max_stream = 65536;
    const size_t max_out = 98304;
    uint8_t *stream = (uint8_t *)malloc(max_stream);
    uint8_t *exp = (uint8_t *)malloc(max_out);
    uint8_t *out = (uint8_t *)malloc(max_out);
    CHECK(stream && exp && out);

    // --- A. Adaptive Tier 0 (`p_comp12 = 4 < 64` with `rem_out >= 4096`, `rem_in >= 256`) ---
    // Includes one 5-bit literal (`0`) so forcing an 11-bit compound tier would emit `0+0` (10b)
    // 2-literal compound entries and fail the Tier 0 workspace assertions below.
    {
        // Kraft sum (scale 1024): 1*32 (5b) + 244*4 (8b) + 6*2 (9b) + 4*1 (10b) = 1024.
        uint8_t ll[262] = {0}, dl[17] = {0};
        uint16_t lc[262] = {0}, dc[17] = {0};
        ll[0] = 5;
        for (unsigned i = 8; i < 252; i++) ll[i] = 8;
        for (unsigned i = 252; i < 256; i++) ll[i] = 9;
        ll[256] = 9; ll[257] = 9;
        for (unsigned i = 258; i < 262; i++) ll[i] = 10;
        for (unsigned i = 0; i < 15; i++) dl[i] = 4;
        dl[15] = 5; dl[16] = 5;
        build_canon_msb(ll, 262, lc);
        build_canon_msb(dl, 17, dc);

        TestBitWriter w = { stream, max_stream, 0, 0, 0 };
        put_dynamic_hdr_raw4(&w, ll, 262, dl, 17);
        size_t pos = 0;
        for (unsigned i = 0; i < 17000u; i++) {
            unsigned raw = (i * 73u + 19u) % 249u;
            uint8_t b = (raw == 0u) ? 0u : (uint8_t)(raw + 7u);
            tbw_put_huff_msb(&w, lc[b], ll[b]);
            exp[pos++] = b;
            if ((i & 63u) == 63u && pos >= 200u) {
                unsigned ml = 3u + ((i >> 6) % 5u);
                unsigned d = 1u + ((i >> 4) % 128u);
                tbw_put_huff_msb(&w, lc[257u + (ml - 3u)], ll[257u + (ml - 3u)]);
                put_dyn_dist(&w, dl, dc, d);
                for (unsigned k = 0; k < ml; k++) { exp[pos] = exp[pos - d]; pos++; }
            }
        }
        tbw_put_huff_msb(&w, lc[256u], ll[256u]);
        tbw_flush(&w);
        CHECK(pos >= 16384u && w.len >= 4096u);

        poison_ws(inf_ws, inf_ws_len);
        int64_t r = rhn_deflate_v2_decompress_ws(stream, w.len, out, pos, inf_ws, inf_ws_len);
        CHECK(r == (int64_t)pos && memcmp(out, exp, pos) == 0);
        // Tier 0: comp_max_bits=0, max_len=10 -> table_bits=10 (root 1024), zero compound entries,
        // and slots [1024..4096) untouched poison!
        WsEngineStats st = inspect_ws_compound12(inf_ws, 1024u);
        CHECK(st.c_lit2 == 0u && st.c_litlen == 0u && st.c_lit1 > 0u);
        CHECK(inf_ws[1024] == 0xDEADBEEFu && inf_ws[2048] == 0xDEADBEEFu);
    }

    // --- B. Adaptive Tier 1 (`p_comp12 = 144` in `[64, 256)` -> 11-bit compound + 12-bit subtable) ---
    {
        // Kraft sum (scale 4096): 4*128 (5b) + 4*64 (6b) + 204*16 (8b) + 6*8 (9b) + 2*4 (10b) + 2*2 (11b) + 4*1 (12b) = 4096.
        uint8_t ll[262] = {0}, dl[17] = {0};
        uint16_t lc[262] = {0}, dc[17] = {0};
        for (unsigned i = 0; i < 4; i++) ll[i] = 5;
        for (unsigned i = 4; i < 8; i++) ll[i] = 6;
        for (unsigned i = 8; i < 212; i++) ll[i] = 8;
        for (unsigned i = 212; i < 218; i++) ll[i] = 9;
        for (unsigned i = 218; i < 220; i++) ll[i] = 10;
        ll[256] = 11; ll[257] = 11;
        ll[258] = 12; ll[259] = 12; ll[260] = 12; ll[261] = 12;
        for (unsigned i = 0; i < 15; i++) dl[i] = 4;
        dl[15] = 5; dl[16] = 5;
        build_canon_msb(ll, 262, lc);
        build_canon_msb(dl, 17, dc);

        TestBitWriter w = { stream, max_stream, 0, 0, 0 };
        put_dynamic_hdr_raw4(&w, ll, 262, dl, 17);
        size_t pos = 0;
        for (unsigned i = 0; i < 14000u; i++) {
            uint8_t b = (i & 3u) ? (uint8_t)(i % 220u) : (uint8_t)(i & 3u);
            tbw_put_huff_msb(&w, lc[b], ll[b]);
            exp[pos++] = b;
            if ((i & 31u) == 31u && pos >= 200u) {
                // Exercises 11-bit root len (257) and 12-bit subtable lens (258..261).
                unsigned ml = 3u + ((i >> 5) % 5u);
                unsigned d = 1u + ((i >> 3) % 128u);
                tbw_put_huff_msb(&w, lc[257u + (ml - 3u)], ll[257u + (ml - 3u)]);
                put_dyn_dist(&w, dl, dc, d);
                for (unsigned k = 0; k < ml; k++) { exp[pos] = exp[pos - d]; pos++; }
            }
        }
        tbw_put_huff_msb(&w, lc[256u], ll[256u]);
        tbw_flush(&w);
        CHECK(pos >= 12000u && w.len >= 4096u);

        poison_ws(inf_ws, inf_ws_len);
        int64_t r = rhn_deflate_v2_decompress_ws(stream, w.len, out, pos, inf_ws, inf_ws_len);
        CHECK(r == (int64_t)pos && memcmp(out, exp, pos) == 0);
        // Tier 1: comp_max_bits=11 -> table_bits=11 (root 2048) with 2-lit compound entries in
        // [0..2048), tiny subtables near 2048, and upper half [2200..4096) untouched poison.
        WsEngineStats st = inspect_ws_compound12(inf_ws, 2048u);
        CHECK(st.c_lit2 > 0u && st.c_exc > 0u);
        CHECK(inf_ws[2200] == 0xDEADBEEFu && inf_ws[4095] == 0xDEADBEEFu);
    }

    // --- C. Dynamic RLE header: sym 16 (rep 3,4,5,6), sym 17 (rep 3,10), sym 18 (rep 11,138) ---
    {
        // 32 active 5-bit symbols (30 literals 0..29 + EOB 256 + len 257; Kraft = 32/32 = 1) + 1 dist code (1b):
        //   0..29   (30 x len 5): literal 5 + sym16 reps {3, 4, 5, 6, 6, 5}
        //   30..255 (226 x len 0): sym17(3), sym17(10), sym18(11), sym18(138), sym18(64)
        //   256, 257 = len 5; dist[0] = len 1 (total 259 lengths).
        uint8_t ll[258] = {0}, dl[1] = {1};
        uint16_t lc[258] = {0}, dc[1] = {0};
        for (unsigned i = 0; i < 30; i++) ll[i] = 5;
        ll[256] = 5; ll[257] = 5;
        build_canon_msb(ll, 258, lc);
        build_canon_msb(dl, 1, dc);

        uint8_t cl_len[19]; uint16_t cl_code[19];
        TestBitWriter w = { stream, max_stream, 0, 0, 0 };
        put_dynamic_precode_all19(&w, 258u, 1u, cl_len, cl_code);
        // 30 x '5' using explicit rep 3, 4, 5, 6
        tbw_put_huff_msb(&w, cl_code[5], cl_len[5]);
        static const unsigned r16[6] = {3, 4, 5, 6, 6, 5};
        for (int k = 0; k < 6; k++) {
            tbw_put_huff_msb(&w, cl_code[16], cl_len[16]);
            tbw_put_bits(&w, r16[k] - 3u, 2u);
        }
        // 226 x '0' using sym17(3), sym17(10), sym18(11), sym18(138), sym18(64)
        tbw_put_huff_msb(&w, cl_code[17], cl_len[17]); tbw_put_bits(&w, 3u - 3u, 3u);
        tbw_put_huff_msb(&w, cl_code[17], cl_len[17]); tbw_put_bits(&w, 10u - 3u, 3u);
        tbw_put_huff_msb(&w, cl_code[18], cl_len[18]); tbw_put_bits(&w, 11u - 11u, 7u);
        tbw_put_huff_msb(&w, cl_code[18], cl_len[18]); tbw_put_bits(&w, 138u - 11u, 7u);
        tbw_put_huff_msb(&w, cl_code[18], cl_len[18]); tbw_put_bits(&w, 64u - 11u, 7u);
        // syms 256, 257 = 5; dist[0] = 1
        tbw_put_huff_msb(&w, cl_code[5], cl_len[5]);
        tbw_put_huff_msb(&w, cl_code[5], cl_len[5]);
        tbw_put_huff_msb(&w, cl_code[1], cl_len[1]);

        size_t pos = 0;
        for (unsigned i = 0; i < 600u; i++) {
            uint8_t b = (uint8_t)(i % 30u);
            tbw_put_huff_msb(&w, lc[b], ll[b]);
            exp[pos++] = b;
            if ((i & 7u) == 7u) {
                tbw_put_huff_msb(&w, lc[257], ll[257]);
                tbw_put_huff_msb(&w, dc[0], dl[0]); // dist=1
                for (unsigned k = 0; k < 3u; k++) { exp[pos] = exp[pos - 1]; pos++; }
            }
        }
        tbw_put_huff_msb(&w, lc[256], ll[256]);
        tbw_flush(&w);

        poison_ws(inf_ws, inf_ws_len);
        int64_t r = rhn_deflate_v2_decompress_ws(stream, w.len, out, pos, inf_ws, inf_ws_len);
        CHECK(r == (int64_t)pos && memcmp(out, exp, pos) == 0);

        // Adversarial RLE rejection: sym16 at idx=0, overflows (by 2, 1, 18 via sym16/17/18), and truncated extra bits
        for (int bad = 0; bad < 5; bad++) {
            TestBitWriter bw = { stream, max_stream, 0, 0, 0 };
            put_dynamic_precode_all19(&bw, 257u, 1u, cl_len, cl_code); // total = 258
            if (bad == 0) {
                // sym16 at idx == 0 (no previous length)
                tbw_put_huff_msb(&bw, cl_code[16], cl_len[16]);
                tbw_put_bits(&bw, 0u, 2u);
            } else if (bad == 1) {
                // 253 zeros + 1 lit + sym16(6) = 260 > 258
                tbw_put_huff_msb(&bw, cl_code[18], cl_len[18]); tbw_put_bits(&bw, 138u - 11u, 7u);
                tbw_put_huff_msb(&bw, cl_code[18], cl_len[18]); tbw_put_bits(&bw, 115u - 11u, 7u);
                tbw_put_huff_msb(&bw, cl_code[1], cl_len[1]);
                tbw_put_huff_msb(&bw, cl_code[16], cl_len[16]); tbw_put_bits(&bw, 3u, 2u);
            } else if (bad == 2) {
                // 255 zeros + sym17(4) = 259 > 258
                tbw_put_huff_msb(&bw, cl_code[18], cl_len[18]); tbw_put_bits(&bw, 138u - 11u, 7u);
                tbw_put_huff_msb(&bw, cl_code[18], cl_len[18]); tbw_put_bits(&bw, 117u - 11u, 7u);
                tbw_put_huff_msb(&bw, cl_code[17], cl_len[17]); tbw_put_bits(&bw, 1u, 3u);
            } else if (bad == 3) {
                // 138 + 138 = 276 > 258
                tbw_put_huff_msb(&bw, cl_code[18], cl_len[18]); tbw_put_bits(&bw, 138u - 11u, 7u);
                tbw_put_huff_msb(&bw, cl_code[18], cl_len[18]); tbw_put_bits(&bw, 138u - 11u, 7u);
            } else {
                // Truncated mid-RLE sym18 (no 7 extra bits)
                tbw_put_huff_msb(&bw, cl_code[18], cl_len[18]);
            }
            tbw_flush(&bw);
            int64_t rb = rhn_deflate_v2_decompress_ws(stream, bw.len, out, 1024, inf_ws, inf_ws_len);
            CHECK(rb == -6); // ERR_INVALID_HUFFMAN_TREE
        }
    }

    // --- D. All 15 code lengths (1..15, kBitRev8 + 15-bit subtable) + copy_match_rep16_tail (dist=1..15, len=65,258) ---
    {
        // Exact Kraft: 1@1 + 1@2 + ... + 1@14 + 2@15 = 1.0
        uint8_t ll[286] = {0}, dl[16] = {0};
        uint16_t lc[286] = {0}, dc[16] = {0};
        for (unsigned k = 0; k < 12; k++) ll['A' + k] = (uint8_t)(k + 1u); // lengths 1..12
        ll[256] = 13; // EOB at 13 bits (12b root -> 15b subtable!)
        ll[276] = 14; // len 59..66 (ex=3) at 14 bits
        ll[285] = 15; // len 258 (ex=0) at 15 bits
        ll['Z'] = 15; // literal 'Z' at 15 bits
        for (unsigned i = 0; i < 16; i++) dl[i] = 4; // dist 1..256
        build_canon_msb(ll, 286, lc);
        build_canon_msb(dl, 16, dc);

        TestBitWriter w = { stream, max_stream, 0, 0, 0 };
        put_dynamic_hdr_raw4(&w, ll, 286, dl, 16);
        size_t pos = 0;
        // Emit all 13 literals (lengths 1..12 and 15) repeatedly past 32 KiB (checked + unchecked!)
        while (pos < 34000u) {
            for (unsigned k = 0; k < 12; k++) {
                uint8_t b = (uint8_t)('A' + k);
                tbw_put_huff_msb(&w, lc[b], ll[b]);
                exp[pos++] = b;
            }
            tbw_put_huff_msb(&w, lc['Z'], ll['Z']);
            exp[pos++] = 'Z';
        }
        // Trigger copy_match_rep16_tail on EVERY short distance d=1..15 for BOTH len=65 and len=258!
        for (unsigned d = 1u; d <= 15u; d++) {
            // len 65 = sym 276 (base 59) + 6 (3 extra bits)
            tbw_put_huff_msb(&w, lc[276], ll[276]);
            tbw_put_bits(&w, 6u, 3u);
            put_dyn_dist(&w, dl, dc, d);
            for (unsigned k = 0; k < 65u; k++) { exp[pos] = exp[pos - d]; pos++; }
            // len 258 = sym 285
            tbw_put_huff_msb(&w, lc[285], ll[285]);
            put_dyn_dist(&w, dl, dc, d);
            for (unsigned k = 0; k < 258u; k++) { exp[pos] = exp[pos - d]; pos++; }
        }
        for (unsigned k = 0; k < 400u; k++) {
            tbw_put_huff_msb(&w, lc['A'], ll['A']);
            exp[pos++] = 'A';
        }
        tbw_put_huff_msb(&w, lc[256], ll[256]);
        tbw_flush(&w);

        poison_ws(inf_ws, inf_ws_len);
        int64_t r = rhn_deflate_v2_decompress_ws(stream, w.len, out, pos, inf_ws, inf_ws_len);
        CHECK(r == (int64_t)pos && memcmp(out, exp, pos) == 0);
        // Directly observe Tier 2 (12-bit compound root occupying upper half [2048..4096)).
        WsEngineStats st12 = inspect_ws_compound12(inf_ws + 2048, 2048u);
        CHECK(st12.c_lit2 > 0u && inf_ws[4095] != 0xDEADBEEFu);
    }

    // --- E. 12-bit compound preload boundary (`bitcnt == 31..32` before 8-bit dist=29 + 13 extra = 21b) ---
    // Ensures `bitcnt < 33` refills before consuming 21 distance bits so all 12 bits of the
    // preloaded next symbol ('Z' = 0xFFF, differing from 'Y' = 0x7FF in bit 11 and from EOB in
    // bit 10) remain valid; skipping refill at bitcnt <= 31 leaves <= 11 valid bits.
    {
        uint8_t ll[259] = {0}, dl[30] = {0};
        uint16_t lc[259] = {0}, dc[30] = {0};
        // Kraft sum (scale 4096): 1..7b on 'A'..'G' + 8b (len3) + 9b ('H') + 10b (len4) + 11b (EOB) + 2x12b ('Y','Z') = 4096.
        for (unsigned k = 0; k < 7u; k++) ll['A' + k] = (uint8_t)(k + 1u);
        ll[257] = 8; ll['H'] = 9; ll[258] = 10; ll[256] = 11;
        ll['Y'] = 12; ll['Z'] = 12;
        // 30 distance codes all <= 8 bits (no dist subtable), with code 29 (dist=24577..32768, 13 extra) at 8 bits.
        // Kraft sum (scale 256): 12*16 (4b) + 15*4 (6b) + 1*2 (7b) + 2*1 (8b) = 256.
        for (unsigned i = 0; i < 12; i++) dl[i] = 4;
        for (unsigned i = 12; i < 27; i++) dl[i] = 6;
        dl[27] = 7; dl[28] = 8; dl[29] = 8;
        build_canon_msb(ll, 259, lc);
        build_canon_msb(dl, 30, dc);

        TestBitWriter w = { stream, max_stream, 0, 0, 0 };
        put_dynamic_hdr_raw4(&w, ll, 259, dl, 30);
        size_t pos = 0;
        // Fill > 32,768 bytes so unchecked fastloop runs and dist=32,768 is valid.
        const uint8_t init_syms[8] = {'A','B','C','D','E','F','G','H'};
        while (pos < 33000u) {
            uint8_t b = init_syms[pos & 7u];
            tbw_put_huff_msb(&w, lc[b], ll[b]);
            exp[pos++] = b;
        }
        // Sweep all bit alignments mod 8 across 32-bit (12+12+8 -> bitcnt=31 from 63, 11 valid bits
        // if refill skipped -> 'Z' 0xFFF truncates to 'Y' 0x7FF) and 31-bit (12+9+10 -> bitcnt=32)
        // pre-distance sequences; three trailing 'Z' literals after each match flush the 3-literal
        // refill so the next match always begins a fresh loop iteration.
        for (unsigned phase = 0; phase < 16u; phase++) {
            for (unsigned p = 0; p < phase; p++) {
                tbw_put_huff_msb(&w, lc['A'], ll['A']);
                exp[pos++] = 'A';
            }
            for (unsigned rep = 0; rep < 8u; rep++) {
                // 32 bits before dist: 'Z' (12b) + 'Z' (12b) + len3 (8b) -> hits bitcnt == 31 from 63.
                tbw_put_huff_msb(&w, lc['Z'], ll['Z']); exp[pos++] = 'Z';
                tbw_put_huff_msb(&w, lc['Z'], ll['Z']); exp[pos++] = 'Z';
                tbw_put_huff_msb(&w, lc[257], ll[257]); // len 3 (8 bits)
                put_dyn_dist(&w, dl, dc, 32768u);       // code 29: 8 + 13 = 21 bits
                for (unsigned k = 0; k < 3u; k++) { exp[pos] = exp[pos - 32768u]; pos++; }
                tbw_put_huff_msb(&w, lc['Z'], ll['Z']); exp[pos++] = 'Z';
                tbw_put_huff_msb(&w, lc['Z'], ll['Z']); exp[pos++] = 'Z';
                tbw_put_huff_msb(&w, lc['Z'], ll['Z']); exp[pos++] = 'Z';

                // 31 bits before dist: 'Z' (12b) + 'H' (9b) + len4 (10b) -> hits bitcnt == 32 from 63.
                tbw_put_huff_msb(&w, lc['Z'], ll['Z']); exp[pos++] = 'Z';
                tbw_put_huff_msb(&w, lc['H'], ll['H']); exp[pos++] = 'H';
                tbw_put_huff_msb(&w, lc[258], ll[258]); // len 4 (10 bits)
                put_dyn_dist(&w, dl, dc, 32768u);       // code 29: 8 + 13 = 21 bits
                for (unsigned k = 0; k < 4u; k++) { exp[pos] = exp[pos - 32768u]; pos++; }
                tbw_put_huff_msb(&w, lc['Z'], ll['Z']); exp[pos++] = 'Z';
                tbw_put_huff_msb(&w, lc['Z'], ll['Z']); exp[pos++] = 'Z';
                tbw_put_huff_msb(&w, lc['Z'], ll['Z']); exp[pos++] = 'Z';
            }
        }
        for (unsigned k = 0; k < 512u; k++) {
            tbw_put_huff_msb(&w, lc['A'], ll['A']);
            exp[pos++] = 'A';
        }
        tbw_put_huff_msb(&w, lc[256], ll[256]);
        tbw_flush(&w);

        poison_ws(inf_ws, inf_ws_len);
        int64_t r = rhn_deflate_v2_decompress_ws(stream, w.len, out, pos, inf_ws, inf_ws_len);
        CHECK(r == (int64_t)pos && memcmp(out, exp, pos) == 0);
        WsEngineStats st12 = inspect_ws_compound12(inf_ws + 2048, 2048u);
        CHECK(st12.c_lit2 > 0u && inf_ws[4095] != 0xDEADBEEFu);
    }

    // --- F. 15-bit distance-subtable refill boundary (`bitcnt < 40` before 15b dist=29 + 13 extra = 28b) ---
    // Exercises the distance-subtable refill guard at `bitcnt` in 31..39 so skipping `< 40` leaves
    // <= 11 valid bits for the 12-bit preloaded 'Z' (0xFFF vs 'Y' 0x7FF) and fails verification.
    {
        uint8_t ll[259] = {0}, dl[30] = {0};
        uint16_t lc[259] = {0}, dc[30] = {0};
        for (unsigned k = 0; k < 7u; k++) ll['A' + k] = (uint8_t)(k + 1u);
        ll[257] = 8; ll['H'] = 9; ll[258] = 10; ll[256] = 11;
        ll['Y'] = 12; ll['Z'] = 12;
        // Exact Kraft (scale 32768): 1@1 + 1@2 + ... + 1@14 + 2@15 (syms 28, 29 in 7-bit subtable).
        for (unsigned i = 0; i < 14; i++) dl[i] = (uint8_t)(i + 1u);
        dl[28] = 15; dl[29] = 15;
        build_canon_msb(ll, 259, lc);
        build_canon_msb(dl, 30, dc);

        TestBitWriter w = { stream, max_stream, 0, 0, 0 };
        put_dynamic_hdr_raw4(&w, ll, 259, dl, 30);
        size_t pos = 0;
        const uint8_t init_syms[8] = {'A','B','C','D','E','F','G','H'};
        while (pos < 33000u) {
            uint8_t b = init_syms[pos & 7u];
            tbw_put_huff_msb(&w, lc[b], ll[b]);
            exp[pos++] = b;
        }
        for (unsigned phase = 0; phase < 16u; phase++) {
            for (unsigned p = 0; p < phase; p++) {
                tbw_put_huff_msb(&w, lc['A'], ll['A']);
                exp[pos++] = 'A';
            }
            for (unsigned rep = 0; rep < 8u; rep++) {
                // 32 bits before 15+13=28-bit subtable distance -> bitcnt in 31..39
                tbw_put_huff_msb(&w, lc['Z'], ll['Z']); exp[pos++] = 'Z';
                tbw_put_huff_msb(&w, lc['Z'], ll['Z']); exp[pos++] = 'Z';
                tbw_put_huff_msb(&w, lc[257], ll[257]);
                put_dyn_dist(&w, dl, dc, 32768u);
                for (unsigned k = 0; k < 3u; k++) { exp[pos] = exp[pos - 32768u]; pos++; }
                tbw_put_huff_msb(&w, lc['Z'], ll['Z']); exp[pos++] = 'Z';
                tbw_put_huff_msb(&w, lc['Z'], ll['Z']); exp[pos++] = 'Z';
                tbw_put_huff_msb(&w, lc['Z'], ll['Z']); exp[pos++] = 'Z';

                // 25 bits before 15+13=28-bit subtable distance -> bitcnt=38 from 63 (39 real bits < 40)
                tbw_put_huff_msb(&w, lc['Z'], ll['Z']); exp[pos++] = 'Z';
                tbw_put_huff_msb(&w, lc['E'], ll['E']); exp[pos++] = 'E';
                tbw_put_huff_msb(&w, lc[257], ll[257]);
                put_dyn_dist(&w, dl, dc, 32768u);
                for (unsigned k = 0; k < 3u; k++) { exp[pos] = exp[pos - 32768u]; pos++; }
                tbw_put_huff_msb(&w, lc['Z'], ll['Z']); exp[pos++] = 'Z';
                tbw_put_huff_msb(&w, lc['Z'], ll['Z']); exp[pos++] = 'Z';
                tbw_put_huff_msb(&w, lc['Z'], ll['Z']); exp[pos++] = 'Z';
            }
        }
        for (unsigned k = 0; k < 512u; k++) {
            tbw_put_huff_msb(&w, lc['A'], ll['A']);
            exp[pos++] = 'A';
        }
        tbw_put_huff_msb(&w, lc[256], ll[256]);
        tbw_flush(&w);

        poison_ws(inf_ws, inf_ws_len);
        int64_t r = rhn_deflate_v2_decompress_ws(stream, w.len, out, pos, inf_ws, inf_ws_len);
        CHECK(r == (int64_t)pos && memcmp(out, exp, pos) == 0);
        WsEngineStats st12 = inspect_ws_compound12(inf_ws + 2048, 2048u);
        CHECK(st12.c_lit2 > 0u && inf_ws[4095] != 0xDEADBEEFu);
    }

    free(out);
    free(exp);
    free(stream);
    printf("  [PASS] inflate_v2 adaptive 3-tier (0/11/12b), RLE syms 16/17/18 + rejection, 15-bit subtable, bitcnt=31/32 & <40 preload & rep16_tail\n");
}

// Exercises Deflate v2 Huffman radix-sort regimes (n<=32 insertion, n>32 1/2/3-pass radix including
// max_fc>=65536, depth-limit Kraft repair), L6 specialized core (fast4 max_lit_b<=12 AND >12 fallback,
// mixed literal runs, litrun>=16384 && pos-block_start>=262144 block flush, and tight dst boundary).
static void test_deflate_v2_huffman_and_l6_paths(uint32_t *inf_ws, size_t inf_ws_len,
                                                 uint32_t *def_ws, size_t def_ws_len) {
    // 1. Small alphabet (n<=32 -> insertion sort), skewed >12-bit litlen codes (fast4==false),
    //    3-pass radix sort (n>32 && max_fc>=65536), and Kraft depth-limit repair (overflow>0).
    {
        const size_t n = 200000;
        uint8_t *src = (uint8_t *)malloc(n);
        size_t bound = rhn_zlib_v2_compress_bound(n);
        uint8_t *comp = (uint8_t *)malloc(bound);
        uint8_t *dec = (uint8_t *)malloc(n + 64);
        CHECK(src && comp && dec);

        // (a) Small 16-symbol alphabet (n <= 32 insertion sort)
        for (size_t i = 0; i < 32768; i++) src[i] = (uint8_t)('a' + ((i * 13u + (i >> 4)) & 15u));
        int64_t c1 = rhn_zlib_v2_compress_ws(src, 32768, comp, bound, 6, def_ws, def_ws_len);
        CHECK(c1 > 6);
        uLongf z1 = (uLongf)(n + 64);
        CHECK(uncompress(dec, &z1, comp, (uLong)c1) == Z_OK && z1 == 32768 && memcmp(dec, src, 32768) == 0);
        CHECK(rhn_zlib_v2_decompress_ws(comp, (size_t)c1, dec, 32768, inf_ws, inf_ws_len) == 32768 && memcmp(dec, src, 32768) == 0);

        // (b) Skewed 14..15-bit literal codes (`max_lit_b == 15 > 12` -> non-fast4 3-literal loop):
        //     50,000 zero-3-gram-repeat triples [0xFF, i%231, (i/231)%231] (150,000 B < 262,144 B,
        //     zero LZ77 matches within 32 KiB) plus 24 rare bytes 231..254 (freq = 1 -> 14..15-bit codes)
        //     placed contiguously at the start of the block so consecutive 4-byte groups of 15-bit
        //     literals hit b4 >= 64 and corrupt the stream if fast4 is wrongly enabled.
        {
            size_t sp = 0;
            for (unsigned r = 231u; r < 255u; r++) src[sp++] = (uint8_t)r;
            for (size_t i = 0; i < 50000u; i++) {
                src[sp++] = 0xFFu;
                src[sp++] = (uint8_t)(i % 231u);
                src[sp++] = (uint8_t)((i / 231u) % 231u);
            }
            int64_t cs = rhn_zlib_v2_compress_ws(src, sp, comp, bound, 6, def_ws, def_ws_len);
            CHECK(cs > 6 && cs < (int64_t)(sp - 10000u));
            uLongf zs = (uLongf)(n + 64);
            CHECK(uncompress(dec, &zs, comp, (uLong)cs) == Z_OK && zs == sp && memcmp(dec, src, sp) == 0);
            CHECK(rhn_zlib_v2_decompress_ws(comp, (size_t)cs, dec, sp, inf_ws, inf_ws_len) == (int64_t)sp && memcmp(dec, src, sp) == 0);
        }

        // (b2) 3-pass radix sort (`n > 32` and `max_fc >= 65536` in one single L6 block):
        //      65,537 3-byte records [0xFF, i%251, (i/251)%251] (196,611 B < 262,144 B) have zero
        //      3-gram repeats within 32 KiB, so freq[0xFF] == 65,537 (0x10001; low 16 bits == 1).
        //      Skipping radix pass 3 mis-sorts 0xFF below all 251 symbols and inflates size to ~196 KB.
        {
            const size_t rn = 65537u * 3u;
            for (size_t i = 0; i < 65537u; i++) {
                src[i * 3u + 0u] = 0xFFu;
                src[i * 3u + 1u] = (uint8_t)(i % 251u);
                src[i * 3u + 2u] = (uint8_t)((i / 251u) % 251u);
            }
            int64_t c2 = rhn_zlib_v2_compress_ws(src, rn, comp, bound, 6, def_ws, def_ws_len);
            CHECK(c2 > 6 && c2 < 185000);
            uLongf z2 = (uLongf)(n + 64);
            CHECK(uncompress(dec, &z2, comp, (uLong)c2) == Z_OK && z2 == rn && memcmp(dec, src, rn) == 0);
            CHECK(rhn_zlib_v2_decompress_ws(comp, (size_t)c2, dec, rn, inf_ws, inf_ws_len) == (int64_t)rn && memcmp(dec, src, rn) == 0);
        }

        // (b3) Kraft depth-limit repair (`overflow > 0` for `max_bits = 15`):
        //      7,400 zero-3-gram-collision triples over 3 disjoint 37-byte ranges in 144..254
        //      (all 9-bit in fixed Huffman) plus 11 spliced Fibonacci symbols (counts 1..144)
        //      yield unconstrained Huffman depth 16 > 15 (overflow = 2) with zero LZ77 matches.
        //      Skipping Kraft repair fails Kraft completeness and falls back to stored (> p).
        {
            static const unsigned kFib[11] = {1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144};
            uint8_t fib_syms[375];
            size_t fn = 0;
            for (unsigned s = 0; s < 11u; s++) {
                for (unsigned k = 0; k < kFib[s]; k++) fib_syms[fn++] = (uint8_t)s;
            }
            size_t p = 0, fi = 0;
            for (size_t i = 0; i < 7400u; i++) {
                unsigned a = (unsigned)(i % 37u);
                unsigned b = (unsigned)((i / 37u) % 37u);
                unsigned c = (unsigned)(((i / 1369u) + a * 5u + b * 13u) % 37u);
                src[p++] = (uint8_t)(144u + a);
                src[p++] = (uint8_t)(181u + b);
                src[p++] = (uint8_t)(218u + c);
                if (fi < fn && (i % 19u) == 0u) {
                    src[p++] = fib_syms[fi++];
                }
            }
            CHECK(fi == fn);
            int64_t ck = rhn_zlib_v2_compress_ws(src, p, comp, bound, 6, def_ws, def_ws_len);
            // Must emit a valid repaired dynamic Huffman block (< p - 1500), not stored/fixed (> p).
            CHECK(ck > 6 && ck < (int64_t)(p - 1500u));
            uLongf zk = (uLongf)(n + 64);
            CHECK(uncompress(dec, &zk, comp, (uLong)ck) == Z_OK && zk == p && memcmp(dec, src, p) == 0);
            CHECK(rhn_zlib_v2_decompress_ws(comp, (size_t)ck, dec, p, inf_ws, inf_ws_len) == (int64_t)p && memcmp(dec, src, p) == 0);
        }

        // (c) Uniform 256-byte fast4 (max_lit_b <= 12) + mixed literal/match cadence and tight dst checks
        size_t p = 0;
        for (unsigned i = 0; i < 1024 && p < n; i++) src[p++] = (uint8_t)((i * 37u + 11u) & 255u);
        static const unsigned kLitRuns[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 64};
        for (unsigned rep = 0; rep < 300 && p + 256 < n; rep++) {
            unsigned lr = kLitRuns[rep % (sizeof(kLitRuns) / sizeof(kLitRuns[0]))];
            for (unsigned k = 0; k < lr; k++) src[p++] = (uint8_t)((rep * 53u + k * 29u + 7u) & 255u);
            unsigned mlen = 4u + (rep % 20u);
            unsigned dist = 16u + ((rep * 31u) % 900u);
            for (unsigned k = 0; k < mlen; k++) { src[p] = src[p - dist]; p++; }
        }
        int64_t c3 = rhn_zlib_v2_compress_ws(src, p, comp, bound, 6, def_ws, def_ws_len);
        CHECK(c3 > 6);
        uLongf z3 = (uLongf)(n + 64);
        CHECK(uncompress(dec, &z3, comp, (uLong)c3) == Z_OK && z3 == p && memcmp(dec, src, p) == 0);
        CHECK(rhn_zlib_v2_decompress_ws(comp, (size_t)c3, dec, p, inf_ws, inf_ws_len) == (int64_t)p && memcmp(dec, src, p) == 0);

        // Tight dst buffer boundary on L6: exact c3 succeeds, c3 - 1 fails with ERR_OUTPUT_TOO_SMALL (-1)
        uint8_t *tight = (uint8_t *)malloc((size_t)c3 + 32u);
        CHECK(tight != NULL);
        memset(tight, 0xEE, (size_t)c3 + 32u);
        int64_t c3_ok = rhn_zlib_v2_compress_ws(src, p, tight, (size_t)c3, 6, def_ws, def_ws_len);
        CHECK(c3_ok == c3 && memcmp(tight, comp, (size_t)c3) == 0);
        for (size_t k = 0; k < 32u; k++) CHECK(tight[(size_t)c3 + k] == 0xEEu);
        memset(tight, 0xCC, (size_t)c3 + 32u);
        int64_t c3_short = rhn_zlib_v2_compress_ws(src, p, tight, (size_t)c3 - 1u, 6, def_ws, def_ws_len);
        CHECK(c3_short == -1);
        for (size_t k = (size_t)c3 - 1u; k < (size_t)c3 + 32u; k++) CHECK(tight[k] == 0xCCu);
        free(tight);

        free(dec);
        free(comp);
        free(src);
    }

    // 2. 300,000-byte zero-3-gram-repeat prefix followed by DNA + random regimes:
    //    Zero LZ77 matches across 300,000 bytes trigger `litrun >= 16384 && pos - block_start >= 262144`,
    //    verified directly by asserting the first DEFLATE block terminates at byte 262,144 via Z_BLOCK.
    {
        const size_t n = 380000;
        uint8_t *src = (uint8_t *)malloc(n);
        size_t bound = rhn_zlib_v2_compress_bound(n);
        uint8_t *comp = (uint8_t *)malloc(bound);
        uint8_t *dec = (uint8_t *)malloc(n + 64);
        CHECK(src && comp && dec);
        for (size_t i = 0; i < 100000u; i++) {
            unsigned a = (unsigned)(i % 83u);
            unsigned b = (unsigned)((i / 83u) % 83u);
            unsigned c = (unsigned)(((i / 6889u) + b * 3u) % 83u);
            src[i * 3u + 0u] = (uint8_t)a;
            src[i * 3u + 1u] = (uint8_t)(85u + b);
            src[i * 3u + 2u] = (uint8_t)(170u + c);
        }
        for (size_t i = 300000u; i < 340000u; i++) src[i] = (uint8_t)("ACGT"[(i * 7u + (i >> 6)) & 3u]);
        for (size_t i = 340000u; i < n; i++) src[i] = (uint8_t)xrand();
        int64_t c = rhn_zlib_v2_compress_ws(src, n, comp, bound, 6, def_ws, def_ws_len);
        CHECK(c > 6);
        // Observe the exact first-block boundary at 262,144 bytes using system zlib Z_BLOCK.
        z_stream zs;
        memset(&zs, 0, sizeof(zs));
        CHECK(inflateInit(&zs) == Z_OK);
        zs.next_in = comp;
        zs.avail_in = (uInt)c;
        zs.next_out = dec;
        zs.avail_out = (uInt)n;
        CHECK(inflate(&zs, Z_BLOCK) == Z_OK);
        if (zs.total_out == 0) {
            CHECK(inflate(&zs, Z_BLOCK) == Z_OK);
        }
        CHECK(zs.total_out == 262144u);
        inflateEnd(&zs);
        uLongf z = (uLongf)(n + 64);
        CHECK(uncompress(dec, &z, comp, (uLong)c) == Z_OK && z == n && memcmp(dec, src, n) == 0);
        CHECK(rhn_zlib_v2_decompress_ws(comp, (size_t)c, dec, n, inf_ws, inf_ws_len) == (int64_t)n && memcmp(dec, src, n) == 0);
        free(dec);
        free(comp);
        free(src);
    }
    printf("  [PASS] deflate_v2 Huffman radix(1/2/3-pass)+Kraft repair, L6 fast4/slow-lit, litrun>=16384/262144 & tight dst\n");
}

int main(int argc, char **argv) {
    printf("=== Pure-Rhenium Zlib v2 Cross-Verification ===\n");
    size_t inf_ws_len = rhn_zlib_v2_inflate_workspace_u32_len(0);
    size_t def_ws_len = rhn_zlib_v2_deflate_workspace_u32_len(0);
    uint32_t *inf_ws = (uint32_t *)malloc(inf_ws_len * sizeof(uint32_t));
    uint32_t *def_ws = (uint32_t *)malloc(def_ws_len * sizeof(uint32_t));
    CHECK(inf_ws != NULL && def_ws != NULL);

    uint8_t dummy = 0;
    verify_payload("empty (0B)", &dummy, 0, inf_ws, inf_ws_len, def_ws, def_ws_len);
    const uint8_t one[1] = {42};
    verify_payload("single byte (1B)", one, 1, inf_ws, inf_ws_len, def_ws, def_ws_len);
    const uint8_t three[3] = {'A', 'A', 'A'};
    verify_payload("three bytes (3B)", three, 3, inf_ws, inf_ws_len, def_ws, def_ws_len);

    uint8_t *rle = (uint8_t *)malloc(100000);
    CHECK(rle != NULL);
    memset(rle, 'A', 100000);
    verify_payload("RLE 'A' x 100K", rle, 100000, inf_ws, inf_ws_len, def_ws, def_ws_len);
    for (size_t i = 0; i < 100000; i++) rle[i] = (uint8_t)((i % 7) * 31 + 17);
    verify_payload("period-7 x 100K", rle, 100000, inf_ws, inf_ws_len, def_ws, def_ws_len);
    free(rle);

    size_t mix_len = 256 * 1024;
    uint8_t *mix = (uint8_t *)malloc(mix_len);
    CHECK(mix != NULL);
    for (size_t i = 0; i < mix_len; i++) {
        mix[i] = (i % 1024 < 700) ? (uint8_t)((i / 1024 + (i % 16)) & 3) : (uint8_t)xrand();
    }
    verify_payload("PNG-like mixed 256K", mix, mix_len, inf_ws, inf_ws_len, def_ws, def_ws_len);
    free(mix);

    size_t rand_len = 200 * 1024;
    uint8_t *rbuf = (uint8_t *)malloc(rand_len);
    CHECK(rbuf != NULL);
    for (size_t i = 0; i < rand_len; i++) rbuf[i] = (uint8_t)xrand();
    verify_payload("incompressible 200K", rbuf, rand_len, inf_ws, inf_ws_len, def_ws, def_ws_len);
    free(rbuf);

    test_adversarial_v2(inf_ws, inf_ws_len);
    test_256mib_and_stored_selection_regressions(inf_ws, inf_ws_len, def_ws, def_ws_len);
    test_rfc1951_hdist_and_rfc1950_cinfo_regressions(inf_ws, inf_ws_len);
    test_match_copy_matrix_v2(inf_ws, inf_ws_len);
    test_inflate_engines_and_cinfo_v2(inf_ws, inf_ws_len);
    test_inflate_adaptive_tiers_rle_and_15bit_v2(inf_ws, inf_ws_len);
    test_adler32_v2_boundaries(inf_ws, inf_ws_len, def_ws, def_ws_len);
    test_deflate_v2_all_levels_multirebase(inf_ws, inf_ws_len, def_ws, def_ws_len);
    test_deflate_v2_huffman_and_l6_paths(inf_ws, inf_ws_len, def_ws, def_ws_len);

    // Optional large file args (e.g. Silesia mozilla 51.2 MB, webster 41.5 MB!)
    for (int i = 1; i < argc; i++) {
        verify_large_file(argv[i], inf_ws, inf_ws_len, def_ws, def_ws_len);
    }

    free(def_ws);
    free(inf_ws);
    printf("=== ALL ZLIB V2 CROSS-VERIFICATION TESTS PASSED ===\n");
    return 0;
}
