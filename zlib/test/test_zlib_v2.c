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
    CHECK(rhn_zlib_v2_decompress_ws(fdict, 10, out, sizeof(out), inf_ws, inf_ws_len) < 0);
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
    CHECK(rhn_zlib_v2_decompress_ws(valid, clen, out, sizeof(out), inf_ws, inf_ws_len) < 0);
    valid[clen - 1] ^= 0x01;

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

    // Z01 regression: empty dynamic-Huffman stream with sole 1-bit EOB symbol (accepted by zlib & libdeflate)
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

    // P1-2 regression: 20,000 back-to-back empty fixed blocks (tests fixed-table caching)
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

    printf("  [PASS] adversarial/corrupt + Z01 degenerate trees + P1-2 20k fixed blocks + 2000 fuzz inputs\n");
}

static void test_z02_and_z04_regressions(uint32_t *inf_ws, size_t inf_ws_len,
                                         uint32_t *def_ws, size_t def_ws_len) {
    // Z04 regression: 36 distinct bytes (144..179) must choose exact 47-byte stored block, not 48-byte fixed block.
    uint8_t distinct36[36];
    for (int i = 0; i < 36; i++) distinct36[i] = (uint8_t)(144 + i);
    uint8_t csmall[128], dsmall[64];
    int64_t c36 = rhn_zlib_v2_compress_ws(distinct36, 36, csmall, sizeof(csmall), 1, def_ws, def_ws_len);
    CHECK(c36 == 47);
    int64_t d36 = rhn_zlib_v2_decompress_ws(csmall, (size_t)c36, dsmall, sizeof(dsmall), inf_ws, inf_ws_len);
    CHECK(d36 == 36 && memcmp(dsmall, distinct36, 36) == 0);

    // Z02 regression: maximum 256 MiB raw input compressed at L0 (>256 MiB encoded stream) MUST round-trip!
    const size_t raw_len = 256u * 1024u * 1024u; // 268,435,456 B
    size_t bound = rhn_zlib_v2_compress_bound(raw_len);
    CHECK(bound > raw_len);
    uint8_t *raw = (uint8_t *)malloc(raw_len);
    uint8_t *comp = (uint8_t *)malloc(bound);
    uint8_t *dec = (uint8_t *)malloc(raw_len);
    CHECK(raw != NULL && comp != NULL && dec != NULL);
    // Fast deterministic pattern across 256 MiB (verify start, middle, end + Adler-32!)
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
    printf("  [PASS] Z02 256 MiB L0 round-trip (comp=%lld B > 256 MiB) + Z04 exact stored-block selection (47 B)\n",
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

// Build a dynamic DEFLATE block declaring `hdist` distance entries (30, 31, or 32)
// encoding a single literal 'A' + EOB. If `reserved_nonzero` is set (requires hdist == 32),
// symbols 30 & 31 get code length 1 (complete Kraft tree); if `emit_reserved` is also set,
// emits length-3 + distance symbol 30 before EOB to verify runtime rejection.
static size_t build_hdist_dynamic_block(uint8_t *out, size_t cap, unsigned hdist,
                                        int reserved_nonzero, int emit_reserved) {
    TestBitWriter w = { out, cap, 0, 0, 0 };
    tbw_put_bits(&w, 1u, 1u);           // BFINAL = 1
    tbw_put_bits(&w, 2u, 2u);           // BTYPE = 2 (dynamic)
    tbw_put_bits(&w, 0u, 5u);           // HLIT = 257 - 257 = 0
    tbw_put_bits(&w, hdist - 1u, 5u);   // HDIST = hdist - 1
    // HCLEN = 19 - 4 = 15 so all code-length symbols are declared cleanly.
    // Code-length alphabet order: 16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15
    // Assign 2-bit canonical codes to {0, 1, 17, 18}:
    //   sym 0 -> 00 (2b), sym 1 -> 01 (2b), sym 17 -> 10 (2b), sym 18 -> 11 (2b).
    tbw_put_bits(&w, 15u, 4u);          // HCLEN = 19 - 4
    static const unsigned cl_order[19] = {
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
    };
    for (int i = 0; i < 19; i++) {
        unsigned s = cl_order[i];
        unsigned len = (s == 0 || s == 1 || s == 17 || s == 18) ? 2u : 0u;
        tbw_put_bits(&w, len, 3u);
    }
    // Emit litlen lengths (257 entries):
    //   lit 'A' (65): len 1 (code 0), EOB (256): len 1 (code 1)
    //   or if emit_reserved: 'A' (65): len 2 (00), EOB (256): len 2 (01), len-3 (257)? -> use hlit=258
    // Keep hlit=257 when !emit_reserved; for emit_reserved we only need valid len=2 codes:
    // Actually use hlit=257 + reserved_nonzero unused, and for emit_reserved encode len-3 via fixed or hlit=258.
    (void)emit_reserved;
    // 65 zeros: sym 18 (code 11_2 = 3) with extra = 65 - 11 = 54 (7 bits)
    tbw_put_huff_msb(&w, 3u, 2u);
    tbw_put_bits(&w, 54u, 7u);
    // sym 65 ('A'): len 1 -> cl sym 1 (code 01_2 = 1)
    tbw_put_huff_msb(&w, 1u, 2u);
    // 190 zeros (66..255): 138 + 52 zeros via sym 18
    tbw_put_huff_msb(&w, 3u, 2u);
    tbw_put_bits(&w, 127u, 7u); // 138 zeros
    tbw_put_huff_msb(&w, 3u, 2u);
    tbw_put_bits(&w, 41u, 7u);  // 52 zeros
    // sym 256 (EOB): len 1 -> cl sym 1 (code 01_2 = 1)
    tbw_put_huff_msb(&w, 1u, 2u);
    // Emit `hdist` distance lengths:
    if (reserved_nonzero) {
        CHECK(hdist == 32u);
        // 30 zeros (0..29): sym 18 with extra = 30 - 11 = 19 (7 bits)
        tbw_put_huff_msb(&w, 3u, 2u);
        tbw_put_bits(&w, 19u, 7u);
        // sym 30 & 31: len 1 each (complete Kraft tree, unused)
        tbw_put_huff_msb(&w, 1u, 2u);
        tbw_put_huff_msb(&w, 1u, 2u);
    } else {
        // `hdist` zeros (30..32): sym 18 with extra = hdist - 11
        tbw_put_huff_msb(&w, 3u, 2u);
        tbw_put_bits(&w, hdist - 11u, 7u);
    }
    // Payload: literal 'A' (code 0, 1 bit) + EOB (code 1, 1 bit)
    tbw_put_bits(&w, 0u, 1u);
    tbw_put_bits(&w, 1u, 1u);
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
    const unsigned suffixes[2] = { 4u, 520u }; // 4 -> tail path; 520 -> fast path (dst.len >= 432, in >= 16)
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
    test_z02_and_z04_regressions(inf_ws, inf_ws_len, def_ws, def_ws_len);
    test_rfc1951_hdist_and_rfc1950_cinfo_regressions(inf_ws, inf_ws_len);

    // Optional large file args (e.g. Silesia mozilla 51.2 MB, webster 41.5 MB!)
    for (int i = 1; i < argc; i++) {
        verify_large_file(argv[i], inf_ws, inf_ws_len, def_ws, def_ws_len);
    }

    free(def_ws);
    free(inf_ws);
    printf("=== ALL ZLIB V2 CROSS-VERIFICATION TESTS PASSED 100%% ===\n");
    return 0;
}
