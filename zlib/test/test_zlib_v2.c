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

// Exhaustive match-copy matrix: dist 1..65 x 23 key lengths (3..258), both near-start (out0 < 16)
// and deep fast-path with >512B trailing literals (exercises every lane of vpshufb kPatMasks[544]
// and 16B/32B/scalar overlap copy paths!).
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

// Stress-tests 64B/iter adler32_v2_avx2 across exact NMAX=5504 boundaries & all-0xFF worst-case bytes.
static void test_adler32_v2_boundaries(uint32_t *inf_ws, size_t inf_ws_len,
                                       uint32_t *def_ws, size_t def_ws_len) {
    static const size_t kSizes[] = {
        0, 1, 15, 16, 31, 32, 63, 64, 65, 127, 128, 255, 5503, 5504, 5505, 5552, 5553, 11008, 11104, 16512
    };
    const size_t max_n = 16512;
    uint8_t *src = (uint8_t *)malloc(max_n);
    size_t bound = rhn_zlib_v2_compress_bound(max_n);
    uint8_t *comp = (uint8_t *)malloc(bound);
    uint8_t *dec = (uint8_t *)malloc(max_n + 16);
    CHECK(src && comp && dec);

    for (int pat = 0; pat < 2; pat++) {
        for (size_t i = 0; i < max_n; i++) {
            src[i] = (pat == 0) ? 0xFFu : (uint8_t)((i * 131u + 17u) & 0xFFu);
        }
        for (size_t si = 0; si < sizeof(kSizes) / sizeof(kSizes[0]); si++) {
            size_t n = kSizes[si];
            uLong ref_adler = adler32(1L, src, (uInt)n);
            int64_t clen = rhn_zlib_v2_compress_ws(src, n, comp, bound, 1, def_ws, def_ws_len);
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
            int64_t dlen = rhn_zlib_v2_decompress_ws(comp, (size_t)clen, dec, n, inf_ws, inf_ws_len);
            CHECK(dlen == (int64_t)n && (n == 0 || memcmp(dec, src, n) == 0));
            // Flip 1 bit in trailer -> MUST fail checksum!
            comp[clen - 1] ^= 0x80u;
            CHECK(rhn_zlib_v2_decompress_ws(comp, (size_t)clen, dec, n, inf_ws, inf_ws_len) < 0);
        }
    }
    free(dec);
    free(comp);
    free(src);
    printf("  [PASS] adler32_v2 (AVX2/SSE2) NMAX=5504 all-0xFF & patterned boundaries (40 streams)\n");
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
    unsigned clean_lit;     // ENTRY_LIT with nlit==0 (ENG_CLEAN or ENG_BRL_LD)
    unsigned fused_ld11;    // (e & 0xC0000000u) == 0 && e != 0 (ENG_BRL_LD only)
    unsigned sup3_lit1;     // ENTRY_LIT with nlit==1 (ENG_SUP3 only)
    unsigned sup3_lit2;     // ENTRY_LIT with nlit==2 (ENG_SUP3 only)
    unsigned sup3_lit3;     // ENTRY_LIT with nlit==3 (ENG_SUP3 only)
    unsigned sup3_litlen;   // (e & 0xF0000000u) == 0x70000000u (ENG_SUP3 only)
} WsEngineStats;

static WsEngineStats inspect_ws_lit_root(const uint32_t *ws) {
    WsEngineStats st = {0, 0, 0, 0, 0, 0};
    for (unsigned i = 0; i < 2048u; i++) {
        uint32_t e = ws[i];
        if ((e & 0x80000000u) != 0u) {
            unsigned nlit = (e >> 6u) & 3u;
            if (nlit == 0u) st.clean_lit++;
            else if (nlit == 1u) st.sup3_lit1++;
            else if (nlit == 2u) st.sup3_lit2++;
            else st.sup3_lit3++;
        } else if ((e & 0xC0000000u) == 0u && e != 0u) {
            st.fused_ld11++;
        } else if ((e & 0xF0000000u) == 0x70000000u) {
            st.sup3_litlen++;
        }
    }
    return st;
}

static unsigned bitrev_n(unsigned code, unsigned nbits) {
    unsigned r = 0;
    for (unsigned i = 0; i < nbits; i++) {
        r = (r << 1u) | ((code >> i) & 1u);
    }
    return r;
}

static void poison_ws(uint32_t *ws, size_t ws_len) {
    for (size_t i = 0; i < ws_len; i++) ws[i] = 0xDEADBEEFu;
}

// Deterministic dynamic-Huffman fixtures explicitly forcing and observing via workspace LUT
// inspection ALL THREE engines: ENG_CLEAN (engine 0), ENG_BRL_LD (engine 1), and ENG_SUP3
// (engine 2: 1-lit, 2-lit, 3-lit, lit2>=128 guard via A,B,0x80,0x80, 1-lit+direct_len),
// copy_match_1b16, fast-path dist=1..65 & 32,768 (with 512 suffix literals), short histories
// (out0 < 16), exhaustive tail copy_match_exact + copy_match_slow (all dist=1..65 & 32,768),
// and RFC 1950 CINFO=0 (256 vs 257) window enforcement across ALL THREE engines!
static void test_inflate_3engine_and_cinfo_v2(uint32_t *inf_ws, size_t inf_ws_len) {
    const size_t max_stream = 65536;
    const size_t max_out = 131072;
    uint8_t *stream = (uint8_t *)malloc(max_stream);
    uint8_t *zbuf = (uint8_t *)malloc(max_stream + 16);
    uint8_t *exp = (uint8_t *)malloc(max_out);
    uint8_t *out = (uint8_t *)malloc(max_out);
    CHECK(stream && zbuf && exp && out);

    // --- 0. ENG_CLEAN (Engine 0): dynamic block with len_mass=4 < 256, CINFO=0 256 PASS vs 257 FAIL -8 ---
    for (int test_cinfo = 0; test_cinfo < 3; test_cinfo++) {
        uint8_t ll[286] = {0}, dl[32] = {0};
        uint16_t lc[286] = {0}, dc[32] = {0};
        // Exact Kraft = 255/256 + 2/512 = 1
        for (unsigned i = 0; i < 255; i++) ll[i] = 8;
        ll[256] = 9;
        ll[257] = 9; // len 3
        for (unsigned i = 0; i < 15; i++) dl[i] = 4; // dist 1..192
        dl[15] = 5; dl[16] = 5;                      // dist 193..384 (256 & 257)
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
        // 512 suffix literals keep every match inside ENG_CLEAN's fast loop (out margin >= 352B, in margin >= 32B)
        for (unsigned s = 0; s < 512u; s++) {
            uint8_t b = (uint8_t)((s * 17u + 3u) % 255u);
            tbw_put_huff_msb(&w, lc[b], ll[b]);
            exp[pos++] = b;
        }
        tbw_put_huff_msb(&w, lc[256u], ll[256u]);
        tbw_flush(&w);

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
        // Directly observe from workspace root LUT that ENG_CLEAN was executed!
        WsEngineStats st = inspect_ws_lit_root(inf_ws);
        CHECK(st.clean_lit > 0u && st.fused_ld11 == 0u &&
              st.sup3_lit1 == 0u && st.sup3_lit2 == 0u && st.sup3_lit3 == 0u && st.sup3_litlen == 0u);
        if (test_cinfo == 2) {
            poison_ws(inf_ws, inf_ws_len);
            int64_t rr = rhn_deflate_v2_decompress_ws(stream, w.len, out, pos, inf_ws, inf_ws_len);
            CHECK(rr == (int64_t)pos && memcmp(out, exp, pos) == 0);
            WsEngineStats st_raw = inspect_ws_lit_root(inf_ws);
            CHECK(st_raw.clean_lit > 0u && st_raw.fused_ld11 == 0u &&
                  st_raw.sup3_lit1 == 0u && st_raw.sup3_lit2 == 0u &&
                  st_raw.sup3_lit3 == 0u && st_raw.sup3_litlen == 0u);
        }
    }

    // --- 1. ENG_BRL_LD (Engine 1): lit5_mass=0 <= 220, len_mass=512 >= 256, ld11_mass=512 (100%), rem_in >= 2048 ---
    for (int test_cinfo = 0; test_cinfo < 3; test_cinfo++) {
        // test_cinfo == 0: full dist matrix (1..65, 128, 256, 512, 1024, 4096, 16384, 32767, 32768) + out0 < 16
        // test_cinfo == 1: CINFO=0 boundary dist=256 (PASS)
        // test_cinfo == 2: CINFO=0 boundary dist=257 (FAIL -8 in zlib, PASS in raw DEFLATE)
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
        // Short history (out0 < 16) fused matches at dist=1..15 (exercises copy_match_1b16 near start!)
        for (unsigned d = 1u; d <= 15u; d++) {
            uint8_t b = (uint8_t)(32u + d);
            tbw_put_huff_msb(&w, lc[b], ll[b]);
            exp[pos++] = b;
            unsigned ml = 3u + (d % 8u);
            tbw_put_huff_msb(&w, lc[257u + (ml - 3u)], ll[257u + (ml - 3u)]);
            put_dyn_dist(&w, dl, dc, d);
            for (unsigned k = 0; k < ml; k++) { exp[pos] = exp[pos - d]; pos++; }
        }
        // Build history up to 33,000B (or 400B for CINFO=0 tests)
        unsigned target_hist = (test_cinfo == 0) ? 33000u : 400u;
        while (pos < target_hist) {
            uint8_t b = (uint8_t)((pos * 29u + 7u) % 191u);
            tbw_put_huff_msb(&w, lc[b], ll[b]);
            exp[pos++] = b;
        }
        if (test_cinfo == 0) {
            // Test every dist 1..65 + 128, 256, 512, 1024, 4096, 16384, 32767, 32768 via fast FUSED_LD11!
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
            // Unconditional 512 suffix literals keep dist=62..65 and 32,768 strictly inside fast ENG_BRL_LD!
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
        // Pad compressed payload well past rem_in >= 2048 so ENG_BRL_LD is guaranteed selected!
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
        tbw_put_huff_msb(&w, lc[256u], ll[256u]); // EOB
        tbw_flush(&w);
        CHECK(w.len >= 2400u);

        poison_ws(inf_ws, inf_ws_len);
        if (test_cinfo == 0) {
            memset(out, 0xEE, pos);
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
        // Directly observe from workspace root LUT that ENG_BRL_LD fused all valid-window FUSED_LD11 entries!
        // Under max_window=32768 (test_cinfo==0), all 30 dist codes fuse -> 512 slots;
        // under CINFO=0 max_window=256 (test_cinfo==1,2), dist codes 0..15 (2x4b + 14x5b = 18/32) fuse -> 288 slots.
        WsEngineStats st = inspect_ws_lit_root(inf_ws);
        unsigned exp_fused = (test_cinfo == 0) ? 512u : 288u;
        CHECK(st.fused_ld11 == exp_fused && st.clean_lit > 0u &&
              st.sup3_lit1 == 0u && st.sup3_lit2 == 0u && st.sup3_lit3 == 0u && st.sup3_litlen == 0u);
        if (test_cinfo == 2) {
            poison_ws(inf_ws, inf_ws_len);
            int64_t rr = rhn_deflate_v2_decompress_ws(stream, w.len, out, pos, inf_ws, inf_ws_len);
            CHECK(rr == (int64_t)pos && memcmp(out, exp, pos) == 0);
            WsEngineStats st_raw = inspect_ws_lit_root(inf_ws);
            CHECK(st_raw.fused_ld11 == 512u && st_raw.clean_lit > 0u &&
                  st_raw.sup3_lit1 == 0u && st_raw.sup3_lit2 == 0u &&
                  st_raw.sup3_lit3 == 0u && st_raw.sup3_litlen == 0u);
        }
    }

    // --- 2. ENG_SUP3 (Engine 2): rem_in >= 4096, len_mass=1152 >= 1060, lit5_mass=832 > 220, ld11_mass=1152 >= 800 ---
    for (int test_cinfo = 0; test_cinfo < 3; test_cinfo++) {
        uint8_t ll[286] = {0}, dl[32] = {0};
        uint16_t lc[286] = {0}, dc[32] = {0};
        // Exact Kraft = 3*(1/8) + 1/32 + 1/32 + 4*(1/8) + 1/16 = 32/32 = 1
        ll['A'] = 3; ll['B'] = 3; ll[0x80] = 3; ll[0xFF] = 5;
        ll[256] = 5;
        ll[257] = 3; ll[258] = 3; ll[259] = 3; ll[260] = 3; ll[261] = 4; // len 3..7
        for (unsigned i = 0; i < 15; i++) dl[i] = 4; // dist 1..192
        dl[15] = 5; dl[16] = 5;                      // dist 193..384 (includes 256 & 257!)
        build_canon_msb(ll, 262, lc);
        build_canon_msb(dl, 17, dc);

        // Compute the exact 11-bit root LUT index for the initial 4-literal sequence (A, B, 0x80, 0x80),
        // which hits fuse_super3_v2's `lit2 < 128` guard (e2 is 2-lit (B, 0x80) with lit2==0x80 >= 128!).
        unsigned rA = bitrev_n(lc['A'], ll['A']);
        unsigned rB = bitrev_n(lc['B'], ll['B']);
        unsigned r80 = bitrev_n(lc[0x80u], ll[0x80u]);
        unsigned idx_ab8080 = (rA | (rB << 3u) | (r80 << 6u) | ((r80 & 3u) << 9u)) & 2047u;

        TestBitWriter w = { stream, max_stream, 0, 0, 0 };
        put_dynamic_hdr_raw4(&w, ll, 262, dl, 17);
        size_t pos = 0;
        // Start with A, B, 0x80, 0x80 so lookup #0 consumes the exact entry rejected by `lit2 >= 128`!
        const uint8_t syms_guard[4] = {'A', 'B', 0x80u, 0x80u};
        const uint8_t syms4[4] = {'A', 'B', 0x80u, 0xFFu};
        for (unsigned i = 0; i < 200u; i++) {
            uint8_t b = syms_guard[i & 3u];
            tbw_put_huff_msb(&w, lc[b], ll[b]);
            exp[pos++] = b;
        }
        for (unsigned i = 0; i < 200u; i++) {
            uint8_t b = syms4[i & 3u];
            tbw_put_huff_msb(&w, lc[b], ll[b]);
            exp[pos++] = b;
        }
        if (test_cinfo > 0) {
            unsigned d = (test_cinfo == 1) ? 256u : 257u;
            // Emit 1-lit + len-5 (triggers SUP3 1-lit + direct_len) followed by CINFO boundary dist!
            tbw_put_huff_msb(&w, lc['A'], ll['A']); exp[pos++] = 'A';
            tbw_put_huff_msb(&w, lc[259u], ll[259u]);
            put_dyn_dist(&w, dl, dc, d);
            for (unsigned k = 0; k < 5u; k++) { exp[pos] = exp[pos - d]; pos++; }
        }
        // Emit >5,000 compressed bytes mixing ALL 4 SUP3 fused shapes + repeated lit2>=128 guard hits!
        unsigned iter = 0;
        while (w.len < 5000u) {
            // (a) 3-lit (<128 third byte): 'A','B','A' (3+3+3=9 <= 11 -> SUP3 3-lit!)
            tbw_put_huff_msb(&w, lc['A'], ll['A']); exp[pos++] = 'A';
            tbw_put_huff_msb(&w, lc['B'], ll['B']); exp[pos++] = 'B';
            tbw_put_huff_msb(&w, lc['A'], ll['A']); exp[pos++] = 'A';
            // (b) Exact lit2>=128 guard sequence: 'A','B',0x80,0x80!
            tbw_put_huff_msb(&w, lc['A'], ll['A']); exp[pos++] = 'A';
            tbw_put_huff_msb(&w, lc['B'], ll['B']); exp[pos++] = 'B';
            tbw_put_huff_msb(&w, lc[0x80u], ll[0x80u]); exp[pos++] = 0x80u;
            tbw_put_huff_msb(&w, lc[0x80u], ll[0x80u]); exp[pos++] = 0x80u;
            // (c) 2-lit with 5-bit lit: 0xFF, 0xFF (5+5=10 <= 11 -> SUP3 2-lit!)
            tbw_put_huff_msb(&w, lc[0xFFu], ll[0xFFu]); exp[pos++] = 0xFFu;
            tbw_put_huff_msb(&w, lc[0xFFu], ll[0xFFu]); exp[pos++] = 0xFFu;
            // (d) 1-lit + direct_len (3+3=6 <= 11 -> SUP3 1-lit+direct_len!) across dist 1..65 & 256
            tbw_put_huff_msb(&w, lc['B'], ll['B']); exp[pos++] = 'B';
            unsigned ml = 3u + (iter % 5u);
            unsigned d = (iter % 66u == 65u) ? 256u : (1u + (iter % 65u));
            tbw_put_huff_msb(&w, lc[257u + (ml - 3u)], ll[257u + (ml - 3u)]);
            put_dyn_dist(&w, dl, dc, d);
            for (unsigned k = 0; k < ml; k++) { exp[pos] = exp[pos - d]; pos++; }
            iter++;
        }
        // Suffix literals ensure every pattern above runs inside the fast ENG_SUP3 loop
        for (unsigned s = 0; s < 512u; s++) {
            tbw_put_huff_msb(&w, lc['A'], ll['A']);
            exp[pos++] = 'A';
        }
        tbw_put_huff_msb(&w, lc[256u], ll[256u]); // EOB
        tbw_flush(&w);
        CHECK(w.len >= 4400u);

        poison_ws(inf_ws, inf_ws_len);
        if (test_cinfo == 0) {
            memset(out, 0xDD, pos);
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
        // Directly observe from workspace root LUT that ENG_SUP3 populated all 4 fused classes
        // AND that `idx_ab8080` stayed 1-lit ('A') because `lit2 == 0x80 >= 128`!
        WsEngineStats st = inspect_ws_lit_root(inf_ws);
        CHECK(st.sup3_lit1 > 0u && st.sup3_lit2 > 0u && st.sup3_lit3 > 0u && st.sup3_litlen > 0u &&
              st.clean_lit == 0u && st.fused_ld11 == 0u);
        uint32_t e_guard = inf_ws[idx_ab8080];
        CHECK((e_guard & 0x80000000u) != 0u && ((e_guard >> 6u) & 3u) == 1u &&
              ((e_guard >> 8u) & 0xFFu) == (uint32_t)'A');
        if (test_cinfo == 2) {
            poison_ws(inf_ws, inf_ws_len);
            int64_t rr = rhn_deflate_v2_decompress_ws(stream, w.len, out, pos, inf_ws, inf_ws_len);
            CHECK(rr == (int64_t)pos && memcmp(out, exp, pos) == 0);
            WsEngineStats st_raw = inspect_ws_lit_root(inf_ws);
            CHECK(st_raw.sup3_lit1 > 0u && st_raw.sup3_lit2 > 0u &&
                  st_raw.sup3_lit3 > 0u && st_raw.sup3_litlen > 0u &&
                  st_raw.clean_lit == 0u && st_raw.fused_ld11 == 0u);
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
                // Tiny 2B suffix (< 32B input margin) -> guaranteed tail path (`inflate_one_step_v2`)!
                tbw_put_huff_msb(&w, 0x30u + 'X', 8u); exp[pos++] = 'X';
                tbw_put_huff_msb(&w, 0x30u + 'Y', 8u); exp[pos++] = 'Y';
                tbw_put_huff_msb(&w, 0x00u, 7u);
                tbw_flush(&w);

                // (a) Exact output capacity (`dst.len - out_pos < match_len + 32` -> `copy_match_exact`)
                memset(out, 0xAA, pos);
                int64_t r_exact = rhn_deflate_v2_decompress_ws(stream, w.len, out, pos, inf_ws, inf_ws_len);
                CHECK(r_exact == (int64_t)pos && memcmp(out, exp, pos) == 0);

                // (b) Padded +64B output capacity (`dst.len - out_pos >= match_len + 32` -> `copy_match_slow`)
                memset(out, 0xAA, pos + 64u);
                int64_t r_slow = rhn_deflate_v2_decompress_ws(stream, w.len, out, pos + 64u, inf_ws, inf_ws_len);
                CHECK(r_slow == (int64_t)pos && memcmp(out, exp, pos) == 0);
                // Verify documented <= 40B overwrite margin strictly respected (bytes [pos+40..pos+63] untouched)
                for (size_t k = 40u; k < 64u; k++) CHECK(out[pos + k] == 0xAAu);
            }
        }
    }

    free(out);
    free(exp);
    free(zbuf);
    free(stream);
    printf("  [PASS] deterministic 3-engine (ENG_CLEAN/ENG_BRL_LD/ENG_SUP3 observed + lit2>=128 + CINFO=0 256/257 + dist=1..65,32768 + 966 tail exact/slow)\n");
}

// Exercises all Deflate v2 levels 0..9 across a 220 KiB multi-regime payload crossing 5 32 KiB
// `rebase_s16_v2` boundaries and entropy-drift block splits.
static void test_deflate_v2_all_levels_multirebase(uint32_t *inf_ws, size_t inf_ws_len,
                                                   uint32_t *def_ws, size_t def_ws_len) {
    const size_t n = 220 * 1024;
    uint8_t *src = (uint8_t *)malloc(n);
    size_t bound = rhn_zlib_v2_compress_bound(n);
    uint8_t *comp = (uint8_t *)malloc(bound);
    uint8_t *dec = (uint8_t *)malloc(n + 64);
    CHECK(src && comp && dec);

    // 4 distinct entropy regimes to trigger block splits and 5 32 KiB rebases:
    //   [0..55K)    : highly repetitive small-alphabet XML-like text (ENG_SUP3 / ENG_BRL_LD)
    //   [55K..110K) : prose with varied 3..258B back-references across 1..32768 distances
    //   [110K..165K): incompressible pseudorandom bytes (stored blocks + miss-skip)
    //   [165K..220K): 16-bit structured binary records with short runs & dist=1..16 overlaps
    const char *tags[4] = {"<record id=\"0123\">alpha_beta_gamma</record>\n",
                           "<item key=\"xyz\">000000000000000000</item>\n",
                           "<node val=\"4567\">delta_epsilon</node>\n",
                           "<entry>rhenium_verified_zlib_v2</entry>\n"};
    size_t p = 0;
    while (p < 55 * 1024) {
        const char *s = tags[(p / 37) & 3];
        size_t l = strlen(s);
        if (p + l > 55 * 1024) l = 55 * 1024 - p;
        memcpy(src + p, s, l);
        p += l;
    }
    for (; p < 110 * 1024; p++) {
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
        int64_t clen = rhn_zlib_v2_compress_ws(src, n, comp, bound, lvl, def_ws, def_ws_len);
        CHECK(clen > 6);
        uLongf zout = (uLongf)(n + 64);
        CHECK(uncompress(dec, &zout, comp, (uLong)clen) == Z_OK);
        CHECK(zout == n && memcmp(dec, src, n) == 0);

        memset(dec, 0x55, n);
        int64_t dlen = rhn_zlib_v2_decompress_ws(comp, (size_t)clen, dec, n, inf_ws, inf_ws_len);
        CHECK(dlen == (int64_t)n && memcmp(dec, src, n) == 0);
    }

    // Also test system zlib L9 -> inflate_v2 on the same multi-regime payload (triggers dynamic 3-engine selector)
    size_t zclen = 0;
    uint8_t *zcomp = sys_zlib_compress(src, n, 9, Z_DEFAULT_STRATEGY, &zclen);
    memset(dec, 0xAA, n);
    int64_t zdlen = rhn_zlib_v2_decompress_ws(zcomp, zclen, dec, n, inf_ws, inf_ws_len);
    CHECK(zdlen == (int64_t)n && memcmp(dec, src, n) == 0);
    free(zcomp);

    free(dec);
    free(comp);
    free(src);
    printf("  [PASS] Deflate v2 levels 0..9 + multi-rebase (5 rebases) 220 KiB round-trip\n");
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
    test_match_copy_matrix_v2(inf_ws, inf_ws_len);
    test_inflate_3engine_and_cinfo_v2(inf_ws, inf_ws_len);
    test_adler32_v2_boundaries(inf_ws, inf_ws_len, def_ws, def_ws_len);
    test_deflate_v2_all_levels_multirebase(inf_ws, inf_ws_len, def_ws, def_ws_len);

    // Optional large file args (e.g. Silesia mozilla 51.2 MB, webster 41.5 MB!)
    for (int i = 1; i < argc; i++) {
        verify_large_file(argv[i], inf_ws, inf_ws_len, def_ws, def_ws_len);
    }

    free(def_ws);
    free(inf_ws);
    printf("=== ALL ZLIB V2 CROSS-VERIFICATION TESTS PASSED 100%% ===\n");
    return 0;
}
