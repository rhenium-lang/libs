// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#include "zlib_checksum.h"
#include "zlib_deflate.h"
#include "zlib_inflate.h"

#define TEST_CHECK(cond)                                                              \
    do {                                                                              \
        if (!(cond)) {                                                                \
            fprintf(stderr, "TEST_CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            exit(1);                                                                  \
        }                                                                             \
    } while (0)

static uint32_t xorshift32(uint32_t* state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static uint8_t* zlib_compress_strategy(
    const uint8_t* src,
    size_t src_len,
    int level,
    int strategy,
    size_t* out_len
) {
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    int rc = deflateInit2(&zs, level, Z_DEFLATED, 15, 8, strategy);
    TEST_CHECK(rc == Z_OK);
    size_t cap = deflateBound(&zs, (uLong)src_len) + 64;
    uint8_t* dst = (uint8_t*)malloc(cap);
    TEST_CHECK(dst != NULL);
    zs.next_in = (Bytef*)src;
    zs.avail_in = (uInt)src_len;
    zs.next_out = dst;
    zs.avail_out = (uInt)cap;
    rc = deflate(&zs, Z_FINISH);
    TEST_CHECK(rc == Z_STREAM_END);
    *out_len = zs.total_out;
    deflateEnd(&zs);
    return dst;
}

static void check_payload(const char* name, const uint8_t* data, size_t len) {
    // 1. Checksum parity
    uint32_t ref_crc = (uint32_t)crc32(0L, Z_NULL, 0);
    if (len > 0) {
        ref_crc = (uint32_t)crc32(ref_crc, data, (uInt)len);
    }
    uint32_t rhn_crc = rhn_crc32(data, len);
    if (ref_crc != rhn_crc) {
        fprintf(stderr, "FAIL crc32 on %s: ref=%08x rhn=%08x\n", name, ref_crc, rhn_crc);
        exit(1);
    }

    uint32_t ref_adler = (uint32_t)adler32(0L, Z_NULL, 0);
    if (len > 0) {
        ref_adler = (uint32_t)adler32(ref_adler, data, (uInt)len);
    }
    uint32_t rhn_adler = rhn_adler32(data, len);
    if (ref_adler != rhn_adler) {
        fprintf(stderr, "FAIL adler32 on %s: ref=%08x rhn=%08x\n", name, ref_adler, rhn_adler);
        exit(1);
    }

    size_t dec_cap = len + 16;
    uint8_t* dec_buf = (uint8_t*)malloc(dec_cap);
    TEST_CHECK(dec_buf != NULL);

    // 2. System zlib (levels 0, 1, 6, 9 x all 5 strategies) -> Rhenium inflate
    const int levels[] = {0, 1, 6, 9};
    const int strategies[] = {
        Z_DEFAULT_STRATEGY, Z_FILTERED, Z_HUFFMAN_ONLY, Z_RLE, Z_FIXED
    };
    for (size_t li = 0; li < sizeof(levels) / sizeof(levels[0]); li++) {
        for (size_t si = 0; si < sizeof(strategies) / sizeof(strategies[0]); si++) {
            size_t clen = 0;
            uint8_t* cbuf = zlib_compress_strategy(data, len, levels[li], strategies[si], &clen);
            memset(dec_buf, 0xA5, dec_cap);
            int64_t rhn_out = rhn_zlib_decompress(cbuf, clen, dec_buf, len);
            if (rhn_out != (int64_t)len || (len > 0 && memcmp(dec_buf, data, len) != 0)) {
                fprintf(
                    stderr,
                    "FAIL zlib(L=%d,S=%d)->rhn_inflate on %s: got=%lld expected=%zu (clen=%zu)\n",
                    levels[li],
                    strategies[si],
                    name,
                    (long long)rhn_out,
                    len,
                    clen
                );
                exit(1);
            }
            free(cbuf);
        }
    }

    // 3. Rhenium deflate across ALL levels 0..9 (Z_DEFAULT_STRATEGY & Z_FILTERED):
    //    verify exact byte-for-byte identity against system zlib 1.2.11 + round-trip decode!
    size_t bound = rhn_zlib_compress_bound(len);
    TEST_CHECK(bound > 0);
    uint8_t* rhn_comp = (uint8_t*)malloc(bound);
    TEST_CHECK(rhn_comp != NULL);

    size_t last_l6_size = 0;
    size_t sys_l6_size = 0;
    const int parity_strats[2] = { Z_DEFAULT_STRATEGY, Z_FILTERED };
    for (uint8_t lvl = 0; lvl <= 9; lvl++) {
        for (int si = 0; si < 2; si++) {
            int strat = parity_strats[si];
            int64_t clen = (strat == Z_DEFAULT_STRATEGY)
                ? rhn_zlib_compress(data, len, rhn_comp, bound, lvl)
                : rhn_zlib_compress_strategy(data, len, rhn_comp, bound, lvl, (uint8_t)strat);
            if (clen < 6) {
                fprintf(
                    stderr,
                    "FAIL rhn_zlib_compress(L=%u,S=%d) on %s: rc=%lld\n",
                    (unsigned)lvl,
                    strat,
                    name,
                    (long long)clen
                );
                exit(1);
            }

            // Byte-for-byte parity check against system zlib 1.2.11
            size_t ref_len = 0;
            uint8_t* ref_buf = zlib_compress_strategy(data, len, (int)lvl, strat, &ref_len);
            if ((size_t)clen != ref_len || memcmp(rhn_comp, ref_buf, ref_len) != 0) {
                fprintf(
                    stderr,
                    "FAIL byte-exact parity(L=%u,S=%d) on %s: rhn=%lld B vs sys=%zu B\n",
                    (unsigned)lvl,
                    strat,
                    name,
                    (long long)clen,
                    ref_len
                );
                exit(1);
            }
            if (lvl == 6 && strat == Z_DEFAULT_STRATEGY) {
                last_l6_size = (size_t)clen;
                sys_l6_size = ref_len;
            }
            free(ref_buf);

            // Verify with system zlib uncompress()
            memset(dec_buf, 0x5A, dec_cap);
            uLongf z_out = (uLongf)dec_cap;
            int zrc = uncompress(dec_buf, &z_out, rhn_comp, (uLong)clen);
            if (zrc != Z_OK || z_out != len || (len > 0 && memcmp(dec_buf, data, len) != 0)) {
                fprintf(
                    stderr,
                    "FAIL rhn_deflate(L=%u,S=%d)->zlib uncompress on %s: zrc=%d z_out=%lu expected=%zu\n",
                    (unsigned)lvl,
                    strat,
                    name,
                    zrc,
                    (unsigned long)z_out,
                    len
                );
                exit(1);
            }

            // Verify self round-trip with Rhenium inflate
            memset(dec_buf, 0x3C, dec_cap);
            int64_t rhn_out = rhn_zlib_decompress(rhn_comp, (size_t)clen, dec_buf, len);
            if (rhn_out != (int64_t)len || (len > 0 && memcmp(dec_buf, data, len) != 0)) {
                fprintf(
                    stderr,
                    "FAIL rhn_deflate(L=%u,S=%d)->rhn_inflate on %s: got=%lld expected=%zu\n",
                    (unsigned)lvl,
                    strat,
                    name,
                    (long long)rhn_out,
                    len
                );
                exit(1);
            }
        }
    }

    printf(
        "  [PASS] %-24s raw=%8zu B | L0..9 x {DEF,FILT} exact | L6=%8zu B (sys=%8zu B)\n",
        name,
        len,
        last_l6_size,
        sys_l6_size
    );

    free(rhn_comp);
    free(dec_buf);
}

static void test_adversarial_inputs(void) {
    uint8_t out[4096];
    // 1. Too short
    const uint8_t tiny[3] = {0x78, 0x9c, 0x03};
    TEST_CHECK(rhn_zlib_decompress(tiny, 3, out, sizeof(out)) < 0);

    // 2. Bad FCHECK
    const uint8_t bad_hdr[6] = {0x78, 0x9d, 0x03, 0x00, 0x00, 0x01};
    TEST_CHECK(rhn_zlib_decompress(bad_hdr, 6, out, sizeof(out)) < 0);

    // 3. FDICT set
    const uint8_t fdict_hdr[10] = {0x78, 0xbb, 0, 0, 0, 0, 0x03, 0x00, 0, 1};
    TEST_CHECK(rhn_zlib_decompress(fdict_hdr, 10, out, sizeof(out)) < 0);

    // 4. Bad CMF method != 8
    const uint8_t bad_cm[6] = {0x79, 0x76, 0x03, 0x00, 0, 1};
    TEST_CHECK(rhn_zlib_decompress(bad_cm, 6, out, sizeof(out)) < 0);

    // 5. Invalid block type 3 (bfinal=1, btype=3 => 0x07)
    const uint8_t bad_btype[7] = {0x78, 0x9c, 0x07, 0x00, 0x00, 0x00, 0x01};
    TEST_CHECK(rhn_zlib_decompress(bad_btype, 7, out, sizeof(out)) < 0);

    // 6. Stored block with corrupt NLEN
    const uint8_t bad_stored[11] = {0x78, 0x01, 0x01, 0x02, 0x00, 0x00, 0x00, 'a', 'b', 0, 0};
    TEST_CHECK(rhn_zlib_decompress(bad_stored, 11, out, sizeof(out)) < 0);

    // 7. Valid stream truncated at EVERY prefix + bit-flipped Adler-32 + 1-byte-short dst
    const char* msg = "Hello Rhenium verified Zlib/Deflate! Repeating Repeating Repeating 1234567890";
    size_t mlen = strlen(msg);
    size_t clen = 0;
    uint8_t* valid = zlib_compress_strategy((const uint8_t*)msg, mlen, 6, Z_DEFAULT_STRATEGY, &clen);

    // Truncated at every byte prefix
    for (size_t t = 0; t < clen; t++) {
        TEST_CHECK(rhn_zlib_decompress(valid, t, out, sizeof(out)) < 0);
    }
    // Output 1 byte too small
    TEST_CHECK(rhn_zlib_decompress(valid, clen, out, mlen - 1) < 0);
    // Extra trailing byte after Adler-32 must be rejected in strict standalone zlib
    uint8_t* with_trailing = (uint8_t*)malloc(clen + 1);
    TEST_CHECK(with_trailing != NULL);
    memcpy(with_trailing, valid, clen);
    with_trailing[clen] = 0xAA;
    TEST_CHECK(rhn_zlib_decompress(with_trailing, clen + 1, out, sizeof(out)) < 0);
    free(with_trailing);
    // Flip last Adler-32 bit
    valid[clen - 1] ^= 0x01;
    TEST_CHECK(rhn_zlib_decompress(valid, clen, out, sizeof(out)) < 0);
    free(valid);

    printf("  [PASS] adversarial/corrupt Zlib torture suite (all rejected cleanly)\n");
}

static void test_large_payload_over_64mib(void) {
    /* 68 MiB payload (>32 MiB legacy deflate cap, >64 MiB legacy inflate/checksum cap,
       and larger than Silesia mozilla 51.2 MB and webster 41.5 MB). */
    const size_t raw_len = 68u * 1024u * 1024u;
    uint8_t* raw = (uint8_t*)malloc(raw_len);
    TEST_CHECK(raw != NULL);
    /* Realistic mixed-entropy content exercising literal runs, back-references, and hash slides. */
    uint32_t rng = 0x511e51a1u;
    for (size_t i = 0; i < raw_len; i++) {
        size_t blk = i & 4095u;
        if (blk < 3072u) {
            raw[i] = (uint8_t)(((i >> 12) + (blk & 63u)) & 0x7fu);
        } else {
            raw[i] = (uint8_t)(xorshift32(&rng) & 0xffu);
        }
    }

    /* Verify CRC-32 and Adler-32 parity over the >64 MiB buffer. */
    uint32_t rhn_crc = rhn_crc32(raw, raw_len);
    uint32_t sys_crc = (uint32_t)crc32(0L, raw, (uInt)raw_len);
    TEST_CHECK(rhn_crc == sys_crc);
    uint32_t rhn_adl = rhn_adler32(raw, raw_len);
    uint32_t sys_adl = (uint32_t)adler32(1L, raw, (uInt)raw_len);
    TEST_CHECK(rhn_adl == sys_adl);

    size_t bound = rhn_zlib_compress_bound(raw_len);
    TEST_CHECK(bound >= raw_len + 16u);
    uint8_t* comp = (uint8_t*)malloc(bound);
    uint8_t* dec  = (uint8_t*)malloc(raw_len);
    TEST_CHECK(comp != NULL && dec != NULL);

    const uint8_t levels[2] = {1, 6};
    for (size_t li = 0; li < 2; li++) {
        uint8_t lvl = levels[li];
        int64_t clen = rhn_zlib_compress(raw, raw_len, comp, bound, lvl);
        TEST_CHECK(clen > 0 && (size_t)clen <= bound);

        /* Verify decompression with pure-Rhenium inflate. */
        int64_t rdec = rhn_zlib_decompress(comp, (size_t)clen, dec, raw_len);
        TEST_CHECK(rdec == (int64_t)raw_len);
        TEST_CHECK(memcmp(dec, raw, raw_len) == 0);

        /* Cross-verify compressed stream with system zlib uncompress(). */
        memset(dec, 0, raw_len);
        uLongf sys_len = (uLongf)raw_len;
        int zrc = uncompress(dec, &sys_len, comp, (uLong)clen);
        TEST_CHECK(zrc == Z_OK && sys_len == (uLongf)raw_len);
        TEST_CHECK(memcmp(dec, raw, raw_len) == 0);

        printf(
            "  [PASS] >64 MiB regression (68 MiB) L%u | comp=%zu B | crc+adler+rhn+sys inflate exact\n",
            (unsigned)lvl,
            (size_t)clen
        );
    }

    free(dec);
    free(comp);
    free(raw);
}

int main(int argc, char** argv) {
    printf("=== Pure-Rhenium Zlib vs System zlib %s Cross-Verification ===\n", zlibVersion());

    // Empty & tiny payloads
    uint8_t dummy = 0;
    check_payload("empty (0B)", &dummy, 0);
    const uint8_t one[1] = {42};
    check_payload("single byte (1B)", one, 1);
    const uint8_t two[2] = {0xde, 0xad};
    check_payload("two bytes (2B)", two, 2);
    const uint8_t three[3] = {'A', 'A', 'A'};
    check_payload("three bytes (3B)", three, 3);

    // Adler-32 NMAX=5552 boundary tests (all 0xFF maximizes accumulator)
    uint8_t* ff_buf = (uint8_t*)malloc(20000);
    TEST_CHECK(ff_buf != NULL);
    memset(ff_buf, 0xFF, 20000);
    check_payload("0xFF x 5551", ff_buf, 5551);
    check_payload("0xFF x 5552 (NMAX)", ff_buf, 5552);
    check_payload("0xFF x 5553", ff_buf, 5553);
    check_payload("0xFF x 20000", ff_buf, 20000);
    free(ff_buf);

    // High-RLE 100 KiB
    uint8_t* rle = (uint8_t*)malloc(100000);
    TEST_CHECK(rle != NULL);
    memset(rle, 'A', 100000);
    check_payload("RLE 'A' x 100K", rle, 100000);
    for (size_t i = 0; i < 100000; i++) {
        rle[i] = (uint8_t)((i % 7) * 31 + 17);
    }
    check_payload("period-7 x 100K", rle, 100000);
    free(rle);

    // Real source code file (zlib_deflate.rhn itself)
    const char* src_path = (argc > 1) ? argv[1] : "zlib_deflate.rhn";
    FILE* f = fopen(src_path, "rb");
    if (!f && argc <= 1) {
        f = fopen("../zlib_deflate.rhn", "rb");
    }
    TEST_CHECK(f != NULL);
    TEST_CHECK(fseek(f, 0, SEEK_END) == 0);
    long flen_l = ftell(f);
    TEST_CHECK(flen_l >= 0);
    size_t flen = (size_t)flen_l;
    TEST_CHECK(fseek(f, 0, SEEK_SET) == 0);
    uint8_t* fbuf = (uint8_t*)malloc(flen > 0 ? flen : 1);
    TEST_CHECK(fbuf != NULL);
    if (flen > 0) {
        TEST_CHECK(fread(fbuf, 1, flen, f) == flen);
    }
    fclose(f);
    check_payload("zlib_deflate.rhn source", fbuf, flen);
    free(fbuf);

    // Synthetic PNG-filtered scanline data (256 KiB)
    size_t img_len = 256 * 1024;
    uint8_t* img = (uint8_t*)malloc(img_len);
    TEST_CHECK(img != NULL);
    uint32_t rng = 0x12345678u;
    for (size_t i = 0; i < img_len; i++) {
        uint32_t r = xorshift32(&rng);
        img[i] = (i % 1024 < 700) ? (uint8_t)((i / 1024 + (i % 16)) & 3) : (uint8_t)(r & 255);
    }
    check_payload("PNG-like mixed 256K", img, img_len);
    free(img);

    // Pure pseudo-random incompressible data (200 KiB -> exercises stored blocks)
    size_t rand_len = 200 * 1024;
    uint8_t* rbuf = (uint8_t*)malloc(rand_len);
    TEST_CHECK(rbuf != NULL);
    for (size_t i = 0; i < rand_len; i++) {
        rbuf[i] = (uint8_t)(xorshift32(&rng) & 255);
    }
    check_payload("incompressible rand 200K", rbuf, rand_len);
    free(rbuf);

    test_large_payload_over_64mib();
    test_adversarial_inputs();
    printf("=== ALL ZLIB CROSS-VERIFICATION TESTS PASSED 100%% (L0..9 EXACT PARITY + 68 MiB L1/L6 REGRESSION) ===\n");
    return 0;
}
