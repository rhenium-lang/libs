// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lz4_block.h"
#include "lz4_frame.h"

#ifdef WITH_LIBLZ4
#include "lz4.h"
#include "lz4frame.h"
#endif

static uint64_t rng = 0xa5a5a5a5deadbeefULL;
static uint64_t xrand(void) {
    uint64_t x = rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng = x;
    return x;
}

static int test_xxh32_vectors(void) {
    // Official xxHash32 reference test vectors (seed 0 and prime seed).
    uint32_t h_empty = rhn_xxh32((const uint8_t *)"", 0, 0);
    if (h_empty != 0x02cc5d05u) {
        fprintf(stderr, "FAIL xxh32 empty: got 0x%08x expected 0x02cc5d05\n", h_empty);
        return 1;
    }
    const uint8_t abc[] = "abc";
    uint32_t h_abc = rhn_xxh32(abc, 3, 0);
    if (h_abc != 0x32d153ffu) {
        fprintf(stderr, "FAIL xxh32 'abc': got 0x%08x expected 0x32d153ff\n", h_abc);
        return 1;
    }
    // 101-byte sanity sequence: buf[i] = (uint8_t)((i * 2654435761u) >> 24)
    uint8_t sanity[101];
    uint32_t byte_gen = 2654435761u;
    for (size_t i = 0; i < sizeof(sanity); i++) {
        sanity[i] = (uint8_t)(byte_gen >> 24);
        byte_gen *= byte_gen;
    }
    uint32_t h1 = rhn_xxh32(sanity, 1, 0);
    uint32_t h14 = rhn_xxh32(sanity, 14, 0);
    uint32_t h101 = rhn_xxh32(sanity, 101, 0);
    uint32_t h101s = rhn_xxh32(sanity, 101, 2654435761u);
    if (h1 != 0xb85cbee5u || h14 != 0xe5aa0ab4u || h101 != 0x1f1aa412u || h101s != 0x498ec8e2u) {
        fprintf(stderr, "FAIL xxh32 sanity: 1=0x%08x 14=0x%08x 101=0x%08x 101s=0x%08x\n",
                h1, h14, h101, h101s);
        return 1;
    }
    return 0;
}

static int test_roundtrip_buf(const char *label, const uint8_t *src, size_t n) {
    size_t bcap = rhn_lz4_compress_bound(n);
    size_t fcap = rhn_lz4_frame_compress_bound(n);
    uint8_t *cbuf = (uint8_t *)malloc(bcap + 64);
    uint8_t *fbuf = (uint8_t *)malloc(fcap + 64);
    uint8_t *dbuf = (uint8_t *)malloc(n + 64);
    uint32_t *ws = (uint32_t *)malloc(rhn_lz4_workspace_u32_len(0) * sizeof(uint32_t));
    if (!cbuf || !fbuf || !dbuf || !ws) return 1;

    // 1. Block compress + decompress round-trip (workspace & stack variants)
    int64_t clen = rhn_lz4_compress_block_ws(src, n, cbuf, bcap, ws, rhn_lz4_workspace_u32_len(0));
    if (clen < 0) {
        fprintf(stderr, "FAIL [%s] compress_block_ws err=%lld\n", label, (long long)clen);
        return 1;
    }
    int64_t dlen = rhn_lz4_decompress_block(cbuf, (size_t)clen, dbuf, n);
    if (dlen != (int64_t)n || (n > 0 && memcmp(src, dbuf, n) != 0)) {
        fprintf(stderr, "FAIL [%s] block roundtrip dlen=%lld expected=%zu\n",
                label, (long long)dlen, n);
        return 1;
    }

    // 2. Frame compress + decompress round-trip
    int64_t flen = rhn_lz4_frame_compress_ws(src, n, fbuf, fcap, ws, rhn_lz4_workspace_u32_len(0));
    if (flen < 0) {
        fprintf(stderr, "FAIL [%s] frame_compress_ws err=%lld\n", label, (long long)flen);
        return 1;
    }
    memset(dbuf, 0xCC, n);
    int64_t fdlen = rhn_lz4_frame_decompress(fbuf, (size_t)flen, dbuf, n);
    if (fdlen != (int64_t)n || (n > 0 && memcmp(src, dbuf, n) != 0)) {
        fprintf(stderr, "FAIL [%s] frame roundtrip fdlen=%lld expected=%zu\n",
                label, (long long)fdlen, n);
        return 1;
    }

#ifdef WITH_LIBLZ4
    // 3. Cross-verify Rhenium block -> liblz4 decode!
    memset(dbuf, 0x55, n);
    int lib_d = LZ4_decompress_safe((const char *)cbuf, (char *)dbuf, (int)clen, (int)n);
    if (lib_d != (int)n || (n > 0 && memcmp(src, dbuf, n) != 0)) {
        fprintf(stderr, "FAIL [%s] rhn->liblz4 block decode=%d expected=%zu\n", label, lib_d, n);
        return 1;
    }
    // 4. Cross-verify liblz4 block -> Rhenium decode!
    if (n > 0) {
        int lib_c = LZ4_compress_default((const char *)src, (char *)cbuf, (int)n, (int)bcap);
        if (lib_c <= 0) {
            fprintf(stderr, "FAIL [%s] liblz4 compress failed\n", label);
            return 1;
        }
        memset(dbuf, 0x77, n);
        int64_t rhn_d = rhn_lz4_decompress_block(cbuf, (size_t)lib_c, dbuf, n);
        if (rhn_d != (int64_t)n || memcmp(src, dbuf, n) != 0) {
            fprintf(stderr, "FAIL [%s] liblz4->rhn block decode=%lld expected=%zu\n",
                    label, (long long)rhn_d, n);
            return 1;
        }
    }
    // 5. Cross-verify Rhenium frame -> liblz4 frame decode!
    {
        LZ4F_dctx *dctx = NULL;
        if (LZ4F_isError(LZ4F_createDecompressionContext(&dctx, LZ4F_VERSION))) return 1;
        size_t dst_sz = n;
        size_t src_sz = (size_t)flen;
        memset(dbuf, 0x99, n);
        size_t rem = LZ4F_decompress(dctx, dbuf, &dst_sz, fbuf, &src_sz, NULL);
        LZ4F_freeDecompressionContext(dctx);
        if (LZ4F_isError(rem) || rem != 0 || dst_sz != n || (n > 0 && memcmp(src, dbuf, n) != 0)) {
            fprintf(stderr, "FAIL [%s] rhn->liblz4 frame decode rem=%zu dst_sz=%zu/%zu\n",
                    label, rem, dst_sz, n);
            return 1;
        }
    }
    // 6. Cross-verify liblz4 frame (both linked & independent + block checksums!) -> Rhenium decode!
    for (int mode = 0; mode < 2; mode++) {
        LZ4F_preferences_t prefs;
        memset(&prefs, 0, sizeof(prefs));
        prefs.frameInfo.blockMode = (mode == 0) ? LZ4F_blockLinked : LZ4F_blockIndependent;
        prefs.frameInfo.blockSizeID = LZ4F_max64KB;
        prefs.frameInfo.contentChecksumFlag = LZ4F_contentChecksumEnabled;
        prefs.frameInfo.blockChecksumFlag = (mode == 1) ? LZ4F_blockChecksumEnabled : LZ4F_noBlockChecksum;
        prefs.frameInfo.contentSize = n;
        size_t lfcap = LZ4F_compressFrameBound(n, &prefs);
        uint8_t *lfbuf = (uint8_t *)malloc(lfcap);
        size_t lflen = LZ4F_compressFrame(lfbuf, lfcap, src, n, &prefs);
        if (LZ4F_isError(lflen)) {
            fprintf(stderr, "FAIL [%s] LZ4F_compressFrame failed\n", label);
            free(lfbuf);
            return 1;
        }
        memset(dbuf, 0xAA, n);
        int64_t rfd = rhn_lz4_frame_decompress(lfbuf, lflen, dbuf, n);
        free(lfbuf);
        if (rfd != (int64_t)n || (n > 0 && memcmp(src, dbuf, n) != 0)) {
            fprintf(stderr, "FAIL [%s] liblz4(mode=%d)->rhn frame decode=%lld expected=%zu\n",
                    label, mode, (long long)rfd, n);
            return 1;
        }
    }
#endif

    free(cbuf);
    free(fbuf);
    free(dbuf);
    free(ws);
    return 0;
}

static int test_adversarial(void) {
    uint8_t dst[4096];

    // 1. Offset == 0 (classic LZ4 bad stream)
    {
        const uint8_t bad[] = { 0x10, 'A', 0x00, 0x00, 0x10, 'B' };
        if (rhn_lz4_decompress_block(bad, sizeof(bad), dst, sizeof(dst)) >= 0) {
            fprintf(stderr, "FAIL adversarial: offset=0 accepted!\n");
            return 1;
        }
    }
    // 2. Offset > out_pos (OOB backward read attempt)
    {
        const uint8_t bad[] = { 0x20, 'A', 'B', 0x05, 0x00, 0x10, 'C' };
        if (rhn_lz4_decompress_block(bad, sizeof(bad), dst, sizeof(dst)) >= 0) {
            fprintf(stderr, "FAIL adversarial: offset > out_pos accepted!\n");
            return 1;
        }
    }
    // 3. CVE-style 0xFF literal/match length overflow flood!
    {
        uint8_t flood[256];
        flood[0] = 0xFF;
        memset(flood + 1, 0xFF, sizeof(flood) - 1);
        if (rhn_lz4_decompress_block(flood, sizeof(flood), dst, 64) >= 0) {
            fprintf(stderr, "FAIL adversarial: 0xFF literal flood accepted!\n");
            return 1;
        }
    }
    // 4. Truncated after literal run (missing offset) / ending right after match
    {
        const uint8_t bad1[] = { 0x10, 'A', 0x01 };
        const uint8_t bad2[] = { 0x10, 'A', 0x01, 0x00 }; // ends right after match!
        if (rhn_lz4_decompress_block(bad1, sizeof(bad1), dst, sizeof(dst)) >= 0) return 1;
        if (rhn_lz4_decompress_block(bad2, sizeof(bad2), dst, sizeof(dst)) >= 0) return 1;

        // P1-1 regression: fast-loop trailing-match rejection across all dst capacities!
        const uint8_t bad_fast_trail[24] = {
            0xF0, 0x05,
            'A','A','A','A','A','A','A','A','A','A',
            'A','A','A','A','A','A','A','A','A','A',
            0x01, 0x00
        };
        const size_t caps[] = { 24, 47, 48, 64, 4096 };
        for (size_t ci = 0; ci < sizeof(caps) / sizeof(caps[0]); ci++) {
            int64_t r = rhn_lz4_decompress_block(bad_fast_trail, sizeof(bad_fast_trail), dst, caps[ci]);
            if (r >= 0) {
                fprintf(stderr, "FAIL P1-1: trailing match accepted at dst_cap=%zu (r=%lld)!\n",
                        caps[ci], (long long)r);
                return 1;
            }
        }

        // L01 regression: empty src rejected (-ERR_TRUNCATED), 0x00 accepted as 0 bytes
        const uint8_t tok0[1] = { 0x00 };
        if (rhn_lz4_decompress_block(tok0, 0, dst, sizeof(dst)) >= 0) {
            fprintf(stderr, "FAIL L01: empty block src accepted!\n");
            return 1;
        }
        if (rhn_lz4_decompress_block(tok0, 1, dst, sizeof(dst)) != 0) {
            fprintf(stderr, "FAIL L01: canonical empty block 0x00 rejected!\n");
            return 1;
        }

        // L01 regression: canonical EOB requires >=5 final literals AND last match >=12 B before end
        const uint8_t m8_l4[9] = { 0x14, 'A', 0x01, 0x00, 0x40, 'B', 'C', 'D', 'E' };
        if (rhn_lz4_decompress_block(m8_l4, sizeof(m8_l4), dst, sizeof(dst)) >= 0) {
            fprintf(stderr, "FAIL L01: block with <5 final literals after match accepted!\n");
            return 1;
        }
        // Match starts only 9 bytes before end (< MFLIMIT=12): rejected across all capacities!
        const uint8_t m4_l5[10] = { 0x10, 'A', 0x01, 0x00, 0x50, 'B', 'C', 'D', 'E', 'F' };
        if (rhn_lz4_decompress_block(m4_l5, sizeof(m4_l5), dst, 10) >= 0
            || rhn_lz4_decompress_block(m4_l5, sizeof(m4_l5), dst, sizeof(dst)) >= 0) {
            fprintf(stderr, "FAIL L01: block with match starting <12B before end accepted!\n");
            return 1;
        }
        // Match len=7 + 5 final literals (last match starts exactly 12B before end): accepted at exact & large cap!
        const uint8_t m7_l5[10] = { 0x13, 'A', 0x01, 0x00, 0x50, 'B', 'C', 'D', 'E', 'F' };
        if (rhn_lz4_decompress_block(m7_l5, sizeof(m7_l5), dst, 13) != 13
            || rhn_lz4_decompress_block(m7_l5, sizeof(m7_l5), dst, sizeof(dst)) != 13) {
            fprintf(stderr, "FAIL L01: canonical m7_l5 block (match start 12B before end) rejected!\n");
            return 1;
        }

        // Truncated literal extension must return -ERR_TRUNCATED (-2) even when dst_cap is tiny (e.g. 8)!
        const uint8_t trunc_ext[3] = { 0xF0, 0xFF, 0xFF };
        int64_t trc_big = rhn_lz4_decompress_block(trunc_ext, sizeof(trunc_ext), dst, sizeof(dst));
        int64_t trc_small = rhn_lz4_decompress_block(trunc_ext, sizeof(trunc_ext), dst, 8);
        if (trc_big != -2 || trc_small != -2) {
            fprintf(stderr, "FAIL trunc_ext: big=%lld small=%lld expected -2,-2 (ERR_TRUNCATED)\n",
                    (long long)trc_big, (long long)trc_small);
            return 1;
        }
    }
    // 5. Output buffer too small (off-by-1)
    {
        uint8_t src[128], cbuf[256];
        memset(src, 'X', sizeof(src));
        int64_t clen = rhn_lz4_compress_block(src, sizeof(src), cbuf, sizeof(cbuf));
        if (clen <= 0) return 1;
        if (rhn_lz4_decompress_block(cbuf, (size_t)clen, dst, 127) >= 0) {
            fprintf(stderr, "FAIL adversarial: output_too_small not caught!\n");
            return 1;
        }
    }
    // 6. Corrupt LZ4 Frame (bad magic, bad header checksum, bad content checksum, truncated)
    {
        uint8_t src[256], fbuf[512];
        for (size_t i = 0; i < sizeof(src); i++) src[i] = (uint8_t)(i * 7 + 3);
        int64_t flen = rhn_lz4_frame_compress(src, sizeof(src), fbuf, sizeof(fbuf));
        if (flen <= 0) return 1;

        // Every strict truncation must fail!
        for (int64_t t = 0; t < flen; t++) {
            if (rhn_lz4_frame_decompress(fbuf, (size_t)t, dst, sizeof(dst)) >= 0) {
                fprintf(stderr, "FAIL adversarial: truncated frame at %lld/%lld accepted!\n",
                        (long long)t, (long long)flen);
                return 1;
            }
        }
        // Flip every single byte in header & trailer checksums
        for (size_t flip = 0; flip < 15; flip++) {
            fbuf[flip] ^= 0x01;
            if (rhn_lz4_frame_decompress(fbuf, (size_t)flen, dst, sizeof(dst)) >= 0) {
                fprintf(stderr, "FAIL adversarial: corrupted header byte %zu accepted!\n", flip);
                return 1;
            }
            fbuf[flip] ^= 0x01;
        }
        fbuf[flen - 1] ^= 0x80;
        if (rhn_lz4_frame_decompress(fbuf, (size_t)flen, dst, sizeof(dst)) >= 0) {
            fprintf(stderr, "FAIL adversarial: corrupted content checksum accepted!\n");
            return 1;
        }
        fbuf[flen - 1] ^= 0x80;
    }
    // 7. 5,000 random fuzzed garbage block & frame inputs (must never crash or OOB)
    for (int i = 0; i < 5000; i++) {
        uint8_t fuzz[128];
        size_t flen = 1 + (size_t)(xrand() % sizeof(fuzz));
        for (size_t j = 0; j < flen; j++) fuzz[j] = (uint8_t)(xrand() & 0xFF);
        (void)rhn_lz4_decompress_block(fuzz, flen, dst, 256);
        (void)rhn_lz4_frame_decompress(fuzz, flen, dst, 256);
    }
    return 0;
}

int main(void) {
    if (test_xxh32_vectors() != 0) return 1;

    // Edge sizes: 0..32 bytes
    uint8_t small[64];
    for (size_t i = 0; i < sizeof(small); i++) small[i] = (uint8_t)('A' + (i % 13));
    for (size_t n = 0; n <= 32; n++) {
        if (test_roundtrip_buf("small", small, n) != 0) return 1;
    }

    // Overlap RLE patterns (offset 1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 32)
    const size_t periods[] = { 1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 32 };
    uint8_t *pat = (uint8_t *)malloc(131072);
    for (size_t pi = 0; pi < sizeof(periods) / sizeof(periods[0]); pi++) {
        size_t per = periods[pi];
        for (size_t i = 0; i < 131072; i++) pat[i] = (uint8_t)((i % per) * 37 + 11);
        if (test_roundtrip_buf("periodic", pat, 131072) != 0) return 1;
    }

    // Incompressible high-entropy random data (tests incompressible block fallback & step skip)
    for (size_t i = 0; i < 131072; i++) pat[i] = (uint8_t)(xrand() & 0xFF);
    if (test_roundtrip_buf("random_128k", pat, 131072) != 0) return 1;

    // Mixed structured text + repetitive blocks spanning multiple 64KB LZ4F blocks (>256 KB)
    uint8_t *big = (uint8_t *)malloc(350000);
    for (size_t i = 0; i < 350000; i++) {
        if ((i / 1024) % 3 == 0) big[i] = (uint8_t)("{\"lat\":45.123456,\"lon\":-73.654321,\"id\":42}\n"[i % 43]);
        else if ((i / 1024) % 3 == 1) big[i] = (uint8_t)(xrand() & 0xFF);
        else big[i] = (uint8_t)('a' + ((i ^ (i >> 5)) % 26));
    }
    if (test_roundtrip_buf("mixed_350k", big, 350000) != 0) return 1;

    free(pat);
    free(big);

    if (test_adversarial() != 0) return 1;

    printf("PASS: lz4.block + lz4.frame + xxh32 verified (all roundtrips, cross-liblz4, and 5000+ adversarial tests passed)\n");
    return 0;
}
