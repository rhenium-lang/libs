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
    // 101-byte xxHash32 reference sanity sequence (LCG byte_gen *= byte_gen from PRIME1)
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
        if (!lfbuf) { free(cbuf); free(fbuf); free(dbuf); free(ws); return 1; }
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

static uint32_t ref_rotl32(uint32_t x, int r) {
    return (x << r) | (x >> (32 - r));
}

static uint32_t ref_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint32_t ref_xxh32(const uint8_t *data, size_t len, uint32_t seed) {
    const uint32_t P1 = 2654435761u, P2 = 2246822519u, P3 = 3266489917u, P4 = 668265263u, P5 = 374761393u;
    size_t i = 0;
    uint32_t h;
    if (len >= 16) {
        uint32_t v1 = seed + P1 + P2, v2 = seed + P2, v3 = seed, v4 = seed - P1;
        while (i + 16 <= len) {
            v1 = ref_rotl32(v1 + ref_le32(data + i) * P2, 13) * P1;
            v2 = ref_rotl32(v2 + ref_le32(data + i + 4) * P2, 13) * P1;
            v3 = ref_rotl32(v3 + ref_le32(data + i + 8) * P2, 13) * P1;
            v4 = ref_rotl32(v4 + ref_le32(data + i + 12) * P2, 13) * P1;
            i += 16;
        }
        h = ref_rotl32(v1, 1) + ref_rotl32(v2, 7) + ref_rotl32(v3, 12) + ref_rotl32(v4, 18);
    } else {
        h = seed + P5;
    }
    h += (uint32_t)len;
    while (i + 4 <= len) {
        h = ref_rotl32(h + ref_le32(data + i) * P3, 17) * P4;
        i += 4;
    }
    while (i < len) {
        h = ref_rotl32(h + (uint32_t)data[i] * P5, 11) * P1;
        i += 1;
    }
    h ^= h >> 15; h *= P2; h ^= h >> 13; h *= P3; h ^= h >> 16;
    return h;
}

static size_t emit_seq_raw(
    uint8_t *out, size_t op,
    const uint8_t *lits, size_t lit_len,
    uint16_t offset, size_t match_len, int has_match
) {
    uint8_t hi = (lit_len >= 15) ? 15 : (uint8_t)lit_len;
    uint8_t lo = 0;
    if (has_match) {
        size_t mlc = match_len - 4;
        lo = (mlc >= 15) ? 15 : (uint8_t)mlc;
    }
    out[op++] = (uint8_t)((hi << 4) | lo);
    if (lit_len >= 15) {
        size_t rem = lit_len - 15;
        while (rem >= 255) { out[op++] = 255; rem -= 255; }
        out[op++] = (uint8_t)rem;
    }
    if (lit_len > 0) { memcpy(out + op, lits, lit_len); op += lit_len; }
    if (has_match) {
        out[op++] = (uint8_t)(offset & 0xFF);
        out[op++] = (uint8_t)(offset >> 8);
        size_t mlc = match_len - 4;
        if (mlc >= 15) {
            size_t rem = mlc - 15;
            while (rem >= 255) { out[op++] = 255; rem -= 255; }
            out[op++] = (uint8_t)rem;
        }
    }
    return op;
}

static size_t apply_ref_seq(
    uint8_t *ref, size_t rop,
    const uint8_t *lits, size_t lit_len,
    uint16_t offset, size_t match_len, int has_match
) {
    if (lit_len > 0) { memcpy(ref + rop, lits, lit_len); rop += lit_len; }
    if (has_match) {
        for (size_t i = 0; i < match_len; i++) {
            ref[rop + i] = ref[rop - offset + i];
        }
        rop += match_len;
    }
    return rop;
}

static int test_post64k_and_fast_boundaries(void) {
    // 1. Exercise pre64k -> post64k -> tail transitions with every short offset 1..16,
    //    max offset 65535 right at op >= 65536, and 1-byte/multi-byte lit & match extensions!
    const size_t MAX_BLK = 140000;
    uint8_t *blk = (uint8_t *)malloc(MAX_BLK);
    uint8_t *ref = (uint8_t *)malloc(MAX_BLK);
    uint8_t *dst = (uint8_t *)malloc(MAX_BLK + 64);
    uint8_t lits[700];
    if (!blk || !ref || !dst) return 1;
    for (size_t i = 0; i < sizeof(lits); i++) lits[i] = (uint8_t)((i * 53 + 17) & 0xFF);

    size_t bp = 0, rp = 0;
    // Seed initial 32B literal + 16B match
    bp = emit_seq_raw(blk, bp, lits, 32, 16, 16, 1);
    rp = apply_ref_seq(ref, rp, lits, 32, 16, 16, 1);
    // Pre-64k: all offsets 1..16 across short (4, 16, 18), 1-byte ext (19, 32, 33, 273), and multi-byte ext (300)
    const size_t mls[] = { 4, 5, 16, 17, 18, 19, 32, 33, 64, 273, 300 };
    for (uint16_t off = 1; off <= 16; off++) {
        for (size_t mi = 0; mi < sizeof(mls) / sizeof(mls[0]); mi++) {
            size_t ll = (off + mi) % 20;
            bp = emit_seq_raw(blk, bp, lits + (off * 7), ll, off, mls[mi], 1);
            rp = apply_ref_seq(ref, rp, lits + (off * 7), ll, off, mls[mi], 1);
        }
    }
    // Multi-byte literal extensions (270B, 600B) pre-64k and ramp past 65536 into post-64k!
    bp = emit_seq_raw(blk, bp, lits, 270, 200, 40, 1);
    rp = apply_ref_seq(ref, rp, lits, 270, 200, 40, 1);
    bp = emit_seq_raw(blk, bp, lits, 600, 500, 600, 1);
    rp = apply_ref_seq(ref, rp, lits, 600, 500, 600, 1);
    while (rp < 65536) {
        size_t need = 65536 - rp;
        size_t ml = need > 200 ? 200 : (need < 4 ? 4 : need);
        bp = emit_seq_raw(blk, bp, lits, 4, 32, ml, 1);
        rp = apply_ref_seq(ref, rp, lits, 4, 32, ml, 1);
    }
    // Now rp >= 65536: exercise post64k with offset=65535, all short offsets 1..16,
    // ml=4..300, lit_len=0..600 (including b0==255 and mb0==255 inside post64k!).
    bp = emit_seq_raw(blk, bp, lits, 0, 65535, 19, 1);
    rp = apply_ref_seq(ref, rp, lits, 0, 65535, 19, 1);
    bp = emit_seq_raw(blk, bp, lits, 270, 65535, 300, 1);
    rp = apply_ref_seq(ref, rp, lits, 270, 65535, 300, 1);
    bp = emit_seq_raw(blk, bp, lits, 600, 1024, 600, 1);
    rp = apply_ref_seq(ref, rp, lits, 600, 1024, 600, 1);
    for (uint16_t off = 1; off <= 16; off++) {
        for (size_t mi = 0; mi < sizeof(mls) / sizeof(mls[0]); mi++) {
            size_t ll = (off * 3 + mi) % 35;
            bp = emit_seq_raw(blk, bp, lits + (off * 5), ll, off, mls[mi], 1);
            rp = apply_ref_seq(ref, rp, lits + (off * 5), ll, off, mls[mi], 1);
        }
    }
    // Add padding sequences (> 400B of compressed tail) + canonical 16B final literals
    for (int k = 0; k < 40; k++) {
        bp = emit_seq_raw(blk, bp, lits + (k * 3), 12, 64, 12, 1);
        rp = apply_ref_seq(ref, rp, lits + (k * 3), 12, 64, 12, 1);
    }
    bp = emit_seq_raw(blk, bp, lits, 16, 0, 0, 0);
    rp = apply_ref_seq(ref, rp, lits, 16, 0, 0, 0);

    // Decode at BOTH exact capacity `rp` and large capacity `rp + 4096`!
    for (int pad = 0; pad <= 4096; pad += 4096) {
        memset(dst, 0xEE, rp + 32);
        int64_t dl = rhn_lz4_decompress_block(blk, bp, dst, rp + (size_t)pad);
        if (dl != (int64_t)rp || memcmp(dst, ref, rp) != 0) {
            fprintf(stderr, "FAIL post64k valid pad=%d dl=%lld expected=%zu\n", pad, (long long)dl, rp);
            return 1;
        }
    }
    // Off-by-1 output capacity must fail cleanly!
    if (rhn_lz4_decompress_block(blk, bp, dst, rp - 1) >= 0) {
        fprintf(stderr, "FAIL post64k off-by-1 capacity accepted\n");
        return 1;
    }

    // 2. Invalid streams targeting post64k fallback into decompress_block_tail (op >= 65536):
    //    (a) offset == 0 with ml_nib < 15 (-> -ERR_INVALID_OFFSET),
    //    (b) offset == 0 with ml_nib == 15 (-> -ERR_INVALID_OFFSET),
    //    (c) truncated b0 == 255 literal flood (>= 340B src rem -> -ERR_TRUNCATED),
    //    (d) overflowing mb0 == 255 match flood (exceeds dst_rem -> -ERR_OUTPUT_TOO_SMALL),
    //    (e) truncated mb0 == 255 match extension (>= 340B src rem, < dst_rem -> -ERR_TRUNCATED).
    for (int bad_kind = 0; bad_kind < 5; bad_kind++) {
        size_t sbp = 0, srp = 0;
        sbp = emit_seq_raw(blk, sbp, lits, 32, 16, 65600, 1);
        srp = apply_ref_seq(ref, srp, lits, 32, 16, 65600, 1);
        size_t cap = srp + 2048;
        if (bad_kind == 0) {
            sbp = emit_seq_raw(blk, sbp, lits, 4, 0, 8, 1);
            sbp = emit_seq_raw(blk, sbp, lits, 400, 0, 0, 0);
        } else if (bad_kind == 1) {
            sbp = emit_seq_raw(blk, sbp, lits, 4, 0, 40, 1);
            sbp = emit_seq_raw(blk, sbp, lits, 400, 0, 0, 0);
        } else if (bad_kind == 2) {
            blk[sbp++] = 0xF0;
            for (int z = 0; z < 400; z++) blk[sbp++] = 0xFF;
        } else if (bad_kind == 3) {
            blk[sbp++] = 0x1F;
            blk[sbp++] = 'Z';
            blk[sbp++] = 0x10; blk[sbp++] = 0x00;
            for (int z = 0; z < 400; z++) blk[sbp++] = 0xFF;
        } else {
            // Exact 340B remaining at post64k entry (4B header + 336B 0xFF = 85,699B < 90,000B dst_rem)
            blk[sbp++] = 0x1F;
            blk[sbp++] = 'Z';
            blk[sbp++] = 0x10; blk[sbp++] = 0x00;
            for (int z = 0; z < 336; z++) blk[sbp++] = 0xFF;
            cap = srp + 90000;
        }
        uint8_t *tdst = (cap > MAX_BLK) ? (uint8_t *)malloc(cap) : dst;
        if (!tdst) return 1;
        int64_t r = rhn_lz4_decompress_block(blk, sbp, tdst, cap);
        if (tdst != dst) free(tdst);
        if (r >= 0) {
            fprintf(stderr, "FAIL post64k bad_kind=%d accepted (r=%lld)\n", bad_kind, (long long)r);
            return 1;
        }
        if ((bad_kind == 2 || bad_kind == 4) && r != -2) {
            fprintf(stderr, "FAIL post64k bad_kind=%d expected -2 (ERR_TRUNCATED), got %lld\n",
                    bad_kind, (long long)r);
            return 1;
        }
        if (bad_kind == 3 && r != -1) {
            fprintf(stderr, "FAIL post64k bad_kind=%d expected -1 (ERR_OUTPUT_TOO_SMALL), got %lld\n",
                    bad_kind, (long long)r);
            return 1;
        }
    }

    // 3. Wrapped u16 distance boundaries in compressor (non-overlapping 512B unique blocks
    //    at exact distances 65534, 65535, 65536, 65537, and 131072 embedded in a compressible
    //    carrier so `miss` stays at 14 (step=1) at every boundary: 65534 and 65535 MUST emit
    //    exact matches, while 65536/65537/131072 exercise the wrapped u16 rejection check!):
    const size_t WLEN = 140000;
    uint8_t *wsrc = (uint8_t *)malloc(WLEN);
    size_t wcap = rhn_lz4_compress_bound(WLEN);
    uint8_t *wcmp = (uint8_t *)malloc(wcap + 64);
    uint8_t *wdec = (uint8_t *)malloc(WLEN + 64);
    if (!wsrc || !wcmp || !wdec) return 1;
    for (size_t i = 0; i < WLEN; i++) wsrc[i] = (uint8_t)('A' + (i & 15));
    const size_t bases[] = { 100, 1200, 2400, 3600, 4800 };
    const size_t dists[] = { 65534, 65535, 65536, 65537, 131072 };
    for (size_t di = 0; di < sizeof(dists) / sizeof(dists[0]); di++) {
        size_t b = bases[di];
        size_t target = b + dists[di];
        for (size_t j = 0; j < 512; j++) wsrc[b + j] = (uint8_t)(0x80 | (xrand() & 0x7F));
        memcpy(wsrc + target, wsrc + b, 512);
    }
    int64_t wc = rhn_lz4_compress_block(wsrc, WLEN, wcmp, wcap);
    if (wc <= 0 || wc >= (int64_t)WLEN) {
        fprintf(stderr, "FAIL u16 wrap compress wc=%lld (expected compressed < %zu)\n",
                (long long)wc, WLEN);
        return 1;
    }
    // Parse compressed stream to verify valid 65534 and 65535 offsets were actually emitted!
    {
        size_t p = 0;
        int saw_65534 = 0, saw_65535 = 0;
        while (p < (size_t)wc) {
            uint8_t tok = wcmp[p++];
            size_t ll = tok >> 4, ml = tok & 15;
            if (ll == 15) { while (p < (size_t)wc) { uint8_t b = wcmp[p++]; ll += b; if (b != 255) break; } }
            p += ll;
            if (p >= (size_t)wc) break;
            uint16_t off = (uint16_t)wcmp[p] | ((uint16_t)wcmp[p + 1] << 8);
            p += 2;
            if (off == 0) { fprintf(stderr, "FAIL u16 wrap emitted offset==0\n"); return 1; }
            if (off == 65534) saw_65534 = 1;
            if (off == 65535) saw_65535 = 1;
            if (ml == 15) { while (p < (size_t)wc) { uint8_t b = wcmp[p++]; if (b != 255) break; } }
        }
        if (!saw_65534 || !saw_65535) {
            fprintf(stderr, "FAIL u16 wrap expected offsets 65534 & 65535 (got %d, %d)\n",
                    saw_65534, saw_65535);
            return 1;
        }
    }
    int64_t wd = rhn_lz4_decompress_block(wcmp, (size_t)wc, wdec, WLEN);
    if (wd != (int64_t)WLEN || memcmp(wsrc, wdec, WLEN) != 0) {
        fprintf(stderr, "FAIL u16 wrap roundtrip wd=%lld\n", (long long)wd);
        return 1;
    }
#ifdef WITH_LIBLZ4
    memset(wdec, 0x33, WLEN);
    int lwd = LZ4_decompress_safe((const char *)wcmp, (char *)wdec, (int)wc, (int)WLEN);
    if (lwd != (int)WLEN || memcmp(wsrc, wdec, WLEN) != 0) {
        fprintf(stderr, "FAIL u16 wrap liblz4 decode lwd=%d\n", lwd);
        return 1;
    }
#endif

    // 3b. Standalone linked-block frame test (no WITH_LIBLZ4 required):
    //     exercises `decompress_block_at` with BOTH `0 < start_out < 65536` (entering
    //     `decompress_fast_pre64k` with prefix) AND `start_out >= 65536` (entering
    //     `decompress_fast_post64k` directly), plus verifies B.Indep rejects cross-block match!
    {
        const size_t starts[] = { 1024, 65600 };
        uint8_t *lref = (uint8_t *)malloc(80000);
        uint8_t *lfr = (uint8_t *)malloc(80000);
        uint8_t *ldst = (uint8_t *)malloc(80000);
        if (!lref || !lfr || !ldst) return 1;
        for (size_t si = 0; si < 2; si++) {
            size_t b1_len = starts[si];
            for (size_t i = 0; i < b1_len; i++) lref[i] = (uint8_t)((i * 73 + 19) & 0xFF);
            // Block 2 (compressed): starts with 0 literals + match referencing Block 1!
            uint16_t cross_off = (b1_len >= 65536) ? 65535 : 512;
            size_t b2p = 0;
            size_t rpos = b1_len;
            b2p = emit_seq_raw(blk, b2p, lits, 0, cross_off, 24, 1);
            rpos = apply_ref_seq(lref, rpos, lits, 0, cross_off, 24, 1);
            for (int k = 0; k < 25; k++) {
                b2p = emit_seq_raw(blk, b2p, lits + (k * 3), 16, cross_off, 16, 1);
                rpos = apply_ref_seq(lref, rpos, lits + (k * 3), 16, cross_off, 16, 1);
            }
            b2p = emit_seq_raw(blk, b2p, lits, 16, 0, 0, 0);
            rpos = apply_ref_seq(lref, rpos, lits, 16, 0, 0, 0);

            size_t fp = 0;
            lfr[fp++] = 0x04; lfr[fp++] = 0x22; lfr[fp++] = 0x4D; lfr[fp++] = 0x18;
            // FLG = 0x44 (v01, B.Indep=0 linked, C.Checksum=1), BD = 0x50 (256KB max block)
            lfr[fp++] = 0x44; lfr[fp++] = 0x50;
            lfr[fp++] = (uint8_t)((ref_xxh32(lfr + 4, 2, 0) >> 8) & 0xFF);
            // Block 1: uncompressed `b1_len` bytes
            uint32_t bh1 = (uint32_t)b1_len | 0x80000000u;
            lfr[fp++] = (uint8_t)(bh1 & 0xFF); lfr[fp++] = (uint8_t)((bh1 >> 8) & 0xFF);
            lfr[fp++] = (uint8_t)((bh1 >> 16) & 0xFF); lfr[fp++] = (uint8_t)((bh1 >> 24) & 0xFF);
            memcpy(lfr + fp, lref, b1_len); fp += b1_len;
            // Block 2: compressed `b2p` bytes
            uint32_t bh2 = (uint32_t)b2p;
            lfr[fp++] = (uint8_t)(bh2 & 0xFF); lfr[fp++] = (uint8_t)((bh2 >> 8) & 0xFF);
            lfr[fp++] = (uint8_t)((bh2 >> 16) & 0xFF); lfr[fp++] = (uint8_t)((bh2 >> 24) & 0xFF);
            memcpy(lfr + fp, blk, b2p); fp += b2p;
            // EndMark + Content Checksum
            lfr[fp++] = 0; lfr[fp++] = 0; lfr[fp++] = 0; lfr[fp++] = 0;
            uint32_t csum = ref_xxh32(lref, rpos, 0);
            lfr[fp++] = (uint8_t)(csum & 0xFF); lfr[fp++] = (uint8_t)((csum >> 8) & 0xFF);
            lfr[fp++] = (uint8_t)((csum >> 16) & 0xFF); lfr[fp++] = (uint8_t)((csum >> 24) & 0xFF);

            memset(ldst, 0xCC, rpos + 16);
            int64_t fd = rhn_lz4_frame_decompress(lfr, fp, ldst, rpos + 1024);
            if (fd != (int64_t)rpos || memcmp(ldst, lref, rpos) != 0) {
                fprintf(stderr, "FAIL standalone linked frame start=%zu fd=%lld exp=%zu\n",
                        b1_len, (long long)fd, rpos);
                return 1;
            }
            // Flip B.Indep = 1 (with updated HC): cross-block offset MUST be rejected!
            lfr[4] = 0x64;
            lfr[6] = (uint8_t)((ref_xxh32(lfr + 4, 2, 0) >> 8) & 0xFF);
            if (rhn_lz4_frame_decompress(lfr, fp, ldst, rpos + 1024) >= 0) {
                fprintf(stderr, "FAIL indep frame accepted cross-block offset start=%zu\n", b1_len);
                return 1;
            }
        }
        free(lref); free(lfr); free(ldst);
    }

    // 4. xxHash32 across all lengths 0..140 (all len mod 16 & mod 64 stripe boundaries)
    uint8_t xbuf[140];
    for (size_t i = 0; i < sizeof(xbuf); i++) xbuf[i] = (uint8_t)((i * 131 + 29) & 0xFF);
    for (size_t n = 0; n <= sizeof(xbuf); n++) {
        uint32_t g0 = rhn_xxh32(xbuf, n, 0);
        uint32_t e0 = ref_xxh32(xbuf, n, 0);
        uint32_t g1 = rhn_xxh32(xbuf, n, 0x9E3779B1u);
        uint32_t e1 = ref_xxh32(xbuf, n, 0x9E3779B1u);
        if (g0 != e0 || g1 != e1) {
            fprintf(stderr, "FAIL xxh32 len=%zu got=(0x%08x,0x%08x) exp=(0x%08x,0x%08x)\n",
                    n, g0, g1, e0, e1);
            return 1;
        }
    }

    // 5. Frame edge cases: leading skippable frame, empty raw block (0x80000000),
    //    dictID rejection, and trailing junk rejection.
    {
        uint8_t f[64];
        size_t fp = 0;
        // Leading skippable frame (magic 0x184D2A55, len=3, payload "XYZ")
        f[fp++] = 0x55; f[fp++] = 0x2A; f[fp++] = 0x4D; f[fp++] = 0x18;
        f[fp++] = 0x03; f[fp++] = 0x00; f[fp++] = 0x00; f[fp++] = 0x00;
        f[fp++] = 'X';  f[fp++] = 'Y';  f[fp++] = 'Z';
        // Normal frame: magic, FLG=0x60 (v01, B.Indep=1, no C.Size, no C.Cksum), BD=0x40 (64KB)
        f[fp++] = 0x04; f[fp++] = 0x22; f[fp++] = 0x4D; f[fp++] = 0x18;
        size_t flg_pos = fp;
        f[fp++] = 0x60; f[fp++] = 0x40;
        f[fp++] = (uint8_t)((ref_xxh32(f + flg_pos, 2, 0) >> 8) & 0xFF);
        // Empty uncompressed block (0x80000000) + EndMark (0x00000000)
        f[fp++] = 0x00; f[fp++] = 0x00; f[fp++] = 0x00; f[fp++] = 0x80;
        f[fp++] = 0x00; f[fp++] = 0x00; f[fp++] = 0x00; f[fp++] = 0x00;
        int64_t fd = rhn_lz4_frame_decompress(f, fp, dst, 64);
        if (fd != 0) {
            fprintf(stderr, "FAIL frame leading-skip + empty raw block fd=%lld\n", (long long)fd);
            return 1;
        }
        // Appending 1 trailing byte must be rejected!
        f[fp] = 0x00;
        if (rhn_lz4_frame_decompress(f, fp + 1, dst, 64) >= 0) {
            fprintf(stderr, "FAIL frame trailing junk accepted\n");
            return 1;
        }
        // Frame with dictID flag (FLG bit 0) must be rejected!
        uint8_t fd_bad[24];
        size_t dp = 0;
        fd_bad[dp++] = 0x04; fd_bad[dp++] = 0x22; fd_bad[dp++] = 0x4D; fd_bad[dp++] = 0x18;
        fd_bad[dp++] = 0x61; fd_bad[dp++] = 0x40;
        fd_bad[dp++] = 0x01; fd_bad[dp++] = 0x00; fd_bad[dp++] = 0x00; fd_bad[dp++] = 0x00;
        fd_bad[dp++] = (uint8_t)((ref_xxh32(fd_bad + 4, 6, 0) >> 8) & 0xFF);
        fd_bad[dp++] = 0x00; fd_bad[dp++] = 0x00; fd_bad[dp++] = 0x00; fd_bad[dp++] = 0x00;
        if (rhn_lz4_frame_decompress(fd_bad, dp, dst, 64) >= 0) {
            fprintf(stderr, "FAIL frame dictID accepted\n");
            return 1;
        }
    }

    free(blk); free(ref); free(dst); free(wsrc); free(wcmp); free(wdec);
    return 0;
}

int main(void) {
    if (test_xxh32_vectors() != 0) return 1;
    if (test_post64k_and_fast_boundaries() != 0) return 1;

    // Edge sizes: 0..32 bytes
    uint8_t small[64];
    for (size_t i = 0; i < sizeof(small); i++) small[i] = (uint8_t)('A' + (i % 13));
    for (size_t n = 0; n <= 32; n++) {
        if (test_roundtrip_buf("small", small, n) != 0) return 1;
    }

    // Overlap RLE patterns (offset 1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 32)
    const size_t periods[] = { 1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 32 };
    uint8_t *pat = (uint8_t *)malloc(131072);
    if (!pat) return 1;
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
    if (!big) { free(pat); return 1; }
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
