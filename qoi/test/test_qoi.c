// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "qoi.h"

static uint32_t g_checks = 0;

static void check_i32(const char *label, int32_t got, int32_t exp) {
    g_checks++;
    if (got != exp) {
        fprintf(stderr, "FAIL [%s]: got %d, expected %d\n", label, got, exp);
        exit(1);
    }
}

static void check_u32(const char *label, uint32_t got, uint32_t exp) {
    g_checks++;
    if (got != exp) {
        fprintf(stderr, "FAIL [%s]: got %u (0x%x), expected %u (0x%x)\n", label, got, got, exp, exp);
        exit(1);
    }
}

static void check_sz(const char *label, size_t got, size_t exp) {
    g_checks++;
    if (got != exp) {
        fprintf(stderr, "FAIL [%s]: got %zu, expected %zu\n", label, got, exp);
        exit(1);
    }
}

static void check_bytes(const char *label, const uint8_t *got, const uint8_t *exp, size_t n) {
    g_checks++;
    if (n > 0 && memcmp(got, exp, n) != 0) {
        for (size_t i = 0; i < n; i++) {
            if (got[i] != exp[i]) {
                fprintf(stderr, "FAIL [%s]: first mismatch at byte %zu: got 0x%02x, exp 0x%02x\n",
                        label, i, got[i], exp[i]);
                exit(1);
            }
        }
    }
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

// ============================================================================
// 1. QOI Tests
// ============================================================================

static void test_qoi(void) {
    uint8_t *raw = (uint8_t *)malloc(128 * 96 * 4);
    uint8_t *enc = (uint8_t *)malloc(128 * 96 * 5 + 64);
    uint8_t *dec = (uint8_t *)malloc(128 * 96 * 4);
    if (!raw || !enc || !dec) exit(2);

    // 1a. Synthetic pattern exercising RUN (>62), INDEX, DIFF, LUMA, RGB, RGBA
    const uint32_t W = 128, H = 96;
    uint32_t rng = 0x517cc1b7u;
    for (uint32_t y = 0; y < H; y++) {
        for (uint32_t x = 0; x < W; x++) {
            size_t idx = ((size_t)y * W + x) * 4;
            if (y < 16) {
                // Long flat run (> 100 identical pixels)
                raw[idx + 0] = 42; raw[idx + 1] = 100; raw[idx + 2] = 200; raw[idx + 3] = 255;
            } else if (y < 32) {
                // Smooth +-1 gradient (triggers QOI_OP_DIFF)
                raw[idx + 0] = (uint8_t)(x & 0xFFu);
                raw[idx + 1] = (uint8_t)((x + y) & 0xFFu);
                raw[idx + 2] = (uint8_t)((255u - x) & 0xFFu);
                raw[idx + 3] = 255;
            } else if (y < 48) {
                // Medium green steps (triggers QOI_OP_LUMA)
                raw[idx + 0] = (uint8_t)((x * 11u) & 0xFFu);
                raw[idx + 1] = (uint8_t)((x * 10u) & 0xFFu);
                raw[idx + 2] = (uint8_t)((x * 9u) & 0xFFu);
                raw[idx + 3] = 255;
            } else if (y < 64) {
                // Repeating 4-color palette (triggers QOI_OP_INDEX)
                uint8_t c = (uint8_t)((x + y) & 3u);
                raw[idx + 0] = (uint8_t)(c * 80u);
                raw[idx + 1] = (uint8_t)(255u - c * 60u);
                raw[idx + 2] = (uint8_t)(c * 50u + 10u);
                raw[idx + 3] = (uint8_t)(c == 2 ? 128 : 255);
            } else {
                // High-entropy noise with varying alpha (triggers RGB & RGBA)
                rng = rng * 1664525u + 1013904223u;
                raw[idx + 0] = (uint8_t)(rng >> 24);
                rng = rng * 1664525u + 1013904223u;
                raw[idx + 1] = (uint8_t)(rng >> 24);
                rng = rng * 1664525u + 1013904223u;
                raw[idx + 2] = (uint8_t)(rng >> 24);
                rng = rng * 1664525u + 1013904223u;
                raw[idx + 3] = (y < 80) ? 255u : (uint8_t)(rng >> 24);
            }
        }
    }

    size_t max_sz = rhn_qoi_max_encoded_size(W, H, 4);
    check_sz("qoi/max_sz_rgba", max_sz, 14 + (size_t)W * H * 5 + 8);

    size_t enc_len = 0;
    check_i32("qoi/enc_rgba", rhn_qoi_encode(raw, W * H * 4, W, H, 4, 0, enc, max_sz, &enc_len), 0);

    QoiInfo info;
    size_t dec_len = 0;
    check_i32("qoi/dec_rgba", rhn_qoi_decode(enc, enc_len, 0, dec, W * H * 4, &info, &dec_len), 0);
    check_u32("qoi/info_w", info.width, W);
    check_u32("qoi/info_h", info.height, H);
    check_u32("qoi/info_ch", info.channels, 4);
    check_u32("qoi/info_cs", info.colorspace, 0);
    check_sz("qoi/dec_len", dec_len, W * H * 4);
    check_bytes("qoi/roundtrip_rgba", dec, raw, W * H * 4);

    // 1b. RGB encode -> native RGB decode + forced RGBA decode (alpha=255)
    uint8_t rgb_raw[17 * 13 * 3];
    for (size_t i = 0; i < sizeof(rgb_raw); i++) rgb_raw[i] = (uint8_t)((i * 37u + 11u) & 0xFFu);
    size_t rgb_enc_len = 0;
    check_i32("qoi/enc_rgb", rhn_qoi_encode(rgb_raw, sizeof(rgb_raw), 17, 13, 3, 1, enc, max_sz, &rgb_enc_len), 0);
    check_i32("qoi/dec_rgb", rhn_qoi_decode(enc, rgb_enc_len, 3, dec, sizeof(rgb_raw), &info, &dec_len), 0);
    check_u32("qoi/rgb_cs", info.colorspace, 1);
    check_bytes("qoi/roundtrip_rgb", dec, rgb_raw, sizeof(rgb_raw));

    check_i32("qoi/dec_rgb_as_rgba", rhn_qoi_decode(enc, rgb_enc_len, 4, dec, 17 * 13 * 4, &info, &dec_len), 0);
    check_sz("qoi/dec_rgb_as_rgba_len", dec_len, 17 * 13 * 4);
    for (size_t p = 0; p < 17 * 13; p++) {
        check_u32("qoi/rgb2rgba_r", dec[p * 4 + 0], rgb_raw[p * 3 + 0]);
        check_u32("qoi/rgb2rgba_g", dec[p * 4 + 1], rgb_raw[p * 3 + 1]);
        check_u32("qoi/rgb2rgba_b", dec[p * 4 + 2], rgb_raw[p * 3 + 2]);
        check_u32("qoi/rgb2rgba_a", dec[p * 4 + 3], 255u);
    }

    // 1c. Hand-crafted QOI stream explicitly testing all 6 opcodes
    uint8_t craft[64];
    size_t cp = 0;
    memcpy(craft + cp, "qoif", 4); cp += 4;
    put_be32(craft + cp, 7); cp += 4; // 7 pixels
    put_be32(craft + cp, 1); cp += 4;
    craft[cp++] = 4; craft[cp++] = 0;
    // px 0: QOI_OP_RGB (10, 20, 30, 255) -> hash = (30+100+210+2805)&63 = 3145&63 = 9
    craft[cp++] = 0xFE; craft[cp++] = 10; craft[cp++] = 20; craft[cp++] = 30;
    // px 1: QOI_OP_DIFF dr=+1 (3), dg=-2 (0), db=0 (2) -> (11, 18, 30, 255)
    craft[cp++] = (uint8_t)(0x40u | (3u << 4) | (0u << 2) | 2u);
    // px 2: QOI_OP_LUMA dg=+10 (42), dr-dg=-3 (5), db-dg=+4 (12) -> (18, 28, 44, 255)
    craft[cp++] = (uint8_t)(0x80u | 42u); craft[cp++] = (uint8_t)((5u << 4) | 12u);
    // px 3: QOI_OP_RGBA (100, 110, 120, 50)
    craft[cp++] = 0xFF; craft[cp++] = 100; craft[cp++] = 110; craft[cp++] = 120; craft[cp++] = 50;
    // px 4..5: QOI_OP_RUN len=2 (0xC0 | 1) -> two copies of (100, 110, 120, 50)
    craft[cp++] = 0xC1;
    // px 6: QOI_OP_INDEX idx=9 -> (10, 20, 30, 255)
    craft[cp++] = 9;
    // 8-byte end marker
    memset(craft + cp, 0, 7); cp += 7; craft[cp++] = 1;

    const uint8_t exp_craft[28] = {
        10, 20, 30, 255,
        11, 18, 30, 255,
        18, 28, 44, 255,
        100, 110, 120, 50,
        100, 110, 120, 50,
        100, 110, 120, 50,
        10, 20, 30, 255,
    };
    check_i32("qoi/craft_dec", rhn_qoi_decode(craft, cp, 4, dec, 28, &info, &dec_len), 0);
    check_bytes("qoi/craft_bytes", dec, exp_craft, 28);

    // 1c-2. Audit P0-5 regression: leading QOI_OP_RUN must insert initial (0,0,0,255) at index slot 53!
    {
        uint8_t run_idx[28];
        memcpy(run_idx, "qoif", 4);
        put_be32(run_idx + 4, 3); put_be32(run_idx + 8, 1);
        run_idx[12] = 4; run_idx[13] = 0;
        run_idx[14] = 0xC0u;                         // RUN(1) of initial (0,0,0,255) -> updates index[53]
        run_idx[15] = 0xFEu; run_idx[16] = 1; run_idx[17] = 2; run_idx[18] = 3; // RGB(1,2,3,255)
        run_idx[19] = 53u;                           // INDEX(53) -> must recall (0,0,0,255)!
        memset(run_idx + 20, 0, 7); run_idx[27] = 1; // End marker
        const uint8_t exp_run_idx[12] = { 0, 0, 0, 255,  1, 2, 3, 255,  0, 0, 0, 255 };
        check_i32("qoi/run_updates_idx_dec", rhn_qoi_decode(run_idx, 28, 4, dec, 12, &info, &dec_len), 0);
        check_bytes("qoi/run_updates_idx_px", dec, exp_run_idx, 12);
    }

    // 1d. Adversarial QOI rejection tests
    // Corrupt magic
    craft[0] = 'X';
    check_i32("qoi/bad_magic", rhn_qoi_decode(craft, cp, 4, dec, 28, &info, &dec_len), -3);
    craft[0] = 'q';

    // Huge dimensions (16385 x 1 and 16384 x 16384 > 64 MiB)
    put_be32(craft + 4, 16385);
    check_i32("qoi/huge_w", rhn_qoi_decode(craft, cp, 4, dec, 28, &info, &dec_len), -4);
    put_be32(craft + 4, 16384); put_be32(craft + 8, 16384);
    check_i32("qoi/huge_area", rhn_qoi_decode(craft, cp, 4, dec, 28, &info, &dec_len), -4);
    put_be32(craft + 4, 7); put_be32(craft + 8, 1);

    // Corrupt end marker
    craft[cp - 1] = 2;
    check_i32("qoi/bad_end_marker", rhn_qoi_decode(craft, cp, 4, dec, 28, &info, &dec_len), -5);
    craft[cp - 1] = 1;

    // Truncated stream
    check_i32("qoi/truncated", rhn_qoi_decode(craft, 10, 4, dec, 28, &info, &dec_len), -2);

    // Over-long RUN exceeding total_px (width=2, height=1, RUN=10)
    uint8_t overrun[32];
    memcpy(overrun, "qoif", 4);
    put_be32(overrun + 4, 2); put_be32(overrun + 8, 1);
    overrun[12] = 4; overrun[13] = 0;
    overrun[14] = (uint8_t)(0xC0u | 9u); // run of 10 pixels on a 2-pixel image!
    memset(overrun + 15, 0, 7); overrun[22] = 1;
    check_i32("qoi/run_overrun", rhn_qoi_decode(overrun, 23, 4, dec, 64, &info, &dec_len), -5);

    // Checked-export wrapper
    int32_t chk_rc = -99;
    rhenium_checked_status_t cst = rhn_qoi_decode_checked(craft, cp, 4, dec, 28, &info, &dec_len, &chk_rc);
    check_i32("qoi/checked_st", (int32_t)cst, (int32_t)RHENIUM_CHECKED_OK);
    check_i32("qoi/checked_rc", chk_rc, 0);

    free(raw);
    free(enc);
    free(dec);
}


int main(void) {
    test_qoi();
    printf("PASS: qoi.codec QOI v1.0 suite (%u checks passed)\n", g_checks);
    return 0;
}
