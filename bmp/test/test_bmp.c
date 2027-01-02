// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bmp.h"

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

static void put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

// ============================================================================
// 3. Hardened Windows BMP v1/v3/v4/v5 Tests
// ============================================================================

static void make_bmp_v3_header(
    uint8_t *buf, uint32_t pixel_off, uint32_t file_sz,
    int32_t w, int32_t h, uint16_t bpp, uint32_t comp, uint32_t clr_used
) {
    memset(buf, 0, 54);
    buf[0] = 'B'; buf[1] = 'M';
    put_le32(buf + 2, file_sz);
    put_le32(buf + 10, pixel_off);
    put_le32(buf + 14, 40);
    put_le32(buf + 18, (uint32_t)w);
    put_le32(buf + 22, (uint32_t)h);
    put_le16(buf + 26, 1);
    put_le16(buf + 28, bpp);
    put_le32(buf + 30, comp);
    put_le32(buf + 46, clr_used);
}

static void test_bmp(void) {
    uint8_t bmp[4096];
    uint8_t rgba[4096];
    BmpInfo info;
    size_t out_n = 0;

    // 3a. BMP v1 (BITMAPCOREHEADER 12B), 8-bit 3x2 bottom-up with 3-byte BGR palette
    {
        memset(bmp, 0, sizeof(bmp));
        bmp[0] = 'B'; bmp[1] = 'M';
        uint32_t px_off = 14 + 12 + 4 * 3; // 4-entry 3-byte palette
        put_le32(bmp + 2, px_off + 8);
        put_le32(bmp + 10, px_off);
        put_le32(bmp + 14, 12);
        put_le16(bmp + 18, 3); put_le16(bmp + 20, 2);
        put_le16(bmp + 22, 1); put_le16(bmp + 24, 8);
        // Palette BGR: [0]=black, [1]=red(0,0,255), [2]=green(0,255,0), [3]=blue(255,0,0)
        uint8_t *pal = bmp + 26;
        pal[0]=0; pal[1]=0; pal[2]=0;
        pal[3]=0; pal[4]=0; pal[5]=255;
        pal[6]=0; pal[7]=255; pal[8]=0;
        pal[9]=255; pal[10]=0; pal[11]=0;
        // Row 0 in file = bottom row (y=1): [3, 2, 1, pad=0]
        bmp[px_off + 0] = 3; bmp[px_off + 1] = 2; bmp[px_off + 2] = 1;
        // Row 1 in file = top row (y=0): [1, 0, 3, pad=0]
        bmp[px_off + 4] = 1; bmp[px_off + 5] = 0; bmp[px_off + 6] = 3;

        check_i32("bmp/v1_8bpp", rhn_bmp_decode_rgba(bmp, px_off + 8, rgba, sizeof(rgba), &info, &out_n), 0);
        check_u32("bmp/v1_dib", info.dib_size, 12);
        check_sz("bmp/v1_len", out_n, 3 * 2 * 4);
        // Top-left (0,0) = pal[1] = red
        check_u32("bmp/v1_00_r", rgba[0], 255); check_u32("bmp/v1_00_g", rgba[1], 0); check_u32("bmp/v1_00_b", rgba[2], 0);
        // Bottom-left (0,1) = pal[3] = blue
        check_u32("bmp/v1_01_b", rgba[3 * 4 + 2], 255);
    }

    // 3b. BMP v3 1-bit (9 x 2, top-down h=-2)
    {
        uint32_t px_off = 54 + 2 * 4;
        make_bmp_v3_header(bmp, px_off, px_off + 8, 9, -2, 1, 0, 2);
        // Palette: 0 = (10,20,30) RGB -> BGR0=(30,20,10,0); 1 = (240,250,255) -> (255,250,240,0)
        bmp[54]=30; bmp[55]=20; bmp[56]=10; bmp[57]=0;
        bmp[58]=255; bmp[59]=250; bmp[60]=240; bmp[61]=0;
        // Row 0 (top): bits 10101010 1_______ -> 0xAA, 0x80, 0, 0
        bmp[px_off + 0] = 0xAA; bmp[px_off + 1] = 0x80; bmp[px_off + 2] = 0; bmp[px_off + 3] = 0;
        // Row 1 (bot): bits 01010101 0_______ -> 0x55, 0x00, 0, 0
        bmp[px_off + 4] = 0x55; bmp[px_off + 5] = 0x00; bmp[px_off + 6] = 0; bmp[px_off + 7] = 0;
        check_i32("bmp/v3_1bpp", rhn_bmp_decode_rgba(bmp, px_off + 8, rgba, sizeof(rgba), &info, &out_n), 0);
        check_u32("bmp/v3_1bpp_td", info.top_down, 1);
        // Pixel (0,0)=1 -> (240,250,255,255), Pixel (8,0)=1, Pixel (0,1)=0 -> (10,20,30,255)
        check_u32("bmp/v3_1bpp_00_r", rgba[0], 240);
        check_u32("bmp/v3_1bpp_80_r", rgba[8 * 4 + 0], 240);
        check_u32("bmp/v3_1bpp_01_r", rgba[9 * 4 + 0], 10);
    }

    // 3c. BMP v3 4-bit (5 x 1)
    {
        uint32_t px_off = 54 + 16 * 4;
        make_bmp_v3_header(bmp, px_off, px_off + 4, 5, 1, 4, 0, 16);
        for (uint32_t i = 0; i < 16; i++) {
            bmp[54 + i * 4 + 0] = (uint8_t)(i * 10u);
            bmp[54 + i * 4 + 1] = (uint8_t)(i * 12u);
            bmp[54 + i * 4 + 2] = (uint8_t)(i * 15u);
            bmp[54 + i * 4 + 3] = 0;
        }
        // Pixels [1, 2, 3, 4, 15] -> 0x12, 0x34, 0xF0, pad=0
        bmp[px_off + 0] = 0x12; bmp[px_off + 1] = 0x34; bmp[px_off + 2] = 0xF0; bmp[px_off + 3] = 0x00;
        check_i32("bmp/v3_4bpp", rhn_bmp_decode_rgba(bmp, px_off + 4, rgba, sizeof(rgba), &info, &out_n), 0);
        check_u32("bmp/v3_4bpp_p0_r", rgba[0], 15);
        check_u32("bmp/v3_4bpp_p4_r", rgba[4 * 4 + 0], 225);
    }

    // 3d. BMP v3 24-bit (3 x 2 bottom-up with 3-byte row padding -> stride=12)
    {
        uint32_t px_off = 54;
        make_bmp_v3_header(bmp, px_off, px_off + 24, 3, 2, 24, 0, 0);
        memset(bmp + px_off, 0, 24);
        // Bottom row (y=1): px0=(B=1,G=2,R=3)
        bmp[px_off + 0] = 1; bmp[px_off + 1] = 2; bmp[px_off + 2] = 3;
        // Top row (y=0) starts at +12: px0=(B=10,G=20,R=30)
        bmp[px_off + 12] = 10; bmp[px_off + 13] = 20; bmp[px_off + 14] = 30;
        check_i32("bmp/v3_24bpp", rhn_bmp_decode_rgba(bmp, px_off + 24, rgba, sizeof(rgba), &info, &out_n), 0);
        check_u32("bmp/v3_24bpp_top_r", rgba[0], 30);
        check_u32("bmp/v3_24bpp_bot_r", rgba[3 * 4 + 0], 3);
    }

    // 3e. BMP v3 16-bit BI_BITFIELDS (RGB565)
    {
        uint32_t px_off = 54 + 12;
        make_bmp_v3_header(bmp, px_off, px_off + 4, 2, 1, 16, 3, 0);
        put_le32(bmp + 54, 0xF800u); put_le32(bmp + 58, 0x07E0u); put_le32(bmp + 62, 0x001Fu);
        // px0 = pure red (0xF800), px1 = pure green (0x07E0)
        put_le16(bmp + px_off + 0, 0xF800u);
        put_le16(bmp + px_off + 2, 0x07E0u);
        check_i32("bmp/v3_565", rhn_bmp_decode_rgba(bmp, px_off + 4, rgba, sizeof(rgba), &info, &out_n), 0);
        check_u32("bmp/v3_565_p0_r", rgba[0], 255); check_u32("bmp/v3_565_p0_g", rgba[1], 0);
        check_u32("bmp/v3_565_p1_r", rgba[4], 0);   check_u32("bmp/v3_565_p1_g", rgba[5], 255);
    }

    // 3f. BMP v5 (124B) 32-bit BI_BITFIELDS with custom RGBA masks (including alpha!)
    {
        memset(bmp, 0, sizeof(bmp));
        uint32_t px_off = 14 + 124;
        bmp[0] = 'B'; bmp[1] = 'M';
        put_le32(bmp + 2, px_off + 8);
        put_le32(bmp + 10, px_off);
        put_le32(bmp + 14, 124);
        put_le32(bmp + 18, 2);
        put_le32(bmp + 22, (uint32_t)(-1)); // top-down
        put_le16(bmp + 26, 1);
        put_le16(bmp + 28, 32);
        put_le32(bmp + 30, 3); // BI_BITFIELDS
        // Inline V4/V5 masks at offsets 54, 58, 62, 66 (RGBA8888):
        put_le32(bmp + 54, 0x000000FFu); // R
        put_le32(bmp + 58, 0x0000FF00u); // G
        put_le32(bmp + 62, 0x00FF0000u); // B
        put_le32(bmp + 66, 0xFF000000u); // A
        put_le32(bmp + px_off + 0, 0x80332211u); // R=0x11, G=0x22, B=0x33, A=0x80
        put_le32(bmp + px_off + 4, 0xFF665544u);
        check_i32("bmp/v5_32bf", rhn_bmp_decode_rgba(bmp, px_off + 8, rgba, sizeof(rgba), &info, &out_n), 0);
        check_u32("bmp/v5_dib", info.dib_size, 124);
        check_u32("bmp/v5_r", rgba[0], 0x11); check_u32("bmp/v5_g", rgba[1], 0x22);
        check_u32("bmp/v5_b", rgba[2], 0x33); check_u32("bmp/v5_a", rgba[3], 0x80);
        check_u32("bmp/v5_p1_a", rgba[7], 0xFF);
    }

    // 3g. BMP v3 BI_RLE8 (4 x 3): encoded run, odd absolute mode + pad, delta escape, EOL, EOF
    {
        uint32_t px_off = 54 + 4 * 4;
        uint8_t rle[] = {
            // Bottom row (y=0 in RLE, dst row=2): encoded run of 2 x idx 1, then delta (+1, 0), encoded 1 x idx 2, EOL
            2, 1,  0, 2, 1, 0,  1, 2,  0, 0,
            // Middle row (y=1, dst row=1): absolute 3 bytes [3, 2, 1] + 1 pad byte, EOL
            0, 3,  3, 2, 1, 0,  0, 0,
            // Top row (y=2, dst row=0): encoded run of 4 x idx 3, EOF
            4, 3,  0, 1
        };
        make_bmp_v3_header(bmp, px_off, px_off + (uint32_t)sizeof(rle), 4, 3, 8, 1, 4);
        // Palette: [0]=black, [1]=R(100,0,0), [2]=G(0,150,0), [3]=B(0,0,200)
        memset(bmp + 54, 0, 16);
        bmp[54 + 4 + 2] = 100;
        bmp[54 + 8 + 1] = 150;
        bmp[54 + 12 + 0] = 200;
        memcpy(bmp + px_off, rle, sizeof(rle));

        check_i32("bmp/rle8", rhn_bmp_decode_rgba(bmp, px_off + sizeof(rle), rgba, sizeof(rgba), &info, &out_n), 0);
        // Top row (dst y=0): all 4 pixels = idx 3 (0,0,200,255)
        check_u32("bmp/rle8_top_b", rgba[2], 200);
        check_u32("bmp/rle8_top3_b", rgba[3 * 4 + 2], 200);
        // Middle row (dst y=1): [3, 2, 1, skipped(0,0,0,0)]
        check_u32("bmp/rle8_mid0_b", rgba[4 * 4 + 2], 200);
        check_u32("bmp/rle8_mid1_g", rgba[5 * 4 + 1], 150);
        check_u32("bmp/rle8_mid2_r", rgba[6 * 4 + 0], 100);
        check_u32("bmp/rle8_mid3_a", rgba[7 * 4 + 3], 0);
        // Bottom row (dst y=2): [1, 1, skipped(0,0,0,0), 2]
        check_u32("bmp/rle8_bot0_r", rgba[8 * 4 + 0], 100);
        check_u32("bmp/rle8_bot2_a", rgba[10 * 4 + 3], 0);
        check_u32("bmp/rle8_bot3_g", rgba[11 * 4 + 1], 150);
    }

    // 3h. Adversarial BMP CVE rejection suite
    {
        // INT32_MIN (-2147483648 = 0x80000000) height CVE!
        make_bmp_v3_header(bmp, 54, 128, 4, (int32_t)0x80000000u, 24, 0, 0);
        check_i32("bmp_adv/int32_min_h", rhn_bmp_decode_rgba(bmp, 128, rgba, sizeof(rgba), &info, &out_n), -3);

        // Negative width
        make_bmp_v3_header(bmp, 54, 128, -4, 4, 24, 0, 0);
        check_i32("bmp_adv/neg_w", rhn_bmp_decode_rgba(bmp, 128, rgba, sizeof(rgba), &info, &out_n), -3);

        // Huge dimensions / row-stride overflow
        make_bmp_v3_header(bmp, 54, 128, 0x20000000, 4, 32, 0, 0);
        check_i32("bmp_adv/stride_ovf", rhn_bmp_decode_rgba(bmp, 128, rgba, sizeof(rgba), &info, &out_n), -4);

        // Top-down RLE8 forbidden by BMP spec
        make_bmp_v3_header(bmp, 70, 128, 4, -4, 8, 1, 4);
        check_i32("bmp_adv/td_rle8", rhn_bmp_decode_rgba(bmp, 128, rgba, sizeof(rgba), &info, &out_n), -3);

        // OOB clr_used (300 > 256)
        make_bmp_v3_header(bmp, 1300, 1400, 2, 2, 8, 0, 300);
        check_i32("bmp_adv/clr_used_300", rhn_bmp_decode_rgba(bmp, 1400, rgba, sizeof(rgba), &info, &out_n), -6);

        // OOB pixel palette index (clr_used=2, pixel=5)
        make_bmp_v3_header(bmp, 62, 66, 2, 1, 8, 0, 2);
        memset(bmp + 54, 0, 12);
        bmp[62] = 5; bmp[63] = 0;
        check_i32("bmp_adv/pal_idx_oob", rhn_bmp_decode_rgba(bmp, 66, rgba, sizeof(rgba), &info, &out_n), -7);

        // Overlapping BI_BITFIELDS masks
        make_bmp_v3_header(bmp, 66, 74, 2, 1, 32, 3, 0);
        put_le32(bmp + 54, 0x00FF0000u); put_le32(bmp + 58, 0x000FFF00u); put_le32(bmp + 62, 0x000000FFu);
        check_i32("bmp_adv/overlap_mask", rhn_bmp_decode_rgba(bmp, 74, rgba, sizeof(rgba), &info, &out_n), -3);

        // RLE8 OOB encoded run (count=20 on width=4)
        make_bmp_v3_header(bmp, 70, 76, 4, 2, 8, 1, 4);
        memset(bmp + 54, 0, 16);
        bmp[70] = 20; bmp[71] = 1; bmp[72] = 0; bmp[73] = 1;
        check_i32("bmp_adv/rle8_oob_run", rhn_bmp_decode_rgba(bmp, 74, rgba, sizeof(rgba), &info, &out_n), -8);

        // RLE8 OOB delta (dx=200 on width=4)
        bmp[70] = 0; bmp[71] = 2; bmp[72] = 200; bmp[73] = 0;
        check_i32("bmp_adv/rle8_oob_delta", rhn_bmp_decode_rgba(bmp, 74, rgba, sizeof(rgba), &info, &out_n), -8);

        // RLE8 OOB delta (dy=50 on height=2)
        bmp[70] = 0; bmp[71] = 2; bmp[72] = 0; bmp[73] = 50;
        check_i32("bmp_adv/rle8_oob_delta_y", rhn_bmp_decode_rgba(bmp, 74, rgba, sizeof(rgba), &info, &out_n), -8);

        // RLE8 OOB absolute mode (lit_n=6 on width=4)
        make_bmp_v3_header(bmp, 70, 80, 4, 2, 8, 1, 4);
        memset(bmp + 54, 0, 16);
        bmp[70] = 0; bmp[71] = 6; bmp[72] = 1; bmp[73] = 1; bmp[74] = 1; bmp[75] = 1; bmp[76] = 1; bmp[77] = 1;
        bmp[78] = 0; bmp[79] = 1;
        check_i32("bmp_adv/rle8_oob_abs", rhn_bmp_decode_rgba(bmp, 80, rgba, sizeof(rgba), &info, &out_n), -8);

        // Audit P1-4 regression: RLE8 stream missing End-Of-Bitmap (00 01) MUST fail with ERR_TRUNCATED (-2)!
        make_bmp_v3_header(bmp, 70, 72, 4, 3, 8, 1, 4);
        memset(bmp + 54, 0, 16);
        bmp[70] = 4; bmp[71] = 1; // Only 2 bytes, no 00 01 EOB!
        check_i32("bmp_adv/rle8_missing_eob", rhn_bmp_decode_rgba(bmp, 72, rgba, sizeof(rgba), &info, &out_n), -2);

        // Additional coverage: 32-bit BI_ALPHABITFIELDS on v3 40B header + 16-bit BI_RGB + v4 108B header
        make_bmp_v3_header(bmp, 70, 74, 1, -1, 32, 6, 0);
        put_le32(bmp + 54, 0x000000FFu); put_le32(bmp + 58, 0x0000FF00u);
        put_le32(bmp + 62, 0x00FF0000u); put_le32(bmp + 66, 0xFF000000u);
        put_le32(bmp + 70, 0x80332211u); // R=0x11, G=0x22, B=0x33, A=0x80
        check_i32("bmp/alphabitfields", rhn_bmp_decode_rgba(bmp, 74, rgba, sizeof(rgba), &info, &out_n), 0);
        check_u32("bmp/abf_r", rgba[0], 0x11); check_u32("bmp/abf_g", rgba[1], 0x22);
        check_u32("bmp/abf_b", rgba[2], 0x33); check_u32("bmp/abf_a", rgba[3], 0x80);

        make_bmp_v3_header(bmp, 54, 58, 1, -1, 16, 0, 0);
        // 16-bit BI_RGB 5-5-5: R=31, G=0, B=31 -> (31<<10)|31 = 0x7C1F
        bmp[54] = 0x1Fu; bmp[55] = 0x7Cu; bmp[56] = 0; bmp[57] = 0;
        check_i32("bmp/16_rgb", rhn_bmp_decode_rgba(bmp, 58, rgba, sizeof(rgba), &info, &out_n), 0);
        check_u32("bmp/16_rgb_r", rgba[0], 255); check_u32("bmp/16_rgb_g", rgba[1], 0);
        check_u32("bmp/16_rgb_b", rgba[2], 255); check_u32("bmp/16_rgb_a", rgba[3], 255);

        // Checked-export wrapper
        int32_t chk_rc = -99;
        rhenium_checked_status_t cst = rhn_bmp_parse_header_checked(bmp, 58, &info, &chk_rc);
        check_i32("bmp/checked_st", (int32_t)cst, (int32_t)RHENIUM_CHECKED_OK);
        check_i32("bmp/checked_rc", chk_rc, 0);
    }
}


int main(void) {
    test_bmp();
    printf("PASS: bmp.decoder Hardened BMP suite (%u checks passed)\n", g_checks);
    return 0;
}
