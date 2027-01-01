// Copyright (c) 2026 Stanislav Pidhorskyi <stpidhorskyi@gmail.com>
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "qoi.h"
#include "gif.h"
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

// ============================================================================
// 2. GIF87a / GIF89a Tests (with clean minimal test-only GIF LZW encoder)
// ============================================================================

typedef struct {
    uint8_t *buf;
    size_t len;
    size_t cap;
} ByteVec;

static void bv_push(ByteVec *v, uint8_t b) {
    if (v->len >= v->cap) { fprintf(stderr, "ByteVec overflow\n"); exit(2); }
    v->buf[v->len++] = b;
}

static void bv_push_le16(ByteVec *v, uint16_t x) {
    bv_push(v, (uint8_t)(x & 0xFFu));
    bv_push(v, (uint8_t)((x >> 8) & 0xFFu));
}

static void bv_push_mem(ByteVec *v, const void *p, size_t n) {
    const uint8_t *s = (const uint8_t *)p;
    for (size_t i = 0; i < n; i++) bv_push(v, s[i]);
}

typedef struct {
    ByteVec *out;
    uint8_t sub[255];
    size_t sub_len;
    uint64_t bits;
    uint32_t nbits;
} GifBitOut;

static void gbo_flush_sub(GifBitOut *g) {
    if (g->sub_len > 0) {
        bv_push(g->out, (uint8_t)g->sub_len);
        bv_push_mem(g->out, g->sub, g->sub_len);
        g->sub_len = 0;
    }
}

static void gbo_put_code(GifBitOut *g, uint32_t code, uint32_t width) {
    g->bits |= ((uint64_t)code) << g->nbits;
    g->nbits += width;
    while (g->nbits >= 8) {
        g->sub[g->sub_len++] = (uint8_t)(g->bits & 0xFFu);
        g->bits >>= 8;
        g->nbits -= 8;
        if (g->sub_len == 255) gbo_flush_sub(g);
    }
}

static void gbo_finish(GifBitOut *g) {
    if (g->nbits > 0) {
        g->sub[g->sub_len++] = (uint8_t)(g->bits & 0xFFu);
        g->bits = 0;
        g->nbits = 0;
    }
    gbo_flush_sub(g);
    bv_push(g->out, 0); // block terminator
}

// Clean minimal GIF LZW encoder supporting 2..8 min_code_size, full 4096-entry
// dictionary growth, optional deferred clear (`defer_clear = 1`), and Clear resets.
static void gif_encode_lzw(ByteVec *out, const uint8_t *indices, size_t n, uint8_t min_cs, int defer_clear) {
    bv_push(out, min_cs);
    GifBitOut g;
    memset(&g, 0, sizeof(g));
    g.out = out;

    const uint32_t clear_code = 1u << min_cs;
    const uint32_t eoi_code = clear_code + 1u;
    const uint32_t first_free = clear_code + 2u;

    // Simple open-addressed dictionary for test encoding (key = (prefix<<8)|sym)
    static uint32_t dict_key[8192];
    static uint16_t dict_val[8192];
    memset(dict_key, 0xFF, sizeof(dict_key));

    uint32_t code_size = (uint32_t)min_cs + 1u;
    uint32_t next_code = first_free;
    gbo_put_code(&g, clear_code, code_size);

    if (n > 0) {
        uint32_t prefix = indices[0];
        for (size_t i = 1; i < n; i++) {
            uint8_t sym = indices[i];
            uint32_t key = (prefix << 8) | sym;
            uint32_t h = (key * 2654435761u) & 8191u;
            int found = -1;
            while (dict_key[h] != 0xFFFFFFFFu) {
                if (dict_key[h] == key) { found = dict_val[h]; break; }
                h = (h + 1u) & 8191u;
            }
            if (found >= 0) {
                prefix = (uint32_t)found;
            } else {
                gbo_put_code(&g, prefix, code_size);
                if (next_code < 4096u) {
                    dict_key[h] = key;
                    dict_val[h] = (uint16_t)next_code;
                    if (next_code == (1u << code_size) && code_size < 12u) {
                        code_size++;
                    }
                    next_code++;
                } else if (!defer_clear) {
                    gbo_put_code(&g, clear_code, code_size);
                    memset(dict_key, 0xFF, sizeof(dict_key));
                    code_size = (uint32_t)min_cs + 1u;
                    next_code = first_free;
                }
                prefix = sym;
            }
        }
        gbo_put_code(&g, prefix, code_size);
    }
    gbo_put_code(&g, eoi_code, code_size);
    gbo_finish(&g);
}

static void test_gif(void) {
    static GifDecoder dec;
    uint8_t *gif_buf = (uint8_t *)malloc(262144);
    uint8_t *canvas = (uint8_t *)malloc(262144);
    uint8_t *prev_buf = (uint8_t *)malloc(262144);
    if (!gif_buf || !canvas || !prev_buf) exit(2);

    // 2a. GIF87a single-frame with GCT + KwKwK repeated pattern
    {
        ByteVec v = { gif_buf, 0, 262144 };
        bv_push_mem(&v, "GIF87a", 6);
        bv_push_le16(&v, 8); bv_push_le16(&v, 4);
        bv_push(&v, 0x81); // GCT flag=1, size_exp=1 -> 4 entries
        bv_push(&v, 0); bv_push(&v, 0);
        // 4 RGB entries: red, green, blue, yellow
        const uint8_t pal[12] = { 255,0,0,  0,255,0,  0,0,255,  255,255,0 };
        bv_push_mem(&v, pal, 12);
        // Image descriptor
        bv_push(&v, 0x2C);
        bv_push_le16(&v, 0); bv_push_le16(&v, 0);
        bv_push_le16(&v, 8); bv_push_le16(&v, 4);
        bv_push(&v, 0x00); // no LCT, non-interlaced
        uint8_t px[32];
        // Repeating pattern guaranteeing KwKwK triggers
        for (size_t i = 0; i < 32; i++) px[i] = (uint8_t)((i < 16) ? 0 : (i % 4));
        gif_encode_lzw(&v, px, 32, 2, 0);
        bv_push(&v, 0x3B);

        GifHeaderInfo hdr;
        GifFrameInfo frm;
        check_i32("gif87a/open", rhn_gif_open(&dec, v.buf, v.len, &hdr), 0);
        check_u32("gif87a/ver", hdr.version, 87);
        check_u32("gif87a/w", hdr.width, 8);
        check_u32("gif87a/h", hdr.height, 4);
        check_u32("gif87a/gct", hdr.gct_entries, 4);

        check_i32("gif87a/frame0", rhn_gif_next_frame(&dec, v.buf, v.len, canvas, 32 * 4, prev_buf, 0, &frm), 0);
        for (size_t i = 0; i < 32; i++) {
            check_u32("gif87a/r", canvas[i * 4 + 0], pal[px[i] * 3 + 0]);
            check_u32("gif87a/g", canvas[i * 4 + 1], pal[px[i] * 3 + 1]);
            check_u32("gif87a/b", canvas[i * 4 + 2], pal[px[i] * 3 + 2]);
            check_u32("gif87a/a", canvas[i * 4 + 3], 255);
        }
        check_i32("gif87a/eof", rhn_gif_next_frame(&dec, v.buf, v.len, canvas, 32 * 4, prev_buf, 0, &frm), 1);
    }

    // 2b. GIF89a multi-frame animation with NETSCAPE2.0 loop, Comment, Transparency,
    //     LCT, Disposal 1 (keep), Disposal 2 (restore bg), Disposal 3 (restore previous)
    {
        ByteVec v = { gif_buf, 0, 262144 };
        bv_push_mem(&v, "GIF89a", 6);
        bv_push_le16(&v, 4); bv_push_le16(&v, 4);
        bv_push(&v, 0x81); // 4-entry GCT
        bv_push(&v, 0); bv_push(&v, 0);
        const uint8_t gct[12] = { 10,20,30,  200,0,0,  0,200,0,  0,0,200 };
        bv_push_mem(&v, gct, 12);

        // Application extension: NETSCAPE2.0 loop count = 3
        bv_push(&v, 0x21); bv_push(&v, 0xFF); bv_push(&v, 11);
        bv_push_mem(&v, "NETSCAPE2.0", 11);
        bv_push(&v, 3); bv_push(&v, 1); bv_push_le16(&v, 3); bv_push(&v, 0);

        // Comment extension
        bv_push(&v, 0x21); bv_push(&v, 0xFE); bv_push(&v, 5);
        bv_push_mem(&v, "hello", 5); bv_push(&v, 0);

        // Frame 0: full 4x4 filled with GCT[1] (red), disposal=1 (keep), delay=10
        bv_push(&v, 0x21); bv_push(&v, 0xF9); bv_push(&v, 4);
        bv_push(&v, 0x04); // disposal=1, no trans
        bv_push_le16(&v, 10); bv_push(&v, 0); bv_push(&v, 0);
        bv_push(&v, 0x2C);
        bv_push_le16(&v, 0); bv_push_le16(&v, 0); bv_push_le16(&v, 4); bv_push_le16(&v, 4);
        bv_push(&v, 0x00);
        uint8_t f0[16]; memset(f0, 1, 16);
        gif_encode_lzw(&v, f0, 16, 2, 0);

        // Frame 1: 2x2 sub-rect at (1,1), trans_idx=0, disposal=2 (restore bg), LCT!
        bv_push(&v, 0x21); bv_push(&v, 0xF9); bv_push(&v, 4);
        bv_push(&v, 0x09); // disposal=2 (0b010<<2=8) | trans=1 -> 9
        bv_push_le16(&v, 20); bv_push(&v, 0); bv_push(&v, 0);
        bv_push(&v, 0x2C);
        bv_push_le16(&v, 1); bv_push_le16(&v, 1); bv_push_le16(&v, 2); bv_push_le16(&v, 2);
        bv_push(&v, 0x80); // LCT flag=1, 2 entries
        const uint8_t lct[6] = { 0,0,0,  9,88,77 };
        bv_push_mem(&v, lct, 6);
        const uint8_t f1[4] = { 0, 1, 1, 0 }; // (1,1)=trans(keeps red), (2,1)=lct[1], (1,2)=lct[1], (2,2)=trans
        gif_encode_lzw(&v, f1, 4, 2, 0);

        // Frame 2: 1x1 at (0,0) with GCT[2] (green), disposal=3 (restore to previous!)
        //   When Frame 2 starts, Frame 1's (1,1..2,2) must have been cleared to transparent black (0,0,0,0)!
        bv_push(&v, 0x21); bv_push(&v, 0xF9); bv_push(&v, 4);
        bv_push(&v, 0x0C); // disposal=3 (0b011<<2=12)
        bv_push_le16(&v, 30); bv_push(&v, 0); bv_push(&v, 0);
        bv_push(&v, 0x2C);
        bv_push_le16(&v, 0); bv_push_le16(&v, 0); bv_push_le16(&v, 1); bv_push_le16(&v, 1);
        bv_push(&v, 0x00);
        const uint8_t f2[1] = { 2 };
        gif_encode_lzw(&v, f2, 1, 2, 0);

        // Frame 3: 1x1 at (3,3) with GCT[3] (blue), disposal=0.
        //   When Frame 3 starts, Frame 2's Disposal 3 must have restored (0,0) back to red!
        bv_push(&v, 0x2C);
        bv_push_le16(&v, 3); bv_push_le16(&v, 3); bv_push_le16(&v, 1); bv_push_le16(&v, 1);
        bv_push(&v, 0x00);
        const uint8_t f3[1] = { 3 };
        gif_encode_lzw(&v, f3, 1, 2, 0);
        bv_push(&v, 0x3B);

        GifHeaderInfo hdr;
        GifFrameInfo frm;
        check_i32("gif89a/open", rhn_gif_open(&dec, v.buf, v.len, &hdr), 0);
        check_u32("gif89a/ver", hdr.version, 89);
        // Audit P1-2 regression: loop_count must be populated directly in GifHeaderInfo by gif_open!
        check_u32("gif89a/hdr_has_loop", hdr.has_loop_count, 1);
        check_u32("gif89a/hdr_loop_cnt", hdr.loop_count, 3);

        // Frame 0
        check_i32("gif89a/f0", rhn_gif_next_frame(&dec, v.buf, v.len, canvas, 64, prev_buf, 64, &frm), 0);
        check_u32("gif89a/loop_cnt", dec.loop_count, 3);
        check_u32("gif89a/f0_delay", frm.delay_cs, 10);
        check_u32("gif89a/f0_px0_r", canvas[0], 200);

        // Frame 1: check transparency kept (1,1) red and LCT drew (2,1) = (9,88,77,255)
        check_i32("gif89a/f1", rhn_gif_next_frame(&dec, v.buf, v.len, canvas, 64, prev_buf, 64, &frm), 0);
        check_u32("gif89a/f1_lct", frm.has_lct, 1);
        check_u32("gif89a/f1_trans_kept", canvas[(1 * 4 + 1) * 4 + 0], 200);
        check_u32("gif89a/f1_lct_r", canvas[(1 * 4 + 2) * 4 + 0], 9);
        check_u32("gif89a/f1_lct_g", canvas[(1 * 4 + 2) * 4 + 1], 88);
        check_u32("gif89a/f1_lct_b", canvas[(1 * 4 + 2) * 4 + 2], 77);

        // Frame 2: verify Frame 1's disposal=2 cleared (1,1..2,2) to (0,0,0,0), and (0,0) is green
        check_i32("gif89a/f2", rhn_gif_next_frame(&dec, v.buf, v.len, canvas, 64, prev_buf, 64, &frm), 0);
        check_u32("gif89a/f2_disp2_cleared_a", canvas[(1 * 4 + 2) * 4 + 3], 0);
        check_u32("gif89a/f2_00_g", canvas[1], 200);

        // Frame 3: verify Frame 2's disposal=3 restored (0,0) back to red (200,0,0,255), and (3,3) is blue!
        check_i32("gif89a/f3", rhn_gif_next_frame(&dec, v.buf, v.len, canvas, 64, prev_buf, 64, &frm), 0);
        check_u32("gif89a/f3_disp3_restored_r", canvas[0], 200);
        check_u32("gif89a/f3_disp3_restored_g", canvas[1], 0);
        check_u32("gif89a/f3_33_b", canvas[(3 * 4 + 3) * 4 + 2], 200);

        check_i32("gif89a/eof", rhn_gif_next_frame(&dec, v.buf, v.len, canvas, 64, prev_buf, 64, &frm), 1);
    }

    // 2c. 4-pass Interlaced GIF (17 x 19)
    {
        const uint32_t IW = 17, IH = 19;
        uint8_t raster[17 * 19];
        for (uint32_t y = 0; y < IH; y++) {
            for (uint32_t x = 0; x < IW; x++) {
                raster[y * IW + x] = (uint8_t)((y * 13u + x * 5u) & 255u);
            }
        }
        // Reorder rows into GIF 4-pass interlace order
        uint8_t inter_stream[17 * 19];
        size_t pos = 0;
        static const uint32_t p_start[4] = { 0, 4, 2, 1 };
        static const uint32_t p_step[4]  = { 8, 8, 4, 2 };
        for (int p = 0; p < 4; p++) {
            for (uint32_t y = p_start[p]; y < IH; y += p_step[p]) {
                memcpy(inter_stream + pos, raster + y * IW, IW);
                pos += IW;
            }
        }
        check_sz("gif/inter_stream_len", pos, IW * IH);

        ByteVec v = { gif_buf, 0, 262144 };
        bv_push_mem(&v, "GIF89a", 6);
        bv_push_le16(&v, (uint16_t)IW); bv_push_le16(&v, (uint16_t)IH);
        bv_push(&v, 0x87); // 256-entry GCT
        bv_push(&v, 0); bv_push(&v, 0);
        for (uint32_t i = 0; i < 256; i++) {
            bv_push(&v, (uint8_t)i); bv_push(&v, (uint8_t)(255u - i)); bv_push(&v, (uint8_t)(i ^ 0x5Au));
        }
        bv_push(&v, 0x2C);
        bv_push_le16(&v, 0); bv_push_le16(&v, 0); bv_push_le16(&v, (uint16_t)IW); bv_push_le16(&v, (uint16_t)IH);
        bv_push(&v, 0x40); // interlaced=1
        gif_encode_lzw(&v, inter_stream, IW * IH, 8, 0);
        bv_push(&v, 0x3B);

        GifHeaderInfo hdr;
        GifFrameInfo frm;
        check_i32("gif_inter/open", rhn_gif_open(&dec, v.buf, v.len, &hdr), 0);
        check_i32("gif_inter/f0", rhn_gif_next_frame(&dec, v.buf, v.len, canvas, IW * IH * 4, prev_buf, 0, &frm), 0);
        check_u32("gif_inter/flag", frm.interlaced, 1);
        for (size_t i = 0; i < IW * IH; i++) {
            uint8_t c = raster[i];
            check_u32("gif_inter/r", canvas[i * 4 + 0], c);
            check_u32("gif_inter/g", canvas[i * 4 + 1], (uint8_t)(255u - c));
            check_u32("gif_inter/b", canvas[i * 4 + 2], (uint8_t)(c ^ 0x5Au));
            check_u32("gif_inter/a", canvas[i * 4 + 3], 255u);
        }
    }

    // 2d. 12-bit LZW max-code-size + table-full Clear resets AND deferred-clear mode (128x64 = 8192 px)
    for (int defer = 0; defer <= 1; defer++) {
        const uint32_t LW = 128, LH = 64;
        uint8_t *big_px = (uint8_t *)malloc(LW * LH);
        if (!big_px) exit(2);
        uint32_t rng = 0xDEADBEEFu + (uint32_t)defer;
        for (size_t i = 0; i < LW * LH; i++) {
            rng = rng * 1664525u + 1013904223u;
            big_px[i] = (uint8_t)(rng >> 24);
        }
        ByteVec v = { gif_buf, 0, 262144 };
        bv_push_mem(&v, "GIF89a", 6);
        bv_push_le16(&v, (uint16_t)LW); bv_push_le16(&v, (uint16_t)LH);
        bv_push(&v, 0x87); bv_push(&v, 0); bv_push(&v, 0);
        for (uint32_t i = 0; i < 256; i++) {
            bv_push(&v, (uint8_t)i); bv_push(&v, (uint8_t)((i * 3u) & 255u)); bv_push(&v, (uint8_t)((i * 7u) & 255u));
        }
        bv_push(&v, 0x2C);
        bv_push_le16(&v, 0); bv_push_le16(&v, 0); bv_push_le16(&v, (uint16_t)LW); bv_push_le16(&v, (uint16_t)LH);
        bv_push(&v, 0x00);
        gif_encode_lzw(&v, big_px, LW * LH, 8, defer);
        bv_push(&v, 0x3B);

        GifHeaderInfo hdr;
        GifFrameInfo frm;
        check_i32("gif_12bit/open", rhn_gif_open(&dec, v.buf, v.len, &hdr), 0);
        check_i32("gif_12bit/f0", rhn_gif_next_frame(&dec, v.buf, v.len, canvas, LW * LH * 4, prev_buf, 0, &frm), 0);
        for (size_t i = 0; i < LW * LH; i++) {
            uint8_t c = big_px[i];
            check_u32("gif_12bit/r", canvas[i * 4 + 0], c);
            check_u32("gif_12bit/g", canvas[i * 4 + 1], (uint8_t)((c * 3u) & 255u));
            check_u32("gif_12bit/b", canvas[i * 4 + 2], (uint8_t)((c * 7u) & 255u));
        }
        free(big_px);
    }

    // 2e. Adversarial GIF rejection suite
    {
        GifHeaderInfo hdr;
        GifFrameInfo frm;

        // Huge dimensions (16384 x 16384 > 64 MiB canvas cap) -> ERR_IMAGE_TOO_LARGE (-4)
        uint8_t huge_gif[16];
        memcpy(huge_gif, "GIF89a", 6);
        put_le16(huge_gif + 6, 16384); put_le16(huge_gif + 8, 16384);
        huge_gif[10] = 0; huge_gif[11] = 0; huge_gif[12] = 0;
        check_i32("gif_adv/huge_dim", rhn_gif_open(&dec, huge_gif, 13, &hdr), -4);

        // OOB sub-rect (screen 4x4, frame left=2 width=3 -> 5 > 4) -> ERR_OOB_SUBRECT (-7)
        ByteVec v = { gif_buf, 0, 262144 };
        bv_push_mem(&v, "GIF89a", 6);
        bv_push_le16(&v, 4); bv_push_le16(&v, 4);
        bv_push(&v, 0x80); bv_push(&v, 0); bv_push(&v, 0);
        for (int i = 0; i < 6; i++) bv_push(&v, 0);
        bv_push(&v, 0x2C);
        bv_push_le16(&v, 2); bv_push_le16(&v, 0); bv_push_le16(&v, 3); bv_push_le16(&v, 2);
        bv_push(&v, 0x00); bv_push(&v, 2); bv_push(&v, 0); bv_push(&v, 0x3B);
        check_i32("gif_adv/oob_open", rhn_gif_open(&dec, v.buf, v.len, &hdr), 0);
        check_i32("gif_adv/oob_subrect", rhn_gif_next_frame(&dec, v.buf, v.len, canvas, 64, prev_buf, 0, &frm), -7);

        // Invalid LZW min_code_size (9 > 8) -> ERR_INVALID_LZW_MIN_CODE (-8)
        v.len = 0;
        bv_push_mem(&v, "GIF89a", 6);
        bv_push_le16(&v, 2); bv_push_le16(&v, 2);
        bv_push(&v, 0x80); bv_push(&v, 0); bv_push(&v, 0);
        for (int i = 0; i < 6; i++) bv_push(&v, 0);
        bv_push(&v, 0x2C);
        bv_push_le16(&v, 0); bv_push_le16(&v, 0); bv_push_le16(&v, 2); bv_push_le16(&v, 2);
        bv_push(&v, 0x00); bv_push(&v, 9); bv_push(&v, 0); bv_push(&v, 0x3B);
        check_i32("gif_adv/mincs_open", rhn_gif_open(&dec, v.buf, v.len, &hdr), 0);
        check_i32("gif_adv/mincs_bad", rhn_gif_next_frame(&dec, v.buf, v.len, canvas, 64, prev_buf, 0, &frm), -8);

        // Corrupt LZW code (> next_code) -> ERR_INVALID_LZW_CODE (-9)
        v.len = 0;
        bv_push_mem(&v, "GIF89a", 6);
        bv_push_le16(&v, 2); bv_push_le16(&v, 2);
        bv_push(&v, 0x80); bv_push(&v, 0); bv_push(&v, 0);
        for (int i = 0; i < 6; i++) bv_push(&v, 0);
        bv_push(&v, 0x2C);
        bv_push_le16(&v, 0); bv_push_le16(&v, 0); bv_push_le16(&v, 2); bv_push_le16(&v, 2);
        bv_push(&v, 0x00); bv_push(&v, 2); // clear=4, eoi=5, first_free=6, code_size=3
        {
            GifBitOut g; memset(&g, 0, sizeof(g)); g.out = &v;
            gbo_put_code(&g, 4, 3); // Clear
            gbo_put_code(&g, 0, 3); // pixel 0
            gbo_put_code(&g, 7, 3); // INVALID! next_code is 6, code=7 > next_code!
            gbo_finish(&g);
        }
        bv_push(&v, 0x3B);
        check_i32("gif_adv/corrupt_open", rhn_gif_open(&dec, v.buf, v.len, &hdr), 0);
        check_i32("gif_adv/corrupt_code", rhn_gif_next_frame(&dec, v.buf, v.len, canvas, 64, prev_buf, 0, &frm), -9);

        // LZW expansion bomb: 1x1 image fed 500 zeros -> ERR_LZW_OVERFLOW (-10)
        v.len = 0;
        bv_push_mem(&v, "GIF89a", 6);
        bv_push_le16(&v, 1); bv_push_le16(&v, 1);
        bv_push(&v, 0x80); bv_push(&v, 0); bv_push(&v, 0);
        for (int i = 0; i < 6; i++) bv_push(&v, 0);
        bv_push(&v, 0x2C);
        bv_push_le16(&v, 0); bv_push_le16(&v, 0); bv_push_le16(&v, 1); bv_push_le16(&v, 1);
        bv_push(&v, 0x00);
        uint8_t bomb_px[500]; memset(bomb_px, 0, sizeof(bomb_px));
        gif_encode_lzw(&v, bomb_px, sizeof(bomb_px), 2, 0);
        bv_push(&v, 0x3B);
        check_i32("gif_adv/bomb_open", rhn_gif_open(&dec, v.buf, v.len, &hdr), 0);
        check_i32("gif_adv/bomb_overflow", rhn_gif_next_frame(&dec, v.buf, v.len, canvas, 64, prev_buf, 0, &frm), -10);

        // Clear-code spin DoS bomb: 1x1 image with 5000 Clear codes -> ERR_LZW_OVERFLOW (-10)
        v.len = 0;
        bv_push_mem(&v, "GIF89a", 6);
        bv_push_le16(&v, 1); bv_push_le16(&v, 1);
        bv_push(&v, 0x80); bv_push(&v, 0); bv_push(&v, 0);
        for (int i = 0; i < 6; i++) bv_push(&v, 0);
        bv_push(&v, 0x2C);
        bv_push_le16(&v, 0); bv_push_le16(&v, 0); bv_push_le16(&v, 1); bv_push_le16(&v, 1);
        bv_push(&v, 0x00); bv_push(&v, 2);
        {
            GifBitOut g; memset(&g, 0, sizeof(g)); g.out = &v;
            for (int i = 0; i < 5000; i++) gbo_put_code(&g, 4, 3);
            gbo_put_code(&g, 0, 3);
            gbo_put_code(&g, 5, 3);
            gbo_finish(&g);
        }
        bv_push(&v, 0x3B);
        check_i32("gif_adv/spin_open", rhn_gif_open(&dec, v.buf, v.len, &hdr), 0);
        check_i32("gif_adv/spin_reject", rhn_gif_next_frame(&dec, v.buf, v.len, canvas, 64, prev_buf, 0, &frm), -10);

        // Audit P1-1 regression: valid 128x128 min_code_size=2 frame with frequent Clear codes
        // ([clear, lit, lit] repeated -> 24,576 codes > 16,384 + 4,096) MUST decode cleanly!
        {
            v.len = 0;
            bv_push_mem(&v, "GIF89a", 6);
            bv_push_le16(&v, 128); bv_push_le16(&v, 128);
            bv_push(&v, 0x81); bv_push(&v, 0); bv_push(&v, 0); // 4-color GCT
            const uint8_t pal4[12] = { 10,20,30,  40,50,60,  70,80,90,  100,110,120 };
            bv_push_mem(&v, pal4, 12);
            bv_push(&v, 0x2C);
            bv_push_le16(&v, 0); bv_push_le16(&v, 0); bv_push_le16(&v, 128); bv_push_le16(&v, 128);
            bv_push(&v, 0x00); bv_push(&v, 2); // min_code_size=2
            GifBitOut g; memset(&g, 0, sizeof(g)); g.out = &v;
            for (int i = 0; i < 128 * 128; i += 2) {
                gbo_put_code(&g, 4, 3); // Clear
                gbo_put_code(&g, (uint32_t)(i & 3), 3);
                gbo_put_code(&g, (uint32_t)((i + 1) & 3), 3);
            }
            gbo_put_code(&g, 5, 3); // EOI
            gbo_finish(&g);
            bv_push(&v, 0x3B);
            check_i32("gif/freq_clear_open", rhn_gif_open(&dec, v.buf, v.len, &hdr), 0);
            check_i32("gif/freq_clear_dec", rhn_gif_next_frame(&dec, v.buf, v.len, canvas, 128 * 128 * 4, prev_buf, 0, &frm), 0);
            check_u32("gif/freq_clear_px0", canvas[0], 10);
            check_u32("gif/freq_clear_px1", canvas[4], 40);
            check_u32("gif/freq_clear_last", canvas[(128 * 128 - 1) * 4 + 0], 100);
        }

        // Audit P1-3 regression: GCE followed by Plain Text Extension (0x21 0x01) must NOT leak
        // onto a subsequent Image Descriptor!
        {
            v.len = 0;
            bv_push_mem(&v, "GIF89a", 6);
            bv_push_le16(&v, 2); bv_push_le16(&v, 1);
            bv_push(&v, 0x80); bv_push(&v, 0); bv_push(&v, 0); // 2-color GCT
            const uint8_t pal2[6] = { 11, 22, 33,  44, 55, 66 };
            bv_push_mem(&v, pal2, 6);
            // GCE: disposal=2, transparent=1, trans_idx=0
            const uint8_t gce[8] = { 0x21, 0xF9, 0x04, 0x09, 0x05, 0x00, 0x00, 0x00 };
            bv_push_mem(&v, gce, 8);
            // Plain Text Extension (0x21 0x01): consumes the GCE above
            const uint8_t pte[16] = { 0x21, 0x01, 12, 0,0,0,0, 1,0,1,0, 1,1,0,1, 0x00 };
            bv_push_mem(&v, pte, 16);
            // Image Descriptor with NO preceding GCE
            bv_push(&v, 0x2C);
            bv_push_le16(&v, 0); bv_push_le16(&v, 0); bv_push_le16(&v, 2); bv_push_le16(&v, 1);
            bv_push(&v, 0x00);
            const uint8_t pxs[2] = { 0, 1 };
            gif_encode_lzw(&v, pxs, 2, 2, 0);
            bv_push(&v, 0x3B);
            check_i32("gif/pte_gce_open", rhn_gif_open(&dec, v.buf, v.len, &hdr), 0);
            check_i32("gif/pte_gce_dec", rhn_gif_next_frame(&dec, v.buf, v.len, canvas, 8, prev_buf, 0, &frm), 0);
            check_u32("gif/pte_gce_no_trans", frm.has_transparent, 0);
            check_u32("gif/pte_gce_no_disp", frm.disposal, 0);
            check_u32("gif/pte_gce_px0_r", canvas[0], 11);
            check_u32("gif/pte_gce_px0_a", canvas[3], 255);
        }

        // Checked-export wrapper
        int32_t chk_rc = -99;
        rhenium_checked_status_t cst = rhn_gif_open_checked(&dec, huge_gif, 13, &hdr, &chk_rc);
        check_i32("gif/checked_st", (int32_t)cst, (int32_t)RHENIUM_CHECKED_OK);
        check_i32("gif/checked_rc", chk_rc, -4);
    }

    free(gif_buf);
    free(canvas);
    free(prev_buf);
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
    test_qoi();
    test_gif();
    test_bmp();
    printf("PASS: image suite (%u checks passed across QOI, GIF87a/89a LZW, and Hardened BMP)\n", g_checks);
    return 0;
}
