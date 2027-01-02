// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gif.h"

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


int main(void) {
    test_gif();
    printf("PASS: gif.decoder GIF87a/89a LZW suite (%u checks passed)\n", g_checks);
    return 0;
}
