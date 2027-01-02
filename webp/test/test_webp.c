// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// Comprehensive verification, differential, CVE-2023-4863, and guard-page test suite
// for `webp.vp8l`, `webp.vp8`, and `webp.codec`.

#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include <dlfcn.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "webp_vp8l.h"
#include "webp_vp8.h"
#include "webp_codec.h"

// Error codes matching webp.codec / webp.vp8l / webp.vp8.
enum {
    E_OK               = 0,
    E_INVALID_ARG      = -1,
    E_TRUNCATED        = -2,
    E_INVALID_HEADER   = -3,
    E_IMAGE_TOO_LARGE  = -4,
    E_UNSUPPORTED      = -5,
    E_INVALID_HUFFMAN  = -6,
    E_CORRUPT_DATA     = -7,
    E_OUTPUT_TOO_SMALL = -8,
    E_SCRATCH_TOO_SMALL = -9,
    E_UNSUPPORTED_ANIM = -10,
};

enum {
    FMT_UNKNOWN = 0,
    FMT_VP8L    = 1,
    FMT_VP8     = 2,
    FMT_ANIM    = 3,
};

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg, ...) do {                                            \
    if (!(cond)) {                                                            \
        fprintf(stderr, "FAIL [%s:%d]: " msg "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++;                                                             \
        return;                                                               \
    }                                                                         \
    g_pass++;                                                                 \
} while (0)

#define CHECK_RET(cond, msg, ...) do {                                        \
    if (!(cond)) {                                                            \
        fprintf(stderr, "FAIL [%s:%d]: " msg "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++;                                                             \
        return 0;                                                             \
    }                                                                         \
    g_pass++;                                                                 \
} while (0)

// ============================================================================
// Optional libwebp.so.7 Dynamic Oracle (NEVER fed untrusted CVE-2023-4863 bombs!)
// ============================================================================

typedef uint8_t* (*fn_WebPDecodeRGBA)(const uint8_t* data, size_t data_size, int* w, int* h);
typedef void (*fn_WebPFree)(void* ptr);
typedef int (*fn_WebPGetInfo)(const uint8_t* data, size_t data_size, int* w, int* h);
typedef size_t (*fn_WebPEncodeLosslessRGBA)(const uint8_t* rgba, int w, int h, int stride, uint8_t** out);
typedef size_t (*fn_WebPEncodeRGBA)(const uint8_t* rgba, int w, int h, int stride, float quality, uint8_t** out);
typedef int (*fn_WebPGetDecoderVersion)(void);

typedef struct OracleWebPData {
    const uint8_t* bytes;
    size_t size;
} OracleWebPData;

typedef struct OracleAnimDecoderOptions {
    int color_mode;
    int use_threads;
    uint32_t padding[7];
} OracleAnimDecoderOptions;

typedef struct OracleAnimInfo {
    uint32_t canvas_width;
    uint32_t canvas_height;
    uint32_t loop_count;
    uint32_t bgcolor;
    uint32_t frame_count;
    uint32_t pad[4];
} OracleAnimInfo;

typedef int (*fn_WebPAnimDecoderOptionsInitInternal)(OracleAnimDecoderOptions*, int);
typedef void* (*fn_WebPAnimDecoderNewInternal)(const OracleWebPData*, const OracleAnimDecoderOptions*, int);
typedef int (*fn_WebPAnimDecoderGetInfo)(const void*, OracleAnimInfo*);
typedef int (*fn_WebPAnimDecoderGetNext)(void*, uint8_t**, int*);
typedef void (*fn_WebPAnimDecoderDelete)(void*);

static fn_WebPDecodeRGBA        g_webp_decode_rgba = NULL;
static fn_WebPFree              g_webp_free = NULL;
static fn_WebPGetInfo           g_webp_get_info = NULL;
static fn_WebPEncodeLosslessRGBA g_webp_enc_lossless = NULL;
static fn_WebPEncodeRGBA        g_webp_enc_lossy = NULL;
static fn_WebPAnimDecoderOptionsInitInternal g_anim_opts_init = NULL;
static fn_WebPAnimDecoderNewInternal         g_anim_new = NULL;
static fn_WebPAnimDecoderGetInfo             g_anim_get_info = NULL;
static fn_WebPAnimDecoderGetNext             g_anim_get_next = NULL;
static fn_WebPAnimDecoderDelete              g_anim_delete = NULL;
static int                      g_has_libwebp = 0;
static int                      g_has_libwebpdemux = 0;
static int                      g_has_ffmpeg = 0;

static void init_external_oracles(void) {
    void* h = dlopen("libwebp.so.7", RTLD_NOW);
    if (!h) h = dlopen("libwebp.so", RTLD_NOW);
    if (h) {
        g_webp_decode_rgba = (fn_WebPDecodeRGBA)dlsym(h, "WebPDecodeRGBA");
        g_webp_free = (fn_WebPFree)dlsym(h, "WebPFree");
        g_webp_get_info = (fn_WebPGetInfo)dlsym(h, "WebPGetInfo");
        g_webp_enc_lossless = (fn_WebPEncodeLosslessRGBA)dlsym(h, "WebPEncodeLosslessRGBA");
        g_webp_enc_lossy = (fn_WebPEncodeRGBA)dlsym(h, "WebPEncodeRGBA");
        fn_WebPGetDecoderVersion ver_fn = (fn_WebPGetDecoderVersion)dlsym(h, "WebPGetDecoderVersion");
        if (g_webp_decode_rgba && g_webp_free) {
            g_has_libwebp = 1;
            int v = ver_fn ? ver_fn() : 0;
            printf("[oracle] loaded libwebp (version 0x%x) — used ONLY for valid differential images\n", v);
        }
    }
    void* hd = dlopen("libwebpdemux.so.2", RTLD_NOW);
    if (!hd) hd = dlopen("libwebpdemux.so", RTLD_NOW);
    if (hd) {
        g_anim_opts_init = (fn_WebPAnimDecoderOptionsInitInternal)dlsym(hd, "WebPAnimDecoderOptionsInitInternal");
        g_anim_new = (fn_WebPAnimDecoderNewInternal)dlsym(hd, "WebPAnimDecoderNewInternal");
        g_anim_get_info = (fn_WebPAnimDecoderGetInfo)dlsym(hd, "WebPAnimDecoderGetInfo");
        g_anim_get_next = (fn_WebPAnimDecoderGetNext)dlsym(hd, "WebPAnimDecoderGetNext");
        g_anim_delete = (fn_WebPAnimDecoderDelete)dlsym(hd, "WebPAnimDecoderDelete");
        if (g_anim_opts_init && g_anim_new && g_anim_get_info && g_anim_get_next && g_anim_delete) {
            g_has_libwebpdemux = 1;
            printf("[oracle] loaded libwebpdemux.so.2 for animated WebP differential testing\n");
        }
    }
    if (system("command -v ffmpeg >/dev/null 2>&1") == 0) {
        g_has_ffmpeg = 1;
        printf("[oracle] ffmpeg available for real libwebp bitstream generation\n");
    }
}

// ============================================================================
// PROT_NONE Guard-Page Helpers (Detect any 1-byte OOB read or write instantly)
// ============================================================================

typedef struct GuardBuf {
    uint8_t* mapping;
    size_t   map_len;
    uint8_t* ptr;
    size_t   len;
} GuardBuf;

static GuardBuf guard_alloc_end(const uint8_t* init_data, size_t len) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) ps = 4096;
    size_t page = (size_t)ps;
    size_t data_pages = (len + page - 1) / page;
    if (data_pages == 0) data_pages = 1;
    size_t total = (data_pages + 1) * page;
    uint8_t* m = (uint8_t*)mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) {
        fprintf(stderr, "mmap failed\n");
        exit(2);
    }
    if (mprotect(m + data_pages * page, page, PROT_NONE) != 0) {
        fprintf(stderr, "mprotect PROT_NONE failed\n");
        exit(2);
    }
    uint8_t* p = m + data_pages * page - len;
    if (init_data && len > 0) {
        memcpy(p, init_data, len);
    }
    GuardBuf g = { m, total, p, len };
    return g;
}

static GuardBuf guard_alloc_u32_end(size_t count) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) ps = 4096;
    size_t page = (size_t)ps;
    size_t bytes = count * sizeof(uint32_t);
    size_t data_pages = (bytes + page - 1) / page;
    if (data_pages == 0) data_pages = 1;
    size_t total = (data_pages + 1) * page;
    uint8_t* m = (uint8_t*)mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) exit(2);
    if (mprotect(m + data_pages * page, page, PROT_NONE) != 0) exit(2);
    // Keep 4-byte alignment right up against the PROT_NONE page.
    uint8_t* p = m + data_pages * page - bytes;
    GuardBuf g = { m, total, p, bytes };
    return g;
}

static void guard_free(GuardBuf* g) {
    if (g->mapping) {
        munmap(g->mapping, g->map_len);
        g->mapping = NULL;
    }
}

// ============================================================================
// Small Bit-Writer & Container Builders for Synthetic & Adversarial Payloads
// ============================================================================

typedef struct TestBW {
    uint8_t* buf;
    size_t   cap;
    size_t   pos;
    uint64_t acc;
    uint32_t bits;
} TestBW;

static void tbw_init(TestBW* bw, uint8_t* buf, size_t cap) {
    bw->buf = buf;
    bw->cap = cap;
    bw->pos = 0;
    bw->acc = 0;
    bw->bits = 0;
}

static void tbw_put(TestBW* bw, uint32_t val, uint32_t n) {
    bw->acc |= ((uint64_t)(val & ((1u << n) - 1u))) << bw->bits;
    bw->bits += n;
    while (bw->bits >= 8u && bw->pos < bw->cap) {
        bw->buf[bw->pos++] = (uint8_t)(bw->acc & 0xFFu);
        bw->acc >>= 8u;
        bw->bits -= 8u;
    }
}

static size_t tbw_finish(TestBW* bw) {
    if (bw->bits > 0u && bw->pos < bw->cap) {
        bw->buf[bw->pos++] = (uint8_t)(bw->acc & 0xFFu);
        bw->acc = 0;
        bw->bits = 0;
    }
    return bw->pos;
}

static void put_le32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8u) & 0xFFu);
    p[2] = (uint8_t)((v >> 16u) & 0xFFu);
    p[3] = (uint8_t)((v >> 24u) & 0xFFu);
}

static void put_le24(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8u) & 0xFFu);
    p[2] = (uint8_t)((v >> 16u) & 0xFFu);
}

static size_t wrap_simple_riff(uint8_t* out, const char tag[4], const uint8_t* payload, size_t pay_len) {
    size_t pad = pay_len & 1u;
    size_t total = 20 + pay_len + pad;
    memcpy(out, "RIFF", 4);
    put_le32(out + 4, (uint32_t)(total - 8));
    memcpy(out + 8, "WEBP", 4);
    memcpy(out + 12, tag, 4);
    put_le32(out + 16, (uint32_t)pay_len);
    memcpy(out + 20, payload, pay_len);
    if (pad) out[20 + pay_len] = 0;
    return total;
}

static uint8_t* read_file_bytes(const char* path, size_t* out_len) {
    FILE* f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0) { fclose(f); return NULL; }
    uint8_t* buf = (uint8_t*)malloc((size_t)sz);
    if (!buf) { fclose(f); return NULL; }
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf); fclose(f); return NULL;
    }
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

static char g_tmpdir[64] = "";

static void init_tmpdir(void) {
    snprintf(g_tmpdir, sizeof(g_tmpdir), "/tmp/rhn_webp_XXXXXX");
    if (!mkdtemp(g_tmpdir)) {
        fprintf(stderr, "mkdtemp failed\n");
        exit(2);
    }
}

static void cleanup_tmpdir(void) {
    if (g_tmpdir[0]) {
        rmdir(g_tmpdir);
        g_tmpdir[0] = '\0';
    }
}

static uint8_t* generate_ffmpeg_webp(
    const uint8_t* rgba,
    uint32_t w,
    uint32_t h,
    int lossless,
    int param,
    const char* extra_args,
    size_t* out_len
) {
    char raw_path[256];
    char out_path[256];
    char cmd[1024];
    snprintf(raw_path, sizeof(raw_path), "%s/in.rgba", g_tmpdir);
    snprintf(out_path, sizeof(out_path), "%s/out.webp", g_tmpdir);

    FILE* f = fopen(raw_path, "wb");
    if (!f) return NULL;
    size_t nb = (size_t)w * (size_t)h * 4u;
    if (fwrite(rgba, 1, nb, f) != nb) { fclose(f); unlink(raw_path); return NULL; }
    fclose(f);

    if (lossless) {
        snprintf(cmd, sizeof(cmd),
            "ffmpeg -v error -y -f rawvideo -pix_fmt rgba -s %ux%u -i %s "
            "-c:v libwebp -lossless 1 -compression_level %d %s %s",
            w, h, raw_path, param, extra_args ? extra_args : "", out_path);
    } else {
        snprintf(cmd, sizeof(cmd),
            "ffmpeg -v error -y -f rawvideo -pix_fmt rgba -s %ux%u -i %s "
            "-c:v libwebp -lossless 0 -quality %d %s %s",
            w, h, raw_path, param, extra_args ? extra_args : "", out_path);
    }
    int rc = system(cmd);
    unlink(raw_path);
    if (rc != 0) {
        unlink(out_path);
        return NULL;
    }
    uint8_t* webp = read_file_bytes(out_path, out_len);
    unlink(out_path);
    return webp;
}

// ============================================================================
// Synthetic Test Image Generators
// ============================================================================

static void gen_pattern(uint8_t* rgba, uint32_t w, uint32_t h, int kind) {
    uint32_t rng = 0x12345678u + (uint32_t)kind * 0x9E3779B9u + w * 131u + h * 17u;
    for (uint32_t y = 0; y < h; y++) {
        for (uint32_t x = 0; x < w; x++) {
            size_t o = ((size_t)y * w + x) * 4u;
            uint8_t r = 0, g = 0, b = 0, a = 255;
            switch (kind) {
            case 0: // Solid
                r = 42; g = 188; b = 211; a = 255;
                break;
            case 1: // 2-color checkerboard (1-bit color indexing)
                if (((x ^ y) & 1u) == 0u) { r = 10; g = 20; b = 30; a = 255; }
                else { r = 240; g = 220; b = 100; a = 180; }
                break;
            case 2: // 4-color UI blocks (2-bit color indexing)
                switch (((x >> 2) + (y >> 2)) & 3u) {
                case 0: r = 255; g = 60;  b = 60;  a = 255; break;
                case 1: r = 60;  g = 220; b = 90;  a = 200; break;
                case 2: r = 40;  g = 110; b = 255; a = 128; break;
                default: r = 250; g = 245; b = 230; a = 0; break;
                }
                break;
            case 3: { // 16-color sprite (4-bit color indexing)
                uint32_t idx = ((x / 3u) * 5u + (y / 3u) * 3u) & 15u;
                r = (uint8_t)(idx * 17u);
                g = (uint8_t)((15u - idx) * 16u + 8u);
                b = (uint8_t)(((idx * 7u) & 15u) * 17u);
                a = (idx == 0u) ? 0u : (uint8_t)(127u + idx * 8u);
                break;
            }
            case 4: { // 200-color indexed pattern (8-bit palette)
                uint32_t idx = (x * 3u + y * 7u) % 200u;
                r = (uint8_t)((idx * 37u) & 255u);
                g = (uint8_t)((idx * 73u + 40u) & 255u);
                b = (uint8_t)((idx * 113u + 90u) & 255u);
                a = 255;
                break;
            }
            case 5: // Smooth RGBA gradient with alpha
                r = (uint8_t)((x * 255u) / (w > 1 ? w - 1 : 1));
                g = (uint8_t)((y * 255u) / (h > 1 ? h - 1 : 1));
                b = (uint8_t)(((x + y) * 127u) / (w + h > 2 ? w + h - 2 : 1));
                a = (uint8_t)(255u - ((x * 200u) / (w > 1 ? w - 1 : 1)));
                break;
            case 6: // Photo-like smooth + sharp edges (opaque, good for VP8 lossy)
                r = (uint8_t)((x * 3u + y * 2u + ((x / 16u ^ y / 16u) & 1u ? 60u : 0u)) & 255u);
                g = (uint8_t)((x * 1u + y * 5u + (x > w / 2 ? 40u : 10u)) & 255u);
                b = (uint8_t)((200u - ((x * 2u + y * 3u) & 127u)) & 255u);
                a = 255;
                break;
            case 7: { // High-entropy noise + alpha
                rng ^= rng << 13u; rng ^= rng >> 17u; rng ^= rng << 5u;
                r = (uint8_t)(rng & 255u);
                g = (uint8_t)((rng >> 8u) & 255u);
                b = (uint8_t)((rng >> 16u) & 255u);
                a = (uint8_t)((rng >> 24u) & 255u);
                break;
            }
            default: { // Repeated 8x8 tiles (LZ77 + 2D distance + color cache)
                uint32_t tx = x & 7u, ty = y & 7u;
                r = (uint8_t)(tx * 32u + ty * 4u);
                g = (uint8_t)(ty * 32u + tx * 3u);
                b = (uint8_t)(((tx ^ ty) * 31u) & 255u);
                a = (uint8_t)(tx == ty ? 128u : 255u);
                break;
            }
            }
            rgba[o] = r; rgba[o + 1] = g; rgba[o + 2] = b; rgba[o + 3] = a;
        }
    }
}

// ============================================================================
// 1. EXPLICIT CVE-2023-4863 OVER-SUBSCRIBED HUFFMAN TABLE BOMB TEST SUITE
//    (NEVER fed to host libwebp 1.2.0! Strictly verified on Rhenium decoder!)
// ============================================================================

// Helper: emit a normal VP8L Huffman code with a given CL table (19 symbols)
// and a sequence of code-length tokens into TestBW.
// Here we construct an exact valid 19-symbol CL tree where symbols 0, 9, 10, 11,
// 12, 13, 14, 15, 16, 17, 18 are coded with short valid canonical codes,
// and then emit main-tree code lengths that OVER-SUBSCRIBE 2nd-level subtables!
static size_t build_cve_2023_4863_bomb(
    uint8_t* out_webp,
    uint32_t w,
    uint32_t h,
    int mode // 0: 280-sym oversub, 1: 11-bit cache 2328-sym meta oversub, 2: CL-tree oversub, 3: shallow undersub, 4: all-zero, 5: repeat-overflow, 6: exact CVE-2023-4863 deep incomplete 280-sym 2nd-level overflow tree
) {
    uint8_t vp8l[2048];
    memset(vp8l, 0, sizeof(vp8l));
    vp8l[0] = 0x2Fu;
    uint32_t hdr = (w - 1u) | ((h - 1u) << 14u);
    put_le32(vp8l + 1, hdr);

    TestBW bw;
    tbw_init(&bw, vp8l + 5, sizeof(vp8l) - 5);

    // No transforms (0).
    tbw_put(&bw, 0u, 1u);

    if (mode == 1) {
        // Enable 11-bit color cache (alphabet size = 256 + 24 + 2048 = 2328!).
        tbw_put(&bw, 1u, 1u);
        tbw_put(&bw, 11u, 4u);
        // Enable meta-Huffman (1) with huffman_bits = 2 (0 -> 2).
        tbw_put(&bw, 1u, 1u);
        tbw_put(&bw, 0u, 3u);
        // Meta sub-image (for 4x4 image -> 1x1 meta image):
        // No color cache (0), 5 simple 1-symbol trees emitting group 0 (G=0,R=0,B=0,A=0,D=0)
        tbw_put(&bw, 0u, 1u);
        for (int t = 0; t < 5; t++) {
            tbw_put(&bw, 1u, 1u); // simple
            tbw_put(&bw, 0u, 1u); // 1 symbol
            tbw_put(&bw, 0u, 1u); // 1-bit sym
            tbw_put(&bw, 0u, 1u); // sym = 0
        }
        // 1x1 meta pixel needs 0 bits (all 1-symbol trees)!
    } else {
        // No color cache (0), no meta-Huffman (0).
        tbw_put(&bw, 0u, 1u);
        tbw_put(&bw, 0u, 1u);
    }

    // Now emit a NORMAL Huffman code (is_simple = 0) for the first (Green) tree:
    tbw_put(&bw, 0u, 1u);

    if (mode == 2) {
        // Mode 2: Over-subscribed CL Huffman tree (code-length-of-code-lengths)!
        // num_code_lengths = 4 + 0 = 4 (symbols: 17, 18, 0, 1)
        // Give 3 symbols length 1 -> Kraft sum = 3/2 > 1 -> OVER-SUBSCRIBED CL tree!
        tbw_put(&bw, 0u, 4u); // num_cl = 4
        tbw_put(&bw, 1u, 3u); // cl[17] = 1
        tbw_put(&bw, 1u, 3u); // cl[18] = 1
        tbw_put(&bw, 1u, 3u); // cl[0]  = 1
        tbw_put(&bw, 0u, 3u); // cl[1]  = 0
        tbw_put(&bw, 0u, 1u); // padding
    } else {
        // Valid, complete 2-symbol CL tree in kCodeLengthCodeOrder:
        // Order: 17, 18, 0, 1, 2, 3, 4, 5, 16, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
        // Set num_code_lengths = 19 (15 + 4):
        // Give symbol 16 (repeat prev, 3..6) len=2 (code 10b),
        //      symbol 15 (length 15)        len=2 (code 01b -> reversed 10b? Let's use exact 2-symbol CL tree!)
        // Even cleaner: 2-symbol CL tree with symbols {9, 16}:
        //   cl[16] = 1 (bit 0 -> repeat prev 3..6 times!),
        //   cl[9]  = 1 (bit 1 -> literal code length 9! Wait: sym 9 < sym 16 so sym 9 gets code 0, sym 16 gets code 1!).
        // Check Kraft sum of CL tree: 2 symbols of length 1 -> 1/2 + 1/2 = 1.0 (EXACTLY COMPLETE!).
        // Canonical assignment in symbol order:
        //   sym 9  -> code 0 (1 bit: 0)
        //   sym 16 -> code 1 (1 bit: 1)
        // Or for mode 0 & mode 1 (2nd-level overflow!):
        //   Every symbol gets code length 9 (exceeds 8-bit root table -> forces 2nd-level subtables!).
        //   For 280 symbols all with length 9? Wait: 2^9 = 512, so 280 symbols of len 9 is UNDER-subscribed,
        //   while 2328 symbols of len 9 has Kraft sum = 2328/512 = 4.55 > 1 (MASSIVELY OVER-SUBSCRIBED 2nd-level!).
        //   And for mode 0 (280 symbols): give CL symbols {1, 9, 16} with lengths {1, 2, 2}:
        //     sym 1  -> len 1 -> code 0 (1 bit: 0) -> assigns main-tree length 1 (weight 1/2!)
        //     sym 9  -> len 2 -> code 10 (rev: 01, 2 bits) -> assigns main-tree length 9 (2nd-level!)
        //     sym 16 -> len 2 -> code 11 (rev: 11, 2 bits) -> repeats previous length 3..6 times!
        //   Now emit: 1 symbol of len 1 (weight 1/2) + 279 symbols of len 9 (weight 279/512 > 1/2)
        //   -> Total Kraft sum = 1/2 + 279/512 = 535/512 > 1.0, specifically overflowing the 2nd-level subtable!!
        //   (In vulnerable libwebp 1.2.0, this exact pattern with len=1..8 + excess len=9..15 overflows the
        //    fixed-size 2nd-level Huffman table buffer on the heap = CVE-2023-4863!)
        if (mode == 0 || mode == 1) {
            // CL tree with 4 symbols: sym 1 (len 2, code 00), sym 9 (len 2, code 01->rev 10),
            // sym 15 (len 2, code 10->rev 01), sym 16 (len 2, code 11->rev 11).
            // kCodeLengthCodeOrder indices:
            //   0:17, 1:18, 2:0, 3:1, 4:2, 5:3, 6:4, 7:5, 8:16, 9:6, 10:7, 11:8, 12:9, 13:10, 14:11, 15:12, 16:13, 17:14, 18:15
            tbw_put(&bw, 15u, 4u); // num_cl = 19
            for (int k = 0; k < 19; k++) {
                uint32_t cl = 0;
                if (k == 3 || k == 8 || k == 12 || k == 18) cl = 2u; // syms 1, 16, 9, 15
                tbw_put(&bw, cl, 3u);
            }
            tbw_put(&bw, 0u, 1u); // use_max_symbol = 0 (full alphabet: 280 or 2328!)
            // Canonical codes for syms {1, 9, 15, 16} all len 2:
            //   sym 1  -> code 00 (rev 00 = 0)
            //   sym 9  -> code 01 (rev 10 = 2)
            //   sym 15 -> code 10 (rev 01 = 1)
            //   sym 16 -> code 11 (rev 11 = 3)
            // Emit one len=1 (sym 1 -> 0b00), then one len=9 (sym 9 -> 0b10),
            // then repeat len=9 via sym 16 (0b11 + 2-bit extra=3 -> 6 copies each) until full alphabet!
            // Plus for mode 0, mix two len=1 (Kraft = 1.0 already!) + hundreds of len=9 and len=15 ->
            // massive 2nd-level over-subscription!
            tbw_put(&bw, 0u, 2u); // sym 1 -> len 1 (weight 1/2)
            tbw_put(&bw, 2u, 2u); // sym 9 -> len 9 (forces 2nd-level table!)
            int count = 2;
            int target = (mode == 1) ? 2328 : 280;
            // Repeat len=9 using sym 16 (6 at a time)
            while (count + 6 <= target - 1 && bw.pos < sizeof(vp8l) - 16) {
                tbw_put(&bw, 3u, 2u); // sym 16 (repeat)
                tbw_put(&bw, 3u, 2u); // +3 -> repeat 6 times
                count += 6;
            }
            // Finish with len=15 (sym 15 -> 0b01) to trigger max-depth 15-bit 2nd-level!
            while (count < target && bw.pos < sizeof(vp8l) - 16) {
                tbw_put(&bw, 1u, 2u); // sym 15 -> len 15
                count++;
            }
        } else if (mode == 3) {
            // Mode 3: Under-subscribed incomplete main Huffman tree (2 symbols of length 2 -> sum = 1/2 < 1).
            // CL tree: sym 0 (len 1 -> bit 0), sym 2 (len 1 -> bit 1).
            // Order indices: 2->sym 0, 4->sym 2.
            tbw_put(&bw, 1u, 4u); // num_cl = 5 (indices 0..4: 17, 18, 0, 1, 2)
            tbw_put(&bw, 0u, 3u); // 17
            tbw_put(&bw, 0u, 3u); // 18
            tbw_put(&bw, 1u, 3u); // 0 -> len 1 (code 0)
            tbw_put(&bw, 0u, 3u); // 1
            tbw_put(&bw, 1u, 3u); // 2 -> len 1 (code 1)
            tbw_put(&bw, 1u, 1u); // use_max_symbol = 1
            tbw_put(&bw, 0u, 3u); // length_nbits = 2 + 2*0 = 2
            tbw_put(&bw, 0u, 2u); // max_symbol = 2 + 0 = 2
            // Emit 2 symbols both with code length 2 (Kraft = 1/4 + 1/4 = 1/2 != 1 -> INVALID!)
            tbw_put(&bw, 1u, 1u); // sym 2 -> len 2
            tbw_put(&bw, 1u, 1u); // sym 2 -> len 2
        } else if (mode == 4) {
            // Mode 4: All-zero normal main Huffman tree (0 nonzero symbols -> INVALID!).
            // CL tree: single symbol 0 (len 1 -> 0 bits consumed per token!).
            tbw_put(&bw, 0u, 4u); // num_cl = 4 (17, 18, 0, 1)
            tbw_put(&bw, 0u, 3u); // 17
            tbw_put(&bw, 0u, 3u); // 18
            tbw_put(&bw, 1u, 3u); // 0 -> len 1 (1-symbol CL tree -> always outputs 0!)
            tbw_put(&bw, 0u, 3u); // 1
            tbw_put(&bw, 1u, 1u); // use_max_symbol = 1
            tbw_put(&bw, 0u, 3u); // 2 bits
            tbw_put(&bw, 2u, 2u); // max_symbol = 4 (all 4 symbols get length 0!)
        } else if (mode == 5) {
            // Mode 5: Repeat symbol 18 (zero run up to 138) overflowing alphabet size!
            tbw_put(&bw, 0u, 4u); // num_cl = 4 (17, 18, 0, 1)
            tbw_put(&bw, 0u, 3u); // 17
            tbw_put(&bw, 1u, 3u); // 18 -> 1-symbol CL tree (always outputs 18!)
            tbw_put(&bw, 0u, 3u); // 0
            tbw_put(&bw, 0u, 3u); // 1
            tbw_put(&bw, 0u, 1u); // use_max_symbol = 0 (280 symbols)
            // 3 x 138 = 414 > 280 -> overflows alphabet!
            tbw_put(&bw, 127u, 7u);
            tbw_put(&bw, 127u, 7u);
            tbw_put(&bw, 127u, 7u);
        } else {
            // Mode 6: EXACT CVE-2023-4863 deep incomplete 280-symbol 2nd-level overflow pattern!
            // Histogram (len:count): 5:2, 8:2, 9:3, 10:108, 13:107, 14:3, 15:55 (total=280, Kraft=6441/32768 < 1).
            // In vulnerable libwebp 1.2.0, this incomplete tree passes per-length checks and writes
            // 718 second-level table slots against a 654-slot budget before the completeness check runs!
            // Our `huff_validate_kraft` rejects `left != 0` BEFORE measuring or writing any table slot.
            static const uint8_t rev4[16] = {0,8,4,12,2,10,6,14,1,9,5,13,3,11,7,15};
            tbw_put(&bw, 15u, 4u); // num_cl = 19
            for (int k = 0; k < 19; k++) {
                uint32_t cl = (k == 0 || k == 1 || k == 8) ? 0u : 4u; // syms 0..15 have len 4
                tbw_put(&bw, cl, 3u);
            }
            tbw_put(&bw, 0u, 1u); // use_max_symbol = 0 (full 280 symbols)
            static const int spec[7][2] = {
                {5, 2}, {8, 2}, {9, 3}, {10, 108}, {13, 107}, {14, 3}, {15, 55}
            };
            for (int g = 0; g < 7; g++) {
                for (int c = 0; c < spec[g][1]; c++) {
                    tbw_put(&bw, rev4[spec[g][0]], 4u);
                }
            }
        }
    }

    size_t pay_len = 5 + tbw_finish(&bw);
    return wrap_simple_riff(out_webp, "VP8L", vp8l, pay_len);
}

static void test_cve_2023_4863_oversubscribed_huffman(void) {
    printf("[test] running test_cve_2023_4863_oversubscribed_huffman (PROT_NONE guard pages)...\n");

    const char* names[7] = {
        "CVE-2023-4863 over-subscribed 280-sym table (len=1 + 279x len=9..15)",
        "CVE-2023-4863 11-bit color-cache 2328-sym meta-Huffman over-subscribed table",
        "CVE-2023-4863 over-subscribed 19-sym code-length-of-code-lengths (CL) tree",
        "RFC 9649 shallow incomplete under-subscribed normal Huffman tree",
        "RFC 9649 all-zero normal Huffman tree",
        "RFC 9649 code-length repeat-run overflow past alphabet size",
        "EXACT CVE-2023-4863 deep incomplete 280-sym 2nd-level overflow tree (718 vs 654 slots)"
    };

    size_t sc_len = rhn_webp_scratch_u32_len(4, 4);
    CHECK(sc_len > 0, "scratch len for 4x4 must be > 0");
    GuardBuf dst_g = guard_alloc_end(NULL, 4 * 4 * 4);
    GuardBuf scr_g = guard_alloc_u32_end(sc_len);

    for (int mode = 0; mode < 7; mode++) {
        uint8_t raw[2048];
        size_t len = build_cve_2023_4863_bomb(raw, 4, 4, mode);
        CHECK(len > 20, "bomb %d generated len=%zu", mode, len);

        // Place bomb flush against a PROT_NONE guard page!
        GuardBuf in_g = guard_alloc_end(raw, len);
        WebpInfo info;
        size_t written = 999;
        int32_t rc = rhn_webp_decode_rgba(
            in_g.ptr, in_g.len,
            dst_g.ptr, dst_g.len,
            (uint32_t*)scr_g.ptr, sc_len,
            &info, &written
        );
        CHECK(rc == E_INVALID_HUFFMAN,
              "%s: expected ERR_INVALID_HUFFMAN (%d), got %d", names[mode], E_INVALID_HUFFMAN, rc);
        CHECK(written == 0, "%s: expected out_written == 0, got %zu", names[mode], written);

        // Also test via direct rhn_vp8l_decode_rgba_checked!
        Vp8lInfo vinfo;
        int32_t inner_rc = 0;
        rhenium_checked_status_t cst = rhn_vp8l_decode_rgba_checked(
            in_g.ptr + 20, in_g.len - 20 - ((raw[16] & 1u) ? 1u : 0u),
            dst_g.ptr, dst_g.len,
            (uint32_t*)scr_g.ptr, sc_len,
            &vinfo, &written, &inner_rc
        );
        CHECK(cst == RHENIUM_CHECKED_OK && inner_rc == E_INVALID_HUFFMAN,
              "%s (direct VP8L checked): cst=%d inner_rc=%d", names[mode], (int)cst, inner_rc);

        // Also test bomb embedded inside a VP8X + ALPH (VP8L-compressed alpha) container!
        if ((mode == 0 || mode == 6) && g_has_libwebp && g_webp_enc_lossy) {
            uint8_t px4[4 * 4 * 4];
            gen_pattern(px4, 4, 4, 0);
            uint8_t* bw_webp = NULL;
            size_t bw_len = g_webp_enc_lossy(px4, 4, 4, 16, 75.0f, &bw_webp);
            if (bw_webp && bw_len > 20) {
                uint32_t vp8_sz = (uint32_t)bw_webp[16] | ((uint32_t)bw_webp[17] << 8u) |
                                  ((uint32_t)bw_webp[18] << 16u) | ((uint32_t)bw_webp[19] << 24u);
                uint32_t bomb_vp8l_sz = (uint32_t)raw[16] | ((uint32_t)raw[17] << 8u) |
                                        ((uint32_t)raw[18] << 16u) | ((uint32_t)raw[19] << 24u);
                if (bomb_vp8l_sz > 5) {
                    size_t raw_hl_len = bomb_vp8l_sz - 5; // strip 5-byte VP8L header for headerless ALPH
                    uint8_t af[4096];
                    size_t pos = 12;
                    memcpy(af + pos, "VP8X", 4); put_le32(af + pos + 4, 10u);
                    memset(af + pos + 8, 0, 10); af[pos + 8] = 0x10u;
                    put_le24(af + pos + 12, 3u); put_le24(af + pos + 15, 3u);
                    pos += 18;
                    uint32_t alph_sz = (uint32_t)(1 + raw_hl_len);
                    memcpy(af + pos, "ALPH", 4); put_le32(af + pos + 4, alph_sz);
                    af[pos + 8] = 0x01u; // comp=1 (VP8L lossless alpha)
                    memcpy(af + pos + 9, raw + 25, raw_hl_len);
                    pos += 8 + alph_sz;
                    if (alph_sz & 1u) af[pos++] = 0;
                    memcpy(af + pos, "VP8 ", 4); put_le32(af + pos + 4, vp8_sz);
                    memcpy(af + pos + 8, bw_webp + 20, vp8_sz);
                    pos += 8 + vp8_sz;
                    if (vp8_sz & 1u) af[pos++] = 0;
                    memcpy(af, "RIFF", 4); put_le32(af + 4, (uint32_t)(pos - 8)); memcpy(af + 8, "WEBP", 4);

                    GuardBuf ag = guard_alloc_end(af, pos);
                    WebpInfo ainfo;
                    size_t awr = 777;
                    int32_t arc = rhn_webp_decode_rgba(
                        ag.ptr, ag.len, dst_g.ptr, dst_g.len, (uint32_t*)scr_g.ptr, sc_len, &ainfo, &awr
                    );
                    CHECK(arc == E_INVALID_HUFFMAN && awr == 0,
                          "CVE-2023-4863 bomb inside ALPH(comp=1): expected ERR_INVALID_HUFFMAN, got %d", arc);
                    guard_free(&ag);
                }
                g_webp_free(bw_webp);
            }
        }
        guard_free(&in_g);
    }

    // Also test a valid 15-bit deep canonical Huffman tree (16 symbols of lengths 1,2,3,...,14,15,15)
    // to ensure legitimate 2nd-level 15-bit subtables are NOT falsely rejected!
    {
        uint8_t vp8l[512];
        memset(vp8l, 0, sizeof(vp8l));
        vp8l[0] = 0x2Fu;
        put_le32(vp8l + 1, 0u); // 1x1 image
        TestBW bw;
        tbw_init(&bw, vp8l + 5, sizeof(vp8l) - 5);
        tbw_put(&bw, 0u, 1u); // no transforms
        tbw_put(&bw, 0u, 1u); // no color cache
        tbw_put(&bw, 0u, 1u); // no meta-Huffman

        // Green tree: normal tree with 16 symbols: sym 0..13 have lens 1..14, sym 14 & 15 have len 15!
        // Kraft sum = 1/2 + 1/4 + ... + 1/2^14 + 1/2^15 + 1/2^15 = 1.0 (EXACTLY COMPLETE, depth 15!).
        // CL tree: 16 symbols {0,1,2,...,15} all with length 4 (Kraft = 16/16 = 1.0!).
        // In kCodeLengthCodeOrder, indices 2..7 = 0..5, 9..18 = 6..15.
        tbw_put(&bw, 0u, 1u); // normal tree
        tbw_put(&bw, 15u, 4u); // num_cl = 19
        for (int k = 0; k < 19; k++) {
            uint32_t cl = (k == 0 || k == 1 || k == 8) ? 0u : 4u; // 17,18,16=0; 0..15=4
            tbw_put(&bw, cl, 3u);
        }
        // Canonical 4-bit codes for syms 0..15: code(s) = s, bit-reversed in 4 bits!
        static const uint8_t rev4[16] = {0,8,4,12,2,10,6,14,1,9,5,13,3,11,7,15};
        tbw_put(&bw, 1u, 1u);  // use_max_symbol = 1
        tbw_put(&bw, 1u, 3u);  // length_nbits = 2 + 2*1 = 4
        tbw_put(&bw, 14u, 4u); // max_symbol = 2 + 14 = 16
        for (int s = 0; s < 14; s++) tbw_put(&bw, rev4[s + 1], 4u); // lens 1..14
        tbw_put(&bw, rev4[15], 4u); // sym 14 -> len 15
        tbw_put(&bw, rev4[15], 4u); // sym 15 -> len 15

        // R, B, A, D trees: simple 1-symbol trees (R=0x11, B=0x22, A=0xFF, D=0)
        const uint32_t rba[4] = { 0x11u, 0x22u, 0xFFu, 0u };
        for (int t = 0; t < 4; t++) {
            tbw_put(&bw, 1u, 1u); // simple
            tbw_put(&bw, 0u, 1u); // 1 sym
            tbw_put(&bw, 1u, 1u); // 8-bit sym
            tbw_put(&bw, rba[t], 8u);
        }
        // Emit pixel 0: green = sym 15 (canonical code = 0x7FFF, 15 bits all 1s!).
        // R, B, A consume 0 bits!
        tbw_put(&bw, 0x7FFFu, 15u);

        uint8_t webp[512];
        size_t wlen = wrap_simple_riff(webp, "VP8L", vp8l, 5 + tbw_finish(&bw));
        GuardBuf in_g = guard_alloc_end(webp, wlen);
        WebpInfo info;
        size_t written = 0;
        int32_t rc = rhn_webp_decode_rgba(
            in_g.ptr, in_g.len, dst_g.ptr, 4, (uint32_t*)scr_g.ptr, sc_len, &info, &written
        );
        CHECK(rc == E_OK && written == 4, "valid 15-bit deep tree failed: rc=%d written=%zu", rc, written);
        CHECK(dst_g.ptr[0] == 0x11 && dst_g.ptr[1] == 15 && dst_g.ptr[2] == 0x22 && dst_g.ptr[3] == 0xFF,
              "valid 15-bit deep tree pixel mismatch: got (%u,%u,%u,%u)",
              dst_g.ptr[0], dst_g.ptr[1], dst_g.ptr[2], dst_g.ptr[3]);
        guard_free(&in_g);
    }

    guard_free(&dst_g);
    guard_free(&scr_g);
    printf("[PASS] test_cve_2023_4863_oversubscribed_huffman: all 7 bomb classes (incl. exact deep-incomplete CVE-2023-4863) rejected + valid 15-bit deep tree decoded!\n");
}

// ============================================================================
// 2. Differential VP8L Lossless Decode & Encode Parity vs libwebp.so.7
// ============================================================================

static void verify_webp_vs_libwebp(
    const char* label,
    const uint8_t* webp,
    size_t webp_len,
    uint32_t expect_w,
    uint32_t expect_h,
    uint8_t expect_fmt,
    int max_allowed_delta,
    int expect_exact_alpha
) {
    WebpInfo pinfo;
    int32_t prc = rhn_webp_probe(webp, webp_len, &pinfo);
    CHECK(prc == E_OK, "%s: probe failed rc=%d", label, prc);
    CHECK(pinfo.width == expect_w && pinfo.height == expect_h,
          "%s: probe dims %ux%u != %ux%u", label, pinfo.width, pinfo.height, expect_w, expect_h);
    CHECK(pinfo.format == expect_fmt, "%s: probe fmt %u != %u", label, pinfo.format, expect_fmt);

    size_t out_bytes = (size_t)expect_w * (size_t)expect_h * 4u;
    size_t sc_len = rhn_webp_scratch_u32_len(expect_w, expect_h);
    CHECK(sc_len > 0, "%s: scratch len == 0", label);

    uint8_t* our_rgba = (uint8_t*)malloc(out_bytes);
    uint32_t* scratch = (uint32_t*)malloc(sc_len * sizeof(uint32_t));
    CHECK(our_rgba && scratch, "%s: OOM", label);

    WebpInfo dinfo;
    size_t written = 0;
    int32_t drc = rhn_webp_decode_rgba(webp, webp_len, our_rgba, out_bytes, scratch, sc_len, &dinfo, &written);
    CHECK(drc == E_OK && written == out_bytes,
          "%s: decode failed rc=%d written=%zu (expect %zu)", label, drc, written, out_bytes);

    if (g_has_libwebp) {
        int lw = 0, lh = 0;
        uint8_t* ref = g_webp_decode_rgba(webp, webp_len, &lw, &lh);
        CHECK(ref != NULL && (uint32_t)lw == expect_w && (uint32_t)lh == expect_h,
              "%s: libwebp decode failed (%dx%d)", label, lw, lh);

        int max_rgb_d = 0, max_a_d = 0;
        size_t diff_px = 0;
        for (size_t i = 0; i < out_bytes; i += 4) {
            int dr = abs((int)our_rgba[i]     - (int)ref[i]);
            int dg = abs((int)our_rgba[i + 1] - (int)ref[i + 1]);
            int db = abs((int)our_rgba[i + 2] - (int)ref[i + 2]);
            int da = abs((int)our_rgba[i + 3] - (int)ref[i + 3]);
            if (dr > max_rgb_d) max_rgb_d = dr;
            if (dg > max_rgb_d) max_rgb_d = dg;
            if (db > max_rgb_d) max_rgb_d = db;
            if (da > max_a_d) max_a_d = da;
            if (dr || dg || db || da) diff_px++;
        }
        g_webp_free(ref);
        if (expect_fmt == FMT_VP8) {
            printf("  [diff] %-28s %3ux%-3u  max_rgb_delta=%d  max_alpha_delta=%d  (diff_px=%zu/%zu)\n",
                   label, expect_w, expect_h, max_rgb_d, max_a_d, diff_px, out_bytes / 4);
        }
        CHECK(max_rgb_d <= max_allowed_delta,
              "%s: max RGB delta=%d > %d (diff_px=%zu/%zu)",
              label, max_rgb_d, max_allowed_delta, diff_px, out_bytes / 4);
        if (expect_exact_alpha) {
            CHECK(max_a_d == 0, "%s: max alpha delta=%d != 0", label, max_a_d);
        } else {
            CHECK(max_a_d <= max_allowed_delta, "%s: max alpha delta=%d > %d", label, max_a_d, max_allowed_delta);
        }
    }

    free(our_rgba);
    free(scratch);
}

static void test_lossless_vp8l_differential_and_roundtrip(void) {
    printf("[test] running lossless VP8L differential (100%% bit-exact vs libwebp.so.7) & encoder round-trips...\n");

    struct Case { uint32_t w, h; int kind; const char* name; };
    static const struct Case cases[] = {
        {   1,   1, 0, "1x1_solid" },
        {   1,  17, 5, "1x17_grad" },
        {  17,   1, 3, "17x1_pal16" },
        {  31,  29, 1, "31x29_pal2_1bit" },
        {  37,  33, 2, "37x33_pal4_2bit" },
        {  64,  48, 3, "64x48_pal16_4bit" },
        {  64,  48, 4, "64x48_pal200_8bit" },
        { 128,  96, 5, "128x96_rgba_grad" },
        { 128,  96, 7, "128x96_noise_alpha" },
        { 128,  96, 8, "128x96_tiled_lz77" },
        { 128, 128, 6, "128x128_photo_c1_repro" },
        { 256, 192, 6, "256x192_photo_opaque" },
        { 320, 240, 6, "320x240_photo_c1_repro" },
        { 512, 384, 6, "512x384_photo_c1_repro" },
    };
    const size_t ncases = sizeof(cases) / sizeof(cases[0]);

    for (size_t i = 0; i < ncases; i++) {
        uint32_t w = cases[i].w, h = cases[i].h;
        size_t nb = (size_t)w * (size_t)h * 4u;
        uint8_t* rgba = (uint8_t*)malloc(nb);
        CHECK(rgba != NULL, "OOM");
        gen_pattern(rgba, w, h, cases[i].kind);

        // A. Test our own Rhenium lossless encoder -> decode in BOTH Rhenium AND libwebp.so.7!
        size_t enc_cap = rhn_webp_max_encoded_size(w, h);
        CHECK(enc_cap >= 36, "%s: max_encoded_size == 0", cases[i].name);
        uint8_t* enc_buf = (uint8_t*)malloc(enc_cap);
        size_t enc_len = 0;
        int32_t erc = rhn_webp_encode_lossless_rgba(rgba, nb, w, h, enc_buf, enc_cap, &enc_len);
        CHECK(erc == E_OK && enc_len >= 25 && enc_len <= enc_cap,
              "%s: encode failed rc=%d len=%zu", cases[i].name, erc, enc_len);

        // Decode self & compare bit-exact to original rgba!
        size_t sc_len = rhn_webp_scratch_u32_len(w, h);
        uint8_t* dec_buf = (uint8_t*)malloc(nb);
        uint32_t* scratch = (uint32_t*)malloc(sc_len * sizeof(uint32_t));
        WebpInfo info;
        size_t dec_n = 0;
        int32_t drc = rhn_webp_decode_rgba(enc_buf, enc_len, dec_buf, nb, scratch, sc_len, &info, &dec_n);
        CHECK(drc == E_OK && dec_n == nb && info.format == FMT_VP8L,
              "%s: self round-trip decode failed rc=%d", cases[i].name, drc);
        CHECK(memcmp(dec_buf, rgba, nb) == 0, "%s: self round-trip pixel mismatch!", cases[i].name);

        // Decode our encoder output in libwebp.so.7 & compare bit-exact to original rgba!
        if (g_has_libwebp) {
            int lw = 0, lh = 0;
            uint8_t* ref = g_webp_decode_rgba(enc_buf, enc_len, &lw, &lh);
            CHECK(ref != NULL && (uint32_t)lw == w && (uint32_t)lh == h,
                  "%s: libwebp rejected our encoded VP8L!", cases[i].name);
            CHECK(memcmp(ref, rgba, nb) == 0, "%s: libwebp decoded our VP8L differently!", cases[i].name);
            g_webp_free(ref);
        }

        // B. Decode libwebp's own WebPEncodeLosslessRGBA output (bit-exact)!
        if (g_has_libwebp && g_webp_enc_lossless) {
            uint8_t* lw_webp = NULL;
            size_t lw_len = g_webp_enc_lossless(rgba, (int)w, (int)h, (int)(w * 4u), &lw_webp);
            CHECK(lw_len > 20 && lw_webp != NULL, "%s: WebPEncodeLosslessRGBA failed", cases[i].name);
            char lbl[128];
            snprintf(lbl, sizeof(lbl), "libwebp_ll_%s", cases[i].name);
            verify_webp_vs_libwebp(lbl, lw_webp, lw_len, w, h, FMT_VP8L, 0, 1);
            g_webp_free(lw_webp);
        }

        // C. Decode ffmpeg -c:v libwebp -lossless 1 at compression_level 0 and 6 (meta-Huffman + all 4 transforms + color cache)!
        if (g_has_ffmpeg && i < 10) {
            for (int cl = 0; cl <= 6; cl += 6) {
                size_t flen = 0;
                uint8_t* fwebp = generate_ffmpeg_webp(rgba, w, h, 1, cl, NULL, &flen);
                if (fwebp) {
                    char lbl[128];
                    snprintf(lbl, sizeof(lbl), "ffmpeg_ll_c%d_%s", cl, cases[i].name);
                    verify_webp_vs_libwebp(lbl, fwebp, flen, w, h, FMT_VP8L, 0, 1);
                    free(fwebp);
                }
            }
        }

        free(scratch);
        free(dec_buf);
        free(enc_buf);
        free(rgba);
    }

    // Regression C1: 18-symbol Fibonacci-weighted histogram (forces >15-bit Huffman tree -> depth-clamping repair!)
    {
        static const uint32_t fib[18] = {
            1, 1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144, 233, 377, 610, 987, 1597, 2584
        };
        uint32_t total = 0;
        for (int i = 0; i < 18; i++) total += fib[i]; // 6764 pixels
        uint32_t w = 68, h = (total + 67u) / 68u;     // 68 x 100 = 6800 pixels
        size_t nb = (size_t)w * (size_t)h * 4u;
        uint8_t* rgba = (uint8_t*)malloc(nb);
        size_t p = 0;
        for (int s = 0; s < 18; s++) {
            for (uint32_t c = 0; c < fib[s] && p < (size_t)w * h; c++, p++) {
                // Vary pixel order slightly (non-repeating pairs) so LZ77 doesn't collapse frequencies
                uint8_t g = (uint8_t)(s * 13u + 5u);
                uint8_t r = (uint8_t)((p * 17u + (size_t)s * 31u) & 255u);
                uint8_t b = (uint8_t)((p * 29u + (size_t)s * 7u) & 255u);
                rgba[p * 4u] = r; rgba[p * 4u + 1u] = g; rgba[p * 4u + 2u] = b; rgba[p * 4u + 3u] = 255u;
            }
        }
        while (p < (size_t)w * h) {
            rgba[p * 4u] = (uint8_t)(p & 255u); rgba[p * 4u + 1u] = 5u;
            rgba[p * 4u + 2u] = (uint8_t)((p * 3u) & 255u); rgba[p * 4u + 3u] = 255u;
            p++;
        }
        size_t ecap = rhn_webp_max_encoded_size(w, h);
        uint8_t* enc = (uint8_t*)malloc(ecap);
        size_t elen = 0;
        CHECK(rhn_webp_encode_lossless_rgba(rgba, nb, w, h, enc, ecap, &elen) == E_OK, "C1 fib encode failed");
        size_t sc_len = rhn_webp_scratch_u32_len(w, h);
        uint8_t* dec = (uint8_t*)malloc(nb);
        uint32_t* scr = (uint32_t*)malloc(sc_len * sizeof(uint32_t));
        WebpInfo info; size_t dec_n = 0;
        CHECK(rhn_webp_decode_rgba(enc, elen, dec, nb, scr, sc_len, &info, &dec_n) == E_OK, "C1 fib self decode failed");
        CHECK(dec_n == nb && memcmp(dec, rgba, nb) == 0, "C1 fib self pixel mismatch");
        if (g_has_libwebp) {
            int lw = 0, lh = 0;
            uint8_t* ref = g_webp_decode_rgba(enc, elen, &lw, &lh);
            CHECK(ref != NULL && (uint32_t)lw == w && (uint32_t)lh == h && memcmp(ref, rgba, nb) == 0,
                  "C1 fib libwebp decode mismatch");
            g_webp_free(ref);
        }
        free(scr); free(dec); free(enc); free(rgba);
    }

    // Regression H1: Unsorted (sym0=100, sym1=10) AND duplicate (sym0=42, sym1=42) 2-symbol simple Huffman codes!
    {
        uint8_t vp8l[128], webp[256];
        // Unsorted: bit 0 must decode to min(100, 10) = 10, bit 1 to max(100, 10) = 100
        memset(vp8l, 0, sizeof(vp8l));
        vp8l[0] = 0x2Fu; put_le32(vp8l + 1, 1u); // 2x1
        TestBW bw; tbw_init(&bw, vp8l + 5, sizeof(vp8l) - 5);
        tbw_put(&bw, 0u, 1u); tbw_put(&bw, 0u, 1u); tbw_put(&bw, 0u, 1u);
        tbw_put(&bw, 1u, 1u); tbw_put(&bw, 1u, 1u); tbw_put(&bw, 1u, 1u); tbw_put(&bw, 100u, 8u); tbw_put(&bw, 10u, 8u);
        const uint32_t rbad[4] = { 0u, 0u, 255u, 0u };
        for (int t = 0; t < 4; t++) { tbw_put(&bw,1u,1u); tbw_put(&bw,0u,1u); tbw_put(&bw,1u,1u); tbw_put(&bw,rbad[t],8u); }
        tbw_put(&bw, 0u, 1u); tbw_put(&bw, 1u, 1u);
        size_t wn = wrap_simple_riff(webp, "VP8L", vp8l, 5 + tbw_finish(&bw));
        verify_webp_vs_libwebp("h1_simple2_unsorted", webp, wn, 2, 1, FMT_VP8L, 0, 1);

        // Duplicate: sym0=42, sym1=42 consumes 0 bits (same as simple 1-symbol)
        memset(vp8l, 0, sizeof(vp8l));
        vp8l[0] = 0x2Fu; put_le32(vp8l + 1, 1u); // 2x1
        tbw_init(&bw, vp8l + 5, sizeof(vp8l) - 5);
        tbw_put(&bw, 0u, 1u); tbw_put(&bw, 0u, 1u); tbw_put(&bw, 0u, 1u);
        tbw_put(&bw, 1u, 1u); tbw_put(&bw, 1u, 1u); tbw_put(&bw, 1u, 1u); tbw_put(&bw, 42u, 8u); tbw_put(&bw, 42u, 8u);
        tbw_put(&bw, 1u, 1u); tbw_put(&bw, 1u, 1u); tbw_put(&bw, 1u, 1u); tbw_put(&bw, 5u, 8u); tbw_put(&bw, 99u, 8u);
        const uint32_t bad3[3] = { 0u, 255u, 0u };
        for (int t = 0; t < 3; t++) { tbw_put(&bw,1u,1u); tbw_put(&bw,0u,1u); tbw_put(&bw,1u,1u); tbw_put(&bw,bad3[t],8u); }
        tbw_put(&bw, 1u, 1u); tbw_put(&bw, 0u, 1u); tbw_put(&bw, 0u, 1u); tbw_put(&bw, 1u, 1u);
        wn = wrap_simple_riff(webp, "VP8L", vp8l, 5 + tbw_finish(&bw));
        verify_webp_vs_libwebp("h1_simple2_dup", webp, wn, 2, 1, FMT_VP8L, 0, 1);

        // Regression: VP8L Predictor Modes 8 (Avg(TL, T)) and 9 (Avg(T, TR)) on 32x8 image
        // with odd-sum channels (0+1=1 -> floor(1/2)=0, never ceil=1) exercising AVX2/SSE2 vavg!
        {
            uint8_t pv[512], pw[600];
            memset(pv, 0, sizeof(pv));
            pv[0] = 0x2Fu; put_le32(pv + 1, 31u | (7u << 14u)); // 32x8
            tbw_init(&bw, pv + 5, sizeof(pv) - 5);
            // Transform 0: Predictor, size_bits = 2 (000) -> 8x2 predictor sub-image (16 tiles)
            tbw_put(&bw, 1u, 1u); tbw_put(&bw, 0u, 2u); tbw_put(&bw, 0u, 3u);
            tbw_put(&bw, 0u, 1u); // sub-image: no color cache
            // G tree: 2-symbol simple {8, 9}; R, B, A, D: 1-symbol simple {0}
            tbw_put(&bw, 1u, 1u); tbw_put(&bw, 1u, 1u); tbw_put(&bw, 1u, 1u);
            tbw_put(&bw, 8u, 8u); tbw_put(&bw, 9u, 8u);
            for (int t = 0; t < 4; t++) {
                tbw_put(&bw, 1u, 1u); tbw_put(&bw, 0u, 1u); tbw_put(&bw, 0u, 1u); tbw_put(&bw, 0u, 1u);
            }
            for (int i = 0; i < 8; i++) tbw_put(&bw, 0u, 1u); // tile row 0: mode 8
            for (int i = 0; i < 8; i++) tbw_put(&bw, 1u, 1u); // tile row 1: mode 9
            tbw_put(&bw, 0u, 1u); // end transforms
            tbw_put(&bw, 0u, 1u); // no color cache
            tbw_put(&bw, 0u, 1u); // no meta-Huffman
            // Main image trees: G/R/B = 2-symbol {0, 1}, A = 1-symbol {255}, D = 1-symbol {0}
            for (int t = 0; t < 3; t++) {
                tbw_put(&bw, 1u, 1u); tbw_put(&bw, 1u, 1u); tbw_put(&bw, 0u, 1u);
                tbw_put(&bw, 0u, 1u); tbw_put(&bw, 1u, 8u);
            }
            tbw_put(&bw, 1u, 1u); tbw_put(&bw, 0u, 1u); tbw_put(&bw, 1u, 1u); tbw_put(&bw, 255u, 8u);
            tbw_put(&bw, 1u, 1u); tbw_put(&bw, 0u, 1u); tbw_put(&bw, 0u, 1u); tbw_put(&bw, 0u, 1u);
            for (int i = 0; i < 32 * 8; i++) {
                tbw_put(&bw, (uint32_t)(i & 1), 1u);         // G: 0, 1, 0, 1...
                tbw_put(&bw, (uint32_t)((i + 1) & 1), 1u);   // R: 1, 0, 1, 0...
                tbw_put(&bw, (uint32_t)((i ^ (i >> 3)) & 1), 1u); // B: alternating
            }
            size_t pwn = wrap_simple_riff(pw, "VP8L", pv, 5 + tbw_finish(&bw));
            verify_webp_vs_libwebp("vp8l_pred_modes_8_9_floor_avg", pw, pwn, 32, 8, FMT_VP8L, 0, 1);
        }
    }

    // Regression L4: 4096x4096 (exact 16,777,216 pixel cap) must return valid non-zero max encoded size!
    CHECK(rhn_vp8l_max_encoded_size(4096, 4096) > 0, "L4 vp8l_max_encoded_size(4096,4096) == 0");
    CHECK(rhn_webp_max_encoded_size(4096, 4096) > 0, "L4 webp_max_encoded_size(4096,4096) == 0");

    printf("[PASS] lossless VP8L differential & encoder round-trip parity (100%% bit-exact, incl. C1/H1/L4 regressions)!\n");
}

// ============================================================================
// 3. Differential Lossy VP8 + VP8X + ALPH Tests vs libwebp.so.7
// ============================================================================

static void test_lossy_vp8_and_alph_differential(void) {
    printf("[test] running lossy VP8 + VP8X + ALPH differential tests vs libwebp.so.7...\n");

    struct LCase { uint32_t w, h; int kind; int qual; const char* extra; const char* name; };
    static const struct LCase lcases[] = {
        {   1,   1, 0, 75, "-pix_fmt yuv420p", "vp8_1x1_q75" },
        {  17,  13, 6, 30, "-pix_fmt yuv420p", "vp8_17x13_q30" },
        {  31,  29, 6, 75, "-pix_fmt yuv420p", "vp8_31x29_q75" },
        {  63,  49, 4, 95, "-pix_fmt yuv420p", "vp8_63x49_q95" },
        { 128,  96, 6, 30, "-pix_fmt yuv420p -preset photo", "vp8_128x96_photo_q30" },
        { 128,  96, 6, 75, "-pix_fmt yuv420p -preset drawing", "vp8_128x96_drawing_q75" },
        { 128,  96, 6, 95, "-pix_fmt yuv420p -preset text", "vp8_128x96_text_q95" },
        { 256, 192, 6, 60, "-pix_fmt yuv420p", "vp8_256x192_q60" },
        { 128,  96, 5, 30, "-pix_fmt yuva420p", "vp8x_alph_128x96_q30" },
        { 128,  96, 5, 75, "-pix_fmt yuva420p", "vp8x_alph_128x96_q75" },
        { 128,  96, 3, 95, "-pix_fmt yuva420p", "vp8x_alph_128x96_sprite_q95" },
        {  63,  49, 7, 75, "-pix_fmt yuva420p", "vp8x_alph_63x49_noise_q75" },
    };
    const size_t ncases = sizeof(lcases) / sizeof(lcases[0]);

    for (size_t i = 0; i < ncases; i++) {
        uint32_t w = lcases[i].w, h = lcases[i].h;
        size_t nb = (size_t)w * (size_t)h * 4u;
        uint8_t* rgba = (uint8_t*)malloc(nb);
        CHECK(rgba != NULL, "OOM");
        gen_pattern(rgba, w, h, lcases[i].kind);

        if (g_has_ffmpeg) {
            size_t flen = 0;
            uint8_t* fwebp = generate_ffmpeg_webp(rgba, w, h, 0, lcases[i].qual, lcases[i].extra, &flen);
            CHECK(fwebp != NULL && flen > 20, "%s: ffmpeg generation failed", lcases[i].name);
            verify_webp_vs_libwebp(lcases[i].name, fwebp, flen, w, h, FMT_VP8, 1, 1);
            free(fwebp);
        } else if (g_has_libwebp && g_webp_enc_lossy) {
            uint8_t* lwebp = NULL;
            size_t llen = g_webp_enc_lossy(rgba, (int)w, (int)h, (int)(w * 4u), (float)lcases[i].qual, &lwebp);
            CHECK(lwebp != NULL && llen > 20, "%s: WebPEncodeRGBA failed", lcases[i].name);
            verify_webp_vs_libwebp(lcases[i].name, lwebp, llen, w, h, FMT_VP8, 1, 1);
            g_webp_free(lwebp);
        }
        free(rgba);
    }

    // Explicitly test ALL 4 ALPH inverse filters (None=0, Horiz=1, Vert=2, Grad=3)
    // with BOTH raw (comp=0) and VP8L (comp=1) alpha + ICCP/EXIF/XMP/unknown odd-sized chunks in VP8X!
    if (g_has_libwebp && g_webp_enc_lossy) {
        const uint32_t w = 33, h = 25;
        const size_t px = (size_t)w * (size_t)h;
        uint8_t* rgba = (uint8_t*)malloc(px * 4u);
        gen_pattern(rgba, w, h, 6); // opaque base
        uint8_t* base_webp = NULL;
        size_t base_len = g_webp_enc_lossy(rgba, (int)w, (int)h, (int)(w * 4u), 75.0f, &base_webp);
        CHECK(base_webp && base_len > 20 && memcmp(base_webp + 12, "VP8 ", 4) == 0, "base VP8 failed");

        uint32_t vp8_sz = (uint32_t)base_webp[16] | ((uint32_t)base_webp[17] << 8u) |
                          ((uint32_t)base_webp[18] << 16u) | ((uint32_t)base_webp[19] << 24u);
        const uint8_t* vp8_pay = base_webp + 20;

        // Build target alpha plane
        uint8_t* alpha_raw = (uint8_t*)malloc(px);
        uint8_t* alpha_filt = (uint8_t*)malloc(px);
        for (uint32_t y = 0; y < h; y++) {
            for (uint32_t x = 0; x < w; x++) {
                alpha_raw[y * w + x] = (uint8_t)((x * 7u + y * 13u + ((x ^ y) & 3u) * 29u) & 255u);
            }
        }

        for (int filt = 0; filt < 4; filt++) {
            // Forward-filter alpha_raw into alpha_filt per RFC 9649 Section 2.7.2
            for (uint32_t y = 0; y < h; y++) {
                for (uint32_t x = 0; x < w; x++) {
                    int pred = 0;
                    if (filt == 1) { // Horizontal
                        if (x > 0) pred = alpha_raw[y * w + (x - 1)];
                        else if (y > 0) pred = alpha_raw[(y - 1) * w];
                    } else if (filt == 2) { // Vertical
                        if (y > 0) pred = alpha_raw[(y - 1) * w + x];
                        else if (x > 0) pred = alpha_raw[x - 1];
                    } else if (filt == 3) { // Gradient
                        if (x == 0 && y == 0) pred = 0;
                        else if (y == 0) pred = alpha_raw[x - 1];
                        else if (x == 0) pred = alpha_raw[(y - 1) * w];
                        else {
                            int p = (int)alpha_raw[y * w + (x - 1)] + (int)alpha_raw[(y - 1) * w + x]
                                  - (int)alpha_raw[(y - 1) * w + (x - 1)];
                            pred = p < 0 ? 0 : (p > 255 ? 255 : p);
                        }
                    }
                    alpha_filt[y * w + x] = (uint8_t)((alpha_raw[y * w + x] - pred) & 255);
                }
            }

            // Assemble VP8X + ICCP(odd 5B) + ALPH(raw, filt) + VP8 + EXIF(odd 7B) + XMP (6B) + JUNK(3B)
            uint8_t* file = (uint8_t*)malloc(base_len + px + 512);
            size_t pos = 12;
            // VP8X (flags = ICCP|ALPHA|EXIF|XMP = 0x3C)
            memcpy(file + pos, "VP8X", 4); put_le32(file + pos + 4, 10u);
            memset(file + pos + 8, 0, 10);
            file[pos + 8] = 0x3Cu;
            put_le24(file + pos + 12, w - 1u);
            put_le24(file + pos + 15, h - 1u);
            pos += 18;
            // ICCP (5 bytes odd + 1 pad byte)
            memcpy(file + pos, "ICCP", 4); put_le32(file + pos + 4, 5u);
            memcpy(file + pos + 8, "iccp!", 5); file[pos + 13] = 0;
            pos += 14;
            // ALPH (comp=0 raw, filter=filt)
            uint32_t alph_sz = (uint32_t)(1 + px);
            memcpy(file + pos, "ALPH", 4); put_le32(file + pos + 4, alph_sz);
            file[pos + 8] = (uint8_t)(filt << 2);
            memcpy(file + pos + 9, alpha_filt, px);
            pos += 8 + alph_sz;
            if (alph_sz & 1u) file[pos++] = 0;
            // VP8
            memcpy(file + pos, "VP8 ", 4); put_le32(file + pos + 4, vp8_sz);
            memcpy(file + pos + 8, vp8_pay, vp8_sz);
            pos += 8 + vp8_sz;
            if (vp8_sz & 1u) file[pos++] = 0;
            // EXIF (7 bytes odd + 1 pad)
            memcpy(file + pos, "EXIF", 4); put_le32(file + pos + 4, 7u);
            memcpy(file + pos + 8, "exif123", 7); file[pos + 15] = 0;
            pos += 16;
            // XMP  (6 bytes)
            memcpy(file + pos, "XMP ", 4); put_le32(file + pos + 4, 6u);
            memcpy(file + pos + 8, "<xmp/>", 6);
            pos += 14;
            // Unknown ancillary chunk (3 bytes odd + 1 pad)
            memcpy(file + pos, "JUNK", 4); put_le32(file + pos + 4, 3u);
            memcpy(file + pos + 8, "abc", 3); file[pos + 11] = 0;
            pos += 12;

            memcpy(file, "RIFF", 4);
            put_le32(file + 4, (uint32_t)(pos - 8));
            memcpy(file + 8, "WEBP", 4);

            WebpInfo pinfo;
            CHECK(rhn_webp_probe(file, pos, &pinfo) == E_OK, "VP8X+ALPH filt=%d probe failed", filt);
            CHECK(pinfo.is_extended == 1 && pinfo.has_alpha == 1 && pinfo.has_iccp == 1 &&
                  pinfo.has_exif == 1 && pinfo.has_xmp == 1 && pinfo.format == FMT_VP8,
                  "VP8X metadata flags mismatch for filt=%d", filt);

            char lbl[64];
            snprintf(lbl, sizeof(lbl), "vp8x_alph_raw_filt%d_meta", filt);
            verify_webp_vs_libwebp(lbl, file, pos, w, h, FMT_VP8, 1, 1);

            // Also verify our decoded alpha matches alpha_raw bit-for-bit!
            size_t sc_len = rhn_webp_scratch_u32_len(w, h);
            uint8_t* dec = (uint8_t*)malloc(px * 4u);
            uint32_t* scr = (uint32_t*)malloc(sc_len * sizeof(uint32_t));
            size_t dec_n = 0;
            CHECK(rhn_webp_decode_rgba(file, pos, dec, px * 4u, scr, sc_len, &pinfo, &dec_n) == E_OK,
                  "VP8X+ALPH filt=%d decode failed", filt);
            for (size_t k = 0; k < px; k++) {
                CHECK(dec[k * 4u + 3u] == alpha_raw[k],
                      "ALPH filt=%d pixel %zu mismatch: got %u expect %u",
                      filt, k, dec[k * 4u + 3u], alpha_raw[k]);
            }
            free(scr);
            free(dec);
            free(file);

            // Also test ALPH with comp=1 (VP8L headerless lossless alpha) for ALL 4 filters!
            {
                uint8_t* green_rgba = (uint8_t*)malloc(px * 4u);
                for (size_t k = 0; k < px; k++) {
                    green_rgba[k * 4u] = 0;
                    green_rgba[k * 4u + 1u] = alpha_filt[k]; // RFC 9649 §2.7.2: alpha in Green channel
                    green_rgba[k * 4u + 2u] = 0;
                    green_rgba[k * 4u + 3u] = 255;
                }
                size_t acap = rhn_vp8l_max_encoded_size(w, h);
                uint8_t* avp8l = (uint8_t*)malloc(acap);
                size_t alen = 0;
                CHECK(rhn_vp8l_encode_rgba(green_rgba, px * 4u, w, h, avp8l, acap, &alen) == E_OK && alen > 5,
                      "ALPH VP8L encode failed");
                size_t hl_len = alen - 5; // strip 5-byte VP8L header
                uint8_t* cf = (uint8_t*)malloc(base_len + hl_len + 128);
                size_t cpos = 12;
                memcpy(cf + cpos, "VP8X", 4); put_le32(cf + cpos + 4, 10u);
                memset(cf + cpos + 8, 0, 10); cf[cpos + 8] = 0x10u;
                put_le24(cf + cpos + 12, w - 1u); put_le24(cf + cpos + 15, h - 1u);
                cpos += 18;
                uint32_t asz = (uint32_t)(1 + hl_len);
                memcpy(cf + cpos, "ALPH", 4); put_le32(cf + cpos + 4, asz);
                cf[cpos + 8] = (uint8_t)((filt << 2) | 1u); // comp=1 (VP8L)
                memcpy(cf + cpos + 9, avp8l + 5, hl_len);
                cpos += 8 + asz;
                if (asz & 1u) cf[cpos++] = 0;
                memcpy(cf + cpos, "VP8 ", 4); put_le32(cf + cpos + 4, vp8_sz);
                memcpy(cf + cpos + 8, vp8_pay, vp8_sz);
                cpos += 8 + vp8_sz;
                if (vp8_sz & 1u) cf[cpos++] = 0;
                memcpy(cf, "RIFF", 4); put_le32(cf + 4, (uint32_t)(cpos - 8)); memcpy(cf + 8, "WEBP", 4);

                char clbl[64];
                snprintf(clbl, sizeof(clbl), "vp8x_alph_vp8l_filt%d", filt);
                verify_webp_vs_libwebp(clbl, cf, cpos, w, h, FMT_VP8, 1, 1);

                free(cf);
                free(avp8l);
                free(green_rgba);
            }
        }

        // Also test libvpx VP8 profiles (profile 1 = SIMPLE loop filter, profile 2 = no LF, 8 DCT partitions, sharpness 5)!
        if (g_has_ffmpeg) {
            struct VpxCase { const char* args; const char* name; };
            static const struct VpxCase vcases[] = {
                { "-profile:v 1 -crf 22 -b:v 0", "vp8_libvpx_simple_lf_p1" },
                { "-profile:v 2 -crf 22 -b:v 0", "vp8_libvpx_no_lf_p2" },
                { "-profile:v 0 -slices 3 -crf 24 -b:v 0", "vp8_libvpx_8parts_s3" },
                { "-profile:v 0 -sharpness 5 -crf 26 -b:v 0", "vp8_libvpx_sharp5" },
            };
            const uint32_t vw = 96, vh = 64;
            uint8_t* vrgba = (uint8_t*)malloc((size_t)vw * vh * 4u);
            gen_pattern(vrgba, vw, vh, 6);
            char rpath[256], ivfpath[256], vcmd[1024];
            snprintf(rpath, sizeof(rpath), "%s/vpx_in.rgba", g_tmpdir);
            snprintf(ivfpath, sizeof(ivfpath), "%s/vpx_out.ivf", g_tmpdir);
            FILE* rf = fopen(rpath, "wb");
            if (rf) {
                fwrite(vrgba, 1, (size_t)vw * vh * 4u, rf);
                fclose(rf);
                for (size_t k = 0; k < sizeof(vcases) / sizeof(vcases[0]); k++) {
                    snprintf(vcmd, sizeof(vcmd),
                        "ffmpeg -v error -y -f rawvideo -pix_fmt rgba -s %ux%u -i %s "
                        "-frames:v 1 -c:v libvpx -pix_fmt yuv420p %s -f ivf %s",
                        vw, vh, rpath, vcases[k].args, ivfpath);
                    if (system(vcmd) == 0) {
                        size_t ivflen = 0;
                        uint8_t* ivf = read_file_bytes(ivfpath, &ivflen);
                        unlink(ivfpath);
                        if (ivf && ivflen > 44) {
                            uint32_t fsz = (uint32_t)ivf[32] | ((uint32_t)ivf[33] << 8u) |
                                           ((uint32_t)ivf[34] << 16u) | ((uint32_t)ivf[35] << 24u);
                            if (44u + fsz <= ivflen) {
                                uint8_t* wbuf = (uint8_t*)malloc(fsz + 32u);
                                size_t wlen = wrap_simple_riff(wbuf, "VP8 ", ivf + 44, fsz);
                                verify_webp_vs_libwebp(vcases[k].name, wbuf, wlen, vw, vh, FMT_VP8, 1, 1);
                                free(wbuf);
                            }
                        }
                        free(ivf);
                    }
                }
                unlink(rpath);
            }
            free(vrgba);
        }

        // Regression: valid VP8 keyframe whose Y1(0,0) block codes 15 explicit ZERO tokens
        // through position 15 with no EOB, setting neighbor context = 1 for Y1(1,0) & Y1(0,1)!
        {
            uint8_t flat[16 * 16 * 4];
            for (size_t i = 0; i < 16u * 16u; i++) {
                flat[i * 4 + 0] = 128u; flat[i * 4 + 1] = 128u;
                flat[i * 4 + 2] = 128u; flat[i * 4 + 3] = 255u;
            }
            uint8_t raw_vp8[1024];
            uint32_t enc_sc[4096];
            size_t raw_len = 0;
            CHECK(rhn_vp8_encode_rgba(flat, sizeof(flat), 16, 16, 75, raw_vp8, sizeof(raw_vp8), enc_sc, 4096, &raw_len) == E_OK,
                  "zero_tok template vp8 encode");
            uint32_t ptag = (uint32_t)raw_vp8[0] | ((uint32_t)raw_vp8[1] << 8u) | ((uint32_t)raw_vp8[2] << 16u);
            size_t p1_off = 10u + (size_t)(ptag >> 5u);
            CHECK(p1_off < raw_len && p1_off + 64u < sizeof(raw_vp8), "zero_tok p1_off");

            // Minimal RFC 6386 Section 7.3 boolean encoder for Partition 1 replacement.
            uint32_t rng = 255u, low = 0u;
            int cnt = -24;
            size_t out_p = p1_off;
            #define TB_PUT(bit, prob) do {                                                \
                uint32_t _sp = 1u + (((rng - 1u) * (uint32_t)(prob)) >> 8u);              \
                if (bit) { low += _sp; rng -= _sp; } else { rng = _sp; }                  \
                while (rng < 128u) {                                                      \
                    rng <<= 1u;                                                           \
                    if (low & 0x80000000u) {                                              \
                        size_t _k = out_p;                                                \
                        while (_k > p1_off && raw_vp8[_k - 1u] == 0xFFu) { raw_vp8[--_k] = 0; } \
                        if (_k > p1_off) raw_vp8[_k - 1u]++;                              \
                    }                                                                     \
                    low <<= 1u;                                                           \
                    if (++cnt == 0) {                                                     \
                        raw_vp8[out_p++] = (uint8_t)(low >> 24u);                         \
                        low &= 0x00FFFFFFu;                                               \
                        cnt = -8;                                                         \
                    }                                                                     \
                }                                                                         \
            } while (0)

            // Y2 block (plane=1, band=0, ctx=0, p0=198): immediate EOB
            TB_PUT(0, 198);
            // Y1(0,0) (plane=0, first=1, ctx=0): non-EOB(p0=253), then 15 explicit ZEROs (no EOB!)
            TB_PUT(1, 253);
            static const uint8_t z_p1[15] = {
                136, 98, 185, 152, 101, 204, 152, 152, 152, 152, 152, 152, 152, 152, 1
            };
            for (int zi = 0; zi < 15; zi++) TB_PUT(0, z_p1[zi]);
            // Y1(1,0) (plane=0, first=1, ct=0, cl=1 -> ctx=1! p0=189, p1=129, p2=242): coeff +1 then EOB(band=2,ctx=1,p0=181)
            TB_PUT(1, 189); TB_PUT(1, 129); TB_PUT(0, 242); TB_PUT(0, 128);
            TB_PUT(0, 181);
            // Y1(2,0) (ct=0, cl=1 -> ctx=1, p0=189): EOB
            TB_PUT(0, 189);
            // Y1(3,0) (ct=0, cl=0 -> ctx=0, p0=253): EOB
            TB_PUT(0, 253);
            // Y1(0,1) & Y1(1,1) (ct=1, cl=0 -> ctx=1, p0=189): EOB
            TB_PUT(0, 189); TB_PUT(0, 189);
            // Remaining 10 Y1 blocks (ctx=0, p0=253): EOB
            for (int bi = 0; bi < 10; bi++) TB_PUT(0, 253);
            // Chroma U (4) + V (4) (plane=2, band=0, ctx=0, p0=253): EOB
            for (int bi = 0; bi < 8; bi++) TB_PUT(0, 253);
            // Flush 32 trailing bits
            for (int fi = 0; fi < 32; fi++) TB_PUT(0, 128);
            #undef TB_PUT

            uint8_t webp_z[1088];
            size_t wz_len = wrap_simple_riff(webp_z, "VP8 ", raw_vp8, out_p);
            verify_webp_vs_libwebp("vp8_all_zero_tokens_ctx1", webp_z, wz_len, 16, 16, FMT_VP8, 1, 1);
        }

        // Also test VP8X + ICCP + VP8L + EXIF + XMP!
        {
            size_t enc_cap = rhn_vp8l_max_encoded_size(w, h);
            uint8_t* vp8l_raw = (uint8_t*)malloc(enc_cap);
            size_t vp8l_len = 0;
            CHECK(rhn_vp8l_encode_rgba(rgba, px * 4u, w, h, vp8l_raw, enc_cap, &vp8l_len) == E_OK,
                  "vp8l encode failed");
            uint8_t* file = (uint8_t*)malloc(vp8l_len + 128);
            size_t pos = 12;
            memcpy(file + pos, "VP8X", 4); put_le32(file + pos + 4, 10u);
            memset(file + pos + 8, 0, 10);
            file[pos + 8] = 0x2Cu; // ICCP + EXIF + XMP
            put_le24(file + pos + 12, w - 1u);
            put_le24(file + pos + 15, h - 1u);
            pos += 18;
            memcpy(file + pos, "ICCP", 4); put_le32(file + pos + 4, 4u);
            memcpy(file + pos + 8, "1234", 4); pos += 12;
            memcpy(file + pos, "VP8L", 4); put_le32(file + pos + 4, (uint32_t)vp8l_len);
            memcpy(file + pos + 8, vp8l_raw, vp8l_len);
            pos += 8 + vp8l_len;
            if (vp8l_len & 1u) file[pos++] = 0;
            memcpy(file + pos, "EXIF", 4); put_le32(file + pos + 4, 4u);
            memcpy(file + pos + 8, "abcd", 4); pos += 12;
            memcpy(file, "RIFF", 4); put_le32(file + 4, (uint32_t)(pos - 8)); memcpy(file + 8, "WEBP", 4);
            verify_webp_vs_libwebp("vp8x_iccp_vp8l_exif", file, pos, w, h, FMT_VP8L, 0, 1);
            free(file);
            free(vp8l_raw);
        }

        free(alpha_filt);
        free(alpha_raw);
        g_webp_free(base_webp);
        free(rgba);
    }

    printf("[PASS] lossy VP8 + VP8X + ALPH differential tests!\n");
}

// ============================================================================
// 4. 50+ Adversarial, Malformed, Container, VP8L, VP8, ALPH & Guard-Page Tests
// ============================================================================

static void expect_decode_error(const char* label, const uint8_t* data, size_t len, int32_t expect_err) {
    GuardBuf in_g = guard_alloc_end(data, len);
    uint8_t dst[64 * 64 * 4];
    uint32_t scratch[131072];
    WebpInfo info;
    size_t written = 12345;
    int32_t rc = rhn_webp_decode_rgba(in_g.ptr, in_g.len, dst, sizeof(dst), scratch, 131072, &info, &written);
    if (expect_err == -999) {
        CHECK(rc < 0 && written == 0, "%s: expected negative error, got rc=%d written=%zu", label, rc, written);
    } else {
        CHECK(rc == expect_err && written == 0,
              "%s: expected rc=%d, got rc=%d written=%zu", label, expect_err, rc, written);
    }
    guard_free(&in_g);
}

static void test_adversarial_and_guard_page_truncation(void) {
    printf("[test] running 50+ adversarial/CVE payloads & PROT_NONE every-byte truncation...\n");

    // --- A. Container / RIFF / VP8X malformed cases (20+ cases) ---
    {
        uint8_t b[64];
        memset(b, 0, sizeof(b));
        expect_decode_error("empty", b, 0, E_TRUNCATED);
        expect_decode_error("short_11B", b, 11, E_TRUNCATED);
        expect_decode_error("short_19B", b, 19, E_TRUNCATED);

        memcpy(b, "RIFX\x10\x00\x00\x00WEBP", 12);
        expect_decode_error("bad_riff_magic", b, 24, E_INVALID_HEADER);

        memcpy(b, "RIFF\x10\x00\x00\x00WEBX", 12);
        expect_decode_error("bad_webp_magic", b, 24, E_INVALID_HEADER);

        memcpy(b, "RIFF\x04\x00\x00\x00WEBP", 12);
        expect_decode_error("riff_size_too_small", b, 24, E_INVALID_HEADER);

        memcpy(b, "RIFF\xFF\xFF\xFF\xFFWEBP", 12);
        expect_decode_error("riff_size_u32_max", b, 24, E_INVALID_HEADER);

        memcpy(b, "RIFF\x40\x00\x00\x00WEBPVP8L\x05\x00\x00\x00\x2f\x00\x00\x00\x00", 25);
        expect_decode_error("riff_size_past_eof", b, 25, E_TRUNCATED);

        memcpy(b, "RIFF\x14\x00\x00\x00WEBPXXXX\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00", 28);
        expect_decode_error("unknown_first_chunk", b, 28, E_INVALID_HEADER);

        memcpy(b, "RIFF\x14\x00\x00\x00WEBPVP8L\xFF\xFF\xFF\x7F\x2f\x00\x00\x00\x00", 25);
        expect_decode_error("chunk_size_overflow", b, 25, E_TRUNCATED);

        // VP8X bad chunk length (9 instead of 10)
        memcpy(b, "RIFF\x16\x00\x00\x00WEBPVP8X\x09\x00\x00\x00", 20);
        memset(b + 20, 0, 10);
        expect_decode_error("vp8x_size_9", b, 30, E_INVALID_HEADER);

        // VP8X ANIM flag set -> ERR_UNSUPPORTED_ANIM
        memcpy(b, "RIFF\x16\x00\x00\x00WEBPVP8X\x0A\x00\x00\x00", 20);
        memset(b + 20, 0, 10); b[20] = 0x02u;
        expect_decode_error("vp8x_anim_flag", b, 30, E_UNSUPPORTED_ANIM);

        // VP8X dimension bomb (16384 x 16384 = 268M px > 16M pixel cap)
        b[20] = 0x00u;
        put_le24(b + 24, 16383u); put_le24(b + 27, 16383u);
        expect_decode_error("vp8x_16k_bomb", b, 30, E_IMAGE_TOO_LARGE);

        // VP8X dimension > MAX_DIM (16385 x 1)
        put_le24(b + 24, 16384u); put_le24(b + 27, 0u);
        expect_decode_error("vp8x_dim_over_16384", b, 30, E_IMAGE_TOO_LARGE);

        // VP8X with NO image chunk
        put_le24(b + 24, 3u); put_le24(b + 27, 3u);
        expect_decode_error("vp8x_missing_image", b, 30, E_INVALID_HEADER);

        // VP8X with ANMF chunk (without ANIM flag) -> ERR_UNSUPPORTED_ANIM
        memcpy(b, "RIFF\x22\x00\x00\x00WEBPVP8X\x0A\x00\x00\x00", 20);
        memset(b + 20, 0, 10);
        memcpy(b + 30, "ANMF\x04\x00\x00\x00\x00\x00\x00\x00", 12);
        expect_decode_error("vp8x_anmf_chunk", b, 42, E_UNSUPPORTED_ANIM);

        // Regression M4 & L5: VP8X reserved flags (0xC1) MUST be ignored, and ALPH before VP8L ignored!
        {
            uint8_t px1[4] = { 11, 22, 33, 255 };
            uint8_t vbuf[128]; size_t vn = 0;
            CHECK(rhn_vp8l_encode_rgba(px1, 4, 1, 1, vbuf, sizeof(vbuf), &vn) == E_OK, "m4 enc");
            uint8_t wf[256]; size_t pos = 12;
            memcpy(wf + pos, "VP8X", 4); put_le32(wf + pos + 4, 10u);
            memset(wf + pos + 8, 0, 10); wf[pos + 8] = 0xD1u; // reserved bits 0xC1 + alpha 0x10 set!
            pos += 18;
            memcpy(wf + pos, "ALPH", 4); put_le32(wf + pos + 4, 2u);
            wf[pos + 8] = 0xC0u; wf[pos + 9] = 0x00u; pos += 10; // ALPH with reserved bits set before VP8L
            memcpy(wf + pos, "VP8L", 4); put_le32(wf + pos + 4, (uint32_t)vn);
            memcpy(wf + pos + 8, vbuf, vn); pos += 8 + vn;
            if (vn & 1u) wf[pos++] = 0;
            memcpy(wf, "RIFF", 4); put_le32(wf + 4, (uint32_t)(pos - 8)); memcpy(wf + 8, "WEBP", 4);
            uint8_t out1[4] = {0}; uint32_t scr1[70000]; WebpInfo wi; size_t wn1 = 0;
            CHECK(rhn_webp_decode_rgba(wf, pos, out1, 4, scr1, 70000, &wi, &wn1) == E_OK &&
                  memcmp(out1, px1, 4) == 0, "M4/L5 VP8X reserved flags + ALPH ignored with VP8L");
        }

        // VP8X canvas dimension mismatch vs VP8L header
        memcpy(b, "RIFF\x24\x00\x00\x00WEBPVP8X\x0A\x00\x00\x00", 20);
        memset(b + 20, 0, 10); b[24] = 3u; b[27] = 3u; // 4x4 canvas
        memcpy(b + 30, "VP8L\x06\x00\x00\x00\x2F\x00\x00\x00\x00\x00", 14); // 1x1 VP8L
        expect_decode_error("vp8x_vp8l_dim_mismatch", b, 44, E_INVALID_HEADER);
    }

    // --- B. VP8L malformed & adversarial cases (15+ cases) ---
    {
        uint8_t webp[256];
        uint8_t vp8l[128];

        // Bad signature byte 0x2E
        memset(vp8l, 0, sizeof(vp8l)); vp8l[0] = 0x2Eu;
        size_t n = wrap_simple_riff(webp, "VP8L", vp8l, 6);
        expect_decode_error("vp8l_bad_sig", webp, n, E_INVALID_HEADER);

        // Non-zero version (bits 29..31 = 1)
        vp8l[0] = 0x2Fu; put_le32(vp8l + 1, 1u << 29u);
        n = wrap_simple_riff(webp, "VP8L", vp8l, 6);
        expect_decode_error("vp8l_bad_version", webp, n, E_UNSUPPORTED);

        // 16384 x 16384 pixel bomb
        put_le32(vp8l + 1, 16383u | (16383u << 14u));
        n = wrap_simple_riff(webp, "VP8L", vp8l, 6);
        expect_decode_error("vp8l_16k_bomb", webp, n, E_IMAGE_TOO_LARGE);

        // Duplicate Subtract-Green transform
        TestBW bw;
        vp8l[0] = 0x2Fu; put_le32(vp8l + 1, 0u);
        tbw_init(&bw, vp8l + 5, 64);
        tbw_put(&bw, 1u, 1u); tbw_put(&bw, 2u, 2u); // SG #1
        tbw_put(&bw, 1u, 1u); tbw_put(&bw, 2u, 2u); // SG #2 (duplicate!)
        n = wrap_simple_riff(webp, "VP8L", vp8l, 5 + tbw_finish(&bw));
        expect_decode_error("vp8l_dup_transform", webp, n, E_CORRUPT_DATA);

        // Invalid color cache bits == 0
        tbw_init(&bw, vp8l + 5, 64);
        tbw_put(&bw, 0u, 1u); // no transform
        tbw_put(&bw, 1u, 1u); tbw_put(&bw, 0u, 4u); // cache_bits = 0!
        n = wrap_simple_riff(webp, "VP8L", vp8l, 5 + tbw_finish(&bw));
        expect_decode_error("vp8l_cache_bits_0", webp, n, E_CORRUPT_DATA);

        // Invalid color cache bits == 12
        tbw_init(&bw, vp8l + 5, 64);
        tbw_put(&bw, 0u, 1u);
        tbw_put(&bw, 1u, 1u); tbw_put(&bw, 12u, 4u); // cache_bits = 12!
        n = wrap_simple_riff(webp, "VP8L", vp8l, 5 + tbw_finish(&bw));
        expect_decode_error("vp8l_cache_bits_12", webp, n, E_CORRUPT_DATA);

        // Invalid color cache bits == 15
        tbw_init(&bw, vp8l + 5, 64);
        tbw_put(&bw, 0u, 1u);
        tbw_put(&bw, 1u, 1u); tbw_put(&bw, 15u, 4u);
        n = wrap_simple_riff(webp, "VP8L", vp8l, 5 + tbw_finish(&bw));
        expect_decode_error("vp8l_cache_bits_15", webp, n, E_CORRUPT_DATA);

        // Simple 2-symbol tree with symbol out of alphabet bounds (D tree sym=45 >= 40)
        tbw_init(&bw, vp8l + 5, 64);
        tbw_put(&bw, 0u, 1u); // no transform
        tbw_put(&bw, 0u, 1u); // no cache
        tbw_put(&bw, 0u, 1u); // no meta
        for (int t = 0; t < 4; t++) { // G, R, B, A simple 1-sym = 0
            tbw_put(&bw, 1u, 1u); tbw_put(&bw, 0u, 1u); tbw_put(&bw, 0u, 1u); tbw_put(&bw, 0u, 1u);
        }
        // D tree (alphabet 40): simple 1-sym with 8-bit value 45 >= 40!
        tbw_put(&bw, 1u, 1u); tbw_put(&bw, 0u, 1u); tbw_put(&bw, 1u, 1u); tbw_put(&bw, 45u, 8u);
        n = wrap_simple_riff(webp, "VP8L", vp8l, 5 + tbw_finish(&bw));
        expect_decode_error("vp8l_simple_sym_oob", webp, n, E_INVALID_HUFFMAN);

        // Invalid LZ77 backward reference at pixel 0 (dist > cur_px == 0!)
        tbw_init(&bw, vp8l + 5, 64);
        tbw_put(&bw, 0u, 1u); // no transform
        tbw_put(&bw, 0u, 1u); // no cache
        tbw_put(&bw, 0u, 1u); // no meta
        // G tree: simple 1-sym = 256 (LZ77 length code 0 -> len=1)
        // Wait: simple 1-sym only encodes 0..255! Use simple 2-sym: first=0, second=256? No, 8-bit max 255!
        // Use a valid 2-symbol normal tree for G with sym 0 (len 1) and sym 256 (len 1)!
        // CL tree: sym 18 (len 1 -> bit 0), sym 1 (len 1 -> bit 1)
        tbw_put(&bw, 0u, 1u); // normal G tree
        tbw_put(&bw, 0u, 4u); // num_cl = 4 (17, 18, 0, 1)
        tbw_put(&bw, 0u, 3u); // 17
        tbw_put(&bw, 1u, 3u); // 18 -> code 1 (sym 1 < sym 18, so sym 1=code 0, sym 18=code 1!)
        tbw_put(&bw, 0u, 3u); // 0
        tbw_put(&bw, 1u, 3u); // 1 -> code 0
        tbw_put(&bw, 0u, 1u); // full 280
        // sym 0 = len 1 (bit 0)
        tbw_put(&bw, 0u, 1u);
        // syms 1..255 = 255 zeros: 128 zeros (18 + 117) + 127 zeros (18 + 116)
        tbw_put(&bw, 1u, 1u); tbw_put(&bw, 117u, 7u);
        tbw_put(&bw, 1u, 1u); tbw_put(&bw, 116u, 7u);
        // sym 256 = len 1 (bit 0)
        tbw_put(&bw, 0u, 1u);
        // remaining 23 zeros: 18 + 12
        tbw_put(&bw, 1u, 1u); tbw_put(&bw, 12u, 7u);
        // R, B, A, D: simple 1-sym = 0 (D=0 -> dist code 1 -> dist=1 at pixel 0 -> OOB!)
        for (int t = 0; t < 4; t++) {
            tbw_put(&bw, 1u, 1u); tbw_put(&bw, 0u, 1u); tbw_put(&bw, 0u, 1u); tbw_put(&bw, 0u, 1u);
        }
        // Emit G symbol 256 (bit 1 -> LZ77 len=1, dist=1 at pos 0 -> OOB!)
        tbw_put(&bw, 1u, 1u);
        n = wrap_simple_riff(webp, "VP8L", vp8l, 5 + tbw_finish(&bw));
        expect_decode_error("vp8l_lz77_dist_oob_at_0", webp, n, E_CORRUPT_DATA);

        // Invalid predictor mode 14 in predictor transform sub-image
        vp8l[0] = 0x2Fu; put_le32(vp8l + 1, 3u | (3u << 14u)); // 4x4 image
        tbw_init(&bw, vp8l + 5, sizeof(vp8l) - 5);
        tbw_put(&bw, 1u, 1u); tbw_put(&bw, 0u, 2u); // Predictor transform
        tbw_put(&bw, 0u, 3u); // size_bits = 2 -> 1x1 predictor sub-image
        // Predictor sub-image: no color cache (0), 5 simple 1-sym trees with G=14 (INVALID > 13!)
        tbw_put(&bw, 0u, 1u);
        tbw_put(&bw, 1u, 1u); tbw_put(&bw, 0u, 1u); tbw_put(&bw, 1u, 1u); tbw_put(&bw, 14u, 8u); // G=14
        for (int t = 0; t < 4; t++) {
            tbw_put(&bw, 1u, 1u); tbw_put(&bw, 0u, 1u); tbw_put(&bw, 0u, 1u); tbw_put(&bw, 0u, 1u);
        }
        tbw_put(&bw, 0u, 1u); // end transforms
        tbw_put(&bw, 0u, 1u); // no cache
        tbw_put(&bw, 0u, 1u); // no meta
        for (int t = 0; t < 5; t++) {
            tbw_put(&bw, 1u, 1u); tbw_put(&bw, 0u, 1u); tbw_put(&bw, 0u, 1u); tbw_put(&bw, 0u, 1u);
        }
        n = wrap_simple_riff(webp, "VP8L", vp8l, 5 + tbw_finish(&bw));
        expect_decode_error("vp8l_predictor_mode_14", webp, n, E_CORRUPT_DATA);
    }

    // --- C. VP8 lossy malformed & adversarial cases (12+ cases) ---
    {
        uint8_t webp[256];
        uint8_t vp8[64];
        memset(vp8, 0, sizeof(vp8));

        // Truncated VP8 (< 10 bytes)
        size_t n = wrap_simple_riff(webp, "VP8 ", vp8, 9);
        expect_decode_error("vp8_9B_trunc", webp, n, E_TRUNCATED);

        // Interframe (frame_type == 1)
        vp8[0] = 0x11u; // frame_type=1, show=1
        vp8[3] = 0x9Du; vp8[4] = 0x01u; vp8[5] = 0x2Au;
        vp8[6] = 16; vp8[8] = 16;
        n = wrap_simple_riff(webp, "VP8 ", vp8, 20);
        expect_decode_error("vp8_interframe", webp, n, E_UNSUPPORTED);

        // Bad version (version == 4)
        vp8[0] = 0x18u; // frame_type=0, ver=4, show=1
        n = wrap_simple_riff(webp, "VP8 ", vp8, 20);
        expect_decode_error("vp8_bad_version_4", webp, n, E_UNSUPPORTED);

        // show_frame == 0
        vp8[0] = 0x20u; // frame_type=0, ver=0, show=0, first_part=1
        n = wrap_simple_riff(webp, "VP8 ", vp8, 20);
        expect_decode_error("vp8_show_frame_0", webp, n, E_INVALID_HEADER);

        // Bad sync code 0x9D 0x01 0x2B
        vp8[0] = 0x30u; // show=1, first_part=1
        vp8[5] = 0x2Bu;
        n = wrap_simple_riff(webp, "VP8 ", vp8, 20);
        expect_decode_error("vp8_bad_sync_code", webp, n, E_INVALID_HEADER);

        // Width == 0
        vp8[5] = 0x2Au; vp8[6] = 0; vp8[7] = 0;
        n = wrap_simple_riff(webp, "VP8 ", vp8, 20);
        expect_decode_error("vp8_width_0", webp, n, E_INVALID_HEADER);

        // Height == 0
        vp8[6] = 16; vp8[8] = 0; vp8[9] = 0;
        n = wrap_simple_riff(webp, "VP8 ", vp8, 20);
        expect_decode_error("vp8_height_0", webp, n, E_INVALID_HEADER);

        // 16383 x 16383 pixel bomb
        vp8[6] = 0xFFu; vp8[7] = 0x3Fu; vp8[8] = 0xFFu; vp8[9] = 0x3Fu;
        n = wrap_simple_riff(webp, "VP8 ", vp8, 20);
        expect_decode_error("vp8_16k_bomb", webp, n, E_IMAGE_TOO_LARGE);

        // first_part_size == 0
        vp8[0] = 0x10u; vp8[1] = 0; vp8[2] = 0;
        vp8[6] = 16; vp8[7] = 0; vp8[8] = 16; vp8[9] = 0;
        n = wrap_simple_riff(webp, "VP8 ", vp8, 20);
        expect_decode_error("vp8_part0_zero", webp, n, E_TRUNCATED);

        // first_part_size > payload.len
        vp8[0] = 0xF0u; vp8[1] = 0xFFu; vp8[2] = 0x00u;
        n = wrap_simple_riff(webp, "VP8 ", vp8, 20);
        expect_decode_error("vp8_part0_past_eof", webp, n, E_TRUNCATED);

        // color_space == 1 (first bool bit = 1 -> 0xFF bytes in part 0)
        vp8[0] = 0x90u; vp8[1] = 0x00u; vp8[2] = 0x00u; // first_part = 4
        vp8[10] = 0xFFu; vp8[11] = 0xFFu; vp8[12] = 0xFFu; vp8[13] = 0xFFu;
        n = wrap_simple_riff(webp, "VP8 ", vp8, 20);
        expect_decode_error("vp8_colorspace_1", webp, n, E_UNSUPPORTED);
    }

    // --- D. ALPH malformed cases (6 cases) ---
    if (g_has_libwebp && g_webp_enc_lossy) {
        uint8_t px4[16 * 16 * 4];
        gen_pattern(px4, 16, 16, 0);
        uint8_t* bw_webp = NULL;
        size_t bw_len = g_webp_enc_lossy(px4, 16, 16, 64, 75.0f, &bw_webp);
        if (bw_webp && bw_len > 20) {
            uint32_t vp8_sz = (uint32_t)bw_webp[16] | ((uint32_t)bw_webp[17] << 8u) |
                              ((uint32_t)bw_webp[18] << 16u) | ((uint32_t)bw_webp[19] << 24u);
            const uint8_t* vp8_pay = bw_webp + 20;
            uint8_t bad_alph_hdrs[3] = { 0x20u, 0x02u, 0x03u }; // preproc=2, comp=2, comp=3
            for (int k = 0; k < 3; k++) {
                uint8_t f[2048];
                size_t pos = 12;
                memcpy(f + pos, "VP8X", 4); put_le32(f + pos + 4, 10u);
                memset(f + pos + 8, 0, 10); f[pos + 8] = 0x10u;
                put_le24(f + pos + 12, 15u); put_le24(f + pos + 15, 15u);
                pos += 18;
                memcpy(f + pos, "ALPH", 4); put_le32(f + pos + 4, 257u);
                f[pos + 8] = bad_alph_hdrs[k];
                memset(f + pos + 9, 0xFF, 256);
                pos += 8 + 257; f[pos++] = 0;
                memcpy(f + pos, "VP8 ", 4); put_le32(f + pos + 4, vp8_sz);
                memcpy(f + pos + 8, vp8_pay, vp8_sz);
                pos += 8 + vp8_sz; if (vp8_sz & 1u) f[pos++] = 0;
                memcpy(f, "RIFF", 4); put_le32(f + 4, (uint32_t)(pos - 8)); memcpy(f + 8, "WEBP", 4);
                expect_decode_error("alph_bad_hdr", f, pos, E_CORRUPT_DATA);
            }
            // Raw ALPH truncated by 1 byte (255 bytes instead of 256)
            {
                uint8_t f[2048];
                size_t pos = 12;
                memcpy(f + pos, "VP8X", 4); put_le32(f + pos + 4, 10u);
                memset(f + pos + 8, 0, 10); f[pos + 8] = 0x10u;
                put_le24(f + pos + 12, 15u); put_le24(f + pos + 15, 15u);
                pos += 18;
                memcpy(f + pos, "ALPH", 4); put_le32(f + pos + 4, 256u); // 1 hdr + 255 raw < 256!
                memset(f + pos + 8, 0, 256);
                pos += 8 + 256;
                memcpy(f + pos, "VP8 ", 4); put_le32(f + pos + 4, vp8_sz);
                memcpy(f + pos + 8, vp8_pay, vp8_sz);
                pos += 8 + vp8_sz; if (vp8_sz & 1u) f[pos++] = 0;
                memcpy(f, "RIFF", 4); put_le32(f + 4, (uint32_t)(pos - 8)); memcpy(f + 8, "WEBP", 4);
                expect_decode_error("alph_raw_trunc_1B", f, pos, E_TRUNCATED);
            }
            // Also verify ALPH reserved bits (0xC0) are ignored cleanly (M4)!
            {
                uint8_t f[2048];
                size_t pos = 12;
                memcpy(f + pos, "VP8X", 4); put_le32(f + pos + 4, 10u);
                memset(f + pos + 8, 0, 10); f[pos + 8] = 0x10u;
                put_le24(f + pos + 12, 15u); put_le24(f + pos + 15, 15u);
                pos += 18;
                memcpy(f + pos, "ALPH", 4); put_le32(f + pos + 4, 257u);
                f[pos + 8] = 0xC0u; // reserved bits 6..7 set, raw comp=0, filter=0
                memset(f + pos + 9, 0xAB, 256);
                pos += 8 + 257; f[pos++] = 0;
                memcpy(f + pos, "VP8 ", 4); put_le32(f + pos + 4, vp8_sz);
                memcpy(f + pos + 8, vp8_pay, vp8_sz);
                pos += 8 + vp8_sz; if (vp8_sz & 1u) f[pos++] = 0;
                memcpy(f, "RIFF", 4); put_le32(f + 4, (uint32_t)(pos - 8)); memcpy(f + 8, "WEBP", 4);
                uint8_t outa[16 * 16 * 4]; uint32_t scra[70000]; WebpInfo wi; size_t wr = 0;
                CHECK(rhn_webp_decode_rgba(f, pos, outa, sizeof(outa), scra, 70000, &wi, &wr) == E_OK &&
                      outa[3] == 0xABu, "M4 ALPH reserved bits ignored");
            }
            g_webp_free(bw_webp);
        }
    }

    // --- E. PROT_NONE guard-page every-byte prefix truncation DIRECTLY inside VP8L, VP8, and ALPH decoders (M6)! ---
    {
        uint8_t rgba[32 * 24 * 4];
        gen_pattern(rgba, 32, 24, 5);
        size_t sc_len = rhn_webp_scratch_u32_len(32, 24);
        GuardBuf dst_g = guard_alloc_end(NULL, sizeof(rgba));
        GuardBuf scr_g = guard_alloc_u32_end(sc_len);

        // 1. Direct raw VP8L every-byte truncation (reaches VP8L bit-reader, Huffman, LZ77, and transforms!)
        size_t ecap = rhn_vp8l_max_encoded_size(32, 24);
        uint8_t* vp8l_raw = (uint8_t*)malloc(ecap);
        size_t vp8l_n = 0;
        CHECK(rhn_vp8l_encode_rgba(rgba, sizeof(rgba), 32, 24, vp8l_raw, ecap, &vp8l_n) == E_OK, "enc");
        for (size_t cut = 0; cut < vp8l_n; cut++) {
            GuardBuf in_g = guard_alloc_end(vp8l_raw, cut);
            Vp8lInfo vinfo;
            size_t wr = 0;
            int32_t rc = rhn_vp8l_decode_rgba(in_g.ptr, cut, dst_g.ptr, dst_g.len, (uint32_t*)scr_g.ptr, sc_len, &vinfo, &wr);
            // Only the final byte might contain trailing unused padding bits in the last byte; every earlier cut must reject or cleanly decode without OOB!
            CHECK(rc < 0 || cut + 1 >= vp8l_n, "VP8L raw guard truncation at %zu/%zu returned rc=%d", cut, vp8l_n, rc);
            guard_free(&in_g);
        }
        free(vp8l_raw);

        // 2. Direct raw VP8 every-byte truncation (reaches VP8 header, bool decoder, multi-partition, MB loop!)
        if (g_has_libwebp && g_webp_enc_lossy) {
            uint8_t* bw_webp = NULL;
            size_t bw_len = g_webp_enc_lossy(rgba, 32, 24, 32 * 4, 50.0f, &bw_webp);
            if (bw_webp && bw_len > 20 && memcmp(bw_webp + 12, "VP8 ", 4) == 0) {
                uint32_t vp8_sz = (uint32_t)bw_webp[16] | ((uint32_t)bw_webp[17] << 8u) |
                                  ((uint32_t)bw_webp[18] << 16u) | ((uint32_t)bw_webp[19] << 24u);
                for (size_t cut = 0; cut < vp8_sz; cut++) {
                    GuardBuf in_g = guard_alloc_end(bw_webp + 20, cut);
                    Vp8Info vinfo;
                    size_t wr = 0;
                    int32_t rc = rhn_vp8_decode_rgba(in_g.ptr, cut, dst_g.ptr, dst_g.len, (uint32_t*)scr_g.ptr, sc_len, &vinfo, &wr);
                    // Must NEVER crash or OOB; cuts missing >2 bytes must fail with error!
                    CHECK(rc < 0 || cut + 2 >= vp8_sz, "VP8 raw guard truncation at %zu/%u returned rc=%d", cut, vp8_sz, rc);
                    guard_free(&in_g);
                }
            }
            if (bw_webp) g_webp_free(bw_webp);
        }

        // 3. Container-level VP8X+ALPH+VP8 every-byte prefix truncation (container + rewritten ALPH truncation!)
        if (g_has_ffmpeg) {
            size_t alen = 0;
            uint8_t* afile = generate_ffmpeg_webp(rgba, 32, 24, 0, 50, "-pix_fmt yuva420p", &alen);
            if (afile) {
                for (size_t cut = 0; cut < alen; cut++) {
                    GuardBuf in_g = guard_alloc_end(afile, cut);
                    WebpInfo info;
                    size_t wr = 0;
                    int32_t rc = rhn_webp_decode_rgba(in_g.ptr, cut, dst_g.ptr, dst_g.len, (uint32_t*)scr_g.ptr, sc_len, &info, &wr);
                    CHECK(rc < 0 || (cut + 1 == alen),
                          "VP8X+ALPH guard truncation at %zu/%zu returned rc=%d", cut, alen, rc);
                    guard_free(&in_g);
                }
                free(afile);
            }
        }
        guard_free(&dst_g);
        guard_free(&scr_g);
    }

    // --- F. --checked-exports C ABI boundary safety tests ---
    {
        uint8_t buf[256];
        uint32_t scr[1024];
        memset(buf, 0, sizeof(buf));
        WebpInfo info;
        size_t wr = 0;
        int32_t inner = 0;

        CHECK(rhn_webp_probe_checked(NULL, 16, &info, &inner) == RHENIUM_CHECKED_ERR_NULL_POINTER,
              "probe_checked NULL data");
        CHECK(rhn_webp_probe_checked(buf, 16, NULL, &inner) == RHENIUM_CHECKED_ERR_NULL_POINTER,
              "probe_checked NULL info");
        CHECK(rhn_webp_decode_rgba_checked(buf, 64, buf + 16, 64, scr, 1024, &info, &wr, &inner)
              == RHENIUM_CHECKED_ERR_OVERLAP,
              "decode_rgba_checked overlap data/dst");
        CHECK(rhn_webp_encode_lossless_rgba_checked(buf, 16, 2, 2, buf, 64, &wr, &inner)
              == RHENIUM_CHECKED_ERR_OVERLAP,
              "encode_lossless_rgba_checked overlap pixels/dst");
        CHECK(rhn_vp8_decode_rgba_checked(NULL, 16, buf, 64, scr, 1024, NULL, &wr, &inner)
              == RHENIUM_CHECKED_ERR_NULL_POINTER,
              "vp8_decode_rgba_checked NULL");
        CHECK(rhn_webp_decode_rgba(buf, 200000000u, buf, 64, scr, 1024, &info, &wr) == E_IMAGE_TOO_LARGE,
              "oversized stream rejected");
    }

    printf("[PASS] 50+ adversarial/CVE cases, PROT_NONE guard-page truncation, & --checked-exports tests!\n");
}

// ============================================================================
// 5. Lossy VP8 Keyframe Encoder Differential Tests (PSNR + libwebp.so.7 Interop)
// ============================================================================

static double compute_rgb_psnr(const uint8_t* orig, const uint8_t* dec, size_t n_px) {
    double sse = 0.0;
    for (size_t i = 0; i < n_px; i++) {
        for (int c = 0; c < 3; c++) {
            double d = (double)orig[i * 4 + c] - (double)dec[i * 4 + c];
            sse += d * d;
        }
    }
    if (sse <= 0.0) return 99.0;
    double mse = sse / (double)(n_px * 3u);
    return 10.0 * log10((255.0 * 255.0) / mse);
}

static void gen_natural_photo(uint8_t* rgba, uint32_t w, uint32_t h, int with_alpha) {
    for (uint32_t y = 0; y < h; y++) {
        for (uint32_t x = 0; x < w; x++) {
            size_t o = ((size_t)y * w + x) * 4u;
            double dx = (double)x - (double)w * 0.45;
            double dy = (double)y - (double)h * 0.45;
            double rad = sqrt(dx * dx + dy * dy);
            int r = (int)(128.0 + 55.0 * sin((double)x * 0.07) + 35.0 * cos((double)y * 0.05) + 25.0 * cos(rad * 0.08));
            int g = (int)(124.0 + 48.0 * cos((double)(x + y) * 0.045) + 32.0 * sin(rad * 0.06));
            int b = (int)(132.0 + 50.0 * sin((double)((int)x - (int)y) * 0.055) + 30.0 * cos((double)y * 0.08));
            if (r < 0) r = 0; else if (r > 255) r = 255;
            if (g < 0) g = 0; else if (g > 255) g = 255;
            if (b < 0) b = 0; else if (b > 255) b = 255;
            rgba[o]     = (uint8_t)r;
            rgba[o + 1] = (uint8_t)g;
            rgba[o + 2] = (uint8_t)b;
            rgba[o + 3] = with_alpha ? (uint8_t)(40u + ((x * 3u + y * 2u) % 210u)) : 255u;
        }
    }
}

static void verify_lossy_encode_case(
    const char* label,
    uint32_t w,
    uint32_t h,
    int pattern_kind,
    uint32_t quality,
    int has_alpha,
    double min_psnr_db
) {
    size_t px_n = (size_t)w * (size_t)h;
    size_t rgba_n = px_n * 4u;
    uint8_t* src = (uint8_t*)malloc(rgba_n);
    CHECK(src != NULL, "%s: malloc src", label);
    if (pattern_kind == 99) {
        gen_natural_photo(src, w, h, has_alpha);
    } else {
        gen_pattern(src, w, h, pattern_kind);
        if (!has_alpha) {
            for (size_t i = 0; i < px_n; i++) src[i * 4 + 3] = 255u;
        } else {
            src[3] = 120u;
        }
    }

    size_t enc_cap = rhn_webp_max_lossy_encoded_size(w, h);
    size_t sc_len = rhn_webp_lossy_scratch_u32_len(w, h);
    size_t dec_sc_len = rhn_webp_scratch_u32_len(w, h);
    if (dec_sc_len > sc_len) sc_len = dec_sc_len;
    CHECK(enc_cap > 0 && sc_len > 0, "%s: size queries invalid", label);

    GuardBuf src_g = guard_alloc_end(src, rgba_n);
    GuardBuf enc_g = guard_alloc_end(NULL, enc_cap);
    GuardBuf sc_g = guard_alloc_end(NULL, sc_len * sizeof(uint32_t));
    size_t enc_len = 0;
    int32_t erc = rhn_webp_encode_lossy_rgba(
        src_g.ptr, rgba_n, w, h, quality, enc_g.ptr, enc_cap, (uint32_t*)sc_g.ptr, sc_len, &enc_len
    );
    CHECK(erc == E_OK && enc_len >= 30 && enc_len <= enc_cap,
          "%s: encode failed rc=%d len=%zu", label, erc, enc_len);

    // Verify probe + decode with our own decoder.
    WebpInfo pinfo;
    CHECK(rhn_webp_probe(enc_g.ptr, enc_len, &pinfo) == E_OK, "%s: probe failed", label);
    CHECK(pinfo.width == w && pinfo.height == h && pinfo.format == FMT_VP8,
          "%s: probe mismatch %ux%u fmt=%u", label, pinfo.width, pinfo.height, pinfo.format);
    CHECK(pinfo.has_alpha == (has_alpha ? 1u : 0u), "%s: probe has_alpha=%u", label, pinfo.has_alpha);

    uint8_t* dec_ours = (uint8_t*)malloc(rgba_n);
    WebpInfo dinfo;
    size_t wr = 0;
    int32_t drc = rhn_webp_decode_rgba(
        enc_g.ptr, enc_len, dec_ours, rgba_n, (uint32_t*)sc_g.ptr, sc_len, &dinfo, &wr
    );
    CHECK(drc == E_OK && wr == rgba_n, "%s: self-decode failed rc=%d wr=%zu", label, drc, wr);

    // Verify alpha bit-exactness on VP8X+ALPH.
    int max_a_orig = 0;
    for (size_t i = 0; i < px_n; i++) {
        int da = abs((int)src[i * 4 + 3] - (int)dec_ours[i * 4 + 3]);
        if (da > max_a_orig) max_a_orig = da;
    }
    CHECK(max_a_orig == 0, "%s: alpha mismatch vs orig max_da=%d", label, max_a_orig);

    double psnr_ours = compute_rgb_psnr(src, dec_ours, px_n);
    double psnr_lib = psnr_ours;
    int max_rgb_diff = 0;
    int max_a_diff = 0;

    // Decode with /lib64/libwebp.so.7 to prove 100% standards interop!
    if (g_has_libwebp) {
        int lw = 0, lh = 0;
        uint8_t* dec_lib = g_webp_decode_rgba(enc_g.ptr, enc_len, &lw, &lh);
        CHECK(dec_lib != NULL && (uint32_t)lw == w && (uint32_t)lh == h,
              "%s: libwebp.so.7 failed to decode our encoded VP8 stream!", label);
        psnr_lib = compute_rgb_psnr(src, dec_lib, px_n);
        for (size_t i = 0; i < px_n; i++) {
            for (int c = 0; c < 3; c++) {
                int d = abs((int)dec_ours[i * 4 + c] - (int)dec_lib[i * 4 + c]);
                if (d > max_rgb_diff) max_rgb_diff = d;
            }
            int da = abs((int)dec_ours[i * 4 + 3] - (int)dec_lib[i * 4 + 3]);
            if (da > max_a_diff) max_a_diff = da;
        }
        g_webp_free(dec_lib);
        CHECK(max_rgb_diff <= 1 && max_a_diff == 0,
              "%s: ours vs libwebp diff dRGB=%d dA=%d", label, max_rgb_diff, max_a_diff);
    }

    double ratio = (double)rgba_n / (double)enc_len;
    printf("  [enc-vp8] %-26s %3ux%-3u Q%-3u %6zu B (%5.1fx) | PSNR=%.2f dB (libwebp=%.2f dB) | dRGB=%d dA=%d\n",
           label, w, h, quality, enc_len, ratio, psnr_ours, psnr_lib, max_rgb_diff, max_a_diff);
    CHECK(psnr_ours >= min_psnr_db && psnr_lib >= min_psnr_db,
          "%s: PSNR %.2f / %.2f dB < target %.2f dB", label, psnr_ours, psnr_lib, min_psnr_db);

    free(dec_ours);
    guard_free(&sc_g);
    guard_free(&enc_g);
    guard_free(&src_g);
    free(src);
}

static void test_lossy_vp8_encoder_differential(void) {
    printf("[test] running lossy VP8 keyframe encoder differential tests (PSNR + libwebp.so.7 interop)...\n");
    verify_lossy_encode_case("vp8_enc_1x1_q75",          1,   1,   0,  75, 0, 35.0);
    verify_lossy_encode_case("vp8_enc_17x13_q75",        17,  13,  5,  75, 0, 32.0);
    verify_lossy_encode_case("vp8_enc_31x29_q90",        31,  29,  99, 90, 0, 38.0);
    verify_lossy_encode_case("vp8_enc_128x96_grad_q75",  128, 96,  5,  75, 0, 36.0);
    verify_lossy_encode_case("vp8_enc_128x96_photo_q50", 128, 96,  99, 50, 0, 33.0);
    verify_lossy_encode_case("vp8_enc_128x96_photo_q75", 128, 96,  99, 75, 0, 36.0);
    verify_lossy_encode_case("vp8_enc_128x96_photo_q90", 128, 96,  99, 90, 0, 40.0);
    verify_lossy_encode_case("vp8_enc_256x192_photo_q75",256, 192, 99, 75, 0, 37.0);
    verify_lossy_encode_case("vp8_enc_512x384_photo_q75",512, 384, 99, 75, 0, 38.0);
    verify_lossy_encode_case("vp8_enc_128x96_edges_q75", 128, 96,  6,  75, 0, 24.0);
    verify_lossy_encode_case("vp8_enc_64x64_photo_q0",    64, 64,  99,  0, 0, 24.0);
    verify_lossy_encode_case("vp8_enc_64x64_photo_q100",  64, 64,  99, 100, 0, 44.0);
    verify_lossy_encode_case("vp8_enc_64x64_noise_q75",   64, 64,  1,  75, 0, 15.0);
    verify_lossy_encode_case("vp8_enc_128x96_grad_q100", 128, 96,  5, 100, 0, 44.0);
    verify_lossy_encode_case("vp8x_enc_128x96_alph_q75", 128, 96,  99, 75, 1, 36.0);
    verify_lossy_encode_case("vp8x_enc_63x49_alph_q90",  63,  49,  99, 90, 1, 40.0);

    // Checked-export overlap check on lossy encoder.
    uint8_t buf[256];
    uint32_t scr[2048];
    memset(buf, 0, sizeof(buf));
    size_t wr = 0;
    int32_t inner = 0;
    CHECK(rhn_webp_encode_lossy_rgba_checked(buf, 64, 4, 4, 75, buf, 256, scr, 2048, &wr, &inner)
          == RHENIUM_CHECKED_ERR_OVERLAP, "encode_lossy_rgba_checked overlap");
    printf("[PASS] lossy VP8 keyframe encoder differential & PSNR tests!\n");
}

// ============================================================================
// 6. Animated WebP (`ANIM` + `ANMF`) Differential Tests vs libwebpdemux.so.2 & ffmpeg
// ============================================================================

static void verify_anim_vs_libwebpdemux(
    const char* label,
    const uint8_t* webp,
    size_t webp_len,
    int max_rgb_delta,
    int max_alpha_delta,
    uint32_t expect_frames,
    uint16_t expect_loops,
    uint32_t expect_bg
) {
    // 1. Streaming 30-byte prefix probe + full probe.
    WebpInfo pinfo;
    CHECK(rhn_webp_probe(webp, webp_len, &pinfo) == E_OK, "%s: full probe failed", label);
    CHECK(pinfo.has_animation == 1u && pinfo.is_extended == 1u, "%s: probe anim flags mismatch", label);

    // 2. Initialize zero-alloc Rhenium animated decoder (flush against PROT_NONE guard page!).
    GuardBuf in_g = guard_alloc_end(webp, webp_len);
    WebpAnimDecoder dec;
    CHECK(rhn_webp_anim_init(in_g.ptr, in_g.len, &dec) == E_OK, "%s: anim_init failed", label);
    uint32_t cw = dec.info.canvas_width;
    uint32_t ch = dec.info.canvas_height;
    CHECK(cw == pinfo.width && ch == pinfo.height && dec.info.is_animated == 1u,
          "%s: anim_init dims/flag mismatch", label);
    if (expect_loops != 0xFFFFu) {
        CHECK(dec.info.loop_count == expect_loops, "%s: loop_count %u != %u", label, dec.info.loop_count, expect_loops);
    }
    if (expect_bg != 0xFFFFFFFFu) {
        CHECK(dec.info.bg_color_bgra == expect_bg, "%s: bgcolor 0x%08x != 0x%08x", label, dec.info.bg_color_bgra, expect_bg);
    }

    size_t canvas_bytes = (size_t)cw * (size_t)ch * 4u;
    size_t sc_len = rhn_webp_anim_scratch_u32_len(cw, ch);
    CHECK(sc_len > 0, "%s: anim_scratch_u32_len == 0", label);
    GuardBuf canvas_g = guard_alloc_end(NULL, canvas_bytes);
    GuardBuf sc_g = guard_alloc_end(NULL, sc_len * sizeof(uint32_t));

    // Optional libwebpdemux oracle.
    void* odec = NULL;
    OracleAnimInfo oinfo;
    memset(&oinfo, 0, sizeof(oinfo));
    if (g_has_libwebpdemux) {
        OracleAnimDecoderOptions opts;
        g_anim_opts_init(&opts, 0x0107);
        opts.color_mode = 1; // MODE_RGBA
        OracleWebPData wd = { webp, webp_len };
        odec = g_anim_new(&wd, &opts, 0x0107);
        CHECK(odec != NULL, "%s: libwebpdemux WebPAnimDecoderNew failed", label);
        CHECK(g_anim_get_info(odec, &oinfo) != 0, "%s: libwebpdemux GetInfo failed", label);
        CHECK(oinfo.canvas_width == cw && oinfo.canvas_height == ch, "%s: oracle dims mismatch", label);
        CHECK(oinfo.loop_count == dec.info.loop_count, "%s: oracle loop_count mismatch", label);
    }

    uint32_t frames = 0;
    uint32_t cum_ts = 0;
    int worst_rgb = 0;
    int worst_a = 0;
    uint8_t* first_f0 = (uint8_t*)malloc(canvas_bytes);
    for (;;) {
        WebpFrameInfo fi;
        bool has_frame = false;
        int32_t rc = rhn_webp_anim_next_frame(
            in_g.ptr, in_g.len, &dec, canvas_g.ptr, canvas_bytes, (uint32_t*)sc_g.ptr, sc_len, &fi, &has_frame
        );
        CHECK(rc == E_OK, "%s: frame %u decode failed rc=%d", label, frames, rc);
        if (!has_frame) break;
        if (frames == 0u) {
            memcpy(first_f0, canvas_g.ptr, canvas_bytes);
        }
        cum_ts += fi.duration_ms;

        if (odec) {
            uint8_t* opx = NULL;
            int ots = 0;
            CHECK(g_anim_get_next(odec, &opx, &ots) != 0 && opx != NULL,
                  "%s: libwebpdemux GetNext failed at frame %u", label, frames);
            CHECK((uint32_t)ots == cum_ts, "%s: frame %u ts %u != oracle %d", label, frames, cum_ts, ots);
            for (size_t i = 0; i < (size_t)cw * (size_t)ch; i++) {
                for (int c = 0; c < 3; c++) {
                    int d = abs((int)canvas_g.ptr[i * 4 + c] - (int)opx[i * 4 + c]);
                    if (d > worst_rgb) worst_rgb = d;
                }
                int da = abs((int)canvas_g.ptr[i * 4 + 3] - (int)opx[i * 4 + 3]);
                if (da > worst_a) worst_a = da;
            }
        }
        frames++;
    }
    if (odec) g_anim_delete(odec);

    CHECK(frames == expect_frames, "%s: frame_count %u != %u", label, frames, expect_frames);
    CHECK(worst_rgb <= max_rgb_delta && worst_a <= max_alpha_delta,
          "%s: anim diff dRGB=%d (max %d) dA=%d (max %d)",
          label, worst_rgb, max_rgb_delta, worst_a, max_alpha_delta);

    // Test webp_anim_reset rewinds cleanly and reproduces frame 0 bit-identically!
    uint8_t* last_f0 = (uint8_t*)malloc(canvas_bytes);
    rhn_webp_anim_reset(&dec);
    {
        WebpFrameInfo fi0;
        bool hf = false;
        CHECK(rhn_webp_anim_next_frame(in_g.ptr, in_g.len, &dec, last_f0, canvas_bytes, (uint32_t*)sc_g.ptr, sc_len, &fi0, &hf) == E_OK && hf,
              "%s: reset + frame 0 failed", label);
        CHECK(memcmp(first_f0, last_f0, canvas_bytes) == 0,
              "%s: reset frame 0 pixels differ from initial frame 0", label);
    }
    free(first_f0);
    free(last_f0);

    printf("  [anim]    %-28s %3ux%-3u frames=%-2u loops=%u ts=%ums | max_dRGB=%d max_dA=%d\n",
           label, cw, ch, frames, dec.info.loop_count, cum_ts, worst_rgb, worst_a);

    guard_free(&sc_g);
    guard_free(&canvas_g);
    guard_free(&in_g);
}

static size_t append_anmf_chunk(
    uint8_t* dst,
    size_t pos,
    uint32_t x, uint32_t y, uint32_t w, uint32_t h,
    uint32_t dur_ms, uint8_t dispose, uint8_t blend_ow,
    const uint8_t* inner, size_t inner_len
) {
    size_t pay_len = 16u + inner_len;
    size_t pad = pay_len & 1u;
    memcpy(dst + pos, "ANMF", 4);
    put_le32(dst + pos + 4, (uint32_t)pay_len);
    put_le24(dst + pos + 8, x / 2u);
    put_le24(dst + pos + 11, y / 2u);
    put_le24(dst + pos + 14, w - 1u);
    put_le24(dst + pos + 17, h - 1u);
    put_le24(dst + pos + 20, dur_ms);
    dst[pos + 23] = (uint8_t)((dispose & 1u) | ((blend_ow & 1u) << 1u));
    memcpy(dst + pos + 24, inner, inner_len);
    if (pad) dst[pos + 24 + inner_len] = 0u;
    return pos + 8u + pay_len + pad;
}

static void test_animated_webp_differential(void) {
    printf("[test] running animated WebP (ANIM/ANMF) differential tests vs libwebpdemux.so.2 & ffmpeg...\n");

    // 1. Hand-crafted 5-frame mixed animated WebP (VP8L + VP8 + VP8/ALPH, sub-rects, SrcOver blend, dispose=1, loop=3)!
    {
        const uint32_t cw = 64, ch = 48;
        uint8_t* file = (uint8_t*)malloc(262144);
        CHECK(file != NULL, "anim malloc");
        size_t pos = 12;
        memcpy(file + pos, "VP8X", 4); put_le32(file + pos + 4, 10u);
        file[pos + 8] = 0x12u; file[pos + 9] = 0; file[pos + 10] = 0; file[pos + 11] = 0;
        put_le24(file + pos + 12, cw - 1u); put_le24(file + pos + 15, ch - 1u);
        pos += 18;

        memcpy(file + pos, "ANIM", 4); put_le32(file + pos + 4, 6u);
        put_le32(file + pos + 8, 0xFF334455u);
        file[pos + 12] = 3u; file[pos + 13] = 0u; // loop_count = 3
        pos += 14;

        uint32_t* enc_sc = (uint32_t*)malloc(65536 * sizeof(uint32_t));
        uint8_t* tmp_rgba = (uint8_t*)malloc(cw * ch * 4u);
        uint8_t* tmp_enc = (uint8_t*)malloc(131072);

        // Frame 0: 64x48 VP8L full canvas, dispose=1, blend=1 (overwrite)
        gen_pattern(tmp_rgba, cw, ch, 5);
        size_t f0_len = 0;
        CHECK(rhn_webp_encode_lossless_rgba(tmp_rgba, cw * ch * 4u, cw, ch, tmp_enc, 131072, &f0_len) == E_OK, "f0 enc");
        pos = append_anmf_chunk(file, pos, 0, 0, cw, ch, 50, 1, 1, tmp_enc + 12, f0_len - 12);

        // Frame 1: 32x24 VP8L sub-rect at (16, 12), dispose=0, blend=0 (alpha blend over disposed transparent canvas)
        gen_pattern(tmp_rgba, 32, 24, 3);
        size_t f1_len = 0;
        CHECK(rhn_webp_encode_lossless_rgba(tmp_rgba, 32 * 24 * 4u, 32, 24, tmp_enc, 131072, &f1_len) == E_OK, "f1 enc");
        pos = append_anmf_chunk(file, pos, 16, 12, 32, 24, 60, 0, 0, tmp_enc + 12, f1_len - 12);

        // Frame 2: 32x24 VP8L sub-rect at (8, 8) semi-transparent, dispose=0, blend=0 (SrcOver blend over Frame 1!)
        gen_pattern(tmp_rgba, 32, 24, 5);
        for (size_t i = 0; i < 32u * 24u; i++) tmp_rgba[i * 4 + 3] = (uint8_t)(40u + (i * 19u) % 180u);
        size_t f2_len = 0;
        CHECK(rhn_webp_encode_lossless_rgba(tmp_rgba, 32 * 24 * 4u, 32, 24, tmp_enc, 131072, &f2_len) == E_OK, "f2 enc");
        pos = append_anmf_chunk(file, pos, 8, 8, 32, 24, 70, 0, 0, tmp_enc + 12, f2_len - 12);

        // Frame 3: 32x24 lossy VP8 + ALPH (generated by our own lossy encoder!) at (20, 10), dispose=1, blend=0
        gen_pattern(tmp_rgba, 32, 24, 6);
        for (size_t i = 0; i < 32u * 24u; i++) tmp_rgba[i * 4 + 3] = (uint8_t)((i & 1u) ? 200u : 110u);
        size_t f3_len = 0;
        CHECK(rhn_webp_encode_lossy_rgba(tmp_rgba, 32 * 24 * 4u, 32, 24, 80, tmp_enc, 131072, enc_sc, 65536, &f3_len) == E_OK, "f3 enc");
        // Skip RIFF(12)+VP8X(18) = 30 bytes to get inner ALPH+VP8 subchunks!
        pos = append_anmf_chunk(file, pos, 20, 10, 32, 24, 80, 1, 0, tmp_enc + 30, f3_len - 30);

        // Frame 4: 40x30 opaque lossy VP8 at (12, 6), dispose=0, blend=1 (overwrite)
        gen_pattern(tmp_rgba, 40, 30, 6);
        size_t f4_len = 0;
        CHECK(rhn_webp_encode_lossy_rgba(tmp_rgba, 40 * 30 * 4u, 40, 30, 75, tmp_enc, 131072, enc_sc, 65536, &f4_len) == E_OK, "f4 enc");
        pos = append_anmf_chunk(file, pos, 12, 6, 40, 30, 90, 0, 1, tmp_enc + 12, f4_len - 12);

        memcpy(file, "RIFF", 4);
        put_le32(file + 4, (uint32_t)(pos - 8u));
        memcpy(file + 8, "WEBP", 4);

        verify_anim_vs_libwebpdemux("anim_mixed_5f_vp8l_vp8_alph", file, pos, 1, 0, 5, 3, 0xFF334455u);

        // Also test pure-VP8L 3-frame exact 0-delta (sub-rect + dispose=1 + SrcOver blend)!
        size_t pos2 = 12;
        memcpy(file + pos2, "VP8X", 4); put_le32(file + pos2 + 4, 10u);
        file[pos2 + 8] = 0x12u; file[pos2 + 9] = 0; file[pos2 + 10] = 0; file[pos2 + 11] = 0;
        put_le24(file + pos2 + 12, cw - 1u); put_le24(file + pos2 + 15, ch - 1u);
        pos2 += 18;
        memcpy(file + pos2, "ANIM", 4); put_le32(file + pos2 + 4, 6u);
        put_le32(file + pos2 + 8, 0u); file[pos2 + 12] = 0u; file[pos2 + 13] = 0u;
        pos2 += 14;
        gen_pattern(tmp_rgba, cw, ch, 5);
        CHECK(rhn_webp_encode_lossless_rgba(tmp_rgba, cw * ch * 4u, cw, ch, tmp_enc, 131072, &f0_len) == E_OK, "p0 enc");
        pos2 = append_anmf_chunk(file, pos2, 0, 0, cw, ch, 40, 1, 1, tmp_enc + 12, f0_len - 12);
        gen_pattern(tmp_rgba, 32, 24, 3);
        CHECK(rhn_webp_encode_lossless_rgba(tmp_rgba, 32 * 24 * 4u, 32, 24, tmp_enc, 131072, &f1_len) == E_OK, "p1 enc");
        pos2 = append_anmf_chunk(file, pos2, 16, 12, 32, 24, 50, 0, 0, tmp_enc + 12, f1_len - 12);
        gen_pattern(tmp_rgba, 32, 24, 5);
        CHECK(rhn_webp_encode_lossless_rgba(tmp_rgba, 32 * 24 * 4u, 32, 24, tmp_enc, 131072, &f2_len) == E_OK, "p2 enc");
        pos2 = append_anmf_chunk(file, pos2, 8, 8, 32, 24, 60, 0, 0, tmp_enc + 12, f2_len - 12);
        memcpy(file, "RIFF", 4); put_le32(file + 4, (uint32_t)(pos2 - 8u)); memcpy(file + 8, "WEBP", 4);
        verify_anim_vs_libwebpdemux("anim_vp8l_3f_bitexact", file, pos2, 0, 0, 3, 0, 0u);

        // Regression: blending translucent pixels (sa=100) over a disposed sub-rectangle
        // AND after a disposed sub-rect keyframe must match libwebpdemux bit-for-bit (dRGB=0, dA=0)!
        uint8_t op64[64 * 48 * 4], sub16[16 * 16 * 4], tr32[32 * 32 * 4], zero64[64 * 48 * 4];
        for (size_t i = 0; i < 64u * 48u; i++) {
            op64[i*4+0] = 50; op64[i*4+1] = 60; op64[i*4+2] = 70; op64[i*4+3] = 255;
            zero64[i*4+0] = 0; zero64[i*4+1] = 0; zero64[i*4+2] = 0; zero64[i*4+3] = 0;
        }
        zero64[0] = 10; zero64[3] = 255;
        for (size_t i = 0; i < 16u * 16u; i++) {
            sub16[i*4+0] = 50; sub16[i*4+1] = 60; sub16[i*4+2] = 70; sub16[i*4+3] = 255;
        }
        for (size_t i = 0; i < 32u * 32u; i++) {
            tr32[i*4+0] = 200; tr32[i*4+1] = 150; tr32[i*4+2] = 100; tr32[i*4+3] = 100;
        }
        uint8_t e_op[32768], e_s16[16384], e_tr[32768], e_z[32768];
        size_t l_op = 0, l_s16 = 0, l_tr = 0, l_z = 0;
        CHECK(rhn_webp_encode_lossless_rgba(op64, sizeof(op64), 64, 48, e_op, sizeof(e_op), &l_op) == E_OK, "op64");
        CHECK(rhn_webp_encode_lossless_rgba(sub16, sizeof(sub16), 16, 16, e_s16, sizeof(e_s16), &l_s16) == E_OK, "sub16");
        CHECK(rhn_webp_encode_lossless_rgba(tr32, sizeof(tr32), 32, 32, e_tr, sizeof(e_tr), &l_tr) == E_OK, "tr32");
        CHECK(rhn_webp_encode_lossless_rgba(zero64, sizeof(zero64), 64, 48, e_z, sizeof(e_z), &l_z) == E_OK, "zero64");

        // Case A: F0 sub-rect dispose=1 (disposed keyframe) -> F1 sub-rect blend=0 (translucent)
        pos2 = 12;
        memcpy(file + pos2, "VP8X", 4); put_le32(file + pos2 + 4, 10u);
        file[pos2 + 8] = 0x12u; file[pos2 + 9] = 0; file[pos2 + 10] = 0; file[pos2 + 11] = 0;
        put_le24(file + pos2 + 12, cw - 1u); put_le24(file + pos2 + 15, ch - 1u); pos2 += 18;
        memcpy(file + pos2, "ANIM", 4); put_le32(file + pos2 + 4, 6u);
        memset(file + pos2 + 8, 0, 6); pos2 += 14;
        pos2 = append_anmf_chunk(file, pos2, 8, 8, 16, 16, 50, 1, 0, e_s16 + 12, l_s16 - 12);
        pos2 = append_anmf_chunk(file, pos2, 8, 8, 32, 32, 50, 0, 0, e_tr + 12, l_tr - 12);
        memcpy(file, "RIFF", 4); put_le32(file + 4, (uint32_t)(pos2 - 8u)); memcpy(file + 8, "WEBP", 4);
        verify_anim_vs_libwebpdemux("anim_disposed_kf_blend", file, pos2, 0, 0, 2, 0, 0u);

        // Case B: F0 opaque -> F1 sub-rect [16..32] dispose=1 -> F2 [8..40] blend=0 (spans inside+outside disposed rect!)
        pos2 = 44;
        pos2 = append_anmf_chunk(file, pos2, 0, 0, 64, 48, 50, 0, 0, e_op + 12, l_op - 12);
        pos2 = append_anmf_chunk(file, pos2, 16, 16, 16, 16, 50, 1, 0, e_s16 + 12, l_s16 - 12);
        pos2 = append_anmf_chunk(file, pos2, 8, 8, 32, 32, 50, 0, 0, e_tr + 12, l_tr - 12);
        memcpy(file, "RIFF", 4); put_le32(file + 4, (uint32_t)(pos2 - 8u)); memcpy(file + 8, "WEBP", 4);
        verify_anim_vs_libwebpdemux("anim_disposed_subrect_blend", file, pos2, 0, 0, 3, 0, 0u);

        // Case C: F0 transparent non-disposed -> F1 [8..40] blend=0 (translucent over alpha=0)
        pos2 = 44;
        pos2 = append_anmf_chunk(file, pos2, 0, 0, 64, 48, 50, 0, 0, e_z + 12, l_z - 12);
        pos2 = append_anmf_chunk(file, pos2, 8, 8, 32, 32, 50, 0, 0, e_tr + 12, l_tr - 12);
        memcpy(file, "RIFF", 4); put_le32(file + 4, (uint32_t)(pos2 - 8u)); memcpy(file + 8, "WEBP", 4);
        verify_anim_vs_libwebpdemux("anim_nondisp_trans_blend", file, pos2, 0, 0, 2, 0, 0u);

        free(tmp_enc); free(tmp_rgba); free(enc_sc); free(file);
    }

    // 2. Real multi-frame animated WebPs generated by `ffmpeg -c:v libwebp_anim`!
    if (g_has_ffmpeg) {
        const uint32_t w = 64, h = 48;
        char raw_path[256], out_ll[256], out_ly[256], cmd[1024];
        snprintf(raw_path, sizeof(raw_path), "%s/anim4.rgba", g_tmpdir);
        snprintf(out_ll, sizeof(out_ll), "%s/anim_ll.webp", g_tmpdir);
        snprintf(out_ly, sizeof(out_ly), "%s/anim_ly.webp", g_tmpdir);

        FILE* f = fopen(raw_path, "wb");
        CHECK(f != NULL, "fopen anim4.rgba");
        uint8_t* frame = (uint8_t*)malloc(w * h * 4u);
        for (uint32_t fi = 0; fi < 4u; fi++) {
            memset(frame, 0, w * h * 4u);
            // Draw moving translucent + opaque rectangles to force sub-rect optimization, disposal & blending!
            for (uint32_t y = 4u + fi * 4u; y < 28u + fi * 4u; y++) {
                for (uint32_t x = 6u + fi * 8u; x < 34u + fi * 8u; x++) {
                    size_t o = ((size_t)y * w + x) * 4u;
                    frame[o]     = (uint8_t)((x * 5u + fi * 60u) & 255u);
                    frame[o + 1] = (uint8_t)((y * 6u + 40u) & 255u);
                    frame[o + 2] = (uint8_t)(220u - fi * 40u);
                    frame[o + 3] = (uint8_t)((x + y) % 3u == 0u ? 140u : 255u);
                }
            }
            CHECK(fwrite(frame, 1, w * h * 4u, f) == w * h * 4u, "fwrite anim frame");
        }
        fclose(f);
        free(frame);

        // Lossless animated WebP via ffmpeg libwebp_anim
        snprintf(cmd, sizeof(cmd),
            "ffmpeg -v error -y -f rawvideo -pix_fmt rgba -s %ux%u -r 10 -i %s "
            "-c:v libwebp_anim -lossless 1 -loop 2 %s", w, h, raw_path, out_ll);
        if (system(cmd) == 0) {
            size_t len = 0;
            uint8_t* buf = read_file_bytes(out_ll, &len);
            if (buf) {
                verify_anim_vs_libwebpdemux("ffmpeg_libwebp_anim_lossless", buf, len, 0, 0, 4, 2, 0xFFFFFFFFu);
                free(buf);
            }
        }
        unlink(out_ll);

        // Lossy + alpha animated WebP via ffmpeg libwebp_anim
        snprintf(cmd, sizeof(cmd),
            "ffmpeg -v error -y -f rawvideo -pix_fmt rgba -s %ux%u -r 10 -i %s "
            "-c:v libwebp_anim -lossless 0 -quality 75 -loop 0 %s", w, h, raw_path, out_ly);
        if (system(cmd) == 0) {
            size_t len = 0;
            uint8_t* buf = read_file_bytes(out_ly, &len);
            if (buf) {
                verify_anim_vs_libwebpdemux("ffmpeg_libwebp_anim_lossy_alph", buf, len, 1, 0, 4, 0, 0xFFFFFFFFu);
                free(buf);
            }
        }
        unlink(out_ly);
        unlink(raw_path);
    }

    // 3. Single-frame fallback + adversarial malformed ANMF bounds checks!
    {
        uint8_t px[16 * 16 * 4];
        gen_pattern(px, 16, 16, 2);
        uint8_t enc[4096];
        size_t enc_len = 0;
        CHECK(rhn_webp_encode_lossless_rgba(px, sizeof(px), 16, 16, enc, sizeof(enc), &enc_len) == E_OK, "single enc");
        WebpAnimDecoder dec;
        CHECK(rhn_webp_anim_init(enc, enc_len, &dec) == E_OK && dec.info.is_animated == 0u, "single anim_init");
        uint8_t out[16 * 16 * 4];
        uint32_t sc[65536];
        WebpFrameInfo fi;
        bool hf = false;
        CHECK(rhn_webp_anim_next_frame(enc, enc_len, &dec, out, sizeof(out), sc, 65536, &fi, &hf) == E_OK && hf, "single f0");
        CHECK(memcmp(px, out, sizeof(px)) == 0, "single f0 bit-exact");
        CHECK(rhn_webp_anim_next_frame(enc, enc_len, &dec, out, sizeof(out), sc, 65536, &fi, &hf) == E_OK && !hf, "single eof");

        // Adversarial: ANMF sub-rect extending past canvas (x=10, w=10 > canvas_w=16) MUST fail cleanly!
        uint8_t bad[256];
        size_t pos = 12;
        memcpy(bad + pos, "VP8X", 4); put_le32(bad + pos + 4, 10u);
        bad[pos + 8] = 0x02u; bad[pos + 9] = 0; bad[pos + 10] = 0; bad[pos + 11] = 0;
        put_le24(bad + pos + 12, 15u); put_le24(bad + pos + 15, 15u); pos += 18;
        memcpy(bad + pos, "ANIM", 4); put_le32(bad + pos + 4, 6u);
        memset(bad + pos + 8, 0, 6); pos += 14;
        uint8_t dummy[8] = {0};
        pos = append_anmf_chunk(bad, pos, 10, 0, 10, 8, 40, 0, 1, dummy, 8);
        memcpy(bad, "RIFF", 4); put_le32(bad + 4, (uint32_t)(pos - 8u)); memcpy(bad + 8, "WEBP", 4);
        CHECK(rhn_webp_anim_init(bad, pos, &dec) == E_OK, "bad_rect init");
        CHECK(rhn_webp_anim_next_frame(bad, pos, &dec, out, sizeof(out), sc, 65536, &fi, &hf) == E_INVALID_HEADER,
              "bad_rect rejected cleanly");

        // Regression: large valid animated canvas scratch sizing (4000x3000 & 4096x4096) MUST be nonzero and <= cap!
        {
            size_t s_12mp = rhn_webp_anim_scratch_u32_len(4000u, 3000u);
            size_t s_16mp = rhn_webp_anim_scratch_u32_len(4096u, 4096u);
            CHECK(s_12mp > 0u && s_12mp <= RHN_WEBP_CODEC_MAX_SCRATCH_U32, "anim_scratch 4000x3000 valid");
            CHECK(s_16mp > 0u && s_16mp <= RHN_WEBP_CODEC_MAX_SCRATCH_U32, "anim_scratch 4096x4096 valid");
        }

        // Regression: ANMF appearing before ANIM MUST be rejected by webp_anim_init and webp_probe!
        {
            uint8_t bad_ord[8192];
            size_t p = 12;
            memcpy(bad_ord + p, "VP8X", 4); put_le32(bad_ord + p + 4, 10u);
            bad_ord[p + 8] = 0x02u; bad_ord[p + 9] = 0; bad_ord[p + 10] = 0; bad_ord[p + 11] = 0;
            put_le24(bad_ord + p + 12, 15u); put_le24(bad_ord + p + 15, 15u); p += 18;
            p = append_anmf_chunk(bad_ord, p, 0, 0, 16, 16, 40, 0, 1, enc + 12, enc_len - 12);
            memcpy(bad_ord + p, "ANIM", 4); put_le32(bad_ord + p + 4, 6u);
            memset(bad_ord + p + 8, 0, 6); p += 14;
            memcpy(bad_ord, "RIFF", 4); put_le32(bad_ord + 4, (uint32_t)(p - 8u)); memcpy(bad_ord + 8, "WEBP", 4);
            WebpInfo pi;
            CHECK(rhn_webp_anim_init(bad_ord, p, &dec) == E_INVALID_HEADER, "anmf_before_anim init rejected");
            CHECK(rhn_webp_probe(bad_ord, p, &pi) == E_INVALID_HEADER, "anmf_before_anim probe rejected");
        }

        // Regression: failed frame decode MUST leave caller's canvas_rgba untouched!
        {
            uint8_t bad_f[256];
            size_t p = 12;
            memcpy(bad_f + p, "VP8X", 4); put_le32(bad_f + p + 4, 10u);
            bad_f[p + 8] = 0x02u; bad_f[p + 9] = 0; bad_f[p + 10] = 0; bad_f[p + 11] = 0;
            put_le24(bad_f + p + 12, 15u); put_le24(bad_f + p + 15, 15u); p += 18;
            memcpy(bad_f + p, "ANIM", 4); put_le32(bad_f + p + 4, 6u);
            memset(bad_f + p + 8, 0, 6); p += 14;
            uint8_t corrupt_vp8l[16] = { 'V','P','8','L', 6,0,0,0, 0x2Eu,0,0,0,0,0, 0,0 };
            p = append_anmf_chunk(bad_f, p, 0, 0, 16, 16, 40, 0, 1, corrupt_vp8l, 14);
            memcpy(bad_f, "RIFF", 4); put_le32(bad_f + 4, (uint32_t)(p - 8u)); memcpy(bad_f + 8, "WEBP", 4);
            uint8_t sentinel[16 * 16 * 4];
            memset(sentinel, 0xA5, sizeof(sentinel));
            memcpy(out, sentinel, sizeof(out));
            CHECK(rhn_webp_anim_init(bad_f, p, &dec) == E_OK, "corrupt_frame init");
            CHECK(rhn_webp_anim_next_frame(bad_f, p, &dec, out, sizeof(out), sc, 65536, &fi, &hf) != E_OK,
                  "corrupt_frame decode rejected");
            CHECK(memcmp(out, sentinel, sizeof(out)) == 0, "corrupt_frame leaves canvas untouched");
        }
    }

    printf("[PASS] animated WebP (ANIM/ANMF) differential, disposal, alpha-blending, & bounds tests!\n");
}

// ============================================================================
// 7. Streaming Prefix-Only `webp_probe` Tests (Flush Against PROT_NONE Guard Page!)
// ============================================================================

static void test_streaming_prefix_probe(void) {
    printf("[test] running streaming prefix-only webp_probe tests (25-30B prefixes on PROT_NONE guard pages)...\n");

    uint8_t px[64 * 48 * 4];
    gen_pattern(px, 64, 48, 5);
    uint8_t enc_ll[32768], enc_ly[65536];
    uint32_t sc[65536];
    size_t len_ll = 0, len_ly = 0;

    // 1. VP8L 25-byte prefix probe (24 bytes -> E_TRUNCATED, 25 bytes -> E_OK!)
    CHECK(rhn_webp_encode_lossless_rgba(px, sizeof(px), 64, 48, enc_ll, sizeof(enc_ll), &len_ll) == E_OK, "ll enc");
    {
        GuardBuf g24 = guard_alloc_end(enc_ll, 24);
        GuardBuf g25 = guard_alloc_end(enc_ll, 25);
        WebpInfo info;
        CHECK(rhn_webp_probe(g24.ptr, 24, &info) == E_TRUNCATED, "vp8l 24B prefix truncated");
        CHECK(rhn_webp_probe(g25.ptr, 25, &info) == E_OK, "vp8l 25B prefix ok");
        CHECK(info.width == 64 && info.height == 48 && info.format == FMT_VP8L && info.has_alpha == 1u,
              "vp8l 25B prefix metadata");
        guard_free(&g24);
        guard_free(&g25);
    }

    // 2. VP8 30-byte prefix probe (29 bytes -> E_TRUNCATED, 30 bytes -> E_OK!)
    for (size_t i = 0; i < 64u * 48u; i++) px[i * 4 + 3] = 255u;
    CHECK(rhn_webp_encode_lossy_rgba(px, sizeof(px), 64, 48, 75, enc_ly, sizeof(enc_ly), sc, 65536, &len_ly) == E_OK, "ly enc");
    {
        GuardBuf g29 = guard_alloc_end(enc_ly, 29);
        GuardBuf g30 = guard_alloc_end(enc_ly, 30);
        WebpInfo info;
        CHECK(rhn_webp_probe(g29.ptr, 29, &info) == E_TRUNCATED, "vp8 29B prefix truncated");
        CHECK(rhn_webp_probe(g30.ptr, 30, &info) == E_OK, "vp8 30B prefix ok");
        CHECK(info.width == 64 && info.height == 48 && info.format == FMT_VP8 && info.has_alpha == 0u,
              "vp8 30B prefix metadata");
        guard_free(&g29);
        guard_free(&g30);
    }

    // 3. VP8X animated 30-byte prefix probe (with larger declared RIFF size!)
    {
        uint8_t vp8x[30];
        memcpy(vp8x, "RIFF", 4); put_le32(vp8x + 4, 4096u);
        memcpy(vp8x + 8, "WEBP", 4); memcpy(vp8x + 12, "VP8X", 4); put_le32(vp8x + 16, 10u);
        vp8x[20] = 0x12u; vp8x[21] = 0; vp8x[22] = 0; vp8x[23] = 0;
        put_le24(vp8x + 24, 319u); put_le24(vp8x + 27, 239u);
        GuardBuf g29 = guard_alloc_end(vp8x, 29);
        GuardBuf g30 = guard_alloc_end(vp8x, 30);
        WebpInfo info;
        CHECK(rhn_webp_probe(g29.ptr, 29, &info) == E_TRUNCATED, "vp8x 29B prefix truncated");
        CHECK(rhn_webp_probe(g30.ptr, 30, &info) == E_OK, "vp8x 30B prefix ok");
        CHECK(info.width == 320 && info.height == 240 && info.is_extended == 1u &&
              info.has_animation == 1u && info.has_alpha == 1u && info.format == FMT_ANIM,
              "vp8x 30B prefix metadata");
        guard_free(&g29);
        guard_free(&g30);
    }

    printf("[PASS] streaming prefix-only webp_probe tests (PROT_NONE guard pages clean)!\n");
}

int main(void) {
    init_tmpdir();
    init_external_oracles();
    test_cve_2023_4863_oversubscribed_huffman();
    test_lossless_vp8l_differential_and_roundtrip();
    test_lossy_vp8_and_alph_differential();
    test_adversarial_and_guard_page_truncation();
    test_lossy_vp8_encoder_differential();
    test_animated_webp_differential();
    test_streaming_prefix_probe();
    cleanup_tmpdir();

    printf("\nSUMMARY: %d checks passed, %d checks failed (oracles: libwebp=%s libwebpdemux=%s ffmpeg=%s)\n",
           g_pass, g_fail, g_has_libwebp ? "yes" : "no", g_has_libwebpdemux ? "yes" : "no", g_has_ffmpeg ? "yes" : "no");
    return g_fail == 0 ? 0 : 1;
}
