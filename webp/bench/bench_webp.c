// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// Interleaved throughput benchmark: verified Rhenium `webp` vs `libwebp.so.7`.
// Run pinned to a single core (e.g. `taskset -c 0 ./build/bench_webp`).
// Covers lossless VP8L decode, lossy VP8 + VP8X+ALPH decode, and lossless VP8L encode
// across photo, UI/screenshot, drawing, and alpha workloads at 512x384 and 1920x1080.

#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include <dlfcn.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "webp_codec.h"
#include "webp_vp8.h"
#include "webp_vp8l.h"

#define BENCH_CHECK(cond, msg, ...) do {                                        \
    if (!(cond)) {                                                              \
        fprintf(stderr, "BENCH_CHECK failed [%s:%d]: " msg "\n",                \
                __FILE__, __LINE__, ##__VA_ARGS__);                             \
        exit(1);                                                                \
    }                                                                           \
} while (0)

typedef uint8_t* (*fn_WebPDecodeRGBA)(const uint8_t* data, size_t data_size, int* w, int* h);
typedef uint8_t* (*fn_WebPDecodeRGBAInto)(const uint8_t* data, size_t data_size,
                                          uint8_t* output_buffer, size_t output_buffer_size,
                                          int output_stride);
typedef void (*fn_WebPFree)(void* ptr);
typedef size_t (*fn_WebPEncodeLosslessRGBA)(const uint8_t* rgba, int w, int h, int stride, uint8_t** out);
typedef size_t (*fn_WebPEncodeRGBA)(const uint8_t* rgba, int w, int h, int stride, float quality, uint8_t** out);
typedef int (*fn_WebPGetDecoderVersion)(void);

static fn_WebPDecodeRGBA         g_decode_rgba = NULL;
static fn_WebPDecodeRGBAInto     g_decode_rgba_into = NULL;
static fn_WebPFree               g_webp_free = NULL;
static fn_WebPEncodeLosslessRGBA g_enc_lossless = NULL;
static fn_WebPEncodeRGBA         g_enc_lossy = NULL;
static int                       g_has_ffmpeg = 0;
static char                      g_tmpdir[64] = "";

static double now_sec(void) {
    struct timespec ts;
    BENCH_CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0, "clock_gettime");
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int cmp_double(const void* a, const void* b) {
    double da = *(const double*)a;
    double db = *(const double*)b;
    return (da > db) - (da < db);
}

static double median_val(double* arr, int n) {
    qsort(arr, (size_t)n, sizeof(double), cmp_double);
    if (n % 2 == 1) return arr[n / 2];
    return 0.5 * (arr[n / 2 - 1] + arr[n / 2]);
}

static void init_oracles(void) {
    void* h = dlopen("/lib64/libwebp.so.7", RTLD_NOW);
    if (!h) h = dlopen("libwebp.so.7", RTLD_NOW);
    BENCH_CHECK(h != NULL, "failed to dlopen libwebp.so.7");
    g_decode_rgba = (fn_WebPDecodeRGBA)dlsym(h, "WebPDecodeRGBA");
    g_decode_rgba_into = (fn_WebPDecodeRGBAInto)dlsym(h, "WebPDecodeRGBAInto");
    g_webp_free = (fn_WebPFree)dlsym(h, "WebPFree");
    g_enc_lossless = (fn_WebPEncodeLosslessRGBA)dlsym(h, "WebPEncodeLosslessRGBA");
    g_enc_lossy = (fn_WebPEncodeRGBA)dlsym(h, "WebPEncodeRGBA");
    fn_WebPGetDecoderVersion ver_fn = (fn_WebPGetDecoderVersion)dlsym(h, "WebPGetDecoderVersion");
    BENCH_CHECK(g_decode_rgba && g_decode_rgba_into && g_webp_free && g_enc_lossless && g_enc_lossy,
                "missing libwebp symbols");
    printf("[bench] libwebp version 0x%x loaded\n", ver_fn ? ver_fn() : 0);
    g_has_ffmpeg = (system("command -v ffmpeg >/dev/null 2>&1") == 0);
    snprintf(g_tmpdir, sizeof(g_tmpdir), "/tmp/rhn_webp_bench_XXXXXX");
    BENCH_CHECK(mkdtemp(g_tmpdir) != NULL, "mkdtemp");
}

static uint8_t* read_file_bytes(const char* path, size_t* out_len) {
    FILE* f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0) { fclose(f); return NULL; }
    uint8_t* buf = (uint8_t*)malloc((size_t)sz);
    BENCH_CHECK(buf != NULL, "OOM");
    BENCH_CHECK(fread(buf, 1, (size_t)sz, f) == (size_t)sz, "fread");
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

static uint8_t* gen_ffmpeg_webp(const uint8_t* rgba, uint32_t w, uint32_t h,
                                const char* enc_args, size_t* out_len) {
    char raw_path[256], out_path[256], cmd[1024];
    snprintf(raw_path, sizeof(raw_path), "%s/in.rgba", g_tmpdir);
    snprintf(out_path, sizeof(out_path), "%s/out.webp", g_tmpdir);
    FILE* f = fopen(raw_path, "wb");
    BENCH_CHECK(f != NULL, "open raw");
    size_t nb = (size_t)w * (size_t)h * 4u;
    BENCH_CHECK(fwrite(rgba, 1, nb, f) == nb, "fwrite raw");
    fclose(f);
    snprintf(cmd, sizeof(cmd),
        "ffmpeg -v error -y -f rawvideo -pix_fmt rgba -s %ux%u -i %s %s %s",
        w, h, raw_path, enc_args, out_path);
    int rc = system(cmd);
    unlink(raw_path);
    BENCH_CHECK(rc == 0, "ffmpeg failed: %s", cmd);
    uint8_t* data = read_file_bytes(out_path, out_len);
    unlink(out_path);
    BENCH_CHECK(data != NULL && *out_len > 20, "read ffmpeg webp");
    return data;
}

static inline uint8_t clamp8(int v) {
    return (uint8_t)(v < 0 ? 0 : (v > 255 ? 255 : v));
}

// Realistic synthetic images:
//   0 = Photo (multi-scale smooth gradients, foliage-like textures, subtle sensor grain)
//   1 = UI / Screenshot (flat panels, toolbar, sharp window borders, simulated text rows, icons)
//   2 = Alpha photo+UI (photo + translucent HUD overlay + soft drop shadows)
//   3 = Drawing / Vector illustration (smooth shaded regions + crisp dark outlines)
static void gen_scene(uint8_t* rgba, uint32_t w, uint32_t h, int scene) {
    uint32_t rng = 0x51A7BEEFu + (uint32_t)scene * 0x9E3779B9u;
    for (uint32_t y = 0; y < h; y++) {
        double fy = (double)y / (double)(h > 1 ? h - 1 : 1);
        for (uint32_t x = 0; x < w; x++) {
            double fx = (double)x / (double)(w > 1 ? w - 1 : 1);
            rng ^= rng << 13u; rng ^= rng >> 17u; rng ^= rng << 5u;
            int grain = (int)(rng & 7u) - 3;
            uint8_t r = 0, g = 0, b = 0, a = 255;

            if (scene == 0) {
                // Natural photo-like landscape: sky gradient + rolling hills + waves + light grain
                double hill = 0.55 + 0.12 * sin(fx * 9.0) + 0.05 * cos(fx * 23.0);
                if (fy < hill) {
                    // Sky + clouds
                    double cloud = 0.5 + 0.5 * sin(fx * 11.0 + fy * 7.0) * cos(fx * 19.0 - fy * 13.0);
                    r = clamp8((int)(85.0 + 130.0 * fy + 45.0 * cloud) + grain);
                    g = clamp8((int)(135.0 + 85.0 * fy + 35.0 * cloud) + grain);
                    b = clamp8((int)(215.0 + 30.0 * (1.0 - fy) + 20.0 * cloud) + grain);
                } else {
                    // Textured hills & foliage
                    double tex = sin(fx * 75.0 + fy * 45.0) * 18.0 + cos(fx * 37.0 - fy * 61.0) * 14.0;
                    r = clamp8((int)(45.0 + 75.0 * (fy - hill) * 2.0 + tex) + grain * 2);
                    g = clamp8((int)(95.0 + 80.0 * (1.0 - fy) + tex * 1.2) + grain * 2);
                    b = clamp8((int)(35.0 + 40.0 * fx + tex * 0.6) + grain * 2);
                }
            } else if (scene == 1) {
                // Desktop UI / IDE screenshot: dark theme sidebar, titlebar, editor text lines, buttons
                r = 30; g = 32; b = 38; a = 255;
                if (y < h / 14) {
                    r = 44; g = 48; b = 58;
                    if ((x >= 16 && x < 28) && (y >= 8 && y < 20)) { r = 235; g = 88; b = 78; }
                    else if ((x >= 36 && x < 48) && (y >= 8 && y < 20)) { r = 242; g = 190; b = 66; }
                    else if ((x >= 56 && x < 68) && (y >= 8 && y < 20)) { r = 82; g = 205; b = 104; }
                } else if (x < w / 5) {
                    r = 36; g = 39; b = 47;
                    if ((y % 24) >= 8 && (y % 24) < 16 && x >= 18 && x < (w / 5 - 24 - ((y / 24 * 17u) % 48))) {
                        r = 165; g = 175; b = 195;
                    }
                } else {
                    // Editor code lines (high-contrast repeated glyph blocks)
                    uint32_t row = (y - h / 14) / 20u;
                    uint32_t ry = (y - h / 14) % 20u;
                    uint32_t col = (x - w / 5) / 9u;
                    uint32_t cx = (x - w / 5) % 9u;
                    uint32_t indent = (row % 5u) * 4u + 2u;
                    uint32_t line_len = 25u + ((row * 37u) % 55u);
                    if (ry >= 4 && ry < 14 && col >= indent && col < indent + line_len) {
                        uint32_t glyph = (row * 131u + col * 17u) ^ (ry * 7u);
                        if (((glyph >> (cx & 7u)) & 1u) != 0u && cx < 7) {
                            if (col < indent + 6) { r = 198; g = 120; b = 221; }      // keyword
                            else if ((col % 13u) < 4u) { r = 97; g = 175; b = 239; } // ident
                            else { r = 215; g = 220; b = 228; }                      // text
                        }
                    }
                    // Highlighted status bar
                    if (y >= h - 24) { r = 38; g = 112; b = 204; }
                }
            } else if (scene == 2) {
                // Alpha-rich HUD + photo blend
                double wave = sin(fx * 14.0) * cos(fy * 11.0);
                r = clamp8((int)(120.0 + 90.0 * fx + 35.0 * wave) + grain);
                g = clamp8((int)(90.0 + 110.0 * fy - 30.0 * wave) + grain);
                b = clamp8((int)(170.0 - 70.0 * fx + 40.0 * wave) + grain);
                uint32_t bx = x / 64u, by = y / 64u;
                if (((bx ^ by) & 1u) == 0u && (x % 64u) >= 8 && (x % 64u) < 56 &&
                    (y % 64u) >= 8 && (y % 64u) < 56) {
                    a = (uint8_t)(40u + ((x + y) & 191u));
                } else {
                    a = (uint8_t)(180u + ((x * 75u) / (w > 1 ? w - 1 : 1)));
                }
            } else {
                // Drawing / crisp cartoon illustration
                uint32_t cx = w / 2, cy = h / 2;
                int dx = (int)x - (int)cx, dy = (int)y - (int)cy;
                double dist = sqrt((double)(dx * dx + dy * dy)) / (double)(h < w ? h : w);
                if (dist < 0.28) {
                    r = clamp8((int)(245 - dist * 160));
                    g = clamp8((int)(185 - dist * 110));
                    b = 70;
                } else if (dist < 0.30) {
                    r = 25; g = 25; b = 30;
                } else if (((x / 48u) + (y / 48u)) % 2u == 0u) {
                    r = 225; g = 235; b = 248;
                } else {
                    r = 185; g = 205; b = 232;
                }
            }
            size_t o = ((size_t)y * w + x) * 4u;
            rgba[o] = r; rgba[o + 1] = g; rgba[o + 2] = b; rgba[o + 3] = a;
        }
    }
}

static void bench_decode_case(
    const char* name,
    const uint8_t* webp,
    size_t webp_len,
    uint32_t w,
    uint32_t h,
    int max_rgb_delta,
    int expect_exact_alpha,
    int rounds,
    int inner_iters
) {
    size_t out_bytes = (size_t)w * (size_t)h * 4u;
    size_t sc_len = rhn_webp_scratch_u32_len(w, h);
    BENCH_CHECK(sc_len > 0, "scratch len == 0");

    uint8_t* rhn_out = (uint8_t*)malloc(out_bytes);
    uint8_t* lw_out = (uint8_t*)malloc(out_bytes);
    uint32_t* scratch = (uint32_t*)malloc(sc_len * sizeof(uint32_t));
    BENCH_CHECK(rhn_out && lw_out && scratch, "OOM");

    // 1. Correctness check BEFORE timing
    WebpInfo info;
    size_t written = 0;
    int32_t rc = rhn_webp_decode_rgba(webp, webp_len, rhn_out, out_bytes, scratch, sc_len, &info, &written);
    BENCH_CHECK(rc == 0 && written == out_bytes && info.width == w && info.height == h,
                "%s: rhn decode failed rc=%d written=%zu", name, rc, written);
    uint8_t* p = g_decode_rgba_into(webp, webp_len, lw_out, out_bytes, (int)(w * 4u));
    BENCH_CHECK(p == lw_out, "%s: libwebp decode failed", name);

    int max_rgb = 0, max_a = 0;
    for (size_t i = 0; i < out_bytes; i += 4) {
        int dr = abs((int)rhn_out[i] - (int)lw_out[i]);
        int dg = abs((int)rhn_out[i + 1] - (int)lw_out[i + 1]);
        int db = abs((int)rhn_out[i + 2] - (int)lw_out[i + 2]);
        int da = abs((int)rhn_out[i + 3] - (int)lw_out[i + 3]);
        if (dr > max_rgb) max_rgb = dr;
        if (dg > max_rgb) max_rgb = dg;
        if (db > max_rgb) max_rgb = db;
        if (da > max_a) max_a = da;
    }
    BENCH_CHECK(max_rgb <= max_rgb_delta, "%s: max_rgb=%d > %d", name, max_rgb, max_rgb_delta);
    if (expect_exact_alpha) {
        BENCH_CHECK(max_a == 0, "%s: max_a=%d != 0", name, max_a);
    }

    // 2. Warmup
    for (int i = 0; i < 2; i++) {
        rhn_webp_decode_rgba(webp, webp_len, rhn_out, out_bytes, scratch, sc_len, &info, &written);
        g_decode_rgba_into(webp, webp_len, lw_out, out_bytes, (int)(w * 4u));
    }

    // 3. Interleaved timed rounds
    double* rhn_mp = (double*)malloc((size_t)rounds * sizeof(double));
    double* lw_mp = (double*)malloc((size_t)rounds * sizeof(double));
    double mp_per_call = (double)((uint64_t)w * (uint64_t)h) * 1e-6;

    volatile uint8_t sink = 0;
    for (int r = 0; r < rounds; r++) {
        if ((r & 1) == 0) {
            double t0 = now_sec();
            for (int k = 0; k < inner_iters; k++) {
                rhn_webp_decode_rgba(webp, webp_len, rhn_out, out_bytes, scratch, sc_len, &info, &written);
                sink ^= rhn_out[(size_t)k & (out_bytes - 1u)];
            }
            double t1 = now_sec();
            rhn_mp[r] = (mp_per_call * (double)inner_iters) / (t1 - t0);

            double t2 = now_sec();
            for (int k = 0; k < inner_iters; k++) {
                g_decode_rgba_into(webp, webp_len, lw_out, out_bytes, (int)(w * 4u));
                sink ^= lw_out[(size_t)k & (out_bytes - 1u)];
            }
            double t3 = now_sec();
            lw_mp[r] = (mp_per_call * (double)inner_iters) / (t3 - t2);
        } else {
            double t2 = now_sec();
            for (int k = 0; k < inner_iters; k++) {
                g_decode_rgba_into(webp, webp_len, lw_out, out_bytes, (int)(w * 4u));
                sink ^= lw_out[(size_t)k & (out_bytes - 1u)];
            }
            double t3 = now_sec();
            lw_mp[r] = (mp_per_call * (double)inner_iters) / (t3 - t2);

            double t0 = now_sec();
            for (int k = 0; k < inner_iters; k++) {
                rhn_webp_decode_rgba(webp, webp_len, rhn_out, out_bytes, scratch, sc_len, &info, &written);
                sink ^= rhn_out[(size_t)k & (out_bytes - 1u)];
            }
            double t1 = now_sec();
            rhn_mp[r] = (mp_per_call * (double)inner_iters) / (t1 - t0);
        }
    }
    (void)sink;

    double m_rhn = median_val(rhn_mp, rounds);
    double m_lw = median_val(lw_mp, rounds);
    printf("%-28s %4ux%-4u %7zu B | Rhenium: %7.2f MP/s | libwebp: %7.2f MP/s | ratio: %5.2fx | dRGB=%d dA=%d\n",
           name, w, h, webp_len, m_rhn, m_lw, m_rhn / m_lw, max_rgb, max_a);
    fflush(stdout);

    free(rhn_mp);
    free(lw_mp);
    free(scratch);
    free(lw_out);
    free(rhn_out);
}

static void bench_encode_lossless_case(
    const char* name,
    const uint8_t* rgba,
    uint32_t w,
    uint32_t h,
    int rounds,
    int inner_iters
) {
    size_t in_bytes = (size_t)w * (size_t)h * 4u;
    size_t enc_cap = rhn_webp_max_encoded_size(w, h);
    uint8_t* enc_buf = (uint8_t*)malloc(enc_cap);
    BENCH_CHECK(enc_buf != NULL, "OOM");

    // Verify lossless roundtrip via libwebp
    size_t rhn_len = 0;
    int32_t rc = rhn_webp_encode_lossless_rgba(rgba, in_bytes, w, h, enc_buf, enc_cap, &rhn_len);
    BENCH_CHECK(rc == 0 && rhn_len > 20, "%s: rhn encode failed rc=%d", name, rc);
    int lw = 0, lh = 0;
    uint8_t* dec = g_decode_rgba(enc_buf, rhn_len, &lw, &lh);
    BENCH_CHECK(dec != NULL && (uint32_t)lw == w && (uint32_t)lh == h && memcmp(dec, rgba, in_bytes) == 0,
                "%s: libwebp decode mismatch on rhn lossless output", name);
    g_webp_free(dec);

    uint8_t* lw_out = NULL;
    size_t lw_len = g_enc_lossless(rgba, (int)w, (int)h, (int)(w * 4u), &lw_out);
    BENCH_CHECK(lw_out && lw_len > 20, "libwebp encode failed");
    g_webp_free(lw_out);

    double* rhn_mp = (double*)malloc((size_t)rounds * sizeof(double));
    double* lw_mp = (double*)malloc((size_t)rounds * sizeof(double));
    double mp_per_call = (double)((uint64_t)w * (uint64_t)h) * 1e-6;

    for (int r = 0; r < rounds; r++) {
        double t0 = now_sec();
        for (int k = 0; k < inner_iters; k++) {
            rhn_webp_encode_lossless_rgba(rgba, in_bytes, w, h, enc_buf, enc_cap, &rhn_len);
        }
        double t1 = now_sec();
        rhn_mp[r] = (mp_per_call * (double)inner_iters) / (t1 - t0);

        double t2 = now_sec();
        for (int k = 0; k < inner_iters; k++) {
            uint8_t* tmp = NULL;
            lw_len = g_enc_lossless(rgba, (int)w, (int)h, (int)(w * 4u), &tmp);
            g_webp_free(tmp);
        }
        double t3 = now_sec();
        lw_mp[r] = (mp_per_call * (double)inner_iters) / (t3 - t2);
    }

    double m_rhn = median_val(rhn_mp, rounds);
    double m_lw = median_val(lw_mp, rounds);
    printf("%-28s %4ux%-4u | Rhenium: %7.2f MP/s (%7zu B) | libwebp: %7.2f MP/s (%7zu B) | ratio: %5.2fx\n",
           name, w, h, m_rhn, rhn_len, m_lw, lw_len, m_rhn / m_lw);
    fflush(stdout);

    free(rhn_mp);
    free(lw_mp);
    free(enc_buf);
}

int main(void) {
    init_oracles();

    const uint32_t sizes[2][2] = { { 512, 384 }, { 1920, 1080 } };
    const char* sname[2] = { "512x384", "1080p" };

    printf("\n=== 1. Lossless VP8L Decode (Rhenium vs libwebp.so.7 WebPDecodeRGBAInto) ===\n");
    for (int si = 0; si < 2; si++) {
        uint32_t w = sizes[si][0], h = sizes[si][1];
        int rounds = (si == 0) ? 9 : 7;
        int iters  = (si == 0) ? 8 : 3;
        size_t nb = (size_t)w * (size_t)h * 4u;
        uint8_t* rgba = (uint8_t*)malloc(nb);
        BENCH_CHECK(rgba != NULL, "OOM");

        const int scenes[3] = { 0, 1, 2 };
        const char* snames[3] = { "vp8l_photo", "vp8l_ui", "vp8l_alpha" };
        for (int sc = 0; sc < 3; sc++) {
            gen_scene(rgba, w, h, scenes[sc]);
            uint8_t* webp = NULL;
            size_t wlen = g_enc_lossless(rgba, (int)w, (int)h, (int)(w * 4u), &webp);
            BENCH_CHECK(webp && wlen > 20, "WebPEncodeLosslessRGBA failed");
            char lbl[64];
            snprintf(lbl, sizeof(lbl), "%s_%s", snames[sc], sname[si]);
            bench_decode_case(lbl, webp, wlen, w, h, 0, 1, rounds, iters);
            g_webp_free(webp);
        }
        free(rgba);
    }

    printf("\n=== 2. Lossy VP8 & VP8X+ALPH Decode (Rhenium vs libwebp.so.7 WebPDecodeRGBAInto) ===\n");
    for (int si = 0; si < 2; si++) {
        uint32_t w = sizes[si][0], h = sizes[si][1];
        int rounds = (si == 0) ? 9 : 7;
        int iters  = (si == 0) ? 8 : 3;
        size_t nb = (size_t)w * (size_t)h * 4u;
        uint8_t* rgba = (uint8_t*)malloc(nb);
        BENCH_CHECK(rgba != NULL, "OOM");

        // Q75 Photo (VP8)
        gen_scene(rgba, w, h, 0);
        uint8_t* wp = NULL;
        size_t wlen = g_enc_lossy(rgba, (int)w, (int)h, (int)(w * 4u), 75.0f, &wp);
        char lbl[64];
        snprintf(lbl, sizeof(lbl), "vp8_photo_q75_%s", sname[si]);
        bench_decode_case(lbl, wp, wlen, w, h, 1, 1, rounds, iters);
        g_webp_free(wp);

        // Q75 Drawing (VP8)
        gen_scene(rgba, w, h, 3);
        wlen = g_enc_lossy(rgba, (int)w, (int)h, (int)(w * 4u), 75.0f, &wp);
        snprintf(lbl, sizeof(lbl), "vp8_drawing_q75_%s", sname[si]);
        bench_decode_case(lbl, wp, wlen, w, h, 1, 1, rounds, iters);
        g_webp_free(wp);

        // Q75 VP8X + ALPH (yuva420p via ffmpeg)
        if (g_has_ffmpeg) {
            gen_scene(rgba, w, h, 2);
            size_t alen = 0;
            uint8_t* aw = gen_ffmpeg_webp(rgba, w, h, "-c:v libwebp -lossless 0 -quality 75 -pix_fmt yuva420p", &alen);
            snprintf(lbl, sizeof(lbl), "vp8x_alph_q75_%s", sname[si]);
            bench_decode_case(lbl, aw, alen, w, h, 1, 1, rounds, iters);
            free(aw);
        }
        free(rgba);
    }

    printf("\n=== 3. Lossless VP8L Encode (Rhenium vs libwebp.so.7 WebPEncodeLosslessRGBA) ===\n");
    for (int si = 0; si < 2; si++) {
        uint32_t w = sizes[si][0], h = sizes[si][1];
        int rounds = (si == 0) ? 7 : 5;
        int iters  = (si == 0) ? 2 : 1;
        size_t nb = (size_t)w * (size_t)h * 4u;
        uint8_t* rgba = (uint8_t*)malloc(nb);
        BENCH_CHECK(rgba != NULL, "OOM");

        gen_scene(rgba, w, h, 0);
        char lbl[64];
        snprintf(lbl, sizeof(lbl), "enc_vp8l_photo_%s", sname[si]);
        bench_encode_lossless_case(lbl, rgba, w, h, rounds, iters);

        gen_scene(rgba, w, h, 1);
        snprintf(lbl, sizeof(lbl), "enc_vp8l_ui_%s", sname[si]);
        bench_encode_lossless_case(lbl, rgba, w, h, rounds, iters);

        free(rgba);
    }

    if (g_tmpdir[0]) rmdir(g_tmpdir);
    return 0;
}
