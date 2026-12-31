// SPDX-License-Identifier: Apache-2.0 OR MIT
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <png.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <zlib.h>

#include "png_codec.h"
#include "zlib_checksum.h"
#include "zlib_deflate.h"
#include "zlib_inflate.h"

#define BENCH_CHECK(cond)                                                     \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "BENCH_CHECK failed at %s:%d: %s\n",              \
                    __FILE__, __LINE__, #cond);                               \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

static double now_sec(void) {
    struct timespec ts;
    BENCH_CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int cmp_double(const void* a, const void* b) {
    double da = *(const double*)a;
    double db = *(const double*)b;
    return (da > db) - (da < db);
}

typedef struct {
    double median;
    double p95;
} BenchStats;

// Lower order-statistic estimator: p95 = sorted[floor((n - 1) * 0.95)].
static BenchStats compute_stats(double* samples, int n) {
    qsort(samples, (size_t)n, sizeof(double), cmp_double);
    BenchStats st;
    st.median = (n % 2 == 1) ? samples[n / 2] : 0.5 * (samples[n / 2 - 1] + samples[n / 2]);
    int p95_idx = (int)((double)(n - 1) * 0.95);
    if (p95_idx < 0) p95_idx = 0;
    if (p95_idx >= n) p95_idx = n - 1;
    st.p95 = samples[p95_idx];
    return st;
}

static double ratio_pct(size_t compressed, size_t raw) {
    return raw > 0 ? (100.0 * (double)compressed / (double)raw) : 0.0;
}

static int parse_iters(const char* env_val, int def_val) {
    if (!env_val || env_val[0] == '\0') return def_val;
    errno = 0;
    char* end = NULL;
    long v = strtol(env_val, &end, 10);
    if (errno != 0 || end == env_val || *end != '\0' || v < 1) {
        fprintf(stderr, "Invalid BENCH_ITERS='%s'\n", env_val);
        exit(1);
    }
    return (v > 64) ? 64 : (int)v;
}

// Compact FIPS 180-4 SHA-256 for self-contained byte-for-byte identity verification.
static void sha256_hex(const uint8_t* data, size_t len, char out_hex[65]) {
    static const uint32_t k[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t h[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    uint64_t bit_len = (uint64_t)len * 8u;
    size_t total_blocks = (len + 9 + 63) / 64;
    for (size_t blk = 0; blk < total_blocks; blk++) {
        uint8_t chunk[64];
        memset(chunk, 0, 64);
        size_t off = blk * 64;
        for (size_t i = 0; i < 64; i++) {
            size_t idx = off + i;
            if (idx < len) chunk[i] = data[idx];
            else if (idx == len) chunk[i] = 0x80u;
        }
        if (blk + 1 == total_blocks) {
            for (int i = 0; i < 8; i++) chunk[56 + i] = (uint8_t)(bit_len >> (56 - i * 8));
        }
        uint32_t w[64];
        for (int i = 0; i < 16; i++) {
            w[i] = ((uint32_t)chunk[i*4]<<24)|((uint32_t)chunk[i*4+1]<<16)|((uint32_t)chunk[i*4+2]<<8)|chunk[i*4+3];
        }
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = ((w[i-15]>>7)|(w[i-15]<<25)) ^ ((w[i-15]>>18)|(w[i-15]<<14)) ^ (w[i-15]>>3);
            uint32_t s1 = ((w[i-2]>>17)|(w[i-2]<<15)) ^ ((w[i-2]>>19)|(w[i-2]<<13)) ^ (w[i-2]>>10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = ((e>>6)|(e<<26)) ^ ((e>>11)|(e<<21)) ^ ((e>>25)|(e<<7));
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + S1 + ch + k[i] + w[i];
            uint32_t S0 = ((a>>2)|(a<<30)) ^ ((a>>13)|(a<<19)) ^ ((a>>22)|(a<<10));
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }
    for (int i = 0; i < 8; i++) sprintf(out_hex + i * 8, "%08x", h[i]);
    out_hex[64] = '\0';
}

typedef struct {
    uint8_t* data;
    size_t len;
    size_t cap;
} MemBuf;

typedef struct {
    const uint8_t* data;
    size_t len;
    size_t pos;
} MemRead;

static void mem_write_fn(png_structp png_ptr, png_bytep data, png_size_t length) {
    MemBuf* mb = (MemBuf*)png_get_io_ptr(png_ptr);
    if (mb->len + length > mb->cap) {
        size_t ncap = mb->cap ? mb->cap * 2 : 65536;
        while (ncap < mb->len + length) ncap *= 2;
        uint8_t* grown = (uint8_t*)realloc(mb->data, ncap);
        BENCH_CHECK(grown != NULL);
        mb->data = grown;
        mb->cap = ncap;
    }
    memcpy(mb->data + mb->len, data, length);
    mb->len += length;
}

static void mem_flush_fn(png_structp png_ptr) { (void)png_ptr; }

static void mem_read_fn(png_structp png_ptr, png_bytep out, png_size_t length) {
    MemRead* mr = (MemRead*)png_get_io_ptr(png_ptr);
    if (mr->pos + length > mr->len) png_error(png_ptr, "EOF");
    memcpy(out, mr->data + mr->pos, length);
    mr->pos += length;
}

static size_t libpng_encode_once(
    const uint8_t* pixels,
    uint32_t w,
    uint32_t h,
    uint8_t ct,
    uint8_t bd,
    int level,
    int filter_mask,
    MemBuf* mb
) {
    mb->len = 0;
    png_structp p = png_create_write_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
    BENCH_CHECK(p != NULL);
    png_infop info = png_create_info_struct(p);
    BENCH_CHECK(info != NULL);
    if (setjmp(png_jmpbuf(p)) != 0) {
        fprintf(stderr, "libpng write error\n");
        exit(1);
    }
    png_set_write_fn(p, mb, mem_write_fn, mem_flush_fn);
    png_set_compression_level(p, level);
    if (filter_mask >= 0) png_set_filter(p, 0, filter_mask);
    png_set_IHDR(p, info, w, h, bd, ct, PNG_INTERLACE_NONE, PNG_COMPRESSION_TYPE_DEFAULT, PNG_FILTER_TYPE_DEFAULT);
    png_write_info(p, info);
    size_t rb = png_get_rowbytes(p, info);
    png_bytep* rows = (png_bytep*)malloc(h * sizeof(png_bytep));
    BENCH_CHECK(rows != NULL);
    for (uint32_t y = 0; y < h; y++) rows[y] = (png_bytep)(pixels + (size_t)y * rb);
    png_write_image(p, rows);
    png_write_end(p, NULL);
    free(rows);
    png_destroy_write_struct(&p, &info);
    return mb->len;
}

static void libpng_decode_once(const uint8_t* png_data, size_t png_len, uint8_t* out_pixels, uint32_t h) {
    png_structp p = png_create_read_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
    BENCH_CHECK(p != NULL);
    png_infop info = png_create_info_struct(p);
    BENCH_CHECK(info != NULL);
    if (setjmp(png_jmpbuf(p)) != 0) {
        fprintf(stderr, "libpng read error\n");
        exit(1);
    }
    MemRead mr = {png_data, png_len, 0};
    png_set_read_fn(p, &mr, mem_read_fn);
    png_read_info(p, info);
    size_t rb = png_get_rowbytes(p, info);
    png_bytep* rows = (png_bytep*)malloc(h * sizeof(png_bytep));
    BENCH_CHECK(rows != NULL);
    for (uint32_t y = 0; y < h; y++) rows[y] = out_pixels + (size_t)y * rb;
    png_read_image(p, rows);
    png_read_end(p, NULL);
    free(rows);
    png_destroy_read_struct(&p, &info, NULL);
}

static void verify_png_both_decoders(
    const uint8_t* png_bytes,
    size_t png_len,
    const uint8_t* expected_pixels,
    size_t raw_size,
    uint32_t h
) {
    uint8_t* dec_rhn = (uint8_t*)malloc(raw_size);
    uint8_t* dec_lp = (uint8_t*)malloc(raw_size);
    BENCH_CHECK(dec_rhn != NULL && dec_lp != NULL);
    uint32_t meta[14];
    uint8_t pal[768], trns[256];

    memset(dec_rhn, 0xA5, raw_size);
    int64_t rn = rhn_png_decode(png_bytes, png_len, dec_rhn, raw_size, meta, 14, pal, 768, trns, 256);
    BENCH_CHECK(rn == (int64_t)raw_size);
    BENCH_CHECK(memcmp(dec_rhn, expected_pixels, raw_size) == 0);

    memset(dec_lp, 0x5A, raw_size);
    libpng_decode_once(png_bytes, png_len, dec_lp, h);
    BENCH_CHECK(memcmp(dec_lp, expected_pixels, raw_size) == 0);

    free(dec_lp);
    free(dec_rhn);
}

// Synthetic photo-like RGBA8 image (smooth lighting gradients + geometric edges + sensor grain)
static void make_synthetic_photo_rgba8(uint8_t* buf, uint32_t w, uint32_t h) {
    uint32_t rng = 0x9E3779B9u;
    for (uint32_t y = 0; y < h; y++) {
        for (uint32_t x = 0; x < w; x++) {
            rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
            int noise = (int)(rng & 7) - 3;
            int r = (int)((x * 220) / w) + ((y / 64) % 2 == 0 ? 20 : 0) + noise;
            int g = (int)((y * 220) / h) + (((x + y) / 96) % 3 == 0 ? 18 : 0) + noise;
            int b = (int)(((x ^ y) & 127) + 64) + noise;
            int dx = (int)x - (int)(w / 2);
            int dy = (int)y - (int)(h / 2);
            if (dx * dx + dy * dy < (int)((w / 4) * (w / 4))) {
                r = 240 - (dx + dy) / 6;
                g = 120 + (dx - dy) / 8;
                b = 60 + dy / 6;
            }
            if (y < 96) { r = 32; g = 44; b = 64; }
            if (r < 0) r = 0;
            if (r > 255) r = 255;
            if (g < 0) g = 0;
            if (g > 255) g = 255;
            if (b < 0) b = 0;
            if (b > 255) b = 255;
            size_t off = ((size_t)y * w + x) * 4;
            buf[off + 0] = (uint8_t)r;
            buf[off + 1] = (uint8_t)g;
            buf[off + 2] = (uint8_t)b;
            buf[off + 3] = 255;
        }
    }
}

// Synthetic UI-like RGBA8 image (flat chrome + alpha shadows + noisy inset)
static void make_synthetic_ui_alpha_rgba8(uint8_t* buf, uint32_t w, uint32_t h) {
    uint32_t rng = 0xD1B54A35u;
    for (uint32_t y = 0; y < h; y++) {
        for (uint32_t x = 0; x < w; x++) {
            rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
            uint8_t r = 24, g = 28, b = 36, a = 255;
            if (y < 64) {
                r = 40; g = 46; b = 58; a = (y >= 60) ? (uint8_t)(255 - (y - 60) * 48) : 255;
            } else if (x >= 256 && x < 768 && y >= 192 && y < 704) {
                r = (uint8_t)(rng & 255);
                g = (uint8_t)((rng >> 8) & 255);
                b = (uint8_t)((rng >> 16) & 255);
                a = (uint8_t)(128 + ((x + y) & 127));
            } else if ((x % 128) < 4 || (y % 128) < 4) {
                r = 64; g = 140; b = 220; a = 192;
            }
            size_t off = ((size_t)y * w + x) * 4;
            buf[off + 0] = r;
            buf[off + 1] = g;
            buf[off + 2] = b;
            buf[off + 3] = a;
        }
    }
}

static void make_synthetic_rgb12(uint16_t* samples, uint32_t w, uint32_t h) {
    uint32_t rng = 0x517CC1B7u;
    for (uint32_t y = 0; y < h; y++) {
        for (uint32_t x = 0; x < w; x++) {
            rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
            int n = (int)(rng & 15) - 7;
            int r = (int)((x * 3800) / w) + n;
            int g = (int)((y * 3800) / h) + n;
            int b = (int)(((x + y) * 1900) / (w + h)) + n;
            if (r < 0) r = 0;
            if (r > 4095) r = 4095;
            if (g < 0) g = 0;
            if (g > 4095) g = 4095;
            if (b < 0) b = 0;
            if (b > 4095) b = 4095;
            size_t off = ((size_t)y * w + x) * 3;
            samples[off + 0] = (uint16_t)r;
            samples[off + 1] = (uint16_t)g;
            samples[off + 2] = (uint16_t)b;
        }
    }
}

static void make_synthetic_gray8(uint8_t* buf, uint32_t w, uint32_t h) {
    uint32_t rng = 0x243F6A88u;
    for (uint32_t y = 0; y < h; y++) {
        for (uint32_t x = 0; x < w; x++) {
            rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
            int v = (int)((x * 128) / w + (y * 120) / h) + (int)(rng & 3);
            if (v > 255) v = 255;
            buf[(size_t)y * w + x] = (uint8_t)v;
        }
    }
}

int main(void) {
    const uint32_t W = 1024, H = 1024;
    const size_t rgba_raw = (size_t)W * H * 4; // 4.00 MiB
    const int n_iters = parse_iters(getenv("BENCH_ITERS"), 15);
    const int n_warmup = (n_iters >= 3) ? 3 : 1;
    double rhn_times[64];
    double ref_times[64];

    uint8_t* rgba = (uint8_t*)malloc(rgba_raw);
    BENCH_CHECK(rgba != NULL);
    make_synthetic_photo_rgba8(rgba, W, H);

    printf("=== SIMD-Accelerated Rhenium (runtime AVX2/CLMUL/PMULL dispatch, -O2 verified) ===\n");
    printf("=== vs. System C libpng %s / zlib %s (stock host packages)               ===\n",
           PNG_LIBPNG_VER_STRING, zlibVersion());
    printf("Note: Compares production SIMD-enabled Rhenium libraries against installed system\n");
    printf("      libpng/zlib on synthetic workloads (end-to-end one-shot API costs including\n");
    printf("      per-call state setup/teardown). For pure scalar-vs-scalar parity, see\n");
    printf("      github.com/rhenium-lang/benchmarks.\n");
    printf("Methodology: per-workload validation (SHA-256 + dual-decoder pixel checks) before\n");
    printf("             %d warmup + %d alternating timed iterations per operation,\n",
           n_warmup, n_iters);
    printf("             reporting median [p95 = sorted[floor((n-1)*0.95)]].\n");

    // 1. Checksum microbenchmark (4 MiB synthetic RGBA buffer, alternating order)
    {
        const uLong crc_init = crc32(0L, Z_NULL, 0);
        const uLong adl_init = adler32(0L, Z_NULL, 0);
        const uint32_t rhn_c0 = rhn_crc32(rgba, rgba_raw);
        const uint32_t c_c0 = (uint32_t)crc32(crc_init, rgba, (uInt)rgba_raw);
        BENCH_CHECK(rhn_c0 == c_c0);
        const uint32_t rhn_a0 = rhn_adler32(rgba, rgba_raw);
        const uint32_t c_a0 = (uint32_t)adler32(adl_init, rgba, (uInt)rgba_raw);
        BENCH_CHECK(rhn_a0 == c_a0);

        volatile uint32_t sink = 0;
        for (int i = 0; i < n_warmup; i++) {
            sink ^= rhn_crc32(rgba, rgba_raw);
            sink ^= (uint32_t)crc32(crc_init, rgba, (uInt)rgba_raw);
            sink ^= rhn_adler32(rgba, rgba_raw);
            sink ^= (uint32_t)adler32(adl_init, rgba, (uInt)rgba_raw);
        }
        double mib = (double)rgba_raw / (1024.0 * 1024.0);

        for (int i = 0; i < n_iters; i++) {
            if ((i & 1) == 0) {
                double t0 = now_sec();
                uint32_t rv = rhn_crc32(rgba, rgba_raw);
                rhn_times[i] = now_sec() - t0;
                BENCH_CHECK(rv == c_c0);
                sink ^= rv;

                double t1 = now_sec();
                uint32_t cv = (uint32_t)crc32(crc_init, rgba, (uInt)rgba_raw);
                ref_times[i] = now_sec() - t1;
                BENCH_CHECK(cv == c_c0);
                sink ^= cv;
            } else {
                double t1 = now_sec();
                uint32_t cv = (uint32_t)crc32(crc_init, rgba, (uInt)rgba_raw);
                ref_times[i] = now_sec() - t1;
                BENCH_CHECK(cv == c_c0);
                sink ^= cv;

                double t0 = now_sec();
                uint32_t rv = rhn_crc32(rgba, rgba_raw);
                rhn_times[i] = now_sec() - t0;
                BENCH_CHECK(rv == c_c0);
                sink ^= rv;
            }
        }
        BenchStats rhn_crc = compute_stats(rhn_times, n_iters);
        BenchStats c_crc = compute_stats(ref_times, n_iters);

        for (int i = 0; i < n_iters; i++) {
            if ((i & 1) == 0) {
                double t0 = now_sec();
                uint32_t rv = rhn_adler32(rgba, rgba_raw);
                rhn_times[i] = now_sec() - t0;
                BENCH_CHECK(rv == c_a0);
                sink ^= rv;

                double t1 = now_sec();
                uint32_t cv = (uint32_t)adler32(adl_init, rgba, (uInt)rgba_raw);
                ref_times[i] = now_sec() - t1;
                BENCH_CHECK(cv == c_a0);
                sink ^= cv;
            } else {
                double t1 = now_sec();
                uint32_t cv = (uint32_t)adler32(adl_init, rgba, (uInt)rgba_raw);
                ref_times[i] = now_sec() - t1;
                BENCH_CHECK(cv == c_a0);
                sink ^= cv;

                double t0 = now_sec();
                uint32_t rv = rhn_adler32(rgba, rgba_raw);
                rhn_times[i] = now_sec() - t0;
                BENCH_CHECK(rv == c_a0);
                sink ^= rv;
            }
        }
        BenchStats rhn_adl = compute_stats(rhn_times, n_iters);
        BenchStats c_adl = compute_stats(ref_times, n_iters);

        printf("\n--- Checksums (4.00 MiB synthetic photo-like RGBA; Rhenium CLMUL/AVX2 vs system C zlib) ---\n");
        printf("CRC-32  (4 MiB): Rhenium SIMD=%7.1f MiB/s [p95 %5.2f ms] | Sys C zlib=%7.1f MiB/s [p95 %5.2f ms]\n",
               mib / rhn_crc.median, rhn_crc.p95 * 1000.0,
               mib / c_crc.median, c_crc.p95 * 1000.0);
        printf("Adler32 (4 MiB): Rhenium SIMD=%7.1f MiB/s [p95 %5.2f ms] | Sys C zlib=%7.1f MiB/s [p95 %5.2f ms]\n",
               mib / rhn_adl.median, rhn_adl.p95 * 1000.0,
               mib / c_adl.median, c_adl.p95 * 1000.0);
        (void)sink;
    }

    // 2. Standalone Zlib encode/decode benchmark (4.00 MiB synthetic RGBA, L1 & L6)
    {
        size_t zbound = rhn_zlib_compress_bound(rgba_raw);
        BENCH_CHECK(zbound > 0);
        uint8_t* rhn_z = (uint8_t*)malloc(zbound);
        uint8_t* c_z = (uint8_t*)malloc(zbound);
        uint8_t* z_out = (uint8_t*)malloc(rgba_raw);
        BENCH_CHECK(rhn_z && c_z && z_out);
        double mib = (double)rgba_raw / (1024.0 * 1024.0);

        int levels[2] = {1, 6};
        printf("\n--- Standalone Zlib (4.00 MiB synthetic photo-like RGBA; Rhenium SIMD vs system C zlib) ---\n");
        for (int li = 0; li < 2; li++) {
            int lvl = levels[li];
            int64_t rhn_len = rhn_zlib_compress(rgba, rgba_raw, rhn_z, zbound, (uint8_t)lvl);
            BENCH_CHECK(rhn_len > 0);
            uLongf c_len = (uLongf)zbound;
            BENCH_CHECK(compress2(c_z, &c_len, rgba, (uLong)rgba_raw, lvl) == Z_OK);
            int exact = ((size_t)rhn_len == (size_t)c_len && memcmp(rhn_z, c_z, (size_t)c_len) == 0);
            char rhn_sha[65], c_sha[65];
            sha256_hex(rhn_z, (size_t)rhn_len, rhn_sha);
            sha256_hex(c_z, (size_t)c_len, c_sha);
            BENCH_CHECK(exact && strcmp(rhn_sha, c_sha) == 0);

            // Verify both decoders produce exact original payload on prefilled buffers
            memset(z_out, 0xA5, rgba_raw);
            BENCH_CHECK(rhn_zlib_decompress(c_z, (size_t)c_len, z_out, rgba_raw) == (int64_t)rgba_raw);
            BENCH_CHECK(memcmp(z_out, rgba, rgba_raw) == 0);
            memset(z_out, 0x5A, rgba_raw);
            uLongf ulen = (uLongf)rgba_raw;
            BENCH_CHECK(uncompress(z_out, &ulen, rhn_z, (uLong)rhn_len) == Z_OK);
            BENCH_CHECK(ulen == rgba_raw && memcmp(z_out, rgba, rgba_raw) == 0);

            // Warmup
            for (int i = 0; i < n_warmup; i++) {
                BENCH_CHECK(rhn_zlib_compress(rgba, rgba_raw, rhn_z, zbound, (uint8_t)lvl) == rhn_len);
                uLongf cl = (uLongf)zbound;
                BENCH_CHECK(compress2(c_z, &cl, rgba, (uLong)rgba_raw, lvl) == Z_OK && cl == c_len);
            }

            // Alternating encode
            for (int i = 0; i < n_iters; i++) {
                if ((i & 1) == 0) {
                    double t0 = now_sec();
                    int64_t n = rhn_zlib_compress(rgba, rgba_raw, rhn_z, zbound, (uint8_t)lvl);
                    rhn_times[i] = now_sec() - t0;
                    BENCH_CHECK(n == rhn_len);

                    uLongf cl = (uLongf)zbound;
                    double t1 = now_sec();
                    int zrc = compress2(c_z, &cl, rgba, (uLong)rgba_raw, lvl);
                    ref_times[i] = now_sec() - t1;
                    BENCH_CHECK(zrc == Z_OK && cl == c_len);
                } else {
                    uLongf cl = (uLongf)zbound;
                    double t1 = now_sec();
                    int zrc = compress2(c_z, &cl, rgba, (uLong)rgba_raw, lvl);
                    ref_times[i] = now_sec() - t1;
                    BENCH_CHECK(zrc == Z_OK && cl == c_len);

                    double t0 = now_sec();
                    int64_t n = rhn_zlib_compress(rgba, rgba_raw, rhn_z, zbound, (uint8_t)lvl);
                    rhn_times[i] = now_sec() - t0;
                    BENCH_CHECK(n == rhn_len);
                }
            }
            BenchStats rhn_e = compute_stats(rhn_times, n_iters);
            BenchStats c_e = compute_stats(ref_times, n_iters);

            // Warmup decode
            for (int i = 0; i < n_warmup; i++) {
                BENCH_CHECK(rhn_zlib_decompress(c_z, (size_t)c_len, z_out, rgba_raw) == (int64_t)rgba_raw);
                ulen = (uLongf)rgba_raw;
                BENCH_CHECK(uncompress(z_out, &ulen, c_z, (uLong)c_len) == Z_OK && ulen == rgba_raw);
            }

            // Alternating decode
            for (int i = 0; i < n_iters; i++) {
                if ((i & 1) == 0) {
                    double t0 = now_sec();
                    int64_t n = rhn_zlib_decompress(c_z, (size_t)c_len, z_out, rgba_raw);
                    rhn_times[i] = now_sec() - t0;
                    BENCH_CHECK(n == (int64_t)rgba_raw);

                    ulen = (uLongf)rgba_raw;
                    double t1 = now_sec();
                    int zrc = uncompress(z_out, &ulen, c_z, (uLong)c_len);
                    ref_times[i] = now_sec() - t1;
                    BENCH_CHECK(zrc == Z_OK && ulen == rgba_raw);
                } else {
                    ulen = (uLongf)rgba_raw;
                    double t1 = now_sec();
                    int zrc = uncompress(z_out, &ulen, c_z, (uLong)c_len);
                    ref_times[i] = now_sec() - t1;
                    BENCH_CHECK(zrc == Z_OK && ulen == rgba_raw);

                    double t0 = now_sec();
                    int64_t n = rhn_zlib_decompress(c_z, (size_t)c_len, z_out, rgba_raw);
                    rhn_times[i] = now_sec() - t0;
                    BENCH_CHECK(n == (int64_t)rgba_raw);
                }
            }
            BenchStats rhn_d = compute_stats(rhn_times, n_iters);
            BenchStats c_d = compute_stats(ref_times, n_iters);

            printf("Zlib L%d Encode: Rhenium SIMD=%5.1f ms (%5.1f MiB/s, p95 %5.1f ms, %7lld B, %5.2f%%) | Sys C zlib=%5.1f ms (%5.1f MiB/s, p95 %5.1f ms, %7lu B, %5.2f%%) | SHA-256=%s\n",
                   lvl,
                   rhn_e.median * 1000.0, mib / rhn_e.median, rhn_e.p95 * 1000.0,
                   (long long)rhn_len, ratio_pct((size_t)rhn_len, rgba_raw),
                   c_e.median * 1000.0, mib / c_e.median, c_e.p95 * 1000.0,
                   (unsigned long)c_len, ratio_pct((size_t)c_len, rgba_raw),
                   exact ? "IDENTICAL" : "DIFF");
            printf("Zlib L%d Decode: Rhenium SIMD=%5.1f ms (%5.1f MiB/s, p95 %5.1f ms)                    | Sys C zlib=%5.1f ms (%5.1f MiB/s, p95 %5.1f ms)\n",
                   lvl, rhn_d.median * 1000.0, mib / rhn_d.median, rhn_d.p95 * 1000.0,
                   c_d.median * 1000.0, mib / c_d.median, c_d.p95 * 1000.0);
        }
        free(z_out);
        free(c_z);
        free(rhn_z);
    }

    // 3. Full PNG 1024x1024 RGBA8 (4.00 MiB raw) - Synthetic Photo-Like
    {
        size_t bound = rhn_png_encode_bound(W, H, 6, 8, 0);
        BENCH_CHECK(bound > 0);
        uint8_t* rhn_png = (uint8_t*)malloc(bound);
        uint8_t* dec_buf = (uint8_t*)malloc(rgba_raw);
        uint8_t* lp_buf = (uint8_t*)malloc(bound);
        BENCH_CHECK(rhn_png && dec_buf && lp_buf);
        uint32_t meta[14];
        uint8_t pal[768], trns[256], dummy = 0;
        MemBuf lp_mb = {lp_buf, 0, bound};

        // L1+Sub validation: SHA-256 identity (Path A) + full decode verification (Path A & Path B)
        int64_t rhn_l1_len = rhn_png_encode(rgba, rgba_raw, W, H, 6, 8, 0, 1, 1, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound);
        BENCH_CHECK(rhn_l1_len > 0);
        size_t lp_l1_len = libpng_encode_once(rgba, W, H, 6, 8, 1, PNG_FILTER_SUB, &lp_mb);
        int l1_exact = ((size_t)rhn_l1_len == lp_l1_len && memcmp(rhn_png, lp_mb.data, lp_l1_len) == 0);
        char rhn_l1_sha[65], lp_l1_sha[65];
        sha256_hex(rhn_png, (size_t)rhn_l1_len, rhn_l1_sha);
        sha256_hex(lp_mb.data, lp_l1_len, lp_l1_sha);
        BENCH_CHECK(l1_exact && strcmp(rhn_l1_sha, lp_l1_sha) == 0);
        verify_png_both_decoders(lp_mb.data, lp_l1_len, rgba, rgba_raw, H);

        int64_t rhn_l1f_len = rhn_png_encode_fast(rgba, rgba_raw, W, H, 6, 8, 0, 1, 1, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound);
        BENCH_CHECK(rhn_l1f_len > 0);
        verify_png_both_decoders(rhn_png, (size_t)rhn_l1f_len, rgba, rgba_raw, H);

        // Warmup L1+Sub
        for (int i = 0; i < n_warmup; i++) {
            BENCH_CHECK(rhn_png_encode(rgba, rgba_raw, W, H, 6, 8, 0, 1, 1, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound) == rhn_l1_len);
            BENCH_CHECK(libpng_encode_once(rgba, W, H, 6, 8, 1, PNG_FILTER_SUB, &lp_mb) == lp_l1_len);
        }

        // Alternating L1+Sub Encode (Path A vs libpng)
        for (int i = 0; i < n_iters; i++) {
            if ((i & 1) == 0) {
                double t0 = now_sec();
                int64_t n = rhn_png_encode(rgba, rgba_raw, W, H, 6, 8, 0, 1, 1, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound);
                rhn_times[i] = now_sec() - t0;
                BENCH_CHECK(n == rhn_l1_len);

                double t1 = now_sec();
                size_t ln = libpng_encode_once(rgba, W, H, 6, 8, 1, PNG_FILTER_SUB, &lp_mb);
                ref_times[i] = now_sec() - t1;
                BENCH_CHECK(ln == lp_l1_len);
            } else {
                double t1 = now_sec();
                size_t ln = libpng_encode_once(rgba, W, H, 6, 8, 1, PNG_FILTER_SUB, &lp_mb);
                ref_times[i] = now_sec() - t1;
                BENCH_CHECK(ln == lp_l1_len);

                double t0 = now_sec();
                int64_t n = rhn_png_encode(rgba, rgba_raw, W, H, 6, 8, 0, 1, 1, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound);
                rhn_times[i] = now_sec() - t0;
                BENCH_CHECK(n == rhn_l1_len);
            }
        }
        BenchStats rhn_enc1 = compute_stats(rhn_times, n_iters);
        BenchStats lp_enc1 = compute_stats(ref_times, n_iters);

        // Warmup + Path B L1+Sub Encode
        for (int i = 0; i < n_warmup; i++) {
            BENCH_CHECK(rhn_png_encode_fast(rgba, rgba_raw, W, H, 6, 8, 0, 1, 1, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound) == rhn_l1f_len);
        }
        for (int i = 0; i < n_iters; i++) {
            double t0 = now_sec();
            int64_t n = rhn_png_encode_fast(rgba, rgba_raw, W, H, 6, 8, 0, 1, 1, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound);
            rhn_times[i] = now_sec() - t0;
            BENCH_CHECK(n == rhn_l1f_len);
        }
        BenchStats rhn_enc1f = compute_stats(rhn_times, n_iters);

        // Warmup + Alternating L1+Sub Decode
        for (int i = 0; i < n_warmup; i++) {
            BENCH_CHECK(rhn_png_decode(lp_mb.data, lp_l1_len, dec_buf, rgba_raw, meta, 14, pal, 768, trns, 256) == (int64_t)rgba_raw);
            libpng_decode_once(lp_mb.data, lp_l1_len, dec_buf, H);
        }
        for (int i = 0; i < n_iters; i++) {
            if ((i & 1) == 0) {
                double t0 = now_sec();
                int64_t n = rhn_png_decode(lp_mb.data, lp_l1_len, dec_buf, rgba_raw, meta, 14, pal, 768, trns, 256);
                rhn_times[i] = now_sec() - t0;
                BENCH_CHECK(n == (int64_t)rgba_raw);

                double t1 = now_sec();
                libpng_decode_once(lp_mb.data, lp_l1_len, dec_buf, H);
                ref_times[i] = now_sec() - t1;
            } else {
                double t1 = now_sec();
                libpng_decode_once(lp_mb.data, lp_l1_len, dec_buf, H);
                ref_times[i] = now_sec() - t1;

                double t0 = now_sec();
                int64_t n = rhn_png_decode(lp_mb.data, lp_l1_len, dec_buf, rgba_raw, meta, 14, pal, 768, trns, 256);
                rhn_times[i] = now_sec() - t0;
                BENCH_CHECK(n == (int64_t)rgba_raw);
            }
        }
        BenchStats rhn_dec1 = compute_stats(rhn_times, n_iters);
        BenchStats lp_dec1 = compute_stats(ref_times, n_iters);

        // L6+Adaptive validation: SHA-256 identity (Path A) + full decode verification (Path A & Path B)
        int64_t rhn_l6_len = rhn_png_encode(rgba, rgba_raw, W, H, 6, 8, 0, 5, 6, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound);
        BENCH_CHECK(rhn_l6_len > 0);
        size_t lp_l6_len = libpng_encode_once(rgba, W, H, 6, 8, 6, PNG_ALL_FILTERS, &lp_mb);
        int l6_exact = ((size_t)rhn_l6_len == lp_l6_len && memcmp(rhn_png, lp_mb.data, lp_l6_len) == 0);
        char rhn_l6_sha[65], lp_l6_sha[65];
        sha256_hex(rhn_png, (size_t)rhn_l6_len, rhn_l6_sha);
        sha256_hex(lp_mb.data, lp_l6_len, lp_l6_sha);
        BENCH_CHECK(l6_exact && strcmp(rhn_l6_sha, lp_l6_sha) == 0);
        verify_png_both_decoders(lp_mb.data, lp_l6_len, rgba, rgba_raw, H);

        int64_t rhn_l6f_len = rhn_png_encode_fast(rgba, rgba_raw, W, H, 6, 8, 0, 5, 6, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound);
        BENCH_CHECK(rhn_l6f_len > 0);
        verify_png_both_decoders(rhn_png, (size_t)rhn_l6f_len, rgba, rgba_raw, H);

        // Warmup + Alternating L6+Adaptive Encode (Path A vs libpng)
        for (int i = 0; i < n_warmup; i++) {
            BENCH_CHECK(rhn_png_encode(rgba, rgba_raw, W, H, 6, 8, 0, 5, 6, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound) == rhn_l6_len);
            BENCH_CHECK(libpng_encode_once(rgba, W, H, 6, 8, 6, PNG_ALL_FILTERS, &lp_mb) == lp_l6_len);
        }
        for (int i = 0; i < n_iters; i++) {
            if ((i & 1) == 0) {
                double t0 = now_sec();
                int64_t n = rhn_png_encode(rgba, rgba_raw, W, H, 6, 8, 0, 5, 6, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound);
                rhn_times[i] = now_sec() - t0;
                BENCH_CHECK(n == rhn_l6_len);

                double t1 = now_sec();
                size_t ln = libpng_encode_once(rgba, W, H, 6, 8, 6, PNG_ALL_FILTERS, &lp_mb);
                ref_times[i] = now_sec() - t1;
                BENCH_CHECK(ln == lp_l6_len);
            } else {
                double t1 = now_sec();
                size_t ln = libpng_encode_once(rgba, W, H, 6, 8, 6, PNG_ALL_FILTERS, &lp_mb);
                ref_times[i] = now_sec() - t1;
                BENCH_CHECK(ln == lp_l6_len);

                double t0 = now_sec();
                int64_t n = rhn_png_encode(rgba, rgba_raw, W, H, 6, 8, 0, 5, 6, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound);
                rhn_times[i] = now_sec() - t0;
                BENCH_CHECK(n == rhn_l6_len);
            }
        }
        BenchStats rhn_enc6 = compute_stats(rhn_times, n_iters);
        BenchStats lp_enc6 = compute_stats(ref_times, n_iters);

        // Warmup + Path B L6+Adaptive Encode
        for (int i = 0; i < n_warmup; i++) {
            BENCH_CHECK(rhn_png_encode_fast(rgba, rgba_raw, W, H, 6, 8, 0, 5, 6, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound) == rhn_l6f_len);
        }
        for (int i = 0; i < n_iters; i++) {
            double t0 = now_sec();
            int64_t n = rhn_png_encode_fast(rgba, rgba_raw, W, H, 6, 8, 0, 5, 6, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound);
            rhn_times[i] = now_sec() - t0;
            BENCH_CHECK(n == rhn_l6f_len);
        }
        BenchStats rhn_enc6f = compute_stats(rhn_times, n_iters);

        // Warmup + Alternating L6+Adaptive Decode
        for (int i = 0; i < n_warmup; i++) {
            BENCH_CHECK(rhn_png_decode(lp_mb.data, lp_l6_len, dec_buf, rgba_raw, meta, 14, pal, 768, trns, 256) == (int64_t)rgba_raw);
            libpng_decode_once(lp_mb.data, lp_l6_len, dec_buf, H);
        }
        for (int i = 0; i < n_iters; i++) {
            if ((i & 1) == 0) {
                double t0 = now_sec();
                int64_t n = rhn_png_decode(lp_mb.data, lp_l6_len, dec_buf, rgba_raw, meta, 14, pal, 768, trns, 256);
                rhn_times[i] = now_sec() - t0;
                BENCH_CHECK(n == (int64_t)rgba_raw);

                double t1 = now_sec();
                libpng_decode_once(lp_mb.data, lp_l6_len, dec_buf, H);
                ref_times[i] = now_sec() - t1;
            } else {
                double t1 = now_sec();
                libpng_decode_once(lp_mb.data, lp_l6_len, dec_buf, H);
                ref_times[i] = now_sec() - t1;

                double t0 = now_sec();
                int64_t n = rhn_png_decode(lp_mb.data, lp_l6_len, dec_buf, rgba_raw, meta, 14, pal, 768, trns, 256);
                rhn_times[i] = now_sec() - t0;
                BENCH_CHECK(n == (int64_t)rgba_raw);
            }
        }
        BenchStats rhn_dec6 = compute_stats(rhn_times, n_iters);
        BenchStats lp_dec6 = compute_stats(ref_times, n_iters);

        double mib = (double)rgba_raw / (1024.0 * 1024.0);
        printf("\n--- 1024x1024 RGBA8 Synthetic Photo-Like (4.00 MiB raw, end-to-end API) ---\n");
        printf("Encode L1+Sub  (Path A): Rhenium SIMD=%6.1f ms [p95 %5.1f] (%5.1f MiB/s, %7lld B, %5.2f%%) | Sys libpng=%6.1f ms [p95 %5.1f] (%5.1f MiB/s, %7zu B, %5.2f%%) | SHA-256=%s\n",
               rhn_enc1.median * 1000.0, rhn_enc1.p95 * 1000.0, mib / rhn_enc1.median, (long long)rhn_l1_len, ratio_pct((size_t)rhn_l1_len, rgba_raw),
               lp_enc1.median * 1000.0, lp_enc1.p95 * 1000.0, mib / lp_enc1.median, lp_l1_len, ratio_pct(lp_l1_len, rgba_raw),
               l1_exact ? "IDENTICAL" : "DIFF");
        printf("  sha256: rhn=%.16s... libpng=%.16s...\n", rhn_l1_sha, lp_l1_sha);
        printf("Encode L1+Sub  (Path B): Rhenium SIMD=%6.1f ms [p95 %5.1f] (%5.1f MiB/s, %7lld B, %5.2f%%) [optional fast mode, %+lld B vs Path A]\n",
               rhn_enc1f.median * 1000.0, rhn_enc1f.p95 * 1000.0, mib / rhn_enc1f.median, (long long)rhn_l1f_len, ratio_pct((size_t)rhn_l1f_len, rgba_raw),
               (long long)rhn_l1f_len - (long long)rhn_l1_len);
        printf("Decode L1+Sub PNG:       Rhenium SIMD=%6.1f ms [p95 %5.1f] (%5.1f MiB/s)                     | Sys libpng=%6.1f ms [p95 %5.1f] (%5.1f MiB/s)\n",
               rhn_dec1.median * 1000.0, rhn_dec1.p95 * 1000.0, mib / rhn_dec1.median,
               lp_dec1.median * 1000.0, lp_dec1.p95 * 1000.0, mib / lp_dec1.median);
        printf("Encode L6+Adap (Path A): Rhenium SIMD=%6.1f ms [p95 %5.1f] (%5.1f MiB/s, %7lld B, %5.2f%%) | Sys libpng=%6.1f ms [p95 %5.1f] (%5.1f MiB/s, %7zu B, %5.2f%%) | SHA-256=%s\n",
               rhn_enc6.median * 1000.0, rhn_enc6.p95 * 1000.0, mib / rhn_enc6.median, (long long)rhn_l6_len, ratio_pct((size_t)rhn_l6_len, rgba_raw),
               lp_enc6.median * 1000.0, lp_enc6.p95 * 1000.0, mib / lp_enc6.median, lp_l6_len, ratio_pct(lp_l6_len, rgba_raw),
               l6_exact ? "IDENTICAL" : "DIFF");
        printf("  sha256: rhn=%.16s... libpng=%.16s...\n", rhn_l6_sha, lp_l6_sha);
        printf("Encode L6+Adap (Path B): Rhenium SIMD=%6.1f ms [p95 %5.1f] (%5.1f MiB/s, %7lld B, %5.2f%%) [optional fast mode, %+lld B vs Path A]\n",
               rhn_enc6f.median * 1000.0, rhn_enc6f.p95 * 1000.0, mib / rhn_enc6f.median, (long long)rhn_l6f_len, ratio_pct((size_t)rhn_l6f_len, rgba_raw),
               (long long)rhn_l6f_len - (long long)rhn_l6_len);
        printf("Decode L6+Adap PNG:      Rhenium SIMD=%6.1f ms [p95 %5.1f] (%5.1f MiB/s)                     | Sys libpng=%6.1f ms [p95 %5.1f] (%5.1f MiB/s)\n",
               rhn_dec6.median * 1000.0, rhn_dec6.p95 * 1000.0, mib / rhn_dec6.median,
               lp_dec6.median * 1000.0, lp_dec6.p95 * 1000.0, mib / lp_dec6.median);

        free(lp_mb.data);
        free(dec_buf);
        free(rhn_png);
    }

    // 4. Synthetic UI-Like High-Entropy + Alpha RGBA8 (1024x1024, 4.00 MiB raw)
    {
        uint8_t* ui = (uint8_t*)malloc(rgba_raw);
        size_t bound = rhn_png_encode_bound(W, H, 6, 8, 0);
        uint8_t* rhn_png = (uint8_t*)malloc(bound);
        uint8_t* dec_buf = (uint8_t*)malloc(rgba_raw);
        uint8_t* lp_buf = (uint8_t*)malloc(bound);
        BENCH_CHECK(ui && rhn_png && dec_buf && lp_buf && bound > 0);
        make_synthetic_ui_alpha_rgba8(ui, W, H);
        uint32_t meta[14];
        uint8_t pal[768], trns[256], dummy = 0;
        MemBuf lp_mb = {lp_buf, 0, bound};

        int64_t rhn_len = rhn_png_encode(ui, rgba_raw, W, H, 6, 8, 0, 5, 6, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound);
        BENCH_CHECK(rhn_len > 0);
        size_t lp_len = libpng_encode_once(ui, W, H, 6, 8, 6, PNG_ALL_FILTERS, &lp_mb);
        int ui_exact = ((size_t)rhn_len == lp_len && memcmp(rhn_png, lp_mb.data, lp_len) == 0);
        char rhn_ui_sha[65], lp_ui_sha[65];
        sha256_hex(rhn_png, (size_t)rhn_len, rhn_ui_sha);
        sha256_hex(lp_mb.data, lp_len, lp_ui_sha);
        BENCH_CHECK(ui_exact && strcmp(rhn_ui_sha, lp_ui_sha) == 0);
        verify_png_both_decoders(lp_mb.data, lp_len, ui, rgba_raw, H);

        for (int i = 0; i < n_warmup; i++) {
            BENCH_CHECK(rhn_png_encode(ui, rgba_raw, W, H, 6, 8, 0, 5, 6, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound) == rhn_len);
            BENCH_CHECK(libpng_encode_once(ui, W, H, 6, 8, 6, PNG_ALL_FILTERS, &lp_mb) == lp_len);
        }
        for (int i = 0; i < n_iters; i++) {
            if ((i & 1) == 0) {
                double t0 = now_sec();
                int64_t n = rhn_png_encode(ui, rgba_raw, W, H, 6, 8, 0, 5, 6, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound);
                rhn_times[i] = now_sec() - t0;
                BENCH_CHECK(n == rhn_len);

                double t1 = now_sec();
                size_t ln = libpng_encode_once(ui, W, H, 6, 8, 6, PNG_ALL_FILTERS, &lp_mb);
                ref_times[i] = now_sec() - t1;
                BENCH_CHECK(ln == lp_len);
            } else {
                double t1 = now_sec();
                size_t ln = libpng_encode_once(ui, W, H, 6, 8, 6, PNG_ALL_FILTERS, &lp_mb);
                ref_times[i] = now_sec() - t1;
                BENCH_CHECK(ln == lp_len);

                double t0 = now_sec();
                int64_t n = rhn_png_encode(ui, rgba_raw, W, H, 6, 8, 0, 5, 6, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound);
                rhn_times[i] = now_sec() - t0;
                BENCH_CHECK(n == rhn_len);
            }
        }
        BenchStats rhn_e = compute_stats(rhn_times, n_iters);
        BenchStats lp_e = compute_stats(ref_times, n_iters);

        for (int i = 0; i < n_warmup; i++) {
            BENCH_CHECK(rhn_png_decode(lp_mb.data, lp_len, dec_buf, rgba_raw, meta, 14, pal, 768, trns, 256) == (int64_t)rgba_raw);
            libpng_decode_once(lp_mb.data, lp_len, dec_buf, H);
        }
        for (int i = 0; i < n_iters; i++) {
            if ((i & 1) == 0) {
                double t0 = now_sec();
                int64_t n = rhn_png_decode(lp_mb.data, lp_len, dec_buf, rgba_raw, meta, 14, pal, 768, trns, 256);
                rhn_times[i] = now_sec() - t0;
                BENCH_CHECK(n == (int64_t)rgba_raw);

                double t1 = now_sec();
                libpng_decode_once(lp_mb.data, lp_len, dec_buf, H);
                ref_times[i] = now_sec() - t1;
            } else {
                double t1 = now_sec();
                libpng_decode_once(lp_mb.data, lp_len, dec_buf, H);
                ref_times[i] = now_sec() - t1;

                double t0 = now_sec();
                int64_t n = rhn_png_decode(lp_mb.data, lp_len, dec_buf, rgba_raw, meta, 14, pal, 768, trns, 256);
                rhn_times[i] = now_sec() - t0;
                BENCH_CHECK(n == (int64_t)rgba_raw);
            }
        }
        BenchStats rhn_d = compute_stats(rhn_times, n_iters);
        BenchStats lp_d = compute_stats(ref_times, n_iters);

        double mib = (double)rgba_raw / (1024.0 * 1024.0);
        printf("\n--- 1024x1024 Synthetic UI-Like Alpha RGBA8 (4.00 MiB raw, end-to-end API) ---\n");
        printf("Encode L6+Adap (Path A): Rhenium SIMD=%6.1f ms [p95 %5.1f] (%5.1f MiB/s, %7lld B, %5.2f%%) | Sys libpng=%6.1f ms [p95 %5.1f] (%5.1f MiB/s, %7zu B, %5.2f%%) | SHA-256=%s\n",
               rhn_e.median * 1000.0, rhn_e.p95 * 1000.0, mib / rhn_e.median, (long long)rhn_len, ratio_pct((size_t)rhn_len, rgba_raw),
               lp_e.median * 1000.0, lp_e.p95 * 1000.0, mib / lp_e.median, lp_len, ratio_pct(lp_len, rgba_raw),
               ui_exact ? "IDENTICAL" : "DIFF");
        printf("  sha256: rhn=%.16s... libpng=%.16s...\n", rhn_ui_sha, lp_ui_sha);
        printf("Decode L6+Adap PNG:      Rhenium SIMD=%6.1f ms [p95 %5.1f] (%5.1f MiB/s)                     | Sys libpng=%6.1f ms [p95 %5.1f] (%5.1f MiB/s)\n",
               rhn_d.median * 1000.0, rhn_d.p95 * 1000.0, mib / rhn_d.median,
               lp_d.median * 1000.0, lp_d.p95 * 1000.0, mib / lp_d.median);

        free(lp_mb.data);
        free(dec_buf);
        free(rhn_png);
        free(ui);
    }

    // 5. 1024x1024 Synthetic 12-bit RGB (6.00 MiB 16-bit wire, sBIT=12)
    {
        const size_t n_samp = (size_t)W * H * 3;
        const size_t raw16 = n_samp * 2;
        uint16_t* s12 = (uint16_t*)malloc(raw16);
        uint16_t* dec12 = (uint16_t*)malloc(raw16);
        size_t bound = rhn_png_encode_bound(W, H, 2, 16, 0);
        uint8_t* png_buf = (uint8_t*)malloc(bound);
        BENCH_CHECK(s12 && dec12 && png_buf && bound > 0);
        make_synthetic_rgb12(s12, W, H);
        uint32_t meta[14];

        int64_t plen = rhn_png_encode_12bit(s12, n_samp, W, H, 2, 0, 1, 1, png_buf, bound);
        BENCH_CHECK(plen > 0);
        memset(dec12, 0xA5, raw16);
        BENCH_CHECK(rhn_png_decode_12bit(png_buf, (size_t)plen, dec12, n_samp, meta, 14) == (int64_t)n_samp);
        BENCH_CHECK(meta[9] == 1 && meta[10] == 12 && meta[11] == 12 && meta[12] == 12);
        BENCH_CHECK(memcmp(s12, dec12, raw16) == 0);

        // Also validate the 12-bit sBIT=12 PNG through independent libpng decode (big-endian 16-bit wire).
        uint8_t* dec16_lp = (uint8_t*)malloc(raw16);
        BENCH_CHECK(dec16_lp != NULL);
        memset(dec16_lp, 0x5A, raw16);
        libpng_decode_once(png_buf, (size_t)plen, dec16_lp, H);
        for (size_t i = 0; i < n_samp; i++) {
            uint16_t got16 = (uint16_t)(((uint16_t)dec16_lp[i * 2] << 8) | dec16_lp[i * 2 + 1]);
            uint16_t exp16 = (uint16_t)((s12[i] << 4) | (s12[i] >> 8));
            BENCH_CHECK(got16 == exp16);
        }
        free(dec16_lp);

        for (int i = 0; i < n_warmup; i++) {
            BENCH_CHECK(rhn_png_encode_12bit(s12, n_samp, W, H, 2, 0, 1, 1, png_buf, bound) == plen);
        }
        for (int i = 0; i < n_iters; i++) {
            double t0 = now_sec();
            int64_t n = rhn_png_encode_12bit(s12, n_samp, W, H, 2, 0, 1, 1, png_buf, bound);
            rhn_times[i] = now_sec() - t0;
            BENCH_CHECK(n == plen);
        }
        BenchStats enc12 = compute_stats(rhn_times, n_iters);

        for (int i = 0; i < n_warmup; i++) {
            BENCH_CHECK(rhn_png_decode_12bit(png_buf, (size_t)plen, dec12, n_samp, meta, 14) == (int64_t)n_samp);
        }
        for (int i = 0; i < n_iters; i++) {
            double t0 = now_sec();
            int64_t n = rhn_png_decode_12bit(png_buf, (size_t)plen, dec12, n_samp, meta, 14);
            rhn_times[i] = now_sec() - t0;
            BENCH_CHECK(n == (int64_t)n_samp);
        }
        BenchStats dec12_st = compute_stats(rhn_times, n_iters);

        double mib = (double)raw16 / (1024.0 * 1024.0);
        printf("\n--- 1024x1024 Synthetic 12-bit RGB (sBIT=12, 6.00 MiB wire) ---\n");
        printf("Encode L1+Sub:      Rhenium SIMD=%6.1f ms [p95 %5.1f] (%5.1f MiB/s, %7lld B, %5.2f%%)\n",
               enc12.median * 1000.0, enc12.p95 * 1000.0, mib / enc12.median,
               (long long)plen, ratio_pct((size_t)plen, raw16));
        printf("Decode 12-bit:      Rhenium SIMD=%6.1f ms [p95 %5.1f] (%5.1f MiB/s)\n",
               dec12_st.median * 1000.0, dec12_st.p95 * 1000.0, mib / dec12_st.median);
        free(png_buf);
        free(dec12);
        free(s12);
    }

    // 6. 1024x1024 Synthetic Gray8 (1.00 MiB raw)
    {
        const size_t g_raw = (size_t)W * H;
        uint8_t* gray = (uint8_t*)malloc(g_raw);
        uint8_t* dec_g = (uint8_t*)malloc(g_raw);
        size_t bound = rhn_png_encode_bound(W, H, 0, 8, 0);
        uint8_t* rhn_png = (uint8_t*)malloc(bound);
        uint8_t* lp_buf = (uint8_t*)malloc(bound);
        BENCH_CHECK(gray && dec_g && rhn_png && lp_buf && bound > 0);
        make_synthetic_gray8(gray, W, H);
        uint32_t meta[14];
        uint8_t pal[768], trns[256], dummy = 0;
        MemBuf lp_mb = {lp_buf, 0, bound};

        int64_t rhn_len = rhn_png_encode(gray, g_raw, W, H, 0, 8, 0, 1, 1, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound);
        BENCH_CHECK(rhn_len > 0);
        size_t lp_len = libpng_encode_once(gray, W, H, 0, 8, 1, PNG_FILTER_SUB, &lp_mb);
        int g_exact = ((size_t)rhn_len == lp_len && memcmp(rhn_png, lp_mb.data, lp_len) == 0);
        char rhn_g_sha[65], lp_g_sha[65];
        sha256_hex(rhn_png, (size_t)rhn_len, rhn_g_sha);
        sha256_hex(lp_mb.data, lp_len, lp_g_sha);
        BENCH_CHECK(g_exact && strcmp(rhn_g_sha, lp_g_sha) == 0);
        verify_png_both_decoders(lp_mb.data, lp_len, gray, g_raw, H);

        int64_t rhn_flen = rhn_png_encode_fast(gray, g_raw, W, H, 0, 8, 0, 1, 1, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound);
        BENCH_CHECK(rhn_flen > 0);
        verify_png_both_decoders(rhn_png, (size_t)rhn_flen, gray, g_raw, H);

        for (int i = 0; i < n_warmup; i++) {
            BENCH_CHECK(rhn_png_encode(gray, g_raw, W, H, 0, 8, 0, 1, 1, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound) == rhn_len);
            BENCH_CHECK(libpng_encode_once(gray, W, H, 0, 8, 1, PNG_FILTER_SUB, &lp_mb) == lp_len);
        }
        for (int i = 0; i < n_iters; i++) {
            if ((i & 1) == 0) {
                double t0 = now_sec();
                int64_t n = rhn_png_encode(gray, g_raw, W, H, 0, 8, 0, 1, 1, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound);
                rhn_times[i] = now_sec() - t0;
                BENCH_CHECK(n == rhn_len);

                double t1 = now_sec();
                size_t ln = libpng_encode_once(gray, W, H, 0, 8, 1, PNG_FILTER_SUB, &lp_mb);
                ref_times[i] = now_sec() - t1;
                BENCH_CHECK(ln == lp_len);
            } else {
                double t1 = now_sec();
                size_t ln = libpng_encode_once(gray, W, H, 0, 8, 1, PNG_FILTER_SUB, &lp_mb);
                ref_times[i] = now_sec() - t1;
                BENCH_CHECK(ln == lp_len);

                double t0 = now_sec();
                int64_t n = rhn_png_encode(gray, g_raw, W, H, 0, 8, 0, 1, 1, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound);
                rhn_times[i] = now_sec() - t0;
                BENCH_CHECK(n == rhn_len);
            }
        }
        BenchStats rhn_e = compute_stats(rhn_times, n_iters);
        BenchStats lp_e = compute_stats(ref_times, n_iters);

        for (int i = 0; i < n_warmup; i++) {
            BENCH_CHECK(rhn_png_encode_fast(gray, g_raw, W, H, 0, 8, 0, 1, 1, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound) == rhn_flen);
        }
        for (int i = 0; i < n_iters; i++) {
            double t0 = now_sec();
            int64_t n = rhn_png_encode_fast(gray, g_raw, W, H, 0, 8, 0, 1, 1, &dummy, 0, &dummy, 0, &dummy, 0, rhn_png, bound);
            rhn_times[i] = now_sec() - t0;
            BENCH_CHECK(n == rhn_flen);
        }
        BenchStats rhn_fe = compute_stats(rhn_times, n_iters);

        for (int i = 0; i < n_warmup; i++) {
            BENCH_CHECK(rhn_png_decode(lp_mb.data, lp_len, dec_g, g_raw, meta, 14, pal, 768, trns, 256) == (int64_t)g_raw);
            libpng_decode_once(lp_mb.data, lp_len, dec_g, H);
        }
        for (int i = 0; i < n_iters; i++) {
            if ((i & 1) == 0) {
                double t0 = now_sec();
                int64_t n = rhn_png_decode(lp_mb.data, lp_len, dec_g, g_raw, meta, 14, pal, 768, trns, 256);
                rhn_times[i] = now_sec() - t0;
                BENCH_CHECK(n == (int64_t)g_raw);

                double t1 = now_sec();
                libpng_decode_once(lp_mb.data, lp_len, dec_g, H);
                ref_times[i] = now_sec() - t1;
            } else {
                double t1 = now_sec();
                libpng_decode_once(lp_mb.data, lp_len, dec_g, H);
                ref_times[i] = now_sec() - t1;

                double t0 = now_sec();
                int64_t n = rhn_png_decode(lp_mb.data, lp_len, dec_g, g_raw, meta, 14, pal, 768, trns, 256);
                rhn_times[i] = now_sec() - t0;
                BENCH_CHECK(n == (int64_t)g_raw);
            }
        }
        BenchStats rhn_d = compute_stats(rhn_times, n_iters);
        BenchStats lp_d = compute_stats(ref_times, n_iters);

        printf("\n--- 1024x1024 Synthetic Gray8 (1.00 MiB raw, end-to-end API) ---\n");
        printf("Encode L1+Sub  (Path A): Rhenium SIMD=%6.1f ms [p95 %5.1f] (%5.1f MiB/s, %7lld B, %5.2f%%) | Sys libpng=%6.1f ms [p95 %5.1f] (%5.1f MiB/s, %7zu B, %5.2f%%) | SHA-256=%s\n",
               rhn_e.median * 1000.0, rhn_e.p95 * 1000.0, 1.0 / rhn_e.median, (long long)rhn_len, ratio_pct((size_t)rhn_len, g_raw),
               lp_e.median * 1000.0, lp_e.p95 * 1000.0, 1.0 / lp_e.median, lp_len, ratio_pct(lp_len, g_raw),
               g_exact ? "IDENTICAL" : "DIFF");
        printf("  sha256: rhn=%.16s... libpng=%.16s...\n", rhn_g_sha, lp_g_sha);
        printf("Encode L1+Sub  (Path B): Rhenium SIMD=%6.1f ms [p95 %5.1f] (%5.1f MiB/s, %7lld B, %5.2f%%) [optional fast mode, %+lld B vs Path A]\n",
               rhn_fe.median * 1000.0, rhn_fe.p95 * 1000.0, 1.0 / rhn_fe.median, (long long)rhn_flen, ratio_pct((size_t)rhn_flen, g_raw),
               (long long)rhn_flen - (long long)rhn_len);
        printf("Decode L1+Sub PNG:       Rhenium SIMD=%6.1f ms [p95 %5.1f] (%5.1f MiB/s)                     | Sys libpng=%6.1f ms [p95 %5.1f] (%5.1f MiB/s)\n",
               rhn_d.median * 1000.0, rhn_d.p95 * 1000.0, 1.0 / rhn_d.median,
               lp_d.median * 1000.0, lp_d.p95 * 1000.0, 1.0 / lp_d.median);

        free(lp_mb.data);
        free(rhn_png);
        free(dec_g);
        free(gray);
    }

    free(rgba);
    return 0;
}
