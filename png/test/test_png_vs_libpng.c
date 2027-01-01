// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <png.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "png_codec.h"
#include "zlib_checksum.h"

#ifndef TEST_OUT_DIR
#define TEST_OUT_DIR "build/out"
#endif

#define TEST_CHECK(cond)                                                              \
    do {                                                                              \
        if (!(cond)) {                                                                \
            fprintf(stderr, "TEST_CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            exit(1);                                                                  \
        }                                                                             \
    } while (0)

static uint32_t xorshift32(uint32_t* s) {
    uint32_t x = *s;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *s = x;
    return x;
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
        size_t ncap = mb->cap ? mb->cap * 2 : 4096;
        while (ncap < mb->len + length) ncap *= 2;
        mb->data = (uint8_t*)realloc(mb->data, ncap);
        TEST_CHECK(mb->data != NULL);
        mb->cap = ncap;
    }
    memcpy(mb->data + mb->len, data, length);
    mb->len += length;
}

static void mem_flush_fn(png_structp png_ptr) { (void)png_ptr; }

static void mem_read_fn(png_structp png_ptr, png_bytep out, png_size_t length) {
    MemRead* mr = (MemRead*)png_get_io_ptr(png_ptr);
    if (mr->pos + length > mr->len) {
        png_error(png_ptr, "unexpected EOF");
    }
    memcpy(out, mr->data + mr->pos, length);
    mr->pos += length;
}

static uint8_t* libpng_encode_mem(
    const uint8_t* pixels,
    uint32_t w,
    uint32_t h,
    uint8_t color_type,
    uint8_t bit_depth,
    int interlace,
    int filter_mask,
    const uint8_t* palette,
    size_t palette_entries,
    const uint8_t* trns,
    size_t trns_len,
    const uint8_t* sbit,
    size_t sbit_len,
    size_t* out_len
) {
    png_structp png_ptr = png_create_write_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
    TEST_CHECK(png_ptr != NULL);
    png_infop info_ptr = png_create_info_struct(png_ptr);
    TEST_CHECK(info_ptr != NULL);
    if (setjmp(png_jmpbuf(png_ptr)) != 0) {
        fprintf(stderr, "libpng write error\n");
        exit(1);
    }

    MemBuf mb = {NULL, 0, 0};
    png_set_write_fn(png_ptr, &mb, mem_write_fn, mem_flush_fn);
    png_set_IHDR(
        png_ptr,
        info_ptr,
        w,
        h,
        bit_depth,
        color_type,
        interlace ? PNG_INTERLACE_ADAM7 : PNG_INTERLACE_NONE,
        PNG_COMPRESSION_TYPE_DEFAULT,
        PNG_FILTER_TYPE_DEFAULT
    );
    if (filter_mask >= 0) {
        png_set_filter(png_ptr, 0, filter_mask);
    }
    if (palette && palette_entries > 0) {
        png_color pal[256];
        for (size_t i = 0; i < palette_entries; i++) {
            pal[i].red = palette[i * 3];
            pal[i].green = palette[i * 3 + 1];
            pal[i].blue = palette[i * 3 + 2];
        }
        png_set_PLTE(png_ptr, info_ptr, pal, (int)palette_entries);
    }
    if (trns && trns_len > 0) {
        if (color_type == 3) {
            png_set_tRNS(png_ptr, info_ptr, (png_bytep)trns, (int)trns_len, NULL);
        } else if (color_type == 0) {
            png_color_16 tv;
            memset(&tv, 0, sizeof(tv));
            tv.gray = (uint16_t)(((uint16_t)trns[0] << 8) | trns[1]);
            png_set_tRNS(png_ptr, info_ptr, NULL, 0, &tv);
        } else if (color_type == 2) {
            png_color_16 tv;
            memset(&tv, 0, sizeof(tv));
            tv.red = (uint16_t)(((uint16_t)trns[0] << 8) | trns[1]);
            tv.green = (uint16_t)(((uint16_t)trns[2] << 8) | trns[3]);
            tv.blue = (uint16_t)(((uint16_t)trns[4] << 8) | trns[5]);
            png_set_tRNS(png_ptr, info_ptr, NULL, 0, &tv);
        }
    }
    if (sbit && sbit_len > 0) {
        png_color_8 sb;
        memset(&sb, 0, sizeof(sb));
        if (color_type == 0) {
            sb.gray = sbit[0];
        } else if (color_type == 4) {
            sb.gray = sbit[0];
            sb.alpha = sbit[1];
        } else if (color_type == 2 || color_type == 3) {
            sb.red = sbit[0];
            sb.green = sbit[1];
            sb.blue = sbit[2];
        } else if (color_type == 6) {
            sb.red = sbit[0];
            sb.green = sbit[1];
            sb.blue = sbit[2];
            sb.alpha = sbit[3];
        }
        png_set_sBIT(png_ptr, info_ptr, &sb);
    }

    png_write_info(png_ptr, info_ptr);
    size_t rowbytes = png_get_rowbytes(png_ptr, info_ptr);
    png_bytep* rows = (png_bytep*)malloc(h * sizeof(png_bytep));
    TEST_CHECK(rows != NULL);
    for (uint32_t y = 0; y < h; y++) {
        rows[y] = (png_bytep)(pixels + (size_t)y * rowbytes);
    }
    png_write_image(png_ptr, rows);
    png_write_end(png_ptr, NULL);
    free(rows);
    png_destroy_write_struct(&png_ptr, &info_ptr);
    *out_len = mb.len;
    return mb.data;
}

static uint8_t* libpng_decode_mem(
    const uint8_t* png_bytes,
    size_t png_len,
    uint32_t* out_w,
    uint32_t* out_h,
    uint8_t* out_ct,
    uint8_t* out_bd,
    int* out_ilace,
    uint8_t* out_sbit,
    int* out_has_sbit,
    size_t* out_raw_len
) {
    png_structp png_ptr = png_create_read_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
    TEST_CHECK(png_ptr != NULL);
    png_infop info_ptr = png_create_info_struct(png_ptr);
    TEST_CHECK(info_ptr != NULL);
    if (setjmp(png_jmpbuf(png_ptr)) != 0) {
        fprintf(stderr, "libpng read error\n");
        exit(1);
    }

    MemRead mr = {png_bytes, png_len, 0};
    png_set_read_fn(png_ptr, &mr, mem_read_fn);
    png_read_info(png_ptr, info_ptr);

    png_uint_32 w = 0, h = 0;
    int bd = 0, ct = 0, ilace = 0;
    png_get_IHDR(png_ptr, info_ptr, &w, &h, &bd, &ct, &ilace, NULL, NULL);
    *out_w = (uint32_t)w;
    *out_h = (uint32_t)h;
    *out_ct = (uint8_t)ct;
    *out_bd = (uint8_t)bd;
    *out_ilace = (ilace == PNG_INTERLACE_ADAM7) ? 1 : 0;

    png_color_8p sb = NULL;
    if (png_get_sBIT(png_ptr, info_ptr, &sb)) {
        *out_has_sbit = 1;
        if (ct == 0) {
            out_sbit[0] = sb->gray;
        } else if (ct == 4) {
            out_sbit[0] = sb->gray;
            out_sbit[1] = sb->alpha;
        } else if (ct == 2 || ct == 3) {
            out_sbit[0] = sb->red;
            out_sbit[1] = sb->green;
            out_sbit[2] = sb->blue;
        } else {
            out_sbit[0] = sb->red;
            out_sbit[1] = sb->green;
            out_sbit[2] = sb->blue;
            out_sbit[3] = sb->alpha;
        }
    } else {
        *out_has_sbit = 0;
    }

    size_t rowbytes = png_get_rowbytes(png_ptr, info_ptr);
    size_t total = rowbytes * h;
    uint8_t* raw = (uint8_t*)calloc(total + 16, 1);
    TEST_CHECK(raw != NULL);
    png_bytep* rows = (png_bytep*)malloc(h * sizeof(png_bytep));
    TEST_CHECK(rows != NULL);
    for (uint32_t y = 0; y < h; y++) {
        rows[y] = raw + (size_t)y * rowbytes;
    }
    png_read_image(png_ptr, rows);
    png_read_end(png_ptr, NULL);
    free(rows);
    png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
    *out_raw_len = total;
    return raw;
}

static void write_be32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 255);
    p[2] = (uint8_t)((v >> 8) & 255);
    p[3] = (uint8_t)(v & 255);
}

static uint32_t read_be32(const uint8_t* p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void save_file(const char* path, const uint8_t* data, size_t len) {
    FILE* f = fopen(path, "wb");
    TEST_CHECK(f != NULL);
    TEST_CHECK(fwrite(data, 1, len, f) == len);
    fclose(f);
}

static void fill_pattern(uint8_t* buf, uint32_t w, uint32_t h, uint8_t ct, uint8_t bd, uint32_t seed) {
    size_t raw_size = rhn_png_raw_size(w, h, ct, bd);
    size_t stride = raw_size / h;
    uint32_t rng = seed;
    for (uint32_t y = 0; y < h; y++) {
        for (size_t x = 0; x < stride; x++) {
            uint8_t v = (uint8_t)((x * 7 + y * 13 + (xorshift32(&rng) & 31)) & 255);
            buf[(size_t)y * stride + x] = v;
        }
        // Clear unused padding bits at the end of sub-byte scanlines so libpng & Rhenium match identically!
        if (bd < 8) {
            size_t valid_bits = (size_t)w * (size_t)bd;
            size_t rem = valid_bits % 8;
            if (rem != 0) {
                uint8_t keep_mask = (uint8_t)(0xFFu << (8 - rem));
                buf[(size_t)y * stride + stride - 1] &= keep_mask;
            }
        }
    }
}

static int g_cases_passed = 0;

static void verify_mode(
    const char* label,
    uint32_t w,
    uint32_t h,
    uint8_t ct,
    uint8_t bd,
    uint8_t interlace,
    uint8_t filter_mode,
    int libpng_filter_mask,
    const uint8_t* pal,
    size_t pal_entries,
    const uint8_t* trns,
    size_t trns_len,
    const uint8_t* sbit,
    size_t sbit_len,
    const char* save_path
) {
    size_t raw_size = rhn_png_raw_size(w, h, ct, bd);
    uint8_t* pixels = (uint8_t*)malloc(raw_size + 16);
    TEST_CHECK(pixels != NULL);
    fill_pattern(pixels, w, h, ct, bd, (uint32_t)(w * 997 + h * 31 + ct * 7 + bd + interlace * 53));

    // A) Rhenium Encode -> libpng Decode + Rhenium Decode
    size_t bound = rhn_png_encode_bound(w, h, ct, bd, interlace);
    uint8_t* rhn_png = (uint8_t*)malloc(bound);
    TEST_CHECK(rhn_png != NULL);
    uint8_t dummy = 0;
    int64_t rhn_len = rhn_png_encode(
        pixels, raw_size, w, h, ct, bd, interlace, filter_mode, 6,
        pal ? pal : &dummy, pal ? pal_entries * 3 : 0,
        trns ? trns : &dummy, trns ? trns_len : 0,
        sbit ? sbit : &dummy, sbit ? sbit_len : 0,
        rhn_png, bound
    );
    if (rhn_len <= 0) {
        fprintf(stderr, "FAIL rhn_png_encode on %s: rc=%lld\n", label, (long long)rhn_len);
        exit(1);
    }
    if (save_path) {
        save_file(save_path, rhn_png, (size_t)rhn_len);
    }

    // Decode Rhenium PNG using system libpng
    uint32_t lw = 0, lh = 0;
    uint8_t lct = 0, lbd = 0, lsbit[4] = {0, 0, 0, 0};
    int lilace = 0, lhas_sbit = 0;
    size_t lraw_len = 0;
    uint8_t* lraw = libpng_decode_mem(
        rhn_png, (size_t)rhn_len, &lw, &lh, &lct, &lbd, &lilace, lsbit, &lhas_sbit, &lraw_len
    );
    if (lw != w || lh != h || lct != ct || lbd != bd || lilace != interlace || lraw_len != raw_size ||
        memcmp(lraw, pixels, raw_size) != 0) {
        fprintf(stderr, "FAIL rhn_encode->libpng_decode mismatch on %s ilace=%u lw=%u lh=%u lct=%u lbd=%u lilace=%d lraw=%zu raw=%zu\n",
                label, interlace, lw, lh, lct, lbd, lilace, lraw_len, raw_size);
        size_t min_len = lraw_len < raw_size ? lraw_len : raw_size;
        for (size_t k = 0; k < min_len; k++) {
            if (lraw[k] != pixels[k]) {
                fprintf(stderr, "  first diff at %zu: libpng=%02x orig=%02x\n", k, lraw[k], pixels[k]);
                break;
            }
        }
        exit(1);
    }
    if (sbit && sbit_len > 0) {
        TEST_CHECK(lhas_sbit == 1);
        TEST_CHECK(memcmp(lsbit, sbit, sbit_len) == 0);
    }
    free(lraw);

    // Probe Rhenium PNG header: must return exact raw pixel size (not first IDAT length)
    uint32_t probe_meta[14] = {0};
    int64_t probe_n = rhn_png_probe(rhn_png, (size_t)rhn_len, probe_meta, 14);
    TEST_CHECK(probe_n == (int64_t)raw_size);
    TEST_CHECK(probe_meta[0] == w && probe_meta[1] == h && probe_meta[2] == ct &&
               probe_meta[3] == bd && probe_meta[4] == interlace);

    // Decode Rhenium PNG using Rhenium decode
    uint8_t* rhn_dec = (uint8_t*)malloc(raw_size + 16);
    TEST_CHECK(rhn_dec != NULL);
    uint32_t meta[14] = {0};
    uint8_t out_pal[768] = {0};
    uint8_t out_trns[256] = {0};
    int64_t dec_n = rhn_png_decode(rhn_png, (size_t)rhn_len, rhn_dec, raw_size, meta, 14, out_pal, 768, out_trns, 256);
    if (dec_n != (int64_t)raw_size || memcmp(rhn_dec, pixels, raw_size) != 0) {
        fprintf(stderr, "FAIL rhn_encode->rhn_decode mismatch on %s (rc=%lld)\n", label, (long long)dec_n);
        exit(1);
    }
    TEST_CHECK(meta[0] == w && meta[1] == h && meta[2] == ct && meta[3] == bd && meta[4] == interlace);
    if (pal && pal_entries > 0) {
        TEST_CHECK(meta[5] == 1 && meta[6] == pal_entries);
        TEST_CHECK(memcmp(out_pal, pal, pal_entries * 3) == 0);
    }
    if (trns && trns_len > 0) {
        TEST_CHECK(meta[7] == 1 && meta[8] == trns_len);
        TEST_CHECK(memcmp(out_trns, trns, trns_len) == 0);
    }
    if (sbit && sbit_len > 0) {
        TEST_CHECK(meta[9] == 1);
        for (size_t c = 0; c < sbit_len; c++) TEST_CHECK(meta[10 + c] == sbit[c]);
    }

    // B) libpng Encode -> Rhenium Decode (including palette/tRNS/sBIT verification)
    size_t lp_len = 0;
    uint8_t* lp_png = libpng_encode_mem(
        pixels, w, h, ct, bd, interlace, libpng_filter_mask,
        pal, pal_entries, trns, trns_len, sbit, sbit_len, &lp_len
    );
    memset(rhn_dec, 0xCC, raw_size);
    memset(meta, 0, sizeof(meta));
    memset(out_pal, 0, sizeof(out_pal));
    memset(out_trns, 0, sizeof(out_trns));
    dec_n = rhn_png_decode(lp_png, lp_len, rhn_dec, raw_size, meta, 14, out_pal, 768, out_trns, 256);
    if (dec_n != (int64_t)raw_size || memcmp(rhn_dec, pixels, raw_size) != 0) {
        fprintf(stderr, "FAIL libpng_encode->rhn_decode mismatch on %s (rc=%lld)\n", label, (long long)dec_n);
        exit(1);
    }
    TEST_CHECK(meta[0] == w && meta[1] == h && meta[2] == ct && meta[3] == bd && meta[4] == interlace);
    if (pal && pal_entries > 0) {
        TEST_CHECK(meta[5] == 1 && meta[6] == pal_entries);
        TEST_CHECK(memcmp(out_pal, pal, pal_entries * 3) == 0);
    }
    if (trns && trns_len > 0) {
        TEST_CHECK(meta[7] == 1 && meta[8] == trns_len);
        TEST_CHECK(memcmp(out_trns, trns, trns_len) == 0);
    }
    if (sbit && sbit_len > 0) {
        TEST_CHECK(meta[9] == 1);
        for (size_t c = 0; c < sbit_len; c++) TEST_CHECK(meta[10 + c] == sbit[c]);
    }

    free(lp_png);
    free(rhn_dec);
    free(rhn_png);
    free(pixels);
    g_cases_passed++;
}

static void verify_12bit_mode(const char* label, uint32_t w, uint32_t h, uint8_t ct, uint8_t interlace, const char* save_path) {
    size_t ch = (ct == 0) ? 1 : (ct == 4) ? 2 : (ct == 2) ? 3 : 4;
    size_t n_samples = (size_t)w * h * ch;
    uint16_t* samples = (uint16_t*)malloc(n_samples * sizeof(uint16_t));
    TEST_CHECK(samples != NULL);
    // Cover 12-bit endpoints (0, 1, 2047, 2048, 4094, 4095) plus diverse values across 0..4095
    for (size_t i = 0; i < n_samples; i++) {
        samples[i] = (uint16_t)((i * 13 + (i / 7) * 29) & 4095);
    }
    if (n_samples >= 6) {
        samples[0] = 0;
        samples[1] = 1;
        samples[2] = 2047;
        samples[3] = 2048;
        samples[4] = 4094;
        samples[5] = 4095;
    }

    size_t bound = rhn_png_encode_bound(w, h, ct, 16, interlace);
    uint8_t* png_buf = (uint8_t*)malloc(bound);
    TEST_CHECK(png_buf != NULL);
    int64_t png_len = rhn_png_encode_12bit(samples, n_samples, w, h, ct, interlace, 5, 6, png_buf, bound);
    if (png_len <= 0) {
        fprintf(stderr, "FAIL rhn_png_encode_12bit on %s: rc=%lld\n", label, (long long)png_len);
        exit(1);
    }
    if (save_path) {
        save_file(save_path, png_buf, (size_t)png_len);
    }

    // 1. Verify with libpng: bit_depth==16, sBIT==12 on every channel, and (be16 >> 4) == sample!
    uint32_t lw = 0, lh = 0;
    uint8_t lct = 0, lbd = 0, lsbit[4] = {0};
    int lilace = 0, lhas_sbit = 0;
    size_t lraw_len = 0;
    uint8_t* lraw = libpng_decode_mem(
        png_buf, (size_t)png_len, &lw, &lh, &lct, &lbd, &lilace, lsbit, &lhas_sbit, &lraw_len
    );
    TEST_CHECK(lw == w && lh == h && lct == ct && lbd == 16 && lilace == interlace);
    TEST_CHECK(lhas_sbit == 1);
    for (size_t c = 0; c < ch; c++) TEST_CHECK(lsbit[c] == 12);
    TEST_CHECK(lraw_len == n_samples * 2);
    for (size_t i = 0; i < n_samples; i++) {
        uint16_t v16 = (uint16_t)(((uint16_t)lraw[i * 2] << 8) | lraw[i * 2 + 1]);
        uint16_t expected16 = (uint16_t)((samples[i] << 4) | (samples[i] >> 8));
        TEST_CHECK(v16 == expected16);
        TEST_CHECK((v16 >> 4) == samples[i]);
    }
    free(lraw);

    // 2. Verify with Rhenium 12-bit decode
    uint16_t* dec_samples = (uint16_t*)malloc(n_samples * sizeof(uint16_t));
    TEST_CHECK(dec_samples != NULL);
    uint32_t meta[14] = {0};
    int64_t dec_n = rhn_png_decode_12bit(png_buf, (size_t)png_len, dec_samples, n_samples, meta, 14);
    TEST_CHECK(dec_n == (int64_t)n_samples);
    TEST_CHECK(meta[9] == 1);
    for (size_t c = 0; c < ch; c++) TEST_CHECK(meta[10 + c] == 12);
    TEST_CHECK(memcmp(dec_samples, samples, n_samples * sizeof(uint16_t)) == 0);

    // 3. Encode 12-bit PNG using libpng (sBIT=12) -> decode with Rhenium rhn_png_decode_12bit
    uint8_t* be16 = (uint8_t*)malloc(n_samples * 2);
    TEST_CHECK(be16 != NULL);
    for (size_t i = 0; i < n_samples; i++) {
        uint16_t v16 = (uint16_t)((samples[i] << 4) | (samples[i] >> 8));
        be16[i * 2] = (uint8_t)(v16 >> 8);
        be16[i * 2 + 1] = (uint8_t)(v16 & 255);
    }
    const uint8_t sbit12[4] = {12, 12, 12, 12};
    size_t lp_len = 0;
    uint8_t* lp_png = libpng_encode_mem(
        be16, w, h, ct, 16, interlace, -1, NULL, 0, NULL, 0, sbit12, ch, &lp_len
    );
    memset(dec_samples, 0, n_samples * sizeof(uint16_t));
    dec_n = rhn_png_decode_12bit(lp_png, lp_len, dec_samples, n_samples, meta, 14);
    TEST_CHECK(dec_n == (int64_t)n_samples);
    TEST_CHECK(meta[9] == 1);
    for (size_t c = 0; c < ch; c++) TEST_CHECK(meta[10 + c] == 12);
    TEST_CHECK(memcmp(dec_samples, samples, n_samples * sizeof(uint16_t)) == 0);

    free(lp_png);
    free(be16);
    free(dec_samples);
    free(png_buf);
    free(samples);
    g_cases_passed++;
}

static void append_chunk(MemBuf* mb, const char tag[4], const uint8_t* data, size_t len) {
    size_t need = mb->len + 12 + len;
    if (need > mb->cap) {
        size_t ncap = mb->cap ? mb->cap * 2 : 4096;
        while (ncap < need) ncap *= 2;
        uint8_t* grown = (uint8_t*)realloc(mb->data, ncap);
        TEST_CHECK(grown != NULL);
        mb->data = grown;
        mb->cap = ncap;
    }
    uint8_t* p = mb->data + mb->len;
    write_be32(p, (uint32_t)len);
    memcpy(p + 4, tag, 4);
    if (len > 0) memcpy(p + 8, data, len);
    uint32_t crc = rhn_crc32(p + 4, 4 + len);
    write_be32(p + 8 + len, crc);
    mb->len += 12 + len;
}

static void verify_multi_idat_and_ancillary(void) {
    uint32_t w = 37, h = 29;
    size_t raw_size = rhn_png_raw_size(w, h, 6, 8);
    uint8_t* pixels = (uint8_t*)malloc(raw_size);
    TEST_CHECK(pixels != NULL);
    fill_pattern(pixels, w, h, 6, 8, 0xCAFEBABEu);

    size_t bound = rhn_png_encode_bound(w, h, 6, 8, 0);
    uint8_t* orig = (uint8_t*)malloc(bound);
    TEST_CHECK(orig != NULL);
    uint8_t dummy = 0;
    int64_t orig_len = rhn_png_encode(pixels, raw_size, w, h, 6, 8, 0, 5, 6, &dummy, 0, &dummy, 0, &dummy, 0, orig, bound);
    TEST_CHECK(orig_len > 33);

    // Rebuild with gAMA + tEXt before IDAT, split IDAT into 17-byte micro-chunks, and tEXt after IDAT!
    MemBuf mb = {NULL, 0, 0};
    mb.data = (uint8_t*)malloc(65536);
    TEST_CHECK(mb.data != NULL);
    mb.cap = 65536;
    memcpy(mb.data, orig, 8);
    mb.len = 8;

    size_t pos = 8;
    while (pos < (size_t)orig_len) {
        uint32_t clen = read_be32(orig + pos);
        const char* tag = (const char*)(orig + pos + 4);
        const uint8_t* data = orig + pos + 8;
        if (memcmp(tag, "IHDR", 4) == 0) {
            append_chunk(&mb, "IHDR", data, clen);
            uint8_t gama[4];
            write_be32(gama, 45455);
            append_chunk(&mb, "gAMA", gama, 4);
            const char* txt = "Software\0RheniumPNG";
            append_chunk(&mb, "tEXt", (const uint8_t*)txt, 19);
        } else if (memcmp(tag, "IDAT", 4) == 0) {
            for (size_t off = 0; off < clen; off += 17) {
                size_t chunk = (clen - off < 17) ? (clen - off) : 17;
                append_chunk(&mb, "IDAT", data + off, chunk);
            }
            const char* post = "Comment\0AfterIDAT";
            append_chunk(&mb, "tEXt", (const uint8_t*)post, 17);
        } else if (memcmp(tag, "IEND", 4) == 0) {
            append_chunk(&mb, "IEND", NULL, 0);
        }
        pos += 12 + clen;
    }

    // Both libpng AND Rhenium must decode identically!
    uint32_t lw = 0, lh = 0;
    uint8_t lct = 0, lbd = 0, lsbit[4] = {0};
    int lilace = 0, lhas_sbit = 0;
    size_t lraw_len = 0;
    uint8_t* lraw = libpng_decode_mem(mb.data, mb.len, &lw, &lh, &lct, &lbd, &lilace, lsbit, &lhas_sbit, &lraw_len);
    TEST_CHECK(lraw_len == raw_size && memcmp(lraw, pixels, raw_size) == 0);
    free(lraw);

    uint8_t* rhn_dec = (uint8_t*)malloc(raw_size);
    TEST_CHECK(rhn_dec != NULL);
    uint32_t meta[14] = {0};
    uint8_t pal[768], trns[256];
    int64_t probe_n = rhn_png_probe(mb.data, mb.len, meta, 14);
    TEST_CHECK(probe_n == (int64_t)raw_size);
    int64_t dec_n = rhn_png_decode(mb.data, mb.len, rhn_dec, raw_size, meta, 14, pal, 768, trns, 256);
    TEST_CHECK(dec_n == (int64_t)raw_size && memcmp(rhn_dec, pixels, raw_size) == 0);

    free(rhn_dec);
    free(mb.data);
    free(orig);
    free(pixels);
    g_cases_passed++;
    printf("  [PASS] multi-IDAT (17-byte micro-chunks) + gAMA/tEXt ancillary chunks\n");
}

static void verify_adversarial_pngs(void) {
    uint8_t out[4096];
    uint32_t meta[14];
    uint8_t pal[768], trns[256];

    // Build a valid tiny 4x4 RGBA PNG first
    uint8_t px[64];
    memset(px, 0x42, sizeof(px));
    uint8_t valid[2048];
    uint8_t dummy = 0;
    int64_t vlen = rhn_png_encode(px, 64, 4, 4, 6, 8, 0, 0, 1, &dummy, 0, &dummy, 0, &dummy, 0, valid, sizeof(valid));
    TEST_CHECK(vlen > 40);

    // 1. Truncated at EVERY single byte offset!
    for (int64_t t = 0; t < vlen; t++) {
        TEST_CHECK(rhn_png_decode(valid, (size_t)t, out, sizeof(out), meta, 14, pal, 768, trns, 256) < 0);
    }

    // 2. Bad signature
    uint8_t bad[2048];
    memcpy(bad, valid, (size_t)vlen);
    bad[0] ^= 0x01;
    TEST_CHECK(rhn_png_decode(bad, (size_t)vlen, out, sizeof(out), meta, 14, pal, 768, trns, 256) == -1);

    // 3. Bad CRC on IHDR
    memcpy(bad, valid, (size_t)vlen);
    bad[29] ^= 0x80;
    TEST_CHECK(rhn_png_decode(bad, (size_t)vlen, out, sizeof(out), meta, 14, pal, 768, trns, 256) == -5);

    // 4. IHDR width = 0 (with recomputed valid CRC!)
    memcpy(bad, valid, (size_t)vlen);
    write_be32(bad + 16, 0);
    write_be32(bad + 29, rhn_crc32(bad + 12, 17));
    TEST_CHECK(rhn_png_decode(bad, (size_t)vlen, out, sizeof(out), meta, 14, pal, 768, trns, 256) == -3);

    // 5. IHDR overflow bomb (width = 0x7FFFFFFF, height = 0x7FFFFFFF, valid CRC)
    memcpy(bad, valid, (size_t)vlen);
    write_be32(bad + 16, 0x7FFFFFFFu);
    write_be32(bad + 20, 0x7FFFFFFFu);
    write_be32(bad + 29, rhn_crc32(bad + 12, 17));
    TEST_CHECK(rhn_png_decode(bad, (size_t)vlen, out, sizeof(out), meta, 14, pal, 768, trns, 256) == -17);
    TEST_CHECK(rhn_png_probe(bad, (size_t)vlen, meta, 14) == -17);

    // 6. Invalid (color_type=2 RGB, bit_depth=4) with valid CRC!
    memcpy(bad, valid, (size_t)vlen);
    bad[24] = 4;
    bad[25] = 2;
    write_be32(bad + 29, rhn_crc32(bad + 12, 17));
    TEST_CHECK(rhn_png_decode(bad, (size_t)vlen, out, sizeof(out), meta, 14, pal, 768, trns, 256) == -4);

    // 7. Unknown critical chunk `FAKE` (uppercase 'F' -> critical)
    MemBuf mb = {NULL, 0, 0};
    mb.data = (uint8_t*)malloc(4096);
    TEST_CHECK(mb.data != NULL);
    mb.cap = 4096;
    memcpy(mb.data, valid, 33); // sig + IHDR
    mb.len = 33;
    const uint8_t fake_body[4] = {1, 2, 3, 4};
    append_chunk(&mb, "FAKE", fake_body, 4);
    append_chunk(&mb, "IEND", NULL, 0);
    TEST_CHECK(rhn_png_decode(mb.data, mb.len, out, sizeof(out), meta, 14, pal, 768, trns, 256) == -11);

    // 8. Non-consecutive IDAT (tEXt sandwiched between two IDATs)
    mb.len = 33;
    append_chunk(&mb, "IDAT", fake_body, 2);
    append_chunk(&mb, "tEXt", fake_body, 4);
    append_chunk(&mb, "IDAT", fake_body + 2, 2);
    append_chunk(&mb, "IEND", NULL, 0);
    TEST_CHECK(rhn_png_decode(mb.data, mb.len, out, sizeof(out), meta, 14, pal, 768, trns, 256) == -6);

    // 9. Indexed (color_type=3) missing required PLTE
    mb.len = 8;
    uint8_t ihdr3[13] = {0, 0, 0, 4, 0, 0, 0, 4, 8, 3, 0, 0, 0};
    append_chunk(&mb, "IHDR", ihdr3, 13);
    append_chunk(&mb, "IDAT", fake_body, 4);
    append_chunk(&mb, "IEND", NULL, 0);
    TEST_CHECK(rhn_png_decode(mb.data, mb.len, out, sizeof(out), meta, 14, pal, 768, trns, 256) == -7);

    // 10. Output buffer 1 byte too small
    TEST_CHECK(rhn_png_decode(valid, (size_t)vlen, out, 63, meta, 14, pal, 768, trns, 256) == -15);

    // 11. Forbidden tRNS on RGBA (ct=6) and GA (ct=4) rejected on encode, and RGBA tRNS rejected on decode
    {
        const uint8_t bogus_trns[2] = {0, 0};
        uint8_t enc_buf[2048];
        TEST_CHECK(rhn_png_encode(px, 64, 4, 4, 6, 8, 0, 0, 1, &dummy, 0, bogus_trns, 2, &dummy, 0, enc_buf, sizeof(enc_buf)) < 0);
        uint8_t ga_px[32];
        memset(ga_px, 0x11, sizeof(ga_px));
        TEST_CHECK(rhn_png_encode(ga_px, 32, 4, 4, 4, 8, 0, 0, 1, &dummy, 0, bogus_trns, 2, &dummy, 0, enc_buf, sizeof(enc_buf)) < 0);

        mb.len = 8;
        size_t pos = 8;
        while (pos < (size_t)vlen) {
            uint32_t clen = read_be32(valid + pos);
            const char* tag = (const char*)(valid + pos + 4);
            const uint8_t* data = valid + pos + 8;
            append_chunk(&mb, tag, data, clen);
            if (memcmp(tag, "IHDR", 4) == 0) {
                append_chunk(&mb, "tRNS", bogus_trns, 2);
            }
            pos += 12 + clen;
        }
        TEST_CHECK(rhn_png_decode(mb.data, mb.len, out, sizeof(out), meta, 14, pal, 768, trns, 256) < 0);
    }

    // 12. Indexed PLTE > 2^bit_depth rejected on encode AND decode
    {
        uint8_t idx1_px[4] = {0, 0, 0, 0};
        uint8_t pal3[9] = {0, 0, 0, 255, 255, 255, 128, 128, 128};
        uint8_t enc_buf[2048];
        TEST_CHECK(rhn_png_encode(idx1_px, 4, 4, 4, 3, 1, 0, 0, 1, pal3, 9, &dummy, 0, &dummy, 0, enc_buf, sizeof(enc_buf)) < 0);

        // Encode valid 1-bit indexed PNG (2 entries) then replace PLTE with 3 entries
        int64_t ok_len = rhn_png_encode(idx1_px, 4, 4, 4, 3, 1, 0, 0, 1, pal3, 6, &dummy, 0, &dummy, 0, enc_buf, sizeof(enc_buf));
        TEST_CHECK(ok_len > 0);
        mb.len = 8;
        size_t pos = 8;
        while (pos < (size_t)ok_len) {
            uint32_t clen = read_be32(enc_buf + pos);
            const char* tag = (const char*)(enc_buf + pos + 4);
            const uint8_t* data = enc_buf + pos + 8;
            if (memcmp(tag, "PLTE", 4) == 0) {
                append_chunk(&mb, "PLTE", pal3, 9);
            } else {
                append_chunk(&mb, tag, data, clen);
            }
            pos += 12 + clen;
        }
        TEST_CHECK(rhn_png_decode(mb.data, mb.len, out, sizeof(out), meta, 14, pal, 768, trns, 256) < 0);
    }

    // 13. Indexed pixel index >= PLTE entry count rejected (8-bit encode & decode; 4-bit encode)
    {
        uint8_t pal2[6] = {10, 20, 30, 40, 50, 60};
        uint8_t idx8_bad[16];
        memset(idx8_bad, 0, sizeof(idx8_bad));
        idx8_bad[7] = 2; // out of range for 2-entry PLTE
        uint8_t enc_buf[2048];
        TEST_CHECK(rhn_png_encode(idx8_bad, 16, 4, 4, 3, 8, 0, 0, 1, pal2, 6, &dummy, 0, &dummy, 0, enc_buf, sizeof(enc_buf)) < 0);

        // Build a valid 3-entry PNG containing pixel=2, then shrink PLTE to 2 entries for decode check
        uint8_t pal3[9] = {10, 20, 30, 40, 50, 60, 70, 80, 90};
        int64_t ok_len = rhn_png_encode(idx8_bad, 16, 4, 4, 3, 8, 0, 0, 1, pal3, 9, &dummy, 0, &dummy, 0, enc_buf, sizeof(enc_buf));
        TEST_CHECK(ok_len > 0);
        mb.len = 8;
        size_t pos = 8;
        while (pos < (size_t)ok_len) {
            uint32_t clen = read_be32(enc_buf + pos);
            const char* tag = (const char*)(enc_buf + pos + 4);
            const uint8_t* data = enc_buf + pos + 8;
            if (memcmp(tag, "PLTE", 4) == 0) {
                append_chunk(&mb, "PLTE", pal2, 6);
            } else {
                append_chunk(&mb, tag, data, clen);
            }
            pos += 12 + clen;
        }
        TEST_CHECK(rhn_png_decode(mb.data, mb.len, out, sizeof(out), meta, 14, pal, 768, trns, 256) < 0);

        // Sub-byte 4-bit indexed pixel >= PLTE entries
        uint8_t idx4_bad[8] = {0x01, 0x05, 0, 0, 0, 0, 0, 0}; // nibble 5 >= 3
        TEST_CHECK(rhn_png_encode(idx4_bad, 8, 4, 4, 3, 4, 0, 0, 1, pal3, 9, &dummy, 0, &dummy, 0, enc_buf, sizeof(enc_buf)) < 0);
    }

    // 14. Grayscale tRNS value out of bit-depth range rejected on encode AND decode
    {
        uint8_t gray4_px[8];
        memset(gray4_px, 0, sizeof(gray4_px));
        uint8_t bad_gray_trns[2] = {0x00, 0x10}; // 16 > max(4-bit)=15
        uint8_t enc_buf[2048];
        TEST_CHECK(rhn_png_encode(gray4_px, 8, 4, 4, 0, 4, 0, 0, 1, &dummy, 0, bad_gray_trns, 2, &dummy, 0, enc_buf, sizeof(enc_buf)) < 0);

        uint8_t ok_gray_trns[2] = {0x00, 0x0F};
        int64_t ok_len = rhn_png_encode(gray4_px, 8, 4, 4, 0, 4, 0, 0, 1, &dummy, 0, ok_gray_trns, 2, &dummy, 0, enc_buf, sizeof(enc_buf));
        TEST_CHECK(ok_len > 0);
        mb.len = 8;
        size_t pos = 8;
        while (pos < (size_t)ok_len) {
            uint32_t clen = read_be32(enc_buf + pos);
            const char* tag = (const char*)(enc_buf + pos + 4);
            const uint8_t* data = enc_buf + pos + 8;
            if (memcmp(tag, "tRNS", 4) == 0) {
                append_chunk(&mb, "tRNS", bad_gray_trns, 2);
            } else {
                append_chunk(&mb, tag, data, clen);
            }
            pos += 12 + clen;
        }
        TEST_CHECK(rhn_png_decode(mb.data, mb.len, out, sizeof(out), meta, 14, pal, 768, trns, 256) < 0);
    }

    // 15. Truecolor optional PLTE (valid) accepted on encode and decode
    {
        uint8_t rgb_px[48];
        memset(rgb_px, 0x22, sizeof(rgb_px));
        uint8_t opt_pal[9] = {1, 2, 3, 4, 5, 6, 7, 8, 9};
        uint8_t enc_buf[2048];
        int64_t ok_len = rhn_png_encode(rgb_px, 48, 4, 4, 2, 8, 0, 0, 1, opt_pal, 9, &dummy, 0, &dummy, 0, enc_buf, sizeof(enc_buf));
        TEST_CHECK(ok_len > 0);
        TEST_CHECK(rhn_png_decode(enc_buf, (size_t)ok_len, out, sizeof(out), meta, 14, pal, 768, trns, 256) == 48);
        TEST_CHECK(meta[5] == 1 && meta[6] == 3);
    }

    // 16. Duplicate IEND / trailing bytes after IEND rejected
    {
        mb.len = 0;
        memcpy(mb.data, valid, (size_t)vlen);
        mb.len = (size_t)vlen;
        append_chunk(&mb, "IEND", NULL, 0);
        TEST_CHECK(rhn_png_decode(mb.data, mb.len, out, sizeof(out), meta, 14, pal, 768, trns, 256) < 0);
        mb.len = (size_t)vlen;
        mb.data[mb.len++] = 0x00;
        TEST_CHECK(rhn_png_decode(mb.data, mb.len, out, sizeof(out), meta, 14, pal, 768, trns, 256) < 0);
    }

    // 17. Non-ASCII-letter chunk type rejected
    {
        mb.len = 8;
        size_t pos = 8;
        while (pos < (size_t)vlen) {
            uint32_t clen = read_be32(valid + pos);
            const char* tag = (const char*)(valid + pos + 4);
            const uint8_t* data = valid + pos + 8;
            append_chunk(&mb, tag, data, clen);
            if (memcmp(tag, "IHDR", 4) == 0) {
                const uint8_t body[2] = {1, 2};
                append_chunk(&mb, "t1XT", body, 2);
            }
            pos += 12 + clen;
        }
        TEST_CHECK(rhn_png_decode(mb.data, mb.len, out, sizeof(out), meta, 14, pal, 768, trns, 256) < 0);
    }

    // 18. Duplicate gAMA, gAMA-after-PLTE (RFC 2083 §4.2.3), and gAMA-after-IDAT rejected
    {
        uint8_t gama[4];
        write_be32(gama, 45455);
        // Duplicate gAMA
        mb.len = 8;
        size_t pos = 8;
        while (pos < (size_t)vlen) {
            uint32_t clen = read_be32(valid + pos);
            const char* tag = (const char*)(valid + pos + 4);
            const uint8_t* data = valid + pos + 8;
            append_chunk(&mb, tag, data, clen);
            if (memcmp(tag, "IHDR", 4) == 0) {
                append_chunk(&mb, "gAMA", gama, 4);
                append_chunk(&mb, "gAMA", gama, 4);
            }
            pos += 12 + clen;
        }
        TEST_CHECK(rhn_png_decode(mb.data, mb.len, out, sizeof(out), meta, 14, pal, 768, trns, 256) < 0);
        TEST_CHECK(rhn_png_probe(mb.data, mb.len, meta, 14) < 0);

        // gAMA after PLTE (on indexed PNG)
        uint8_t idx_px[16];
        memset(idx_px, 0, sizeof(idx_px));
        uint8_t pal2[6] = {10, 20, 30, 40, 50, 60};
        uint8_t enc_idx[2048];
        int64_t idx_len = rhn_png_encode(idx_px, 16, 4, 4, 3, 8, 0, 0, 1, pal2, 6, &dummy, 0, &dummy, 0, enc_idx, sizeof(enc_idx));
        TEST_CHECK(idx_len > 0);
        mb.len = 8;
        pos = 8;
        while (pos < (size_t)idx_len) {
            uint32_t clen = read_be32(enc_idx + pos);
            const char* tag = (const char*)(enc_idx + pos + 4);
            const uint8_t* data = enc_idx + pos + 8;
            append_chunk(&mb, tag, data, clen);
            if (memcmp(tag, "PLTE", 4) == 0) {
                append_chunk(&mb, "gAMA", gama, 4);
            }
            pos += 12 + clen;
        }
        TEST_CHECK(rhn_png_decode(mb.data, mb.len, out, sizeof(out), meta, 14, pal, 768, trns, 256) < 0);
        TEST_CHECK(rhn_png_probe(mb.data, mb.len, meta, 14) < 0);

        // gAMA after IDAT
        mb.len = 8;
        pos = 8;
        while (pos < (size_t)vlen) {
            uint32_t clen = read_be32(valid + pos);
            const char* tag = (const char*)(valid + pos + 4);
            const uint8_t* data = valid + pos + 8;
            append_chunk(&mb, tag, data, clen);
            if (memcmp(tag, "IDAT", 4) == 0) {
                append_chunk(&mb, "gAMA", gama, 4);
            }
            pos += 12 + clen;
        }
        TEST_CHECK(rhn_png_decode(mb.data, mb.len, out, sizeof(out), meta, 14, pal, 768, trns, 256) < 0);
    }

    // 19. IDAT zlib stream with 1 extra trailing byte accepted (libpng compatibility)
    {
        mb.len = 8;
        size_t pos = 8;
        while (pos < (size_t)vlen) {
            uint32_t clen = read_be32(valid + pos);
            const char* tag = (const char*)(valid + pos + 4);
            const uint8_t* data = valid + pos + 8;
            if (memcmp(tag, "IDAT", 4) == 0) {
                uint8_t* ext = (uint8_t*)malloc(clen + 1);
                TEST_CHECK(ext != NULL);
                memcpy(ext, data, clen);
                ext[clen] = 0xAA;
                append_chunk(&mb, "IDAT", ext, clen + 1);
                free(ext);
            } else {
                append_chunk(&mb, tag, data, clen);
            }
            pos += 12 + clen;
        }
        TEST_CHECK(rhn_png_decode(mb.data, mb.len, out, sizeof(out), meta, 14, pal, 768, trns, 256) == 64);
        TEST_CHECK(memcmp(out, px, 64) == 0);
    }

    // 20. 12-bit strict validation (encode rejects >4095, decode rejects 16-bit without sBIT=12)
    {
        uint16_t bad_samples[16];
        memset(bad_samples, 0, sizeof(bad_samples));
        bad_samples[3] = 4096;
        uint8_t enc_buf[2048];
        TEST_CHECK(rhn_png_encode_12bit(bad_samples, 16, 4, 4, 0, 0, 5, 6, enc_buf, sizeof(enc_buf)) < 0);

        // Plain 16-bit Gray PNG without sBIT must be rejected by rhn_png_decode_12bit
        uint8_t g16_px[32];
        memset(g16_px, 0x10, sizeof(g16_px));
        int64_t g16_len = rhn_png_encode(g16_px, 32, 4, 4, 0, 16, 0, 0, 1, &dummy, 0, &dummy, 0, &dummy, 0, enc_buf, sizeof(enc_buf));
        TEST_CHECK(g16_len > 0);
        uint16_t dec12[16];
        TEST_CHECK(rhn_png_decode_12bit(enc_buf, (size_t)g16_len, dec12, 16, meta, 14) < 0);

        // 16-bit Gray PNG with sBIT=10 (not 12) must also be rejected
        uint8_t sbit10[1] = {10};
        g16_len = rhn_png_encode(g16_px, 32, 4, 4, 0, 16, 0, 0, 1, &dummy, 0, &dummy, 0, sbit10, 1, enc_buf, sizeof(enc_buf));
        TEST_CHECK(g16_len > 0);
        TEST_CHECK(rhn_png_decode_12bit(enc_buf, (size_t)g16_len, dec12, 16, meta, 14) < 0);
    }

    // 21. Size helper validation (invalid color_type/bit_depth/interlace/size cap return 0)
    {
        TEST_CHECK(rhn_png_raw_size(4, 4, 6, 4) == 0);
        TEST_CHECK(rhn_png_raw_size(4, 4, 3, 16) == 0);
        TEST_CHECK(rhn_png_raw_size(0, 4, 6, 8) == 0);
        TEST_CHECK(rhn_png_raw_size(4096, 4096, 6, 8) == 0); // 64 MiB > 32 MiB cap
        TEST_CHECK(rhn_png_encode_bound(4, 4, 6, 4, 0) == 0);
        TEST_CHECK(rhn_png_encode_bound(4, 4, 6, 8, 2) == 0);
        TEST_CHECK(rhn_png_encode_bound(4096, 4096, 6, 8, 0) == 0);
    }

    free(mb.data);
    printf("  [PASS] adversarial/malformed PNG CVE & RFC/spec edge-case torture suite (21 classes + every truncation)\n");
}

int main(void) {
    printf("=== Pure-Rhenium PNG vs System libpng %s Cross-Verification ===\n", PNG_LIBPNG_VER_STRING);

    // Build test palettes and tRNS tables
    uint8_t pal256[768];
    uint8_t trns256[256];
    for (int i = 0; i < 256; i++) {
        pal256[i * 3] = (uint8_t)i;
        pal256[i * 3 + 1] = (uint8_t)(255 - i);
        pal256[i * 3 + 2] = (uint8_t)((i * 37) & 255);
        trns256[i] = (uint8_t)((i * 19 + 40) & 255);
    }
    const uint8_t gray_trns[2] = {0x00, 0x7F};
    const uint8_t rgb_trns[6] = {0x00, 0x10, 0x00, 0x20, 0x00, 0x30};

    // 1. All 15 ISO 15948 (color_type, bit_depth) combinations, both non-interlaced & Adam7
    const struct {
        const char* name;
        uint8_t ct;
        uint8_t bd;
        const char* out_file;
    } modes[] = {
        {"Gray-1",  0,  1, TEST_OUT_DIR "/gray1.png"},
        {"Gray-2",  0,  2, TEST_OUT_DIR "/gray2.png"},
        {"Gray-4",  0,  4, TEST_OUT_DIR "/gray4.png"},
        {"Gray-8",  0,  8, TEST_OUT_DIR "/gray8.png"},
        {"Gray-16", 0, 16, TEST_OUT_DIR "/gray16.png"},
        {"RGB-8",   2,  8, TEST_OUT_DIR "/rgb8.png"},
        {"RGB-16",  2, 16, TEST_OUT_DIR "/rgb16.png"},
        {"Idx-1",   3,  1, TEST_OUT_DIR "/idx1.png"},
        {"Idx-2",   3,  2, TEST_OUT_DIR "/idx2.png"},
        {"Idx-4",   3,  4, TEST_OUT_DIR "/idx4_trns.png"},
        {"Idx-8",   3,  8, TEST_OUT_DIR "/idx8_trns.png"},
        {"GA-8",    4,  8, TEST_OUT_DIR "/ga8.png"},
        {"GA-16",   4, 16, TEST_OUT_DIR "/ga16.png"},
        {"RGBA-8",  6,  8, TEST_OUT_DIR "/rgba8.png"},
        {"RGBA-16", 6, 16, TEST_OUT_DIR "/rgba16.png"},
    };

    for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
        size_t pal_n = (modes[i].ct == 3) ? ((size_t)1u << modes[i].bd) : 0;
        const uint8_t* pal = pal_n ? pal256 : NULL;
        const uint8_t* trns = NULL;
        size_t trns_n = 0;
        if (modes[i].ct == 3) {
            trns = trns256;
            trns_n = pal_n > 1 ? pal_n - 1 : 1;
        } else if (modes[i].ct == 0 && modes[i].bd == 8) {
            trns = gray_trns;
            trns_n = 2;
        } else if (modes[i].ct == 2 && modes[i].bd == 8) {
            trns = rgb_trns;
            trns_n = 6;
        }
        verify_mode(modes[i].name, 63, 47, modes[i].ct, modes[i].bd, 0, 5, -1, pal, pal_n, trns, trns_n, NULL, 0, modes[i].out_file);
        verify_mode(modes[i].name, 63, 47, modes[i].ct, modes[i].bd, 1, 5, -1, pal, pal_n, trns, trns_n, NULL, 0, NULL);
    }
    printf("  [PASS] all 15 (color_type, bit_depth) pairs x (non-interlaced + Adam7) + PLTE + tRNS\n");

    // 2. All 4 12-bit modes (Gray12, GA12, RGB12, RGBA12) via sBIT=12, non-interlaced & Adam7
    verify_12bit_mode("Gray-12bit", 64, 48, 0, 0, TEST_OUT_DIR "/gray12_sbit.png");
    verify_12bit_mode("Gray-12bit-Adam7", 37, 29, 0, 1, NULL);
    verify_12bit_mode("GA-12bit", 64, 48, 4, 0, TEST_OUT_DIR "/ga12_sbit.png");
    verify_12bit_mode("GA-12bit-Adam7", 23, 19, 4, 1, NULL);
    verify_12bit_mode("RGB-12bit", 64, 48, 2, 0, TEST_OUT_DIR "/rgb12_sbit.png");
    verify_12bit_mode("RGB-12bit-Adam7", 31, 17, 2, 1, NULL);
    verify_12bit_mode("RGBA-12bit", 64, 48, 6, 0, TEST_OUT_DIR "/rgba12_sbit.png");
    verify_12bit_mode("RGBA-12bit-Adam7", 19, 23, 6, 1, NULL);
    printf("  [PASS] all 4 12-bit sBIT=12 modes (Gray/GA/RGB/RGBA) x (non-interlaced + Adam7)\n");

    // 3. All 5 individual scanline filters + adaptive on 8-bit & 16-bit RGBA & 1-bit Gray
    const int lp_masks[5] = {
        PNG_FILTER_NONE, PNG_FILTER_SUB, PNG_FILTER_UP, PNG_FILTER_AVG, PNG_FILTER_PAETH
    };
    for (uint8_t f = 0; f < 5; f++) {
        verify_mode("Filter-RGBA8", 41, 33, 6, 8, 0, f, lp_masks[f], NULL, 0, NULL, 0, NULL, 0, NULL);
        verify_mode("Filter-RGB16", 41, 33, 2, 16, 0, f, lp_masks[f], NULL, 0, NULL, 0, NULL, 0, NULL);
        verify_mode("Filter-Gray1", 41, 33, 0, 1, 0, f, lp_masks[f], NULL, 0, NULL, 0, NULL, 0, NULL);
    }
    printf("  [PASS] all 5 scanline filters (None/Sub/Up/Average/Paeth) bidirectionally verified\n");

    // 4. Adam7 boundary dimension torture (empty passes, sub-byte padding, 1x1 through 13x11)
    const uint32_t dims[][2] = {
        {1, 1}, {1, 5}, {5, 1}, {2, 3}, {3, 2}, {4, 4}, {7, 5}, {8, 8}, {9, 7}, {13, 11}
    };
    for (size_t d = 0; d < sizeof(dims) / sizeof(dims[0]); d++) {
        verify_mode("Adam7-Gray1", dims[d][0], dims[d][1], 0, 1, 1, 5, -1, NULL, 0, NULL, 0, NULL, 0, NULL);
        verify_mode("Adam7-Gray2", dims[d][0], dims[d][1], 0, 2, 1, 5, -1, NULL, 0, NULL, 0, NULL, 0, NULL);
        verify_mode("Adam7-Gray4", dims[d][0], dims[d][1], 0, 4, 1, 5, -1, NULL, 0, NULL, 0, NULL, 0, NULL);
        verify_mode("Adam7-Idx4",  dims[d][0], dims[d][1], 3, 4, 1, 5, -1, pal256, 16, trns256, 8, NULL, 0, NULL);
        verify_mode("Adam7-RGBA8", dims[d][0], dims[d][1], 6, 8, 1, 5, -1, NULL, 0, NULL, 0, NULL, 0, NULL);
        verify_mode("Adam7-RGB16", dims[d][0], dims[d][1], 2, 16, 1, 5, -1, NULL, 0, NULL, 0, NULL, 0, NULL);
    }
    printf("  [PASS] Adam7 pass-boundary torture matrix (10 odd/tiny dims x 6 formats = 60 cases)\n");

    // 5. Multi-IDAT + ancillary chunks + multi-IDAT rhn_png_probe verification
    verify_multi_idat_and_ancillary();
    {
        // Multi-IDAT 256x256 RGBA8 (raw=262144 B, split across >8 KiB IDAT chunks):
        // rhn_png_probe MUST return 262144 (raw pixel bytes), NOT 8192 (first IDAT chunk length).
        const uint32_t pw = 256, ph = 256;
        const size_t praw = rhn_png_raw_size(pw, ph, 6, 8);
        TEST_CHECK(praw == 262144);
        uint8_t* ppx = (uint8_t*)malloc(praw);
        TEST_CHECK(ppx != NULL);
        fill_pattern(ppx, pw, ph, 6, 8, 0x55AA1234u);
        size_t pbound = rhn_png_encode_bound(pw, ph, 6, 8, 0);
        uint8_t* ppng = (uint8_t*)malloc(pbound);
        TEST_CHECK(ppng != NULL);
        uint8_t dummy_b = 0;
        int64_t plen = rhn_png_encode(ppx, praw, pw, ph, 6, 8, 0, 5, 6, &dummy_b, 0, &dummy_b, 0, &dummy_b, 0, ppng, pbound);
        TEST_CHECK(plen > 16384); // ensures multiple 8 KiB IDAT chunks
        uint32_t pmeta[14] = {0};
        int64_t probed = rhn_png_probe(ppng, (size_t)plen, pmeta, 14);
        TEST_CHECK(probed == (int64_t)praw);
        TEST_CHECK(pmeta[0] == pw && pmeta[1] == ph && pmeta[2] == 6 && pmeta[3] == 8 && pmeta[4] == 0);
        free(ppng);
        free(ppx);
        printf("  [PASS] multi-IDAT rhn_png_probe returns exact raw image size (%zu B)\n", praw);
    }

    // 6. Adversarial malformed PNG CVE suite
    verify_adversarial_pngs();

#ifdef RHENIUM_CHECKED_STATUS_DEFINED
    // 7. Regression: read-only pixels/palette/trns aliasing under --checked-exports
    {
        uint8_t shared[6] = {0, 1, 0, 255, 0, 255};
        uint8_t out_buf[512];
        int64_t enc_rc = 0;
        TEST_CHECK(rhn_png_encode_checked(shared, 1, 1, 1, 3, 8, 0, 0, 1, shared, 6, shared, 2, NULL, 0, out_buf, sizeof(out_buf), &enc_rc) == RHENIUM_CHECKED_OK);
        TEST_CHECK(enc_rc > 0);
        enc_rc = 0;
        TEST_CHECK(rhn_png_encode_fast_checked(shared, 1, 1, 1, 3, 8, 0, 0, 1, shared, 6, shared, 2, NULL, 0, out_buf, sizeof(out_buf), &enc_rc) == RHENIUM_CHECKED_OK);
        TEST_CHECK(enc_rc > 0);
        // Output buffer MUST still reject overlap with read-only inputs
        TEST_CHECK(rhn_png_encode_checked(out_buf, 1, 1, 1, 3, 8, 0, 0, 1, shared, 6, shared, 2, NULL, 0, out_buf, sizeof(out_buf), &enc_rc) == RHENIUM_CHECKED_ERR_OVERLAP);
        TEST_CHECK(rhn_png_encode_fast_checked(out_buf, 1, 1, 1, 3, 8, 0, 0, 1, shared, 6, shared, 2, NULL, 0, out_buf, sizeof(out_buf), &enc_rc) == RHENIUM_CHECKED_ERR_OVERLAP);
        printf("  [PASS] --checked-exports allows read-only pixels/palette/trns aliasing & rejects output overlap\n");
    }
#endif

    printf("=== ALL %d PNG CROSS-VERIFICATION CASES (113 BIDIRECTIONAL + 1 MULTI-IDAT) + PROBE & ADVERSARIAL TESTS PASSED 100%% ===\n", g_cases_passed);
    return 0;
}
