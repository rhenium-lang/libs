/*
 * Comprehensive C ABI, differential (vs system libjpeg / libjpeg.so.62 and ffmpeg),
 * encoder interop, 81 CVE/adversarial malformed payload, PROT_NONE guard-page,
 * --checked-exports, CMYK/YCCK, 12-bit Extended, Arithmetic (SOF9/SOF10 + DAC),
 * row-band streaming (`JpegStreamDecoder`), and portable non-AVX2 test suite for `jpeg.codec`.
 *
 * Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "jpeg_codec.h"

_Static_assert(sizeof(JpegWorkspace) == 107260, "JpegWorkspace size must match documented 107260 bytes (zero padding)");
_Static_assert(sizeof(JpegStreamDecoder) == 184, "JpegStreamDecoder size must match documented 184 bytes (zero padding)");
_Static_assert(sizeof(JpegInfo) == 16, "JpegInfo size must match 16 bytes (zero padding)");

#ifdef TEST_NO_AVX2
extern uint64_t __rhenium_cpu_mask __attribute__((weak));
__attribute__((constructor)) static void disable_avx2_for_portable_test(void) {
    /* Bit 63 marks CPU feature mask initialized with zero ISA extensions (forces portable 128-bit/scalar paths). */
    if (&__rhenium_cpu_mask != NULL) {
        __rhenium_cpu_mask = UINT64_C(0x8000000000000000);
    }
}
#endif

#ifndef HAVE_SYSTEM_JPEGLIB
#include <dlfcn.h>
#endif
#include <math.h>
#include <setjmp.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#ifdef HAVE_SYSTEM_JPEGLIB
#include <jpeglib.h>
#endif

/* Mirror public constants from jpeg_codec.rhn */
#define JPEG_ERR_OK                  0
#define JPEG_ERR_INVALID_ARG        -1
#define JPEG_ERR_TRUNCATED          -2
#define JPEG_ERR_INVALID_HEADER     -3
#define JPEG_ERR_IMAGE_TOO_LARGE    -4
#define JPEG_ERR_UNSUPPORTED        -5
#define JPEG_ERR_INVALID_DQT        -6
#define JPEG_ERR_INVALID_DHT        -7
#define JPEG_ERR_INVALID_SCAN       -8
#define JPEG_ERR_CORRUPT_DATA       -9
#define JPEG_ERR_OUTPUT_TOO_SMALL   -10
#define JPEG_ERR_WORKSPACE_TOO_SMALL -11

#define JPEG_SUBSAMPLE_GRAY 0u
#define JPEG_SUBSAMPLE_444  1u
#define JPEG_SUBSAMPLE_422  2u
#define JPEG_SUBSAMPLE_420  3u
#define JPEG_SUBSAMPLE_440  4u

#define JPEG_COLORSPACE_GRAY  0u
#define JPEG_COLORSPACE_YCBCR 1u
#define JPEG_COLORSPACE_RGB   2u
#define JPEG_COLORSPACE_CMYK  3u
#define JPEG_COLORSPACE_YCCK  4u

#define JPEG_FLAG_FANCY_UPSAMPLE 0u
#define JPEG_FLAG_BOX_UPSAMPLE   1u
#define JPEG_FLAG_NATIVE_12BIT   2u

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg, ...)                                                    \
    do {                                                                         \
        if (cond) {                                                              \
            g_pass++;                                                            \
        } else {                                                                 \
            g_fail++;                                                            \
            fprintf(stderr, "FAIL [%s:%d]: " msg "\n", __FILE__, __LINE__,       \
                    ##__VA_ARGS__);                                              \
        }                                                                        \
    } while (0)

typedef struct {
    int quality;
    int force_baseline;
    int subsampling; /* JPEG_SUBSAMPLE_* */
    int progressive;
    int optimize_coding;
    int restart_interval;
    int adobe_rgb;
    int multiscan_seq;
} LjEncOpts;

#ifdef HAVE_SYSTEM_JPEGLIB

static jmp_buf g_lj_jmp;

static void lj_error_exit(j_common_ptr cinfo) {
    (void)cinfo;
    longjmp(g_lj_jmp, 1);
}

static void lj_output_message(j_common_ptr cinfo) {
    (void)cinfo;
}

static bool load_libjpeg(void) {
    return true;
}

static uint8_t *lj_encode(const uint8_t *rgb, uint32_t w, uint32_t h,
                          const LjEncOpts *opts, size_t *out_len) {
    struct jpeg_compress_struct cinfo;
    struct jpeg_error_mgr jerr;
    uint8_t * volatile gray_tmp = NULL;
    unsigned char * volatile outbuf_v = NULL;
    unsigned long outsize = 0;
    jpeg_scan_info multi_scans[3];

    memset(&cinfo, 0, sizeof(cinfo));
    cinfo.err = jpeg_std_error(&jerr);
    jerr.error_exit = lj_error_exit;
    jerr.output_message = lj_output_message;

    if (setjmp(g_lj_jmp)) {
        jpeg_destroy_compress(&cinfo);
        free(outbuf_v);
        free(gray_tmp);
        return NULL;
    }

    jpeg_create_compress(&cinfo);
    unsigned char *outbuf = NULL;
    jpeg_mem_dest(&cinfo, &outbuf, &outsize);

    cinfo.image_width = w;
    cinfo.image_height = h;
    if (opts->subsampling == JPEG_SUBSAMPLE_GRAY) {
        cinfo.input_components = 1;
        cinfo.in_color_space = JCS_GRAYSCALE;
        gray_tmp = (uint8_t *)malloc((size_t)w * (size_t)h);
        for (size_t i = 0; i < (size_t)w * (size_t)h; i++) {
            gray_tmp[i] = rgb[i * 3];
        }
    } else {
        cinfo.input_components = 3;
        cinfo.in_color_space = JCS_RGB;
    }

    jpeg_set_defaults(&cinfo);
    if (opts->adobe_rgb) {
        jpeg_set_colorspace(&cinfo, JCS_RGB);
        cinfo.write_JFIF_header = FALSE;
        cinfo.write_Adobe_marker = TRUE;
    }

    if (opts->subsampling == JPEG_SUBSAMPLE_444 || opts->adobe_rgb) {
        cinfo.comp_info[0].h_samp_factor = 1;
        cinfo.comp_info[0].v_samp_factor = 1;
        cinfo.comp_info[1].h_samp_factor = 1;
        cinfo.comp_info[1].v_samp_factor = 1;
        cinfo.comp_info[2].h_samp_factor = 1;
        cinfo.comp_info[2].v_samp_factor = 1;
    } else if (opts->subsampling == JPEG_SUBSAMPLE_422) {
        cinfo.comp_info[0].h_samp_factor = 2;
        cinfo.comp_info[0].v_samp_factor = 1;
        cinfo.comp_info[1].h_samp_factor = 1;
        cinfo.comp_info[1].v_samp_factor = 1;
        cinfo.comp_info[2].h_samp_factor = 1;
        cinfo.comp_info[2].v_samp_factor = 1;
    } else if (opts->subsampling == JPEG_SUBSAMPLE_420) {
        cinfo.comp_info[0].h_samp_factor = 2;
        cinfo.comp_info[0].v_samp_factor = 2;
        cinfo.comp_info[1].h_samp_factor = 1;
        cinfo.comp_info[1].v_samp_factor = 1;
        cinfo.comp_info[2].h_samp_factor = 1;
        cinfo.comp_info[2].v_samp_factor = 1;
    } else if (opts->subsampling == JPEG_SUBSAMPLE_440) {
        cinfo.comp_info[0].h_samp_factor = 1;
        cinfo.comp_info[0].v_samp_factor = 2;
        cinfo.comp_info[1].h_samp_factor = 1;
        cinfo.comp_info[1].v_samp_factor = 1;
        cinfo.comp_info[2].h_samp_factor = 1;
        cinfo.comp_info[2].v_samp_factor = 1;
    }

    jpeg_set_quality(&cinfo, opts->quality, opts->force_baseline ? TRUE : FALSE);
    cinfo.optimize_coding = opts->optimize_coding ? TRUE : FALSE;
    cinfo.restart_interval = (unsigned int)opts->restart_interval;
    cinfo.dct_method = JDCT_ISLOW;

    if (opts->progressive) {
        jpeg_simple_progression(&cinfo);
    } else if (opts->multiscan_seq && opts->subsampling != JPEG_SUBSAMPLE_GRAY) {
        for (int c = 0; c < 3; c++) {
            multi_scans[c].comps_in_scan = 1;
            multi_scans[c].component_index[0] = c;
            multi_scans[c].Ss = 0;
            multi_scans[c].Se = 63;
            multi_scans[c].Ah = 0;
            multi_scans[c].Al = 0;
        }
        cinfo.num_scans = 3;
        cinfo.scan_info = multi_scans;
    }

    jpeg_start_compress(&cinfo, TRUE);
    while (cinfo.next_scanline < cinfo.image_height) {
        JSAMPROW row;
        if (opts->subsampling == JPEG_SUBSAMPLE_GRAY) {
            row = &gray_tmp[(size_t)cinfo.next_scanline * (size_t)w];
        } else {
            row = (JSAMPROW)(uintptr_t)&rgb[(size_t)cinfo.next_scanline * (size_t)w * 3u];
        }
        jpeg_write_scanlines(&cinfo, &row, 1);
    }
    jpeg_finish_compress(&cinfo);
    outbuf_v = outbuf;
    jpeg_destroy_compress(&cinfo);
    free(gray_tmp);
    *out_len = (size_t)outsize;
    return outbuf_v;
}

static uint8_t *lj_decode_rgb(const uint8_t *jpeg, size_t jpeg_len, int fancy,
                              uint32_t *out_w, uint32_t *out_h, long *out_warnings) {
    struct jpeg_decompress_struct dinfo;
    struct jpeg_error_mgr jerr;
    uint8_t * volatile rgb_v = NULL;

    memset(&dinfo, 0, sizeof(dinfo));
    dinfo.err = jpeg_std_error(&jerr);
    jerr.error_exit = lj_error_exit;
    jerr.output_message = lj_output_message;

    if (setjmp(g_lj_jmp)) {
        jpeg_destroy_decompress(&dinfo);
        free(rgb_v);
        return NULL;
    }

    jpeg_create_decompress(&dinfo);
    jpeg_mem_src(&dinfo, jpeg, (unsigned long)jpeg_len);
    jpeg_read_header(&dinfo, TRUE);
    dinfo.out_color_space = JCS_RGB;
    dinfo.dct_method = JDCT_ISLOW;
    dinfo.do_fancy_upsampling = fancy ? TRUE : FALSE;
    dinfo.do_block_smoothing = FALSE; /* Compare pure IDCT+upsample without inter-block smoothing */
    jpeg_start_decompress(&dinfo);

    *out_w = dinfo.output_width;
    *out_h = dinfo.output_height;
    uint8_t *rgb = (uint8_t *)malloc((size_t)dinfo.output_width * (size_t)dinfo.output_height * 3u);
    rgb_v = rgb;
    while (dinfo.output_scanline < dinfo.output_height) {
        JSAMPROW row = &rgb[(size_t)dinfo.output_scanline * (size_t)dinfo.output_width * 3u];
        jpeg_read_scanlines(&dinfo, &row, 1);
    }
    jpeg_finish_decompress(&dinfo);
    if (out_warnings) {
        *out_warnings = jerr.num_warnings;
    }
    jpeg_destroy_decompress(&dinfo);
    return rgb;
}

static uint8_t *lj_encode_ext(const uint8_t *in_buf, uint32_t w, uint32_t h,
                              int in_comps, int jpeg_cs, int subsampling,
                              int quality, int force_baseline, int progressive,
                              int arith_code, int custom_dac, int restart_interval,
                              int write_adobe, size_t *out_len) {
    struct jpeg_compress_struct cinfo;
    struct jpeg_error_mgr jerr;
    unsigned char * volatile outbuf_v = NULL;
    unsigned long outsize = 0;

    memset(&cinfo, 0, sizeof(cinfo));
    cinfo.err = jpeg_std_error(&jerr);
    jerr.error_exit = lj_error_exit;
    jerr.output_message = lj_output_message;
    if (setjmp(g_lj_jmp)) {
        jpeg_destroy_compress(&cinfo);
        free(outbuf_v);
        return NULL;
    }
    jpeg_create_compress(&cinfo);
    unsigned char *outbuf = NULL;
    jpeg_mem_dest(&cinfo, &outbuf, &outsize);
    cinfo.image_width = w;
    cinfo.image_height = h;
    cinfo.input_components = in_comps;
    cinfo.in_color_space = (in_comps == 1) ? JCS_GRAYSCALE : ((in_comps == 4) ? JCS_CMYK : JCS_RGB);
    jpeg_set_defaults(&cinfo);
    if (jpeg_cs == 2) {
        jpeg_set_colorspace(&cinfo, JCS_RGB);
        cinfo.write_JFIF_header = FALSE;
        cinfo.write_Adobe_marker = write_adobe ? TRUE : FALSE;
    } else if (jpeg_cs == 4) {
        jpeg_set_colorspace(&cinfo, JCS_CMYK);
        cinfo.write_JFIF_header = FALSE;
        cinfo.write_Adobe_marker = write_adobe ? TRUE : FALSE;
    } else if (jpeg_cs == 5) {
        jpeg_set_colorspace(&cinfo, JCS_YCCK);
        cinfo.write_JFIF_header = FALSE;
        cinfo.write_Adobe_marker = write_adobe ? TRUE : FALSE;
    }
    if (in_comps >= 3) {
        int h0 = (subsampling == JPEG_SUBSAMPLE_420 || subsampling == JPEG_SUBSAMPLE_422) ? 2 : 1;
        int v0 = (subsampling == JPEG_SUBSAMPLE_420 || subsampling == JPEG_SUBSAMPLE_440) ? 2 : 1;
        cinfo.comp_info[0].h_samp_factor = h0;
        cinfo.comp_info[0].v_samp_factor = v0;
        cinfo.comp_info[1].h_samp_factor = 1;
        cinfo.comp_info[1].v_samp_factor = 1;
        cinfo.comp_info[2].h_samp_factor = 1;
        cinfo.comp_info[2].v_samp_factor = 1;
        if (in_comps == 4) {
            cinfo.comp_info[3].h_samp_factor = h0;
            cinfo.comp_info[3].v_samp_factor = v0;
        }
    }
    jpeg_set_quality(&cinfo, quality, force_baseline ? TRUE : FALSE);
    cinfo.arith_code = arith_code ? TRUE : FALSE;
    cinfo.optimize_coding = arith_code ? FALSE : TRUE;
    cinfo.restart_interval = (unsigned int)restart_interval;
    cinfo.dct_method = JDCT_ISLOW;
    if (arith_code && custom_dac == 1) {
        cinfo.arith_dc_L[0] = 2; cinfo.arith_dc_U[0] = 3; cinfo.arith_ac_K[0] = 8;
        cinfo.arith_dc_L[1] = 1; cinfo.arith_dc_U[1] = 4; cinfo.arith_ac_K[1] = 7;
    } else if (arith_code && custom_dac == 2) {
        cinfo.arith_dc_L[0] = 1; cinfo.arith_dc_U[0] = 2; cinfo.arith_ac_K[0] = 12;
    }
    if (progressive) {
        jpeg_simple_progression(&cinfo);
    }
    jpeg_start_compress(&cinfo, TRUE);
    while (cinfo.next_scanline < cinfo.image_height) {
        JSAMPROW row = (JSAMPROW)(uintptr_t)&in_buf[(size_t)cinfo.next_scanline * (size_t)w * (size_t)in_comps];
        jpeg_write_scanlines(&cinfo, &row, 1);
    }
    jpeg_finish_compress(&cinfo);
    outbuf_v = outbuf;
    jpeg_destroy_compress(&cinfo);
    *out_len = (size_t)outsize;
    return outbuf_v;
}

static uint8_t *lj_decode_cmyk_as_rgb(const uint8_t *jpeg, size_t jpeg_len, int fancy,
                                      uint32_t *out_w, uint32_t *out_h) {
    struct jpeg_decompress_struct dinfo;
    struct jpeg_error_mgr jerr;
    uint8_t * volatile rgb_v = NULL;
    uint8_t * volatile rowbuf = NULL;
    memset(&dinfo, 0, sizeof(dinfo));
    dinfo.err = jpeg_std_error(&jerr);
    jerr.error_exit = lj_error_exit;
    jerr.output_message = lj_output_message;
    if (setjmp(g_lj_jmp)) {
        jpeg_destroy_decompress(&dinfo);
        free(rgb_v);
        free(rowbuf);
        return NULL;
    }
    jpeg_create_decompress(&dinfo);
    jpeg_mem_src(&dinfo, jpeg, (unsigned long)jpeg_len);
    jpeg_read_header(&dinfo, TRUE);
    dinfo.out_color_space = JCS_CMYK;
    dinfo.dct_method = JDCT_ISLOW;
    dinfo.do_fancy_upsampling = fancy ? TRUE : FALSE;
    dinfo.do_block_smoothing = FALSE;
    jpeg_start_decompress(&dinfo);
    *out_w = dinfo.output_width;
    *out_h = dinfo.output_height;
    uint8_t *rgb = (uint8_t *)malloc((size_t)dinfo.output_width * (size_t)dinfo.output_height * 3u);
    rgb_v = rgb;
    rowbuf = (uint8_t *)malloc((size_t)dinfo.output_width * 4u);
    while (dinfo.output_scanline < dinfo.output_height) {
        uint32_t y = dinfo.output_scanline;
        JSAMPROW rp = rowbuf;
        jpeg_read_scanlines(&dinfo, &rp, 1);
        for (uint32_t x = 0; x < dinfo.output_width; x++) {
            unsigned c = rowbuf[x * 4 + 0];
            unsigned m = rowbuf[x * 4 + 1];
            unsigned yv = rowbuf[x * 4 + 2];
            unsigned k = rowbuf[x * 4 + 3];
            size_t o = ((size_t)y * (size_t)dinfo.output_width + (size_t)x) * 3u;
            rgb[o + 0] = (uint8_t)((c * k + 127u) / 255u);
            rgb[o + 1] = (uint8_t)((m * k + 127u) / 255u);
            rgb[o + 2] = (uint8_t)((yv * k + 127u) / 255u);
        }
    }
    jpeg_finish_decompress(&dinfo);
    jpeg_destroy_decompress(&dinfo);
    free(rowbuf);
    return rgb;
}

#else

/* ============================================================================
 * ABI-Exact libjpeg-62 (libjpeg-turbo) Dynamic Loader (`dlopen("libjpeg.so.62")`)
 * ============================================================================ */

typedef unsigned char JSAMPLE;
typedef unsigned int JDIMENSION;
typedef int lj_boolean;
typedef uint16_t LJ_UINT16;
typedef uint8_t LJ_UINT8;
typedef JSAMPLE *JSAMPROW;
typedef JSAMPROW *JSAMPARRAY;

typedef enum {
    LJ_JCS_UNKNOWN = 0,
    LJ_JCS_GRAYSCALE = 1,
    LJ_JCS_RGB = 2,
    LJ_JCS_YCbCr = 3,
    LJ_JCS_CMYK = 4,
    LJ_JCS_YCCK = 5
} LJ_COLOR_SPACE;

typedef enum {
    LJ_JDCT_ISLOW = 0,
    LJ_JDCT_IFAST = 1,
    LJ_JDCT_FLOAT = 2
} LJ_DCT_METHOD;

typedef enum {
    LJ_JDITHER_NONE = 0,
    LJ_JDITHER_ORDERED = 1,
    LJ_JDITHER_FS = 2
} LJ_DITHER_MODE;

struct lj_common_struct;
struct lj_compress_struct;
struct lj_decompress_struct;

typedef struct lj_error_mgr {
    void (*error_exit)(struct lj_common_struct *cinfo);
    void (*emit_message)(struct lj_common_struct *cinfo, int msg_level);
    void (*output_message)(struct lj_common_struct *cinfo);
    void (*format_message)(struct lj_common_struct *cinfo, char *buffer);
    void (*reset_error_mgr)(struct lj_common_struct *cinfo);
    int msg_code;
    union { int i[8]; char s[80]; } msg_parm;
    int trace_level;
    long num_warnings;
    const char * const *jpeg_message_table;
    int last_jpeg_message;
    const char * const *addon_message_table;
    int first_addon_message;
    int last_addon_message;
} lj_error_mgr;

typedef struct {
    int comps_in_scan;
    int component_index[4];
    int Ss, Se;
    int Ah, Al;
} lj_scan_info;

typedef struct {
    int component_id;
    int component_index;
    int h_samp_factor;
    int v_samp_factor;
    int quant_tbl_no;
    int dc_tbl_no;
    int ac_tbl_no;
    JDIMENSION width_in_blocks;
    JDIMENSION height_in_blocks;
    int DCT_scaled_size;
    JDIMENSION downsampled_width;
    JDIMENSION downsampled_height;
    lj_boolean component_needed;
    int MCU_width;
    int MCU_height;
    int MCU_blocks;
    int MCU_sample_width;
    int last_col_width;
    int last_row_height;
    void *quant_table;
    void *dct_table;
} lj_component_info;

#define LJ_COMMON_FIELDS \
    struct lj_error_mgr *err; \
    void *mem; \
    void *progress; \
    void *client_data; \
    lj_boolean is_decompressor; \
    int global_state

struct lj_common_struct {
    LJ_COMMON_FIELDS;
};

struct lj_compress_struct {
    LJ_COMMON_FIELDS;
    void *dest;
    JDIMENSION image_width;
    JDIMENSION image_height;
    int input_components;
    LJ_COLOR_SPACE in_color_space;
    double input_gamma;
    int data_precision;
    int num_components;
    LJ_COLOR_SPACE jpeg_color_space;
    lj_component_info *comp_info;
    void *quant_tbl_ptrs[4];
    void *dc_huff_tbl_ptrs[4];
    void *ac_huff_tbl_ptrs[4];
    LJ_UINT8 arith_dc_L[16];
    LJ_UINT8 arith_dc_U[16];
    LJ_UINT8 arith_ac_K[16];
    int num_scans;
    const lj_scan_info *scan_info;
    lj_boolean raw_data_in;
    lj_boolean arith_code;
    lj_boolean optimize_coding;
    lj_boolean CCIR601_sampling;
    int smoothing_factor;
    LJ_DCT_METHOD dct_method;
    unsigned int restart_interval;
    int restart_in_rows;
    lj_boolean write_JFIF_header;
    LJ_UINT8 JFIF_major_version;
    LJ_UINT8 JFIF_minor_version;
    LJ_UINT8 density_unit;
    LJ_UINT16 X_density;
    LJ_UINT16 Y_density;
    lj_boolean write_Adobe_marker;
    JDIMENSION next_scanline;
    lj_boolean progressive_mode;
    int max_h_samp_factor;
    int max_v_samp_factor;
    JDIMENSION total_iMCU_rows;
    int comps_in_scan;
    lj_component_info *cur_comp_info[4];
    JDIMENSION MCUs_per_row;
    JDIMENSION MCU_rows_in_scan;
    int blocks_in_MCU;
    int MCU_membership[10];
    int Ss, Se, Ah, Al;
    void *master;
    void *main;
    void *prep;
    void *coef;
    void *marker;
    void *cconvert;
    void *downsample;
    void *fdct;
    void *entropy;
    void *script_space;
    int script_space_size;
};

struct lj_decompress_struct {
    LJ_COMMON_FIELDS;
    void *src;
    JDIMENSION image_width;
    JDIMENSION image_height;
    int num_components;
    LJ_COLOR_SPACE jpeg_color_space;
    LJ_COLOR_SPACE out_color_space;
    unsigned int scale_num, scale_denom;
    double output_gamma;
    lj_boolean buffered_image;
    lj_boolean raw_data_out;
    LJ_DCT_METHOD dct_method;
    lj_boolean do_fancy_upsampling;
    lj_boolean do_block_smoothing;
    lj_boolean quantize_colors;
    LJ_DITHER_MODE dither_mode;
    lj_boolean two_pass_quantize;
    int desired_number_of_colors;
    lj_boolean enable_1pass_quant;
    lj_boolean enable_external_quant;
    lj_boolean enable_2pass_quant;
    JDIMENSION output_width;
    JDIMENSION output_height;
    int out_color_components;
    int output_components;
    int rec_outbuf_height;
    int actual_number_of_colors;
    JSAMPARRAY colormap;
    JDIMENSION output_scanline;
    int input_scan_number;
    JDIMENSION input_iMCU_row;
    int output_scan_number;
    JDIMENSION output_iMCU_row;
    int (*coef_bits)[64];
    void *quant_tbl_ptrs[4];
    void *dc_huff_tbl_ptrs[4];
    void *ac_huff_tbl_ptrs[4];
    int data_precision;
    lj_component_info *comp_info;
    lj_boolean progressive_mode;
    lj_boolean arith_code;
    LJ_UINT8 arith_dc_L[16];
    LJ_UINT8 arith_dc_U[16];
    LJ_UINT8 arith_ac_K[16];
    unsigned int restart_interval;
    lj_boolean saw_JFIF_marker;
    LJ_UINT8 JFIF_major_version;
    LJ_UINT8 JFIF_minor_version;
    LJ_UINT8 density_unit;
    LJ_UINT16 X_density;
    LJ_UINT16 Y_density;
    lj_boolean saw_Adobe_marker;
    LJ_UINT8 Adobe_transform;
    lj_boolean CCIR601_sampling;
    void *marker_list;
    int max_h_samp_factor;
    int max_v_samp_factor;
    int min_DCT_scaled_size;
    JDIMENSION total_iMCU_rows;
    JSAMPLE *sample_range_limit;
    int comps_in_scan;
    lj_component_info *cur_comp_info[4];
    JDIMENSION MCUs_per_row;
    JDIMENSION MCU_rows_in_scan;
    int blocks_in_MCU;
    int MCU_membership[10];
    int Ss, Se, Ah, Al;
    int unread_marker;
    void *master;
    void *main;
    void *coef;
    void *post;
    void *inputctl;
    void *marker;
    void *entropy;
    void *idct;
    void *upsample;
    void *cconvert;
    void *cquantize;
};

typedef struct {
    void *handle;
    lj_error_mgr *(*std_error)(lj_error_mgr *);
    void (*CreateCompress)(struct lj_compress_struct *, int, size_t);
    void (*CreateDecompress)(struct lj_decompress_struct *, int, size_t);
    void (*mem_dest)(struct lj_compress_struct *, unsigned char **, unsigned long *);
    void (*mem_src)(struct lj_decompress_struct *, const unsigned char *, unsigned long);
    void (*set_defaults)(struct lj_compress_struct *);
    void (*set_colorspace)(struct lj_compress_struct *, LJ_COLOR_SPACE);
    void (*set_quality)(struct lj_compress_struct *, int, lj_boolean);
    void (*simple_progression)(struct lj_compress_struct *);
    void (*start_compress)(struct lj_compress_struct *, lj_boolean);
    JDIMENSION (*write_scanlines)(struct lj_compress_struct *, JSAMPARRAY, JDIMENSION);
    void (*finish_compress)(struct lj_compress_struct *);
    void (*destroy_compress)(struct lj_compress_struct *);
    int (*read_header)(struct lj_decompress_struct *, lj_boolean);
    lj_boolean (*start_decompress)(struct lj_decompress_struct *);
    JDIMENSION (*read_scanlines)(struct lj_decompress_struct *, JSAMPARRAY, JDIMENSION);
    lj_boolean (*finish_decompress)(struct lj_decompress_struct *);
    void (*destroy_decompress)(struct lj_decompress_struct *);
} LibJpegAPI;

static LibJpegAPI g_lj;
static jmp_buf g_lj_jmp;

static void lj_error_exit(struct lj_common_struct *cinfo) {
    (void)cinfo;
    longjmp(g_lj_jmp, 1);
}

static void lj_output_message(struct lj_common_struct *cinfo) {
    (void)cinfo;
}

static bool load_libjpeg(void) {
    memset(&g_lj, 0, sizeof(g_lj));
    g_lj.handle = dlopen("libjpeg.so.62", RTLD_LAZY);
    if (!g_lj.handle) {
        g_lj.handle = dlopen("/usr/lib64/libjpeg.so.62", RTLD_LAZY);
    }
    if (!g_lj.handle) {
        return false;
    }
#define LOAD_SYM(field, name)                                     \
    do {                                                          \
        void *p = dlsym(g_lj.handle, name);                       \
        if (!p) {                                                 \
            fprintf(stderr, "Missing libjpeg symbol: %s\n", name);\
            return false;                                         \
        }                                                         \
        memcpy(&g_lj.field, &p, sizeof(p));                       \
    } while (0)
    LOAD_SYM(std_error, "jpeg_std_error");
    LOAD_SYM(CreateCompress, "jpeg_CreateCompress");
    LOAD_SYM(CreateDecompress, "jpeg_CreateDecompress");
    LOAD_SYM(mem_dest, "jpeg_mem_dest");
    LOAD_SYM(mem_src, "jpeg_mem_src");
    LOAD_SYM(set_defaults, "jpeg_set_defaults");
    LOAD_SYM(set_colorspace, "jpeg_set_colorspace");
    LOAD_SYM(set_quality, "jpeg_set_quality");
    LOAD_SYM(simple_progression, "jpeg_simple_progression");
    LOAD_SYM(start_compress, "jpeg_start_compress");
    LOAD_SYM(write_scanlines, "jpeg_write_scanlines");
    LOAD_SYM(finish_compress, "jpeg_finish_compress");
    LOAD_SYM(destroy_compress, "jpeg_destroy_compress");
    LOAD_SYM(read_header, "jpeg_read_header");
    LOAD_SYM(start_decompress, "jpeg_start_decompress");
    LOAD_SYM(read_scanlines, "jpeg_read_scanlines");
    LOAD_SYM(finish_decompress, "jpeg_finish_decompress");
    LOAD_SYM(destroy_decompress, "jpeg_destroy_decompress");
#undef LOAD_SYM
    return true;
}

static uint8_t *lj_encode(const uint8_t *rgb, uint32_t w, uint32_t h,
                          const LjEncOpts *opts, size_t *out_len) {
    struct lj_compress_struct cinfo;
    lj_error_mgr jerr;
    uint8_t * volatile gray_tmp = NULL;
    unsigned char * volatile outbuf_v = NULL;
    unsigned long outsize = 0;
    lj_scan_info multi_scans[3];

    memset(&cinfo, 0, sizeof(cinfo));
    cinfo.err = g_lj.std_error(&jerr);
    jerr.error_exit = lj_error_exit;
    jerr.output_message = lj_output_message;

    if (setjmp(g_lj_jmp)) {
        g_lj.destroy_compress(&cinfo);
        free(outbuf_v);
        free(gray_tmp);
        return NULL;
    }

    g_lj.CreateCompress(&cinfo, 62, sizeof(cinfo));
    unsigned char *outbuf = NULL;
    g_lj.mem_dest(&cinfo, &outbuf, &outsize);

    cinfo.image_width = w;
    cinfo.image_height = h;
    if (opts->subsampling == JPEG_SUBSAMPLE_GRAY) {
        cinfo.input_components = 1;
        cinfo.in_color_space = LJ_JCS_GRAYSCALE;
        gray_tmp = (uint8_t *)malloc((size_t)w * (size_t)h);
        for (size_t i = 0; i < (size_t)w * (size_t)h; i++) {
            gray_tmp[i] = rgb[i * 3];
        }
    } else {
        cinfo.input_components = 3;
        cinfo.in_color_space = LJ_JCS_RGB;
    }

    g_lj.set_defaults(&cinfo);
    if (opts->adobe_rgb) {
        g_lj.set_colorspace(&cinfo, LJ_JCS_RGB);
        cinfo.write_JFIF_header = 0;
        cinfo.write_Adobe_marker = 1;
    }

    if (opts->subsampling == JPEG_SUBSAMPLE_444 || opts->adobe_rgb) {
        cinfo.comp_info[0].h_samp_factor = 1;
        cinfo.comp_info[0].v_samp_factor = 1;
        cinfo.comp_info[1].h_samp_factor = 1;
        cinfo.comp_info[1].v_samp_factor = 1;
        cinfo.comp_info[2].h_samp_factor = 1;
        cinfo.comp_info[2].v_samp_factor = 1;
    } else if (opts->subsampling == JPEG_SUBSAMPLE_422) {
        cinfo.comp_info[0].h_samp_factor = 2;
        cinfo.comp_info[0].v_samp_factor = 1;
        cinfo.comp_info[1].h_samp_factor = 1;
        cinfo.comp_info[1].v_samp_factor = 1;
        cinfo.comp_info[2].h_samp_factor = 1;
        cinfo.comp_info[2].v_samp_factor = 1;
    } else if (opts->subsampling == JPEG_SUBSAMPLE_420) {
        cinfo.comp_info[0].h_samp_factor = 2;
        cinfo.comp_info[0].v_samp_factor = 2;
        cinfo.comp_info[1].h_samp_factor = 1;
        cinfo.comp_info[1].v_samp_factor = 1;
        cinfo.comp_info[2].h_samp_factor = 1;
        cinfo.comp_info[2].v_samp_factor = 1;
    } else if (opts->subsampling == JPEG_SUBSAMPLE_440) {
        cinfo.comp_info[0].h_samp_factor = 1;
        cinfo.comp_info[0].v_samp_factor = 2;
        cinfo.comp_info[1].h_samp_factor = 1;
        cinfo.comp_info[1].v_samp_factor = 1;
        cinfo.comp_info[2].h_samp_factor = 1;
        cinfo.comp_info[2].v_samp_factor = 1;
    }

    g_lj.set_quality(&cinfo, opts->quality, opts->force_baseline);
    cinfo.optimize_coding = opts->optimize_coding ? 1 : 0;
    cinfo.restart_interval = (unsigned int)opts->restart_interval;
    cinfo.dct_method = LJ_JDCT_ISLOW;

    if (opts->progressive) {
        g_lj.simple_progression(&cinfo);
    } else if (opts->multiscan_seq && opts->subsampling != JPEG_SUBSAMPLE_GRAY) {
        for (int c = 0; c < 3; c++) {
            multi_scans[c].comps_in_scan = 1;
            multi_scans[c].component_index[0] = c;
            multi_scans[c].Ss = 0;
            multi_scans[c].Se = 63;
            multi_scans[c].Ah = 0;
            multi_scans[c].Al = 0;
        }
        cinfo.num_scans = 3;
        cinfo.scan_info = multi_scans;
    }

    g_lj.start_compress(&cinfo, 1);
    while (cinfo.next_scanline < cinfo.image_height) {
        JSAMPROW row;
        if (opts->subsampling == JPEG_SUBSAMPLE_GRAY) {
            row = &gray_tmp[(size_t)cinfo.next_scanline * (size_t)w];
        } else {
            row = (JSAMPROW)(uintptr_t)&rgb[(size_t)cinfo.next_scanline * (size_t)w * 3u];
        }
        g_lj.write_scanlines(&cinfo, &row, 1);
    }
    g_lj.finish_compress(&cinfo);
    outbuf_v = outbuf;
    g_lj.destroy_compress(&cinfo);
    free(gray_tmp);
    *out_len = (size_t)outsize;
    return outbuf_v;
}

static uint8_t *lj_decode_rgb(const uint8_t *jpeg, size_t jpeg_len, int fancy,
                              uint32_t *out_w, uint32_t *out_h, long *out_warnings) {
    struct lj_decompress_struct dinfo;
    lj_error_mgr jerr;
    uint8_t *rgb = NULL;

    memset(&dinfo, 0, sizeof(dinfo));
    dinfo.err = g_lj.std_error(&jerr);
    jerr.error_exit = lj_error_exit;
    jerr.output_message = lj_output_message;

    if (setjmp(g_lj_jmp)) {
        g_lj.destroy_decompress(&dinfo);
        free(rgb);
        return NULL;
    }

    g_lj.CreateDecompress(&dinfo, 62, sizeof(dinfo));
    g_lj.mem_src(&dinfo, jpeg, (unsigned long)jpeg_len);
    g_lj.read_header(&dinfo, 1);
    dinfo.out_color_space = LJ_JCS_RGB;
    dinfo.dct_method = LJ_JDCT_ISLOW;
    dinfo.do_fancy_upsampling = fancy ? 1 : 0;
    dinfo.do_block_smoothing = 0; /* Compare pure IDCT+upsample without inter-block smoothing */
    g_lj.start_decompress(&dinfo);

    *out_w = dinfo.output_width;
    *out_h = dinfo.output_height;
    rgb = (uint8_t *)malloc((size_t)dinfo.output_width * (size_t)dinfo.output_height * 3u);
    while (dinfo.output_scanline < dinfo.output_height) {
        JSAMPROW row = &rgb[(size_t)dinfo.output_scanline * (size_t)dinfo.output_width * 3u];
        g_lj.read_scanlines(&dinfo, &row, 1);
    }
    g_lj.finish_decompress(&dinfo);
    if (out_warnings) {
        *out_warnings = jerr.num_warnings;
    }
    g_lj.destroy_decompress(&dinfo);
    return rgb;
}

static uint8_t *lj_encode_ext(const uint8_t *in_buf, uint32_t w, uint32_t h,
                              int in_comps, int jpeg_cs, int subsampling,
                              int quality, int force_baseline, int progressive,
                              int arith_code, int custom_dac, int restart_interval,
                              int write_adobe, size_t *out_len) {
    struct lj_compress_struct cinfo;
    lj_error_mgr jerr;
    unsigned char * volatile outbuf_v = NULL;
    unsigned long outsize = 0;

    memset(&cinfo, 0, sizeof(cinfo));
    cinfo.err = g_lj.std_error(&jerr);
    jerr.error_exit = lj_error_exit;
    jerr.output_message = lj_output_message;
    if (setjmp(g_lj_jmp)) {
        g_lj.destroy_compress(&cinfo);
        free(outbuf_v);
        return NULL;
    }
    g_lj.CreateCompress(&cinfo, 62, sizeof(cinfo));
    unsigned char *outbuf = NULL;
    g_lj.mem_dest(&cinfo, &outbuf, &outsize);
    cinfo.image_width = w;
    cinfo.image_height = h;
    cinfo.input_components = in_comps;
    cinfo.in_color_space = (in_comps == 1) ? LJ_JCS_GRAYSCALE : ((in_comps == 4) ? LJ_JCS_CMYK : LJ_JCS_RGB);
    g_lj.set_defaults(&cinfo);
    if (jpeg_cs == 2) {
        g_lj.set_colorspace(&cinfo, LJ_JCS_RGB);
        cinfo.write_JFIF_header = 0;
        cinfo.write_Adobe_marker = write_adobe ? 1 : 0;
    } else if (jpeg_cs == 4) {
        g_lj.set_colorspace(&cinfo, LJ_JCS_CMYK);
        cinfo.write_JFIF_header = 0;
        cinfo.write_Adobe_marker = write_adobe ? 1 : 0;
    } else if (jpeg_cs == 5) {
        g_lj.set_colorspace(&cinfo, LJ_JCS_YCCK);
        cinfo.write_JFIF_header = 0;
        cinfo.write_Adobe_marker = write_adobe ? 1 : 0;
    }
    if (in_comps >= 3) {
        int h0 = (subsampling == JPEG_SUBSAMPLE_420 || subsampling == JPEG_SUBSAMPLE_422) ? 2 : 1;
        int v0 = (subsampling == JPEG_SUBSAMPLE_420 || subsampling == JPEG_SUBSAMPLE_440) ? 2 : 1;
        cinfo.comp_info[0].h_samp_factor = h0;
        cinfo.comp_info[0].v_samp_factor = v0;
        cinfo.comp_info[1].h_samp_factor = 1;
        cinfo.comp_info[1].v_samp_factor = 1;
        cinfo.comp_info[2].h_samp_factor = 1;
        cinfo.comp_info[2].v_samp_factor = 1;
        if (in_comps == 4) {
            cinfo.comp_info[3].h_samp_factor = h0;
            cinfo.comp_info[3].v_samp_factor = v0;
        }
    }
    g_lj.set_quality(&cinfo, quality, force_baseline ? 1 : 0);
    cinfo.arith_code = arith_code ? 1 : 0;
    cinfo.optimize_coding = arith_code ? 0 : 1;
    cinfo.restart_interval = (unsigned int)restart_interval;
    cinfo.dct_method = LJ_JDCT_ISLOW;
    if (arith_code && custom_dac == 1) {
        cinfo.arith_dc_L[0] = 2; cinfo.arith_dc_U[0] = 3; cinfo.arith_ac_K[0] = 8;
        cinfo.arith_dc_L[1] = 1; cinfo.arith_dc_U[1] = 4; cinfo.arith_ac_K[1] = 7;
    } else if (arith_code && custom_dac == 2) {
        cinfo.arith_dc_L[0] = 1; cinfo.arith_dc_U[0] = 2; cinfo.arith_ac_K[0] = 12;
    }
    if (progressive) {
        g_lj.simple_progression(&cinfo);
    }
    g_lj.start_compress(&cinfo, 1);
    while (cinfo.next_scanline < cinfo.image_height) {
        JSAMPROW row = (JSAMPROW)(uintptr_t)&in_buf[(size_t)cinfo.next_scanline * (size_t)w * (size_t)in_comps];
        g_lj.write_scanlines(&cinfo, &row, 1);
    }
    g_lj.finish_compress(&cinfo);
    outbuf_v = outbuf;
    g_lj.destroy_compress(&cinfo);
    *out_len = (size_t)outsize;
    return outbuf_v;
}

static uint8_t *lj_decode_cmyk_as_rgb(const uint8_t *jpeg, size_t jpeg_len, int fancy,
                                      uint32_t *out_w, uint32_t *out_h) {
    struct lj_decompress_struct dinfo;
    lj_error_mgr jerr;
    uint8_t * volatile rgb_v = NULL;
    uint8_t * volatile rowbuf = NULL;
    memset(&dinfo, 0, sizeof(dinfo));
    dinfo.err = g_lj.std_error(&jerr);
    jerr.error_exit = lj_error_exit;
    jerr.output_message = lj_output_message;
    if (setjmp(g_lj_jmp)) {
        g_lj.destroy_decompress(&dinfo);
        free(rgb_v);
        free(rowbuf);
        return NULL;
    }
    g_lj.CreateDecompress(&dinfo, 62, sizeof(dinfo));
    g_lj.mem_src(&dinfo, jpeg, (unsigned long)jpeg_len);
    g_lj.read_header(&dinfo, 1);
    dinfo.out_color_space = LJ_JCS_CMYK;
    dinfo.dct_method = LJ_JDCT_ISLOW;
    dinfo.do_fancy_upsampling = fancy ? 1 : 0;
    dinfo.do_block_smoothing = 0;
    g_lj.start_decompress(&dinfo);
    *out_w = dinfo.output_width;
    *out_h = dinfo.output_height;
    uint8_t *rgb = (uint8_t *)malloc((size_t)dinfo.output_width * (size_t)dinfo.output_height * 3u);
    rgb_v = rgb;
    rowbuf = (uint8_t *)malloc((size_t)dinfo.output_width * 4u);
    while (dinfo.output_scanline < dinfo.output_height) {
        uint32_t y = dinfo.output_scanline;
        JSAMPROW rp = rowbuf;
        g_lj.read_scanlines(&dinfo, &rp, 1);
        for (uint32_t x = 0; x < dinfo.output_width; x++) {
            unsigned c = rowbuf[x * 4 + 0];
            unsigned m = rowbuf[x * 4 + 1];
            unsigned yv = rowbuf[x * 4 + 2];
            unsigned k = rowbuf[x * 4 + 3];
            size_t o = ((size_t)y * (size_t)dinfo.output_width + (size_t)x) * 3u;
            rgb[o + 0] = (uint8_t)((c * k + 127u) / 255u);
            rgb[o + 1] = (uint8_t)((m * k + 127u) / 255u);
            rgb[o + 2] = (uint8_t)((yv * k + 127u) / 255u);
        }
    }
    g_lj.finish_decompress(&dinfo);
    g_lj.destroy_decompress(&dinfo);
    free(rowbuf);
    return rgb;
}

#endif /* HAVE_SYSTEM_JPEGLIB */

/* ============================================================================
 * Deterministic Photographic / Edge / High-Frequency Test Pattern Generator
 * ============================================================================ */

static void gen_pattern_rgb(uint8_t *buf, uint32_t w, uint32_t h, uint32_t seed) {
    uint32_t st = seed * 2654435761u + 17u;
    for (uint32_t y = 0; y < h; y++) {
        for (uint32_t x = 0; x < w; x++) {
            st = st * 1664525u + 1013904223u;
            uint32_t noise = (st >> 24) & 31u;
            double fx = (w > 1) ? ((double)x / (double)(w - 1)) : 0.5;
            double fy = (h > 1) ? ((double)y / (double)(h - 1)) : 0.5;
            double wave = 0.5 + 0.5 * sin(fx * 11.0 + fy * 7.0);
            int r = (int)(fx * 210.0 + wave * 35.0) + (int)(noise >> 1) - 8;
            int g = (int)(fy * 200.0 + (1.0 - wave) * 45.0) + (int)((st >> 16) & 15u) - 8;
            int b = (int)(((fx + fy) * 0.5) * 180.0 + ((x ^ y) & 31u) * 2.0);
            if (((x / 16u) + (y / 16u)) % 5u == 0u && ((x % 16u) < 4u)) {
                /* Sharp high-contrast vertical edges to stress fancy upsampling & ringing */
                r = 250; g = 12; b = 220;
            }
            if (r < 0) r = 0;
            if (r > 255) r = 255;
            if (g < 0) g = 0;
            if (g > 255) g = 255;
            if (b < 0) b = 0;
            if (b > 255) b = 255;
            size_t off = ((size_t)y * (size_t)w + (size_t)x) * 3u;
            buf[off + 0] = (uint8_t)r;
            buf[off + 1] = (uint8_t)g;
            buf[off + 2] = (uint8_t)b;
        }
    }
}

static void compare_images(const uint8_t *a, const uint8_t *b, size_t nbytes,
                           int *out_max_diff, double *out_psnr) {
    int md = 0;
    double sse = 0.0;
    for (size_t i = 0; i < nbytes; i++) {
        int d = (int)a[i] - (int)b[i];
        if (d < 0) d = -d;
        if (d > md) md = d;
        sse += (double)d * (double)d;
    }
    *out_max_diff = md;
    if (sse == 0.0) {
        *out_psnr = 99.99;
    } else {
        double mse = sse / (double)nbytes;
        *out_psnr = 10.0 * log10((255.0 * 255.0) / mse);
    }
}

/* ============================================================================
 * 1. Differential Tests Against Real libjpeg.so.62 (Baseline, Extended, Prog)
 * ============================================================================ */

static void run_differential_case(const char *label, uint32_t w, uint32_t h,
                                  const LjEncOpts *opts, uint32_t seed, int fancy) {
    uint8_t *src_rgb = (uint8_t *)malloc((size_t)w * (size_t)h * 3u);
    gen_pattern_rgb(src_rgb, w, h, seed);

    size_t jpg_len = 0;
    uint8_t *jpg = lj_encode(src_rgb, w, h, opts, &jpg_len);
    CHECK(jpg != NULL && jpg_len > 20, "%s: libjpeg encode failed", label);
    if (!jpg) { free(src_rgb); return; }

    /* Reference decode with real libjpeg.so.62 */
    uint32_t ref_w = 0, ref_h = 0;
    long ref_warn = 0;
    uint8_t *ref_rgb = lj_decode_rgb(jpg, jpg_len, fancy, &ref_w, &ref_h, &ref_warn);
    CHECK(ref_rgb != NULL && ref_w == w && ref_h == h && ref_warn == 0,
          "%s: libjpeg reference decode failed", label);
    if (!ref_rgb) { free(jpg); free(src_rgb); return; }

    /* Probe with jpeg.codec */
    JpegInfo pinfo;
    memset(&pinfo, 0xCC, sizeof(pinfo));
    int32_t prc = rhn_jpeg_probe(jpg, jpg_len, &pinfo);
    CHECK(prc == JPEG_ERR_OK, "%s: probe failed rc=%d", label, prc);
    CHECK(pinfo.width == w && pinfo.height == h,
          "%s: probe dims (%u,%u) != (%u,%u)", label, pinfo.width, pinfo.height, w, h);
    CHECK(pinfo.components == (opts->subsampling == JPEG_SUBSAMPLE_GRAY ? 1u : 3u),
          "%s: probe comps=%u", label, pinfo.components);
    CHECK(pinfo.is_progressive == (opts->progressive ? 1u : 0u),
          "%s: probe prog=%u expected=%d", label, pinfo.is_progressive, opts->progressive);
    CHECK(pinfo.restart_interval == (uint16_t)opts->restart_interval,
          "%s: probe dri=%u expected=%d", label, pinfo.restart_interval, opts->restart_interval);
    if (opts->adobe_rgb) {
        CHECK(pinfo.colorspace == JPEG_COLORSPACE_RGB,
              "%s: expected RGB colorspace, got %u", label, pinfo.colorspace);
    }

    /* Decode RGB24 with jpeg.codec */
    JpegWorkspace *work = (JpegWorkspace *)malloc(sizeof(JpegWorkspace));
    size_t prog_len = (opts->progressive || opts->multiscan_seq)
        ? rhn_jpeg_progressive_workspace_i16_len(pinfo.width, pinfo.height, pinfo.components)
        : 0u;
    int16_t *prog_buf = prog_len ? (int16_t *)malloc(prog_len * sizeof(int16_t)) : NULL;
    size_t rgb_len = (size_t)w * (size_t)h * 3u;
    uint8_t *got_rgb = (uint8_t *)malloc(rgb_len);
    uint8_t *got_rgb_ff = (uint8_t *)malloc(rgb_len);
    memset(got_rgb, 0x00, rgb_len);
    memset(got_rgb_ff, 0xFF, rgb_len);
    JpegInfo dinfo;
    size_t written = 0;
    size_t written_ff = 0;
    uint32_t flags = fancy ? JPEG_FLAG_FANCY_UPSAMPLE : JPEG_FLAG_BOX_UPSAMPLE;

    int32_t drc = rhn_jpeg_decode_rgb_ex(
        jpg, jpg_len, work, prog_buf, prog_len, flags, got_rgb, rgb_len, &dinfo, &written
    );
    CHECK(drc == JPEG_ERR_OK && written == rgb_len,
          "%s: decode_rgb_ex failed rc=%d written=%zu expected=%zu", label, drc, written, rgb_len);
    int32_t drc_ff = rhn_jpeg_decode_rgb_ex(
        jpg, jpg_len, work, prog_buf, prog_len, flags, got_rgb_ff, rgb_len, &dinfo, &written_ff
    );
    CHECK(drc_ff == JPEG_ERR_OK && written_ff == rgb_len &&
          memcmp(got_rgb, got_rgb_ff, rgb_len) == 0,
          "%s: 0x00 vs 0xFF pre-fill mismatch (skipped/unwritten output bytes!)", label);
    free(got_rgb_ff);

    if (drc == JPEG_ERR_OK) {
        int max_diff = 999;
        double psnr = 0.0;
        compare_images(ref_rgb, got_rgb, rgb_len, &max_diff, &psnr);
        /* Documented narrow-image fancy exception: for cw <= 2 (w <= 4 in 4:2:0/4:2:2),
         * libjpeg switches to box upsampling while jpeg.codec applies the triangle filter directly. */
        int is_narrow_fancy = fancy && (w <= 4u) &&
            (opts->subsampling == JPEG_SUBSAMPLE_420 || opts->subsampling == JPEG_SUBSAMPLE_422);
        int tol = is_narrow_fancy ? 2 : 0;
        CHECK(max_diff <= tol,
              "%s: max pixel diff %d > %d vs libjpeg.so.62 (PSNR=%.2f dB)", label, max_diff, tol, psnr);
        if (max_diff > tol) {
            for (size_t i = 0; i < rgb_len; i++) {
                int d = (int)ref_rgb[i] - (int)got_rgb[i];
                if (d < 0) d = -d;
                if (d == max_diff) {
                    size_t px = i / 3u;
                    fprintf(stderr, "   first max_diff=%d at (%zu,%zu) ch=%zu ref=%u got=%u\n",
                            d, px % w, px / w, i % 3u, ref_rgb[i], got_rgb[i]);
                    break;
                }
            }
        }
    }

    /* Decode RGBA32 and verify exact RGB match + alpha == 255 */
    size_t rgba_len = (size_t)w * (size_t)h * 4u;
    uint8_t *got_rgba = (uint8_t *)malloc(rgba_len);
    size_t written4 = 0;
    int32_t drc4 = rhn_jpeg_decode_rgba_ex(
        jpg, jpg_len, work, prog_buf, prog_len, flags, got_rgba, rgba_len, &dinfo, &written4
    );
    CHECK(drc4 == JPEG_ERR_OK && written4 == rgba_len, "%s: decode_rgba_ex failed rc=%d", label, drc4);
    if (drc == JPEG_ERR_OK && drc4 == JPEG_ERR_OK) {
        bool rgba_ok = true;
        for (size_t px = 0; px < (size_t)w * (size_t)h; px++) {
            if (got_rgba[px * 4 + 0] != got_rgb[px * 3 + 0] ||
                got_rgba[px * 4 + 1] != got_rgb[px * 3 + 1] ||
                got_rgba[px * 4 + 2] != got_rgb[px * 3 + 2] ||
                got_rgba[px * 4 + 3] != 255u) {
                rgba_ok = false;
                break;
            }
        }
        CHECK(rgba_ok, "%s: RGBA32 mismatch or alpha != 255", label);
    }

    free(got_rgba);
    free(got_rgb);
    free(prog_buf);
    free(work);
    free(ref_rgb);
    free(jpg);
    free(src_rgb);
}

static void test_differential_suite(void) {
    printf("[1/10] Running real libjpeg.so.62 differential suite (Baseline, Extended Pq=1, Multi-Scan, Progressive)...\n");

    const struct { uint32_t w, h; } dims[] = {
        {1, 1}, {2, 1}, {1, 2}, {7, 5}, {8, 8}, {9, 9},
        {15, 17}, {16, 16}, {17, 13}, {31, 29}, {64, 48}, {100, 73}, {129, 97}
    };
    const int subs[] = {
        JPEG_SUBSAMPLE_444, JPEG_SUBSAMPLE_422, JPEG_SUBSAMPLE_420,
        JPEG_SUBSAMPLE_440, JPEG_SUBSAMPLE_GRAY
    };
    const char *sub_names[] = { "gray", "444", "422", "420", "440" };

    /* Baseline across all subsamplings, odd dims, fancy & box */
    for (size_t si = 0; si < sizeof(subs) / sizeof(subs[0]); si++) {
        for (size_t di = 0; di < sizeof(dims) / sizeof(dims[0]); di++) {
            LjEncOpts o = { 85, 1, subs[si], 0, (di % 2 == 1), (di % 3 == 0 ? 3 : 0), 0, 0 };
            char lbl[128];
            snprintf(lbl, sizeof(lbl), "base_%s_%ux%u_ri%d_opt%d_fancy",
                     sub_names[subs[si]], dims[di].w, dims[di].h, o.restart_interval, o.optimize_coding);
            run_differential_case(lbl, dims[di].w, dims[di].h, &o, (uint32_t)(si * 100 + di + 1), 1);

            if (di % 3 == 1) {
                snprintf(lbl, sizeof(lbl), "base_%s_%ux%u_box",
                         sub_names[subs[si]], dims[di].w, dims[di].h);
                run_differential_case(lbl, dims[di].w, dims[di].h, &o, (uint32_t)(si * 100 + di + 50), 0);
            }
        }
    }

    /* Extended Sequential SOF1 with 16-bit DQT (Pq=1, force_baseline=0, quality=3) */
    {
        LjEncOpts o16 = { 3, 0, JPEG_SUBSAMPLE_420, 0, 1, 2, 0, 0 };
        run_differential_case("sof1_16bit_dqt_420_100x73", 100, 73, &o16, 701, 1);
        LjEncOpts o16b = { 2, 0, JPEG_SUBSAMPLE_444, 0, 0, 0, 0, 0 };
        run_differential_case("sof1_16bit_dqt_444_31x29", 31, 29, &o16b, 702, 1);
    }

    /* Adobe APP14 RGB (3-component direct RGB, no YCbCr conversion) */
    {
        LjEncOpts orgb = { 92, 1, JPEG_SUBSAMPLE_444, 0, 1, 0, 1, 0 };
        run_differential_case("adobe_rgb_base_64x48", 64, 48, &orgb, 801, 1);
        LjEncOpts orgbp = { 92, 1, JPEG_SUBSAMPLE_444, 1, 1, 5, 1, 0 };
        run_differential_case("adobe_rgb_prog_17x13", 17, 13, &orgbp, 802, 1);
    }

    /* Multi-scan non-interleaved Sequential SOF0 */
    {
        LjEncOpts oms1 = { 85, 1, JPEG_SUBSAMPLE_420, 0, 1, 0, 0, 1 };
        run_differential_case("multiscan_seq_420_100x73", 100, 73, &oms1, 901, 1);
        LjEncOpts oms2 = { 90, 1, JPEG_SUBSAMPLE_422, 0, 0, 4, 0, 1 };
        run_differential_case("multiscan_seq_422_31x29_dri", 31, 29, &oms2, 902, 1);
    }

    /* Progressive SOF2 across ALL subsamplings, odd dims, DRI, optimize_coding, fancy & box */
    for (size_t si = 0; si < sizeof(subs) / sizeof(subs[0]); si++) {
        for (size_t di = 0; di < sizeof(dims) / sizeof(dims[0]); di++) {
            int ri = (di % 3 == 0) ? 1 : ((di % 3 == 1) ? 5 : 0);
            LjEncOpts op = { 88, 1, subs[si], 1, 1, ri, 0, 0 };
            char lbl[128];
            snprintf(lbl, sizeof(lbl), "prog_%s_%ux%u_ri%d_fancy",
                     sub_names[subs[si]], dims[di].w, dims[di].h, ri);
            run_differential_case(lbl, dims[di].w, dims[di].h, &op, (uint32_t)(500 + si * 50 + di), 1);
            if (di == 8 || di == 11) {
                snprintf(lbl, sizeof(lbl), "prog_%s_%ux%u_ri%d_box",
                         sub_names[subs[si]], dims[di].w, dims[di].h, ri);
                run_differential_case(lbl, dims[di].w, dims[di].h, &op, (uint32_t)(600 + si * 50 + di), 0);
            }
        }
    }

    /* Larger 256x192 Baseline & Progressive stress cases */
    {
        LjEncOpts ob = { 90, 1, JPEG_SUBSAMPLE_420, 0, 1, 7, 0, 0 };
        run_differential_case("base_420_256x192_ri7", 256, 192, &ob, 1234, 1);
        LjEncOpts op = { 90, 1, JPEG_SUBSAMPLE_420, 1, 1, 7, 0, 0 };
        run_differential_case("prog_420_256x192_ri7", 256, 192, &op, 1235, 1);
    }
}

/* ============================================================================
 * 2. Baseline Encoder Interoperability vs Real libjpeg.so.62 + Atomic Sizing
 * ============================================================================ */

static void test_encoder_interop(void) {
    printf("[2/10] Running Baseline JPEG encoder interop vs libjpeg.so.62 + atomic buffer sizing...\n");

    const struct { uint32_t w, h; } sizes[] = {
        {1, 1}, {7, 5}, {8, 8}, {17, 13}, {64, 48}, {100, 73}, {256, 192}
    };
    const uint8_t quals[] = { 1, 50, 75, 90, 95, 100 };
    const uint8_t subs[] = { JPEG_SUBSAMPLE_444, JPEG_SUBSAMPLE_420 };

    JpegWorkspace *work = (JpegWorkspace *)malloc(sizeof(JpegWorkspace));

    for (size_t si = 0; si < sizeof(sizes) / sizeof(sizes[0]); si++) {
        uint32_t w = sizes[si].w, h = sizes[si].h;
        size_t rgb_len = (size_t)w * (size_t)h * 3u;
        uint8_t *src = (uint8_t *)malloc(rgb_len);
        gen_pattern_rgb(src, w, h, (uint32_t)(2000 + si));

        for (size_t qi = 0; qi < sizeof(quals) / sizeof(quals[0]); qi++) {
            for (size_t sbi = 0; sbi < 2; sbi++) {
                uint8_t q = quals[qi];
                uint8_t sub = subs[sbi];
                size_t cap = rhn_jpeg_max_encoded_size(w, h, sub);
                CHECK(cap > 0, "max_encoded_size(%u,%u,%u) == 0", w, h, sub);

                uint8_t *enc = (uint8_t *)malloc(cap);
                size_t enc_len = 0;
                int32_t erc = rhn_jpeg_encode_rgb(src, rgb_len, w, h, q, sub, enc, cap, &enc_len);
                CHECK(erc == JPEG_ERR_OK && enc_len > 20 && enc_len <= cap,
                      "encode %ux%u q=%u sub=%u failed rc=%d len=%zu", w, h, q, sub, erc, enc_len);

                /* Verify JFIF magic + EOI */
                CHECK(enc[0] == 0xFF && enc[1] == 0xD8 &&
                      enc[enc_len - 2] == 0xFF && enc[enc_len - 1] == 0xD9,
                      "encode %ux%u missing SOI/EOI", w, h);

                /* Probe encoded JPEG */
                JpegInfo pinfo;
                CHECK(rhn_jpeg_probe(enc, enc_len, &pinfo) == JPEG_ERR_OK &&
                      pinfo.width == w && pinfo.height == h &&
                      pinfo.components == 3 && pinfo.subsampling == sub &&
                      pinfo.is_progressive == 0 && pinfo.sof_marker == 0xC0,
                      "probe of encoded %ux%u q=%u sub=%u failed", w, h, q, sub);

                /* Decode with REAL libjpeg.so.62! */
                uint32_t lj_w = 0, lj_h = 0;
                long lj_warn = 0;
                uint8_t *lj_rgb = lj_decode_rgb(enc, enc_len, 1, &lj_w, &lj_h, &lj_warn);
                CHECK(lj_rgb != NULL && lj_w == w && lj_h == h && lj_warn == 0,
                      "libjpeg.so.62 failed to decode our %ux%u q=%u sub=%u (warn=%ld)",
                      w, h, q, sub, lj_warn);

                /* Decode with our own decoder and cross-check vs libjpeg.so.62 */
                uint8_t *rhn_rgb = (uint8_t *)malloc(rgb_len);
                JpegInfo dinfo;
                size_t dwritten = 0;
                int32_t drc = rhn_jpeg_decode_rgb(enc, enc_len, work, NULL, 0,
                                                  rhn_rgb, rgb_len, &dinfo, &dwritten);
                CHECK(drc == JPEG_ERR_OK && dwritten == rgb_len,
                      "self-decode %ux%u q=%u sub=%u failed rc=%d", w, h, q, sub, drc);

                if (lj_rgb && drc == JPEG_ERR_OK) {
                    int md = 999;
                    double psnr_dec = 0.0;
                    compare_images(lj_rgb, rhn_rgb, rgb_len, &md, &psnr_dec);
                    int enc_tol = (w <= 4u && sub == JPEG_SUBSAMPLE_420) ? 2 : 0;
                    CHECK(md <= enc_tol,
                          "encode->decode mismatch vs libjpeg %ux%u q=%u sub=%u md=%d > %d",
                          w, h, q, sub, md, enc_tol);

                    /* Verify reconstruction quality at q >= 90 on 4:4:4 */
                    if (sub == JPEG_SUBSAMPLE_444 && q >= 90 && w >= 16) {
                        int md_orig = 0;
                        double psnr_orig = 0.0;
                        compare_images(src, lj_rgb, rgb_len, &md_orig, &psnr_orig);
                        CHECK(psnr_orig >= 30.0,
                              "low encode PSNR %.2f dB at %ux%u q=%u 4:4:4", psnr_orig, w, h, q);
                    }
                }

                /* Atomic buffer sizing test on representative cases */
                if (si == 3 && qi == 3) {
                    uint8_t *tight = (uint8_t *)malloc(enc_len);
                    memset(tight, 0xA5, enc_len);
                    size_t w_small = 999;
                    int32_t rc_small = rhn_jpeg_encode_rgb(
                        src, rgb_len, w, h, q, sub, tight, enc_len - 1, &w_small
                    );
                    CHECK(rc_small == JPEG_ERR_OUTPUT_TOO_SMALL && w_small == 0,
                          "atomic small buf expected ERR_OUTPUT_TOO_SMALL got rc=%d w=%zu",
                          rc_small, w_small);
                    bool untouched = true;
                    for (size_t k = 0; k < enc_len; k++) {
                        if (tight[k] != 0xA5) { untouched = false; break; }
                    }
                    CHECK(untouched, "atomic encode mutated dst on ERR_OUTPUT_TOO_SMALL!");

                    size_t w_exact = 0;
                    int32_t rc_exact = rhn_jpeg_encode_rgb(
                        src, rgb_len, w, h, q, sub, tight, enc_len, &w_exact
                    );
                    CHECK(rc_exact == JPEG_ERR_OK && w_exact == enc_len &&
                          memcmp(tight, enc, enc_len) == 0,
                          "exact-sized encode failed rc=%d w=%zu expected=%zu",
                          rc_exact, w_exact, enc_len);
                    free(tight);
                }

                free(rhn_rgb);
                free(lj_rgb);
                free(enc);
            }
        }
        free(src);
    }

    /* Invalid encoder arguments */
    {
        uint8_t dummy[16] = {0};
        uint8_t out[256] = {0};
        size_t w = 123;
        CHECK(rhn_jpeg_encode_rgb(dummy, 3, 0, 1, 75, JPEG_SUBSAMPLE_444, out, sizeof(out), &w) == JPEG_ERR_INVALID_ARG, "enc w=0");
        CHECK(rhn_jpeg_encode_rgb(dummy, 3, 1, 0, 75, JPEG_SUBSAMPLE_444, out, sizeof(out), &w) == JPEG_ERR_INVALID_ARG, "enc h=0");
        CHECK(rhn_jpeg_encode_rgb(dummy, 3, 1, 1, 0, JPEG_SUBSAMPLE_444, out, sizeof(out), &w) == JPEG_ERR_INVALID_ARG, "enc q=0");
        CHECK(rhn_jpeg_encode_rgb(dummy, 3, 1, 1, 101, JPEG_SUBSAMPLE_444, out, sizeof(out), &w) == JPEG_ERR_INVALID_ARG, "enc q=101");
        CHECK(rhn_jpeg_encode_rgb(dummy, 3, 1, 1, 75, JPEG_SUBSAMPLE_422, out, sizeof(out), &w) == JPEG_ERR_INVALID_ARG, "enc sub=422");
        CHECK(rhn_jpeg_encode_rgb(dummy, 3, 1, 1, 75, JPEG_SUBSAMPLE_GRAY, out, sizeof(out), &w) == JPEG_ERR_INVALID_ARG, "enc sub=gray");
        CHECK(rhn_jpeg_encode_rgb(dummy, 4, 1, 1, 75, JPEG_SUBSAMPLE_444, out, sizeof(out), &w) == JPEG_ERR_INVALID_ARG, "enc wrong len");
        CHECK(rhn_jpeg_encode_rgb(dummy, 3, 16385, 1, 75, JPEG_SUBSAMPLE_444, out, sizeof(out), &w) == JPEG_ERR_IMAGE_TOO_LARGE, "enc w=16385");
        CHECK(rhn_jpeg_max_encoded_size(0, 10, JPEG_SUBSAMPLE_444) == 0, "max_encoded_size w=0");
        CHECK(rhn_jpeg_max_encoded_size(16384, 16384, JPEG_SUBSAMPLE_444) == 0, "max_encoded_size >64MiB");
    }

    free(work);
}

/* ============================================================================
 * 3. 65+ Classic libjpeg CVE & Adversarial Malformed Payload Suite
 * ============================================================================ */

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} Buf;

static void buf_init(Buf *b) {
    b->cap = 1024;
    b->len = 0;
    b->data = (uint8_t *)malloc(b->cap);
}
static void buf_free(Buf *b) { free(b->data); b->data = NULL; b->len = b->cap = 0; }
static void buf_push(Buf *b, uint8_t v) {
    if (b->len == b->cap) {
        b->cap *= 2;
        b->data = (uint8_t *)realloc(b->data, b->cap);
    }
    b->data[b->len++] = v;
}
static void buf_push_be16(Buf *b, uint16_t v) {
    buf_push(b, (uint8_t)(v >> 8));
    buf_push(b, (uint8_t)(v & 0xFF));
}
static void buf_push_bytes(Buf *b, const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) buf_push(b, p[i]);
}
static void buf_push_dqt8(Buf *b, uint8_t tq, uint8_t qval) {
    buf_push(b, 0xFF); buf_push(b, 0xDB);
    buf_push_be16(b, 67);
    buf_push(b, tq);
    for (int i = 0; i < 64; i++) buf_push(b, qval);
}
static void buf_push_dht_single(Buf *b, uint8_t tc_th, uint8_t sym) {
    buf_push(b, 0xFF); buf_push(b, 0xC4);
    buf_push_be16(b, 20);
    buf_push(b, tc_th);
    buf_push(b, 1); /* 1 code of length 1 (code 0) */
    for (int i = 1; i < 16; i++) buf_push(b, 0);
    buf_push(b, sym);
}
static void buf_push_sof(Buf *b, uint8_t marker, uint8_t prec, uint16_t h, uint16_t w,
                         uint8_t nf, const uint8_t *comps /* 3*nf bytes: id, hv, tq */) {
    buf_push(b, 0xFF); buf_push(b, marker);
    buf_push_be16(b, (uint16_t)(8 + 3 * nf));
    buf_push(b, prec);
    buf_push_be16(b, h);
    buf_push_be16(b, w);
    buf_push(b, nf);
    buf_push_bytes(b, comps, 3u * nf);
}
static void buf_push_sos(Buf *b, uint8_t ns, const uint8_t *cs_tdta /* 2*ns */,
                         uint8_t ss, uint8_t se, uint8_t ah_al) {
    buf_push(b, 0xFF); buf_push(b, 0xDA);
    buf_push_be16(b, (uint16_t)(6 + 2 * ns));
    buf_push(b, ns);
    buf_push_bytes(b, cs_tdta, 2u * ns);
    buf_push(b, ss);
    buf_push(b, se);
    buf_push(b, ah_al);
}

static void assert_rejects(const char *name, const uint8_t *data, size_t len,
                           int32_t expected_rc_or_zero_for_any_err) {
    JpegWorkspace *work = (JpegWorkspace *)malloc(sizeof(JpegWorkspace));
    int16_t prog[1024];
    uint8_t out[4096];
    JpegInfo info;
    size_t written = 999;

    /* Probe should never crash (may succeed on header-valid/scan-corrupt files) */
    JpegInfo pinfo;
    (void)rhn_jpeg_probe(data, len, &pinfo);

    int32_t rc = rhn_jpeg_decode_rgb(data, len, work, prog, 1024, out, sizeof(out), &info, &written);
    if (expected_rc_or_zero_for_any_err == 0) {
        CHECK(rc < 0 && written == 0, "CVE[%s]: expected error (<0), got rc=%d written=%zu", name, rc, written);
    } else {
        CHECK(rc == expected_rc_or_zero_for_any_err && written == 0,
              "CVE[%s]: expected rc=%d, got rc=%d written=%zu", name, expected_rc_or_zero_for_any_err, rc, written);
    }
    free(work);
}

static void test_adversarial_cve_suite(void) {
    printf("[3/10] Running 81 classic libjpeg CVE & adversarial malformed payload tests...\n");
    int count = 0;

    /* 1-5: Empty / truncated magic / SOI-only / SOI+EOI */
    { uint8_t d = 0; assert_rejects("01_empty", &d, 0, JPEG_ERR_TRUNCATED); count++; }
    { uint8_t d[] = {0xFF}; assert_rejects("02_1byte", d, sizeof(d), JPEG_ERR_TRUNCATED); count++; }
    { uint8_t d[] = {0x89, 0x50, 0x4E, 0x47}; assert_rejects("03_png_magic", d, sizeof(d), JPEG_ERR_INVALID_HEADER); count++; }
    { uint8_t d[] = {0xFF, 0xD8}; assert_rejects("04_soi_only", d, sizeof(d), 0); count++; }
    { uint8_t d[] = {0xFF, 0xD8, 0xFF, 0xD9}; assert_rejects("05_soi_eoi_no_sof", d, sizeof(d), JPEG_ERR_INVALID_HEADER); count++; }

    /* 6-8: Broken segment framing */
    { uint8_t d[] = {0xFF, 0xD8, 0xFF, 0xE0, 0x00}; assert_rejects("06_trunc_seg_len", d, sizeof(d), JPEG_ERR_TRUNCATED); count++; }
    { uint8_t d[] = {0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x01}; assert_rejects("07_seg_len_lt_2", d, sizeof(d), JPEG_ERR_INVALID_HEADER); count++; }
    { uint8_t d[] = {0xFF, 0xD8, 0xFF, 0xE0, 0xFF, 0xFF, 0x00, 0x00}; assert_rejects("08_seg_past_eof", d, sizeof(d), JPEG_ERR_TRUNCATED); count++; }

    /* 9-14: Zero / huge / overflow dimensions */
    const uint8_t c1_valid[3] = {1, 0x11, 0};
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,0,8,1,c1_valid); assert_rejects("09_zero_height", b.data, b.len, JPEG_ERR_INVALID_HEADER); buf_free(&b); count++; }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,8,0,1,c1_valid); assert_rejects("10_zero_width", b.data, b.len, JPEG_ERR_INVALID_HEADER); buf_free(&b); count++; }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,65535,65535,1,c1_valid); assert_rejects("11_65535x65535_overflow", b.data, b.len, JPEG_ERR_IMAGE_TOO_LARGE); buf_free(&b); count++; }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,1,16385,1,c1_valid); assert_rejects("12_width_16385", b.data, b.len, JPEG_ERR_IMAGE_TOO_LARGE); buf_free(&b); count++; }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,16385,1,1,c1_valid); assert_rejects("13_height_16385", b.data, b.len, JPEG_ERR_IMAGE_TOO_LARGE); buf_free(&b); count++; }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,16384,16384,1,c1_valid); assert_rejects("14_16384x16384_gt_64MiB", b.data, b.len, JPEG_ERR_IMAGE_TOO_LARGE); buf_free(&b); count++; }

    /* 15-28: Precision, component counts, duplicate IDs, subsampling CVE, unsupported SOFs */
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,12,8,8,1,c1_valid); assert_rejects("15_prec_12bit", b.data, b.len, JPEG_ERR_UNSUPPORTED); buf_free(&b); count++; }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,0,8,8,1,c1_valid); assert_rejects("16_prec_0", b.data, b.len, JPEG_ERR_UNSUPPORTED); buf_free(&b); count++; }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,8,8,0,c1_valid); assert_rejects("17_nf_0", b.data, b.len, JPEG_ERR_INVALID_HEADER); buf_free(&b); count++; }
    { uint8_t c2[6]={1,0x11,0, 2,0x11,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,8,8,2,c2); assert_rejects("18_nf_2", b.data, b.len, JPEG_ERR_UNSUPPORTED); buf_free(&b); count++; }
    { uint8_t c5[15]={1,0x11,0,2,0x11,0,3,0x11,0,4,0x11,0,5,0x11,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,8,8,5,c5); assert_rejects("19_nf_5_unsupported", b.data, b.len, JPEG_ERR_UNSUPPORTED); buf_free(&b); count++; }
    { uint8_t cd[9]={1,0x11,0, 1,0x11,0, 3,0x11,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,8,8,3,cd); assert_rejects("20_dup_comp_id", b.data, b.len, JPEG_ERR_INVALID_HEADER); buf_free(&b); count++; }
    { uint8_t cz[3]={1,0x01,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,8,8,1,cz); assert_rejects("21_h_zero", b.data, b.len, JPEG_ERR_INVALID_HEADER); buf_free(&b); count++; }
    { uint8_t cz[3]={1,0x10,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,8,8,1,cz); assert_rejects("22_v_zero", b.data, b.len, JPEG_ERR_INVALID_HEADER); buf_free(&b); count++; }
    { uint8_t c44[9]={1,0x44,0, 2,0x11,0, 3,0x11,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,16,16,3,c44); assert_rejects("23_4x4_mcu_overflow", b.data, b.len, JPEG_ERR_INVALID_HEADER); buf_free(&b); count++; }
    { uint8_t c31[9]={1,0x31,0, 2,0x11,0, 3,0x11,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,16,16,3,c31); assert_rejects("24_3x1_unsupported", b.data, b.len, JPEG_ERR_UNSUPPORTED); buf_free(&b); count++; }
    { uint8_t cas[9]={1,0x11,0, 2,0x22,0, 3,0x11,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,16,16,3,cas); assert_rejects("25_asym_chroma", b.data, b.len, JPEG_ERR_UNSUPPORTED); buf_free(&b); count++; }
    { uint8_t ctq[3]={1,0x11,4}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,8,8,1,ctq); assert_rejects("26_invalid_tq_4", b.data, b.len, JPEG_ERR_INVALID_DQT); buf_free(&b); count++; }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC3,8,8,8,1,c1_valid); assert_rejects("27_sof3_lossless", b.data, b.len, JPEG_ERR_UNSUPPORTED); buf_free(&b); count++; }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC5,8,8,8,1,c1_valid); assert_rejects("28_sof5_diff_seq", b.data, b.len, JPEG_ERR_UNSUPPORTED); buf_free(&b); count++; }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xCB,8,8,8,1,c1_valid); assert_rejects("29_sof11_arith_lossless", b.data, b.len, JPEG_ERR_UNSUPPORTED); buf_free(&b); count++; }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,8,8,1,c1_valid); buf_push_sof(&b,0xC0,8,8,8,1,c1_valid); assert_rejects("30_dup_sof", b.data, b.len, JPEG_ERR_INVALID_HEADER); buf_free(&b); count++; }
    { uint8_t s1[2]={1,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sos(&b,1,s1,0,63,0); assert_rejects("31_sos_before_sof", b.data, b.len, JPEG_ERR_INVALID_HEADER); buf_free(&b); count++; }

    /* 32-38: DQT attacks */
    { uint8_t s1[2]={1,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0); buf_push_sof(&b,0xC0,8,8,8,1,c1_valid); buf_push_sos(&b,1,s1,0,63,0); buf_push(&b,0); buf_push(&b,0xFF); buf_push(&b,0xD9); assert_rejects("32_missing_dqt", b.data, b.len, JPEG_ERR_INVALID_DQT); buf_free(&b); count++; }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_dqt8(&b,0,0); assert_rejects("33_zero_dqt8", b.data, b.len, JPEG_ERR_INVALID_DQT); buf_free(&b); count++; }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push(&b,0xFF); buf_push(&b,0xDB); buf_push_be16(&b,131); buf_push(&b,0x10); for(int i=0;i<128;i++) buf_push(&b,0); assert_rejects("34_zero_dqt16", b.data, b.len, JPEG_ERR_INVALID_DQT); buf_free(&b); count++; }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push(&b,0xFF); buf_push(&b,0xDB); buf_push_be16(&b,67); buf_push(&b,0x20); for(int i=0;i<64;i++) buf_push(&b,16); assert_rejects("35_dqt_pq_2", b.data, b.len, JPEG_ERR_INVALID_DQT); buf_free(&b); count++; }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push(&b,0xFF); buf_push(&b,0xDB); buf_push_be16(&b,67); buf_push(&b,0x04); for(int i=0;i<64;i++) buf_push(&b,16); assert_rejects("36_dqt_tq_4", b.data, b.len, JPEG_ERR_INVALID_DQT); buf_free(&b); count++; }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push(&b,0xFF); buf_push(&b,0xDB); buf_push_be16(&b,66); buf_push(&b,0x00); for(int i=0;i<63;i++) buf_push(&b,16); assert_rejects("37_dqt_trunc_63", b.data, b.len, JPEG_ERR_TRUNCATED); buf_free(&b); count++; }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push(&b,0xFF); buf_push(&b,0xDB); buf_push_be16(&b,2); assert_rejects("38_dqt_empty", b.data, b.len, JPEG_ERR_INVALID_DQT); buf_free(&b); count++; }

    /* 39-48: DHT Kraft / over-subscription / CVE-2013-6629 class */
    { /* sum > 256 (16 * 17 = 272) */
        Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push(&b,0xFF); buf_push(&b,0xC4); buf_push_be16(&b, (uint16_t)(2 + 1 + 16 + 272));
        buf_push(&b, 0x00);
        for (int i = 0; i < 16; i++) buf_push(&b, 17);
        for (int i = 0; i < 272; i++) buf_push(&b, (uint8_t)i);
        assert_rejects("39_dht_sum_gt_256", b.data, b.len, JPEG_ERR_INVALID_DHT); buf_free(&b); count++;
    }
    { /* Kraft > 1 at depth 1: counts[1] = 3 */
        Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push(&b,0xFF); buf_push(&b,0xC4); buf_push_be16(&b, 22);
        buf_push(&b, 0x00); buf_push(&b, 3);
        for (int i = 1; i < 16; i++) buf_push(&b, 0);
        buf_push(&b, 0); buf_push(&b, 1); buf_push(&b, 2);
        assert_rejects("40_dht_kraft_d1", b.data, b.len, JPEG_ERR_INVALID_DHT); buf_free(&b); count++;
    }
    { /* Kraft > 1 at depth 2: counts[1]=1, counts[2]=3 */
        Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push(&b,0xFF); buf_push(&b,0xC4); buf_push_be16(&b, 23);
        buf_push(&b, 0x00); buf_push(&b, 1); buf_push(&b, 3);
        for (int i = 2; i < 16; i++) buf_push(&b, 0);
        for (int i = 0; i < 4; i++) buf_push(&b, (uint8_t)i);
        assert_rejects("41_dht_kraft_d2", b.data, b.len, JPEG_ERR_INVALID_DHT); buf_free(&b); count++;
    }
    { /* Kraft > 1 at depth 16: counts[1]=1, counts[2]=2, counts[16]=1 */
        Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push(&b,0xFF); buf_push(&b,0xC4); buf_push_be16(&b, 23);
        buf_push(&b, 0x00); buf_push(&b, 1); buf_push(&b, 2);
        for (int i = 2; i < 15; i++) buf_push(&b, 0);
        buf_push(&b, 1);
        for (int i = 0; i < 4; i++) buf_push(&b, (uint8_t)i);
        assert_rejects("42_dht_kraft_d16", b.data, b.len, JPEG_ERR_INVALID_DHT); buf_free(&b); count++;
    }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_dht_single(&b,0x20,0); assert_rejects("43_dht_tc_2", b.data, b.len, JPEG_ERR_INVALID_DHT); buf_free(&b); count++; }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_dht_single(&b,0x04,0); assert_rejects("44_dht_th_4", b.data, b.len, JPEG_ERR_INVALID_DHT); buf_free(&b); count++; }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push(&b,0xFF); buf_push(&b,0xC4); buf_push_be16(&b,19); buf_push(&b,0); buf_push(&b,1); for(int i=1;i<16;i++) buf_push(&b,0); assert_rejects("45_dht_trunc_vals", b.data, b.len, JPEG_ERR_TRUNCATED); buf_free(&b); count++; }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push(&b,0xFF); buf_push(&b,0xC4); buf_push_be16(&b,2); assert_rejects("46_dht_empty", b.data, b.len, JPEG_ERR_INVALID_DHT); buf_free(&b); count++; }
    { uint8_t s1[2]={1,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x10,0); buf_push_sof(&b,0xC0,8,8,8,1,c1_valid); buf_push_sos(&b,1,s1,0,63,0); assert_rejects("47_missing_dc_dht", b.data, b.len, JPEG_ERR_INVALID_DHT); buf_free(&b); count++; }
    { uint8_t s1[2]={1,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_sof(&b,0xC0,8,8,8,1,c1_valid); buf_push_sos(&b,1,s1,0,63,0); assert_rejects("48_missing_ac_dht", b.data, b.len, JPEG_ERR_INVALID_DHT); buf_free(&b); count++; }

    /* 49-60: DRI / SOS / Progressive parameter attacks */
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push(&b,0xFF); buf_push(&b,0xDD); buf_push_be16(&b,5); buf_push(&b,0); buf_push(&b,1); buf_push(&b,0); assert_rejects("49_dri_bad_len", b.data, b.len, JPEG_ERR_INVALID_HEADER); buf_free(&b); count++; }
    { uint8_t s0[2]={0,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0); buf_push_sof(&b,0xC0,8,8,8,1,c1_valid); buf_push_sos(&b,0,s0,0,63,0); assert_rejects("50_sos_ns_0", b.data, b.len, JPEG_ERR_INVALID_SCAN); buf_free(&b); count++; }
    { uint8_t c3[9]={1,0x11,0,2,0x11,0,3,0x11,0}; uint8_t sd[4]={1,0,1,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0); buf_push_sof(&b,0xC0,8,8,8,3,c3); buf_push_sos(&b,2,sd,0,63,0); assert_rejects("51_sos_dup_cs", b.data, b.len, JPEG_ERR_INVALID_SCAN); buf_free(&b); count++; }
    { uint8_t su[2]={99,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0); buf_push_sof(&b,0xC0,8,8,8,1,c1_valid); buf_push_sos(&b,1,su,0,63,0); assert_rejects("52_sos_unknown_cs", b.data, b.len, JPEG_ERR_INVALID_SCAN); buf_free(&b); count++; }
    { uint8_t s1[2]={1,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0); buf_push_sof(&b,0xC0,8,8,8,1,c1_valid); buf_push_sos(&b,1,s1,1,63,0); assert_rejects("53_base_bad_ss", b.data, b.len, JPEG_ERR_INVALID_SCAN); buf_free(&b); count++; }
    { uint8_t s1[2]={1,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0); buf_push_sof(&b,0xC2,8,8,8,1,c1_valid); buf_push_sos(&b,1,s1,10,5,0); assert_rejects("54_prog_ss_gt_se", b.data, b.len, JPEG_ERR_INVALID_SCAN); buf_free(&b); count++; }
    { uint8_t s1[2]={1,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0); buf_push_sof(&b,0xC2,8,8,8,1,c1_valid); buf_push_sos(&b,1,s1,0,63,0); assert_rejects("55_prog_dc_ac_mix", b.data, b.len, JPEG_ERR_INVALID_SCAN); buf_free(&b); count++; }
    { uint8_t c3[9]={1,0x11,0,2,0x11,0,3,0x11,0}; uint8_t s3[6]={1,0,2,0,3,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0); buf_push_sof(&b,0xC2,8,8,8,3,c3); buf_push_sos(&b,3,s3,1,63,0); assert_rejects("56_prog_interleaved_ac", b.data, b.len, JPEG_ERR_INVALID_SCAN); buf_free(&b); count++; }
    { uint8_t s1[2]={1,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0); buf_push_sof(&b,0xC2,8,8,8,1,c1_valid); buf_push_sos(&b,1,s1,0,0,0x0E); assert_rejects("57_prog_al_14", b.data, b.len, JPEG_ERR_INVALID_SCAN); buf_free(&b); count++; }
    { uint8_t s1[2]={1,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0); buf_push_sof(&b,0xC2,8,8,8,1,c1_valid); buf_push_sos(&b,1,s1,0,0,0x30); assert_rejects("58_prog_ah_ne_al1", b.data, b.len, JPEG_ERR_INVALID_SCAN); buf_free(&b); count++; }
    { uint8_t s1[2]={1,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0); buf_push_sof(&b,0xC2,8,8,8,1,c1_valid); buf_push_sos(&b,1,s1,0,0,0x10); buf_push(&b,0); buf_push(&b,0xFF); buf_push(&b,0xD9); assert_rejects("59_prog_refine_before_first", b.data, b.len, JPEG_ERR_INVALID_SCAN); buf_free(&b); count++; }
    { uint8_t s1[2]={1,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0); buf_push_sof(&b,0xC2,8,8,8,1,c1_valid); buf_push_sos(&b,1,s1,0,0,0x00); buf_push(&b,0); buf_push_sos(&b,1,s1,0,0,0x00); buf_push(&b,0); buf_push(&b,0xFF); buf_push(&b,0xD9); assert_rejects("60_prog_dup_first_scan", b.data, b.len, JPEG_ERR_INVALID_SCAN); buf_free(&b); count++; }

    /* 61-68: Entropy stream bombs, RST corruption, marker flood, illegal EOBn, workspace/output too small */
    { /* 61: 0xFF 0x00 byte-stuffing bomb (8192 stuffed bytes) */
        uint8_t s1[2]={1,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0);
        buf_push_sof(&b,0xC0,8,8,8,1,c1_valid); buf_push_sos(&b,1,s1,0,63,0);
        for (int i = 0; i < 4096; i++) { buf_push(&b, 0xFF); buf_push(&b, 0x00); }
        buf_push(&b,0xFF); buf_push(&b,0xD9);
        assert_rejects("61_stuffing_bomb", b.data, b.len, JPEG_ERR_CORRUPT_DATA); buf_free(&b); count++;
    }
    { /* 62: Truncated 0xFF in scan */
        uint8_t s1[2]={1,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0);
        buf_push_sof(&b,0xC0,8,8,8,1,c1_valid); buf_push_sos(&b,1,s1,0,63,0);
        buf_push(&b, 0xFF);
        assert_rejects("62_trunc_ff_in_scan", b.data, b.len, 0); buf_free(&b); count++;
    }
    { /* 63: Unexpected marker inside scan */
        uint8_t s1[2]={1,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0);
        buf_push_sof(&b,0xC0,8,8,16,1,c1_valid); buf_push_sos(&b,1,s1,0,63,0);
        buf_push(&b, 0x00); buf_push(&b, 0xFF); buf_push(&b, 0xE0); buf_push(&b, 0xFF); buf_push(&b, 0xD9);
        assert_rejects("63_unexpected_marker_in_scan", b.data, b.len, 0); buf_free(&b); count++;
    }
    { /* 64: Wrong RST marker (RST1 instead of RST0) */
        uint8_t s1[2]={1,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0);
        buf_push(&b,0xFF); buf_push(&b,0xDD); buf_push_be16(&b,4); buf_push_be16(&b,1); /* DRI=1 */
        buf_push_sof(&b,0xC0,8,8,16,1,c1_valid); buf_push_sos(&b,1,s1,0,63,0);
        buf_push(&b, 0x00); /* blk 0: DC=0, EOB */
        buf_push(&b, 0xFF); buf_push(&b, 0xD1); /* WRONG RST1! */
        buf_push(&b, 0x00);
        buf_push(&b, 0xFF); buf_push(&b, 0xD9);
        assert_rejects("64_wrong_rst_marker", b.data, b.len, JPEG_ERR_INVALID_SCAN); buf_free(&b); count++;
    }
    { /* 65: Missing EOI */
        uint8_t s1[2]={1,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0);
        buf_push_sof(&b,0xC0,8,8,8,1,c1_valid); buf_push_sos(&b,1,s1,0,63,0);
        buf_push(&b, 0x00); /* valid block, but missing 0xFF 0xD9 */
        assert_rejects("65_missing_eoi", b.data, b.len, 0); buf_free(&b); count++;
    }
    { /* 66: Marker flood (> 4096 COM markers) */
        Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        for (int i = 0; i < 4200; i++) {
            buf_push(&b, 0xFF); buf_push(&b, 0xFE); buf_push_be16(&b, 2);
        }
        buf_push_sof(&b,0xC0,8,8,8,1,c1_valid);
        assert_rejects("66_marker_flood", b.data, b.len, JPEG_ERR_INVALID_HEADER); buf_free(&b); count++;
    }
    { /* 67: Illegal EOBn (rs = 0x10) in Baseline AC */
        uint8_t s1[2]={1,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0x00); buf_push_dht_single(&b,0x10,0x10);
        buf_push_sof(&b,0xC0,8,8,8,1,c1_valid); buf_push_sos(&b,1,s1,0,63,0);
        buf_push(&b, 0x00); buf_push(&b, 0xFF); buf_push(&b, 0xD9);
        assert_rejects("67_illegal_eobn_baseline", b.data, b.len, JPEG_ERR_CORRUPT_DATA); buf_free(&b); count++;
    }
    { /* 68: Illegal s=2 in Progressive AC refine */
        uint8_t s1[2]={1,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0x00); buf_push_dht_single(&b,0x10,0x00);
        buf_push_sof(&b,0xC2,8,8,8,1,c1_valid);
        buf_push_sos(&b,1,s1,0,0,0x00); buf_push(&b,0x00);
        buf_push_sos(&b,1,s1,1,63,0x01); buf_push(&b,0x00); /* AC first Al=1 */
        buf_push_dht_single(&b,0x10,0x02); /* AC refine sym with s=2 (illegal!) */
        buf_push_sos(&b,1,s1,1,63,0x10); buf_push(&b,0x00);
        buf_push(&b, 0xFF); buf_push(&b, 0xD9);
        assert_rejects("68_prog_ac_refine_s_gt_1", b.data, b.len, JPEG_ERR_CORRUPT_DATA); buf_free(&b); count++;
    }
    { /* 69-70: Progressive workspace too small & output buffer too small */
        uint8_t rgb[16 * 16 * 3];
        gen_pattern_rgb(rgb, 16, 16, 42);
        LjEncOpts op = { 85, 1, JPEG_SUBSAMPLE_420, 1, 1, 0, 0, 0 };
        size_t jlen = 0;
        uint8_t *jpg = lj_encode(rgb, 16, 16, &op, &jlen);
        JpegWorkspace *work = (JpegWorkspace *)malloc(sizeof(JpegWorkspace));
        JpegInfo info;
        size_t wr = 99;
        uint8_t out[16 * 16 * 3];
        int16_t tiny_prog[16];
        int32_t rc1 = rhn_jpeg_decode_rgb(jpg, jlen, work, tiny_prog, 16, out, sizeof(out), &info, &wr);
        CHECK(rc1 == JPEG_ERR_WORKSPACE_TOO_SMALL && wr == 0,
              "69_prog_ws_too_small: expected -11 got %d", rc1);
        size_t need = rhn_jpeg_progressive_workspace_i16_len(16, 16, 3);
        int16_t *full_prog = (int16_t *)malloc(need * sizeof(int16_t));
        int32_t rc2 = rhn_jpeg_decode_rgb(jpg, jlen, work, full_prog, need, out, sizeof(out) - 1, &info, &wr);
        CHECK(rc2 == JPEG_ERR_OUTPUT_TOO_SMALL && wr == 0,
              "70_out_too_small: expected -10 got %d", rc2);
        free(full_prog);
        free(work);
        free(jpg);
        count += 2;
    }

    /* 71-76: Multi-scan sequential coverage, progressive DC-before-AC, trailing/inter-scan marker hardening */
    { /* 71: Duplicate component scan in multi-scan sequential SOF0 */
        uint8_t c3[9]={1,0x11,0,2,0x11,0,3,0x11,0};
        uint8_t sy[2]={1,0};
        Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0);
        buf_push_sof(&b,0xC0,8,8,8,3,c3);
        buf_push_sos(&b,1,sy,0,63,0); buf_push(&b,0x00);
        buf_push_sos(&b,1,sy,0,63,0); buf_push(&b,0x00);
        buf_push(&b,0xFF); buf_push(&b,0xD9);
        assert_rejects("71_seq_dup_comp_scan", b.data, b.len, JPEG_ERR_INVALID_SCAN); buf_free(&b); count++;
    }
    { /* 72: Missing component scan at EOI in multi-scan sequential SOF0 */
        uint8_t c3[9]={1,0x11,0,2,0x11,0,3,0x11,0};
        uint8_t sy[2]={1,0};
        Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0);
        buf_push_sof(&b,0xC0,8,8,8,3,c3);
        buf_push_sos(&b,1,sy,0,63,0); buf_push(&b,0x00);
        buf_push(&b,0xFF); buf_push(&b,0xD9);
        assert_rejects("72_seq_missing_comp_scan", b.data, b.len, JPEG_ERR_INVALID_SCAN); buf_free(&b); count++;
    }
    { /* 73: Progressive SOF2 AC scan before first DC scan (ITU-T T.81 §G.1.1.1.1) */
        uint8_t s1[2]={1,0};
        Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0);
        buf_push_sof(&b,0xC2,8,8,8,1,c1_valid);
        buf_push_sos(&b,1,s1,1,63,0); buf_push(&b,0x00);
        buf_push(&b,0xFF); buf_push(&b,0xD9);
        assert_rejects("73_prog_ac_before_dc", b.data, b.len, JPEG_ERR_INVALID_SCAN); buf_free(&b); count++;
    }
    { /* 74: Progressive SOF2 missing Cb/Cr DC scans at EOI */
        uint8_t c3[9]={1,0x11,0,2,0x11,0,3,0x11,0};
        uint8_t sy[2]={1,0};
        Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0);
        buf_push_sof(&b,0xC2,8,8,8,3,c3);
        buf_push_sos(&b,1,sy,0,0,0); buf_push(&b,0x00);
        buf_push(&b,0xFF); buf_push(&b,0xD9);
        assert_rejects("74_prog_missing_dc_eoi", b.data, b.len, JPEG_ERR_INVALID_SCAN); buf_free(&b); count++;
    }
    { /* 75: Trailing malformed DQT after single-scan Baseline before EOI */
        uint8_t s1[2]={1,0};
        Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0);
        buf_push_sof(&b,0xC0,8,8,8,1,c1_valid);
        buf_push_sos(&b,1,s1,0,63,0); buf_push(&b,0x00);
        buf_push_dqt8(&b,0,0); /* invalid zero quantizer after scan! */
        buf_push(&b,0xFF); buf_push(&b,0xD9);
        assert_rejects("75_trailing_bad_dqt", b.data, b.len, JPEG_ERR_INVALID_DQT); buf_free(&b); count++;
    }
    { /* 76: Inter-scan malformed DAC (L > U: 0x12 => L=2, U=1) rejected */
        uint8_t c3[9]={1,0x11,0,2,0x11,0,3,0x11,0};
        uint8_t sy[2]={1,0};
        Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0);
        buf_push_sof(&b,0xC2,8,8,8,3,c3);
        buf_push_sos(&b,1,sy,0,0,0); buf_push(&b,0x00);
        buf_push(&b,0xFF); buf_push(&b,0xCC); buf_push_be16(&b,4); buf_push(&b,0x00); buf_push(&b,0x12);
        buf_push(&b,0xFF); buf_push(&b,0xD9);
        assert_rejects("76_inter_scan_bad_dac_l_gt_u", b.data, b.len, JPEG_ERR_INVALID_HEADER); buf_free(&b); count++;
    }
    { /* 77: Malformed DAC AC Kx == 0 */
        Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push(&b,0xFF); buf_push(&b,0xCC); buf_push_be16(&b,4); buf_push(&b,0x10); buf_push(&b,0x00);
        buf_push_sof(&b,0xC9,8,8,8,1,c1_valid);
        assert_rejects("77_dac_kx_zero", b.data, b.len, JPEG_ERR_INVALID_HEADER); buf_free(&b); count++;
    }
    { /* 78: Malformed DAC AC Kx == 64 */
        Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push(&b,0xFF); buf_push(&b,0xCC); buf_push_be16(&b,4); buf_push(&b,0x10); buf_push(&b,64);
        buf_push_sof(&b,0xC9,8,8,8,1,c1_valid);
        assert_rejects("78_dac_kx_64", b.data, b.len, JPEG_ERR_INVALID_HEADER); buf_free(&b); count++;
    }
    { /* 79: Malformed DAC odd length */
        Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push(&b,0xFF); buf_push(&b,0xCC); buf_push_be16(&b,5); buf_push(&b,0x00); buf_push(&b,0x10); buf_push(&b,0x00);
        buf_push_sof(&b,0xC9,8,8,8,1,c1_valid);
        assert_rejects("79_dac_odd_len", b.data, b.len, JPEG_ERR_INVALID_HEADER); buf_free(&b); count++;
    }
    { /* 80: 4-component Adobe APP14 transform=1 (invalid for 4-comp) rejected */
        uint8_t c4[12]={1,0x11,0,2,0x11,0,3,0x11,0,4,0x11,0};
        uint8_t s4[8]={1,0,2,0,3,0,4,0};
        Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push(&b,0xFF); buf_push(&b,0xEE); buf_push_be16(&b,14);
        buf_push_bytes(&b,(const uint8_t *)"Adobe",5);
        buf_push_be16(&b,100); buf_push_be16(&b,0); buf_push_be16(&b,0); buf_push(&b,1); /* transform=1! */
        buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0);
        buf_push_sof(&b,0xC0,8,8,8,4,c4);
        buf_push_sos(&b,4,s4,0,63,0);
        buf_push(&b,0x00); buf_push(&b,0xFF); buf_push(&b,0xD9);
        assert_rejects("80_4comp_app14_transform1", b.data, b.len, JPEG_ERR_UNSUPPORTED); buf_free(&b); count++;
    }
    { /* 81: Inter-scan DHP marker rejected as unsupported */
        uint8_t c3[9]={1,0x11,0,2,0x11,0,3,0x11,0};
        uint8_t sy[2]={1,0};
        Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0);
        buf_push_sof(&b,0xC2,8,8,8,3,c3);
        buf_push_sos(&b,1,sy,0,0,0); buf_push(&b,0x00);
        buf_push(&b,0xFF); buf_push(&b,0xDE); buf_push_be16(&b,4); buf_push(&b,0); buf_push(&b,0);
        buf_push(&b,0xFF); buf_push(&b,0xD9);
        assert_rejects("81_inter_scan_dhp", b.data, b.len, JPEG_ERR_UNSUPPORTED); buf_free(&b); count++;
    }

    printf("   -> Verified %d adversarial / CVE payloads.\n", count);
}

/* ============================================================================
 * 3b. Conformance Regressions (Inter-Scan DQT Latching, Late DQT, JFIF Precedence)
 * ============================================================================ */

static void test_conformance_regressions(void) {
    printf("[3b/10] Running ITU-T T.81 conformance regressions (inter-scan DQT latch, late DQT, JFIF precedence)...\n");
    JpegWorkspace *work = (JpegWorkspace *)malloc(sizeof(JpegWorkspace));
    int16_t prog[1024];

    /* Helper DHT with DC symbols {0 (code 0, len 1), 6 (code 10, len 2)} and AC {0 (code 0, len 1)} */
    const uint8_t dht_dc_0_6[] = {
        0xFF, 0xC4, 0x00, 0x15, 0x00,
        1, 1, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0, 6
    };
    const uint8_t c3_same_tq[9] = { 1, 0x11, 0,  2, 0x11, 0,  3, 0x11, 0 };
    const uint8_t c3_split_tq[9] = { 1, 0x11, 0,  2, 0x11, 1,  3, 0x11, 1 };
    const uint8_t sy[2] = { 1, 0x00 };
    const uint8_t scb[2] = { 2, 0x00 };
    const uint8_t scr[2] = { 3, 0x00 };

    /* 1. Inter-scan DQT latch: redefining DQT0 between Scan Y (q=1) and Scan Cb/Cr (q=64) must latch q=1 for Y */
    {
        Buf b; buf_init(&b);
        buf_push(&b, 0xFF); buf_push(&b, 0xD8);
        buf_push_dqt8(&b, 0, 1); /* Y uses q=1 */
        buf_push_bytes(&b, dht_dc_0_6, sizeof(dht_dc_0_6));
        buf_push_dht_single(&b, 0x10, 0x00);
        buf_push_sof(&b, 0xC0, 8, 8, 8, 3, c3_same_tq);
        /* Scan Y: DC cat=6 (code 10), val=40 (101000), AC EOB (0) -> 10_101000_0 = 0xA8 0x7F */
        buf_push_sos(&b, 1, sy, 0, 63, 0);
        buf_push(&b, 0xA8); buf_push(&b, 0x7F);
        /* Redefine DQT0 to q=64 before Cb/Cr */
        buf_push_dqt8(&b, 0, 64);
        buf_push_sos(&b, 1, scb, 0, 63, 0); buf_push(&b, 0x00);
        buf_push_sos(&b, 1, scr, 0, 63, 0); buf_push(&b, 0x00);
        buf_push(&b, 0xFF); buf_push(&b, 0xD9);

        uint32_t lw = 0, lh = 0; long lwarn = 0;
        uint8_t *ref = lj_decode_rgb(b.data, b.len, 1, &lw, &lh, &lwarn);
        CHECK(ref != NULL && lw == 8 && lh == 8, "inter-scan DQT latch: libjpeg decode");
        uint8_t got[8 * 8 * 3];
        JpegInfo info; size_t wr = 0;
        int32_t rc = rhn_jpeg_decode_rgb(b.data, b.len, work, prog, 1024, got, sizeof(got), &info, &wr);
        CHECK(rc == JPEG_ERR_OK && wr == sizeof(got), "inter-scan DQT latch: rhn decode rc=%d", rc);
        if (ref && rc == JPEG_ERR_OK) {
            int md = 999; double psnr = 0.0;
            compare_images(ref, got, sizeof(got), &md, &psnr);
            CHECK(md == 0, "inter-scan DQT latch mismatch md=%d (got Y=%u ref Y=%u)", md, got[0], ref[0]);
        }
        free(ref);
        buf_free(&b);
    }

    /* 2. Late DQT1 defined only before Scan Cb (after Scan Y) must succeed */
    {
        Buf b; buf_init(&b);
        buf_push(&b, 0xFF); buf_push(&b, 0xD8);
        buf_push_dqt8(&b, 0, 8); /* Only DQT0 defined before first SOS */
        buf_push_bytes(&b, dht_dc_0_6, sizeof(dht_dc_0_6));
        buf_push_dht_single(&b, 0x10, 0x00);
        buf_push_sof(&b, 0xC0, 8, 8, 8, 3, c3_split_tq);
        buf_push_sos(&b, 1, sy, 0, 63, 0); buf_push(&b, 0xA8); buf_push(&b, 0x7F);
        buf_push_dqt8(&b, 1, 16); /* Late DQT1 right before Cb scan */
        buf_push_sos(&b, 1, scb, 0, 63, 0); buf_push(&b, 0x00);
        buf_push_sos(&b, 1, scr, 0, 63, 0); buf_push(&b, 0x00);
        buf_push(&b, 0xFF); buf_push(&b, 0xD9);

        uint32_t lw = 0, lh = 0; long lwarn = 0;
        uint8_t *ref = lj_decode_rgb(b.data, b.len, 1, &lw, &lh, &lwarn);
        CHECK(ref != NULL && lw == 8 && lh == 8, "late DQT: libjpeg decode");
        uint8_t got[8 * 8 * 3];
        JpegInfo info; size_t wr = 0;
        int32_t rc = rhn_jpeg_decode_rgb(b.data, b.len, work, prog, 1024, got, sizeof(got), &info, &wr);
        CHECK(rc == JPEG_ERR_OK && wr == sizeof(got), "late DQT: rhn decode rc=%d", rc);
        if (ref && rc == JPEG_ERR_OK) {
            int md = 999; double psnr = 0.0;
            compare_images(ref, got, sizeof(got), &md, &psnr);
            CHECK(md == 0, "late DQT mismatch md=%d", md);
        }
        free(ref);
        buf_free(&b);
    }

    /* 3. JFIF APP0 takes precedence over Adobe APP14 transform=0 and 'R','G','B' IDs */
    {
        const uint8_t app0_jfif[] = {
            0xFF, 0xE0, 0x00, 0x10, 'J','F','I','F',0, 1, 1, 0, 0, 1, 0, 1, 0, 0
        };
        const uint8_t app14_rgb[] = {
            0xFF, 0xEE, 0x00, 0x0E, 'A','d','o','b','e', 0, 100, 0, 0, 0, 0, 0
        };
        const uint8_t c3_rgb_ids[9] = { 'R', 0x11, 0,  'G', 0x11, 0,  'B', 0x11, 0 };
        const uint8_t s_rgb[6] = { 'R', 0,  'G', 0,  'B', 0 };
        Buf b; buf_init(&b);
        buf_push(&b, 0xFF); buf_push(&b, 0xD8);
        buf_push_bytes(&b, app0_jfif, sizeof(app0_jfif));
        buf_push_bytes(&b, app14_rgb, sizeof(app14_rgb));
        buf_push_dqt8(&b, 0, 8);
        buf_push_bytes(&b, dht_dc_0_6, sizeof(dht_dc_0_6));
        buf_push_dht_single(&b, 0x10, 0x00);
        buf_push_sof(&b, 0xC0, 8, 8, 8, 3, c3_rgb_ids);
        /* Y=cat6 val=40 (+320), Cb=0, Cr=cat6 val=40 (+320) -> visually distinct in YCbCr vs RGB */
        buf_push_sos(&b, 3, s_rgb, 0, 63, 0);
        /* bits: [10 101000 0] [0 0] [10 101000 0] = 10101000 00010101 00001111 = 0xA8 0x15 0x0F */
        buf_push(&b, 0xA8); buf_push(&b, 0x15); buf_push(&b, 0x0F);
        buf_push(&b, 0xFF); buf_push(&b, 0xD9);

        JpegInfo pinfo;
        CHECK(rhn_jpeg_probe(b.data, b.len, &pinfo) == JPEG_ERR_OK &&
              pinfo.colorspace == JPEG_COLORSPACE_YCBCR,
              "JFIF precedence: probe expected YCBCR when JFIF+Adobe present, got %u", pinfo.colorspace);
        uint32_t lw = 0, lh = 0; long lwarn = 0;
        uint8_t *ref = lj_decode_rgb(b.data, b.len, 1, &lw, &lh, &lwarn);
        uint8_t got[8 * 8 * 3];
        JpegInfo dinfo; size_t wr = 0;
        int32_t rc = rhn_jpeg_decode_rgb(b.data, b.len, work, NULL, 0, got, sizeof(got), &dinfo, &wr);
        CHECK(rc == JPEG_ERR_OK && dinfo.colorspace == JPEG_COLORSPACE_YCBCR, "JFIF precedence: decode rc=%d cs=%u", rc, dinfo.colorspace);
        if (ref && rc == JPEG_ERR_OK) {
            int md = 999; double psnr = 0.0;
            compare_images(ref, got, sizeof(got), &md, &psnr);
            CHECK(md == 0, "JFIF precedence mismatch md=%d", md);
        }
        free(ref);
        buf_free(&b);
    }

    free(work);
}

/* ============================================================================
 * 4. PROT_NONE mmap Guard-Page Prefix Truncation & Output Boundary Tests
 * ============================================================================ */

static void test_guard_page_truncations(void) {
    printf("[4/10] Running PROT_NONE mmap guard-page prefix-truncation & output-boundary tests...\n");
    long pg = sysconf(_SC_PAGESIZE);
    if (pg <= 0) pg = 4096;
    size_t pagesz = (size_t)pg;

    /* Allocate 2 pages: page 0 RW, page 1 PROT_NONE */
    uint8_t *region = (uint8_t *)mmap(NULL, pagesz * 2, PROT_READ | PROT_WRITE,
                                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(region != MAP_FAILED, "mmap failed");
    if (region == MAP_FAILED) return;
    CHECK(mprotect(region + pagesz, pagesz, PROT_NONE) == 0, "mprotect PROT_NONE failed");

    uint8_t src_rgb[23 * 19 * 3];
    gen_pattern_rgb(src_rgb, 23, 19, 31415);

    const LjEncOpts cases[3] = {
        { 80, 1, JPEG_SUBSAMPLE_420, 0, 1, 0, 0, 0 },
        { 80, 1, JPEG_SUBSAMPLE_420, 0, 0, 2, 0, 0 },
        { 80, 1, JPEG_SUBSAMPLE_420, 1, 1, 2, 0, 0 }
    };

    JpegWorkspace *work = (JpegWorkspace *)malloc(sizeof(JpegWorkspace));
    size_t prog_len = rhn_jpeg_progressive_workspace_i16_len(23, 19, 3);
    int16_t *prog_buf = (int16_t *)malloc(prog_len * sizeof(int16_t));
    size_t out_len = 23u * 19u * 3u;

    /* Place output buffer flush against PROT_NONE page too! */
    uint8_t *out_region = (uint8_t *)mmap(NULL, pagesz * 2, PROT_READ | PROT_WRITE,
                                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(out_region != MAP_FAILED && mprotect(out_region + pagesz, pagesz, PROT_NONE) == 0,
          "output guard mmap failed");
    uint8_t *out_flush = out_region + pagesz - out_len;

    for (int ci = 0; ci < 3; ci++) {
        size_t jlen = 0;
        uint8_t *jpg = lj_encode(src_rgb, 23, 19, &cases[ci], &jlen);
        CHECK(jpg != NULL && jlen <= pagesz, "guard case %d len=%zu", ci, jlen);
        if (!jpg || jlen > pagesz) { free(jpg); continue; }

        /* Test EVERY single prefix length 0 .. jlen-1 flush against PROT_NONE! */
        for (size_t k = 0; k < jlen; k++) {
            uint8_t *p = region + pagesz - k;
            if (k > 0) memcpy(p, jpg, k);
            JpegInfo info;
            size_t wr = 0;
            (void)rhn_jpeg_probe(p, k, &info);
            int32_t rc = rhn_jpeg_decode_rgb(p, k, work, prog_buf, prog_len,
                                             out_flush, out_len, &info, &wr);
            if (rc == JPEG_ERR_OK) {
                /* Only possible if JPEG had trailing bytes after EOI, which libjpeg doesn't emit */
                CHECK(false, "guard case %d prefix %zu/%zu unexpectedly succeeded!", ci, k, jlen);
            }
        }
        /* Full buffer flush against PROT_NONE MUST succeed cleanly! */
        uint8_t *p_full = region + pagesz - jlen;
        memcpy(p_full, jpg, jlen);
        JpegInfo info;
        size_t wr = 0;
        int32_t rc_full = rhn_jpeg_decode_rgb(p_full, jlen, work, prog_buf, prog_len,
                                              out_flush, out_len, &info, &wr);
        CHECK(rc_full == JPEG_ERR_OK && wr == out_len,
              "guard case %d full decode failed rc=%d", ci, rc_full);
        free(jpg);
    }

    free(prog_buf);
    free(work);
    munmap(out_region, pagesz * 2);
    munmap(region, pagesz * 2);
}

/* ============================================================================
 * 5. --checked-exports C Boundary Contract Verification
 * ============================================================================ */

static void test_checked_exports(void) {
    printf("[5/10] Running --checked-exports boundary contract tests...\n");
    uint8_t rgb[16 * 16 * 3];
    gen_pattern_rgb(rgb, 16, 16, 777);

    uint8_t enc[8192];
    size_t enc_len = 0;
    int32_t res = 0;

    /* Valid checked encode */
    rhenium_checked_status_t st = rhn_jpeg_encode_rgb_checked(
        rgb, sizeof(rgb), 16, 16, 85, JPEG_SUBSAMPLE_420, enc, sizeof(enc), &enc_len, &res
    );
    CHECK(st == RHENIUM_CHECKED_OK && res == JPEG_ERR_OK && enc_len > 20,
          "checked encode ok st=%d res=%d", (int)st, res);

    /* NULL pointer with non-zero len */
    st = rhn_jpeg_encode_rgb_checked(
        NULL, sizeof(rgb), 16, 16, 85, JPEG_SUBSAMPLE_420, enc, sizeof(enc), &enc_len, &res
    );
    CHECK(st == RHENIUM_CHECKED_ERR_NULL_POINTER, "checked encode NULL src st=%d", (int)st);

    /* Overlapping src and dst */
    st = rhn_jpeg_encode_rgb_checked(
        enc, sizeof(rgb), 16, 16, 85, JPEG_SUBSAMPLE_420, enc + 16, 4096, &enc_len, &res
    );
    CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP, "checked encode overlap st=%d", (int)st);

    /* Checked probe */
    JpegInfo info;
    st = rhn_jpeg_probe_checked(enc, enc_len, &info, &res);
    CHECK(st == RHENIUM_CHECKED_OK && res == JPEG_ERR_OK && info.width == 16 && info.height == 16,
          "checked probe ok st=%d res=%d", (int)st, res);
    st = rhn_jpeg_probe_checked(NULL, 10, &info, &res);
    CHECK(st == RHENIUM_CHECKED_ERR_NULL_POINTER, "checked probe NULL src st=%d", (int)st);
    st = rhn_jpeg_probe_checked(enc, enc_len, NULL, &res);
    CHECK(st == RHENIUM_CHECKED_ERR_NULL_POINTER, "checked probe NULL info st=%d", (int)st);

    /* Checked decode */
    JpegWorkspace *work = (JpegWorkspace *)malloc(sizeof(JpegWorkspace));
    uint8_t dec[16 * 16 * 4];
    size_t wr = 0;
    st = rhn_jpeg_decode_rgb_checked(enc, enc_len, work, NULL, 0, dec, 16 * 16 * 3, &info, &wr, &res);
    CHECK(st == RHENIUM_CHECKED_OK && res == JPEG_ERR_OK && wr == 16 * 16 * 3,
          "checked decode_rgb ok st=%d res=%d", (int)st, res);
    st = rhn_jpeg_decode_rgba_checked(enc, enc_len, work, NULL, 0, dec, 16 * 16 * 4, &info, &wr, &res);
    CHECK(st == RHENIUM_CHECKED_OK && res == JPEG_ERR_OK && wr == 16 * 16 * 4,
          "checked decode_rgba ok st=%d res=%d", (int)st, res);
    st = rhn_jpeg_decode_rgb_ex_checked(enc, enc_len, work, NULL, 0, JPEG_FLAG_BOX_UPSAMPLE,
                                        dec, 16 * 16 * 3, &info, &wr, &res);
    CHECK(st == RHENIUM_CHECKED_OK && res == JPEG_ERR_OK, "checked decode_rgb_ex ok");
    st = rhn_jpeg_decode_rgba_ex_checked(enc, enc_len, work, NULL, 0, JPEG_FLAG_BOX_UPSAMPLE,
                                         dec, 16 * 16 * 4, &info, &wr, &res);
    CHECK(st == RHENIUM_CHECKED_OK && res == JPEG_ERR_OK, "checked decode_rgba_ex ok");
    /* Overlapping src and dst in decode */
    st = rhn_jpeg_decode_rgb_checked(enc, enc_len, work, NULL, 0, enc, 16 * 16 * 3, &info, &wr, &res);
    CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP, "checked decode overlap st=%d", (int)st);
    st = rhn_jpeg_decode_rgb_checked(enc, enc_len, NULL, NULL, 0, dec, 16 * 16 * 3, &info, &wr, &res);
    CHECK(st == RHENIUM_CHECKED_ERR_NULL_POINTER, "checked decode NULL work st=%d", (int)st);

    /* Checked 16-bit exports: normal, NULL, overlap, and misaligned dst16 */
    uint16_t dec16[16 * 16 * 4 + 2];
    st = rhn_jpeg_decode_rgb16_checked(enc, enc_len, work, NULL, 0, dec16, 16 * 16 * 3, &info, &wr, &res);
    CHECK(st == RHENIUM_CHECKED_OK && res == JPEG_ERR_OK && wr == 16 * 16 * 3, "checked decode_rgb16 ok");
    st = rhn_jpeg_decode_rgba16_checked(enc, enc_len, work, NULL, 0, dec16, 16 * 16 * 4, &info, &wr, &res);
    CHECK(st == RHENIUM_CHECKED_OK && res == JPEG_ERR_OK && wr == 16 * 16 * 4, "checked decode_rgba16 ok");
    st = rhn_jpeg_decode_rgb16_ex_checked(enc, enc_len, work, NULL, 0, JPEG_FLAG_BOX_UPSAMPLE, dec16, 16 * 16 * 3, &info, &wr, &res);
    CHECK(st == RHENIUM_CHECKED_OK && res == JPEG_ERR_OK, "checked decode_rgb16_ex ok");
    st = rhn_jpeg_decode_rgba16_ex_checked(enc, enc_len, work, NULL, 0, JPEG_FLAG_NATIVE_12BIT, dec16, 16 * 16 * 4, &info, &wr, &res);
    CHECK(st == RHENIUM_CHECKED_OK && res == JPEG_ERR_OK, "checked decode_rgba16_ex ok");
    st = rhn_jpeg_decode_rgb16_checked(enc, enc_len, NULL, NULL, 0, dec16, 16 * 16 * 3, &info, &wr, &res);
    CHECK(st == RHENIUM_CHECKED_ERR_NULL_POINTER, "checked decode_rgb16 NULL work st=%d", (int)st);
    st = rhn_jpeg_decode_rgba16_checked(NULL, enc_len, work, NULL, 0, dec16, 16 * 16 * 4, &info, &wr, &res);
    CHECK(st == RHENIUM_CHECKED_ERR_NULL_POINTER, "checked decode_rgba16 NULL src st=%d", (int)st);
    /* Overlap between src and dst16 */
    memcpy(dec16, enc, enc_len);
    st = rhn_jpeg_decode_rgb16_ex_checked((const uint8_t *)dec16, enc_len, work, NULL, 0, 0, dec16, 16 * 16 * 3, &info, &wr, &res);
    CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP, "checked decode_rgb16_ex overlap st=%d", (int)st);
    /* Misaligned uint16_t* destination pointer */
    uint16_t *misaligned16 = (uint16_t *)(uintptr_t)((uintptr_t)dec16 + 1u);
    st = rhn_jpeg_decode_rgba16_ex_checked(enc, enc_len, work, NULL, 0, 0, misaligned16, 16 * 16 * 4, &info, &wr, &res);
    CHECK(st == RHENIUM_CHECKED_ERR_MISALIGNED, "checked decode_rgba16_ex misaligned st=%d", (int)st);

    /* Checked helpers */
    size_t sz = 0;
    st = rhn_jpeg_progressive_workspace_i16_len_checked(100, 73, 3, &sz);
    CHECK(st == RHENIUM_CHECKED_OK && sz > 0, "checked prog_ws_len ok");
    st = rhn_jpeg_max_encoded_size_checked(100, 73, JPEG_SUBSAMPLE_420, &sz);
    CHECK(st == RHENIUM_CHECKED_OK && sz > 0, "checked max_encoded_size ok");

    free(work);
}

/* ============================================================================
 * 6. Real ffmpeg Subprocess Differential Test (Baseline MJPEG)
 * ============================================================================ */

static void test_ffmpeg_differential(void) {
    printf("[6/10] Running real ffmpeg-generated Baseline JPEG differential tests...\n");
    const struct {
        const char *name;
        const char *cmd;
        uint32_t w, h;
        uint8_t expect_prog;
    } cases[] = {
        {
            "ffmpeg_base_420_100x74",
            "ffmpeg -v error -f lavfi -i testsrc2=size=100x74:rate=1 -frames:v 1 -pix_fmt yuvj420p -q:v 4 -f image2pipe -vcodec mjpeg -",
            100, 74, 0
        },
        {
            "ffmpeg_base_422_98x64",
            "ffmpeg -v error -f lavfi -i testsrc2=size=98x64:rate=1 -frames:v 1 -pix_fmt yuvj422p -q:v 4 -f image2pipe -vcodec mjpeg -",
            98, 64, 0
        },
        {
            "ffmpeg_base_444_64x48_1x2_mcu",
            "ffmpeg -v error -f lavfi -i smptebars=size=64x48:rate=1 -frames:v 1 -pix_fmt yuvj444p -q:v 3 -f image2pipe -vcodec mjpeg -",
            64, 48, 0
        },
        {
            "ffmpeg_base_gray_70x52",
            "ffmpeg -v error -f lavfi -i testsrc2=size=70x52:rate=1 -frames:v 1 -pix_fmt gray -q:v 4 -f image2pipe -vcodec mjpeg -",
            70, 52, 0
        }
    };

    JpegWorkspace *work = (JpegWorkspace *)malloc(sizeof(JpegWorkspace));
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        FILE *fp = popen(cases[i].cmd, "r");
        CHECK(fp != NULL, "%s: popen(ffmpeg) failed", cases[i].name);
        if (!fp) { continue; }
        Buf b; buf_init(&b);
        uint8_t chunk[4096];
        size_t nr;
        while ((nr = fread(chunk, 1, sizeof(chunk), fp)) > 0) {
            buf_push_bytes(&b, chunk, nr);
        }
        int status = pclose(fp);
        CHECK(status == 0 && b.len >= 20, "%s: ffmpeg exited %d len=%zu", cases[i].name, status, b.len);
        if (status != 0 || b.len < 20) {
            buf_free(&b);
            continue;
        }

        /* Test both fancy and box upsampling + 0x00 vs 0xFF pre-fill unwritten-pixel check */
        for (int fancy = 0; fancy <= 1; fancy++) {
            uint32_t ref_w = 0, ref_h = 0;
            long ref_warn = 0;
            uint8_t *ref_rgb = lj_decode_rgb(b.data, b.len, fancy, &ref_w, &ref_h, &ref_warn);
            CHECK(ref_rgb != NULL && ref_w == cases[i].w && ref_h == cases[i].h,
                  "%s (fancy=%d): libjpeg decode failed (%ux%u vs expected %ux%u)",
                  cases[i].name, fancy, ref_w, ref_h, cases[i].w, cases[i].h);

            if (ref_rgb && ref_w == cases[i].w && ref_h == cases[i].h) {
                size_t rgb_len = (size_t)ref_w * (size_t)ref_h * 3u;
                uint8_t *got_00 = (uint8_t *)malloc(rgb_len);
                uint8_t *got_ff = (uint8_t *)malloc(rgb_len);
                memset(got_00, 0x00, rgb_len);
                memset(got_ff, 0xFF, rgb_len);
                JpegInfo info;
                size_t wr0 = 0, wr1 = 0;
                uint32_t flags = fancy ? JPEG_FLAG_FANCY_UPSAMPLE : JPEG_FLAG_BOX_UPSAMPLE;
                int32_t rc0 = rhn_jpeg_decode_rgb_ex(b.data, b.len, work, NULL, 0, flags, got_00, rgb_len, &info, &wr0);
                int32_t rc1 = rhn_jpeg_decode_rgb_ex(b.data, b.len, work, NULL, 0, flags, got_ff, rgb_len, &info, &wr1);
                CHECK(rc0 == JPEG_ERR_OK && rc1 == JPEG_ERR_OK && wr0 == rgb_len && wr1 == rgb_len &&
                      info.is_progressive == cases[i].expect_prog,
                      "%s (fancy=%d): rhn decode failed rc0=%d rc1=%d", cases[i].name, fancy, rc0, rc1);
                CHECK(memcmp(got_00, got_ff, rgb_len) == 0,
                      "%s (fancy=%d): 0x00 vs 0xFF pre-fill mismatch (unwritten pixels)",
                      cases[i].name, fancy);
                if (rc0 == JPEG_ERR_OK) {
                    int md = 999;
                    double psnr = 0.0;
                    compare_images(ref_rgb, got_00, rgb_len, &md, &psnr);
                    CHECK(md == 0, "%s (fancy=%d): max_diff=%d != 0 vs libjpeg (PSNR=%.2f dB)",
                          cases[i].name, fancy, md, psnr);
                }
                free(got_ff);
                free(got_00);
            }
            free(ref_rgb);
        }
        buf_free(&b);
    }
    free(work);
}

/* ============================================================================
 * Helper: Decode JPEG bytes via host `ffmpeg` subprocess (`rgb24` or `rgb48le`)
 * ============================================================================ */

static uint8_t *ffmpeg_decode_jpeg(const uint8_t *jpg, size_t jpg_len,
                                   const char *pix_fmt, size_t expected_bytes) {
    char tmppath[] = "/tmp/rhn_jpeg_test_XXXXXX";
    int fd = mkstemp(tmppath);
    if (fd < 0) { return NULL; }
    size_t woff = 0;
    while (woff < jpg_len) {
        ssize_t n = write(fd, jpg + woff, jpg_len - woff);
        if (n <= 0) { close(fd); unlink(tmppath); return NULL; }
        woff += (size_t)n;
    }
    close(fd);

    char cmd[512];
    snprintf(cmd, sizeof(cmd),
             "ffmpeg -v error -f mjpeg -i %s -pix_fmt %s -f rawvideo -",
             tmppath, pix_fmt);
    FILE *fp = popen(cmd, "r");
    if (!fp) { unlink(tmppath); return NULL; }
    uint8_t *out = (uint8_t *)malloc(expected_bytes + 64);
    size_t got = 0;
    while (got < expected_bytes) {
        size_t nr = fread(out + got, 1, expected_bytes - got, fp);
        if (nr == 0) { break; }
        got += nr;
    }
    int status = pclose(fp);
    unlink(tmppath);
    if (status != 0 || got != expected_bytes) {
        free(out);
        return NULL;
    }
    return out;
}

/* ============================================================================
 * 7. CMYK & YCCK 4-Component JPEG Differential Suite (vs libjpeg.so.62 + ffmpeg)
 * ============================================================================ */

static void gen_pattern_cmyk(uint8_t *buf, uint32_t w, uint32_t h, uint32_t seed) {
    uint32_t st = seed * 2246822519u + 31u;
    for (uint32_t y = 0; y < h; y++) {
        for (uint32_t x = 0; x < w; x++) {
            st = st * 1664525u + 1013904223u;
            size_t o = ((size_t)y * (size_t)w + (size_t)x) * 4u;
            buf[o + 0] = (uint8_t)((x * 255u / (w > 1 ? w - 1 : 1) + ((st >> 24) & 15u)) & 0xFFu);
            buf[o + 1] = (uint8_t)((y * 255u / (h > 1 ? h - 1 : 1) + ((st >> 16) & 15u)) & 0xFFu);
            buf[o + 2] = (uint8_t)(((x + y) * 127u / (w + h) + 64u) & 0xFFu);
            buf[o + 3] = (uint8_t)(255u - ((x * 160u) / (w > 0 ? w : 1)) - (((x ^ y) & 15u) * 2u));
        }
    }
}

static void test_cmyk_ycck_suite(void) {
    printf("[7/10] Running CMYK & YCCK 4-component JPEG differential suite (SOF0/SOF1/SOF2 vs libjpeg & ffmpeg)...\n");
    const struct {
        const char *name;
        uint32_t w, h;
        int jpeg_cs; /* 4=CMYK, 5=YCCK */
        int sub;
        int quality;
        int force_base;
        int prog;
        int write_adobe;
        uint8_t expect_cs;
    } cases[] = {
        { "cmyk_sof0_4444_64x48",       64, 48, 4, JPEG_SUBSAMPLE_444, 88, 1, 0, 1, JPEG_COLORSPACE_CMYK },
        { "cmyk_sof0_4224_33x35",       33, 35, 4, JPEG_SUBSAMPLE_422, 85, 1, 0, 1, JPEG_COLORSPACE_CMYK },
        { "cmyk_sof0_4404_33x35",       33, 35, 4, JPEG_SUBSAMPLE_440, 85, 1, 0, 1, JPEG_COLORSPACE_CMYK },
        { "cmyk_sof0_4204_33x35",       33, 35, 4, JPEG_SUBSAMPLE_420, 85, 1, 0, 1, JPEG_COLORSPACE_CMYK },
        { "cmyk_sof0_no_app14_17x19",   17, 19, 4, JPEG_SUBSAMPLE_444, 90, 1, 0, 0, JPEG_COLORSPACE_CMYK },
        { "ycck_sof0_4444_48x32",       48, 32, 5, JPEG_SUBSAMPLE_444, 85, 1, 0, 1, JPEG_COLORSPACE_YCCK },
        { "ycck_sof0_4224_48x32",       48, 32, 5, JPEG_SUBSAMPLE_422, 85, 1, 0, 1, JPEG_COLORSPACE_YCCK },
        { "ycck_sof0_4404_48x32",       48, 32, 5, JPEG_SUBSAMPLE_440, 85, 1, 0, 1, JPEG_COLORSPACE_YCCK },
        { "ycck_sof0_4204_64x48",       64, 48, 5, JPEG_SUBSAMPLE_420, 85, 1, 0, 1, JPEG_COLORSPACE_YCCK },
        { "ycck_sof0_4204_17x19",       17, 19, 5, JPEG_SUBSAMPLE_420, 80, 1, 0, 1, JPEG_COLORSPACE_YCCK },
        { "ycck_sof1_pq1_4204_33x35",   33, 35, 5, JPEG_SUBSAMPLE_420, 12, 0, 0, 1, JPEG_COLORSPACE_YCCK },
        { "ycck_sof2_prog_4204_64x48",  64, 48, 5, JPEG_SUBSAMPLE_420, 85, 1, 1, 1, JPEG_COLORSPACE_YCCK },
        { "cmyk_sof2_prog_4444_33x35",  33, 35, 4, JPEG_SUBSAMPLE_444, 85, 1, 1, 1, JPEG_COLORSPACE_CMYK },
    };

    JpegWorkspace *work = (JpegWorkspace *)malloc(sizeof(JpegWorkspace));
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint32_t w = cases[i].w, h = cases[i].h;
        uint8_t *cmyk = (uint8_t *)malloc((size_t)w * (size_t)h * 4u);
        gen_pattern_cmyk(cmyk, w, h, (uint32_t)(i + 1));
        size_t jlen = 0;
        uint8_t *jpg = lj_encode_ext(cmyk, w, h, 4, cases[i].jpeg_cs, cases[i].sub,
                                     cases[i].quality, cases[i].force_base, cases[i].prog,
                                     0, 0, 0, cases[i].write_adobe, &jlen);
        CHECK(jpg != NULL && jlen > 20, "%s: libjpeg encode failed", cases[i].name);
        if (!jpg) { free(cmyk); continue; }

        JpegInfo pinfo;
        int32_t prc = rhn_jpeg_probe(jpg, jlen, &pinfo);
        CHECK(prc == JPEG_ERR_OK && pinfo.width == w && pinfo.height == h &&
              pinfo.components == 4 && pinfo.colorspace == cases[i].expect_cs,
              "%s: probe failed rc=%d comp=%u cs=%u",
              cases[i].name, prc, pinfo.components, pinfo.colorspace);

        size_t prog_len = cases[i].prog ? rhn_jpeg_progressive_workspace_i16_len(w, h, 4) : 0;
        int16_t *prog_buf = prog_len ? (int16_t *)malloc(prog_len * sizeof(int16_t)) : NULL;

        for (int fancy = 0; fancy <= 1; fancy++) {
            uint32_t rw = 0, rh = 0;
            uint8_t *ref_rgb = lj_decode_cmyk_as_rgb(jpg, jlen, fancy, &rw, &rh);
            CHECK(ref_rgb != NULL && rw == w && rh == h, "%s (fancy=%d): lj_decode_cmyk failed",
                  cases[i].name, fancy);

            size_t rgb_len = (size_t)w * (size_t)h * 3u;
            size_t rgba_len = (size_t)w * (size_t)h * 4u;
            uint8_t *got_00 = (uint8_t *)malloc(rgb_len);
            uint8_t *got_ff = (uint8_t *)malloc(rgb_len);
            uint8_t *got_rgba = (uint8_t *)malloc(rgba_len);
            memset(got_00, 0x00, rgb_len);
            memset(got_ff, 0xFF, rgb_len);
            memset(got_rgba, 0x5A, rgba_len);

            JpegInfo dinfo;
            size_t wr0 = 0, wr1 = 0, wra = 0;
            uint32_t flags = fancy ? JPEG_FLAG_FANCY_UPSAMPLE : JPEG_FLAG_BOX_UPSAMPLE;
            int32_t rc0 = rhn_jpeg_decode_rgb_ex(jpg, jlen, work, prog_buf, prog_len, flags, got_00, rgb_len, &dinfo, &wr0);
            int32_t rc1 = rhn_jpeg_decode_rgb_ex(jpg, jlen, work, prog_buf, prog_len, flags, got_ff, rgb_len, &dinfo, &wr1);
            int32_t rca = rhn_jpeg_decode_rgba_ex(jpg, jlen, work, prog_buf, prog_len, flags, got_rgba, rgba_len, &dinfo, &wra);
            CHECK(rc0 == JPEG_ERR_OK && rc1 == JPEG_ERR_OK && rca == JPEG_ERR_OK &&
                  wr0 == rgb_len && wr1 == rgb_len && wra == rgba_len,
                  "%s (fancy=%d): decode failed rc0=%d rc1=%d rca=%d", cases[i].name, fancy, rc0, rc1, rca);
            CHECK(memcmp(got_00, got_ff, rgb_len) == 0,
                  "%s (fancy=%d): 0x00 vs 0xFF pre-fill mismatch", cases[i].name, fancy);
            int alpha_ok = 1;
            for (size_t p = 0; p < (size_t)w * (size_t)h; p++) {
                if (got_rgba[p * 4 + 0] != got_00[p * 3 + 0] ||
                    got_rgba[p * 4 + 1] != got_00[p * 3 + 1] ||
                    got_rgba[p * 4 + 2] != got_00[p * 3 + 2] ||
                    got_rgba[p * 4 + 3] != 255u) {
                    alpha_ok = 0; break;
                }
            }
            CHECK(alpha_ok, "%s (fancy=%d): RGBA != RGB+255", cases[i].name, fancy);

            if (ref_rgb && rc0 == JPEG_ERR_OK) {
                int md = 999; double psnr = 0.0;
                compare_images(ref_rgb, got_00, rgb_len, &md, &psnr);
                /* For 4:2:2:4 and 4:4:0:4 with fancy=1, jpeg.codec uses box upsampling while libjpeg
                 * uses fancy upsampling; check tight MaxDiff <= 1 on box and on all 4:4:4:4 / 4:2:0:4. */
                int is_4comp_box_only = fancy && (cases[i].sub == JPEG_SUBSAMPLE_422 || cases[i].sub == JPEG_SUBSAMPLE_440);
                if (!is_4comp_box_only) {
                    CHECK(md <= 1, "%s (fancy=%d): max_diff=%d vs libjpeg CMYK->RGB (PSNR=%.2f dB)",
                          cases[i].name, fancy, md, psnr);
                } else {
                    CHECK(psnr >= 28.0, "%s (fancy=%d): low PSNR=%.2f dB vs libjpeg", cases[i].name, fancy, psnr);
                }
            }
            if (fancy == 1 && i == 0) {
                /* Cross-check CMYK 4:4:4:4 against independent ffmpeg oracle */
                uint8_t *ff_rgb = ffmpeg_decode_jpeg(jpg, jlen, "rgb24", rgb_len);
                CHECK(ff_rgb != NULL, "%s: ffmpeg CMYK oracle failed", cases[i].name);
                if (ff_rgb) {
                    int md = 999; double psnr = 0.0;
                    compare_images(ff_rgb, got_00, rgb_len, &md, &psnr);
                    CHECK(md <= 2, "%s: max_diff=%d vs ffmpeg oracle (PSNR=%.2f dB)",
                          cases[i].name, md, psnr);
                    free(ff_rgb);
                }
            }
            free(got_rgba); free(got_ff); free(got_00); free(ref_rgb);
        }
        free(prog_buf); free(jpg); free(cmyk);
    }

    /* Cross-check smooth in-gamut YCCK 4:4:4:4 against BOTH libjpeg.so.62 AND ffmpeg */
    {
        uint32_t w = 32, h = 24;
        uint8_t *cmyk = (uint8_t *)malloc((size_t)w * (size_t)h * 4u);
        for (uint32_t y = 0; y < h; y++) {
            for (uint32_t x = 0; x < w; x++) {
                size_t o = ((size_t)y * w + x) * 4u;
                cmyk[o + 0] = (uint8_t)(48u + (x * 160u) / (w - 1u));
                cmyk[o + 1] = (uint8_t)(48u + (y * 160u) / (h - 1u));
                cmyk[o + 2] = (uint8_t)(64u + ((x + y) * 128u) / (w + h));
                cmyk[o + 3] = (uint8_t)(192u - (x * 64u) / (w - 1u));
            }
        }
        size_t jlen = 0;
        uint8_t *jpg = lj_encode_ext(cmyk, w, h, 4, 5, JPEG_SUBSAMPLE_444, 92, 1, 0, 0, 0, 0, 1, &jlen);
        size_t rgb_len = (size_t)w * h * 3u;
        uint8_t *got = (uint8_t *)malloc(rgb_len);
        JpegInfo dinfo; size_t wr = 0;
        int32_t rc = rhn_jpeg_decode_rgb(jpg, jlen, work, NULL, 0, got, rgb_len, &dinfo, &wr);
        uint32_t rw = 0, rh = 0;
        uint8_t *lj_rgb = lj_decode_cmyk_as_rgb(jpg, jlen, 1, &rw, &rh);
        uint8_t *ff_rgb = ffmpeg_decode_jpeg(jpg, jlen, "rgb24", rgb_len);
        CHECK(rc == JPEG_ERR_OK && wr == rgb_len && lj_rgb != NULL && ff_rgb != NULL, "ycck_smooth_ffmpeg: decode failed");
        if (rc == JPEG_ERR_OK && lj_rgb) {
            int md = 999; double psnr = 0.0;
            compare_images(lj_rgb, got, rgb_len, &md, &psnr);
            CHECK(md <= 1, "ycck_smooth_lj: max_diff=%d vs libjpeg (PSNR=%.2f dB)", md, psnr);
        }
        if (rc == JPEG_ERR_OK && ff_rgb) {
            int md = 999; double psnr = 0.0;
            compare_images(ff_rgb, got, rgb_len, &md, &psnr);
            CHECK(md <= 3, "ycck_smooth_ffmpeg: max_diff=%d vs ffmpeg oracle (PSNR=%.2f dB)", md, psnr);
        }
        free(lj_rgb); free(ff_rgb); free(got); free(jpg); free(cmyk);
    }
    free(work);
}

/* ============================================================================
 * 8. 12-Bit Extended JPEG (`SOF1` & `SOF2`) + 16-Bit Output Differential Suite
 * ============================================================================ */

typedef struct {
    Buf *b;
    uint32_t bitbuf;
    int bitcnt;
} TestBitWriter;

static void tbw_put(TestBitWriter *bw, uint32_t bits, int nbits) {
    bw->bitbuf = (bw->bitbuf << nbits) | (bits & ((1u << nbits) - 1u));
    bw->bitcnt += nbits;
    while (bw->bitcnt >= 8) {
        bw->bitcnt -= 8;
        uint8_t byte = (uint8_t)((bw->bitbuf >> bw->bitcnt) & 0xFFu);
        buf_push(bw->b, byte);
        if (byte == 0xFFu) { buf_push(bw->b, 0x00u); }
    }
}

static void tbw_flush(TestBitWriter *bw) {
    if (bw->bitcnt > 0) {
        tbw_put(bw, (1u << (8 - bw->bitcnt)) - 1u, 8 - bw->bitcnt);
    }
}

static int val_cat12(int v) {
    int a = v < 0 ? -v : v;
    int c = 0;
    while (a > 0) { a >>= 1; c++; }
    return c;
}

static void fdct_8x8_12bit_ref(const double in[64], int16_t out_zz[64], int qval) {
    static const uint8_t zz[64] = {
         0,  1,  8, 16,  9,  2,  3, 10, 17, 24, 32, 25, 18, 11,  4,  5,
        12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13,  6,  7, 14, 21, 28,
        35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51,
        58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63
    };
    const double pi = 3.14159265358979323846;
    double tmp[64];
    for (int r = 0; r < 8; r++) {
        for (int u = 0; u < 8; u++) {
            double cu = (u == 0) ? (1.0 / sqrt(2.0)) : 1.0;
            double s = 0.0;
            for (int x = 0; x < 8; x++) {
                s += in[r * 8 + x] * cos(((2.0 * x + 1.0) * u * pi) / 16.0);
            }
            tmp[r * 8 + u] = 0.5 * cu * s;
        }
    }
    double nat[64];
    for (int u = 0; u < 8; u++) {
        for (int v = 0; v < 8; v++) {
            double cv = (v == 0) ? (1.0 / sqrt(2.0)) : 1.0;
            double s = 0.0;
            for (int y = 0; y < 8; y++) {
                s += tmp[y * 8 + u] * cos(((2.0 * y + 1.0) * v * pi) / 16.0);
            }
            nat[v * 8 + u] = 0.5 * cv * s;
        }
    }
    for (int k = 0; k < 64; k++) {
        double q = nat[zz[k]] / (double)qval;
        int iv = (int)llround(q);
        if (iv < -16383) iv = -16383;
        if (iv > 16383) iv = 16383;
        out_zz[k] = (int16_t)iv;
    }
}

/* Simple canonical 12-bit DHT writer:
 * DC table: 16 symbols (0..15) all length 4 -> code = sym (4 bits), Kraft = 1.0.
 * AC table: 256 symbols (0..255): 0..127 len 8 (code = sym), 128..255 len 9 (code = 256 + (sym-128)). */
static void push_12bit_dhts(Buf *b) {
    /* DC table 0: 16 symbols of length 4 */
    buf_push(b, 0xFF); buf_push(b, 0xC4); buf_push_be16(b, 2 + 1 + 16 + 16);
    buf_push(b, 0x00);
    for (int i = 0; i < 16; i++) buf_push(b, (i == 3) ? 16 : 0);
    for (int s = 0; s < 16; s++) buf_push(b, (uint8_t)s);

    /* AC table 0: 128 symbols of length 8 + 128 symbols of length 9 */
    buf_push(b, 0xFF); buf_push(b, 0xC4); buf_push_be16(b, 2 + 1 + 16 + 256);
    buf_push(b, 0x10);
    for (int i = 0; i < 16; i++) buf_push(b, (i == 7 || i == 8) ? 128 : 0);
    for (int s = 0; s < 256; s++) buf_push(b, (uint8_t)s);
}

static void encode_12bit_ac_sym(TestBitWriter *bw, uint8_t sym) {
    if (sym < 128) {
        tbw_put(bw, sym, 8);
    } else {
        tbw_put(bw, 256u + (uint32_t)(sym - 128), 9);
    }
}

static void encode_12bit_val(TestBitWriter *bw, int val, int cat) {
    if (cat == 0) return;
    uint32_t bits = (val > 0) ? (uint32_t)val : (uint32_t)(val + ((1 << cat) - 1));
    tbw_put(bw, bits, cat);
}

/* Minimal ITU-T T.81 Annex D QM-coder encoder for testing 12-bit SOF9 & SOF10 */
static const uint32_t kTestArithTable[114] = {
    0x5A1D0181u, 0x2586020Eu, 0x11140310u, 0x080B0412u, 0x03D80514u, 0x01DA0617u,
    0x00E50719u, 0x006F081Cu, 0x0036091Eu, 0x001A0A21u, 0x000D0B23u, 0x00060C09u,
    0x00030D0Au, 0x00010D0Cu, 0x5A7F0F8Fu, 0x3F251024u, 0x2CF21126u, 0x207C1227u,
    0x17B91328u, 0x1182142Au, 0x0CEF152Bu, 0x09A1162Du, 0x072F172Eu, 0x055C1830u,
    0x04061931u, 0x03031A33u, 0x02401B34u, 0x01B11C36u, 0x01441D38u, 0x00F51E39u,
    0x00B71F3Bu, 0x008A203Cu, 0x0068213Eu, 0x004E223Fu, 0x003B2320u, 0x002C0921u,
    0x5AE125A5u, 0x484C2640u, 0x3A0D2741u, 0x2EF12843u, 0x261F2944u, 0x1F332A45u,
    0x19A82B46u, 0x15182C48u, 0x11772D49u, 0x0E742E4Au, 0x0BFB2F4Bu, 0x09F8304Du,
    0x0861314Eu, 0x0706324Fu, 0x05CD3330u, 0x04DE3432u, 0x040F3532u, 0x03633633u,
    0x02D43734u, 0x025C3835u, 0x01F83936u, 0x01A43A37u, 0x01603B38u, 0x01253C39u,
    0x00F63D3Au, 0x00CB3E3Bu, 0x00AB3F3Du, 0x008F203Du, 0x5B1241C1u, 0x4D044250u,
    0x412C4351u, 0x37D84452u, 0x2FE84553u, 0x293C4654u, 0x23794756u, 0x1EDF4857u,
    0x1AA94957u, 0x174E4A48u, 0x14244B48u, 0x119C4C4Au, 0x0F6B4D4Au, 0x0D514E4Bu,
    0x0BB64F4Du, 0x0A40304Du, 0x583251D0u, 0x4D1C5258u, 0x438E5359u, 0x3BDD545Au,
    0x34EE555Bu, 0x2EAE565Cu, 0x299A575Du, 0x25164756u, 0x557059D8u, 0x4CA95A5Fu,
    0x44D95B60u, 0x3E225C61u, 0x38245D63u, 0x32B45E63u, 0x2E17565Du, 0x56A860DFu,
    0x4F466165u, 0x47E56266u, 0x41CF6367u, 0x3C3D6468u, 0x375E5D63u, 0x52316669u,
    0x4C0F676Au, 0x4639686Bu, 0x415E6367u, 0x56276AE9u, 0x50E76B6Cu, 0x4B85676Du,
    0x55976D6Eu, 0x504F6B6Fu, 0x5A106FEEu, 0x55226D70u, 0x59EB6FF0u, 0x5A1D7171u,
};

typedef struct {
    Buf *b;
    uint32_t c;
    uint32_t a;
    int ct;
    int sc;
    int buffer;
} TestQmEnc;

static void qme_emit_byte(TestQmEnc *e, uint8_t v) {
    buf_push(e->b, v);
    if (v == 0xFFu) buf_push(e->b, 0x00u);
}

static void qme_byte_out(TestQmEnc *e) {
    uint32_t temp = e->c >> 19;
    if (temp > 0xFFu) {
        if (e->buffer >= 0) qme_emit_byte(e, (uint8_t)(e->buffer + 1));
        while (e->sc > 0) { qme_emit_byte(e, 0x00u); e->sc--; }
        e->buffer = (int)(temp & 0xFFu);
    } else if (temp == 0xFFu) {
        e->sc++;
    } else {
        if (e->buffer >= 0) qme_emit_byte(e, (uint8_t)e->buffer);
        while (e->sc > 0) { qme_emit_byte(e, 0xFFu); e->sc--; }
        e->buffer = (int)temp;
    }
    e->c &= 0x7FFFFu;
    e->ct = 8;
}

static void qme_bit(TestQmEnc *e, uint8_t *st_ptr, int bit) {
    uint8_t st = *st_ptr;
    int mps = (st >> 7) & 1;
    uint32_t entry = kTestArithTable[st & 0x7Fu];
    uint32_t qe = entry >> 16;
    e->a -= qe;
    if (bit != mps) {
        if (e->a >= qe) { e->c += e->a; e->a = qe; }
        *st_ptr = (uint8_t)((st & 0x80u) ^ (entry & 0xFFu));
    } else {
        if (e->a < 0x8000u) {
            if (e->a < qe) { e->c += e->a; e->a = qe; }
            *st_ptr = (uint8_t)((st & 0x80u) | ((entry >> 8) & 0x7Fu));
        }
    }
    while (e->a < 0x8000u) {
        e->a <<= 1; e->c <<= 1;
        if (--e->ct == 0) qme_byte_out(e);
    }
}

static void qme_fixed(TestQmEnc *e, int bit) {
    uint8_t st = 113u;
    qme_bit(e, &st, bit);
}

static void qme_flush(TestQmEnc *e) {
    uint32_t temp = (e->a - 1u + e->c) & 0xFFFF0000u;
    if (temp < e->c) temp += 0x8000u;
    e->c = temp << e->ct;
    if (e->c & 0xF8000000u) {
        e->c += 0x8000000u;
        if (e->buffer >= 0) qme_emit_byte(e, (uint8_t)(e->buffer + 1));
        while (e->sc > 0) { qme_emit_byte(e, 0x00u); e->sc--; }
        e->buffer = -1;
    }
    qme_byte_out(e);
    e->c <<= 8;
    qme_byte_out(e);
    if (e->buffer >= 0) qme_emit_byte(e, (uint8_t)e->buffer);
    while (e->sc > 0) { qme_emit_byte(e, 0xFFu); e->sc--; }
}

static void qme_encode_dc(TestQmEnc *e, uint8_t *dc_st, int *dc_ctx, int diff) {
    int st_off = *dc_ctx;
    if (diff == 0) {
        qme_bit(e, &dc_st[st_off], 0);
        *dc_ctx = 0;
        return;
    }
    qme_bit(e, &dc_st[st_off], 1);
    int sign = diff < 0 ? 1 : 0;
    int mag = sign ? -diff : diff;
    qme_bit(e, &dc_st[st_off + 1], sign);
    uint32_t v = (uint32_t)(mag - 1);
    if (v == 0u) {
        qme_bit(e, &dc_st[st_off + 2 + sign], 0);
    } else {
        qme_bit(e, &dc_st[st_off + 2 + sign], 1);
        int b = 20;
        uint32_t m = 2u;
        while (v >= m) {
            qme_bit(e, &dc_st[b], 1);
            b++;
            m <<= 1;
        }
        qme_bit(e, &dc_st[b], 0);
        m >>= 1;
        b += 14;
        while ((m >>= 1) != 0u) {
            qme_bit(e, &dc_st[b], (v & m) ? 1 : 0);
        }
    }
    /* Default DAC L=0, U=1 => l_th=0, u_th=2 */
    if (mag <= 0) *dc_ctx = 0;
    else if (mag > 2) *dc_ctx = sign ? 16 : 12;
    else *dc_ctx = sign ? 8 : 4;
}

static void qme_encode_ac_first(TestQmEnc *e, uint8_t *ac_st, const int16_t *blk, int ss, int se, int al) {
    int ke = se;
    while (ke >= ss && ((abs((int)blk[ke]) >> al) == 0)) ke--;
    for (int k = ss; k <= se; k++) {
        int idx = 3 * (k - 1);
        if (k > ke) {
            qme_bit(e, &ac_st[idx], 1); /* EOB */
            return;
        }
        qme_bit(e, &ac_st[idx], 0);
        int val = (int)blk[k];
        int mag = abs(val) >> al;
        while (mag == 0) {
            qme_bit(e, &ac_st[idx + 1], 0);
            k++;
            idx += 3;
            val = (int)blk[k];
            mag = abs(val) >> al;
        }
        qme_bit(e, &ac_st[idx + 1], 1);
        qme_fixed(e, val < 0 ? 1 : 0);
        uint32_t v = (uint32_t)(mag - 1);
        if (v == 0u) {
            qme_bit(e, &ac_st[idx + 2], 0);
        } else {
            qme_bit(e, &ac_st[idx + 2], 1);
            if (v == 1u) {
                qme_bit(e, &ac_st[idx + 2], 0);
            } else {
                qme_bit(e, &ac_st[idx + 2], 1);
                int bidx = (k <= 5) ? 189 : 217;
                uint32_t m = 2u;
                while (v >= (m << 1)) {
                    qme_bit(e, &ac_st[bidx], 1);
                    bidx += 2;
                    m <<= 1;
                }
                qme_bit(e, &ac_st[bidx], 0);
                while ((m >>= 1) != 0u) {
                    qme_bit(e, &ac_st[bidx + 1], (v & m) ? 1 : 0);
                }
            }
        }
    }
}

static void qme_encode_ac_refine(TestQmEnc *e, uint8_t *ac_st, const int16_t *blk, int ss, int se, int al) {
    int kex = se;
    while (kex >= ss && ((abs((int)blk[kex]) >> (al + 1)) == 0)) kex--;
    int ke = se;
    while (ke >= ss && ((abs((int)blk[ke]) >> al) == 0)) ke--;
    int k = ss;
    while (k <= kex) {
        int idx = 3 * (k - 1);
        int val = (int)blk[k];
        int prev_mag = abs(val) >> (al + 1);
        int bit = (abs(val) >> al) & 1;
        if (prev_mag != 0) {
            qme_bit(e, &ac_st[idx + 2], bit);
        } else {
            if (bit == 0) {
                qme_bit(e, &ac_st[idx + 1], 0);
            } else {
                qme_bit(e, &ac_st[idx + 1], 1);
                qme_fixed(e, val < 0 ? 1 : 0);
            }
        }
        k++;
    }
    while (k <= se) {
        int idx = 3 * (k - 1);
        if (k > ke) {
            qme_bit(e, &ac_st[idx], 1); /* EOB */
            return;
        }
        qme_bit(e, &ac_st[idx], 0);
        while (((abs((int)blk[k]) >> al) & 1) == 0) {
            qme_bit(e, &ac_st[idx + 1], 0);
            k++;
            idx += 3;
        }
        qme_bit(e, &ac_st[idx + 1], 1);
        qme_fixed(e, blk[k] < 0 ? 1 : 0);
        k++;
    }
}

/* Build valid 12-bit Extended JPEG:
 * mode=0 -> SOF1 Huffman, mode=1 -> SOF2 Progressive Huffman,
 * mode=2 -> SOF9 Sequential Arithmetic, mode=3 -> SOF10 Progressive Arithmetic.
 * Supports ncomp in {1, 3, 4} (when ncomp==4, emits Adobe APP14 transform=2 YCCK). */
static void build_12bit_jpeg_ext(Buf *out, uint32_t w, uint32_t h, int ncomp, int sub420, int mode) {
    int h0 = (ncomp >= 3 && sub420) ? 2 : 1;
    int v0 = (ncomp >= 3 && sub420) ? 2 : 1;
    uint32_t mcu_cols = (w + (uint32_t)(h0 * 8) - 1u) / (uint32_t)(h0 * 8);
    uint32_t mcu_rows = (h + (uint32_t)(v0 * 8) - 1u) / (uint32_t)(v0 * 8);

    uint16_t *planes[4] = { NULL, NULL, NULL, NULL };
    uint32_t pw[4], ph[4];
    for (int c = 0; c < ncomp; c++) {
        int hs = (c == 0 || c == 3) ? h0 : 1, vs = (c == 0 || c == 3) ? v0 : 1;
        pw[c] = mcu_cols * (uint32_t)(hs * 8);
        ph[c] = mcu_rows * (uint32_t)(vs * 8);
        planes[c] = (uint16_t *)malloc((size_t)pw[c] * (size_t)ph[c] * sizeof(uint16_t));
        for (uint32_t y = 0; y < ph[c]; y++) {
            for (uint32_t x = 0; x < pw[c]; x++) {
                uint32_t cx = x < w ? x : (w - 1);
                uint32_t cy = y < h ? y : (h - 1);
                double fx = (double)cx / (double)(w > 1 ? w - 1 : 1);
                double fy = (double)cy / (double)(h > 1 ? h - 1 : 1);
                int v12;
                if (c == 0) v12 = (int)(fx * 3400.0 + fy * 600.0 + 40.0 * sin(fx * 9.0 + fy * 7.0));
                else if (c == 1) v12 = 2048 + (int)((fx - 0.5) * 1400.0);
                else if (c == 2) v12 = 2048 + (int)((fy - 0.5) * 1400.0);
                else v12 = 3600 - (int)(fx * 1200.0);
                if (v12 < 0) v12 = 0;
                if (v12 > 4095) v12 = 4095;
                planes[c][(size_t)y * pw[c] + x] = (uint16_t)v12;
            }
        }
    }

    int qvals[4] = { 10, 14, 14, 10 };
    int16_t *coeffs[4] = { NULL, NULL, NULL, NULL };
    uint32_t bcols[4], brows[4];
    for (int c = 0; c < ncomp; c++) {
        bcols[c] = pw[c] / 8u;
        brows[c] = ph[c] / 8u;
        coeffs[c] = (int16_t *)malloc((size_t)bcols[c] * (size_t)brows[c] * 64u * sizeof(int16_t));
        for (uint32_t by = 0; by < brows[c]; by++) {
            for (uint32_t bx = 0; bx < bcols[c]; bx++) {
                double blk[64];
                for (int r = 0; r < 8; r++) {
                    for (int k = 0; k < 8; k++) {
                        blk[r * 8 + k] = (double)planes[c][(size_t)(by * 8 + (uint32_t)r) * pw[c] + (bx * 8 + (uint32_t)k)] - 2048.0;
                    }
                }
                fdct_8x8_12bit_ref(blk, &coeffs[c][((size_t)by * bcols[c] + bx) * 64u], qvals[c]);
            }
        }
    }

    buf_push(out, 0xFF); buf_push(out, 0xD8);
    if (ncomp == 4) {
        buf_push(out, 0xFF); buf_push(out, 0xEE); buf_push_be16(out, 14);
        buf_push_bytes(out, (const uint8_t *)"Adobe", 5);
        buf_push_be16(out, 100); buf_push_be16(out, 0); buf_push_be16(out, 0);
        buf_push(out, 2); /* transform=2 (YCCK) */
    }
    for (int tq = 0; tq < (ncomp >= 3 ? 2 : 1); tq++) {
        buf_push(out, 0xFF); buf_push(out, 0xDB); buf_push_be16(out, 131);
        buf_push(out, (uint8_t)(0x10u | (uint8_t)tq));
        for (int k = 0; k < 64; k++) buf_push_be16(out, (uint16_t)qvals[tq]);
    }
    if (mode == 0 || mode == 1) {
        push_12bit_dhts(out);
    }

    uint8_t comps[12];
    for (int c = 0; c < ncomp; c++) {
        int hs = (c == 0 || c == 3) ? h0 : 1, vs = (c == 0 || c == 3) ? v0 : 1;
        comps[c * 3 + 0] = (uint8_t)(c + 1);
        comps[c * 3 + 1] = (uint8_t)((hs << 4) | vs);
        comps[c * 3 + 2] = (uint8_t)((c == 0 || c == 3) ? 0 : 1);
    }
    uint8_t sof = (mode == 0) ? 0xC1u : ((mode == 1) ? 0xC2u : ((mode == 2) ? 0xC9u : 0xCAu));
    buf_push_sof(out, sof, 12, (uint16_t)h, (uint16_t)w, (uint8_t)ncomp, comps);

    uint8_t sos_c[8];
    for (int c = 0; c < ncomp; c++) { sos_c[c * 2 + 0] = (uint8_t)(c + 1); sos_c[c * 2 + 1] = 0x00; }

    if (mode == 0) {
        buf_push_sos(out, (uint8_t)ncomp, sos_c, 0, 63, 0);
        TestBitWriter bw = { out, 0, 0 };
        int dc_pred[4] = { 0, 0, 0, 0 };
        for (uint32_t my = 0; my < mcu_rows; my++) {
            for (uint32_t mx = 0; mx < mcu_cols; mx++) {
                for (int c = 0; c < ncomp; c++) {
                    int hs = (c == 0 || c == 3) ? h0 : 1, vs = (c == 0 || c == 3) ? v0 : 1;
                    for (int vy = 0; vy < vs; vy++) {
                        for (int vx = 0; vx < hs; vx++) {
                            const int16_t *blk = &coeffs[c][((size_t)(my * (uint32_t)vs + (uint32_t)vy) * bcols[c] + (mx * (uint32_t)hs + (uint32_t)vx)) * 64u];
                            int diff = (int)blk[0] - dc_pred[c];
                            dc_pred[c] = (int)blk[0];
                            int dcat = val_cat12(diff);
                            tbw_put(&bw, (uint32_t)dcat, 4);
                            encode_12bit_val(&bw, diff, dcat);
                            int zrun = 0;
                            for (int k = 1; k < 64; k++) {
                                if (blk[k] == 0) { zrun++; continue; }
                                while (zrun >= 16) { encode_12bit_ac_sym(&bw, 0xF0); zrun -= 16; }
                                int acat = val_cat12(blk[k]);
                                encode_12bit_ac_sym(&bw, (uint8_t)((zrun << 4) | acat));
                                encode_12bit_val(&bw, blk[k], acat);
                                zrun = 0;
                            }
                            if (zrun > 0) encode_12bit_ac_sym(&bw, 0x00);
                        }
                    }
                }
            }
        }
        tbw_flush(&bw);
    } else if (mode == 1) {
        buf_push_sos(out, (uint8_t)ncomp, sos_c, 0, 0, 0x01);
        TestBitWriter bw1 = { out, 0, 0 };
        int dc_pred[4] = { 0, 0, 0, 0 };
        for (uint32_t my = 0; my < mcu_rows; my++) {
            for (uint32_t mx = 0; mx < mcu_cols; mx++) {
                for (int c = 0; c < ncomp; c++) {
                    int hs = (c == 0 || c == 3) ? h0 : 1, vs = (c == 0 || c == 3) ? v0 : 1;
                    for (int vy = 0; vy < vs; vy++) {
                        for (int vx = 0; vx < hs; vx++) {
                            int v = (int)coeffs[c][((size_t)(my * (uint32_t)vs + (uint32_t)vy) * bcols[c] + (mx * (uint32_t)hs + (uint32_t)vx)) * 64u] >> 1;
                            int diff = v - dc_pred[c];
                            dc_pred[c] = v;
                            int dcat = val_cat12(diff);
                            tbw_put(&bw1, (uint32_t)dcat, 4);
                            encode_12bit_val(&bw1, diff, dcat);
                        }
                    }
                }
            }
        }
        tbw_flush(&bw1);

        buf_push_sos(out, (uint8_t)ncomp, sos_c, 0, 0, 0x10);
        TestBitWriter bw2 = { out, 0, 0 };
        for (uint32_t my = 0; my < mcu_rows; my++) {
            for (uint32_t mx = 0; mx < mcu_cols; mx++) {
                for (int c = 0; c < ncomp; c++) {
                    int hs = (c == 0 || c == 3) ? h0 : 1, vs = (c == 0 || c == 3) ? v0 : 1;
                    for (int vy = 0; vy < vs; vy++) {
                        for (int vx = 0; vx < hs; vx++) {
                            int v = (int)coeffs[c][((size_t)(my * (uint32_t)vs + (uint32_t)vy) * bcols[c] + (mx * (uint32_t)hs + (uint32_t)vx)) * 64u];
                            tbw_put(&bw2, (uint32_t)(v & 1), 1);
                        }
                    }
                }
            }
        }
        tbw_flush(&bw2);

        for (int c = 0; c < ncomp; c++) {
            uint8_t sc[2] = { (uint8_t)(c + 1), 0x00 };
            buf_push_sos(out, 1, sc, 1, 63, 0x00);
            TestBitWriter bwa = { out, 0, 0 };
            uint32_t cbx = (c == 0 || c == 3 || !sub420) ? ((w + 7u) / 8u) : (((w + 1u) / 2u + 7u) / 8u);
            uint32_t cby = (c == 0 || c == 3 || !sub420) ? ((h + 7u) / 8u) : (((h + 1u) / 2u + 7u) / 8u);
            for (uint32_t by = 0; by < cby; by++) {
                for (uint32_t bx = 0; bx < cbx; bx++) {
                    const int16_t *blk = &coeffs[c][((size_t)by * bcols[c] + bx) * 64u];
                    int zrun = 0;
                    for (int k = 1; k < 64; k++) {
                        if (blk[k] == 0) { zrun++; continue; }
                        while (zrun >= 16) { encode_12bit_ac_sym(&bwa, 0xF0); zrun -= 16; }
                        int acat = val_cat12(blk[k]);
                        encode_12bit_ac_sym(&bwa, (uint8_t)((zrun << 4) | acat));
                        encode_12bit_val(&bwa, blk[k], acat);
                        zrun = 0;
                    }
                    if (zrun > 0) encode_12bit_ac_sym(&bwa, 0x00);
                }
            }
            tbw_flush(&bwa);
        }
    } else if (mode == 2) {
        /* 12-bit SOF9 Sequential Arithmetic */
        buf_push_sos(out, (uint8_t)ncomp, sos_c, 0, 63, 0);
        TestQmEnc e = { out, 0, 0x10000u, 11, 0, -1 };
        uint8_t dc_st[64], ac_st[256];
        memset(dc_st, 0, sizeof(dc_st));
        memset(ac_st, 0, sizeof(ac_st));
        int dc_pred[4] = { 0, 0, 0, 0 };
        int dc_ctx[4] = { 0, 0, 0, 0 };
        for (uint32_t my = 0; my < mcu_rows; my++) {
            for (uint32_t mx = 0; mx < mcu_cols; mx++) {
                for (int c = 0; c < ncomp; c++) {
                    int hs = (c == 0 || c == 3) ? h0 : 1, vs = (c == 0 || c == 3) ? v0 : 1;
                    for (int vy = 0; vy < vs; vy++) {
                        for (int vx = 0; vx < hs; vx++) {
                            const int16_t *blk = &coeffs[c][((size_t)(my * (uint32_t)vs + (uint32_t)vy) * bcols[c] + (mx * (uint32_t)hs + (uint32_t)vx)) * 64u];
                            int diff = (int)blk[0] - dc_pred[c];
                            dc_pred[c] = (int)blk[0];
                            qme_encode_dc(&e, dc_st, &dc_ctx[c], diff);
                            qme_encode_ac_first(&e, ac_st, blk, 1, 63, 0);
                        }
                    }
                }
            }
        }
        qme_flush(&e);
    } else {
        /* 12-bit SOF10 Progressive Arithmetic: DC first Al=1, DC refine Ah=1 Al=0, AC first Al=1, AC refine Ah=1 Al=0 */
        buf_push_sos(out, (uint8_t)ncomp, sos_c, 0, 0, 0x01);
        TestQmEnc e1 = { out, 0, 0x10000u, 11, 0, -1 };
        uint8_t dc_st[64];
        memset(dc_st, 0, sizeof(dc_st));
        int dc_pred[4] = { 0, 0, 0, 0 };
        int dc_ctx[4] = { 0, 0, 0, 0 };
        for (uint32_t my = 0; my < mcu_rows; my++) {
            for (uint32_t mx = 0; mx < mcu_cols; mx++) {
                for (int c = 0; c < ncomp; c++) {
                    int hs = (c == 0 || c == 3) ? h0 : 1, vs = (c == 0 || c == 3) ? v0 : 1;
                    for (int vy = 0; vy < vs; vy++) {
                        for (int vx = 0; vx < hs; vx++) {
                            int v = (int)coeffs[c][((size_t)(my * (uint32_t)vs + (uint32_t)vy) * bcols[c] + (mx * (uint32_t)hs + (uint32_t)vx)) * 64u] >> 1;
                            int diff = v - dc_pred[c];
                            dc_pred[c] = v;
                            qme_encode_dc(&e1, dc_st, &dc_ctx[c], diff);
                        }
                    }
                }
            }
        }
        qme_flush(&e1);

        buf_push_sos(out, (uint8_t)ncomp, sos_c, 0, 0, 0x10);
        TestQmEnc e2 = { out, 0, 0x10000u, 11, 0, -1 };
        for (uint32_t my = 0; my < mcu_rows; my++) {
            for (uint32_t mx = 0; mx < mcu_cols; mx++) {
                for (int c = 0; c < ncomp; c++) {
                    int hs = (c == 0 || c == 3) ? h0 : 1, vs = (c == 0 || c == 3) ? v0 : 1;
                    for (int vy = 0; vy < vs; vy++) {
                        for (int vx = 0; vx < hs; vx++) {
                            int v = (int)coeffs[c][((size_t)(my * (uint32_t)vs + (uint32_t)vy) * bcols[c] + (mx * (uint32_t)hs + (uint32_t)vx)) * 64u];
                            qme_fixed(&e2, v & 1);
                        }
                    }
                }
            }
        }
        qme_flush(&e2);

        for (int c = 0; c < ncomp; c++) {
            uint8_t sc[2] = { (uint8_t)(c + 1), 0x00 };
            uint32_t cbx = (c == 0 || c == 3 || !sub420) ? ((w + 7u) / 8u) : (((w + 1u) / 2u + 7u) / 8u);
            uint32_t cby = (c == 0 || c == 3 || !sub420) ? ((h + 7u) / 8u) : (((h + 1u) / 2u + 7u) / 8u);
            buf_push_sos(out, 1, sc, 1, 63, 0x01);
            TestQmEnc ea1 = { out, 0, 0x10000u, 11, 0, -1 };
            uint8_t ac_st[256];
            memset(ac_st, 0, sizeof(ac_st));
            for (uint32_t by = 0; by < cby; by++) {
                for (uint32_t bx = 0; bx < cbx; bx++) {
                    qme_encode_ac_first(&ea1, ac_st, &coeffs[c][((size_t)by * bcols[c] + bx) * 64u], 1, 63, 1);
                }
            }
            qme_flush(&ea1);

            buf_push_sos(out, 1, sc, 1, 63, 0x10);
            TestQmEnc ea2 = { out, 0, 0x10000u, 11, 0, -1 };
            memset(ac_st, 0, sizeof(ac_st));
            for (uint32_t by = 0; by < cby; by++) {
                for (uint32_t bx = 0; bx < cbx; bx++) {
                    qme_encode_ac_refine(&ea2, ac_st, &coeffs[c][((size_t)by * bcols[c] + bx) * 64u], 1, 63, 0);
                }
            }
            qme_flush(&ea2);
        }
    }

    buf_push(out, 0xFF); buf_push(out, 0xD9);
    for (int c = 0; c < ncomp; c++) { free(planes[c]); free(coeffs[c]); }
}

static void build_12bit_jpeg(Buf *out, uint32_t w, uint32_t h, int ncomp, int sub420, int progressive) {
    build_12bit_jpeg_ext(out, w, h, ncomp, sub420, progressive ? 1 : 0);
}

static void test_12bit_extended_suite(void) {
    printf("[8/10] Running 12-bit Extended JPEG (SOF1/SOF2/SOF9/SOF10, 4-comp & 16-bit API) suite vs ffmpeg...\n");
    const struct {
        const char *name;
        uint32_t w, h;
        int ncomp;
        int sub420;
        int prog;
    } cases[] = {
        { "12bit_sof1_gray_24x16",     24, 16, 1, 0, 0 },
        { "12bit_sof1_gray_17x19",     17, 19, 1, 0, 0 },
        { "12bit_sof1_444_32x24",      32, 24, 3, 0, 0 },
        { "12bit_sof1_420_33x35",      33, 35, 3, 1, 0 },
        { "12bit_sof2_prog_gray_17x19",17, 19, 1, 0, 1 },
        { "12bit_sof2_prog_444_24x16", 24, 16, 3, 0, 1 },
        { "12bit_sof2_prog_420_33x35", 33, 35, 3, 1, 1 },
    };

    JpegWorkspace *work = (JpegWorkspace *)malloc(sizeof(JpegWorkspace));
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint32_t w = cases[i].w, h = cases[i].h;
        Buf jpg; buf_init(&jpg);
        build_12bit_jpeg(&jpg, w, h, cases[i].ncomp, cases[i].sub420, cases[i].prog);

        JpegInfo pinfo;
        int32_t prc = rhn_jpeg_probe(jpg.data, jpg.len, &pinfo);
        CHECK(prc == JPEG_ERR_OK && pinfo.precision == 12 && pinfo.width == w && pinfo.height == h &&
              pinfo.components == (uint8_t)cases[i].ncomp && pinfo.is_progressive == (uint8_t)cases[i].prog,
              "%s: probe failed rc=%d prec=%u prog=%u",
              cases[i].name, prc, pinfo.precision, pinfo.is_progressive);

        size_t prog_len = cases[i].prog ? rhn_jpeg_progressive_workspace_i16_len(w, h, (uint8_t)cases[i].ncomp) : 0;
        int16_t *prog_buf = prog_len ? (int16_t *)malloc(prog_len * sizeof(int16_t)) : NULL;

        size_t rgb16_elems = (size_t)w * (size_t)h * 3u;
        size_t rgba16_elems = (size_t)w * (size_t)h * 4u;
        uint16_t *got_16 = (uint16_t *)malloc(rgb16_elems * sizeof(uint16_t));
        uint16_t *got_12 = (uint16_t *)malloc(rgb16_elems * sizeof(uint16_t));
        uint16_t *got_rgba16 = (uint16_t *)malloc(rgba16_elems * sizeof(uint16_t));
        uint8_t *got_8 = (uint8_t *)malloc(rgb16_elems);
        JpegInfo dinfo;
        size_t w16 = 0, w12 = 0, wa16 = 0, w8 = 0;

        int32_t rc16 = rhn_jpeg_decode_rgb16(jpg.data, jpg.len, work, prog_buf, prog_len, got_16, rgb16_elems, &dinfo, &w16);
        int32_t rc12 = rhn_jpeg_decode_rgb16_ex(jpg.data, jpg.len, work, prog_buf, prog_len, JPEG_FLAG_NATIVE_12BIT, got_12, rgb16_elems, &dinfo, &w12);
        int32_t rca16 = rhn_jpeg_decode_rgba16(jpg.data, jpg.len, work, prog_buf, prog_len, got_rgba16, rgba16_elems, &dinfo, &wa16);
        int32_t rc8 = rhn_jpeg_decode_rgb(jpg.data, jpg.len, work, prog_buf, prog_len, got_8, rgb16_elems, &dinfo, &w8);

        CHECK(rc16 == JPEG_ERR_OK && rc12 == JPEG_ERR_OK && rca16 == JPEG_ERR_OK && rc8 == JPEG_ERR_OK &&
              w16 == rgb16_elems && w12 == rgb16_elems && wa16 == rgba16_elems && w8 == rgb16_elems,
              "%s: 12-bit decode failed rc16=%d rc12=%d rca16=%d rc8=%d", cases[i].name, rc16, rc12, rca16, rc8);

        /* Verify exact scaling invariants between native 12-bit, full-range 16-bit, RGBA16, and 8-bit */
        int scale_ok = 1;
        for (size_t p = 0; p < (size_t)w * (size_t)h; p++) {
            for (int c = 0; c < 3; c++) {
                uint16_t v12 = got_12[p * 3 + (size_t)c];
                uint16_t exp16 = (uint16_t)((v12 << 4) | (v12 >> 8));
                uint8_t exp8 = (uint8_t)(v12 >> 4);
                if (v12 > 4095u || got_16[p * 3 + (size_t)c] != exp16 ||
                    got_rgba16[p * 4 + (size_t)c] != exp16 || got_8[p * 3 + (size_t)c] != exp8) {
                    scale_ok = 0;
                }
            }
            if (got_rgba16[p * 4 + 3] != 65535u) { scale_ok = 0; }
        }
        CHECK(scale_ok, "%s: 12-bit <-> 16-bit / RGBA16 / 8-bit scaling consistency failed", cases[i].name);

        /* Differential verification against host ffmpeg oracle (`rgb48le` and `rgb24`) */
        uint8_t *ff_48 = ffmpeg_decode_jpeg(jpg.data, jpg.len, "rgb48le", rgb16_elems * 2u);
        uint8_t *ff_24 = ffmpeg_decode_jpeg(jpg.data, jpg.len, "rgb24", rgb16_elems);
        CHECK(ff_48 != NULL && ff_24 != NULL, "%s: ffmpeg 12-bit decode failed", cases[i].name);
        if (ff_48) {
            int max_d12 = 0;
            for (size_t k = 0; k < rgb16_elems; k++) {
                uint16_t f16 = (uint16_t)ff_48[k * 2] | ((uint16_t)ff_48[k * 2 + 1] << 8);
                int f12 = (int)(f16 >> 4);
                int d = abs((int)got_12[k] - f12);
                if (d > max_d12) max_d12 = d;
            }
            int tol12 = cases[i].sub420 ? 64 : 16; /* 4:2:0 upsample filter differs slightly between ffmpeg swscale & box */
            CHECK(max_d12 <= tol12, "%s: 12-bit native max_diff=%d > %d vs ffmpeg rgb48le>>4",
                  cases[i].name, max_d12, tol12);
            free(ff_48);
        }
        if (ff_24) {
            int md = 999; double psnr = 0.0;
            compare_images(ff_24, got_8, rgb16_elems, &md, &psnr);
            int tol8 = cases[i].sub420 ? 5 : 2;
            CHECK(md <= tol8, "%s: 8-bit downscale max_diff=%d > %d vs ffmpeg rgb24 (PSNR=%.2f dB)",
                  cases[i].name, md, tol8, psnr);
            free(ff_24);
        }

        free(got_8); free(got_rgba16); free(got_12); free(got_16); free(prog_buf); buf_free(&jpg);
    }

    /* 12-bit SOF9 (Sequential Arithmetic) & SOF10 (Progressive Arithmetic) bit-exact vs 12-bit SOF1 */
    {
        uint32_t w = 24, h = 16;
        Buf b_sof1, b_sof9, b_sof10;
        buf_init(&b_sof1); buf_init(&b_sof9); buf_init(&b_sof10);
        build_12bit_jpeg_ext(&b_sof1, w, h, 3, 0, 0);
        build_12bit_jpeg_ext(&b_sof9, w, h, 3, 0, 2);
        build_12bit_jpeg_ext(&b_sof10, w, h, 3, 0, 3);
        size_t elems = (size_t)w * (size_t)h * 3u;
        size_t plen = rhn_jpeg_progressive_workspace_i16_len(w, h, 3);
        int16_t *pbuf = (int16_t *)malloc(plen * sizeof(int16_t));
        uint16_t *o1 = (uint16_t *)malloc(elems * sizeof(uint16_t));
        uint16_t *o9 = (uint16_t *)malloc(elems * sizeof(uint16_t));
        uint16_t *o10 = (uint16_t *)malloc(elems * sizeof(uint16_t));
        JpegInfo i1, i9, i10; size_t w1 = 0, w9 = 0, w10 = 0;
        int32_t r1 = rhn_jpeg_decode_rgb16_ex(b_sof1.data, b_sof1.len, work, NULL, 0, JPEG_FLAG_NATIVE_12BIT, o1, elems, &i1, &w1);
        int32_t r9 = rhn_jpeg_decode_rgb16_ex(b_sof9.data, b_sof9.len, work, NULL, 0, JPEG_FLAG_NATIVE_12BIT, o9, elems, &i9, &w9);
        int32_t r10 = rhn_jpeg_decode_rgb16_ex(b_sof10.data, b_sof10.len, work, pbuf, plen, JPEG_FLAG_NATIVE_12BIT, o10, elems, &i10, &w10);
        CHECK(r1 == 0 && r9 == 0 && r10 == 0 && i9.sof_marker == 0xC9u && i9.precision == 12 &&
              i10.sof_marker == 0xCAu && i10.precision == 12 && w9 == elems && w10 == elems,
              "12bit SOF9/SOF10 decode failed r1=%d r9=%d r10=%d", r1, r9, r10);
        CHECK(memcmp(o1, o9, elems * sizeof(uint16_t)) == 0, "12bit SOF9 != 12bit SOF1 bit-exact");
        CHECK(memcmp(o1, o10, elems * sizeof(uint16_t)) == 0, "12bit SOF10 != 12bit SOF1 bit-exact");
        free(o10); free(o9); free(o1); free(pbuf);
        buf_free(&b_sof10); buf_free(&b_sof9); buf_free(&b_sof1);
    }

    /* 12-bit 4-component YCCK (`SOF1` & `SOF2`) decode & scaling consistency */
    {
        uint32_t w = 24, h = 16;
        for (int prog = 0; prog <= 1; prog++) {
            Buf b4; buf_init(&b4);
            build_12bit_jpeg_ext(&b4, w, h, 4, 1, prog);
            size_t elems = (size_t)w * (size_t)h * 3u;
            size_t plen = prog ? rhn_jpeg_progressive_workspace_i16_len(w, h, 4) : 0;
            int16_t *pbuf = plen ? (int16_t *)malloc(plen * sizeof(int16_t)) : NULL;
            uint16_t *o16 = (uint16_t *)malloc(elems * sizeof(uint16_t));
            uint16_t *o12 = (uint16_t *)malloc(elems * sizeof(uint16_t));
            uint8_t *o8 = (uint8_t *)malloc(elems);
            JpegInfo inf; size_t w16 = 0, w12 = 0, w8 = 0;
            int32_t r16 = rhn_jpeg_decode_rgb16(b4.data, b4.len, work, pbuf, plen, o16, elems, &inf, &w16);
            int32_t r12 = rhn_jpeg_decode_rgb16_ex(b4.data, b4.len, work, pbuf, plen, JPEG_FLAG_NATIVE_12BIT, o12, elems, &inf, &w12);
            int32_t r8 = rhn_jpeg_decode_rgb(b4.data, b4.len, work, pbuf, plen, o8, elems, &inf, &w8);
            int ok = (r16 == 0 && r12 == 0 && r8 == 0 && inf.components == 4 && inf.precision == 12 &&
                      inf.colorspace == JPEG_COLORSPACE_YCCK && w16 == elems && w12 == elems && w8 == elems);
            for (size_t k = 0; ok && k < elems; k++) {
                uint16_t v12 = o12[k];
                if (v12 > 4095u || o16[k] != (uint16_t)((v12 << 4) | (v12 >> 8)) || o8[k] != (uint8_t)(v12 >> 4)) ok = 0;
            }
            CHECK(ok, "12bit 4-comp YCCK (prog=%d) decode/scaling failed", prog);
            free(o8); free(o12); free(o16); free(pbuf); buf_free(&b4);
        }
    }

    /* Verify 8-bit JPEGs (4:4:4, 4:2:0, 4:2:2, 4:4:0, CMYK & YCCK) via 16-bit API match 8-bit box decode * 257 */
    {
        const struct { const char *name; int comps; int jcs; int sub; } c8[] = {
            { "8bit_444_to_16",  3, 0, JPEG_SUBSAMPLE_444 },
            { "8bit_420_to_16",  3, 0, JPEG_SUBSAMPLE_420 },
            { "8bit_422_to_16",  3, 0, JPEG_SUBSAMPLE_422 },
            { "8bit_440_to_16",  3, 0, JPEG_SUBSAMPLE_440 },
            { "8bit_cmyk_to_16", 4, 4, JPEG_SUBSAMPLE_444 },
            { "8bit_ycck_to_16", 4, 5, JPEG_SUBSAMPLE_420 },
        };
        uint32_t w = 33, h = 25;
        for (size_t ci = 0; ci < sizeof(c8) / sizeof(c8[0]); ci++) {
            uint8_t *in_b = (uint8_t *)malloc((size_t)w * (size_t)h * (size_t)c8[ci].comps);
            if (c8[ci].comps == 4) gen_pattern_cmyk(in_b, w, h, (uint32_t)(880 + ci));
            else gen_pattern_rgb(in_b, w, h, (uint32_t)(880 + ci));
            size_t jlen = 0;
            uint8_t *jpg = lj_encode_ext(in_b, w, h, c8[ci].comps, c8[ci].jcs, c8[ci].sub, 88, 1, 0, 0, 0, 0, 1, &jlen);
            uint8_t *d8 = (uint8_t *)malloc((size_t)w * (size_t)h * 3u);
            uint16_t *d16 = (uint16_t *)malloc((size_t)w * (size_t)h * 4u * sizeof(uint16_t));
            JpegInfo info; size_t w8 = 0, w16 = 0;
            int32_t r8 = rhn_jpeg_decode_rgb_ex(jpg, jlen, work, NULL, 0, JPEG_FLAG_BOX_UPSAMPLE, d8, (size_t)w * h * 3u, &info, &w8);
            int32_t r16 = rhn_jpeg_decode_rgba16(jpg, jlen, work, NULL, 0, d16, (size_t)w * h * 4u, &info, &w16);
            int ok = (r8 == 0 && r16 == 0 && w16 == (size_t)w * h * 4u);
            for (size_t p = 0; ok && p < (size_t)w * h; p++) {
                if (d16[p * 4 + 0] != (uint16_t)d8[p * 3 + 0] * 257u ||
                    d16[p * 4 + 1] != (uint16_t)d8[p * 3 + 1] * 257u ||
                    d16[p * 4 + 2] != (uint16_t)d8[p * 3 + 2] * 257u ||
                    d16[p * 4 + 3] != 65535u) { ok = 0; }
            }
            CHECK(ok, "%s: exact box *257 expansion failed", c8[ci].name);
            free(d16); free(d8); free(jpg); free(in_b);
        }
    }
    free(work);
}

/* ============================================================================
 * 9. Arithmetic-Coded JPEG (`SOF9` & `SOF10` + `DAC`) Differential Suite
 * ============================================================================ */

static void test_arithmetic_jpeg_suite(void) {
    printf("[9/10] Running Arithmetic-Coded JPEG (SOF9 Sequential & SOF10 Progressive + DAC) vs libjpeg.so.62...\n");
    const struct {
        const char *name;
        uint32_t w, h;
        int in_comps;
        int jpeg_cs; /* 0=default, 2=RGB, 4=CMYK, 5=YCCK */
        int sub;
        int prog;
        int custom_dac;
        int ri;
    } cases[] = {
        { "arith_sof9_gray_33x29",          33, 29, 1, 0, JPEG_SUBSAMPLE_GRAY, 0, 0, 0 },
        { "arith_sof9_444_64x48",           64, 48, 3, 0, JPEG_SUBSAMPLE_444,  0, 0, 0 },
        { "arith_sof9_422_33x35",           33, 35, 3, 0, JPEG_SUBSAMPLE_422,  0, 0, 0 },
        { "arith_sof9_420_128x96",         128, 96, 3, 0, JPEG_SUBSAMPLE_420,  0, 0, 0 },
        { "arith_sof9_440_33x35",           33, 35, 3, 0, JPEG_SUBSAMPLE_440,  0, 0, 0 },
        { "arith_sof9_1x1_edge",             1,  1, 3, 0, JPEG_SUBSAMPLE_420,  0, 0, 0 },
        { "arith_sof9_7x9_odd",              7,  9, 3, 0, JPEG_SUBSAMPLE_420,  0, 0, 0 },
        { "arith_sof9_420_dri3_64x48",      64, 48, 3, 0, JPEG_SUBSAMPLE_420,  0, 0, 3 },
        { "arith_sof9_dac1_128x96",        128, 96, 3, 0, JPEG_SUBSAMPLE_420,  0, 1, 0 },
        { "arith_sof9_dac2_dri2_48x40",     48, 40, 3, 0, JPEG_SUBSAMPLE_444,  0, 2, 2 },
        { "arith_sof9_adobe_rgb_32x24",     32, 24, 3, 2, JPEG_SUBSAMPLE_444,  0, 0, 0 },
        { "arith_sof9_ycck_4204_48x40",     48, 40, 4, 5, JPEG_SUBSAMPLE_420,  0, 1, 0 },
        { "arith_sof10_prog_gray_33x29",    33, 29, 1, 0, JPEG_SUBSAMPLE_GRAY, 1, 0, 0 },
        { "arith_sof10_prog_444_64x48",     64, 48, 3, 0, JPEG_SUBSAMPLE_444,  1, 0, 0 },
        { "arith_sof10_prog_420_128x96",   128, 96, 3, 0, JPEG_SUBSAMPLE_420,  1, 0, 0 },
        { "arith_sof10_prog_dac1_128x96",  128, 96, 3, 0, JPEG_SUBSAMPLE_420,  1, 1, 0 },
        { "arith_sof10_prog_dri5_64x48",    64, 48, 3, 0, JPEG_SUBSAMPLE_420,  1, 0, 5 },
        { "arith_sof10_prog_ycck_48x40",    48, 40, 4, 5, JPEG_SUBSAMPLE_420,  1, 0, 0 },
    };

    JpegWorkspace *work = (JpegWorkspace *)malloc(sizeof(JpegWorkspace));
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint32_t w = cases[i].w, h = cases[i].h;
        uint8_t *in_buf = (uint8_t *)malloc((size_t)w * (size_t)h * (size_t)cases[i].in_comps);
        if (cases[i].in_comps == 4) {
            gen_pattern_cmyk(in_buf, w, h, (uint32_t)(100 + i));
        } else if (cases[i].in_comps == 3) {
            gen_pattern_rgb(in_buf, w, h, (uint32_t)(100 + i));
        } else {
            uint8_t *tmp = (uint8_t *)malloc((size_t)w * (size_t)h * 3u);
            gen_pattern_rgb(tmp, w, h, (uint32_t)(100 + i));
            for (size_t p = 0; p < (size_t)w * (size_t)h; p++) in_buf[p] = tmp[p * 3];
            free(tmp);
        }

        size_t jlen = 0;
        uint8_t *jpg = lj_encode_ext(in_buf, w, h, cases[i].in_comps, cases[i].jpeg_cs,
                                     cases[i].sub, 85, 1, cases[i].prog, 1,
                                     cases[i].custom_dac, cases[i].ri, 1, &jlen);
        CHECK(jpg != NULL && jlen > 20, "%s: libjpeg arith encode failed", cases[i].name);
        if (!jpg) { free(in_buf); continue; }

        /* Verify DAC marker really emitted when custom_dac != 0 */
        if (cases[i].custom_dac != 0) {
            int found_dac = 0;
            for (size_t k = 0; k + 1 < jlen; k++) {
                if (jpg[k] == 0xFF && jpg[k + 1] == 0xCC) { found_dac = 1; break; }
            }
            CHECK(found_dac, "%s: expected FF CC DAC marker in libjpeg output", cases[i].name);
        }

        JpegInfo pinfo;
        int32_t prc = rhn_jpeg_probe(jpg, jlen, &pinfo);
        uint8_t exp_sof = cases[i].prog ? 0xCAu : 0xC9u;
        CHECK(prc == JPEG_ERR_OK && pinfo.sof_marker == exp_sof &&
              pinfo.is_progressive == (uint8_t)cases[i].prog &&
              pinfo.width == w && pinfo.height == h,
              "%s: probe failed rc=%d sof=0x%02X", cases[i].name, prc, pinfo.sof_marker);

        size_t prog_len = cases[i].prog ? rhn_jpeg_progressive_workspace_i16_len(w, h, (uint8_t)cases[i].in_comps) : 0;
        int16_t *prog_buf = prog_len ? (int16_t *)malloc(prog_len * sizeof(int16_t)) : NULL;
        size_t rgb_len = (size_t)w * (size_t)h * 3u;
        uint8_t *got = (uint8_t *)malloc(rgb_len);

        for (int fancy = 0; fancy <= 1; fancy++) {
            uint32_t rw = 0, rh = 0;
            long warn = 0;
            uint8_t *ref = (cases[i].in_comps == 4)
                ? lj_decode_cmyk_as_rgb(jpg, jlen, fancy, &rw, &rh)
                : lj_decode_rgb(jpg, jlen, fancy, &rw, &rh, &warn);
            CHECK(ref != NULL && rw == w && rh == h, "%s (fancy=%d): libjpeg decode failed", cases[i].name, fancy);

            JpegInfo dinfo;
            size_t wr = 0;
            uint32_t flags = fancy ? JPEG_FLAG_FANCY_UPSAMPLE : JPEG_FLAG_BOX_UPSAMPLE;
            int32_t rc = rhn_jpeg_decode_rgb_ex(jpg, jlen, work, prog_buf, prog_len, flags, got, rgb_len, &dinfo, &wr);
            CHECK(rc == JPEG_ERR_OK && wr == rgb_len, "%s (fancy=%d): rhn decode failed rc=%d", cases[i].name, fancy, rc);
            if (ref && rc == JPEG_ERR_OK) {
                int md = 999; double psnr = 0.0;
                compare_images(ref, got, rgb_len, &md, &psnr);
                int tol = (cases[i].in_comps == 4) ? 1 : 0;
                CHECK(md <= tol, "%s (fancy=%d): max_diff=%d > %d vs libjpeg (PSNR=%.2f dB)",
                      cases[i].name, fancy, md, tol, psnr);
            }
            free(ref);
        }
        free(got); free(prog_buf); free(jpg); free(in_buf);
    }
    free(work);
}

/* ============================================================================
 * 10. Row-Band Streaming Decoder (`JpegStreamDecoder`) Bit-Exact & Guard Suite
 * ============================================================================ */

static void verify_stream_bit_exact(const char *name, const uint8_t *jpg, size_t jlen,
                                    uint32_t flags, size_t out_stride, JpegWorkspace *work) {
    JpegInfo full_info;
    size_t full_wr = 0;
    JpegInfo pinfo;
    int32_t prc = rhn_jpeg_probe(jpg, jlen, &pinfo);
    CHECK(prc == JPEG_ERR_OK, "stream[%s]: probe failed rc=%d", name, prc);
    if (prc != JPEG_ERR_OK) return;

    size_t full_len = (size_t)pinfo.width * (size_t)pinfo.height * out_stride;
    uint8_t *full_out = (uint8_t *)malloc(full_len);
    uint8_t *stream_out = (uint8_t *)malloc(full_len);
    memset(full_out, 0xA5, full_len);
    memset(stream_out, 0x5A, full_len);

    int32_t frc = (out_stride == 3)
        ? rhn_jpeg_decode_rgb_ex(jpg, jlen, work, NULL, 0, flags, full_out, full_len, &full_info, &full_wr)
        : rhn_jpeg_decode_rgba_ex(jpg, jlen, work, NULL, 0, flags, full_out, full_len, &full_info, &full_wr);
    CHECK(frc == JPEG_ERR_OK && full_wr == full_len, "stream[%s]: full decode failed rc=%d", name, frc);

    JpegStreamDecoder dec;
    JpegInfo sinfo;
    int32_t irc = rhn_jpeg_stream_init(jpg, jlen, work, flags, out_stride, &dec, &sinfo);
    CHECK(irc == JPEG_ERR_OK && sinfo.width == pinfo.width && sinfo.height == pinfo.height,
          "stream[%s]: stream_init failed rc=%d", name, irc);
    if (irc != JPEG_ERR_OK) { free(stream_out); free(full_out); return; }

    uint32_t max_sr = rhn_jpeg_stream_max_strip_rows(&dec);
    CHECK(max_sr >= 1 && max_sr <= 17, "stream[%s]: bad max_strip_rows=%u", name, max_sr);
    size_t strip_cap = (size_t)sinfo.width * (size_t)max_sr * out_stride;
    uint8_t *strip_buf = (uint8_t *)malloc(strip_cap);

    /* Test atomic ERR_OUTPUT_TOO_SMALL retry on row 0 without advancing decoder */
    if (strip_cap > 1) {
        uint32_t r0 = 99; size_t w0 = 99;
        int32_t trc = rhn_jpeg_stream_next_mcu_row(jpg, jlen, work, &dec, strip_buf, 1, &r0, &w0);
        CHECK(trc == JPEG_ERR_OUTPUT_TOO_SMALL && r0 == 0 && w0 == 0,
              "stream[%s]: too-small strip expected -10 got %d", name, trc);
    }

    uint32_t total_rows = 0;
    size_t total_bytes = 0;
    for (int iter = 0; iter < 4096; iter++) {
        uint32_t rows = 0;
        size_t written = 0;
        int32_t nrc = rhn_jpeg_stream_next_mcu_row(jpg, jlen, work, &dec, strip_buf, strip_cap, &rows, &written);
        CHECK(nrc == JPEG_ERR_OK, "stream[%s]: next_mcu_row[%d] failed rc=%d", name, iter, nrc);
        if (nrc != JPEG_ERR_OK) break;
        if (rows == 0) {
            CHECK(written == 0, "stream[%s]: EOF strip had written=%zu", name, written);
            break;
        }
        CHECK(rows <= max_sr && written == (size_t)rows * (size_t)sinfo.width * out_stride,
              "stream[%s]: strip[%d] rows=%u max_sr=%u written=%zu", name, iter, rows, max_sr, written);
        if (total_bytes + written <= full_len) {
            memcpy(stream_out + total_bytes, strip_buf, written);
        }
        total_rows += rows;
        total_bytes += written;
    }

    /* Extra call after EOF must be a clean no-op */
    {
        uint32_t r_eof = 7; size_t w_eof = 7;
        int32_t eof_rc = rhn_jpeg_stream_next_mcu_row(jpg, jlen, work, &dec, strip_buf, strip_cap, &r_eof, &w_eof);
        CHECK(eof_rc == JPEG_ERR_OK && r_eof == 0 && w_eof == 0, "stream[%s]: post-EOF call failed", name);
    }

    CHECK(total_rows == sinfo.height && total_bytes == full_len,
          "stream[%s]: total_rows=%u/%u total_bytes=%zu/%zu",
          name, total_rows, sinfo.height, total_bytes, full_len);
    CHECK(memcmp(full_out, stream_out, full_len) == 0,
          "stream[%s]: streamed strips NOT bit-exact with full-frame decode!", name);

    free(strip_buf);
    free(stream_out);
    free(full_out);
}

static void test_streaming_row_band_suite(void) {
    printf("[10/10] Running Row-Band Streaming (`JpegStreamDecoder`) bit-exact, guard-page & checked-exports suite...\n");
    JpegWorkspace *work = (JpegWorkspace *)malloc(sizeof(JpegWorkspace));

    const struct {
        const char *name;
        uint32_t w, h;
        int in_comps;
        int jpeg_cs;
        int sub;
        int arith;
        int ri;
    } cases[] = {
        { "gray_17x19",       17, 19, 1, 0, JPEG_SUBSAMPLE_GRAY, 0, 0 },
        { "444_33x35",        33, 35, 3, 0, JPEG_SUBSAMPLE_444,  0, 0 },
        { "422_33x35",        33, 35, 3, 0, JPEG_SUBSAMPLE_422,  0, 0 },
        { "420_1x1",           1,  1, 3, 0, JPEG_SUBSAMPLE_420,  0, 0 },
        { "420_17x7",         17,  7, 3, 0, JPEG_SUBSAMPLE_420,  0, 0 },
        { "420_7x9",           7,  9, 3, 0, JPEG_SUBSAMPLE_420,  0, 0 },
        { "420_15x15",        15, 15, 3, 0, JPEG_SUBSAMPLE_420,  0, 0 },
        { "420_16x16",        16, 16, 3, 0, JPEG_SUBSAMPLE_420,  0, 0 },
        { "420_17x17",        17, 17, 3, 0, JPEG_SUBSAMPLE_420,  0, 0 },
        { "420_32x32",        32, 32, 3, 0, JPEG_SUBSAMPLE_420,  0, 0 },
        { "420_19x33",        19, 33, 3, 0, JPEG_SUBSAMPLE_420,  0, 0 },
        { "420_33x35_dri3",   33, 35, 3, 0, JPEG_SUBSAMPLE_420,  0, 3 },
        { "420_64x48",        64, 48, 3, 0, JPEG_SUBSAMPLE_420,  0, 0 },
        { "440_17x7",         17,  7, 3, 0, JPEG_SUBSAMPLE_440,  0, 0 },
        { "440_19x33",        19, 33, 3, 0, JPEG_SUBSAMPLE_440,  0, 0 },
        { "440_17x35",        17, 35, 3, 0, JPEG_SUBSAMPLE_440,  0, 0 },
        { "440_32x32",        32, 32, 3, 0, JPEG_SUBSAMPLE_440,  0, 0 },
        { "ycck_4204_33x35",  33, 35, 4, 5, JPEG_SUBSAMPLE_420,  0, 0 },
        { "cmyk_4444_17x19",  17, 19, 4, 4, JPEG_SUBSAMPLE_444,  0, 0 },
        { "arith_420_48x40",  48, 40, 3, 0, JPEG_SUBSAMPLE_420,  1, 2 },
        { "arith_ycck_33x35", 33, 35, 4, 5, JPEG_SUBSAMPLE_420,  1, 0 },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint32_t w = cases[i].w, h = cases[i].h;
        uint8_t *in_buf = (uint8_t *)malloc((size_t)w * (size_t)h * (size_t)cases[i].in_comps);
        if (cases[i].in_comps == 4) {
            gen_pattern_cmyk(in_buf, w, h, (uint32_t)(200 + i));
        } else if (cases[i].in_comps == 3) {
            gen_pattern_rgb(in_buf, w, h, (uint32_t)(200 + i));
        } else {
            uint8_t *tmp = (uint8_t *)malloc((size_t)w * (size_t)h * 3u);
            gen_pattern_rgb(tmp, w, h, (uint32_t)(200 + i));
            for (size_t p = 0; p < (size_t)w * (size_t)h; p++) in_buf[p] = tmp[p * 3];
            free(tmp);
        }
        size_t jlen = 0;
        uint8_t *jpg = lj_encode_ext(in_buf, w, h, cases[i].in_comps, cases[i].jpeg_cs,
                                     cases[i].sub, 85, 1, 0, cases[i].arith, cases[i].arith ? 1 : 0,
                                     cases[i].ri, 1, &jlen);
        CHECK(jpg != NULL && jlen > 20, "stream[%s]: encode failed", cases[i].name);
        if (jpg) {
            verify_stream_bit_exact(cases[i].name, jpg, jlen, JPEG_FLAG_FANCY_UPSAMPLE, 3, work);
            verify_stream_bit_exact(cases[i].name, jpg, jlen, JPEG_FLAG_BOX_UPSAMPLE, 4, work);
            free(jpg);
        }
        free(in_buf);
    }

    /* Stream 12-bit Extended SOF1 bit-exact vs full-frame 8-bit downscale */
    {
        Buf jpg12; buf_init(&jpg12);
        build_12bit_jpeg(&jpg12, 33, 35, 3, 1, 0);
        verify_stream_bit_exact("12bit_sof1_420_33x35", jpg12.data, jpg12.len, JPEG_FLAG_BOX_UPSAMPLE, 3, work);
        verify_stream_bit_exact("12bit_sof1_420_33x35_rgba", jpg12.data, jpg12.len, JPEG_FLAG_FANCY_UPSAMPLE, 4, work);
        buf_free(&jpg12);
    }

    /* Reject Progressive SOF2 & truncated stream cleanly, + PROT_NONE guard-page strip + checked exports */
    {
        uint32_t w = 48, h = 40;
        uint8_t *rgb = (uint8_t *)malloc((size_t)w * (size_t)h * 3u);
        gen_pattern_rgb(rgb, w, h, 303);
        size_t plen = 0, blen = 0;
        uint8_t *pjpg = lj_encode_ext(rgb, w, h, 3, 0, JPEG_SUBSAMPLE_420, 85, 1, 1, 0, 0, 0, 0, &plen);
        uint8_t *bjpg = lj_encode_ext(rgb, w, h, 3, 0, JPEG_SUBSAMPLE_420, 85, 1, 0, 0, 0, 0, 0, &blen);
        JpegStreamDecoder dec; JpegInfo info;
        CHECK(rhn_jpeg_stream_init(pjpg, plen, work, 0, 3, &dec, &info) == JPEG_ERR_UNSUPPORTED,
              "stream: progressive SOF2 should return ERR_UNSUPPORTED");
        /* Sticky error after failed init: subsequent next_mcu_row must NOT report clean EOF */
        {
            uint8_t dummy[16]; uint32_t r_bad = 9; size_t w_bad = 9;
            int32_t rc_bad = rhn_jpeg_stream_next_mcu_row(pjpg, plen, work, &dec, dummy, sizeof(dummy), &r_bad, &w_bad);
            CHECK(rc_bad == JPEG_ERR_INVALID_ARG && r_bad == 0 && w_bad == 0,
                  "stream: call after failed init expected ERR_INVALID_ARG got %d", rc_bad);
        }

        /* Truncated stream (missing EOI) must fail on final strip and stay sticky-error */
        CHECK(rhn_jpeg_stream_init(bjpg, blen - 2, work, 0, 3, &dec, &info) == JPEG_ERR_OK,
              "stream: trunc init failed");
        size_t strip_cap = (size_t)w * (size_t)rhn_jpeg_stream_max_strip_rows(&dec) * 3u;
        /* PROT_NONE guard page immediately after strip buffer */
        size_t pg = (size_t)sysconf(_SC_PAGESIZE);
        size_t map_sz = ((strip_cap + pg - 1) / pg + 1) * pg;
        uint8_t *region = (uint8_t *)mmap(NULL, map_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        CHECK(region != MAP_FAILED, "stream: mmap guard failed");
        if (region != MAP_FAILED) {
            mprotect(region + map_sz - pg, pg, PROT_NONE);
            uint8_t *guarded_strip = region + map_sz - pg - strip_cap;
            int saw_err = 0;
            for (int iter = 0; iter < 64; iter++) {
                uint32_t rows = 0; size_t wr = 0;
                int32_t rc = rhn_jpeg_stream_next_mcu_row(bjpg, blen - 2, work, &dec, guarded_strip, strip_cap, &rows, &wr);
                if (rc != JPEG_ERR_OK) { saw_err = 1; break; }
                if (rows == 0) break;
            }
            CHECK(saw_err, "stream: missing EOI was not rejected on final strip");
            /* Subsequent call after error must return sticky ERR_INVALID_ARG (not ERR_OK) */
            {
                uint32_t r2 = 9; size_t w2 = 9;
                int32_t rc2 = rhn_jpeg_stream_next_mcu_row(bjpg, blen - 2, work, &dec, guarded_strip, strip_cap, &r2, &w2);
                CHECK(rc2 == JPEG_ERR_INVALID_ARG && r2 == 0 && w2 == 0,
                      "stream: call after decode error expected sticky ERR_INVALID_ARG got %d", rc2);
            }

            /* Altered/tampered decoder state must be rejected cleanly with zero writes past guarded strip */
            {
                CHECK(rhn_jpeg_stream_init(bjpg, blen, work, 0, 3, &dec, &info) == JPEG_ERR_OK,
                      "stream: tamper init ok");
                dec.mcu_cols += 1u; /* tamper geometry */
                uint32_t rt = 9; size_t wt = 9;
                int32_t rct = rhn_jpeg_stream_next_mcu_row(bjpg, blen, work, &dec, guarded_strip, strip_cap, &rt, &wt);
                CHECK(rct == JPEG_ERR_INVALID_ARG && rt == 0 && wt == 0,
                      "stream: tampered mcu_cols expected ERR_INVALID_ARG got %d", rct);
                /* And remains sticky-error */
                rct = rhn_jpeg_stream_next_mcu_row(bjpg, blen, work, &dec, guarded_strip, strip_cap, &rt, &wt);
                CHECK(rct == JPEG_ERR_INVALID_ARG, "stream: tampered state remained sticky-error");
            }

            /* Checked exports contract test on streaming API with guarded strip */
            int32_t res = -1;
            rhenium_checked_status_t st = rhn_jpeg_stream_init_checked(bjpg, blen, work, 0, 3, &dec, &info, &res);
            CHECK(st == RHENIUM_CHECKED_OK && res == JPEG_ERR_OK, "checked stream_init ok");
            uint32_t sr = 0;
            st = rhn_jpeg_stream_max_strip_rows_checked(&dec, &sr);
            CHECK(st == RHENIUM_CHECKED_OK && sr == 17, "checked stream_max_strip_rows=%u", sr);
            uint32_t rows = 0; size_t wr = 0;
            st = rhn_jpeg_stream_next_mcu_row_checked(bjpg, blen, work, &dec, guarded_strip, strip_cap, &rows, &wr, &res);
            CHECK(st == RHENIUM_CHECKED_OK && res == JPEG_ERR_OK && rows == 15,
                  "checked stream_next_mcu_row row0 st=%d res=%d rows=%u", (int)st, res, rows);
            /* NULL pointer check */
            st = rhn_jpeg_stream_next_mcu_row_checked(bjpg, blen, NULL, &dec, guarded_strip, strip_cap, &rows, &wr, &res);
            CHECK(st == RHENIUM_CHECKED_ERR_NULL_POINTER, "checked stream_next NULL work st=%d", (int)st);
            /* Overlap check: dst_strip overlapping src */
            if (blen <= strip_cap) {
                memcpy(guarded_strip, bjpg, blen);
                st = rhn_jpeg_stream_next_mcu_row_checked(guarded_strip, blen, work, &dec, guarded_strip, strip_cap, &rows, &wr, &res);
                CHECK(st == RHENIUM_CHECKED_ERR_OVERLAP, "checked stream_next overlap st=%d", (int)st);
            }
            munmap(region, map_sz);
        }
        free(bjpg); free(pjpg); free(rgb);
    }

    free(work);
}

int main(void) {
    if (!load_libjpeg()) {
        fprintf(stderr, "FATAL: failed to dlopen libjpeg.so.62 for differential testing!\n");
        return 2;
    }
    test_differential_suite();
    test_encoder_interop();
    test_adversarial_cve_suite();
    test_conformance_regressions();
    test_guard_page_truncations();
    test_checked_exports();
    test_ffmpeg_differential();
    test_cmyk_ycck_suite();
    test_12bit_extended_suite();
    test_arithmetic_jpeg_suite();
    test_streaming_row_band_suite();

    printf("\n=== jpeg.codec test summary: %d passed, %d failed ===\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
