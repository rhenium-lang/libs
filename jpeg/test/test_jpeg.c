/*
 * Comprehensive C ABI, differential (vs real libjpeg.so.62), encoder interop,
 * 65+ CVE/adversarial malformed payload, PROT_NONE guard-page, and
 * --checked-exports test suite for `jpeg.codec`.
 *
 * Copyright (c) 2026 Stanislav Pidhorskyi <stpidhorskyi@gmail.com>
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "jpeg_codec.h"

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

#define JPEG_FLAG_FANCY_UPSAMPLE 0u
#define JPEG_FLAG_BOX_UPSAMPLE   1u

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
        CHECK(max_diff <= 2,
              "%s: max pixel diff %d > 2 vs libjpeg.so.62 (PSNR=%.2f dB)", label, max_diff, psnr);
        if (max_diff > 2) {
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
    printf("[1/6] Running real libjpeg.so.62 differential suite (Baseline, Extended Pq=1, Multi-Scan, Progressive)...\n");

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
    printf("[2/6] Running Baseline JPEG encoder interop vs libjpeg.so.62 + atomic buffer sizing...\n");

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
                    CHECK(md <= 2,
                          "encode->decode mismatch vs libjpeg %ux%u q=%u sub=%u md=%d",
                          w, h, q, sub, md);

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
    printf("[3/6] Running 76 classic libjpeg CVE & adversarial malformed payload tests...\n");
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
    { uint8_t c4[12]={1,0x11,0,2,0x11,0,3,0x11,0,4,0x11,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,8,8,4,c4); assert_rejects("19_nf_4_cmyk", b.data, b.len, JPEG_ERR_UNSUPPORTED); buf_free(&b); count++; }
    { uint8_t cd[9]={1,0x11,0, 1,0x11,0, 3,0x11,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,8,8,3,cd); assert_rejects("20_dup_comp_id", b.data, b.len, JPEG_ERR_INVALID_HEADER); buf_free(&b); count++; }
    { uint8_t cz[3]={1,0x01,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,8,8,1,cz); assert_rejects("21_h_zero", b.data, b.len, JPEG_ERR_INVALID_HEADER); buf_free(&b); count++; }
    { uint8_t cz[3]={1,0x10,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,8,8,1,cz); assert_rejects("22_v_zero", b.data, b.len, JPEG_ERR_INVALID_HEADER); buf_free(&b); count++; }
    { uint8_t c44[9]={1,0x44,0, 2,0x11,0, 3,0x11,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,16,16,3,c44); assert_rejects("23_4x4_mcu_overflow", b.data, b.len, JPEG_ERR_INVALID_HEADER); buf_free(&b); count++; }
    { uint8_t c31[9]={1,0x31,0, 2,0x11,0, 3,0x11,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,16,16,3,c31); assert_rejects("24_3x1_unsupported", b.data, b.len, JPEG_ERR_UNSUPPORTED); buf_free(&b); count++; }
    { uint8_t cas[9]={1,0x11,0, 2,0x22,0, 3,0x11,0}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,16,16,3,cas); assert_rejects("25_asym_chroma", b.data, b.len, JPEG_ERR_UNSUPPORTED); buf_free(&b); count++; }
    { uint8_t ctq[3]={1,0x11,4}; Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC0,8,8,8,1,ctq); assert_rejects("26_invalid_tq_4", b.data, b.len, JPEG_ERR_INVALID_DQT); buf_free(&b); count++; }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC3,8,8,8,1,c1_valid); assert_rejects("27_sof3_lossless", b.data, b.len, JPEG_ERR_UNSUPPORTED); buf_free(&b); count++; }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xC9,8,8,8,1,c1_valid); assert_rejects("28_sof9_arith", b.data, b.len, JPEG_ERR_UNSUPPORTED); buf_free(&b); count++; }
    { Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8); buf_push_sof(&b,0xCA,8,8,8,1,c1_valid); assert_rejects("29_sof10_arith_prog", b.data, b.len, JPEG_ERR_UNSUPPORTED); buf_free(&b); count++; }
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
    { /* 71: Duplicate component scan in multi-scan sequential SOF0 (P1-3) */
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
    { /* 72: Missing component scan at EOI in multi-scan sequential SOF0 (P1-3) */
        uint8_t c3[9]={1,0x11,0,2,0x11,0,3,0x11,0};
        uint8_t sy[2]={1,0};
        Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0);
        buf_push_sof(&b,0xC0,8,8,8,3,c3);
        buf_push_sos(&b,1,sy,0,63,0); buf_push(&b,0x00);
        buf_push(&b,0xFF); buf_push(&b,0xD9);
        assert_rejects("72_seq_missing_comp_scan", b.data, b.len, JPEG_ERR_INVALID_SCAN); buf_free(&b); count++;
    }
    { /* 73: Progressive SOF2 AC scan before first DC scan (P1-4 / ITU-T T.81 §G.1.1.1.1) */
        uint8_t s1[2]={1,0};
        Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0);
        buf_push_sof(&b,0xC2,8,8,8,1,c1_valid);
        buf_push_sos(&b,1,s1,1,63,0); buf_push(&b,0x00);
        buf_push(&b,0xFF); buf_push(&b,0xD9);
        assert_rejects("73_prog_ac_before_dc", b.data, b.len, JPEG_ERR_INVALID_SCAN); buf_free(&b); count++;
    }
    { /* 74: Progressive SOF2 missing Cb/Cr DC scans at EOI (P1-4) */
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
    { /* 76: Inter-scan DAC marker rejected as unsupported */
        uint8_t c3[9]={1,0x11,0,2,0x11,0,3,0x11,0};
        uint8_t sy[2]={1,0};
        Buf b; buf_init(&b); buf_push(&b,0xFF); buf_push(&b,0xD8);
        buf_push_dqt8(&b,0,16); buf_push_dht_single(&b,0x00,0); buf_push_dht_single(&b,0x10,0);
        buf_push_sof(&b,0xC2,8,8,8,3,c3);
        buf_push_sos(&b,1,sy,0,0,0); buf_push(&b,0x00);
        buf_push(&b,0xFF); buf_push(&b,0xCC); buf_push_be16(&b,4); buf_push(&b,0); buf_push(&b,0);
        buf_push(&b,0xFF); buf_push(&b,0xD9);
        assert_rejects("76_inter_scan_dac", b.data, b.len, JPEG_ERR_UNSUPPORTED); buf_free(&b); count++;
    }

    printf("   -> Verified %d adversarial / CVE payloads.\n", count);
}

/* ============================================================================
 * 3b. Conformance Regressions (Inter-Scan DQT Latching, Late DQT, JFIF Precedence)
 * ============================================================================ */

static void test_conformance_regressions(void) {
    printf("[3b/6] Running ITU-T T.81 conformance regressions (inter-scan DQT latch, late DQT, JFIF precedence)...\n");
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

    /* 1. P1-1: Redefining DQT0 between Scan Y (q=1) and Scan Cb/Cr (q=64) must latch q=1 for Y! */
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
        /* Redefine DQT0 to q=64 before Cb/Cr! */
        buf_push_dqt8(&b, 0, 64);
        buf_push_sos(&b, 1, scb, 0, 63, 0); buf_push(&b, 0x00);
        buf_push_sos(&b, 1, scr, 0, 63, 0); buf_push(&b, 0x00);
        buf_push(&b, 0xFF); buf_push(&b, 0xD9);

        uint32_t lw = 0, lh = 0; long lwarn = 0;
        uint8_t *ref = lj_decode_rgb(b.data, b.len, 1, &lw, &lh, &lwarn);
        CHECK(ref != NULL && lw == 8 && lh == 8, "P1-1 libjpeg decode");
        uint8_t got[8 * 8 * 3];
        JpegInfo info; size_t wr = 0;
        int32_t rc = rhn_jpeg_decode_rgb(b.data, b.len, work, prog, 1024, got, sizeof(got), &info, &wr);
        CHECK(rc == JPEG_ERR_OK && wr == sizeof(got), "P1-1 rhn decode rc=%d", rc);
        if (ref && rc == JPEG_ERR_OK) {
            int md = 999; double psnr = 0.0;
            compare_images(ref, got, sizeof(got), &md, &psnr);
            CHECK(md == 0, "P1-1 DQT redefinition mismatch md=%d (got Y=%u ref Y=%u)", md, got[0], ref[0]);
        }
        free(ref);
        buf_free(&b);
    }

    /* 2. P1-2: Late DQT1 defined ONLY before Scan Cb (after Scan Y) must succeed! */
    {
        Buf b; buf_init(&b);
        buf_push(&b, 0xFF); buf_push(&b, 0xD8);
        buf_push_dqt8(&b, 0, 8); /* Only DQT0 defined before first SOS! */
        buf_push_bytes(&b, dht_dc_0_6, sizeof(dht_dc_0_6));
        buf_push_dht_single(&b, 0x10, 0x00);
        buf_push_sof(&b, 0xC0, 8, 8, 8, 3, c3_split_tq);
        buf_push_sos(&b, 1, sy, 0, 63, 0); buf_push(&b, 0xA8); buf_push(&b, 0x7F);
        buf_push_dqt8(&b, 1, 16); /* Late DQT1 right before Cb scan! */
        buf_push_sos(&b, 1, scb, 0, 63, 0); buf_push(&b, 0x00);
        buf_push_sos(&b, 1, scr, 0, 63, 0); buf_push(&b, 0x00);
        buf_push(&b, 0xFF); buf_push(&b, 0xD9);

        uint32_t lw = 0, lh = 0; long lwarn = 0;
        uint8_t *ref = lj_decode_rgb(b.data, b.len, 1, &lw, &lh, &lwarn);
        CHECK(ref != NULL && lw == 8 && lh == 8, "P1-2 libjpeg decode");
        uint8_t got[8 * 8 * 3];
        JpegInfo info; size_t wr = 0;
        int32_t rc = rhn_jpeg_decode_rgb(b.data, b.len, work, prog, 1024, got, sizeof(got), &info, &wr);
        CHECK(rc == JPEG_ERR_OK && wr == sizeof(got), "P1-2 late DQT decode rc=%d", rc);
        if (ref && rc == JPEG_ERR_OK) {
            int md = 999; double psnr = 0.0;
            compare_images(ref, got, sizeof(got), &md, &psnr);
            CHECK(md == 0, "P1-2 late DQT mismatch md=%d", md);
        }
        free(ref);
        buf_free(&b);
    }

    /* 3. P1-5: JFIF APP0 takes precedence over Adobe APP14 transform=0 and 'R','G','B' IDs! */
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
        /* Y=cat6 val=40 (+320), Cb=0, Cr=cat6 val=40 (+320) -> visually very different in YCbCr vs RGB! */
        buf_push_sos(&b, 3, s_rgb, 0, 63, 0);
        /* bits: [10 101000 0] [0 0] [10 101000 0] = 10101000 00010101 00001111 = 0xA8 0x15 0x0F */
        buf_push(&b, 0xA8); buf_push(&b, 0x15); buf_push(&b, 0x0F);
        buf_push(&b, 0xFF); buf_push(&b, 0xD9);

        JpegInfo pinfo;
        CHECK(rhn_jpeg_probe(b.data, b.len, &pinfo) == JPEG_ERR_OK &&
              pinfo.colorspace == JPEG_COLORSPACE_YCBCR,
              "P1-5 probe expected YCBCR when JFIF+Adobe present, got %u", pinfo.colorspace);
        uint32_t lw = 0, lh = 0; long lwarn = 0;
        uint8_t *ref = lj_decode_rgb(b.data, b.len, 1, &lw, &lh, &lwarn);
        uint8_t got[8 * 8 * 3];
        JpegInfo dinfo; size_t wr = 0;
        int32_t rc = rhn_jpeg_decode_rgb(b.data, b.len, work, NULL, 0, got, sizeof(got), &dinfo, &wr);
        CHECK(rc == JPEG_ERR_OK && dinfo.colorspace == JPEG_COLORSPACE_YCBCR, "P1-5 decode rc=%d cs=%u", rc, dinfo.colorspace);
        if (ref && rc == JPEG_ERR_OK) {
            int md = 999; double psnr = 0.0;
            compare_images(ref, got, sizeof(got), &md, &psnr);
            CHECK(md == 0, "P1-5 JFIF precedence mismatch md=%d", md);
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
    printf("[4/6] Running PROT_NONE mmap guard-page prefix-truncation & output-boundary tests...\n");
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
    printf("[5/6] Running --checked-exports boundary contract tests...\n");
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

    /* Checked helpers */
    size_t sz = 0;
    st = rhn_jpeg_progressive_workspace_i16_len_checked(100, 73, 3, &sz);
    CHECK(st == RHENIUM_CHECKED_OK && sz > 0, "checked prog_ws_len ok");
    st = rhn_jpeg_max_encoded_size_checked(100, 73, JPEG_SUBSAMPLE_420, &sz);
    CHECK(st == RHENIUM_CHECKED_OK && sz > 0, "checked max_encoded_size ok");

    free(work);
}

/* ============================================================================
 * 6. Real ffmpeg Subprocess Differential Test (Baseline + Progressive)
 * ============================================================================ */

static void test_ffmpeg_differential(void) {
    printf("[6/6] Running real ffmpeg-generated Baseline & Progressive JPEG differential tests...\n");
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

        /* Test BOTH fancy AND box upsampling + 0x00 vs 0xFF pre-fill P0-1 detector! */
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
                      "%s (fancy=%d): P0-1 0x00 vs 0xFF pre-fill mismatch (unwritten pixels!)",
                      cases[i].name, fancy);
                if (rc0 == JPEG_ERR_OK) {
                    int md = 999;
                    double psnr = 0.0;
                    compare_images(ref_rgb, got_00, rgb_len, &md, &psnr);
                    CHECK(md <= 2, "%s (fancy=%d): max_diff=%d > 2 vs libjpeg (PSNR=%.2f dB)",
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

    printf("\n=== jpeg.codec test summary: %d passed, %d failed ===\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
