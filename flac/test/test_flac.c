/*
 * Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
 * SPDX-License-Identifier: (Apache-2.0 OR MIT) AND BSD-3-Clause
 *
 * Attribution (RFC 9639 & Xiph.Org Foundation libFLAC):
 *   Copyright (C) 2000-2009 Josh Coalson
 *   Copyright (C) 2011-2025 Xiph.Org Foundation
 *
 * Comprehensive C ABI unit, RFC 9639 conformance, real-ffmpeg bit-exact decoder & encoder
 * differential (levels 0..8, 8/16/24-bit, 1/2/6ch, MD5 & CRC-8/16), O(1)-RAM streaming
 * pull decoder & push encoder, 37 malformed-stream payloads, PROT_NONE guard-page truncation,
 * and --checked-exports test suite for `flac.meta`, `flac.decoder`, and `flac.encoder`.
 */

#define _GNU_SOURCE
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "flac_decoder.h"
#include "flac_encoder.h"
#include "flac_meta.h"

#define FLAC_DEC_NEED_MORE_INPUT 2
#define FLAC_DEC_EOF 1
#define FLAC_DEC_OK 0
#define FLAC_DEC_ERR_INVALID_ARG (-1)
#define FLAC_DEC_ERR_INVALID_STATE (-2)
#define FLAC_DEC_ERR_TRUNCATED (-3)
#define FLAC_DEC_ERR_OUTPUT_TOO_SMALL (-4)
#define FLAC_DEC_ERR_INPUT_TOO_LARGE (-5)
#define FLAC_DEC_ERR_INVALID_HEADER (-6)
#define FLAC_DEC_ERR_INVALID_SUBFRAME (-7)
#define FLAC_DEC_ERR_INVALID_LPC (-8)
#define FLAC_DEC_ERR_INVALID_RESIDUAL (-9)
#define FLAC_DEC_ERR_SAMPLE_OVERFLOW (-10)
#define FLAC_DEC_ERR_NONZERO_PADDING (-11)
#define FLAC_DEC_ERR_CRC16_MISMATCH (-12)
#define FLAC_DEC_ERR_UNSUPPORTED_DEPTH (-13)

static uint64_t g_checks = 0;

#define CHECK(cond)                                                               \
    do {                                                                          \
        g_checks++;                                                               \
        if (!(cond)) {                                                            \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);     \
            exit(1);                                                              \
        }                                                                         \
    } while (0)

/* =========================================================================
 * Minimal Bit-Writer for Exact Synthetic RFC 9639 FLAC Test Fixtures
 * ========================================================================= */

typedef struct BitWriter {
    uint8_t* buf;
    size_t cap;
    size_t byte_pos;
    uint8_t cur;
    int bits_in_cur;
} BitWriter;

static void bw_init(BitWriter* bw, uint8_t* buf, size_t cap) {
    bw->buf = buf;
    bw->cap = cap;
    bw->byte_pos = 0;
    bw->cur = 0;
    bw->bits_in_cur = 0;
}

static void bw_write_bits(BitWriter* bw, uint64_t val, int n) {
    for (int i = n - 1; i >= 0; i--) {
        bw->cur = (uint8_t)((bw->cur << 1) | (uint8_t)((val >> i) & 1u));
        bw->bits_in_cur++;
        if (bw->bits_in_cur == 8) {
            CHECK(bw->byte_pos < bw->cap);
            bw->buf[bw->byte_pos++] = bw->cur;
            bw->cur = 0;
            bw->bits_in_cur = 0;
        }
    }
}

static void bw_write_signed(BitWriter* bw, int64_t val, int n) {
    uint64_t mask = (n == 64) ? ~0ULL : ((1ULL << n) - 1ULL);
    bw_write_bits(bw, (uint64_t)val & mask, n);
}

static void bw_write_unary(BitWriter* bw, uint32_t zeros) {
    for (uint32_t i = 0; i < zeros; i++) {
        bw_write_bits(bw, 0, 1);
    }
    bw_write_bits(bw, 1, 1);
}

static void bw_write_rice(BitWriter* bw, int64_t residual, int param) {
    uint64_t folded = (residual >= 0) ? ((uint64_t)residual << 1) : (((uint64_t)(-residual) << 1) - 1ULL);
    uint64_t q = folded >> param;
    uint64_t rem = folded & ((1ULL << param) - 1ULL);
    bw_write_unary(bw, (uint32_t)q);
    if (param > 0) {
        bw_write_bits(bw, rem, param);
    }
}

static void bw_align_zero(BitWriter* bw) {
    if (bw->bits_in_cur > 0) {
        bw_write_bits(bw, 0, 8 - bw->bits_in_cur);
    }
}

static void bw_write_streaminfo(
    BitWriter* bw,
    uint16_t min_bs,
    uint16_t max_bs,
    uint32_t sr,
    uint8_t ch,
    uint8_t bps,
    uint64_t total_samples
) {
    /* "fLaC" */
    bw_write_bits(bw, 0x664c6143u, 32);
    /* is_last = 1, type = 0 (STREAMINFO), len = 34 */
    bw_write_bits(bw, 0x80, 8);
    bw_write_bits(bw, 34, 24);
    bw_write_bits(bw, min_bs, 16);
    bw_write_bits(bw, max_bs, 16);
    bw_write_bits(bw, 0, 24); /* min_frame_size */
    bw_write_bits(bw, 0, 24); /* max_frame_size */
    bw_write_bits(bw, sr, 20);
    bw_write_bits(bw, (uint64_t)(ch - 1u), 3);
    bw_write_bits(bw, (uint64_t)(bps - 1u), 5);
    bw_write_bits(bw, total_samples, 36);
    /* 16-byte MD5 = 0 */
    for (int i = 0; i < 16; i++) {
        bw_write_bits(bw, 0, 8);
    }
}

static size_t bw_begin_frame_header(
    BitWriter* bw,
    uint16_t block_size,
    uint8_t ch_assign,
    uint8_t ss_code,
    uint8_t frame_num
) {
    CHECK(bw->bits_in_cur == 0);
    size_t start = bw->byte_pos;
    bw_write_bits(bw, 0xFF, 8);
    bw_write_bits(bw, 0xF8, 8); /* fixed blocksize */
    /* bs_code = 7 (16-bit uncommon blocksize-1), sr_code = 0 (from STREAMINFO) */
    bw_write_bits(bw, (7u << 4) | 0u, 8);
    bw_write_bits(bw, ((uint32_t)ch_assign << 4) | ((uint32_t)ss_code << 1), 8);
    bw_write_bits(bw, frame_num, 8); /* 1-byte UTF-8 frame number (< 128) */
    bw_write_bits(bw, (uint16_t)(block_size - 1u), 16);
    uint8_t crc8 = rhn_flac_crc8(bw->buf + start, bw->byte_pos - start);
    bw_write_bits(bw, crc8, 8);
    return start;
}

static void bw_finish_frame_crc16(BitWriter* bw, size_t frame_start) {
    bw_align_zero(bw);
    uint16_t crc16 = rhn_flac_crc16(bw->buf + frame_start, bw->byte_pos - frame_start);
    bw_write_bits(bw, crc16, 16);
}

/* =========================================================================
 * 1. Synthetic RFC 9639 Unit Tests (All Subframe Types, Stereo Modes, 32-bit,
 *    Wasted Bits, RICE/RICE2, Escape raw_bps=0 & >0)
 * ========================================================================= */

static void test_synthetic_all_features(void) {
    uint8_t flac[16384];
    int32_t pcm32[4096];
    int16_t pcm16[4096];

    /* 1A. CONSTANT + VERBATIM + wasted_bits (2 channels, 16-bit, block_size = 16) */
    {
        BitWriter bw;
        bw_init(&bw, flac, sizeof(flac));
        bw_write_streaminfo(&bw, 16, 16, 44100, 2, 16, 16);
        size_t f0 = bw_begin_frame_header(&bw, 16, 1 /* 2ch indep */, 4 /* 16-bit */, 0);

        /* Ch0: CONSTANT with wasted_bits = 3 -> eff_bps = 13, val = -123 -> full = -984 */
        bw_write_bits(&bw, (0u << 1) | 1u, 8); /* type=0, wasted=1 */
        bw_write_unary(&bw, 2);                /* wasted_bits = 2 + 1 = 3 */
        bw_write_signed(&bw, -123, 13);

        /* Ch1: VERBATIM with wasted_bits = 2 -> eff_bps = 14 */
        bw_write_bits(&bw, (1u << 1) | 1u, 8); /* type=1, wasted=1 */
        bw_write_unary(&bw, 1);                /* wasted_bits = 1 + 1 = 2 */
        for (int i = 0; i < 16; i++) {
            bw_write_signed(&bw, (i - 8) * 100, 14);
        }
        bw_finish_frame_crc16(&bw, f0);

        FlacDecoder dec;
        size_t n32 = 0;
        CHECK(rhn_flac_decode_all_i32(flac, bw.byte_pos, &dec, pcm32, 4096, &n32) == FLAC_DEC_OK);
        CHECK(n32 == 32);
        CHECK(dec.sample_rate == 44100 && dec.channels == 2 && dec.bits_per_sample == 16);
        for (int i = 0; i < 16; i++) {
            CHECK(pcm32[i * 2] == (-123 * 8));
            CHECK(pcm32[i * 2 + 1] == (((i - 8) * 100) * 4));
        }
        size_t n16 = 0;
        CHECK(rhn_flac_decode_all_i16(flac, bw.byte_pos, &dec, pcm16, 4096, &n16) == FLAC_DEC_OK);
        CHECK(n16 == 32);
        for (int i = 0; i < 32; i++) {
            CHECK((int32_t)pcm16[i] == pcm32[i]);
        }
    }

    /* 1B. FIXED orders 0..4 + RICE2 + Escape partitions (raw_bps=0 and raw_bps=12) */
    for (int ord = 0; ord <= 4; ord++) {
        int32_t expected[32];
        for (int i = 0; i < 32; i++) {
            expected[i] = (i * i * 7 - i * 41 + 1000) % 12000;
        }
        BitWriter bw;
        bw_init(&bw, flac, sizeof(flac));
        bw_write_streaminfo(&bw, 32, 32, 48000, 1, 16, 32);
        size_t f0 = bw_begin_frame_header(&bw, 32, 0 /* mono */, 4 /* 16-bit */, 0);

        /* Subframe: FIXED(ord), no wasted bits */
        bw_write_bits(&bw, (uint64_t)((8 + ord) << 1), 8);
        for (int i = 0; i < ord; i++) {
            bw_write_signed(&bw, expected[i], 16);
        }
        /* Coding method = 1 (RICE2), partition_order = 1 (2 partitions of 16) */
        bw_write_bits(&bw, 1, 2);
        bw_write_bits(&bw, 1, 4);

        /* Partition 0: RICE2 param = 4 */
        bw_write_bits(&bw, 4, 5);
        for (int i = ord; i < 16; i++) {
            int64_t pred = 0;
            if (ord == 1) pred = expected[i - 1];
            else if (ord == 2) pred = 2 * expected[i - 1] - expected[i - 2];
            else if (ord == 3) pred = 3 * expected[i - 1] - 3 * expected[i - 2] + expected[i - 3];
            else if (ord == 4) pred = 4 * expected[i - 1] - 6 * expected[i - 2] + 4 * expected[i - 3] - expected[i - 4];
            bw_write_rice(&bw, expected[i] - pred, 4);
        }

        /* Partition 1: escape code 31 -> raw_bps = 15 (or raw_bps = 0 when ord==0 and we zero expected) */
        bw_write_bits(&bw, 31, 5);
        if (ord == 0) {
            for (int i = 16; i < 32; i++) expected[i] = 0;
            bw_write_bits(&bw, 0, 5); /* raw_bps = 0 -> all zeros! */
        } else {
            bw_write_bits(&bw, 16, 5);
            for (int i = 16; i < 32; i++) {
                int64_t pred = 0;
                if (ord == 1) pred = expected[i - 1];
                else if (ord == 2) pred = 2 * expected[i - 1] - expected[i - 2];
                else if (ord == 3) pred = 3 * expected[i - 1] - 3 * expected[i - 2] + expected[i - 3];
                else if (ord == 4) pred = 4 * expected[i - 1] - 6 * expected[i - 2] + 4 * expected[i - 3] - expected[i - 4];
                bw_write_signed(&bw, expected[i] - pred, 16);
            }
        }
        bw_finish_frame_crc16(&bw, f0);

        FlacDecoder dec;
        size_t n = 0;
        CHECK(rhn_flac_decode_all_i32(flac, bw.byte_pos, &dec, pcm32, 4096, &n) == FLAC_DEC_OK);
        CHECK(n == 32);
        for (int i = 0; i < 32; i++) {
            CHECK(pcm32[i] == expected[i]);
        }
    }

    /* 1C. 32-bit stereo ALL 3 decorrelation modes (Left-Side, Right-Side, Mid-Side)
     *     hitting extreme 33-bit side values (`L = INT32_MIN, R = INT32_MAX`, etc.)! */
    int32_t extreme_L[16] = {
        INT32_MIN, INT32_MAX, INT32_MIN, 0, -1, 1, -1234567890, 1234567890,
        INT32_MAX - 1, INT32_MIN + 1, -500000000, 500000000, 42, -43, 1000000000, -1000000000
    };
    int32_t extreme_R[16] = {
        INT32_MAX, INT32_MIN, INT32_MIN, 0, 1, -1, 1234567890, -1234567890,
        INT32_MIN + 1, INT32_MAX - 1, 500000000, -500000000, -43, 42, -1000000000, 1000000000
    };
    uint8_t modes[3] = {8 /* Left-Side */, 9 /* Right-Side */, 10 /* Mid-Side */};
    for (int m = 0; m < 3; m++) {
        uint8_t mode = modes[m];
        BitWriter bw;
        bw_init(&bw, flac, sizeof(flac));
        bw_write_streaminfo(&bw, 16, 16, 48000, 2, 32, 16);
        size_t f0 = bw_begin_frame_header(&bw, 16, mode, 7 /* 32-bit */, 0);

        /* Ch0: VERBATIM */
        bw_write_bits(&bw, (1u << 1), 8);
        for (int i = 0; i < 16; i++) {
            int64_t L = extreme_L[i];
            int64_t R = extreme_R[i];
            if (mode == 8) bw_write_signed(&bw, L, 32);
            else if (mode == 9) bw_write_signed(&bw, L - R, 33);
            else bw_write_signed(&bw, (L + R) >> 1, 32);
        }
        /* Ch1: VERBATIM */
        bw_write_bits(&bw, (1u << 1), 8);
        for (int i = 0; i < 16; i++) {
            int64_t L = extreme_L[i];
            int64_t R = extreme_R[i];
            if (mode == 8) bw_write_signed(&bw, L - R, 33);
            else if (mode == 9) bw_write_signed(&bw, R, 32);
            else bw_write_signed(&bw, L - R, 33);
        }
        bw_finish_frame_crc16(&bw, f0);

        FlacDecoder dec;
        size_t n = 0;
        CHECK(rhn_flac_decode_all_i32(flac, bw.byte_pos, &dec, pcm32, 4096, &n) == FLAC_DEC_OK);
        CHECK(n == 32);
        for (int i = 0; i < 16; i++) {
            CHECK(pcm32[i * 2] == extreme_L[i]);
            CHECK(pcm32[i * 2 + 1] == extreme_R[i]);
        }

        /* 32-bit stream rejected cleanly by i16 API */
        size_t n16 = 0;
        CHECK(rhn_flac_decode_all_i16(flac, bw.byte_pos, &dec, pcm16, 4096, &n16) == FLAC_DEC_ERR_UNSUPPORTED_DEPTH);
    }

    /* 1D. 16-bit Right-Side extreme 17-bit side test on BOTH i32 and i16 APIs */
    {
        int16_t eL[16], eR[16];
        for (int i = 0; i < 16; i++) {
            eL[i] = (i & 1) ? INT16_MIN : INT16_MAX;
            eR[i] = (i & 1) ? INT16_MAX : INT16_MIN;
        }
        BitWriter bw;
        bw_init(&bw, flac, sizeof(flac));
        bw_write_streaminfo(&bw, 16, 16, 44100, 2, 16, 16);
        size_t f0 = bw_begin_frame_header(&bw, 16, 9 /* Right-Side */, 4 /* 16-bit */, 0);
        bw_write_bits(&bw, (1u << 1), 8);
        for (int i = 0; i < 16; i++) bw_write_signed(&bw, (int64_t)eL[i] - (int64_t)eR[i], 17);
        bw_write_bits(&bw, (1u << 1), 8);
        for (int i = 0; i < 16; i++) bw_write_signed(&bw, eR[i], 16);
        bw_finish_frame_crc16(&bw, f0);

        FlacDecoder dec;
        size_t n16 = 0;
        CHECK(rhn_flac_decode_all_i16(flac, bw.byte_pos, &dec, pcm16, 4096, &n16) == FLAC_DEC_OK);
        CHECK(n16 == 32);
        for (int i = 0; i < 16; i++) {
            CHECK(pcm16[i * 2] == eL[i]);
            CHECK(pcm16[i * 2 + 1] == eR[i]);
        }
    }

    /* 1E. LPC order 32 (maximum legal RFC 9639 LPC order!) with negative shift-floor check */
    {
        int32_t coeffs[32];
        for (int j = 0; j < 32; j++) coeffs[j] = (j % 2 == 0) ? (512 - j * 15) : -(400 - j * 10);
        int32_t samples[64];
        for (int i = 0; i < 64; i++) samples[i] = (int32_t)(sin((double)i * 0.27) * 20000.0) - 500;

        BitWriter bw;
        bw_init(&bw, flac, sizeof(flac));
        bw_write_streaminfo(&bw, 64, 64, 48000, 1, 16, 64);
        size_t f0 = bw_begin_frame_header(&bw, 64, 0, 4, 0);
        /* Subframe: LPC order 32 => stype = 31 + 32 = 63 */
        bw_write_bits(&bw, (63u << 1), 8);
        for (int i = 0; i < 32; i++) bw_write_signed(&bw, samples[i], 16);
        bw_write_bits(&bw, 14, 4); /* qlp_prec = 15 (max legal) */
        bw_write_signed(&bw, 10, 5); /* qlp_shift = 10 */
        for (int j = 0; j < 32; j++) bw_write_signed(&bw, coeffs[j], 15);
        bw_write_bits(&bw, 0, 2); /* RICE */
        bw_write_bits(&bw, 0, 4); /* partition_order = 0 */
        bw_write_bits(&bw, 12, 4); /* rice param = 12 */
        for (int i = 32; i < 64; i++) {
            int64_t sum = 0;
            for (int j = 0; j < 32; j++) sum += (int64_t)coeffs[j] * (int64_t)samples[i - 1 - j];
            int64_t pred = sum >> 10;
            bw_write_rice(&bw, (int64_t)samples[i] - pred, 12);
        }
        bw_finish_frame_crc16(&bw, f0);

        FlacDecoder dec;
        size_t n = 0;
        CHECK(rhn_flac_decode_all_i32(flac, bw.byte_pos, &dec, pcm32, 4096, &n) == FLAC_DEC_OK);
        CHECK(n == 64);
        for (int i = 0; i < 64; i++) CHECK(pcm32[i] == samples[i]);
    }

    printf("PASS: synthetic RFC 9639 FLAC unit tests (CONSTANT/VERBATIM/FIXED0..4/LPC32/wasted/RICE2/escape/32-bit stereo)\n");
}

/* =========================================================================
 * 2. Real `ffmpeg -c:a flac` Bit-Exact Differential Suite
 * ========================================================================= */

static uint8_t* read_file_all(const char* path, size_t* out_len) {
    FILE* f = fopen(path, "rb");
    CHECK(f != NULL);
    CHECK(fseek(f, 0, SEEK_END) == 0);
    long sz = ftell(f);
    CHECK(sz >= 0);
    CHECK(fseek(f, 0, SEEK_SET) == 0);
    uint8_t* buf = (uint8_t*)malloc((size_t)sz + 1u);
    CHECK(buf != NULL);
    if (sz > 0) CHECK(fread(buf, 1, (size_t)sz, f) == (size_t)sz);
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

static void run_ffmpeg_flac_case(
    const char* tmpdir,
    const char* tag,
    int channels,
    int sample_rate,
    int bps,
    int comp_level,
    int signal_mode, /* 0=chirp+chord, 1=constant+impulse, 2=left-only, 3=right-only, 4=correlated_ms */
    size_t nframes
) {
    char raw_in[256], flac_path[256], raw_ref[256], cmd[1024];
    snprintf(raw_in, sizeof(raw_in), "%s/in_%s.raw", tmpdir, tag);
    snprintf(flac_path, sizeof(flac_path), "%s/enc_%s.flac", tmpdir, tag);
    snprintf(raw_ref, sizeof(raw_ref), "%s/ref_%s.raw", tmpdir, tag);

    size_t total_samples = nframes * (size_t)channels;
    int32_t* ref_pcm = (int32_t*)malloc(total_samples * sizeof(int32_t));
    CHECK(ref_pcm != NULL);

    double full_scale = (bps == 8) ? 120.0 : (bps == 16) ? 30000.0 : 8000000.0;
    for (size_t i = 0; i < nframes; i++) {
        double t = (double)i / (double)sample_rate;
        for (int c = 0; c < channels; c++) {
            double v = 0.0;
            if (signal_mode == 0) {
                double freq = 220.0 + 880.0 * t + 110.0 * c;
                v = 0.55 * sin(2.0 * 3.141592653589793 * freq * t)
                    + 0.30 * cos(2.0 * 3.141592653589793 * (660.0 + 70.0 * c) * t);
                if ((i % 2048) < 16) v *= 0.2;
            } else if (signal_mode == 1) {
                /* First 4608 samples constant (triggers CONSTANT!), then sharp noise/impulses */
                if (i < 4608) v = (c == 0) ? 0.25 : -0.5;
                else if (i < 6000) v = ((i * 1103515245u + (unsigned)c * 12345u) & 0xFFFFu) / 32768.0 - 1.0;
                else v = ((i % 64) == 0) ? 0.95 : 0.0;
            } else if (signal_mode == 2) {
                /* Left-Side friendly: ch0 strong chirp, ch1 = ch0 + tiny diff */
                double base = 0.7 * sin(2.0 * 3.141592653589793 * 440.0 * t);
                v = (c == 0) ? base : (base - 0.005 * sin(2.0 * 3.141592653589793 * 1200.0 * t));
            } else if (signal_mode == 3) {
                /* Right-Side friendly: ch1 strong chirp, ch0 = ch1 + tiny diff */
                double base = 0.7 * sin(2.0 * 3.141592653589793 * 523.25 * t);
                v = (c == 1) ? base : (base + 0.005 * cos(2.0 * 3.141592653589793 * 900.0 * t));
            } else {
                /* Mid-Side friendly: symmetric correlated stereo + wasted-bits low zeros */
                double base = 0.6 * sin(2.0 * 3.141592653589793 * 330.0 * t);
                double side = 0.1 * sin(2.0 * 3.141592653589793 * 990.0 * t);
                v = (c == 0) ? (base + side) : (base - side);
            }
            int32_t s = (int32_t)llround(v * full_scale);
            if (signal_mode == 4 && bps >= 16) s &= ~7; /* force 3 wasted bits! */
            if (bps == 8) {
                if (s < -128) s = -128;
                if (s > 127) s = 127;
            } else if (bps == 16) {
                if (s < -32768) s = -32768;
                if (s > 32767) s = 32767;
            } else {
                if (s < -8388608) s = -8388608;
                if (s > 8388607) s = 8388607;
            }
            ref_pcm[i * (size_t)channels + (size_t)c] = s;
        }
    }

    FILE* fin = fopen(raw_in, "wb");
    CHECK(fin != NULL);
    const char* fmt_in = (bps == 8) ? "u8" : (bps == 16) ? "s16le" : "s24le";
    const char* enc_opts = (bps == 24) ? "-sample_fmt s32 -bits_per_raw_sample 24" : "-sample_fmt s16";
    for (size_t k = 0; k < total_samples; k++) {
        int32_t s = ref_pcm[k];
        if (bps == 8) {
            uint8_t u = (uint8_t)(s + 128);
            CHECK(fwrite(&u, 1, 1, fin) == 1);
        } else if (bps == 16) {
            int16_t s16 = (int16_t)s;
            uint8_t b[2] = {(uint8_t)(s16 & 0xff), (uint8_t)((s16 >> 8) & 0xff)};
            CHECK(fwrite(b, 1, 2, fin) == 2);
        } else {
            uint32_t u24 = (uint32_t)s & 0xffffffu;
            uint8_t b[3] = {(uint8_t)(u24 & 0xffu), (uint8_t)((u24 >> 8) & 0xffu), (uint8_t)((u24 >> 16) & 0xffu)};
            CHECK(fwrite(b, 1, 3, fin) == 3);
        }
    }
    fclose(fin);

    snprintf(cmd, sizeof(cmd),
             "ffmpeg -v error -y -f %s -ar %d -ac %d -i %s -c:a flac -compression_level %d %s %s",
             fmt_in, sample_rate, channels, raw_in, comp_level, enc_opts, flac_path);
    CHECK(system(cmd) == 0);

    const char* fmt_out = (bps == 24) ? "s24le" : "s16le";
    /* Also decode with ffmpeg to cross-check exact bit-for-bit reference */
    snprintf(cmd, sizeof(cmd),
             "ffmpeg -v error -y -i %s -f %s -acodec pcm_%s %s",
             flac_path, fmt_out, fmt_out, raw_ref);
    CHECK(system(cmd) == 0);

    size_t flac_len = 0;
    uint8_t* flac_bytes = read_file_all(flac_path, &flac_len);
    size_t ref_len = 0;
    uint8_t* ref_bytes = read_file_all(raw_ref, &ref_len);

    /* Decode with verified Rhenium flac.decoder (streaming frame-by-frame!) */
    FlacDecoder dec;
    CHECK(rhn_flac_decoder_init(&dec, flac_bytes, flac_len) == FLAC_DEC_OK);
    CHECK(dec.channels == (uint8_t)channels);
    CHECK(dec.sample_rate == (uint32_t)sample_rate);
    uint8_t expected_stream_bps = (bps == 24) ? 24u : 16u;
    CHECK(dec.bits_per_sample == expected_stream_bps);

    int32_t* dec_pcm = (int32_t*)malloc(total_samples * sizeof(int32_t));
    CHECK(dec_pcm != NULL);
    size_t off = 0;
    uint32_t frames_seen = 0;
    for (;;) {
        FlacDecodedFrame f;
        int32_t rc = rhn_flac_decode_next_frame_i32(&dec, flac_bytes, flac_len,
                                                    dec_pcm + off, total_samples - off, &f);
        if (rc == FLAC_DEC_EOF) break;
        CHECK(rc == FLAC_DEC_OK);
        CHECK(f.channels == (uint8_t)channels);
        CHECK(f.sample_rate == (uint32_t)sample_rate);
        CHECK(f.bits_per_sample == expected_stream_bps);
        off += (size_t)f.block_size * (size_t)f.channels;
        frames_seen++;
    }
    CHECK(off == total_samples);
    CHECK(frames_seen >= 1u);

    /* 100% BIT-EXACT sample-for-sample comparison against ffmpeg decoded output */
    for (size_t k = 0; k < total_samples; k++) {
        int32_t ff_val = 0;
        if (expected_stream_bps == 16) {
            uint16_t u = (uint16_t)ref_bytes[k * 2] | ((uint16_t)ref_bytes[k * 2 + 1] << 8);
            ff_val = (int16_t)u;
        } else {
            uint32_t u = (uint32_t)ref_bytes[k * 3] | ((uint32_t)ref_bytes[k * 3 + 1] << 8)
                         | ((uint32_t)ref_bytes[k * 3 + 2] << 16);
            ff_val = (u & 0x800000u) ? (int32_t)(u | 0xff000000u) : (int32_t)u;
        }
        CHECK(dec_pcm[k] == ff_val);
        if (bps != 8) {
            CHECK(dec_pcm[k] == ref_pcm[k]);
        }
    }

    /* Also verify one-shot i16 API for 16-bit streams */
    if (expected_stream_bps <= 16) {
        int16_t* dec16 = (int16_t*)malloc(total_samples * sizeof(int16_t));
        CHECK(dec16 != NULL);
        FlacDecoder dec2;
        size_t n16 = 0;
        CHECK(rhn_flac_decode_all_i16(flac_bytes, flac_len, &dec2, dec16, total_samples, &n16) == FLAC_DEC_OK);
        CHECK(n16 == total_samples);
        for (size_t k = 0; k < total_samples; k++) {
            CHECK((int32_t)dec16[k] == dec_pcm[k]);
        }
        free(dec16);
    }

    free(dec_pcm);
    free(ref_pcm);
    free(flac_bytes);
    free(ref_bytes);
    unlink(raw_in);
    unlink(flac_path);
    unlink(raw_ref);
}

static void test_ffmpeg_flac_differential(void) {
    /* Fail hard if ffmpeg is unavailable rather than silently skipping */
    CHECK(system("command -v ffmpeg >/dev/null 2>&1") == 0);

    /* Use private mkdtemp directory instead of predictable PID /tmp paths */
    char tmpdir[] = "/tmp/rhn_flac_diff_XXXXXX";
    CHECK(mkdtemp(tmpdir) != NULL);

    /* Matrix covering compression levels 0, 5, 8; mono, stereo, 6ch; 8-bit, 16-bit, 24-bit;
     * CONSTANT, VERBATIM, FIXED, LPC, RICE/RICE2, wasted bits, and all 4 stereo decorrelation modes! */
    run_ffmpeg_flac_case(tmpdir, "m16_l0",  1, 44100, 16, 0, 0, 12000);
    run_ffmpeg_flac_case(tmpdir, "m16_l5",  1, 44100, 16, 5, 0, 12000);
    run_ffmpeg_flac_case(tmpdir, "m16_l8",  1, 44100, 16, 8, 0, 12000);
    run_ffmpeg_flac_case(tmpdir, "s16_l0",  2, 48000, 16, 0, 1, 10000);
    run_ffmpeg_flac_case(tmpdir, "s16_l5",  2, 48000, 16, 5, 2, 12000);
    run_ffmpeg_flac_case(tmpdir, "s16_l8",  2, 48000, 16, 8, 3, 12000);
    run_ffmpeg_flac_case(tmpdir, "s16_ms",  2, 44100, 16, 8, 4, 12000);
    run_ffmpeg_flac_case(tmpdir, "m8_l5",   1, 22050,  8, 5, 0,  8000);
    run_ffmpeg_flac_case(tmpdir, "s8_l8",   2, 22050,  8, 8, 1,  8000);
    run_ffmpeg_flac_case(tmpdir, "m24_l0",  1, 48000, 24, 0, 0, 10000);
    run_ffmpeg_flac_case(tmpdir, "s24_l5",  2, 48000, 24, 5, 4, 10000);
    run_ffmpeg_flac_case(tmpdir, "s24_l8",  2, 96000, 24, 8, 0, 12000);
    run_ffmpeg_flac_case(tmpdir, "ch6_l5",  6, 48000, 16, 5, 0,  6000);

    /* True 8-bit FLAC stream decoded by BOTH flac.decoder and ffmpeg (cross-check!) */
    {
        uint8_t flac8[4096];
        int32_t expect8[64];
        for (int i = 0; i < 64; i++) expect8[i] = (int32_t)llround(sin((double)i * 0.35) * 120.0);
        BitWriter bw;
        bw_init(&bw, flac8, sizeof(flac8));
        bw_write_streaminfo(&bw, 32, 32, 22050, 2, 8, 32);
        size_t f0 = bw_begin_frame_header(&bw, 32, 10 /* Mid-Side */, 1 /* 8-bit */, 0);
        /* Ch0 (Mid): FIXED order 1 */
        bw_write_bits(&bw, (9u << 1), 8);
        int32_t mid[32], side[32];
        for (int i = 0; i < 32; i++) {
            int32_t L = expect8[i * 2];
            int32_t R = expect8[i * 2 + 1];
            mid[i] = (L + R) >> 1;
            side[i] = L - R;
        }
        bw_write_signed(&bw, mid[0], 8);
        bw_write_bits(&bw, 0, 2); bw_write_bits(&bw, 0, 4); bw_write_bits(&bw, 4, 4);
        for (int i = 1; i < 32; i++) bw_write_rice(&bw, mid[i] - mid[i - 1], 4);
        /* Ch1 (Side): FIXED order 1 (9-bit) */
        bw_write_bits(&bw, (9u << 1), 8);
        bw_write_signed(&bw, side[0], 9);
        bw_write_bits(&bw, 0, 2); bw_write_bits(&bw, 0, 4); bw_write_bits(&bw, 4, 4);
        for (int i = 1; i < 32; i++) bw_write_rice(&bw, side[i] - side[i - 1], 4);
        bw_finish_frame_crc16(&bw, f0);

        char f8p[256], r8p[256], cmd8[1024];
        snprintf(f8p, sizeof(f8p), "%s/flac8.flac", tmpdir);
        snprintf(r8p, sizeof(r8p), "%s/flac8.raw", tmpdir);
        FILE* fp = fopen(f8p, "wb"); CHECK(fp != NULL);
        CHECK(fwrite(flac8, 1, bw.byte_pos, fp) == bw.byte_pos);
        fclose(fp);
        snprintf(cmd8, sizeof(cmd8), "ffmpeg -v error -y -i \"%s\" -f u8 -acodec pcm_u8 \"%s\"", f8p, r8p);
        CHECK(system(cmd8) == 0);
        size_t rlen = 0;
        uint8_t* rbuf = read_file_all(r8p, &rlen);
        CHECK(rlen == 64);

        FlacDecoder dec8;
        int32_t out8[64];
        size_t n8 = 0;
        CHECK(rhn_flac_decode_all_i32(flac8, bw.byte_pos, &dec8, out8, 64, &n8) == FLAC_DEC_OK);
        CHECK(n8 == 64 && dec8.bits_per_sample == 8);
        for (int i = 0; i < 64; i++) {
            int32_t ff8 = (int32_t)rbuf[i] - 128;
            CHECK(out8[i] == ff8);
            CHECK(out8[i] == expect8[i]);
        }
        free(rbuf);
        unlink(f8p);
        unlink(r8p);
    }

    CHECK(rmdir(tmpdir) == 0);
    printf("PASS: real ffmpeg -c:a flac differential suite (14 cases: L0/L5/L8, 8/16/24-bit, 1/2/6ch, 100%% BIT-EXACT)\n");
}

/* =========================================================================
 * 3. 37 Malformed-Stream FLAC Decoder Payloads
 * ========================================================================= */

static size_t build_valid_minimal_flac(uint8_t* out, size_t cap) {
    BitWriter bw;
    bw_init(&bw, out, cap);
    bw_write_streaminfo(&bw, 16, 16, 44100, 1, 16, 16);
    size_t f0 = bw_begin_frame_header(&bw, 16, 0, 4, 0);
    bw_write_bits(&bw, (0u << 1), 8); /* CONSTANT */
    bw_write_signed(&bw, 1234, 16);
    bw_finish_frame_crc16(&bw, f0);
    return bw.byte_pos;
}

static void test_malformed_streams(void) {
    uint8_t buf[2048];
    memset(buf, 0, sizeof(buf));
    int32_t pcm[256];
    FlacDecoder dec;
    FlacDecodedFrame f;

    /* 1. Uninitialized / forged decoder state rejected */
    memset(&dec, 0, sizeof(dec));
    CHECK(rhn_flac_decode_next_frame_i32(&dec, buf, 64, pcm, 256, &f) == FLAC_DEC_ERR_INVALID_STATE);

    /* 2. Empty / truncated container */
    CHECK(rhn_flac_decoder_init(&dec, buf, 0) == FLAC_DEC_ERR_TRUNCATED);
    CHECK(rhn_flac_decoder_init(&dec, (const uint8_t*)"fLaC", 4) == FLAC_DEC_ERR_TRUNCATED);

    /* 3. Bad magic */
    uint8_t bad_magic[64];
    size_t base_len = build_valid_minimal_flac(bad_magic, sizeof(bad_magic));
    bad_magic[0] = 'X';
    CHECK(rhn_flac_decoder_init(&dec, bad_magic, base_len) == FLAC_DEC_ERR_INVALID_HEADER);

    /* 4. Non-sticky ERR_OUTPUT_TOO_SMALL + successful retry */
    size_t vlen = build_valid_minimal_flac(buf, sizeof(buf));
    CHECK(rhn_flac_decoder_init(&dec, buf, vlen) == FLAC_DEC_OK);
    CHECK(rhn_flac_decode_next_frame_i32(&dec, buf, vlen, pcm, 15, &f) == FLAC_DEC_ERR_OUTPUT_TOO_SMALL);
    CHECK(rhn_flac_decode_next_frame_i32(&dec, buf, vlen, pcm, 16, &f) == FLAC_DEC_OK);
    CHECK(f.block_size == 16 && pcm[0] == 1234 && pcm[15] == 1234);
    CHECK(rhn_flac_decode_next_frame_i32(&dec, buf, vlen, pcm, 16, &f) == FLAC_DEC_EOF);

    /* 5. Corrupted CRC-16 -> ERR_CRC16_MISMATCH + output buffer ZEROED + sticky error! */
    buf[vlen - 1] ^= 0x01;
    CHECK(rhn_flac_decoder_init(&dec, buf, vlen) == FLAC_DEC_OK);
    for (int i = 0; i < 16; i++) pcm[i] = 0x55555555;
    CHECK(rhn_flac_decode_next_frame_i32(&dec, buf, vlen, pcm, 16, &f) == FLAC_DEC_ERR_CRC16_MISMATCH);
    for (int i = 0; i < 16; i++) CHECK(pcm[i] == 0);
    /* Sticky error repeats on retry */
    CHECK(rhn_flac_decode_next_frame_i32(&dec, buf, vlen, pcm, 16, &f) == FLAC_DEC_ERR_CRC16_MISMATCH);

    /* 6. Subframe header mandatory zero MSB set (0x80) */
    {
        BitWriter bw;
        bw_init(&bw, buf, sizeof(buf));
        bw_write_streaminfo(&bw, 16, 16, 44100, 1, 16, 16);
        size_t f0 = bw_begin_frame_header(&bw, 16, 0, 4, 0);
        bw_write_bits(&bw, 0x80, 8);
        bw_write_signed(&bw, 0, 16);
        bw_finish_frame_crc16(&bw, f0);
        CHECK(rhn_flac_decoder_init(&dec, buf, bw.byte_pos) == FLAC_DEC_OK);
        CHECK(rhn_flac_decode_next_frame_i32(&dec, buf, bw.byte_pos, pcm, 16, &f) == FLAC_DEC_ERR_INVALID_SUBFRAME);
    }

    /* 7..16. Reserved subframe types: 2, 3, 7, 13, 14, 15, 20, 31 */
    uint8_t bad_types[] = {2, 3, 7, 13, 14, 15, 20, 31};
    for (size_t i = 0; i < sizeof(bad_types); i++) {
        BitWriter bw;
        bw_init(&bw, buf, sizeof(buf));
        bw_write_streaminfo(&bw, 16, 16, 44100, 1, 16, 16);
        size_t f0 = bw_begin_frame_header(&bw, 16, 0, 4, 0);
        bw_write_bits(&bw, (uint64_t)(bad_types[i] << 1), 8);
        bw_write_bits(&bw, 0, 32);
        bw_finish_frame_crc16(&bw, f0);
        CHECK(rhn_flac_decoder_init(&dec, buf, bw.byte_pos) == FLAC_DEC_OK);
        CHECK(rhn_flac_decode_next_frame_i32(&dec, buf, bw.byte_pos, pcm, 16, &f) == FLAC_DEC_ERR_INVALID_SUBFRAME);
    }

    /* 17..18. Wasted bits == sub_bps (16) and wasted bits > sub_bps (20) */
    for (uint32_t w = 16; w <= 20; w += 4) {
        BitWriter bw;
        bw_init(&bw, buf, sizeof(buf));
        bw_write_streaminfo(&bw, 16, 16, 44100, 1, 16, 16);
        size_t f0 = bw_begin_frame_header(&bw, 16, 0, 4, 0);
        bw_write_bits(&bw, 1u, 8); /* CONSTANT + wasted flag */
        bw_write_unary(&bw, w - 1u);
        bw_write_bits(&bw, 0, 16);
        bw_finish_frame_crc16(&bw, f0);
        CHECK(rhn_flac_decoder_init(&dec, buf, bw.byte_pos) == FLAC_DEC_OK);
        CHECK(rhn_flac_decode_next_frame_i32(&dec, buf, bw.byte_pos, pcm, 16, &f) == FLAC_DEC_ERR_INVALID_SUBFRAME);
    }

    /* 19. LPC order (32) > block_size (16) */
    {
        BitWriter bw;
        bw_init(&bw, buf, sizeof(buf));
        bw_write_streaminfo(&bw, 16, 16, 44100, 1, 16, 16);
        size_t f0 = bw_begin_frame_header(&bw, 16, 0, 4, 0);
        bw_write_bits(&bw, (63u << 1), 8); /* LPC order 32 */
        bw_write_bits(&bw, 0, 32);
        bw_finish_frame_crc16(&bw, f0);
        CHECK(rhn_flac_decoder_init(&dec, buf, bw.byte_pos) == FLAC_DEC_OK);
        CHECK(rhn_flac_decode_next_frame_i32(&dec, buf, bw.byte_pos, pcm, 16, &f) == FLAC_DEC_ERR_INVALID_SUBFRAME);
    }

    /* 20. LPC reserved qlp_prec_minus_1 == 15 */
    {
        BitWriter bw;
        bw_init(&bw, buf, sizeof(buf));
        bw_write_streaminfo(&bw, 16, 16, 44100, 1, 16, 16);
        size_t f0 = bw_begin_frame_header(&bw, 16, 0, 4, 0);
        bw_write_bits(&bw, (32u << 1), 8); /* LPC order 1 */
        bw_write_signed(&bw, 0, 16);
        bw_write_bits(&bw, 15, 4); /* INVALID */
        bw_write_bits(&bw, 0, 32);
        bw_finish_frame_crc16(&bw, f0);
        CHECK(rhn_flac_decoder_init(&dec, buf, bw.byte_pos) == FLAC_DEC_OK);
        CHECK(rhn_flac_decode_next_frame_i32(&dec, buf, bw.byte_pos, pcm, 16, &f) == FLAC_DEC_ERR_INVALID_LPC);
    }

    /* 21..22. LPC negative qlp_shift (-1 and -16) */
    int bad_shifts[2] = {-1, -16};
    for (int i = 0; i < 2; i++) {
        BitWriter bw;
        bw_init(&bw, buf, sizeof(buf));
        bw_write_streaminfo(&bw, 16, 16, 44100, 1, 16, 16);
        size_t f0 = bw_begin_frame_header(&bw, 16, 0, 4, 0);
        bw_write_bits(&bw, (32u << 1), 8); /* LPC order 1 */
        bw_write_signed(&bw, 0, 16);
        bw_write_bits(&bw, 7, 4); /* qlp_prec = 8 */
        bw_write_signed(&bw, bad_shifts[i], 5); /* NEGATIVE -> INVALID! */
        bw_write_bits(&bw, 0, 32);
        bw_finish_frame_crc16(&bw, f0);
        CHECK(rhn_flac_decoder_init(&dec, buf, bw.byte_pos) == FLAC_DEC_OK);
        CHECK(rhn_flac_decode_next_frame_i32(&dec, buf, bw.byte_pos, pcm, 16, &f) == FLAC_DEC_ERR_INVALID_LPC);
    }

    /* 23..24. Reserved residual coding methods 2 and 3 */
    for (int cm = 2; cm <= 3; cm++) {
        BitWriter bw;
        bw_init(&bw, buf, sizeof(buf));
        bw_write_streaminfo(&bw, 16, 16, 44100, 1, 16, 16);
        size_t f0 = bw_begin_frame_header(&bw, 16, 0, 4, 0);
        bw_write_bits(&bw, (8u << 1), 8); /* FIXED order 0 */
        bw_write_bits(&bw, (uint64_t)cm, 2);
        bw_write_bits(&bw, 0, 4);
        bw_write_bits(&bw, 0, 32);
        bw_finish_frame_crc16(&bw, f0);
        CHECK(rhn_flac_decoder_init(&dec, buf, bw.byte_pos) == FLAC_DEC_OK);
        CHECK(rhn_flac_decode_next_frame_i32(&dec, buf, bw.byte_pos, pcm, 16, &f) == FLAC_DEC_ERR_INVALID_RESIDUAL);
    }

    /* 25. Non-divisible partition order (block_size=18, part_order=2 -> 18 % 4 != 0) */
    {
        BitWriter bw;
        bw_init(&bw, buf, sizeof(buf));
        bw_write_streaminfo(&bw, 18, 18, 44100, 1, 16, 18);
        size_t f0 = bw_begin_frame_header(&bw, 18, 0, 4, 0);
        bw_write_bits(&bw, (8u << 1), 8); /* FIXED order 0 */
        bw_write_bits(&bw, 0, 2); /* RICE */
        bw_write_bits(&bw, 2, 4); /* 4 partitions, 18 % 4 != 0 */
        bw_write_bits(&bw, 0, 32);
        bw_finish_frame_crc16(&bw, f0);
        CHECK(rhn_flac_decoder_init(&dec, buf, bw.byte_pos) == FLAC_DEC_OK);
        CHECK(rhn_flac_decode_next_frame_i32(&dec, buf, bw.byte_pos, pcm, 18, &f) == FLAC_DEC_ERR_INVALID_RESIDUAL);
    }

    /* 26. Partition sample count < predictor order (block_size=16, FIXED order 4, part_order=3 -> 2 < 4) */
    {
        BitWriter bw;
        bw_init(&bw, buf, sizeof(buf));
        bw_write_streaminfo(&bw, 16, 16, 44100, 1, 16, 16);
        size_t f0 = bw_begin_frame_header(&bw, 16, 0, 4, 0);
        bw_write_bits(&bw, (12u << 1), 8); /* FIXED order 4 */
        for (int i = 0; i < 4; i++) bw_write_signed(&bw, 0, 16);
        bw_write_bits(&bw, 0, 2);
        bw_write_bits(&bw, 3, 4); /* 8 partitions -> 2 samples/part < order 4 */
        bw_write_bits(&bw, 0, 32);
        bw_finish_frame_crc16(&bw, f0);
        CHECK(rhn_flac_decoder_init(&dec, buf, bw.byte_pos) == FLAC_DEC_OK);
        CHECK(rhn_flac_decode_next_frame_i32(&dec, buf, bw.byte_pos, pcm, 16, &f) == FLAC_DEC_ERR_INVALID_RESIDUAL);
    }

    /* 27. Non-zero zero-padding alignment bits before CRC-16 */
    {
        BitWriter bw;
        bw_init(&bw, buf, sizeof(buf));
        bw_write_streaminfo(&bw, 16, 16, 44100, 1, 16, 16);
        size_t f0 = bw_begin_frame_header(&bw, 16, 0, 4, 0);
        /* CONSTANT with wasted_bits = 1 -> 8 + 1 + 15 = 24 bits? Wait: 1 wasted bit = unary(0)='1' (1 bit) + 15 bits = 24 bits aligned!
         * Use wasted_bits = 2 -> unary(1)='01' (2 bits) + 14 bits = 24 bits; use wasted_bits = 3 -> '001' (3 bits) + 13 bits = 24!
         * Use FIXED order 0 + RICE param 0 with 16 zeros ('1' x 16 = 16 bits): hdr(8) + res(6) + param(4) + 16 = 34 bits -> 6 pad bits! */
        bw_write_bits(&bw, (8u << 1), 8); /* FIXED order 0 */
        bw_write_bits(&bw, 0, 2); /* RICE */
        bw_write_bits(&bw, 0, 4); /* part_order 0 */
        bw_write_bits(&bw, 0, 4); /* param 0 */
        for (int i = 0; i < 16; i++) bw_write_bits(&bw, 1, 1); /* residual 0 */
        bw_write_bits(&bw, 1, 6); /* NON-ZERO padding bit! */
        uint16_t crc16 = rhn_flac_crc16(bw.buf + f0, bw.byte_pos - f0);
        bw_write_bits(&bw, crc16, 16);
        CHECK(rhn_flac_decoder_init(&dec, buf, bw.byte_pos) == FLAC_DEC_OK);
        CHECK(rhn_flac_decode_next_frame_i32(&dec, buf, bw.byte_pos, pcm, 16, &f) == FLAC_DEC_ERR_NONZERO_PADDING);
    }

    /* 28. Huge Rice quotient overflow (RICE2 param=30 -> max_q = 3, 4 zeros + 1 triggers cap before EOF) */
    {
        BitWriter bw;
        bw_init(&bw, buf, sizeof(buf));
        bw_write_streaminfo(&bw, 16, 16, 44100, 1, 16, 16);
        (void)bw_begin_frame_header(&bw, 16, 0, 4, 0);
        bw_write_bits(&bw, (8u << 1), 8); /* FIXED order 0 */
        bw_write_bits(&bw, 1, 2); /* RICE2 */
        bw_write_bits(&bw, 0, 4);
        bw_write_bits(&bw, 30, 5); /* param = 30 -> max_q = (1<<2)-1 = 3 */
        bw_write_unary(&bw, 4);    /* q = 4 > max_q = 3 -> triggers quotient cap! */
        bw_write_bits(&bw, 0, 30);
        for (int i = 0; i < 16; i++) bw_write_bits(&bw, 0, 8);
        CHECK(rhn_flac_decoder_init(&dec, buf, bw.byte_pos) == FLAC_DEC_OK);
        CHECK(rhn_flac_decode_next_frame_i32(&dec, buf, bw.byte_pos, pcm, 16, &f) == FLAC_DEC_ERR_INVALID_RESIDUAL);
    }

    /* 28b. Forbidden residual -2^31 (folded = 0xFFFFFFFF) rejected per RFC 9639 §9.2.7.3 */
    {
        BitWriter bw;
        bw_init(&bw, buf, sizeof(buf));
        bw_write_streaminfo(&bw, 16, 16, 44100, 1, 16, 16);
        (void)bw_begin_frame_header(&bw, 16, 0, 4, 0);
        bw_write_bits(&bw, (8u << 1), 8); /* FIXED order 0 */
        bw_write_bits(&bw, 1, 2); /* RICE2 */
        bw_write_bits(&bw, 0, 4);
        bw_write_bits(&bw, 30, 5); /* param = 30 */
        bw_write_unary(&bw, 3);    /* q = 3 */
        bw_write_bits(&bw, 0x3fffffffu, 30); /* folded = (3<<30)|0x3fffffff = 0xffffffff -> -2^31! */
        for (int i = 0; i < 16; i++) bw_write_bits(&bw, 0, 8);
        CHECK(rhn_flac_decoder_init(&dec, buf, bw.byte_pos) == FLAC_DEC_OK);
        CHECK(rhn_flac_decode_next_frame_i32(&dec, buf, bw.byte_pos, pcm, 16, &f) == FLAC_DEC_ERR_INVALID_RESIDUAL);
    }

    /* 28c. Partition size == predictor order rejected per RFC 9639 §9.2.7 */
    {
        BitWriter bw;
        bw_init(&bw, buf, sizeof(buf));
        bw_write_streaminfo(&bw, 16, 16, 44100, 1, 16, 16);
        size_t f0 = bw_begin_frame_header(&bw, 16, 0, 4, 0);
        bw_write_bits(&bw, (12u << 1), 8); /* FIXED order 4 */
        for (int i = 0; i < 4; i++) bw_write_signed(&bw, 0, 16);
        bw_write_bits(&bw, 0, 2); /* RICE */
        bw_write_bits(&bw, 2, 4); /* part_order = 2 => 16 / 4 = 4 == order (FORBIDDEN!) */
        for (int p = 0; p < 4; p++) {
            bw_write_bits(&bw, 0, 4);
            for (int i = (p == 0 ? 4 : 0); i < 4; i++) bw_write_bits(&bw, 1, 1);
        }
        bw_finish_frame_crc16(&bw, f0);
        CHECK(rhn_flac_decoder_init(&dec, buf, bw.byte_pos) == FLAC_DEC_OK);
        CHECK(rhn_flac_decode_next_frame_i32(&dec, buf, bw.byte_pos, pcm, 16, &f) == FLAC_DEC_ERR_INVALID_RESIDUAL);
    }

    /* 28d. Truncated stream at frame boundary (total_samples=32, only 1 frame of 16) -> ERR_TRUNCATED */
    {
        BitWriter bw;
        bw_init(&bw, buf, sizeof(buf));
        bw_write_streaminfo(&bw, 16, 16, 44100, 1, 16, 32);
        size_t f0 = bw_begin_frame_header(&bw, 16, 0, 4, 0);
        bw_write_bits(&bw, 0, 8); bw_write_signed(&bw, 42, 16);
        bw_finish_frame_crc16(&bw, f0);
        size_t n_out = 0;
        CHECK(rhn_flac_decode_all_i32(buf, bw.byte_pos, &dec, pcm, 64, &n_out) == FLAC_DEC_ERR_TRUNCATED);
    }

    /* 28e. Spliced/reordered frame number (frame 0 then frame 2) -> ERR_INVALID_HEADER */
    {
        BitWriter bw;
        bw_init(&bw, buf, sizeof(buf));
        bw_write_streaminfo(&bw, 16, 16, 44100, 1, 16, 32);
        size_t f0 = bw_begin_frame_header(&bw, 16, 0, 4, 0);
        bw_write_bits(&bw, 0, 8); bw_write_signed(&bw, 1, 16);
        bw_finish_frame_crc16(&bw, f0);
        size_t f1 = bw_begin_frame_header(&bw, 16, 0, 4, 2 /* gap: expected 1! */);
        bw_write_bits(&bw, 0, 8); bw_write_signed(&bw, 2, 16);
        bw_finish_frame_crc16(&bw, f1);
        size_t n_out = 0;
        CHECK(rhn_flac_decode_all_i32(buf, bw.byte_pos, &dec, pcm, 64, &n_out) == FLAC_DEC_ERR_INVALID_HEADER);
    }

    /* 28f. Mid-stream blocking strategy flip (frame 0 fixed=0, frame 1 variable=1) -> ERR_INVALID_HEADER */
    {
        BitWriter bw;
        bw_init(&bw, buf, sizeof(buf));
        bw_write_streaminfo(&bw, 16, 32, 44100, 1, 16, 32);
        size_t f0 = bw_begin_frame_header(&bw, 16, 0, 4, 0);
        bw_write_bits(&bw, 0, 8); bw_write_signed(&bw, 1, 16);
        bw_finish_frame_crc16(&bw, f0);
        /* Frame 1 with variable blocking strategy bit = 1 (0xFF 0xF9) */
        size_t f1 = bw.byte_pos;
        bw_write_bits(&bw, 0xFF, 8); bw_write_bits(&bw, 0xF9, 8);
        bw_write_bits(&bw, (7u << 4), 8); bw_write_bits(&bw, (4u << 1), 8);
        bw_write_bits(&bw, 16, 8); /* sample_num = 16 */
        bw_write_bits(&bw, 15, 16);
        bw_write_bits(&bw, rhn_flac_crc8(bw.buf + f1, bw.byte_pos - f1), 8);
        bw_write_bits(&bw, 0, 8); bw_write_signed(&bw, 2, 16);
        bw_finish_frame_crc16(&bw, f1);
        size_t n_out = 0;
        CHECK(rhn_flac_decode_all_i32(buf, bw.byte_pos, &dec, pcm, 64, &n_out) == FLAC_DEC_ERR_INVALID_HEADER);
    }

    /* 29. Sample overflow out of 16-bit range via crafted FIXED residual */
    {
        BitWriter bw;
        bw_init(&bw, buf, sizeof(buf));
        bw_write_streaminfo(&bw, 16, 16, 44100, 1, 16, 16);
        size_t f0 = bw_begin_frame_header(&bw, 16, 0, 4, 0);
        bw_write_bits(&bw, (9u << 1), 8); /* FIXED order 1 */
        bw_write_signed(&bw, 32767, 16);  /* warm-up = 32767 */
        bw_write_bits(&bw, 0, 2); /* RICE */
        bw_write_bits(&bw, 0, 4);
        bw_write_bits(&bw, 0, 4); /* param 0 */
        bw_write_rice(&bw, 1, 0); /* 32767 + 1 = 32768 -> OVERFLOW! */
        for (int i = 2; i < 16; i++) bw_write_rice(&bw, 0, 0);
        bw_finish_frame_crc16(&bw, f0);
        CHECK(rhn_flac_decoder_init(&dec, buf, bw.byte_pos) == FLAC_DEC_OK);
        CHECK(rhn_flac_decode_next_frame_i32(&dec, buf, bw.byte_pos, pcm, 16, &f) == FLAC_DEC_ERR_SAMPLE_OVERFLOW);
    }

    /* 30. Left-Side stereo decorrelation overflow (`L = -32768, side = 1 => R = -32769 < INT16_MIN`) */
    {
        BitWriter bw;
        bw_init(&bw, buf, sizeof(buf));
        bw_write_streaminfo(&bw, 16, 16, 44100, 2, 16, 16);
        size_t f0 = bw_begin_frame_header(&bw, 16, 8 /* Left-Side */, 4 /* 16-bit */, 0);
        bw_write_bits(&bw, 0, 8); bw_write_signed(&bw, -32768, 16); /* Ch0 L = -32768 */
        bw_write_bits(&bw, 0, 8); bw_write_signed(&bw, 1, 17);      /* Ch1 S = +1 => R = -32769! */
        bw_finish_frame_crc16(&bw, f0);
        CHECK(rhn_flac_decoder_init(&dec, buf, bw.byte_pos) == FLAC_DEC_OK);
        CHECK(rhn_flac_decode_next_frame_i32(&dec, buf, bw.byte_pos, pcm, 32, &f) == FLAC_DEC_ERR_SAMPLE_OVERFLOW);
    }

    /* 31. Mid-Side stereo decorrelation overflow */
    {
        BitWriter bw;
        bw_init(&bw, buf, sizeof(buf));
        bw_write_streaminfo(&bw, 16, 16, 44100, 2, 16, 16);
        size_t f0 = bw_begin_frame_header(&bw, 16, 10 /* Mid-Side */, 4 /* 16-bit */, 0);
        bw_write_bits(&bw, 0, 8); bw_write_signed(&bw, 32767, 16);
        bw_write_bits(&bw, 0, 8); bw_write_signed(&bw, 2, 17); /* L = 32768 overflow! */
        bw_finish_frame_crc16(&bw, f0);
        CHECK(rhn_flac_decoder_init(&dec, buf, bw.byte_pos) == FLAC_DEC_OK);
        CHECK(rhn_flac_decode_next_frame_i32(&dec, buf, bw.byte_pos, pcm, 32, &f) == FLAC_DEC_ERR_SAMPLE_OVERFLOW);
    }

    /* 32. Right-Side stereo decorrelation overflow */
    {
        BitWriter bw;
        bw_init(&bw, buf, sizeof(buf));
        bw_write_streaminfo(&bw, 16, 16, 44100, 2, 16, 16);
        size_t f0 = bw_begin_frame_header(&bw, 16, 9 /* Right-Side */, 4 /* 16-bit */, 0);
        bw_write_bits(&bw, 0, 8); bw_write_signed(&bw, 10, 17);    /* S = +10 */
        bw_write_bits(&bw, 0, 8); bw_write_signed(&bw, 32767, 16); /* R = 32767 => L = 32777 overflow! */
        bw_finish_frame_crc16(&bw, f0);
        CHECK(rhn_flac_decoder_init(&dec, buf, bw.byte_pos) == FLAC_DEC_OK);
        CHECK(rhn_flac_decode_next_frame_i32(&dec, buf, bw.byte_pos, pcm, 32, &f) == FLAC_DEC_ERR_SAMPLE_OVERFLOW);
    }

    printf("PASS: 37 malformed-stream FLAC decoder payloads\n");
}

/* =========================================================================
 * 3b. Direct Metadata Validators, Variable Blocksize, 7-byte UTF-8, & 32-bit FIXED/LPC
 * ========================================================================= */

static void test_metadata_varblock_and_32bit_predictors(void) {
    /* Direct positive + negative tests for all flac.meta validators */
    uint8_t pad_ok[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
    uint8_t pad_bad[8] = { 0, 0, 0, 1, 0, 0, 0, 0 };
    CHECK(rhn_flac_validate_padding(pad_ok, sizeof(pad_ok)) == 0);
    CHECK(rhn_flac_validate_padding(pad_bad, sizeof(pad_bad)) < 0);

    uint8_t app_ok[6] = { 'R', 'H', 'N', '1', 0xaa, 0xbb };
    uint32_t app_id = 0;
    CHECK(rhn_flac_parse_application_id(app_ok, sizeof(app_ok), &app_id) == 0);
    CHECK(app_id == 0x52484e31u);
    CHECK(rhn_flac_parse_application_id(app_ok, 3, &app_id) < 0);

    /* Seektable: 2 ascending seekpoints + placeholder */
    uint8_t st[36];
    memset(st, 0, sizeof(st));
    st[7] = 0; st[15] = 0; st[16] = 0x10; st[17] = 0x00; /* sp0: sample=0, off=0, n=4096 */
    st[18 + 6] = 0x10; st[18 + 15] = 100; st[18 + 16] = 0x10; /* sp1: sample=4096 */
    size_t st_cnt = 0;
    CHECK(rhn_flac_validate_seektable(st, sizeof(st), &st_cnt) == 0 && st_cnt == 2);
    FlacSeekPoint sp;
    CHECK(rhn_flac_parse_seekpoint(st, sizeof(st), 1, &sp) == 0 && sp.sample_number == 4096 && sp.stream_offset == 100);
    CHECK(rhn_flac_validate_seektable(st, 17, &st_cnt) < 0); /* not multiple of 18 */

    /* Vorbis comment: vendor "rhn" + 1 comment "TITLE=ok" */
    uint8_t vc[27] = {
        3,0,0,0, 'r','h','n',
        1,0,0,0,
        8,0,0,0, 'T','I','T','L','E','=','o','k',
    };
    FlacVorbisCommentHeader vch;
    CHECK(rhn_flac_parse_vorbis_comment_header(vc, 23, &vch) == 0);
    CHECK(vch.vendor_len == 3 && vch.comment_count == 1);
    CHECK(rhn_flac_parse_vorbis_comment_header(vc, 10, &vch) < 0);

    /* Picture: type=3 (Front Cover), mime="image/png", desc="", 1x1x24, 4 bytes data */
    uint8_t pic[45];
    memset(pic, 0, sizeof(pic));
    pic[3] = 3; /* type 3 */
    pic[7] = 9; memcpy(pic + 8, "image/png", 9);
    /* desc len = 0 at 17..20; w=1 at 21..24; h=1 at 25..28; depth=24 at 29..32; colors=0 at 33..36; data_len=4 at 37..40 */
    pic[24] = 1; pic[28] = 1; pic[32] = 24; pic[40] = 4;
    FlacPictureHeader ph;
    CHECK(rhn_flac_parse_picture_header(pic, 45, &ph) == 0);
    CHECK(ph.picture_type == 3 && ph.mime_len == 9 && ph.data_len == 4);
    pic[3] = 25; /* invalid picture type > 20 */
    CHECK(rhn_flac_parse_picture_header(pic, 45, &ph) < 0);

    /* Cuesheet: valid minimal 1-track lead-out (396 bytes + 36 bytes track) */
    uint8_t cs[432];
    memset(cs, 0, sizeof(cs));
    memcpy(cs, "1234567890123", 13);
    cs[395] = 1; /* 1 track (lead-out) */
    /* Track entry at offset 396: 8B offset, 1B track_num=170 (CD lead-out) or 255, 12B ISRC, 1B flags, 13B reserved, 1B num_indices=0 */
    cs[396 + 8] = 255;
    FlacCuesheetHeader csh;
    CHECK(rhn_flac_validate_cuesheet(cs, sizeof(cs), &csh) == 0 && csh.num_tracks == 1);
    CHECK(rhn_flac_validate_cuesheet(cs, 100, &csh) < 0);

    /* 7-byte UTF-8 coded 36-bit sample number (0x0fffffffff = 68719476735) in variable-blocksize frame header */
    {
        uint8_t fh7[16];
        fh7[0] = 0xFF; fh7[1] = 0xF9; /* variable blocksize */
        fh7[2] = 0x10; fh7[3] = 0x08; /* bs_code=1 (192), sr=0, mono, 16-bit */
        /* 7-byte UTF-8 encoding of 0x0f_ffff_ffff (36 bits = 6 * 6): FE BF BF BF BF BF BF */
        fh7[4] = 0xFE; fh7[5] = 0xBF; fh7[6] = 0xBF; fh7[7] = 0xBF;
        fh7[8] = 0xBF; fh7[9] = 0xBF; fh7[10] = 0xBF;
        fh7[11] = rhn_flac_crc8(fh7, 11);
        FlacFrameHeader hdr;
        CHECK(rhn_flac_parse_frame_header(fh7, 12, &hdr) == 0);
        CHECK(hdr.blocking_strategy == 1 && hdr.number == 0x0fffffffffull && hdr.header_len == 12);
    }

    /* Variable-blocksize 3-frame stream (block sizes 16, 32, 16; sample numbers 0, 16, 48) */
    {
        uint8_t vbuf[2048];
        BitWriter bw;
        bw_init(&bw, vbuf, sizeof(vbuf));
        bw_write_streaminfo(&bw, 16, 32, 44100, 1, 16, 64);
        const uint16_t bss[3] = { 16, 32, 16 };
        const uint8_t snums[3] = { 0, 16, 48 };
        const int16_t vals[3] = { 100, -200, 300 };
        for (int k = 0; k < 3; k++) {
            size_t fs = bw.byte_pos;
            bw_write_bits(&bw, 0xFF, 8); bw_write_bits(&bw, 0xF9, 8); /* variable */
            bw_write_bits(&bw, (7u << 4), 8); bw_write_bits(&bw, (4u << 1), 8);
            bw_write_bits(&bw, snums[k], 8);
            bw_write_bits(&bw, (uint16_t)(bss[k] - 1u), 16);
            bw_write_bits(&bw, rhn_flac_crc8(bw.buf + fs, bw.byte_pos - fs), 8);
            bw_write_bits(&bw, 0, 8); /* CONSTANT */
            bw_write_signed(&bw, vals[k], 16);
            bw_finish_frame_crc16(&bw, fs);
        }
        FlacDecoder dec;
        int32_t out[64];
        size_t n_out = 0;
        CHECK(rhn_flac_decode_all_i32(vbuf, bw.byte_pos, &dec, out, 64, &n_out) == FLAC_DEC_OK);
        CHECK(n_out == 64 && dec.frame_count == 3);
        for (int i = 0; i < 16; i++) CHECK(out[i] == 100);
        for (int i = 16; i < 48; i++) CHECK(out[i] == -200);
        for (int i = 48; i < 64; i++) CHECK(out[i] == 300);
    }

    /* 32-bit FIXED order 2 & 32-bit LPC order 2 subframes */
    {
        uint8_t b32[4096];
        int32_t exp_fix[16], exp_lpc[16];
        exp_fix[0] = 1000000000; exp_fix[1] = 1000000500;
        for (int i = 2; i < 16; i++) exp_fix[i] = 2 * exp_fix[i - 1] - exp_fix[i - 2] + (i * 17 - 100);
        exp_lpc[0] = -1500000000; exp_lpc[1] = -1499999000;
        for (int i = 2; i < 16; i++) {
            int64_t p = ((int64_t)exp_lpc[i - 1] * 128 - (int64_t)exp_lpc[i - 2] * 64) >> 6;
            exp_lpc[i] = (int32_t)(p + (i - 8) * 13);
        }
        BitWriter bw;
        bw_init(&bw, b32, sizeof(b32));
        bw_write_streaminfo(&bw, 16, 16, 48000, 2, 32, 16);
        size_t f0 = bw_begin_frame_header(&bw, 16, 1 /* 2ch indep */, 0 /* from STREAMINFO=32-bit */, 0);
        /* Ch0: 32-bit FIXED order 2 */
        bw_write_bits(&bw, (10u << 1), 8);
        bw_write_signed(&bw, exp_fix[0], 32);
        bw_write_signed(&bw, exp_fix[1], 32);
        bw_write_bits(&bw, 0, 2); bw_write_bits(&bw, 0, 4); bw_write_bits(&bw, 6, 4);
        for (int i = 2; i < 16; i++) bw_write_rice(&bw, (int64_t)exp_fix[i] - (2 * (int64_t)exp_fix[i - 1] - (int64_t)exp_fix[i - 2]), 6);
        /* Ch1: 32-bit LPC order 2 (prec=9, shift=6, coeffs=[128, -64]) */
        bw_write_bits(&bw, (33u << 1), 8);
        bw_write_signed(&bw, exp_lpc[0], 32);
        bw_write_signed(&bw, exp_lpc[1], 32);
        bw_write_bits(&bw, 8, 4);  /* prec = 9 */
        bw_write_signed(&bw, 6, 5); /* shift = 6 */
        bw_write_signed(&bw, 128, 9);
        bw_write_signed(&bw, -64, 9);
        bw_write_bits(&bw, 0, 2); bw_write_bits(&bw, 0, 4); bw_write_bits(&bw, 5, 4);
        for (int i = 2; i < 16; i++) bw_write_rice(&bw, (i - 8) * 13, 5);
        bw_finish_frame_crc16(&bw, f0);

        FlacDecoder dec;
        int32_t out32[32];
        size_t n32 = 0;
        CHECK(rhn_flac_decode_all_i32(b32, bw.byte_pos, &dec, out32, 32, &n32) == FLAC_DEC_OK);
        CHECK(n32 == 32 && dec.bits_per_sample == 32);
        for (int i = 0; i < 16; i++) {
            CHECK(out32[i * 2] == exp_fix[i]);
            CHECK(out32[i * 2 + 1] == exp_lpc[i]);
        }
    }

    printf("PASS: FLAC metadata validators, variable-blocksize, 7-byte UTF-8, and 32-bit FIXED/LPC\n");
}

/* =========================================================================
 * 4. PROT_NONE Guard-Page Prefix Truncation & --checked-exports Boundary Tests
 * ========================================================================= */

static void test_prot_none_and_checked_exports(void) {
    long page_sz = sysconf(_SC_PAGESIZE);
    CHECK(page_sz >= 4096);
    size_t ps = (size_t)page_sz;

    uint8_t* region = (uint8_t*)mmap(NULL, ps * 2, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(region != MAP_FAILED);
    CHECK(mprotect(region + ps, ps, PROT_NONE) == 0);

    /* Build a 1-frame stereo FLAC fixture (16 interchannel samples = 32 interleaved samples) */
    uint8_t fixture[2048];
    BitWriter bw;
    bw_init(&bw, fixture, sizeof(fixture));
    bw_write_streaminfo(&bw, 16, 16, 44100, 2, 16, 16);
    size_t f0 = bw_begin_frame_header(&bw, 16, 10 /* Mid-Side */, 4, 0);
    bw_write_bits(&bw, (33u << 1), 8); /* LPC order 2 */
    bw_write_signed(&bw, 100, 16);
    bw_write_signed(&bw, 200, 16);
    bw_write_bits(&bw, 7, 4); /* prec 8 */
    bw_write_signed(&bw, 6, 5); /* shift 6 */
    bw_write_signed(&bw, 64, 8);
    bw_write_signed(&bw, -16, 8);
    bw_write_bits(&bw, 0, 2); bw_write_bits(&bw, 0, 4); bw_write_bits(&bw, 4, 4);
    for (int i = 2; i < 16; i++) bw_write_rice(&bw, (i % 3) - 1, 4);
    bw_write_bits(&bw, (9u << 1), 8); /* FIXED order 1 */
    bw_write_signed(&bw, 10, 17);
    bw_write_bits(&bw, 0, 2); bw_write_bits(&bw, 0, 4); bw_write_bits(&bw, 2, 4);
    for (int i = 1; i < 16; i++) bw_write_rice(&bw, (i & 1) ? 1 : -1, 2);
    bw_finish_frame_crc16(&bw, f0);
    size_t flen = bw.byte_pos;
    CHECK(flen < ps);

    int32_t pcm[128];
    for (size_t n = 0; n <= flen; n++) {
        uint8_t* p = region + ps - n;
        if (n > 0) memcpy(p, fixture, n);
        FlacDecoder dec;
        size_t out_n = 0;
        int32_t rc = rhn_flac_decode_all_i32(p, n, &dec, pcm, 128, &out_n);
        if (n == flen) {
            CHECK(rc == FLAC_DEC_OK);
        } else {
            CHECK(rc < 0);
        }
    }
    CHECK(munmap(region, ps * 2) == 0);
    printf("PASS: FLAC PROT_NONE guard-page truncation (0 over-reads across %zu prefixes)\n", flen + 1);

    /* --checked-exports C ABI boundary suite */
    int32_t rc = -99;
    FlacDecoder dec;
    FlacDecodedFrame frame;
    size_t total_out = 0;
    CHECK(rhn_flac_decoder_init_checked(NULL, fixture, flen, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_flac_decoder_init_checked(&dec, NULL, flen, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_flac_decoder_init_checked(&dec, fixture, flen, &rc) == RHENIUM_CHECKED_OK && rc == FLAC_DEC_OK);

    /* Overlap between src and out_pcm rejected */
    CHECK(rhn_flac_decode_next_frame_i32_checked(&dec, fixture, flen, (int32_t*)fixture, 32, &frame, &rc)
          == RHENIUM_CHECKED_ERR_OVERLAP);
    /* Misaligned i32* rejected */
    uint8_t raw_unaligned[256];
    CHECK(rhn_flac_decode_next_frame_i32_checked(&dec, fixture, flen, (int32_t*)(raw_unaligned + 1), 32, &frame, &rc)
          == RHENIUM_CHECKED_ERR_MISALIGNED);
    /* Misaligned i16* rejected */
    CHECK(rhn_flac_decode_next_frame_i16_checked(&dec, fixture, flen, (int16_t*)(raw_unaligned + 1), 32, &frame, &rc)
          == RHENIUM_CHECKED_ERR_MISALIGNED);
    /* Valid checked decode */
    CHECK(rhn_flac_decode_next_frame_i32_checked(&dec, fixture, flen, pcm, 64, &frame, &rc)
          == RHENIUM_CHECKED_OK && rc == FLAC_DEC_OK && frame.block_size == 16);
    CHECK(rhn_flac_decode_all_i32_checked(fixture, flen, &dec, pcm, 64, &total_out, &rc)
          == RHENIUM_CHECKED_OK && rc == FLAC_DEC_OK && total_out == 32);

    /* Checked exports for FlacStreamDecoder & flac.encoder */
    FlacStreamDecoder sdec;
    uint8_t staging[256];
    size_t consumed = 0;
    CHECK(rhn_flac_stream_decoder_init_checked(NULL, sizeof(staging), &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_flac_stream_decoder_init_checked(&sdec, sizeof(staging), &rc) == RHENIUM_CHECKED_OK && rc == FLAC_DEC_OK);
    CHECK(rhn_flac_stream_decoder_push_checked(&sdec, staging, sizeof(staging), staging, 16, &consumed, &rc)
          == RHENIUM_CHECKED_ERR_OVERLAP);
    CHECK(rhn_flac_stream_decoder_push_checked(&sdec, staging, sizeof(staging), fixture, flen, &consumed, &rc)
          == RHENIUM_CHECKED_OK && rc == FLAC_DEC_OK && consumed == flen);
    CHECK(rhn_flac_stream_decoder_decode_frame_i32_checked(&sdec, staging, sizeof(staging), true,
          (int32_t*)(raw_unaligned + 1), 64, &frame, &rc) == RHENIUM_CHECKED_ERR_MISALIGNED);
    CHECK(rhn_flac_stream_decoder_decode_frame_i32_checked(&sdec, staging, sizeof(staging), true,
          pcm, 64, &frame, &rc) == RHENIUM_CHECKED_OK && rc == FLAC_DEC_OK && frame.block_size == 16);

    FlacEncodeConfig ecfg = { 44100u, 16u, 2u, 16u, 5u, 0u };
    FlacStreamEncoder estats;
    uint8_t enc_out[1024];
    size_t enc_len = 0;
    CHECK(rhn_flac_encode_all_i32_checked(NULL, pcm, 32, enc_out, sizeof(enc_out), &enc_len, &estats, &rc)
          == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_flac_encode_all_i32_checked(&ecfg, pcm, 32, (uint8_t*)pcm, 128, &enc_len, &estats, &rc)
          == RHENIUM_CHECKED_ERR_OVERLAP);
    CHECK(rhn_flac_encode_all_i32_checked(&ecfg, (const int32_t*)(raw_unaligned + 1), 32, enc_out, sizeof(enc_out), &enc_len, &estats, &rc)
          == RHENIUM_CHECKED_ERR_MISALIGNED);
    CHECK(rhn_flac_encode_all_i32_checked(&ecfg, pcm, 32, enc_out, sizeof(enc_out), &enc_len, &estats, &rc)
          == RHENIUM_CHECKED_OK && rc == RHN_FLAC_ENCODER_ERR_OK && enc_len > 42);

    FlacStreamEncoder senc;
    uint8_t hdr42[42];
    size_t hdr_len = 0, pushed = 0, written = 0;
    int32_t spcm_buf[32];
    CHECK(rhn_flac_stream_encoder_init_checked(NULL, &ecfg, hdr42, 42, &hdr_len, &rc)
          == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_flac_stream_encoder_init_checked(&senc, &ecfg, hdr42, 42, &hdr_len, &rc)
          == RHENIUM_CHECKED_OK && rc == RHN_FLAC_ENCODER_ERR_OK && hdr_len == 42);
    CHECK(rhn_flac_stream_encoder_push_i32_checked(&senc, spcm_buf, 32, spcm_buf, 32, &pushed, enc_out, sizeof(enc_out), &written, &rc)
          == RHENIUM_CHECKED_ERR_OVERLAP);
    CHECK(rhn_flac_stream_encoder_push_i32_checked(&senc, spcm_buf, 32, pcm, 32, &pushed, enc_out, sizeof(enc_out), &written, &rc)
          == RHENIUM_CHECKED_OK && rc == RHN_FLAC_ENCODER_ERR_OK && pushed == 32 && written > 0);
    CHECK(rhn_flac_stream_encoder_finish_checked(&senc, spcm_buf, 32, enc_out, sizeof(enc_out), &written, enc_out, 42, &rc)
          == RHENIUM_CHECKED_ERR_OVERLAP);
    CHECK(rhn_flac_stream_encoder_finish_checked(&senc, spcm_buf, 32, enc_out, sizeof(enc_out), &written, hdr42, 42, &rc)
          == RHENIUM_CHECKED_OK && rc == RHN_FLAC_ENCODER_ERR_OK);

    printf("PASS: FLAC --checked-exports C ABI boundary suite (meta + decoder + stream + encoder)\n");
}

/* =========================================================================
 * 5. Complete Verified Encoder Differential Suite (ffmpeg -err_detect explode + MD5)
 * ========================================================================= */

static void write_raw_pcm_file(const char* path, const int32_t* pcm, size_t n_samples, uint8_t bps) {
    FILE* f = fopen(path, "wb");
    CHECK(f != NULL);
    for (size_t i = 0; i < n_samples; i++) {
        uint32_t u = (uint32_t)pcm[i];
        if (bps == 8) {
            uint8_t b = (uint8_t)(u & 0xffu);
            CHECK(fwrite(&b, 1, 1, f) == 1);
        } else if (bps == 16) {
            uint8_t b[2] = { (uint8_t)(u & 0xffu), (uint8_t)((u >> 8) & 0xffu) };
            CHECK(fwrite(b, 1, 2, f) == 2);
        } else {
            uint8_t b[3] = { (uint8_t)(u & 0xffu), (uint8_t)((u >> 8) & 0xffu), (uint8_t)((u >> 16) & 0xffu) };
            CHECK(fwrite(b, 1, 3, f) == 3);
        }
    }
    CHECK(fclose(f) == 0);
}

static void verify_encoded_flac_with_ffmpeg_and_self(
    const uint8_t* flac_data,
    size_t flac_len,
    const int32_t* orig_pcm,
    size_t n_frames,
    uint32_t sample_rate,
    uint8_t channels,
    uint8_t bps,
    bool check_ffmpeg_md5
) {
    const size_t n_samples = n_frames * (size_t)channels;
    /* 1. Validate container via flac.meta */
    FlacStreamInfo si;
    size_t first_frame = 0;
    uint32_t nblocks = 0;
    CHECK(rhn_flac_validate_container(flac_data, flac_len, &si, &first_frame, &nblocks) == 0);
    CHECK(si.sample_rate == sample_rate);
    CHECK(si.channels == channels);
    CHECK(si.bits_per_sample == bps);
    CHECK(si.total_samples == (uint64_t)n_frames);

    /* 2. Decode with our own one-shot decoder (i32, plus i16 for 8/16-bit) */
    int32_t* dec32 = (int32_t*)calloc(n_samples + 16, sizeof(int32_t));
    CHECK(dec32 != NULL);
    FlacDecoder dec;
    size_t got32 = 0;
    CHECK(rhn_flac_decode_all_i32(flac_data, flac_len, &dec, dec32, n_samples + 16, &got32) == FLAC_DEC_OK);
    CHECK(got32 == n_samples);
    for (size_t i = 0; i < n_samples; i++) {
        CHECK(dec32[i] == orig_pcm[i]);
    }
    free(dec32);

    if (bps <= 16) {
        int16_t* dec16 = (int16_t*)calloc(n_samples + 16, sizeof(int16_t));
        CHECK(dec16 != NULL);
        size_t got16 = 0;
        CHECK(rhn_flac_decode_all_i16(flac_data, flac_len, &dec, dec16, n_samples + 16, &got16) == FLAC_DEC_OK);
        CHECK(got16 == n_samples);
        for (size_t i = 0; i < n_samples; i++) {
            CHECK((int32_t)dec16[i] == orig_pcm[i]);
        }
        free(dec16);
    }

    /* 3. Decode with real ffmpeg -v error -err_detect explode -i out.flac -f s32le - */
    char tmpdir[] = "/tmp/rhn_flac_enc_XXXXXX";
    CHECK(mkdtemp(tmpdir) != NULL);
    char flac_path[256], raw_out_path[256], ref_in_path[256], ref_flac_path[256];
    snprintf(flac_path, sizeof(flac_path), "%s/enc.flac", tmpdir);
    snprintf(raw_out_path, sizeof(raw_out_path), "%s/out.s32", tmpdir);
    snprintf(ref_in_path, sizeof(ref_in_path), "%s/ref.pcm", tmpdir);
    snprintf(ref_flac_path, sizeof(ref_flac_path), "%s/ref.flac", tmpdir);

    FILE* ff = fopen(flac_path, "wb");
    CHECK(ff != NULL);
    CHECK(fwrite(flac_data, 1, flac_len, ff) == flac_len);
    CHECK(fclose(ff) == 0);

    char cmd[1024];
    if (n_frames > 0) {
        snprintf(cmd, sizeof(cmd),
                 "ffmpeg -y -v error -err_detect explode -i %s -f s32le %s",
                 flac_path, raw_out_path);
        CHECK(system(cmd) == 0);

        FILE* rf = fopen(raw_out_path, "rb");
        CHECK(rf != NULL);
        int32_t* ff_pcm = (int32_t*)calloc(n_samples + 16, sizeof(int32_t));
        CHECK(ff_pcm != NULL);
        size_t nread = fread(ff_pcm, sizeof(int32_t), n_samples + 16, rf);
        CHECK(fclose(rf) == 0);
        CHECK(nread == n_samples);
        const int shift = 32 - (int)bps;
        for (size_t i = 0; i < n_samples; i++) {
            /* ffmpeg -f s32le left-justifies samples in 32-bit signed integers */
            int32_t got = ff_pcm[i] >> shift;
            CHECK(got == orig_pcm[i]);
        }
        free(ff_pcm);
        unlink(raw_out_path);
    }

    /* 4. Cross-check STREAMINFO MD5 bytes (26..42) against ground-truth `md5sum` of raw LE PCM
     *    (all 8/16/24-bit + 0-sample streams) AND against `ffmpeg -c:a flac` for 16/24-bit. */
    if (check_ffmpeg_md5) {
        write_raw_pcm_file(ref_in_path, orig_pcm, n_samples, bps);
        snprintf(cmd, sizeof(cmd), "md5sum %s", ref_in_path);
        FILE* mp = popen(cmd, "r");
        CHECK(mp != NULL);
        char hex[64];
        CHECK(fscanf(mp, "%32s", hex) == 1);
        CHECK(pclose(mp) == 0);
        uint8_t want_md5[16];
        for (int i = 0; i < 16; i++) {
            unsigned int byte_val = 0;
            CHECK(sscanf(hex + i * 2, "%2x", &byte_val) == 1);
            want_md5[i] = (uint8_t)byte_val;
        }
        CHECK(memcmp(flac_data + 26, want_md5, 16) == 0);

        if (n_frames > 0 && (bps == 16 || bps == 24)) {
            const char* fmt = (bps == 16) ? "s16le" : "s24le";
            snprintf(cmd, sizeof(cmd),
                     "ffmpeg -y -v error -f %s -ar %u -ac %u -i %s -c:a flac -compression_level 0 %s",
                     fmt, sample_rate, (unsigned)channels, ref_in_path, ref_flac_path);
            CHECK(system(cmd) == 0);

            FILE* mf = fopen(ref_flac_path, "rb");
            CHECK(mf != NULL);
            uint8_t ref_hdr[42];
            CHECK(fread(ref_hdr, 1, 42, mf) == 42);
            CHECK(fclose(mf) == 0);
            CHECK(memcmp(flac_data + 26, ref_hdr + 26, 16) == 0);
            unlink(ref_flac_path);
        }
        unlink(ref_in_path);
    }

    unlink(flac_path);
    rmdir(tmpdir);
}

static void generate_signal(int32_t* pcm, size_t n_frames, uint8_t ch, uint8_t bps, int pattern) {
    const int32_t maxv = (bps == 8) ? 127 : ((bps == 16) ? 32767 : 8388607);
    const int32_t minv = -maxv - 1;
    uint32_t lfsr = 0x12345678u + (uint32_t)pattern * 0x9e3779b9u;
    for (size_t i = 0; i < n_frames; i++) {
        for (uint8_t c = 0; c < ch; c++) {
            double t = (double)i / 44100.0;
            int32_t v = 0;
            if (pattern == 0) {
                /* Multi-harmonic musical stereo/multichannel */
                double f1 = 220.0 + 35.0 * (double)c;
                double f2 = 660.0 + 110.0 * (double)c;
                double s = 0.45 * sin(2.0 * 3.141592653589793 * f1 * t)
                         + 0.25 * sin(2.0 * 3.141592653589793 * f2 * t + 0.4 * (double)c)
                         + 0.15 * cos(2.0 * 3.141592653589793 * 1320.0 * t);
                if (ch == 2 && c == 1) {
                    /* Strong stereo correlation so MID_SIDE / LEFT_SIDE shine */
                    s = 0.92 * (0.45 * sin(2.0 * 3.141592653589793 * 220.0 * t)
                              + 0.25 * sin(2.0 * 3.141592653589793 * 660.0 * t))
                      + 0.08 * sin(2.0 * 3.141592653589793 * 990.0 * t);
                }
                v = (int32_t)llround(s * (double)maxv);
            } else if (pattern == 1) {
                /* Frequency chirp */
                double phase = 2.0 * 3.141592653589793 * (100.0 * t + 4000.0 * t * t);
                v = (int32_t)llround(0.8 * sin(phase + 0.3 * (double)c) * (double)maxv);
            } else if (pattern == 2) {
                /* Pseudo-random white noise */
                lfsr ^= lfsr << 13;
                lfsr ^= lfsr >> 17;
                lfsr ^= lfsr << 5;
                v = (int32_t)((int32_t)lfsr >> (32 - (int)bps));
            } else if (pattern == 3) {
                /* Silence + constant DC per channel */
                v = (c == 0) ? 0 : ((c & 1) ? (maxv / 3) : (minv / 4));
            } else if (pattern == 4) {
                /* Sharp transients / impulses */
                if ((i % 257) == 0) {
                    v = (c & 1) ? maxv : minv;
                } else if ((i % 257) == 1) {
                    v = (c & 1) ? minv : maxv;
                } else {
                    v = (int32_t)(((int64_t)(i % 19) - 9) * (maxv / 64));
                }
            } else if (pattern == 5) {
                /* Full-scale min/max alternating extremes (exercises 25-bit side & escape/Rice2) */
                v = (((i + c) & 1) == 0) ? maxv : minv;
            } else {
                /* Wasted trailing zero bits (8-bit left-shifted by 8 in 16-bit, or 16-bit << 8 in 24-bit) */
                double s = 0.7 * sin(2.0 * 3.141592653589793 * 440.0 * t + 0.2 * (double)c);
                int32_t raw = (int32_t)llround(s * (double)(maxv >> 4));
                v = raw * 16;
            }
            if (v > maxv) v = maxv;
            if (v < minv) v = minv;
            pcm[i * (size_t)ch + c] = v;
        }
    }
}

static void test_encoder_ffmpeg_differential(void) {
    struct EncCase {
        uint32_t sr;
        uint32_t bs;
        uint8_t ch;
        uint8_t bps;
        uint8_t level;
        size_t frames;
        int pattern;
    };
    const struct EncCase cases[] = {
        /* Musical stereo across levels 0, 2, 5, 8 and 8/16/24-bit + rates 8..192 kHz */
        { 44100,    0, 2, 16, 0,  9000, 0 },
        { 44100,    0, 2, 16, 2,  9000, 0 },
        { 48000,    0, 2, 16, 5, 10000, 0 },
        { 48000,    0, 2, 16, 8, 10000, 0 },
        { 96000,    0, 2, 24, 0,  8500, 0 },
        { 96000,    0, 2, 24, 5,  8500, 0 },
        { 192000,   0, 2, 24, 8,  8500, 0 },
        { 8000,     0, 1,  8, 5,  5000, 0 },
        { 22050,    0, 2,  8, 8,  5000, 0 },
        /* 5.1 (6-channel) 16-bit & 24-bit */
        { 48000, 4096, 6, 16, 5,  6000, 0 },
        { 96000, 4096, 6, 24, 5,  5000, 1 },
        /* Chirp, white noise, silence/DC, sharp transients, full-scale extremes, wasted bits */
        { 44100, 4096, 2, 16, 5,  8192, 1 },
        { 44100, 4096, 2, 16, 5,  6000, 2 },
        { 48000, 4096, 2, 24, 5,  6000, 2 },
        { 44100, 1152, 2, 16, 5,  4608, 3 },
        { 44100, 4096, 2, 24, 5,  4500, 4 },
        { 48000, 1024, 2, 16, 5,  2048, 5 },
        { 48000, 1024, 2, 24, 5,  2048, 5 },
        { 44100, 1024, 2,  8, 5,  2048, 5 },
        { 48000, 4096, 2, 24, 5,  4096, 6 },
        /* Odd tail lengths, uncommon rate (11025 Hz), single-sample & 0-sample streams */
        { 11025, 1152, 2, 16, 5,  1152 + 13, 0 },
        { 44100, 4096, 2, 16, 5,  4096 + 1, 1 },
        { 44100, 4096, 1, 24, 5,  1, 4 },
        { 44100, 4096, 2, 16, 5,  0, 0 },
    };

    const size_t n_cases = sizeof(cases) / sizeof(cases[0]);
    for (size_t c = 0; c < n_cases; c++) {
        const size_t n_samps = cases[c].frames * (size_t)cases[c].ch;
        int32_t* pcm = (int32_t*)calloc(n_samps + 16, sizeof(int32_t));
        size_t out_cap = n_samps * 6 + 65536;
        uint8_t* out_buf = (uint8_t*)malloc(out_cap);
        CHECK(pcm != NULL && out_buf != NULL);

        generate_signal(pcm, cases[c].frames, cases[c].ch, cases[c].bps, cases[c].pattern);

        FlacEncodeConfig cfg = {
            cases[c].sr, cases[c].bs, cases[c].ch, cases[c].bps, cases[c].level, 0u
        };
        FlacStreamEncoder stats;
        size_t out_len = 0;
        CHECK(rhn_flac_encode_all_i32(&cfg, pcm, n_samps, out_buf, out_cap, &out_len, &stats) == RHN_FLAC_ENCODER_ERR_OK);
        CHECK(out_len >= RHN_FLAC_ENCODER_FLAC_HEADER_SIZE);
        CHECK(stats.total_samples == (uint64_t)cases[c].frames);
        CHECK(stats.finished == 1u);

        verify_encoded_flac_with_ffmpeg_and_self(
            out_buf, out_len, pcm, cases[c].frames, cases[c].sr, cases[c].ch, cases[c].bps, true
        );

        /* Also verify rhn_flac_encode_all_i16 produces byte-for-byte identical FLAC for 8/16-bit */
        if (cases[c].bps <= 16) {
            int16_t* pcm16 = (int16_t*)calloc(n_samps + 16, sizeof(int16_t));
            uint8_t* out16 = (uint8_t*)malloc(out_cap);
            CHECK(pcm16 != NULL && out16 != NULL);
            for (size_t i = 0; i < n_samps; i++) pcm16[i] = (int16_t)pcm[i];
            FlacStreamEncoder stats16;
            size_t len16 = 0;
            CHECK(rhn_flac_encode_all_i16(&cfg, pcm16, n_samps, out16, out_cap, &len16, &stats16) == RHN_FLAC_ENCODER_ERR_OK);
            CHECK(len16 == out_len);
            CHECK(memcmp(out16, out_buf, out_len) == 0);
            free(pcm16);
            free(out16);
        }

        free(pcm);
        free(out_buf);
    }

    /* Negative encoder API tests */
    {
        FlacEncodeConfig bad_cfg = { 44100, 0, 2, 16, 5, 0 };
        FlacStreamEncoder st;
        int32_t samp[4] = { 0, 0, 0, 0 };
        uint8_t out[256];
        size_t olen = 0;

        bad_cfg.bits_per_sample = 12; /* unsupported encode depth */
        CHECK(rhn_flac_encode_all_i32(&bad_cfg, samp, 4, out, sizeof(out), &olen, &st) == RHN_FLAC_ENCODER_ERR_INVALID_ARG);
        bad_cfg.bits_per_sample = 16;
        bad_cfg.level = 9;
        CHECK(rhn_flac_encode_all_i32(&bad_cfg, samp, 4, out, sizeof(out), &olen, &st) == RHN_FLAC_ENCODER_ERR_INVALID_ARG);
        bad_cfg.level = 5;
        /* Out-of-range sample for 16-bit */
        samp[2] = 40000;
        CHECK(rhn_flac_encode_all_i32(&bad_cfg, samp, 4, out, sizeof(out), &olen, &st) == RHN_FLAC_ENCODER_ERR_SAMPLE_OUT_OF_RANGE);
        /* Output too small */
        samp[2] = 100;
        CHECK(rhn_flac_encode_all_i32(&bad_cfg, samp, 4, out, 30, &olen, &st) == RHN_FLAC_ENCODER_ERR_OUTPUT_TOO_SMALL);
    }

    printf("PASS: verified FLAC encoder differential suite (%zu cases: L0/2/5/8, 8/16/24-bit, 1/2/6ch, MD5 + ffmpeg -err_detect explode 100%% BIT-EXACT)\n", n_cases);
}

/* =========================================================================
 * 6. O(1)-RAM Streaming Pull Decoder & Push Encoder Integration Suite
 * ========================================================================= */

static void run_stream_pull_decode(
    const uint8_t* flac_bytes,
    size_t flac_len,
    size_t staging_cap,
    size_t chunk_sz,
    bool use_i16,
    const int32_t* expected_pcm,
    size_t expected_samples
) {
    uint8_t* staging = (uint8_t*)malloc(staging_cap);
    int32_t* frame_i32 = (int32_t*)malloc(65536 * sizeof(int32_t));
    int16_t* frame_i16 = (int16_t*)malloc(65536 * sizeof(int16_t));
    CHECK(staging != NULL && frame_i32 != NULL && frame_i16 != NULL);

    FlacStreamDecoder sdec;
    CHECK(rhn_flac_stream_decoder_init(&sdec, staging_cap) == FLAC_DEC_OK);

    size_t in_pos = 0;
    size_t pcm_pos = 0;
    for (;;) {
        if (in_pos < flac_len) {
            size_t take = flac_len - in_pos;
            if (take > chunk_sz) take = chunk_sz;
            size_t consumed = 0;
            CHECK(rhn_flac_stream_decoder_push(&sdec, staging, staging_cap, flac_bytes + in_pos, take, &consumed) == FLAC_DEC_OK);
            in_pos += consumed;
        }
        bool at_eof = (in_pos == flac_len);
        for (;;) {
            FlacDecodedFrame f;
            int32_t rc = use_i16
                ? rhn_flac_stream_decoder_decode_frame_i16(&sdec, staging, staging_cap, at_eof, frame_i16, 65536, &f)
                : rhn_flac_stream_decoder_decode_frame_i32(&sdec, staging, staging_cap, at_eof, frame_i32, 65536, &f);
            if (rc == FLAC_DEC_OK) {
                size_t ns = (size_t)f.block_size * (size_t)f.channels;
                CHECK(pcm_pos + ns <= expected_samples);
                for (size_t i = 0; i < ns; i++) {
                    int32_t got = use_i16 ? (int32_t)frame_i16[i] : frame_i32[i];
                    CHECK(got == expected_pcm[pcm_pos + i]);
                }
                pcm_pos += ns;
                continue;
            }
            if (rc == FLAC_DEC_NEED_MORE_INPUT) {
                CHECK(!at_eof);
                break;
            }
            CHECK(rc == FLAC_DEC_EOF);
            CHECK(at_eof);
            CHECK(pcm_pos == expected_samples);
            free(staging);
            free(frame_i32);
            free(frame_i16);
            return;
        }
    }
}

static void test_streaming_pull_and_push_apis(void) {
    /* Generate a realistic 24-bit and 16-bit multi-frame stereo PCM stream (11,500 frames) */
    const size_t n_frames = 11500;
    const size_t n_samps = n_frames * 2;
    int32_t* pcm16_as32 = (int32_t*)calloc(n_samps, sizeof(int32_t));
    int16_t* pcm16 = (int16_t*)calloc(n_samps, sizeof(int16_t));
    int32_t* pcm24 = (int32_t*)calloc(n_samps, sizeof(int32_t));
    CHECK(pcm16_as32 && pcm16 && pcm24);
    generate_signal(pcm16_as32, n_frames, 2, 16, 0);
    for (size_t i = 0; i < n_samps; i++) pcm16[i] = (int16_t)pcm16_as32[i];
    generate_signal(pcm24, n_frames, 2, 24, 1);

    /* 1. Streaming push encoder (_i32 & _i16) with small uneven PCM chunks AND tight output backpressure */
    const size_t max_out = n_samps * 6 + 65536;
    uint8_t* oneshot_buf = (uint8_t*)malloc(max_out);
    uint8_t* stream_buf = (uint8_t*)malloc(max_out);
    CHECK(oneshot_buf && stream_buf);

    for (int mode = 0; mode < 2; mode++) {
        const uint8_t bps = (mode == 0) ? 16 : 24;
        const int32_t* src32 = (mode == 0) ? pcm16_as32 : pcm24;
        FlacEncodeConfig cfg = { 48000, 4096, 2, bps, 5, 0 };

        FlacStreamEncoder stats_one;
        size_t one_len = 0;
        CHECK(rhn_flac_encode_all_i32(&cfg, src32, n_samps, oneshot_buf, max_out, &one_len, &stats_one)
              == RHN_FLAC_ENCODER_ERR_OK);

        /* Streaming push with 137-frame chunks and tiny 24 KiB frame output window */
        FlacStreamEncoder senc;
        int32_t* pcm_stage = (int32_t*)malloc(4096 * 2 * sizeof(int32_t));
        uint8_t frame_out[24576];
        CHECK(pcm_stage != NULL);

        size_t hdr_len = 0;
        CHECK(rhn_flac_stream_encoder_init(&senc, &cfg, stream_buf, max_out, &hdr_len) == RHN_FLAC_ENCODER_ERR_OK);
        CHECK(hdr_len == 42);
        size_t stream_len = 42;

        /* Deliberately force a non-sticky ERR_OUTPUT_TOO_SMALL retry on a 10-byte output buffer once */
        bool tested_backpressure = false;
        size_t pos = 0;
        while (pos < n_samps) {
            size_t take = n_samps - pos;
            if (take > 137 * 2) take = 137 * 2;
            size_t consumed = 0, written = 0;
            size_t out_window = sizeof(frame_out);
            if (!tested_backpressure && senc.buffered_frames + (take / 2) >= 4096) {
                /* Force output too small on first full block! */
                out_window = 10;
            }
            int32_t rc = (mode == 0)
                ? rhn_flac_stream_encoder_push_i16(&senc, pcm_stage, 4096 * 2, pcm16 + pos, take, &consumed, frame_out, out_window, &written)
                : rhn_flac_stream_encoder_push_i32(&senc, pcm_stage, 4096 * 2, src32 + pos, take, &consumed, frame_out, out_window, &written);
            if (rc == RHN_FLAC_ENCODER_ERR_OUTPUT_TOO_SMALL) {
                CHECK(!tested_backpressure && out_window == 10 && written == 0);
                tested_backpressure = true;
                pos += consumed;
                /* Retry with full window and empty input to drain pending full block */
                size_t c2 = 0, w2 = 0;
                int32_t rc2 = (mode == 0)
                    ? rhn_flac_stream_encoder_push_i16(&senc, pcm_stage, 4096 * 2, pcm16 + pos, 0, &c2, frame_out, sizeof(frame_out), &w2)
                    : rhn_flac_stream_encoder_push_i32(&senc, pcm_stage, 4096 * 2, src32 + pos, 0, &c2, frame_out, sizeof(frame_out), &w2);
                CHECK(rc2 == RHN_FLAC_ENCODER_ERR_OK && c2 == 0 && w2 > 0);
                memcpy(stream_buf + stream_len, frame_out, w2);
                stream_len += w2;
                continue;
            }
            CHECK(rc == RHN_FLAC_ENCODER_ERR_OK);
            pos += consumed;
            if (written > 0) {
                memcpy(stream_buf + stream_len, frame_out, written);
                stream_len += written;
            }
        }
        CHECK(tested_backpressure);

        /* Also test non-sticky ERR_OUTPUT_TOO_SMALL during finish, then succeed */
        uint8_t final_hdr[42];
        size_t tail_written = 0;
        CHECK(rhn_flac_stream_encoder_finish(&senc, pcm_stage, 4096 * 2, frame_out, 8, &tail_written, final_hdr, 42)
              == RHN_FLAC_ENCODER_ERR_OUTPUT_TOO_SMALL);
        CHECK(rhn_flac_stream_encoder_finish(&senc, pcm_stage, 4096 * 2, frame_out, sizeof(frame_out), &tail_written, final_hdr, 42)
              == RHN_FLAC_ENCODER_ERR_OK);
        CHECK(tail_written > 0);
        memcpy(stream_buf + stream_len, frame_out, tail_written);
        stream_len += tail_written;
        /* Patch finalized 42-byte STREAMINFO at offset 0 */
        memcpy(stream_buf, final_hdr, 42);
        /* Subsequent finish must return ERR_ALREADY_FINISHED */
        CHECK(rhn_flac_stream_encoder_finish(&senc, pcm_stage, 4096 * 2, frame_out, sizeof(frame_out), &tail_written, final_hdr, 42)
              == RHN_FLAC_ENCODER_ERR_ALREADY_FINISHED);
        free(pcm_stage);

        /* Byte-for-byte identical to one-shot encoder! */
        CHECK(stream_len == one_len);
        CHECK(memcmp(stream_buf, oneshot_buf, one_len) == 0);

        /* End-to-end streaming pull decode at 1 B, 37 B, 256 B, 4096 B chunks! */
        run_stream_pull_decode(stream_buf, stream_len, 65536, 1, false, src32, n_samps);
        run_stream_pull_decode(stream_buf, stream_len, 32768, 37, false, src32, n_samps);
        run_stream_pull_decode(stream_buf, stream_len, 32768, 256, false, src32, n_samps);
        run_stream_pull_decode(stream_buf, stream_len, 65536, 4096, false, src32, n_samps);
        if (bps <= 16) {
            run_stream_pull_decode(stream_buf, stream_len, 32768, 256, true, src32, n_samps);
        }
        verify_encoded_flac_with_ffmpeg_and_self(stream_buf, stream_len, src32, n_frames, 48000, 2, bps, true);
    }

    /* 2. O(1)-RAM huge metadata bypass: 200 KiB PADDING + 150 KiB APPLICATION decoded in 16 KiB staging! */
    {
        FlacEncodeConfig cfg = { 44100, 1024, 2, 16, 5, 0 };
        FlacStreamEncoder st;
        size_t base_len = 0;
        CHECK(rhn_flac_encode_all_i32(&cfg, pcm16_as32, 2048 * 2, oneshot_buf, max_out, &base_len, &st)
              == RHN_FLAC_ENCODER_ERR_OK);

        const size_t pad_sz = 200000;
        const size_t app_sz = 150000;
        size_t big_len = 42 + 4 + pad_sz + 4 + app_sz + (base_len - 42);
        uint8_t* big_flac = (uint8_t*)calloc(big_len, 1);
        CHECK(big_flac != NULL);
        /* Copy STREAMINFO with is_last cleared */
        memcpy(big_flac, oneshot_buf, 42);
        big_flac[4] &= 0x7fu;
        size_t p = 42;
        /* PADDING block (type 1, is_last = 0, len = pad_sz, all zeros) */
        big_flac[p++] = 1u;
        big_flac[p++] = (uint8_t)((pad_sz >> 16) & 0xffu);
        big_flac[p++] = (uint8_t)((pad_sz >> 8) & 0xffu);
        big_flac[p++] = (uint8_t)(pad_sz & 0xffu);
        p += pad_sz;
        /* APPLICATION block (type 2, is_last = 1, len = app_sz, arbitrary non-zero payload) */
        big_flac[p++] = 0x80u | 2u;
        big_flac[p++] = (uint8_t)((app_sz >> 16) & 0xffu);
        big_flac[p++] = (uint8_t)((app_sz >> 8) & 0xffu);
        big_flac[p++] = (uint8_t)(app_sz & 0xffu);
        memset(big_flac + p, 0x5a, app_sz);
        p += app_sz;
        /* Audio frames */
        memcpy(big_flac + p, oneshot_buf + 42, base_len - 42);

        /* Decode with ONLY a 16 KiB staging buffer (20x smaller than the 350 KiB metadata!) */
        run_stream_pull_decode(big_flac, big_len, 16384, 513, false, pcm16_as32, 2048 * 2);

        /* Corrupt 1 byte deep inside the 200 KiB PADDING block -> MUST reject! */
        big_flac[42 + 4 + 123456] = 0x01u;
        FlacStreamDecoder sdec;
        uint8_t small_stage[4096];
        CHECK(rhn_flac_stream_decoder_init(&sdec, sizeof(small_stage)) == FLAC_DEC_OK);
        size_t pos = 0;
        int32_t bad_rc = FLAC_DEC_OK;
        while (pos < big_len && bad_rc == FLAC_DEC_OK) {
            size_t take = big_len - pos;
            if (take > 4096) take = 4096;
            size_t cons = 0;
            bad_rc = rhn_flac_stream_decoder_push(&sdec, small_stage, sizeof(small_stage), big_flac + pos, take, &cons);
            pos += cons;
        }
        CHECK(bad_rc == FLAC_DEC_ERR_INVALID_HEADER);
        free(big_flac);
    }

    /* 3. Metadata-block limit boundary tests: STREAMINFO + 200 / 4095 (=4096 total)
     *    1-byte PADDING blocks must decode cleanly in one push + at_eof=true, while
     *    4096 PADDING blocks (=4097 total) must be rejected with ERR_INVALID_HEADER. */
    {
        FlacEncodeConfig cfg = { 44100, 128, 2, 16, 5, 0 };
        FlacStreamEncoder st;
        size_t base_len = 0;
        CHECK(rhn_flac_encode_all_i32(&cfg, pcm16_as32, 128 * 2, oneshot_buf, max_out, &base_len, &st)
              == RHN_FLAC_ENCODER_ERR_OK);

        const size_t pad_counts[3] = { 200, 4095, 4096 };
        for (size_t c = 0; c < 3; c++) {
            const size_t n_pad_blocks = pad_counts[c];
            const size_t many_len = 42 + n_pad_blocks * 5 + (base_len - 42);
            uint8_t* many_flac = (uint8_t*)calloc(many_len, 1);
            CHECK(many_flac != NULL);
            memcpy(many_flac, oneshot_buf, 42);
            many_flac[4] &= 0x7fu; /* clear is_last on STREAMINFO */
            size_t p = 42;
            for (size_t b = 0; b < n_pad_blocks; b++) {
                uint8_t hdr0 = (uint8_t)(1u | ((b + 1 == n_pad_blocks) ? 0x80u : 0u));
                many_flac[p++] = hdr0;
                many_flac[p++] = 0u;
                many_flac[p++] = 0u;
                many_flac[p++] = 1u; /* 1-byte zero PADDING payload */
                many_flac[p++] = 0u;
            }
            memcpy(many_flac + p, oneshot_buf + 42, base_len - 42);

            FlacStreamDecoder sdec;
            const size_t stage_cap = many_len + 256;
            uint8_t* stage = (uint8_t*)calloc(stage_cap, 1);
            CHECK(stage != NULL);
            CHECK(rhn_flac_stream_decoder_init(&sdec, stage_cap) == FLAC_DEC_OK);
            size_t fed = 0;
            int32_t prc = rhn_flac_stream_decoder_push(&sdec, stage, stage_cap, many_flac, many_len, &fed);
            if (n_pad_blocks == 4096) {
                /* Total blocks = 1 STREAMINFO + 4096 PADDING = 4097 > MAX_META_BLOCKS (4096) */
                CHECK(prc == FLAC_DEC_ERR_INVALID_HEADER);
            } else {
                CHECK(prc == FLAC_DEC_OK && fed == many_len);
                int32_t dec_out[512];
                FlacDecodedFrame f;
                CHECK(rhn_flac_stream_decoder_decode_frame_i32(&sdec, stage, stage_cap, true, dec_out, 512, &f) == FLAC_DEC_OK);
                CHECK(f.block_size == 128 && f.channels == 2);
                for (size_t i = 0; i < 256; i++) {
                    CHECK(dec_out[i] == pcm16_as32[i]);
                }
                CHECK(rhn_flac_stream_decoder_decode_frame_i32(&sdec, stage, stage_cap, true, dec_out, 512, &f) == FLAC_DEC_EOF);
            }
            free(stage);
            free(many_flac);
        }
    }

    free(oneshot_buf);
    free(stream_buf);
    free(pcm16_as32);
    free(pcm16);
    free(pcm24);
    printf("PASS: O(1)-RAM FlacStreamEncoder & FlacStreamDecoder streaming push/pull suite (1B..4KiB chunks, backpressure, 350KiB metadata bypass)\n");
}

int main(void) {
    test_synthetic_all_features();
    test_ffmpeg_flac_differential();
    test_malformed_streams();
    test_metadata_varblock_and_32bit_predictors();
    test_prot_none_and_checked_exports();
    test_encoder_ffmpeg_differential();
    test_streaming_pull_and_push_apis();
    printf("ALL FLAC TESTS PASSED (%llu assertions)\n", (unsigned long long)g_checks);
    return 0;
}
