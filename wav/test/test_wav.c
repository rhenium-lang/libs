/*
 * Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Comprehensive C ABI unit, round-trip, adversarial WAV CVE, PROT_NONE
 * guard-page truncation, and --checked-exports suite for `wav.codec`.
 */

#define _GNU_SOURCE
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "wav.h"

#define WAV_OK 0
#define WAV_ERR_INVALID_ARG (-1)
#define WAV_ERR_TRUNCATED (-2)
#define WAV_ERR_INVALID_MAGIC (-3)
#define WAV_ERR_INVALID_FMT (-4)
#define WAV_ERR_UNSUPPORTED_FORMAT (-5)
#define WAV_ERR_MISSING_FMT (-6)
#define WAV_ERR_MISSING_DATA (-7)
#define WAV_ERR_DUPLICATE_CHUNK (-8)
#define WAV_ERR_MISALIGNED_DATA (-9)
#define WAV_ERR_TOO_MANY_CHUNKS (-10)
#define WAV_ERR_OUTPUT_TOO_SMALL (-11)
#define WAV_ERR_INPUT_TOO_LARGE (-12)

#define WAV_FMT_PCM 0x0001u
#define WAV_FMT_IEEE_FLOAT 0x0003u
#define WAV_FMT_EXTENSIBLE 0xFFFEu

static uint64_t g_checks = 0;

#define CHECK(cond)                                                               \
    do {                                                                          \
        g_checks++;                                                               \
        if (!(cond)) {                                                            \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);     \
            exit(1);                                                              \
        }                                                                         \
    } while (0)

static void put_le16(uint8_t* p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void put_le32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

/* =========================================================================
 * 1. WAV Valid Round-Trips, Chunk Ordering, Odd Pad Bytes & Sample Codecs
 * ========================================================================= */

static void test_wav_valid_and_roundtrip(void) {
    CHECK(rhn_wav_header_size(WAV_FMT_PCM) == 44);
    CHECK(rhn_wav_header_size(WAV_FMT_IEEE_FLOAT) == 44);
    CHECK(rhn_wav_header_size(WAV_FMT_EXTENSIBLE) == 68);
    CHECK(rhn_wav_header_size(0x0002) == 0);

    /* Round-trip PCM 8/16/24/32, IEEE F32/F64, and Extensible PCM24 + Extensible F32 */
    struct Case {
        uint16_t fmt;
        uint16_t eff;
        uint16_t ch;
        uint16_t bps;
        uint16_t vbps;
        uint32_t sr;
        uint32_t mask;
        size_t frames;
    } cases[] = {
        {WAV_FMT_PCM,        WAV_FMT_PCM,        1,  8,  8,  8000, 0x00, 7},   /* odd data_size = 7 -> pad byte! */
        {WAV_FMT_PCM,        WAV_FMT_PCM,        2, 16, 16, 44100, 0x00, 16},
        {WAV_FMT_PCM,        WAV_FMT_PCM,        1, 24, 24, 48000, 0x00, 5},   /* odd data_size = 15 -> pad byte! */
        {WAV_FMT_PCM,        WAV_FMT_PCM,        4, 32, 32, 96000, 0x00, 8},
        {WAV_FMT_IEEE_FLOAT, WAV_FMT_IEEE_FLOAT, 2, 32, 32, 48000, 0x00, 12},
        {WAV_FMT_IEEE_FLOAT, WAV_FMT_IEEE_FLOAT, 2, 64, 64, 48000, 0x00, 4},
        {WAV_FMT_EXTENSIBLE, WAV_FMT_PCM,        6, 24, 20, 48000, 0x3F, 10},  /* 5.1 surround 20-in-24 PCM */
        {WAV_FMT_EXTENSIBLE, WAV_FMT_IEEE_FLOAT, 2, 32, 32, 96000, 0x03, 6},
        {WAV_FMT_PCM,        WAV_FMT_PCM,        2, 16, 16, 44100, 0x00, 0},   /* 0-frame valid WAV */
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        WavSpec cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.format_tag = cases[i].fmt;
        cfg.effective_format = cases[i].eff;
        cfg.channels = cases[i].ch;
        cfg.bits_per_sample = cases[i].bps;
        cfg.valid_bits_per_sample = cases[i].vbps;
        cfg.sample_rate = cases[i].sr;
        cfg.channel_mask = cases[i].mask;

        size_t ba = (size_t)cases[i].ch * (size_t)(cases[i].bps / 8u);
        size_t data_len = cases[i].frames * ba;
        uint8_t data[2048];
        for (size_t k = 0; k < data_len; k++) data[k] = (uint8_t)((k * 37u + i * 13u + 1u) & 0xffu);

        size_t need = rhn_wav_calc_file_size(&cfg, data_len);
        size_t expect_hdr = (cases[i].fmt == WAV_FMT_EXTENSIBLE) ? 68u : 44u;
        size_t expect_pad = data_len & 1u;
        CHECK(need == expect_hdr + data_len + expect_pad);

        uint8_t out[4096];
        memset(out, 0xA5, sizeof(out));
        /* Atomic check: 1 byte short must fail without mutating out */
        size_t written = 999;
        CHECK(rhn_wav_write(&cfg, data, data_len, out, need - 1, &written) == WAV_ERR_OUTPUT_TOO_SMALL);
        CHECK(written == 0);
        for (size_t k = 0; k < need; k++) CHECK(out[k] == 0xA5);

        /* Exact-size write must succeed */
        CHECK(rhn_wav_write(&cfg, data, data_len, out, need, &written) == WAV_OK);
        CHECK(written == need);
        if (expect_pad == 1u) CHECK(out[need - 1] == 0x00);

        /* Parse back & verify every field + zero-copy payload */
        WavInfo info;
        CHECK(rhn_wav_parse(out, written, &info) == WAV_OK);
        CHECK(info.format_tag == cases[i].fmt);
        CHECK(info.effective_format == cases[i].eff);
        CHECK(info.channels == cases[i].ch);
        CHECK(info.block_align == ba);
        CHECK(info.bits_per_sample == cases[i].bps);
        CHECK(info.valid_bits_per_sample == cases[i].vbps);
        CHECK(info.sample_rate == cases[i].sr);
        CHECK(info.byte_rate == cases[i].sr * (uint32_t)ba);
        CHECK(info.channel_mask == (cases[i].fmt == WAV_FMT_EXTENSIBLE ? cases[i].mask : 0u));
        CHECK(info.chunk_count == 2u);
        CHECK(info.riff_end == written);
        CHECK(info.data_offset == expect_hdr);
        CHECK(info.data_size == data_len);
        CHECK(info.frame_count == cases[i].frames);
        CHECK(info.sample_count == cases[i].frames * cases[i].ch);
        if (data_len > 0) {
            CHECK(memcmp(out + info.data_offset, data, data_len) == 0);
        }
    }

    /* Unknown chunks (JUNK with odd size + pad byte, fact, LIST) AND reversed data-before-fmt ordering */
    uint8_t custom[256];
    size_t p = 12;
    /* JUNK chunk of odd size 5 + 1 pad byte */
    memcpy(custom + p, "JUNK", 4); put_le32(custom + p + 4, 5);
    memcpy(custom + p + 8, "abcde\0", 6); p += 14;
    /* data chunk BEFORE fmt chunk (2 stereo 16-bit frames = 8 bytes) */
    size_t expected_data_off = p + 8;
    memcpy(custom + p, "data", 4); put_le32(custom + p + 4, 8);
    uint8_t payload8[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    memcpy(custom + p + 8, payload8, 8); p += 16;
    /* fact chunk (4 bytes) */
    memcpy(custom + p, "fact", 4); put_le32(custom + p + 4, 4); put_le32(custom + p + 8, 2); p += 12;
    /* fmt chunk with cbSize=0 (18 bytes) */
    memcpy(custom + p, "fmt ", 4); put_le32(custom + p + 4, 18);
    put_le16(custom + p + 8, WAV_FMT_PCM);
    put_le16(custom + p + 10, 2);
    put_le32(custom + p + 12, 48000);
    put_le32(custom + p + 16, 48000 * 4);
    put_le16(custom + p + 20, 4);
    put_le16(custom + p + 22, 16);
    put_le16(custom + p + 24, 0); /* cbSize = 0 */
    p += 26;
    memcpy(custom, "RIFF", 4); put_le32(custom + 4, (uint32_t)(p - 8)); memcpy(custom + 8, "WAVE", 4);

    WavInfo cinfo;
    CHECK(rhn_wav_parse(custom, p, &cinfo) == WAV_OK);
    CHECK(cinfo.chunk_count == 4u);
    CHECK(cinfo.data_offset == expected_data_off);
    CHECK(cinfo.data_size == 8u && cinfo.frame_count == 2u && cinfo.sample_count == 4u);
    CHECK(memcmp(custom + cinfo.data_offset, payload8, 8) == 0);

    /* Odd final WAV chunk without trailing pad byte + nonzero mid-stream pad byte (L2) */
    {
        uint8_t odd_eof[51]; /* 12 RIFF + (8 + 16 fmt) + (8 + 7 data, no trailing pad) = 51 */
        memcpy(odd_eof, "RIFF", 4); put_le32(odd_eof + 4, 43); memcpy(odd_eof + 8, "WAVE", 4);
        memcpy(odd_eof + 12, "fmt ", 4); put_le32(odd_eof + 16, 16);
        put_le16(odd_eof + 20, WAV_FMT_PCM); put_le16(odd_eof + 22, 1); put_le32(odd_eof + 24, 8000);
        put_le32(odd_eof + 28, 8000); put_le16(odd_eof + 32, 1); put_le16(odd_eof + 34, 8);
        memcpy(odd_eof + 36, "data", 4); put_le32(odd_eof + 40, 7);
        memcpy(odd_eof + 44, "1234567", 7);
        WavInfo oi;
        CHECK(rhn_wav_parse(odd_eof, 51, &oi) == WAV_OK && oi.frame_count == 7 && oi.data_size == 7);

        /* Nonzero mid-stream pad byte after odd JUNK chunk */
        uint8_t nzpad[64];
        size_t q = 12;
        memcpy(nzpad + q, "JUNK", 4); put_le32(nzpad + q + 4, 3);
        nzpad[q + 8] = 'x'; nzpad[q + 9] = 'y'; nzpad[q + 10] = 'z'; nzpad[q + 11] = 0xFF; /* nonzero pad */
        q += 12;
        memcpy(nzpad + q, "fmt ", 4); put_le32(nzpad + q + 4, 16);
        put_le16(nzpad + q + 8, WAV_FMT_PCM); put_le16(nzpad + q + 10, 1); put_le32(nzpad + q + 12, 8000);
        put_le32(nzpad + q + 16, 8000); put_le16(nzpad + q + 20, 1); put_le16(nzpad + q + 22, 8);
        q += 24;
        memcpy(nzpad + q, "data", 4); put_le32(nzpad + q + 4, 4); memset(nzpad + q + 8, 0, 4); q += 12;
        memcpy(nzpad, "RIFF", 4); put_le32(nzpad + 4, (uint32_t)(q - 8)); memcpy(nzpad + 8, "WAVE", 4);
        CHECK(rhn_wav_parse(nzpad, q, &oi) == WAV_OK && oi.frame_count == 4);
    }

    /* Sample codecs: PCM16 <-> F32, PCM24 <-> I32 & F32, F32 LE (including +/-Inf, subnormals, rounding ties) */
    {
        float in_f[12] = {
            -1.5f, -1.0f, -0.5f, 0.0f, 0.5f, 1.0f, 1.5f, NAN,
            INFINITY, -INFINITY, 0.5f / 32768.0f, -0.5f / 32768.0f
        };
        uint8_t pcm16[24];
        size_t nb = 0, nc = 0;
        CHECK(rhn_wav_encode_f32_to_pcm16(in_f, 12, pcm16, 23, &nb) == WAV_ERR_OUTPUT_TOO_SMALL && nb == 0);
        CHECK(rhn_wav_encode_f32_to_pcm16(in_f, 12, pcm16, 24, &nb) == WAV_OK && nb == 24);
        int16_t expect16[12] = {-32768, -32768, -16384, 0, 16384, 32767, 32767, 0, 32767, -32768, 1, -1};
        for (int i = 0; i < 12; i++) {
            int16_t got = (int16_t)((uint16_t)pcm16[i * 2] | ((uint16_t)pcm16[i * 2 + 1] << 8));
            CHECK(got == expect16[i]);
        }
        /* Subnormal float rounds to 0 */
        float subn[2] = {1e-40f, -1e-40f};
        uint8_t psub[6];
        CHECK(rhn_wav_encode_f32_to_pcm16(subn, 2, psub, 4, &nb) == WAV_OK && nb == 4);
        CHECK(psub[0] == 0 && psub[1] == 0 && psub[2] == 0 && psub[3] == 0);
        CHECK(rhn_wav_encode_f32_to_pcm24(subn, 2, psub, 6, &nb) == WAV_OK && nb == 6);
        for (int i = 0; i < 6; i++) CHECK(psub[i] == 0);

        float out_f[12];
        CHECK(rhn_wav_decode_pcm16_to_f32(pcm16, 15, out_f, 12, &nc) == WAV_ERR_MISALIGNED_DATA && nc == 0);
        CHECK(rhn_wav_decode_pcm16_to_f32(pcm16, 24, out_f, 12, &nc) == WAV_OK && nc == 12);
        CHECK(out_f[0] == -1.0f && out_f[1] == -1.0f && out_f[2] == -0.5f && out_f[3] == 0.0f && out_f[4] == 0.5f);
        CHECK(fabsf(out_f[5] - (32767.0f / 32768.0f)) < 1e-6f);
        CHECK(out_f[7] == 0.0f && out_f[9] == -1.0f);

        /* PCM24 <-> i32 */
        int32_t in24[6] = {-9000000, -8388608, -1, 0, 123456, 9000000};
        int32_t exp24[6] = {-8388608, -8388608, -1, 0, 123456, 8388607};
        uint8_t pcm24[18];
        CHECK(rhn_wav_encode_i32_to_pcm24(in24, 6, pcm24, 18, &nb) == WAV_OK && nb == 18);
        int32_t out24[6];
        CHECK(rhn_wav_decode_pcm24_to_i32(pcm24, 17, out24, 6, &nc) == WAV_ERR_MISALIGNED_DATA);
        CHECK(rhn_wav_decode_pcm24_to_i32(pcm24, 18, out24, 6, &nc) == WAV_OK && nc == 6);
        for (int i = 0; i < 6; i++) CHECK(out24[i] == exp24[i]);

        /* PCM24 <-> F32 */
        uint8_t pcm24f[36];
        CHECK(rhn_wav_encode_f32_to_pcm24(in_f, 12, pcm24f, 36, &nb) == WAV_OK && nb == 36);
        CHECK(rhn_wav_decode_pcm24_to_f32(pcm24f, 36, out_f, 12, &nc) == WAV_OK && nc == 12);
        CHECK(out_f[0] == -1.0f && out_f[1] == -1.0f && out_f[2] == -0.5f && out_f[3] == 0.0f && out_f[4] == 0.5f);
        CHECK(fabsf(out_f[5] - (8388607.0f / 8388608.0f)) < 1e-6f);
        CHECK(out_f[7] == 0.0f && out_f[9] == -1.0f);

        /* F32 LE round-trip */
        float fvals[4] = {-1.0f, 0.25f, -0.0f, 0.75f};
        uint8_t fbuf[16];
        float fback[4];
        CHECK(rhn_wav_encode_f32_le(fvals, 4, fbuf, 16, &nb) == WAV_OK && nb == 16);
        CHECK(rhn_wav_decode_f32_le(fbuf, 15, fback, 4, &nc) == WAV_ERR_MISALIGNED_DATA);
        CHECK(rhn_wav_decode_f32_le(fbuf, 16, fback, 4, &nc) == WAV_OK && nc == 4);
        CHECK(memcmp(fvals, fback, 16) == 0);
    }

    printf("PASS: wav.codec valid formats, odd padding, chunk order & sample codecs\n");
}

/* =========================================================================
 * 2. WAV Adversarial CVE Payloads (30+ cases)
 * ========================================================================= */

static void make_minimal_pcm16_wav(uint8_t buf[48]) {
    memcpy(buf, "RIFF", 4); put_le32(buf + 4, 40); memcpy(buf + 8, "WAVE", 4);
    memcpy(buf + 12, "fmt ", 4); put_le32(buf + 16, 16);
    put_le16(buf + 20, WAV_FMT_PCM);
    put_le16(buf + 22, 2);
    put_le32(buf + 24, 44100);
    put_le32(buf + 28, 44100 * 4);
    put_le16(buf + 32, 4);
    put_le16(buf + 34, 16);
    memcpy(buf + 36, "data", 4); put_le32(buf + 40, 4);
    put_le32(buf + 44, 0x11223344u);
}

static void test_wav_adversarial_cves(void) {
    WavInfo info;
    uint8_t b[96] = {0};

    /* 1. Empty / short headers */
    CHECK(rhn_wav_parse(b, 0, &info) == WAV_ERR_TRUNCATED);
    CHECK(rhn_wav_parse(b, 11, &info) == WAV_ERR_TRUNCATED);

    /* 2. Bad RIFF / WAVE magic */
    make_minimal_pcm16_wav(b); b[3] = 'X';
    CHECK(rhn_wav_parse(b, 48, &info) == WAV_ERR_INVALID_MAGIC && info.frame_count == 0);
    make_minimal_pcm16_wav(b); memcpy(b + 8, "AVI ", 4);
    CHECK(rhn_wav_parse(b, 48, &info) == WAV_ERR_INVALID_MAGIC);

    /* 3. RIFF size < 4, RIFF size wrap 0xFFFFFFFF, RIFF size > file by 1 */
    make_minimal_pcm16_wav(b); put_le32(b + 4, 3);
    CHECK(rhn_wav_parse(b, 48, &info) == WAV_ERR_TRUNCATED);
    make_minimal_pcm16_wav(b); put_le32(b + 4, 0xFFFFFFFFu);
    CHECK(rhn_wav_parse(b, 48, &info) == WAV_ERR_TRUNCATED);
    make_minimal_pcm16_wav(b); put_le32(b + 4, 41);
    CHECK(rhn_wav_parse(b, 48, &info) == WAV_ERR_TRUNCATED);

    /* 4. Chunk size wrap 0xFFFFFFFF & 1-byte overrun */
    make_minimal_pcm16_wav(b); put_le32(b + 40, 0xFFFFFFFFu);
    CHECK(rhn_wav_parse(b, 48, &info) == WAV_ERR_TRUNCATED);
    make_minimal_pcm16_wav(b); put_le32(b + 40, 5);
    CHECK(rhn_wav_parse(b, 48, &info) == WAV_ERR_TRUNCATED);

    /* 5. block_align == 0 (division-by-zero CVE!) */
    make_minimal_pcm16_wav(b); put_le16(b + 32, 0); put_le32(b + 28, 0);
    CHECK(rhn_wav_parse(b, 48, &info) == WAV_ERR_INVALID_FMT);

    /* 6. block_align != channels * (bps / 8) (frame-size mismatch CVE!) */
    make_minimal_pcm16_wav(b); put_le16(b + 32, 2); put_le32(b + 28, 44100 * 2);
    CHECK(rhn_wav_parse(b, 48, &info) == WAV_ERR_INVALID_FMT);
    make_minimal_pcm16_wav(b); put_le16(b + 32, 8); put_le32(b + 28, 44100 * 8);
    CHECK(rhn_wav_parse(b, 48, &info) == WAV_ERR_INVALID_FMT);

    /* 7. channels == 0 and channels == 65 */
    make_minimal_pcm16_wav(b); put_le16(b + 22, 0);
    CHECK(rhn_wav_parse(b, 48, &info) == WAV_ERR_INVALID_FMT);
    make_minimal_pcm16_wav(b); put_le16(b + 22, 65);
    CHECK(rhn_wav_parse(b, 48, &info) == WAV_ERR_INVALID_FMT);

    /* 8. sample_rate == 0 and sample_rate > MAX */
    make_minimal_pcm16_wav(b); put_le32(b + 24, 0); put_le32(b + 28, 0);
    CHECK(rhn_wav_parse(b, 48, &info) == WAV_ERR_INVALID_FMT);
    make_minimal_pcm16_wav(b); put_le32(b + 24, 20000000u);
    CHECK(rhn_wav_parse(b, 48, &info) == WAV_ERR_INVALID_FMT);

    /* 9. byte_rate mismatch & 32-bit byte_rate overflow (sr=15_360_000, ch=64, bps=64 float -> ba=512, sr*ba=7.8e9 > 2^32) */
    make_minimal_pcm16_wav(b); put_le32(b + 28, 44100 * 4 + 1);
    CHECK(rhn_wav_parse(b, 48, &info) == WAV_ERR_INVALID_FMT);
    {
        uint8_t brov[48];
        make_minimal_pcm16_wav(brov);
        put_le16(brov + 20, WAV_FMT_IEEE_FLOAT);
        put_le16(brov + 22, 64);
        put_le32(brov + 24, 15360000u);
        put_le32(brov + 28, (uint32_t)((uint64_t)15360000ULL * 512ULL));
        put_le16(brov + 32, 512);
        put_le16(brov + 34, 64);
        CHECK(rhn_wav_parse(brov, 48, &info) == WAV_ERR_INVALID_FMT);

        /* Invalid WavSpec writes (reserved != 0, byte_rate overflow, bad valid_bits) */
        WavSpec bad_cfg = {WAV_FMT_PCM, WAV_FMT_PCM, 2, 16, 16, 1, 44100, 0};
        uint8_t dst64[64];
        size_t wr = 99;
        CHECK(rhn_wav_write(&bad_cfg, b, 4, dst64, 64, &wr) == WAV_ERR_INVALID_ARG && wr == 0);
        WavSpec bad_br = {WAV_FMT_IEEE_FLOAT, WAV_FMT_IEEE_FLOAT, 64, 64, 64, 0, 15360000u, 0};
        CHECK(rhn_wav_calc_file_size(&bad_br, 0) == 0);
        CHECK(rhn_wav_write(&bad_br, b, 0, dst64, 64, &wr) == WAV_ERR_INVALID_FMT && wr == 0);
        WavSpec bad_vb = {WAV_FMT_PCM, WAV_FMT_PCM, 1, 16, 12, 0, 44100, 0};
        CHECK(rhn_wav_write(&bad_vb, b, 4, dst64, 64, &wr) == WAV_ERR_INVALID_FMT && wr == 0);
    }

    /* 10. Unsupported format_tag (ADPCM=2, ALAW=6) and invalid bits_per_sample (12, 64 for PCM; 16 for Float) */
    make_minimal_pcm16_wav(b); put_le16(b + 20, 2);
    CHECK(rhn_wav_parse(b, 48, &info) == WAV_ERR_UNSUPPORTED_FORMAT);
    make_minimal_pcm16_wav(b); put_le16(b + 20, 6);
    CHECK(rhn_wav_parse(b, 48, &info) == WAV_ERR_UNSUPPORTED_FORMAT);
    make_minimal_pcm16_wav(b); put_le16(b + 34, 12);
    CHECK(rhn_wav_parse(b, 48, &info) == WAV_ERR_INVALID_FMT);
    make_minimal_pcm16_wav(b); put_le16(b + 34, 64); put_le16(b + 32, 16); put_le32(b + 28, 44100 * 16);
    CHECK(rhn_wav_parse(b, 48, &info) == WAV_ERR_INVALID_FMT);
    make_minimal_pcm16_wav(b); put_le16(b + 20, WAV_FMT_IEEE_FLOAT); /* 16-bit float invalid */
    CHECK(rhn_wav_parse(b, 48, &info) == WAV_ERR_INVALID_FMT);

    /* 11. fmt size < 16 (15) or == 17 or 18 with cbSize != 0 */
    make_minimal_pcm16_wav(b); put_le32(b + 16, 15);
    CHECK(rhn_wav_parse(b, 48, &info) == WAV_ERR_INVALID_FMT);
    /* Build 18-byte fmt with nonzero cbSize */
    {
        uint8_t bad18[50];
        memcpy(bad18, "RIFF", 4); put_le32(bad18 + 4, 42); memcpy(bad18 + 8, "WAVE", 4);
        memcpy(bad18 + 12, "fmt ", 4); put_le32(bad18 + 16, 18);
        put_le16(bad18 + 20, WAV_FMT_PCM); put_le16(bad18 + 22, 1); put_le32(bad18 + 24, 8000);
        put_le32(bad18 + 28, 16000); put_le16(bad18 + 32, 2); put_le16(bad18 + 34, 16);
        put_le16(bad18 + 36, 4); /* nonzero cbSize */
        memcpy(bad18 + 38, "data", 4); put_le32(bad18 + 42, 4); put_le32(bad18 + 46, 0);
        CHECK(rhn_wav_parse(bad18, 50, &info) == WAV_ERR_INVALID_FMT);
    }

    /* 12. WAVE_FORMAT_EXTENSIBLE CVEs: short fmt, bad cbSize, valid_bits=0, valid_bits>bps, bad GUID */
    {
        WavSpec cfg = {WAV_FMT_EXTENSIBLE, WAV_FMT_PCM, 2, 24, 24, 0, 48000, 3};
        uint8_t ext_wav[80];
        uint8_t pcm[6] = {0};
        size_t w = 0;
        CHECK(rhn_wav_write(&cfg, pcm, 6, ext_wav, sizeof(ext_wav), &w) == WAV_OK && w == 74);

        uint8_t mut[80];
        memcpy(mut, ext_wav, w); put_le16(mut + 36, 20); /* cbSize < 22 */
        CHECK(rhn_wav_parse(mut, w, &info) == WAV_ERR_INVALID_FMT);
        memcpy(mut, ext_wav, w); put_le16(mut + 36, 30); /* cbSize > csize - 18 */
        CHECK(rhn_wav_parse(mut, w, &info) == WAV_ERR_INVALID_FMT);
        memcpy(mut, ext_wav, w); put_le16(mut + 38, 0); /* valid_bits == 0 */
        CHECK(rhn_wav_parse(mut, w, &info) == WAV_ERR_INVALID_FMT);
        memcpy(mut, ext_wav, w); put_le16(mut + 38, 25); /* valid_bits > 24 */
        CHECK(rhn_wav_parse(mut, w, &info) == WAV_ERR_INVALID_FMT);
        memcpy(mut, ext_wav, w); mut[44] = 0x99; /* unknown GUID */
        CHECK(rhn_wav_parse(mut, w, &info) == WAV_ERR_UNSUPPORTED_FORMAT);
        memcpy(mut, ext_wav, w); mut[59] ^= 1u; /* bad GUID tail */
        CHECK(rhn_wav_parse(mut, w, &info) == WAV_ERR_UNSUPPORTED_FORMAT);
    }

    /* 13. Missing fmt, missing data, duplicate fmt, duplicate data, misaligned data */
    {
        uint8_t nofmt[24];
        memcpy(nofmt, "RIFF", 4); put_le32(nofmt + 4, 16); memcpy(nofmt + 8, "WAVE", 4);
        memcpy(nofmt + 12, "data", 4); put_le32(nofmt + 16, 4); put_le32(nofmt + 20, 0);
        CHECK(rhn_wav_parse(nofmt, 24, &info) == WAV_ERR_MISSING_FMT);

        uint8_t nodata[36];
        make_minimal_pcm16_wav(b);
        memcpy(nodata, b, 36); put_le32(nodata + 4, 28);
        CHECK(rhn_wav_parse(nodata, 36, &info) == WAV_ERR_MISSING_DATA);

        /* Duplicate data */
        uint8_t dup[80];
        make_minimal_pcm16_wav(b);
        memcpy(dup, b, 48);
        memcpy(dup + 48, "data", 4); put_le32(dup + 52, 4); put_le32(dup + 56, 0);
        put_le32(dup + 4, 52);
        CHECK(rhn_wav_parse(dup, 60, &info) == WAV_ERR_DUPLICATE_CHUNK);

        /* Duplicate fmt */
        make_minimal_pcm16_wav(b);
        memcpy(dup, b, 48);
        memcpy(dup + 48, b + 12, 24); /* second identical fmt chunk */
        put_le32(dup + 4, 64);
        CHECK(rhn_wav_parse(dup, 72, &info) == WAV_ERR_DUPLICATE_CHUNK);

        /* Misaligned data: 3 bytes for block_align=4 (+ 1 pad byte so RIFF bounds valid) */
        make_minimal_pcm16_wav(b); put_le32(b + 40, 3);
        CHECK(rhn_wav_parse(b, 48, &info) == WAV_ERR_MISALIGNED_DATA);
    }

    /* 14. Chunk flood (> 4096 chunks) */
    {
        size_t nchunks = 4097;
        size_t total = 12 + nchunks * 8;
        uint8_t* flood = (uint8_t*)calloc(total, 1);
        CHECK(flood != NULL);
        memcpy(flood, "RIFF", 4); put_le32(flood + 4, (uint32_t)(total - 8)); memcpy(flood + 8, "WAVE", 4);
        for (size_t i = 0; i < nchunks; i++) {
            memcpy(flood + 12 + i * 8, "JUNK", 4);
            put_le32(flood + 12 + i * 8 + 4, 0);
        }
        CHECK(rhn_wav_parse(flood, total, &info) == WAV_ERR_TOO_MANY_CHUNKS);
        free(flood);
    }

    printf("PASS: wav.codec 30+ adversarial CVE payloads\n");
}


/* =========================================================================
 * 3. PROT_NONE Guard-Page Truncation Verification (Zero 1-byte Over-Reads)
 * ========================================================================= */

static void test_prot_none_truncation(void) {
    long page_sz = sysconf(_SC_PAGESIZE);
    CHECK(page_sz >= 4096);
    size_t ps = (size_t)page_sz;

    uint8_t* region = (uint8_t*)mmap(NULL, ps * 2, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(region != MAP_FAILED);
    CHECK(mprotect(region + ps, ps, PROT_NONE) == 0);

    /* Every truncation [0 .. len] of an Extensible WAV right against PROT_NONE:
       both raw prefixes AND riff_size-patched prefixes (forces inner chunk/fmt/data bounds!) */
    WavSpec cfg = {WAV_FMT_EXTENSIBLE, WAV_FMT_PCM, 2, 16, 16, 0, 48000, 3};
    uint8_t pcm[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    uint8_t wav_tmp[128];
    size_t wlen = 0;
    CHECK(rhn_wav_write(&cfg, pcm, 16, wav_tmp, sizeof(wav_tmp), &wlen) == WAV_OK);
    for (size_t n = 0; n <= wlen; n++) {
        uint8_t* p = region + ps - n;
        if (n > 0) memcpy(p, wav_tmp, n);
        WavInfo wi;
        int32_t rc = rhn_wav_parse(p, n, &wi);
        if (n == wlen) CHECK(rc == WAV_OK);
        else CHECK(rc < 0);
        if (n >= 12 && n < wlen) {
            put_le32(p + 4, (uint32_t)(n - 8));
            CHECK(rhn_wav_parse(p, n, &wi) < 0);
        }
    }

    CHECK(munmap(region, ps * 2) == 0);
    printf("PASS: wav PROT_NONE guard-page truncation (0 over-reads across %zu prefixes)\n", wlen + 1);
}

/* =========================================================================
 * 4. --checked-exports C ABI Boundary Tests
 * ========================================================================= */

static void test_checked_exports(void) {
    int32_t rc = -99;
    WavInfo wi;
    WavSpec cfg = {WAV_FMT_PCM, WAV_FMT_PCM, 1, 16, 16, 0, 44100, 0};
    uint8_t pcm[8] = {0, 0, 1, 0, 2, 0, 3, 0};
    uint8_t wav_buf[64];
    size_t written = 0;

    CHECK(rhn_wav_parse_checked(NULL, 0, &wi, &rc) == RHENIUM_CHECKED_OK && rc == WAV_ERR_TRUNCATED);
    CHECK(rhn_wav_parse_checked(NULL, 16, &wi, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_wav_parse_checked(wav_buf, 16, NULL, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_wav_write_checked(&cfg, wav_buf, 8, wav_buf, 64, &written, &rc) == RHENIUM_CHECKED_ERR_OVERLAP);
    CHECK(rhn_wav_write_checked(&cfg, pcm, 8, wav_buf, 64, &written, &rc) == RHENIUM_CHECKED_OK && rc == WAV_OK);
    CHECK(rhn_wav_parse_checked(wav_buf, written, &wi, &rc) == RHENIUM_CHECKED_OK && rc == WAV_OK && wi.frame_count == 4);

    /* Misaligned float32* rejected */
    uint8_t raw_unaligned[32];
    float* misaligned_f32 = (float*)(raw_unaligned + 1);
    size_t cnt = 0;
    CHECK(rhn_wav_decode_pcm16_to_f32_checked(pcm, 8, misaligned_f32, 4, &cnt, &rc) == RHENIUM_CHECKED_ERR_MISALIGNED);

    printf("PASS: wav --checked-exports C ABI boundary suite\n");
}

int main(void) {
    test_wav_valid_and_roundtrip();
    test_wav_adversarial_cves();
    test_prot_none_truncation();
    test_checked_exports();
    printf("ALL WAV TESTS PASSED (%llu assertions)\n", (unsigned long long)g_checks);
    return 0;
}
