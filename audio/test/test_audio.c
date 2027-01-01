/*
 * Copyright (c) 2026 Stanislav Pidhorskyi <stpidhorskyi@gmail.com>
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Comprehensive C ABI unit, round-trip, RFC 9639 conformance, 60+ adversarial
 * audio CVE, PROT_NONE guard-page truncation, and --checked-exports suite for:
 *   - audio.wav       (RIFF/WAVE reader, writer, PCM16/PCM24/F32 codecs)
 *   - audio.flac_meta (RFC 9639 FLAC metadata iterator, validators, frame header, CRC-8/16)
 */

#define _GNU_SOURCE
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "flac_meta.h"
#include "wav.h"

/* WAV error & format constants */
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

/* FLAC error & block constants */
#define FLAC_OK 0
#define FLAC_END_OF_METADATA 1
#define FLAC_ERR_INVALID_ARG (-1)
#define FLAC_ERR_INVALID_STATE (-2)
#define FLAC_ERR_TRUNCATED (-3)
#define FLAC_ERR_INVALID_MAGIC (-4)
#define FLAC_ERR_MISSING_STREAMINFO (-5)
#define FLAC_ERR_DUPLICATE_STREAMINFO (-6)
#define FLAC_ERR_INVALID_STREAMINFO (-7)
#define FLAC_ERR_INVALID_BLOCK_TYPE (-8)
#define FLAC_ERR_INVALID_BLOCK_DATA (-9)
#define FLAC_ERR_TOO_MANY_BLOCKS (-10)
#define FLAC_ERR_INPUT_TOO_LARGE (-11)
#define FLAC_ERR_INVALID_SYNC (-12)
#define FLAC_ERR_RESERVED_FIELD (-13)
#define FLAC_ERR_INVALID_UTF8_NUMBER (-14)
#define FLAC_ERR_OVERLONG_UTF8_NUMBER (-15)
#define FLAC_ERR_CRC8_MISMATCH (-16)
#define FLAC_ERR_CRC16_MISMATCH (-17)
#define FLAC_ERR_NO_IS_LAST (-18)
#define FLAC_ERR_DUPLICATE_BLOCK (-19)

#define FLAC_BLK_STREAMINFO 0u
#define FLAC_BLK_PADDING 1u
#define FLAC_BLK_APPLICATION 2u
#define FLAC_BLK_SEEKTABLE 3u
#define FLAC_BLK_VORBIS_COMMENT 4u
#define FLAC_BLK_CUESHEET 5u
#define FLAC_BLK_PICTURE 6u
#define FLAC_BLK_INVALID 127u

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

static void put_be16(uint8_t* p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xffu);
    p[1] = (uint8_t)(v & 0xffu);
}

static void put_be24(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)((v >> 16) & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)(v & 0xffu);
}

static void put_be32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xffu);
    p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8) & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}

static void put_be64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t)((v >> (56 - i * 8)) & 0xffu);
    }
}

/* Reference RFC 9639 CRC-8 (poly 0x07) & CRC-16 (poly 0x8005) */
static uint8_t ref_crc8(const uint8_t* data, size_t len) {
    uint8_t crc = 0;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc & 0x80u) ? (uint8_t)((crc << 1) ^ 0x07u) : (uint8_t)(crc << 1);
        }
    }
    return crc;
}

static uint16_t ref_crc16(const uint8_t* data, size_t len) {
    uint16_t crc = 0;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint16_t)((uint16_t)data[i] << 8);
        for (int b = 0; b < 8; b++) {
            crc = (crc & 0x8000u) ? (uint16_t)((crc << 1) ^ 0x8005u) : (uint16_t)(crc << 1);
        }
    }
    return crc;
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

    printf("PASS: audio.wav valid formats, odd padding, chunk order & sample codecs\n");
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

    printf("PASS: audio.wav 30+ adversarial CVE payloads\n");
}

/* =========================================================================
 * 3. FLAC Metadata, Frame Headers, CRC-8 / CRC-16 & Adversarial CVEs
 * ========================================================================= */

static void build_valid_streaminfo(uint8_t si[34], uint16_t min_bs, uint16_t max_bs,
                                   uint32_t sr, uint8_t ch, uint8_t bps, uint64_t total_samples) {
    memset(si, 0, 34);
    put_be16(si + 0, min_bs);
    put_be16(si + 2, max_bs);
    put_be24(si + 4, 14);   /* min_frame_size */
    put_be24(si + 7, 8192); /* max_frame_size */
    uint64_t packed = ((uint64_t)(sr & 0xFFFFFu) << 44) |
                      ((uint64_t)((ch - 1u) & 0x7u) << 41) |
                      ((uint64_t)((bps - 1u) & 0x1Fu) << 36) |
                      (total_samples & 0xFFFFFFFFFULL);
    put_be64(si + 10, packed);
    put_be64(si + 18, 0x0123456789abcdefULL);
    put_be64(si + 26, 0xfedcba9876543210ULL);
}

static size_t build_flac_container_fixture(uint8_t* out, size_t cap) {
    CHECK(cap >= 1024);
    size_t p = 0;
    memcpy(out + p, "fLaC", 4); p += 4;

    /* Block 0: STREAMINFO (is_last=0, type=0, len=34) */
    out[p++] = 0x00; put_be24(out + p, 34); p += 3;
    build_valid_streaminfo(out + p, 4096, 4096, 44100, 2, 16, 441000);
    p += 34;

    /* Block 1: PADDING (is_last=0, type=1, len=8 zeros) */
    out[p++] = 0x01; put_be24(out + p, 8); p += 3;
    memset(out + p, 0, 8); p += 8;

    /* Block 2: APPLICATION (is_last=0, type=2, len=8) */
    out[p++] = 0x02; put_be24(out + p, 8); p += 3;
    memcpy(out + p, "ATCH1234", 8); p += 8;

    /* Block 3: SEEKTABLE (is_last=0, type=3, len=36 -> 2 seekpoints, second placeholder) */
    out[p++] = 0x03; put_be24(out + p, 36); p += 3;
    put_be64(out + p, 0); put_be64(out + p + 8, 0); put_be16(out + p + 16, 4096); p += 18;
    put_be64(out + p, UINT64_MAX); put_be64(out + p + 8, 0); put_be16(out + p + 16, 0); p += 18;

    /* Block 4: VORBIS_COMMENT (is_last=0, type=4) */
    uint8_t vc[64];
    size_t vp = 0;
    put_le32(vc + vp, 7); vp += 4; memcpy(vc + vp, "rhenium", 7); vp += 7;
    put_le32(vc + vp, 2); vp += 4;
    put_le32(vc + vp, 10); vp += 4; memcpy(vc + vp, "TITLE=Test", 10); vp += 10;
    put_le32(vc + vp, 9); vp += 4; memcpy(vc + vp, "ARTIST=QA", 9); vp += 9;
    out[p++] = 0x04; put_be24(out + p, (uint32_t)vp); p += 3;
    memcpy(out + p, vc, vp); p += vp;

    /* Block 5: CUESHEET (is_last=0, type=5, valid RFC 9639 §8.7 CD-DA: 1 audio track + lead-out 170 = 396 + 36 + 12 + 36 = 480 bytes) */
    uint8_t cs[480];
    memset(cs, 0, sizeof(cs));
    put_be64(cs + 128, 88200);
    cs[136] = 0x80;        /* is_cd = 1, reserved = 0 */
    cs[395] = 2;           /* num_tracks = 2 (track 1 + lead-out 170) */
    /* Track 1: offset 0 (divisible by 588), number 1, 1 index point (number 1, offset 588) */
    put_be64(cs + 396, 0);
    cs[396 + 8] = 1;
    cs[396 + 35] = 1;
    put_be64(cs + 396 + 36, 588);
    cs[396 + 36 + 8] = 1;
    /* Lead-out track: offset 441000 (divisible by 588), number 170, 0 index points */
    put_be64(cs + 396 + 48, 441000);
    cs[396 + 48 + 8] = 170;
    cs[396 + 48 + 35] = 0;
    out[p++] = 0x05; put_be24(out + p, 480); p += 3;
    memcpy(out + p, cs, 480); p += 480;

    /* Block 6: PICTURE (is_last=1, type=6) */
    uint8_t pic[64];
    size_t pp = 0;
    put_be32(pic + pp, 3); pp += 4; /* Cover (front) */
    put_be32(pic + pp, 9); pp += 4; memcpy(pic + pp, "image/png", 9); pp += 9;
    put_be32(pic + pp, 4); pp += 4; memcpy(pic + pp, "icon", 4); pp += 4;
    put_be32(pic + pp, 64); pp += 4; /* width */
    put_be32(pic + pp, 64); pp += 4; /* height */
    put_be32(pic + pp, 24); pp += 4; /* depth */
    put_be32(pic + pp, 0); pp += 4;  /* indexed colors */
    put_be32(pic + pp, 4); pp += 4; memcpy(pic + pp, "\x89PNG", 4); pp += 4;
    out[p++] = (uint8_t)(0x80u | 0x06u); put_be24(out + p, (uint32_t)pp); p += 3;
    memcpy(out + p, pic, pp); p += pp;

    /* Append a valid FLAC frame (header + dummy subframe bytes + real CRC-16 footer!) */
    size_t frame_start = p;
    /* Sync=0x3FFE, res=0, strat=0(fixed); bs=12(4096), sr=9(44100); ch=10(mid-side stereo), ss=4(16-bit), res=0 */
    out[p++] = 0xFF;
    out[p++] = 0xF8;
    out[p++] = (uint8_t)((12u << 4) | 9u);
    out[p++] = (uint8_t)((10u << 4) | (4u << 1));
    out[p++] = 0x00; /* frame number 0 (1-byte UTF-8) */
    out[p] = ref_crc8(out + frame_start, p - frame_start); p++;
    /* Dummy audio body (4 bytes) + CRC-16 */
    out[p++] = 0xDE; out[p++] = 0xAD; out[p++] = 0xBE; out[p++] = 0xEF;
    uint16_t f_crc16 = ref_crc16(out + frame_start, p - frame_start);
    put_be16(out + p, f_crc16); p += 2;
    return p;
}

static void test_flac_valid_and_crc(void) {
    /* Official check values for "123456789" */
    const uint8_t chk9[9] = {'1','2','3','4','5','6','7','8','9'};
    CHECK(rhn_flac_crc8(chk9, 9) == 0xF4u);
    CHECK(rhn_flac_crc16(chk9, 9) == 0xFEE8u);
    CHECK(rhn_flac_crc8(chk9, 0) == 0x00u);
    CHECK(rhn_flac_crc16(chk9, 0) == 0x0000u);

    uint8_t flac[1024];
    size_t flen = build_flac_container_fixture(flac, sizeof(flac));

    /* One-shot container validation */
    FlacStreamInfo si;
    size_t first_frame = 0;
    uint32_t nblocks = 0;
    CHECK(rhn_flac_validate_container(flac, flen, &si, &first_frame, &nblocks) == FLAC_OK);
    CHECK(nblocks == 7u);
    CHECK(si.min_block_size == 4096u && si.max_block_size == 4096u);
    CHECK(si.min_frame_size == 14u && si.max_frame_size == 8192u);
    CHECK(si.sample_rate == 44100u && si.channels == 2u && si.bits_per_sample == 16u);
    CHECK(si.total_samples == 441000ULL);
    CHECK(si.md5_hi == 0x0123456789abcdefULL && si.md5_lo == 0xfedcba9876543210ULL);
    CHECK(first_frame < flen);

    /* Streaming iterator over all 7 blocks + per-block typed parsers */
    FlacMetaCursor cur;
    CHECK(rhn_flac_meta_init(&cur, flac, flen) == FLAC_OK);
    const uint8_t expect_types[7] = {0, 1, 2, 3, 4, 5, 6};
    for (int i = 0; i < 7; i++) {
        FlacMetaBlock blk;
        CHECK(rhn_flac_meta_next(&cur, flac, flen, &blk) == FLAC_OK);
        CHECK(blk.block_type == expect_types[i]);
        CHECK(blk.is_last == (i == 6 ? 1u : 0u));
        const uint8_t* p = flac + blk.payload_offset;
        size_t l = blk.payload_len;
        if (blk.block_type == FLAC_BLK_APPLICATION) {
            uint32_t app_id = 0;
            CHECK(rhn_flac_parse_application_id(p, l, &app_id) == FLAC_OK);
            CHECK(app_id == 0x41544348u); /* "ATCH" */
        } else if (blk.block_type == FLAC_BLK_SEEKTABLE) {
            size_t cnt = 0;
            CHECK(rhn_flac_parse_seektable_count(p, l, &cnt) == FLAC_OK && cnt == 2u);
            FlacSeekPoint sp;
            CHECK(rhn_flac_parse_seekpoint(p, l, 0, &sp) == FLAC_OK && sp.is_placeholder == 0 && sp.frame_samples == 4096);
            CHECK(rhn_flac_parse_seekpoint(p, l, 1, &sp) == FLAC_OK && sp.is_placeholder == 1);
            CHECK(rhn_flac_parse_seekpoint(p, l, 2, &sp) == FLAC_ERR_INVALID_ARG);
        } else if (blk.block_type == FLAC_BLK_VORBIS_COMMENT) {
            FlacVorbisCommentHeader vc;
            CHECK(rhn_flac_parse_vorbis_comment_header(p, l, &vc) == FLAC_OK);
            CHECK(vc.vendor_len == 7u && vc.comment_count == 2u);
            CHECK(memcmp(p + vc.vendor_offset, "rhenium", 7) == 0);
        } else if (blk.block_type == FLAC_BLK_CUESHEET) {
            FlacCuesheetHeader cs;
            CHECK(rhn_flac_validate_cuesheet(p, l, &cs) == FLAC_OK);
            CHECK(cs.lead_in_samples == 88200ULL && cs.is_cd == 1u && cs.num_tracks == 2u);
        } else if (blk.block_type == FLAC_BLK_PICTURE) {
            FlacPictureHeader ph;
            CHECK(rhn_flac_parse_picture_header(p, l, &ph) == FLAC_OK);
            CHECK(ph.picture_type == 3u && ph.width == 64u && ph.height == 64u && ph.color_depth == 24u);
            CHECK(ph.mime_len == 9u && memcmp(p + ph.mime_offset, "image/png", 9) == 0);
            CHECK(ph.data_len == 4u && memcmp(p + ph.data_offset, "\x89PNG", 4) == 0);
        }
    }
    FlacMetaBlock eof_blk;
    CHECK(rhn_flac_meta_next(&cur, flac, flen, &eof_blk) == FLAC_END_OF_METADATA);
    CHECK(cur.pos == first_frame);

    /* Parse frame header & verify frame CRC-16 */
    FlacFrameHeader hdr;
    const uint8_t* frame = flac + first_frame;
    size_t frame_len = flen - first_frame;
    CHECK(rhn_flac_parse_frame_header_with_streaminfo(frame, frame_len, &si, &hdr) == FLAC_OK);
    CHECK(hdr.blocking_strategy == 0u && hdr.channels == 2u && hdr.channel_assignment == 10u);
    CHECK(hdr.bits_per_sample == 16u && hdr.block_size == 4096u && hdr.sample_rate == 44100u);
    CHECK(hdr.number == 0ULL && hdr.header_len == 6u);
    CHECK(rhn_flac_verify_frame_crc16(frame, frame_len) == FLAC_OK);

    /* Test variable-blocksize 7-byte (36-bit) UTF-8 sample number + uncommon 16-bit blocksize & 16-bit sample rate */
    {
        uint8_t fh[16];
        size_t p = 0;
        fh[p++] = 0xFF;
        fh[p++] = 0xF9; /* variable blocksize (strat = 1) */
        fh[p++] = (uint8_t)((7u << 4) | 14u); /* bs=7 (16-bit uncommon), sr=14 (16-bit * 10 Hz) */
        fh[p++] = (uint8_t)((0u << 4) | (7u << 1)); /* 1 channel, 32-bit RFC 9639 */
        /* 7-byte canonical UTF-8 for 0x0000_0008_1234_5678 (36 bits):
           0xFE followed by 6 continuation bytes (6 bits each) */
        uint64_t snum = 0x812345678ULL;
        fh[p++] = 0xFE;
        for (int shift = 30; shift >= 0; shift -= 6) {
            fh[p++] = (uint8_t)(0x80u | ((snum >> shift) & 0x3Fu));
        }
        put_be16(fh + p, 12344u); p += 2; /* block_size = 12345 */
        put_be16(fh + p, 4800u);  p += 2; /* sample_rate = 48000 Hz */
        fh[p] = ref_crc8(fh, p);  p++;
        CHECK(p == 16u);
        CHECK(rhn_flac_parse_frame_header(fh, p, &hdr) == FLAC_OK);
        CHECK(hdr.blocking_strategy == 1u && hdr.channels == 1u && hdr.bits_per_sample == 32u);
        CHECK(hdr.block_size == 12345u && hdr.sample_rate == 48000u && hdr.number == snum);
        CHECK(hdr.header_len == 16u);
    }

    /* Test STREAMINFO inheritance (sr_code=0, ss_code=0) via parse_frame_header_with_streaminfo */
    {
        uint8_t fh[8];
        fh[0] = 0xFF; fh[1] = 0xF8;
        fh[2] = (uint8_t)((8u << 4) | 0u); /* bs=256, sr=0 (from STREAMINFO) */
        fh[3] = (uint8_t)((1u << 4) | 0u); /* 2ch, bps=0 (from STREAMINFO) */
        fh[4] = 0x05;
        fh[5] = ref_crc8(fh, 5);
        CHECK(rhn_flac_parse_frame_header(fh, 6, &hdr) == FLAC_OK);
        CHECK(hdr.sample_rate == 0u && hdr.bits_per_sample == 0u);
        CHECK(rhn_flac_parse_frame_header_with_streaminfo(fh, 6, &si, &hdr) == FLAC_OK);
        CHECK(hdr.sample_rate == 44100u && hdr.bits_per_sample == 16u && hdr.block_size == 256u);
    }

    /* Test valid 2/3/4/5/6-byte UTF-8 coded number boundary values + reserved metadata block type 10 */
    {
        struct Utf8Case { uint64_t v; uint8_t bytes[7]; size_t len; } ucases[] = {
            {0x7Fu,        {0x7F}, 1},
            {0x80u,        {0xC2, 0x80}, 2},
            {0x7FFu,       {0xDF, 0xBF}, 2},
            {0x800u,       {0xE0, 0xA0, 0x80}, 3},
            {0xFFFFu,      {0xEF, 0xBF, 0xBF}, 3},
            {0x10000u,     {0xF0, 0x90, 0x80, 0x80}, 4},
            {0x1FFFFFu,    {0xF7, 0xBF, 0xBF, 0xBF}, 4},
            {0x200000u,    {0xF8, 0x88, 0x80, 0x80, 0x80}, 5},
            {0x3FFFFFFu,   {0xFB, 0xBF, 0xBF, 0xBF, 0xBF}, 5},
            {0x4000000u,   {0xFC, 0x84, 0x80, 0x80, 0x80, 0x80}, 6},
            {0x7FFFFFFFu,  {0xFD, 0xBF, 0xBF, 0xBF, 0xBF, 0xBF}, 6},
        };
        for (size_t i = 0; i < sizeof(ucases) / sizeof(ucases[0]); i++) {
            uint8_t fh[16];
            fh[0] = 0xFF; fh[1] = 0xF8; fh[2] = (8u << 4) | 9u; fh[3] = (1u << 4) | (4u << 1);
            memcpy(fh + 4, ucases[i].bytes, ucases[i].len);
            size_t end = 4 + ucases[i].len;
            fh[end] = ref_crc8(fh, end);
            CHECK(rhn_flac_parse_frame_header(fh, end + 1, &hdr) == FLAC_OK);
            CHECK(hdr.number == ucases[i].v && hdr.header_len == (uint8_t)(end + 1));
        }

        /* Reserved metadata block type 10 (between 7..126) is cleanly skipped */
        uint8_t rblk[64];
        size_t rp = 0;
        memcpy(rblk + rp, "fLaC", 4); rp += 4;
        rblk[rp++] = 0x00; put_be24(rblk + rp, 34); rp += 3;
        build_valid_streaminfo(rblk + rp, 4096, 4096, 1048575, 2, 16, 1000); /* M3: 1,048,575 Hz valid! */
        rp += 34;
        rblk[rp++] = (uint8_t)(0x80u | 10u); put_be24(rblk + rp, 4); rp += 3;
        memcpy(rblk + rp, "TEST", 4); rp += 4;
        FlacStreamInfo rsi;
        size_t rfo = 0;
        uint32_t rnb = 0;
        CHECK(rhn_flac_validate_container(rblk, rp, &rsi, &rfo, &rnb) == FLAC_OK);
        CHECK(rnb == 2u && rsi.sample_rate == 1048575u && rfo == rp);
    }

    printf("PASS: audio.flac_meta container, all 7 block types, frame headers & CRC-8/CRC-16\n");
}

static void test_flac_adversarial_cves(void) {
    FlacStreamInfo si;
    FlacMetaCursor cur;
    FlacMetaBlock blk;
    FlacFrameHeader hdr;
    size_t foff = 0;
    uint32_t nb = 0;

    uint8_t flac[1024];
    size_t flen = build_flac_container_fixture(flac, sizeof(flac));
    uint8_t mut[1024];

    /* 1. Empty / short / bad magic */
    CHECK(rhn_flac_meta_init(&cur, flac, 0) == FLAC_ERR_TRUNCATED);
    CHECK(rhn_flac_meta_init(&cur, flac, 3) == FLAC_ERR_TRUNCATED);
    memcpy(mut, flac, 40); mut[3] = 'X';
    CHECK(rhn_flac_meta_init(&cur, mut, 40) == FLAC_ERR_INVALID_MAGIC);

    /* 2. Missing STREAMINFO as first block (starts with PADDING) */
    memcpy(mut, flac, 46); mut[4] = 0x81; /* is_last=1, type=PADDING */
    CHECK(rhn_flac_validate_container(mut, 46, &si, &foff, &nb) == FLAC_ERR_MISSING_STREAMINFO);

    /* 3. Wrong STREAMINFO length (33 or 35) */
    memcpy(mut, flac, 46); put_be24(mut + 5, 33);
    CHECK(rhn_flac_validate_container(mut, 46, &si, &foff, &nb) == FLAC_ERR_INVALID_STREAMINFO);

    /* 4. Duplicate STREAMINFO + sticky cursor error verification */
    memcpy(mut, flac, flen);
    mut[4 + 4 + 34] = 0x00; /* change block 1 (PADDING) type to STREAMINFO */
    CHECK(rhn_flac_meta_init(&cur, mut, flen) == FLAC_OK);
    CHECK(rhn_flac_meta_next(&cur, mut, flen, &blk) == FLAC_OK);
    CHECK(rhn_flac_meta_next(&cur, mut, flen, &blk) == FLAC_ERR_DUPLICATE_STREAMINFO);
    /* Sticky error must persist on subsequent call! */
    CHECK(rhn_flac_meta_next(&cur, mut, flen, &blk) == FLAC_ERR_DUPLICATE_STREAMINFO);

    /* 5. Forbidden block type 127 */
    memcpy(mut, flac, flen);
    mut[4 + 4 + 34] = 0x7F; /* type 127 */
    CHECK(rhn_flac_validate_container(mut, flen, &si, &foff, &nb) == FLAC_ERR_INVALID_BLOCK_TYPE);

    /* 6. Non-zero PADDING byte */
    memcpy(mut, flac, flen);
    mut[4 + 4 + 34 + 4 + 3] = 0x01;
    CHECK(rhn_flac_validate_container(mut, flen, &si, &foff, &nb) == FLAC_ERR_INVALID_BLOCK_DATA);

    /* 7. STREAMINFO field CVEs (audio-only policy rejects sr == 0; 20-bit max 1,048,575 accepted above) */
    uint8_t bad_si[34];
    build_valid_streaminfo(bad_si, 15, 4096, 44100, 2, 16, 100); /* min_bs < 16 */
    CHECK(rhn_flac_parse_streaminfo(bad_si, 34, &si) == FLAC_ERR_INVALID_STREAMINFO);
    build_valid_streaminfo(bad_si, 4096, 2048, 44100, 2, 16, 100); /* max_bs < min_bs */
    CHECK(rhn_flac_parse_streaminfo(bad_si, 34, &si) == FLAC_ERR_INVALID_STREAMINFO);
    build_valid_streaminfo(bad_si, 4096, 4096, 0, 2, 16, 100); /* sr == 0 */
    CHECK(rhn_flac_parse_streaminfo(bad_si, 34, &si) == FLAC_ERR_INVALID_STREAMINFO);
    build_valid_streaminfo(bad_si, 4096, 4096, 44100, 2, 3, 100); /* bps < 4 */
    CHECK(rhn_flac_parse_streaminfo(bad_si, 34, &si) == FLAC_ERR_INVALID_STREAMINFO);
    build_valid_streaminfo(bad_si, 4096, 4096, 44100, 2, 16, 100);
    put_be24(bad_si + 4, 5000); put_be24(bad_si + 7, 1000); /* min_fs > max_fs */
    CHECK(rhn_flac_parse_streaminfo(bad_si, 34, &si) == FLAC_ERR_INVALID_STREAMINFO);

    /* L8: Cursor tampering checks (finished=2, sticky_err=1, seen_streaminfo mismatch) */
    CHECK(rhn_flac_meta_init(&cur, flac, flen) == FLAC_OK);
    cur.finished = 2;
    CHECK(rhn_flac_meta_next(&cur, flac, flen, &blk) == FLAC_ERR_INVALID_STATE);
    CHECK(rhn_flac_meta_init(&cur, flac, flen) == FLAC_OK);
    cur.sticky_err = 1;
    CHECK(rhn_flac_meta_next(&cur, flac, flen, &blk) == FLAC_ERR_INVALID_STATE);
    CHECK(rhn_flac_meta_init(&cur, flac, flen) == FLAC_OK);
    cur.seen_streaminfo = 1; /* block_count == 0 must have seen_streaminfo == 0 */
    CHECK(rhn_flac_meta_next(&cur, flac, flen, &blk) == FLAC_ERR_INVALID_STATE);

    /* M4: SEEKTABLE ordering, duplicates, placeholder-before-data */
    {
        uint8_t st_bad[36];
        size_t scnt = 99;
        /* Out-of-order: 100 then 50 */
        put_be64(st_bad, 100); put_be64(st_bad + 8, 0); put_be16(st_bad + 16, 4096);
        put_be64(st_bad + 18, 50); put_be64(st_bad + 26, 100); put_be16(st_bad + 34, 4096);
        CHECK(rhn_flac_validate_seektable(st_bad, 36, &scnt) == FLAC_ERR_INVALID_BLOCK_DATA && scnt == 0);
        /* Duplicate sample number: 100 then 100 */
        put_be64(st_bad + 18, 100);
        CHECK(rhn_flac_validate_seektable(st_bad, 36, &scnt) == FLAC_ERR_INVALID_BLOCK_DATA);
        /* Placeholder before non-placeholder */
        put_be64(st_bad, UINT64_MAX); put_be64(st_bad + 18, 200);
        CHECK(rhn_flac_validate_seektable(st_bad, 36, &scnt) == FLAC_ERR_INVALID_BLOCK_DATA);
    }

    /* M6: Duplicate single-instance blocks (SEEKTABLE, VORBIS_COMMENT, PICTURE type 1) & L9 block flood */
    {
        uint8_t dup_s[128];
        size_t dp = 0;
        memcpy(dup_s + dp, "fLaC", 4); dp += 4;
        dup_s[dp++] = 0x00; put_be24(dup_s + dp, 34); dp += 3;
        build_valid_streaminfo(dup_s + dp, 4096, 4096, 44100, 2, 16, 100); dp += 34;
        /* Two SEEKTABLE blocks */
        dup_s[dp++] = 0x03; put_be24(dup_s + dp, 0); dp += 3;
        dup_s[dp++] = 0x83; put_be24(dup_s + dp, 0); dp += 3;
        CHECK(rhn_flac_validate_container(dup_s, dp, &si, &foff, &nb) == FLAC_ERR_DUPLICATE_BLOCK);

        /* Two VORBIS_COMMENT blocks */
        dp = 42;
        dup_s[dp++] = 0x04; put_be24(dup_s + dp, 8); dp += 3;
        memset(dup_s + dp, 0, 8); dp += 8;
        dup_s[dp++] = 0x84; put_be24(dup_s + dp, 8); dp += 3;
        memset(dup_s + dp, 0, 8); dp += 8;
        CHECK(rhn_flac_validate_container(dup_s, dp, &si, &foff, &nb) == FLAC_ERR_DUPLICATE_BLOCK);

        /* Two PICTURE type 1 (32x32 PNG file icon) blocks */
        dp = 42;
        dup_s[dp++] = 0x06; put_be24(dup_s + dp, 32); dp += 3;
        memset(dup_s + dp, 0, 32); put_be32(dup_s + dp, 1); dp += 32;
        dup_s[dp++] = 0x86; put_be24(dup_s + dp, 32); dp += 3;
        memset(dup_s + dp, 0, 32); put_be32(dup_s + dp, 1); dp += 32;
        CHECK(rhn_flac_validate_container(dup_s, dp, &si, &foff, &nb) == FLAC_ERR_DUPLICATE_BLOCK);

        /* L9: > 4096 metadata blocks without is_last -> ERR_TOO_MANY_BLOCKS */
        size_t flood_sz = 4 + 38 + 4097 * 4;
        uint8_t* mflood = (uint8_t*)calloc(flood_sz, 1);
        CHECK(mflood != NULL);
        size_t fp = 0;
        memcpy(mflood + fp, "fLaC", 4); fp += 4;
        mflood[fp++] = 0x00; put_be24(mflood + fp, 34); fp += 3;
        build_valid_streaminfo(mflood + fp, 4096, 4096, 44100, 2, 16, 100); fp += 34;
        for (int i = 0; i < 4097; i++) {
            mflood[fp++] = 0x01; put_be24(mflood + fp, 0); fp += 3;
        }
        CHECK(rhn_flac_validate_container(mflood, fp, &si, &foff, &nb) == FLAC_ERR_TOO_MANY_BLOCKS);
        free(mflood);
    }

    /* 8. VORBIS_COMMENT (incl. L6 trailing byte), SEEKTABLE, PICTURE (incl. L6 trailing byte), CUESHEET (M5 §8.7), APPLICATION CVEs */
    {
        uint8_t vc_bad[16] = {0};
        FlacVorbisCommentHeader vc;
        put_le32(vc_bad, 0xFFFFFFFFu); /* vendor_len wrap */
        CHECK(rhn_flac_parse_vorbis_comment_header(vc_bad, 16, &vc) == FLAC_ERR_TRUNCATED);
        put_le32(vc_bad, 0); put_le32(vc_bad + 4, 0xFFFFFFFFu); /* comment_count wrap */
        CHECK(rhn_flac_parse_vorbis_comment_header(vc_bad, 16, &vc) == FLAC_ERR_TRUNCATED);
        put_le32(vc_bad, 0); put_le32(vc_bad + 4, 1); put_le32(vc_bad + 8, 999); /* comment len overrun */
        CHECK(rhn_flac_parse_vorbis_comment_header(vc_bad, 16, &vc) == FLAC_ERR_TRUNCATED);
        /* L6: trailing junk byte after valid 0-comment Vorbis block */
        put_le32(vc_bad, 0); put_le32(vc_bad + 4, 0); vc_bad[8] = 0xAA;
        CHECK(rhn_flac_parse_vorbis_comment_header(vc_bad, 9, &vc) == FLAC_ERR_INVALID_BLOCK_DATA);

        size_t scnt = 99;
        CHECK(rhn_flac_parse_seektable_count(vc_bad, 17, &scnt) == FLAC_ERR_INVALID_BLOCK_DATA && scnt == 0);
        uint32_t aid = 99;
        CHECK(rhn_flac_parse_application_id(vc_bad, 3, &aid) == FLAC_ERR_TRUNCATED && aid == 0);

        uint8_t pic_bad[36] = {0};
        FlacPictureHeader ph;
        put_be32(pic_bad, 21); /* invalid picture type > 20 */
        CHECK(rhn_flac_parse_picture_header(pic_bad, 36, &ph) == FLAC_ERR_INVALID_BLOCK_DATA);
        put_be32(pic_bad, 3); put_be32(pic_bad + 4, 0xFFFFFFFFu); /* mime_len overflow */
        CHECK(rhn_flac_parse_picture_header(pic_bad, 36, &ph) == FLAC_ERR_TRUNCATED);
        /* L6: trailing junk byte after 32-byte empty PICTURE block */
        memset(pic_bad, 0, sizeof(pic_bad)); put_be32(pic_bad, 3);
        CHECK(rhn_flac_parse_picture_header(pic_bad, 33, &ph) == FLAC_ERR_INVALID_BLOCK_DATA);

        /* M5: CUESHEET RFC 9639 §8.7 violations */
        uint8_t cs_bad[520];
        memset(cs_bad, 0, sizeof(cs_bad));
        FlacCuesheetHeader cs;
        CHECK(rhn_flac_validate_cuesheet(cs_bad, 395, &cs) == FLAC_ERR_TRUNCATED);
        cs_bad[136] = 0x01; /* reserved flag bit */
        CHECK(rhn_flac_validate_cuesheet(cs_bad, 396, &cs) == FLAC_ERR_RESERVED_FIELD);
        cs_bad[136] = 0x00; cs_bad[395] = 0; /* 0 tracks */
        CHECK(rhn_flac_validate_cuesheet(cs_bad, 396, &cs) == FLAC_ERR_INVALID_BLOCK_DATA);
        /* Missing lead-out track (1 track numbered 1 with 1 index) */
        memset(cs_bad, 0, sizeof(cs_bad));
        cs_bad[136] = 0x80; cs_bad[395] = 1; cs_bad[396 + 8] = 1; cs_bad[396 + 35] = 1; cs_bad[396 + 36 + 8] = 1;
        CHECK(rhn_flac_validate_cuesheet(cs_bad, 444, &cs) == FLAC_ERR_INVALID_BLOCK_DATA);
        /* CD-DA non-588 track offset */
        memset(cs_bad, 0, sizeof(cs_bad));
        cs_bad[136] = 0x80; cs_bad[395] = 2;
        put_be64(cs_bad + 396, 100); cs_bad[396 + 8] = 1; cs_bad[396 + 35] = 1; cs_bad[396 + 36 + 8] = 1;
        put_be64(cs_bad + 396 + 48, 5880); cs_bad[396 + 48 + 8] = 170;
        CHECK(rhn_flac_validate_cuesheet(cs_bad, 480, &cs) == FLAC_ERR_INVALID_BLOCK_DATA);
        /* Duplicate track number (two track 1s + lead-out 255 in non-CD) */
        memset(cs_bad, 0, sizeof(cs_bad));
        cs_bad[395] = 3;
        cs_bad[396 + 8] = 1; cs_bad[396 + 35] = 1; cs_bad[396 + 36 + 8] = 1;
        cs_bad[396 + 48 + 8] = 1; cs_bad[396 + 48 + 35] = 1; cs_bad[396 + 48 + 36 + 8] = 1;
        cs_bad[396 + 96 + 8] = 255;
        CHECK(rhn_flac_validate_cuesheet(cs_bad, 396 + 48 + 48 + 36, &cs) == FLAC_ERR_INVALID_BLOCK_DATA);
        /* Non-sequential index number (first index 2) */
        memset(cs_bad, 0, sizeof(cs_bad));
        cs_bad[395] = 2;
        cs_bad[396 + 8] = 1; cs_bad[396 + 35] = 1; cs_bad[396 + 36 + 8] = 2;
        cs_bad[396 + 48 + 8] = 255;
        CHECK(rhn_flac_validate_cuesheet(cs_bad, 480, &cs) == FLAC_ERR_INVALID_BLOCK_DATA);
    }

    /* 9. Frame header CVEs: sync, reserved bits, forbidden bs=65536, zero uncommon sr, CRC-8, CRC-16 */
    {
        uint8_t fh[16] = {0xFF, 0xF8, (12u << 4) | 9u, (10u << 4) | (4u << 1), 0x00, 0x00};
        fh[5] = ref_crc8(fh, 5);
        CHECK(rhn_flac_parse_frame_header(fh, 6, &hdr) == FLAC_OK);

        /* Truncated < 6 */
        CHECK(rhn_flac_parse_frame_header(fh, 5, &hdr) == FLAC_ERR_TRUNCATED);
        /* Bad CRC-8 (flip 1 bit) */
        fh[5] ^= 0x01; CHECK(rhn_flac_parse_frame_header(fh, 6, &hdr) == FLAC_ERR_CRC8_MISMATCH);
        fh[5] ^= 0x01;
        /* Bad sync */
        uint8_t m[16];
        memcpy(m, fh, 6); m[1] = 0xF0; CHECK(rhn_flac_parse_frame_header(m, 6, &hdr) == FLAC_ERR_INVALID_SYNC);
        /* Reserved bit in byte 1 */
        memcpy(m, fh, 6); m[1] = 0xFA; m[5] = ref_crc8(m, 5);
        CHECK(rhn_flac_parse_frame_header(m, 6, &hdr) == FLAC_ERR_RESERVED_FIELD);
        /* Reserved bit in byte 3 */
        memcpy(m, fh, 6); m[3] |= 0x01; m[5] = ref_crc8(m, 5);
        CHECK(rhn_flac_parse_frame_header(m, 6, &hdr) == FLAC_ERR_RESERVED_FIELD);
        /* Reserved bs=0, sr=15, ch=11, ss=3 */
        memcpy(m, fh, 6); m[2] = 0x09; m[5] = ref_crc8(m, 5);
        CHECK(rhn_flac_parse_frame_header(m, 6, &hdr) == FLAC_ERR_RESERVED_FIELD);
        memcpy(m, fh, 6); m[2] = 0xCF; m[5] = ref_crc8(m, 5);
        CHECK(rhn_flac_parse_frame_header(m, 6, &hdr) == FLAC_ERR_RESERVED_FIELD);
        memcpy(m, fh, 6); m[3] = 0xB8; m[5] = ref_crc8(m, 5);
        CHECK(rhn_flac_parse_frame_header(m, 6, &hdr) == FLAC_ERR_RESERVED_FIELD);
        memcpy(m, fh, 6); m[3] = (10u << 4) | (3u << 1); m[5] = ref_crc8(m, 5);
        CHECK(rhn_flac_parse_frame_header(m, 6, &hdr) == FLAC_ERR_RESERVED_FIELD);

        /* Forbidden 16-bit blocksize 0xFFFF (= 65536) */
        uint8_t bs65536[8] = {0xFF, 0xF8, (7u << 4) | 9u, (1u << 4) | (4u << 1), 0x00, 0xFF, 0xFF, 0x00};
        bs65536[7] = ref_crc8(bs65536, 7);
        CHECK(rhn_flac_parse_frame_header(bs65536, 8, &hdr) == FLAC_ERR_RESERVED_FIELD);

        /* Zero uncommon sample rate (sr_code = 12, 13, 14) */
        uint8_t sr0_12[7] = {0xFF, 0xF8, (8u << 4) | 12u, (1u << 4) | (4u << 1), 0x00, 0x00, 0x00};
        sr0_12[6] = ref_crc8(sr0_12, 6);
        CHECK(rhn_flac_parse_frame_header(sr0_12, 7, &hdr) == FLAC_ERR_RESERVED_FIELD);
        uint8_t sr0_13[8] = {0xFF, 0xF8, (8u << 4) | 13u, (1u << 4) | (4u << 1), 0x00, 0x00, 0x00, 0x00};
        sr0_13[7] = ref_crc8(sr0_13, 7);
        CHECK(rhn_flac_parse_frame_header(sr0_13, 8, &hdr) == FLAC_ERR_RESERVED_FIELD);
        uint8_t sr0_14[8] = {0xFF, 0xF8, (8u << 4) | 14u, (1u << 4) | (4u << 1), 0x00, 0x00, 0x00, 0x00};
        sr0_14[7] = ref_crc8(sr0_14, 7);
        CHECK(rhn_flac_parse_frame_header(sr0_14, 8, &hdr) == FLAC_ERR_RESERVED_FIELD);

        /* Non-canonical / overlong UTF-8 frame numbers (2-byte, 3-byte, 4-byte, 7-byte) */
        uint8_t ov2[7] = {0xFF, 0xF8, (8u << 4) | 9u, (1u << 4) | (4u << 1), 0xC0, 0x80, 0x00};
        ov2[6] = ref_crc8(ov2, 6);
        CHECK(rhn_flac_parse_frame_header(ov2, 7, &hdr) == FLAC_ERR_OVERLONG_UTF8_NUMBER);

        uint8_t ov3[8] = {0xFF, 0xF8, (8u << 4) | 9u, (1u << 4) | (4u << 1), 0xE0, 0x81, 0xBF, 0x00};
        ov3[7] = ref_crc8(ov3, 7);
        CHECK(rhn_flac_parse_frame_header(ov3, 8, &hdr) == FLAC_ERR_OVERLONG_UTF8_NUMBER);

        uint8_t ov4[9] = {0xFF, 0xF8, (8u << 4) | 9u, (1u << 4) | (4u << 1), 0xF0, 0x80, 0x8F, 0xBF, 0x00};
        ov4[8] = ref_crc8(ov4, 8);
        CHECK(rhn_flac_parse_frame_header(ov4, 9, &hdr) == FLAC_ERR_OVERLONG_UTF8_NUMBER);

        /* 7-byte UTF-8 forbidden in fixed-blocksize (strat == 0) */
        uint8_t u7fix[12] = {0xFF, 0xF8, (8u << 4) | 9u, (1u << 4) | (4u << 1),
                             0xFE, 0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00};
        u7fix[11] = ref_crc8(u7fix, 11);
        CHECK(rhn_flac_parse_frame_header(u7fix, 12, &hdr) == FLAC_ERR_INVALID_UTF8_NUMBER);

        /* Overlong 7-byte UTF-8 in variable-blocksize (strat == 1) */
        uint8_t u7ov[12] = {0xFF, 0xF9, (8u << 4) | 9u, (1u << 4) | (4u << 1),
                            0xFE, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00};
        u7ov[11] = ref_crc8(u7ov, 11);
        CHECK(rhn_flac_parse_frame_header(u7ov, 12, &hdr) == FLAC_ERR_OVERLONG_UTF8_NUMBER);

        /* Invalid UTF-8 lead byte 0x80 & 0xFF & bad continuation */
        uint8_t u_cont[6] = {0xFF, 0xF8, (8u << 4) | 9u, (1u << 4) | (4u << 1), 0x80, 0x00};
        u_cont[5] = ref_crc8(u_cont, 5);
        CHECK(rhn_flac_parse_frame_header(u_cont, 6, &hdr) == FLAC_ERR_INVALID_UTF8_NUMBER);
        u_cont[4] = 0xFF; u_cont[5] = ref_crc8(u_cont, 5);
        CHECK(rhn_flac_parse_frame_header(u_cont, 6, &hdr) == FLAC_ERR_INVALID_UTF8_NUMBER);
        uint8_t u_badc[7] = {0xFF, 0xF8, (8u << 4) | 9u, (1u << 4) | (4u << 1), 0xC2, 0x00, 0x00};
        u_badc[6] = ref_crc8(u_badc, 6);
        CHECK(rhn_flac_parse_frame_header(u_badc, 7, &hdr) == FLAC_ERR_INVALID_UTF8_NUMBER);

        /* Frame CRC-16 mismatch & short frame */
        uint8_t full_frame[12] = {0xFF, 0xF8, (12u << 4) | 9u, (10u << 4) | (4u << 1), 0x00, 0x00,
                                  0x11, 0x22, 0x33, 0x44, 0x00, 0x00};
        full_frame[5] = ref_crc8(full_frame, 5);
        put_be16(full_frame + 10, ref_crc16(full_frame, 10));
        CHECK(rhn_flac_verify_frame_crc16(full_frame, 12) == FLAC_OK);
        full_frame[11] ^= 0x01;
        CHECK(rhn_flac_verify_frame_crc16(full_frame, 12) == FLAC_ERR_CRC16_MISMATCH);
        CHECK(rhn_flac_verify_frame_crc16(full_frame, 7) == FLAC_ERR_TRUNCATED);

        /* M1 & L14: STREAMINFO cross-check mismatches (channels, sample_rate, bits_per_sample, block_size > max) */
        CHECK(rhn_flac_validate_container(flac, flen, &si, &foff, &nb) == FLAC_OK);
        uint8_t fh_mono[6] = {0xFF, 0xF8, (8u << 4) | 9u, (0u << 4) | (4u << 1), 0x00, 0x00};
        fh_mono[5] = ref_crc8(fh_mono, 5);
        CHECK(rhn_flac_parse_frame_header_with_streaminfo(fh_mono, 6, &si, &hdr) == FLAC_ERR_INVALID_BLOCK_DATA);
        CHECK(hdr.block_size == 0u && hdr.header_len == 0u);

        /* 32-bit frame against 16-bit STREAMINFO -> rejected! */
        uint8_t fh_32b[6] = {0xFF, 0xF8, (8u << 4) | 9u, (1u << 4) | (7u << 1), 0x00, 0x00};
        fh_32b[5] = ref_crc8(fh_32b, 5);
        CHECK(rhn_flac_parse_frame_header_with_streaminfo(fh_32b, 6, &si, &hdr) == FLAC_ERR_INVALID_BLOCK_DATA);
        CHECK(hdr.bits_per_sample == 0u && hdr.header_len == 0u);

        /* 48 kHz frame against 44.1 kHz STREAMINFO -> rejected! */
        uint8_t fh_48k[6] = {0xFF, 0xF8, (8u << 4) | 10u, (1u << 4) | (4u << 1), 0x00, 0x00};
        fh_48k[5] = ref_crc8(fh_48k, 5);
        CHECK(rhn_flac_parse_frame_header_with_streaminfo(fh_48k, 6, &si, &hdr) == FLAC_ERR_INVALID_BLOCK_DATA);
        CHECK(hdr.sample_rate == 0u && hdr.header_len == 0u);

        /* 8192-sample frame against max_block_size=4096 STREAMINFO -> rejected! */
        uint8_t fh_bigbs[6] = {0xFF, 0xF8, (13u << 4) | 9u, (1u << 4) | (4u << 1), 0x00, 0x00};
        fh_bigbs[5] = ref_crc8(fh_bigbs, 5);
        CHECK(rhn_flac_parse_frame_header_with_streaminfo(fh_bigbs, 6, &si, &hdr) == FLAC_ERR_INVALID_BLOCK_DATA);
        CHECK(hdr.block_size == 0u && hdr.header_len == 0u);
    }

    printf("PASS: audio.flac_meta 30+ adversarial CVE payloads\n");
}

/* =========================================================================
 * 4. PROT_NONE Guard-Page Truncation Verification (Zero 1-byte Over-Reads)
 * ========================================================================= */

static void test_prot_none_truncation(void) {
    long page_sz = sysconf(_SC_PAGESIZE);
    CHECK(page_sz >= 4096);
    size_t ps = (size_t)page_sz;

    uint8_t* region = (uint8_t*)mmap(NULL, ps * 2, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(region != MAP_FAILED);
    CHECK(mprotect(region + ps, ps, PROT_NONE) == 0);

    /* 1. Every truncation [0 .. len] of an Extensible WAV right against PROT_NONE:
       both raw prefixes AND riff_size-patched prefixes (M7: forces inner chunk/fmt/data bounds!) */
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
            put_le32(p + 4, (uint32_t)(n - 8)); /* pass RIFF check to exercise inner chunk/fmt bounds! */
            CHECK(rhn_wav_parse(p, n, &wi) < 0);
        }
    }

    /* 2. Every truncation [0 .. len] of full 7-block FLAC + frame right against PROT_NONE,
       PLUS direct per-block typed-parser truncation on every payload prefix (M7)! */
    uint8_t flac_tmp[1024];
    size_t flen = build_flac_container_fixture(flac_tmp, sizeof(flac_tmp));
    FlacStreamInfo si;
    size_t first_frame = 0;
    uint32_t nb = 0;
    CHECK(rhn_flac_validate_container(flac_tmp, flen, &si, &first_frame, &nb) == FLAC_OK);

    for (size_t n = 0; n <= flen; n++) {
        uint8_t* p = region + ps - n;
        if (n > 0) memcpy(p, flac_tmp, n);
        FlacStreamInfo si2;
        size_t f2 = 0;
        uint32_t nb2 = 0;
        int32_t rc = rhn_flac_validate_container(p, n, &si2, &f2, &nb2);
        if (n >= first_frame) CHECK(rc == FLAC_OK);
        else CHECK(rc < 0);
    }

    /* Direct inner-bounds guard-page truncation for every typed metadata block parser */
    FlacMetaCursor cur;
    CHECK(rhn_flac_meta_init(&cur, flac_tmp, flen) == FLAC_OK);
    for (uint32_t b = 0; b < nb; b++) {
        FlacMetaBlock blk;
        CHECK(rhn_flac_meta_next(&cur, flac_tmp, flen, &blk) == FLAC_OK);
        const uint8_t* src_p = flac_tmp + blk.payload_offset;
        size_t plen = blk.payload_len;
        for (size_t n = 0; n <= plen; n++) {
            uint8_t* p = region + ps - n;
            if (n > 0) memcpy(p, src_p, n);
            if (blk.block_type == FLAC_BLK_STREAMINFO) {
                FlacStreamInfo tmp_si;
                CHECK((rhn_flac_parse_streaminfo(p, n, &tmp_si) == FLAC_OK) == (n == plen));
            } else if (blk.block_type == FLAC_BLK_PADDING) {
                CHECK(rhn_flac_validate_padding(p, n) == FLAC_OK);
            } else if (blk.block_type == FLAC_BLK_APPLICATION) {
                uint32_t aid = 0;
                CHECK((rhn_flac_parse_application_id(p, n, &aid) == FLAC_OK) == (n >= 4));
            } else if (blk.block_type == FLAC_BLK_SEEKTABLE) {
                size_t sc = 0;
                CHECK((rhn_flac_validate_seektable(p, n, &sc) == FLAC_OK) == ((n % 18) == 0));
            } else if (blk.block_type == FLAC_BLK_VORBIS_COMMENT) {
                FlacVorbisCommentHeader vc;
                int32_t vrc = rhn_flac_parse_vorbis_comment_header(p, n, &vc);
                if (n == plen) CHECK(vrc == FLAC_OK);
                else CHECK(vrc < 0);
            } else if (blk.block_type == FLAC_BLK_CUESHEET) {
                FlacCuesheetHeader cs;
                int32_t crc = rhn_flac_validate_cuesheet(p, n, &cs);
                if (n == plen) CHECK(crc == FLAC_OK);
                else CHECK(crc < 0);
            } else if (blk.block_type == FLAC_BLK_PICTURE) {
                FlacPictureHeader ph;
                int32_t prc = rhn_flac_parse_picture_header(p, n, &ph);
                if (n == plen) CHECK(prc == FLAC_OK);
                else CHECK(prc < 0);
            }
        }
    }

    /* 3. Every truncation of the FLAC frame right against PROT_NONE */
    const uint8_t* frame = flac_tmp + first_frame;
    size_t frame_len = flen - first_frame;
    for (size_t n = 0; n <= frame_len; n++) {
        uint8_t* p = region + ps - n;
        if (n > 0) memcpy(p, frame, n);
        FlacFrameHeader hdr;
        int32_t hrc = rhn_flac_parse_frame_header(p, n, &hdr);
        if (n >= 6) CHECK(hrc == FLAC_OK);
        else CHECK(hrc < 0);
        int32_t crc_rc = rhn_flac_verify_frame_crc16(p, n);
        if (n == frame_len) CHECK(crc_rc == FLAC_OK);
        else CHECK(crc_rc < 0);
    }

    CHECK(munmap(region, ps * 2) == 0);
    printf("PASS: audio PROT_NONE guard-page truncation (0 over-reads across %zu WAV + %zu FLAC prefixes)\n",
           wlen + 1, flen + 1);
}

/* =========================================================================
 * 5. --checked-exports C ABI Boundary Tests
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
    /* Overlapping out params in flac_validate_container_checked */
    {
        uint8_t flac_o[1024];
        size_t flen_o = build_flac_container_fixture(flac_o, sizeof(flac_o));
        FlacStreamInfo si_o;
        size_t foff_o = 0;
        CHECK(rhn_flac_validate_container_checked(
                  flac_o, flen_o, &si_o, &foff_o, (uint32_t*)&foff_o, &rc) == RHENIUM_CHECKED_ERR_OVERLAP);
    }

    /* Misaligned float32* rejected */
    uint8_t raw_unaligned[32];
    float* misaligned_f32 = (float*)(raw_unaligned + 1);
    size_t cnt = 0;
    CHECK(rhn_wav_decode_pcm16_to_f32_checked(pcm, 8, misaligned_f32, 4, &cnt, &rc) == RHENIUM_CHECKED_ERR_MISALIGNED);

    /* FLAC checked wrappers */
    uint8_t flac[1024];
    size_t flen = build_flac_container_fixture(flac, sizeof(flac));
    FlacStreamInfo si;
    size_t foff = 0;
    uint32_t nb = 0;
    uint8_t c8 = 0;
    uint16_t c16 = 0;
    CHECK(rhn_flac_validate_container_checked(NULL, flen, &si, &foff, &nb, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_flac_validate_container_checked(flac, flen, &si, &foff, &nb, &rc) == RHENIUM_CHECKED_OK && rc == FLAC_OK);
    CHECK(rhn_flac_crc8_checked((const uint8_t*)"123456789", 9, &c8) == RHENIUM_CHECKED_OK && c8 == 0xF4u);
    CHECK(rhn_flac_crc16_checked((const uint8_t*)"123456789", 9, &c16) == RHENIUM_CHECKED_OK && c16 == 0xFEE8u);
    FlacFrameHeader hdr;
    CHECK(rhn_flac_parse_frame_header_with_streaminfo_checked(
              flac + foff, flen - foff, &si, &hdr, &rc) == RHENIUM_CHECKED_OK && rc == FLAC_OK);
    CHECK(rhn_flac_verify_frame_crc16_checked(flac + foff, flen - foff, &rc) == RHENIUM_CHECKED_OK && rc == FLAC_OK);

    printf("PASS: audio --checked-exports C ABI boundary suite\n");
}

int main(void) {
    test_wav_valid_and_roundtrip();
    test_wav_adversarial_cves();
    test_flac_valid_and_crc();
    test_flac_adversarial_cves();
    test_prot_none_truncation();
    test_checked_exports();
    printf("ALL AUDIO TESTS PASSED (%llu assertions)\n", (unsigned long long)g_checks);
    return 0;
}
