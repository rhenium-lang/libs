/*
 * Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Comprehensive C ABI unit, round-trip, RFC 3533 / RFC 7845 conformance,
 * live ffmpeg (.opus & .ogg) verification, multi-page >64 KiB spanning packet,
 * multiplexed serial filtering, incremental `OggStreamDemuxer` chunk-streaming
 * parity (1 B..4 KiB chunks), 30+ adversarial payloads, PROT_NONE guard-page truncation,
 * and --checked-exports test suite for `ogg.stream`.
 */

#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "ogg_stream.h"

#define OGG_OK 0
#define OGG_EOS 1
#define OGG_NEED_MORE 2
#define OGG_ERR_INVALID_ARG (-1)
#define OGG_ERR_INVALID_STATE (-2)
#define OGG_ERR_TRUNCATED (-3)
#define OGG_ERR_INVALID_MAGIC (-4)
#define OGG_ERR_INVALID_VERSION (-5)
#define OGG_ERR_INVALID_FLAGS (-6)
#define OGG_ERR_CRC_MISMATCH (-7)
#define OGG_ERR_SEQ_MISMATCH (-8)
#define OGG_ERR_BAD_CONTINUATION (-9)
#define OGG_ERR_OUTPUT_TOO_SMALL (-10)
#define OGG_ERR_INPUT_TOO_LARGE (-11)
#define OGG_ERR_PACKET_TOO_LARGE (-12)
#define OGG_ERR_INVALID_HEADER (-13)
#define OGG_ERR_UNSUPPORTED_STREAM (-14)
#define OGG_ERR_TOO_MANY_PAGES (-15)
#define OGG_ERR_STREAM_NOT_FOUND (-16)

#define FLAG_CONT 0x01u
#define FLAG_BOS  0x02u
#define FLAG_EOS  0x04u
#define GRANULE_UNSET 0xffffffffffffffffULL

#define CODEC_UNKNOWN 0u
#define CODEC_VORBIS  1u
#define CODEC_OPUS    2u
#define CODEC_FLAC    3u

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

static void put_be64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t)((v >> (56 - i * 8)) & 0xffu);
    }
}

/* Reference RFC 3533 unreflected CRC-32 (0x04c11db7) */
static uint32_t ref_ogg_crc32(const uint8_t* data, size_t len) {
    uint32_t crc = 0;
    for (size_t i = 0; i < len; i++) {
        crc ^= ((uint32_t)data[i]) << 24;
        for (int b = 0; b < 8; b++) {
            if (crc & 0x80000000u) {
                crc = (crc << 1) ^ 0x04c11db7u;
            } else {
                crc <<= 1;
            }
        }
    }
    return crc;
}

static uint8_t* slurp_file(const char* path, size_t* out_len) {
    FILE* f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    rewind(f);
    uint8_t* buf = (uint8_t*)malloc((size_t)sz + 1u);
    if (!buf) { fclose(f); return NULL; }
    size_t nr = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (nr != (size_t)sz) { free(buf); return NULL; }
    *out_len = (size_t)sz;
    return buf;
}

/* =========================================================================
 * 1. RFC 3533 CRC-32 & Page Round-Trips (0, 255, 510, 65024, 65025, Multi-Packet)
 * ========================================================================= */
static void test_crc_and_page_roundtrip(void) {
    const uint8_t vec[] = "OggS\x00\x02test-rfc3533-crc32-vector-0x04c11db7";
    uint32_t c_all = rhn_ogg_crc32(vec, sizeof(vec) - 1);
    uint32_t c_ref = ref_ogg_crc32(vec, sizeof(vec) - 1);
    CHECK(c_all == c_ref);

    /* Incremental update must match one-shot */
    uint32_t c_inc = rhn_ogg_crc32_update(0, vec, 11);
    c_inc = rhn_ogg_crc32_update(c_inc, vec + 11, (sizeof(vec) - 1) - 11);
    CHECK(c_inc == c_all);
    CHECK(rhn_ogg_crc32(vec, 0) == 0u);

    /* Round-trip critical edge payload sizes */
    const size_t sizes[] = { 0, 1, 254, 255, 256, 510, 1024, 65024 };
    uint8_t* payload = (uint8_t*)malloc(65025);
    uint8_t* page = (uint8_t*)malloc(65536);
    CHECK(payload && page);
    for (size_t i = 0; i < 65025; i++) payload[i] = (uint8_t)((i * 73u + 19u) & 0xffu);

    for (size_t s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
        size_t plen = sizes[s];
        size_t need = rhn_ogg_calc_page_size(plen, 1);
        size_t exp_segs = (plen / 255u) + 1u;
        CHECK(need == 27u + exp_segs + plen);

        /* Atomic check: 1 byte short fails without mutating destination */
        memset(page, 0x5A, need);
        size_t written = 999;
        CHECK(rhn_ogg_write_page(123456ULL + s, 0xCAFEBABEu, (uint32_t)s, FLAG_BOS, 1,
                                 payload, plen, page, need - 1, &written) == OGG_ERR_OUTPUT_TOO_SMALL);
        CHECK(written == 0);
        for (size_t k = 0; k < need; k++) CHECK(page[k] == 0x5A);

        CHECK(rhn_ogg_write_page(123456ULL + s, 0xCAFEBABEu, (uint32_t)s, FLAG_BOS | FLAG_EOS, 1,
                                 payload, plen, page, need, &written) == OGG_OK);
        CHECK(written == need);

        OggPageHeader hdr;
        CHECK(rhn_ogg_read_page(page, written, &hdr) == OGG_OK);
        CHECK(hdr.version == 0u);
        CHECK(hdr.flags == (FLAG_BOS | FLAG_EOS));
        CHECK(hdr.granule_pos == 123456ULL + s);
        CHECK(hdr.serial == 0xCAFEBABEu);
        CHECK(hdr.sequence == (uint32_t)s);
        CHECK(hdr.num_segments == exp_segs);
        CHECK(hdr.header_len == 27u + exp_segs);
        CHECK(hdr.payload_len == plen);
        CHECK(hdr.total_len == written);
        if (plen > 0) CHECK(memcmp(page + hdr.header_len, payload, plen) == 0);
    }

    /* Max non-terminated spanning page: 65025 bytes = 255 * 255 segments */
    CHECK(rhn_ogg_calc_page_size(65025, 1) == 0); /* 256 segments cannot fit! */
    CHECK(rhn_ogg_calc_page_size(65025, 0) == 65307);
    /* P1 #9 regression: terminate_packet=0 with non-multiple-of-255 MUST be rejected! */
    CHECK(rhn_ogg_calc_page_size(300, 0) == 0);
    size_t w_bad = 777;
    CHECK(rhn_ogg_write_page(GRANULE_UNSET, 0x11223344u, 0, FLAG_BOS, 0, payload, 300, page, 1024, &w_bad)
          == OGG_ERR_INVALID_ARG);
    CHECK(w_bad == 0);
    /* Nil page (0 segments, terminate_packet=0, payload_len=0) encodes a valid 27-byte nil EOS page */
    CHECK(rhn_ogg_calc_page_size(0, 0) == 27);
    size_t w_nil = 0;
    CHECK(rhn_ogg_write_page(12345ULL, 0x11223344u, 9u, FLAG_EOS, 0, payload, 0, page, 64, &w_nil) == OGG_OK);
    CHECK(w_nil == 27);
    OggPageHeader hnil;
    CHECK(rhn_ogg_read_page(page, w_nil, &hnil) == OGG_OK);
    CHECK(hnil.num_segments == 0u && hnil.payload_len == 0u && hnil.granule_pos == 12345ULL && hnil.flags == FLAG_EOS);

    size_t w65 = 0;
    CHECK(rhn_ogg_write_page(GRANULE_UNSET, 0x11223344u, 0, FLAG_BOS, 0, payload, 65025, page, 65307, &w65) == OGG_OK);
    CHECK(w65 == 65307);
    OggPageHeader h65;
    CHECK(rhn_ogg_read_page(page, w65, &h65) == OGG_OK);
    CHECK(h65.num_segments == 255u && h65.payload_len == 65025u && h65.total_len == 65307u);

    /* Multi-packet single page via ogg_write_page_segments: packets of len 0, 5, 255, 3 */
    const uint8_t lacing[] = { 0, 5, 255, 0, 3 };
    size_t wmp = 0;
    CHECK(rhn_ogg_write_page_segments(960ULL, 0x55AA55AAu, 0, FLAG_BOS | FLAG_EOS,
                                      lacing, sizeof(lacing), payload, 263, page, 1024, &wmp) == OGG_OK);
    OggDemuxer dm;
    CHECK(rhn_ogg_demux_init(&dm, page, wmp) == OGG_OK);
    uint8_t pbuf[512];
    OggPacketInfo pi;
    const size_t exp_lens[] = { 0, 5, 255, 3 };
    size_t off = 0;
    for (int k = 0; k < 4; k++) {
        CHECK(rhn_ogg_demux_next_packet(&dm, page, wmp, pbuf, sizeof(pbuf), &pi) == OGG_OK);
        CHECK(pi.len == exp_lens[k]);
        CHECK(pi.packet_index == (uint32_t)k);
        CHECK(pi.serial == 0x55AA55AAu);
        CHECK(pi.is_bos == (k == 0 ? 1u : 0u));
        CHECK(pi.is_eos == (k == 3 ? 1u : 0u));
        CHECK(pi.granule_pos == (k == 3 ? 960ULL : GRANULE_UNSET));
        if (pi.len > 0) CHECK(memcmp(pbuf, payload + off, pi.len) == 0);
        off += pi.len;
    }
    CHECK(rhn_ogg_demux_next_packet(&dm, page, wmp, pbuf, sizeof(pbuf), &pi) == OGG_EOS);

    free(payload);
    free(page);
    printf("PASS: ogg.stream CRC-32 & single/multi-packet page round-trips\n");
}

/* =========================================================================
 * 2. Multi-Page Spanning Packet (> 64 KiB -> 150 KiB across 3 Ogg pages)
 *    + Multiplexed Multi-Serial Filtering
 * ========================================================================= */
static void test_spanning_150k_and_multiplex(void) {
    const size_t BIG_LEN = 150000; /* spans 3 Ogg pages: 65025 + 65025 + 19950 */
    uint8_t* big_pkt = (uint8_t*)malloc(BIG_LEN);
    uint8_t* stream = (uint8_t*)malloc(262144);
    uint8_t* reasm = (uint8_t*)malloc(BIG_LEN + 64);
    CHECK(big_pkt && stream && reasm);

    for (size_t i = 0; i < BIG_LEN; i++) big_pkt[i] = (uint8_t)((i * 131u + 7u) & 0xffu);

    /* Interleave serial A (0xAAAA1111: 150 KiB spanning packet) with serial B (0xBBBB2222: 2 small packets) */
    size_t pos = 0, w = 0;
    const uint8_t b0[] = "B-stream-BOS";
    const uint8_t b1[] = "B-stream-EOS";

    /* Page 0 of A (BOS, first 65025 bytes, non-terminated) */
    CHECK(rhn_ogg_write_page(GRANULE_UNSET, 0xAAAA1111u, 0, FLAG_BOS, 0, big_pkt, 65025, stream + pos, 65536, &w) == OGG_OK);
    pos += w;
    /* Page 0 of B (BOS, interleaved) */
    CHECK(rhn_ogg_write_page(100ULL, 0xBBBB2222u, 0, FLAG_BOS, 1, b0, sizeof(b0) - 1, stream + pos, 1024, &w) == OGG_OK);
    pos += w;
    /* Page 1 of A (CONTINUED, next 65025 bytes, non-terminated) */
    CHECK(rhn_ogg_write_page(GRANULE_UNSET, 0xAAAA1111u, 1, FLAG_CONT, 0, big_pkt + 65025, 65025, stream + pos, 65536, &w) == OGG_OK);
    pos += w;
    /* Page 1 of B (EOS, interleaved) */
    CHECK(rhn_ogg_write_page(200ULL, 0xBBBB2222u, 1, FLAG_EOS, 1, b1, sizeof(b1) - 1, stream + pos, 1024, &w) == OGG_OK);
    pos += w;
    /* Page 2 of A (CONTINUED | EOS, final 19950 bytes, terminated) */
    CHECK(rhn_ogg_write_page(48000ULL, 0xAAAA1111u, 2, FLAG_CONT | FLAG_EOS, 1,
                             big_pkt + 130050, BIG_LEN - 130050, stream + pos, 32768, &w) == OGG_OK);
    pos += w;

    /* Auto-lock selects A and reassembles exact 150,000-byte packet across 3 pages! */
    OggDemuxer dm;
    OggPacketInfo pi;
    CHECK(rhn_ogg_demux_init(&dm, stream, pos) == OGG_OK);
    CHECK(rhn_ogg_demux_next_packet(&dm, stream, pos, reasm, BIG_LEN + 64, &pi) == OGG_OK);
    CHECK(pi.len == BIG_LEN);
    CHECK(pi.serial == 0xAAAA1111u);
    CHECK(pi.start_page_seq == 0u && pi.end_page_seq == 2u);
    CHECK(pi.is_bos == 1u); /* P1 #10 regression: BOS flag preserved across spanning pages! */
    CHECK(pi.spanned_pages == 1u && pi.is_eos == 1u && pi.granule_pos == 48000ULL);
    CHECK(memcmp(reasm, big_pkt, BIG_LEN) == 0);
    CHECK(rhn_ogg_demux_next_packet(&dm, stream, pos, reasm, BIG_LEN + 64, &pi) == OGG_EOS);

    /* Explicit serial filter selects B and skips A cleanly! */
    CHECK(rhn_ogg_demux_init_serial(&dm, stream, pos, 0xBBBB2222u) == OGG_OK);
    CHECK(rhn_ogg_demux_next_packet(&dm, stream, pos, reasm, 256, &pi) == OGG_OK);
    CHECK(pi.serial == 0xBBBB2222u && pi.len == sizeof(b0) - 1 && pi.is_bos == 1u && pi.granule_pos == 100ULL);
    CHECK(memcmp(reasm, b0, pi.len) == 0);
    CHECK(rhn_ogg_demux_next_packet(&dm, stream, pos, reasm, 256, &pi) == OGG_OK);
    CHECK(pi.serial == 0xBBBB2222u && pi.len == sizeof(b1) - 1 && pi.is_eos == 1u && pi.granule_pos == 200ULL);
    CHECK(memcmp(reasm, b1, pi.len) == 0);
    CHECK(rhn_ogg_demux_next_packet(&dm, stream, pos, reasm, 256, &pi) == OGG_EOS);

    /* P2 #18 regression: missing target_serial returns ERR_STREAM_NOT_FOUND (not EOS!) */
    CHECK(rhn_ogg_demux_init_serial(&dm, stream, pos, 0xDEADBEEFu) == OGG_OK);
    CHECK(rhn_ogg_demux_next_packet(&dm, stream, pos, reasm, 256, &pi) == OGG_ERR_STREAM_NOT_FOUND);

    /* P2 #20 regression: sequence wraparound 0xffffffff -> 0 -> 1 succeeds cleanly! */
    uint8_t wrap_s[512];
    size_t wp = 0, ww = 0;
    CHECK(rhn_ogg_write_page(10ULL, 0x9999u, 0xffffffffu, FLAG_BOS, 1, b0, 4, wrap_s + wp, 128, &ww) == OGG_OK);
    wp += ww;
    CHECK(rhn_ogg_write_page(20ULL, 0x9999u, 0u, 0u, 1, b0 + 4, 4, wrap_s + wp, 128, &ww) == OGG_OK);
    wp += ww;
    CHECK(rhn_ogg_write_page(30ULL, 0x9999u, 1u, FLAG_EOS, 1, b1, 4, wrap_s + wp, 128, &ww) == OGG_OK);
    wp += ww;
    CHECK(rhn_ogg_demux_init(&dm, wrap_s, wp) == OGG_OK);
    CHECK(rhn_ogg_demux_next_packet(&dm, wrap_s, wp, reasm, 256, &pi) == OGG_OK && pi.end_page_seq == 0xffffffffu);
    CHECK(rhn_ogg_demux_next_packet(&dm, wrap_s, wp, reasm, 256, &pi) == OGG_OK && pi.end_page_seq == 0u);
    CHECK(rhn_ogg_demux_next_packet(&dm, wrap_s, wp, reasm, 256, &pi) == OGG_OK && pi.end_page_seq == 1u && pi.is_eos == 1u);
    CHECK(rhn_ogg_demux_next_packet(&dm, wrap_s, wp, reasm, 256, &pi) == OGG_EOS);

    /* Output buffer 1 byte too small rejects cleanly with sticky error */
    CHECK(rhn_ogg_demux_init(&dm, stream, pos) == OGG_OK);
    CHECK(rhn_ogg_demux_next_packet(&dm, stream, pos, reasm, BIG_LEN - 1, &pi) == OGG_ERR_OUTPUT_TOO_SMALL);
    CHECK(rhn_ogg_demux_next_packet(&dm, stream, pos, reasm, BIG_LEN + 64, &pi) == OGG_ERR_OUTPUT_TOO_SMALL);

    free(big_pkt);
    free(stream);
    free(reasm);
    printf("PASS: ogg.stream 150 KiB multi-page spanning packet & multiplexed serial filtering\n");
}

/* =========================================================================
 * 3. Stream Header Inspectors (OpusHead, OpusTags, Vorbis, FLAC-in-Ogg)
 * ========================================================================= */
static void test_stream_header_inspectors(void) {
    /* OpusHead family 0 (stereo) */
    uint8_t opus0[19] = { 'O','p','u','s','H','e','a','d', 1, 2, 0x38, 0x01, 0x80, 0xBB, 0, 0, 0xFE, 0xFF, 0 };
    CHECK(rhn_ogg_identify_packet(opus0, sizeof(opus0)) == CODEC_OPUS);
    OggOpusHead oh;
    CHECK(rhn_ogg_parse_opus_head(opus0, sizeof(opus0), &oh) == OGG_OK);
    CHECK(oh.version == 1 && oh.channels == 2 && oh.pre_skip == 312u);
    CHECK(oh.input_sample_rate == 48000u && oh.output_gain == -2 && oh.mapping_family == 0);
    CHECK(oh.stream_count == 1 && oh.coupled_count == 1);

    /* OpusHead family 1 (5.1 surround: 6 ch, 4 streams, 2 coupled) */
    uint8_t opus51[27];
    memcpy(opus51, "OpusHead", 8);
    opus51[8] = 1; opus51[9] = 6; put_le16(opus51 + 10, 312); put_le32(opus51 + 12, 48000);
    put_le16(opus51 + 16, 0); opus51[18] = 1; opus51[19] = 4; opus51[20] = 2;
    opus51[21] = 0; opus51[22] = 4; opus51[23] = 1; opus51[24] = 2; opus51[25] = 3; opus51[26] = 5;
    CHECK(rhn_ogg_parse_opus_head(opus51, sizeof(opus51), &oh) == OGG_OK);
    CHECK(oh.channels == 6 && oh.mapping_family == 1 && oh.stream_count == 4 && oh.coupled_count == 2);

    /* OpusHead family 2 (Ambisonics ACN/SN3D) accepted; family 3 (RFC 8486 matrix) -> ERR_UNSUPPORTED_STREAM */
    uint8_t opus_amb[25];
    memcpy(opus_amb, "OpusHead", 8);
    opus_amb[8] = 1; opus_amb[9] = 4; put_le16(opus_amb + 10, 312); put_le32(opus_amb + 12, 48000);
    put_le16(opus_amb + 16, 0); opus_amb[18] = 2; opus_amb[19] = 4; opus_amb[20] = 0;
    opus_amb[21] = 0; opus_amb[22] = 1; opus_amb[23] = 2; opus_amb[24] = 3;
    CHECK(rhn_ogg_parse_opus_head(opus_amb, sizeof(opus_amb), &oh) == OGG_OK);
    CHECK(oh.mapping_family == 2 && oh.channels == 4);
    opus_amb[18] = 3;
    CHECK(rhn_ogg_parse_opus_head(opus_amb, sizeof(opus_amb), &oh) == OGG_ERR_UNSUPPORTED_STREAM);

    /* OpusTags */
    uint8_t otags[64];
    size_t tp = 0;
    memcpy(otags + tp, "OpusTags", 8); tp += 8;
    put_le32(otags + tp, 7); tp += 4; memcpy(otags + tp, "rhenium", 7); tp += 7;
    put_le32(otags + tp, 1); tp += 4;
    put_le32(otags + tp, 10); tp += 4; memcpy(otags + tp, "TITLE=Test", 10); tp += 10;
    OggCommentHeader chdr;
    CHECK(rhn_ogg_parse_opus_tags(otags, tp, &chdr) == OGG_OK);
    CHECK(chdr.vendor_offset == 12 && chdr.vendor_len == 7 && chdr.comment_count == 1 && chdr.end_offset == tp);

    /* Vorbis Ident & Comment */
    uint8_t vid[30];
    vid[0] = 1; memcpy(vid + 1, "vorbis", 6);
    put_le32(vid + 7, 0); vid[11] = 2; put_le32(vid + 12, 44100);
    put_le32(vid + 16, 0); put_le32(vid + 20, 128000); put_le32(vid + 24, 0);
    vid[28] = (11u << 4) | 8u; /* 256 / 2048 */
    vid[29] = 1;
    CHECK(rhn_ogg_identify_packet(vid, 30) == CODEC_VORBIS);
    uint8_t vtype = 99;
    CHECK(rhn_ogg_parse_vorbis_packet_type(vid, 30, &vtype) == OGG_OK && vtype == 1u);
    OggVorbisIdent ovi;
    CHECK(rhn_ogg_parse_vorbis_ident(vid, 30, &ovi) == OGG_OK);
    CHECK(ovi.channels == 2 && ovi.sample_rate == 44100u && ovi.blocksize_0 == 256u && ovi.blocksize_1 == 2048u);

    uint8_t vcom[64];
    size_t vp = 0;
    vcom[vp++] = 3; memcpy(vcom + vp, "vorbis", 6); vp += 6;
    put_le32(vcom + vp, 4); vp += 4; memcpy(vcom + vp, "xiph", 4); vp += 4;
    put_le32(vcom + vp, 0); vp += 4;
    vcom[vp++] = 1; /* framing bit */
    CHECK(rhn_ogg_parse_vorbis_comment(vcom, vp, &chdr) == OGG_OK);
    CHECK(chdr.vendor_len == 4 && chdr.comment_count == 0 && chdr.end_offset == vp);

    /* FLAC-in-Ogg 1.0 mapping header */
    uint8_t oflac[51];
    memset(oflac, 0, sizeof(oflac));
    oflac[0] = 0x7f; memcpy(oflac + 1, "FLAC", 4);
    oflac[5] = 1; oflac[6] = 0;
    put_be16(oflac + 7, 2);
    memcpy(oflac + 9, "fLaC", 4);
    oflac[13] = 0; oflac[14] = 0; oflac[15] = 0; oflac[16] = 34; /* STREAMINFO len=34 */
    put_be16(oflac + 17, 4096); put_be16(oflac + 19, 4096);
    uint64_t packed = ((uint64_t)48000u << 44) | ((uint64_t)(2u - 1u) << 41) | ((uint64_t)(16u - 1u) << 36) | 96000ULL;
    put_be64(oflac + 27, packed);
    CHECK(rhn_ogg_identify_packet(oflac, 51) == CODEC_FLAC);
    OggFlacHeader fh;
    CHECK(rhn_ogg_parse_flac_mapping_header(oflac, 51, &fh) == OGG_OK);
    CHECK(fh.major_version == 1 && fh.minor_version == 0 && fh.num_header_packets == 2);
    CHECK(fh.min_block_size == 4096 && fh.max_block_size == 4096 && fh.sample_rate == 48000u);
    CHECK(fh.channels == 2 && fh.bits_per_sample == 16 && fh.total_samples == 96000ULL);

    printf("PASS: ogg.stream OpusHead, OpusTags, Vorbis & FLAC-in-Ogg header inspectors\n");
}

/* =========================================================================
 * 4. Real `ffmpeg` .opus (including >64 KiB spanning OpusTags!) & .ogg Files
 * ========================================================================= */
static void test_real_ffmpeg_ogg_and_opus(void) {
    /* Generate a real .opus file with a >70 KiB OpusTags comment so ffmpeg produces
     * a real multi-page spanning packet > 64 KiB, AND a real .ogg Vorbis file! */
    char tmpdir[] = "/tmp/rhn_ogg_test_XXXXXX";
    CHECK(mkdtemp(tmpdir) != NULL);

    char opus_path[256], vorbis_path[256], meta_path[256], cmd1[768], cmd2[768];
    snprintf(opus_path, sizeof(opus_path), "%s/spanning.opus", tmpdir);
    snprintf(vorbis_path, sizeof(vorbis_path), "%s/vorbis.ogg", tmpdir);
    snprintf(meta_path, sizeof(meta_path), "%s/meta.txt", tmpdir);

    FILE* mf = fopen(meta_path, "wb");
    CHECK(mf != NULL);
    fprintf(mf, ";FFMETADATA1\nTITLE=RheniumOggTest\nLONG_TAG=");
    for (int i = 0; i < 72000; i++) fputc('A' + (i % 26), mf);
    fputc('\n', mf);
    fclose(mf);

    snprintf(cmd1, sizeof(cmd1),
             "ffmpeg -y -f lavfi -i 'sine=frequency=880:sample_rate=48000:duration=0.4' "
             "-i '%s' -map_metadata 1 -ac 2 -c:a libopus -b:a 96k '%s' >/dev/null 2>&1",
             meta_path, opus_path);
    snprintf(cmd2, sizeof(cmd2),
             "ffmpeg -y -f lavfi -i 'sine=frequency=440:sample_rate=44100:duration=0.3' "
             "-ac 2 -c:a libvorbis -q:a 4 '%s' >/dev/null 2>&1",
             vorbis_path);
    int rc1 = system(cmd1);
    int rc2 = system(cmd2);

    if (rc1 == 0 && rc2 == 0) {
        /* 4a. Real ffmpeg .opus with >72 KiB spanning OpusTags packet! */
        size_t opus_len = 0;
        uint8_t* opus_data = slurp_file(opus_path, &opus_len);
        CHECK(opus_data && opus_len > 70000);

        /* Walk raw pages and verify EVERY page CRC-32 & round-trip via ogg_write_page_segments */
        size_t p_off = 0, page_cnt = 0;
        uint8_t rt_buf[65536];
        while (p_off < opus_len) {
            OggPageHeader ph;
            CHECK(rhn_ogg_read_page(opus_data + p_off, opus_len - p_off, &ph) == OGG_OK);
            size_t rt_w = 0;
            CHECK(rhn_ogg_write_page_segments(ph.granule_pos, ph.serial, ph.sequence, ph.flags,
                                              opus_data + p_off + 27, ph.num_segments,
                                              opus_data + p_off + ph.header_len, ph.payload_len,
                                              rt_buf, sizeof(rt_buf), &rt_w) == OGG_OK);
            CHECK(rt_w == ph.total_len);
            CHECK(memcmp(rt_buf, opus_data + p_off, ph.total_len) == 0);
            p_off += ph.total_len;
            page_cnt++;
        }
        CHECK(page_cnt >= 4);

        /* Demux all packets from real ffmpeg .opus */
        uint8_t* pbuf = (uint8_t*)malloc(131072);
        CHECK(pbuf != NULL);
        OggDemuxer dm;
        CHECK(rhn_ogg_demux_init(&dm, opus_data, opus_len) == OGG_OK);

        OggPacketInfo pi;
        /* Packet 0: OpusHead */
        CHECK(rhn_ogg_demux_next_packet(&dm, opus_data, opus_len, pbuf, 131072, &pi) == OGG_OK);
        CHECK(pi.is_bos == 1u && rhn_ogg_identify_packet(pbuf, pi.len) == CODEC_OPUS);
        OggOpusHead oh;
        CHECK(rhn_ogg_parse_opus_head(pbuf, pi.len, &oh) == OGG_OK);
        CHECK(oh.channels == 2 && oh.input_sample_rate == 48000u && oh.version == 1);

        /* Packet 1: >72 KiB spanning OpusTags! */
        CHECK(rhn_ogg_demux_next_packet(&dm, opus_data, opus_len, pbuf, 131072, &pi) == OGG_OK);
        CHECK(pi.len > 72000 && pi.spanned_pages == 1u);
        OggCommentHeader tags;
        CHECK(rhn_ogg_parse_opus_tags(pbuf, pi.len, &tags) == OGG_OK);
        CHECK(tags.comment_count >= 2u);

        /* Drain all audio packets to EOS */
        size_t audio_pkts = 0;
        uint8_t saw_eos = 0;
        while (1) {
            int32_t rc = rhn_ogg_demux_next_packet(&dm, opus_data, opus_len, pbuf, 131072, &pi);
            if (rc == OGG_EOS) break;
            CHECK(rc == OGG_OK);
            audio_pkts++;
            if (pi.is_eos) saw_eos = 1;
        }
        CHECK(audio_pkts >= 15 && saw_eos == 1);

        /* 4b. Real ffmpeg .ogg Vorbis file */
        size_t vorb_len = 0;
        uint8_t* vorb_data = slurp_file(vorbis_path, &vorb_len);
        CHECK(vorb_data && vorb_len > 1000);
        CHECK(rhn_ogg_demux_init(&dm, vorb_data, vorb_len) == OGG_OK);
        CHECK(rhn_ogg_demux_next_packet(&dm, vorb_data, vorb_len, pbuf, 131072, &pi) == OGG_OK);
        CHECK(pi.is_bos == 1u && rhn_ogg_identify_packet(pbuf, pi.len) == CODEC_VORBIS);
        OggVorbisIdent vi;
        CHECK(rhn_ogg_parse_vorbis_ident(pbuf, pi.len, &vi) == OGG_OK);
        CHECK(vi.channels == 2 && vi.sample_rate == 44100u);
        CHECK(rhn_ogg_demux_next_packet(&dm, vorb_data, vorb_len, pbuf, 131072, &pi) == OGG_OK);
        CHECK(rhn_ogg_parse_vorbis_comment(pbuf, pi.len, &tags) == OGG_OK);
        CHECK(rhn_ogg_demux_next_packet(&dm, vorb_data, vorb_len, pbuf, 131072, &pi) == OGG_OK);
        uint8_t stype = 0;
        CHECK(rhn_ogg_parse_vorbis_packet_type(pbuf, pi.len, &stype) == OGG_OK && stype == 5u);

        /* 4c. PROT_NONE guard-page truncation over first 600 bytes of real .ogg! */
        long pgsz = sysconf(_SC_PAGESIZE);
        CHECK(pgsz > 0);
        uint8_t* region = (uint8_t*)mmap(NULL, (size_t)pgsz * 2u, PROT_READ | PROT_WRITE,
                                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        CHECK(region != MAP_FAILED);
        CHECK(mprotect(region + pgsz, (size_t)pgsz, PROT_NONE) == 0);
        size_t max_pref = vorb_len < 600 ? vorb_len : 600;
        for (size_t pref = 0; pref <= max_pref; pref++) {
            uint8_t* base = region + pgsz - pref;
            if (pref > 0) memcpy(base, vorb_data, pref);
            OggPageHeader ph;
            (void)rhn_ogg_read_page(base, pref, &ph);
            OggDemuxer gdm;
            if (rhn_ogg_demux_init(&gdm, base, pref) == OGG_OK) {
                OggPacketInfo gpi;
                while (rhn_ogg_demux_next_packet(&gdm, base, pref, pbuf, 131072, &gpi) == OGG_OK) {}
            }
        }
        CHECK(munmap(region, (size_t)pgsz * 2u) == 0);

        free(pbuf);
        free(opus_data);
        free(vorb_data);
        printf("PASS: ogg.stream real ffmpeg .opus (>72 KiB spanning packet, %zu pages, %zu audio pkts) & .ogg + PROT_NONE\n",
               page_cnt, audio_pkts);
    } else {
        printf("SKIP: ffmpeg not available for live .opus/.ogg generation\n");
    }
    unlink(opus_path);
    unlink(vorbis_path);
    unlink(meta_path);
    rmdir(tmpdir);
}

/* =========================================================================
 * 5. 25+ Adversarial Malformed Payloads & --checked-exports C ABI Checks
 * ========================================================================= */
static void test_adversarial_and_checked_exports(void) {
    uint8_t page[128];
    const uint8_t pay[4] = { 1, 2, 3, 4 };
    size_t w = 0;
    CHECK(rhn_ogg_write_page(10ULL, 1u, 0u, FLAG_BOS | FLAG_EOS, 1, pay, 4, page, sizeof(page), &w) == OGG_OK);

    OggPageHeader hdr;
    /* 1. Truncated < 27 bytes */
    CHECK(rhn_ogg_read_page(page, 26, &hdr) == OGG_ERR_TRUNCATED);
    /* 2. Bad capture magic */
    page[0] = 'X';
    CHECK(rhn_ogg_read_page(page, w, &hdr) == OGG_ERR_INVALID_MAGIC);
    page[0] = 'O';
    /* 3. Bad version */
    page[4] = 1;
    CHECK(rhn_ogg_read_page(page, w, &hdr) == OGG_ERR_INVALID_VERSION);
    page[4] = 0;
    /* 4. Reserved header flags (bit 3, bit 7) */
    page[5] = 0x08;
    CHECK(rhn_ogg_read_page(page, w, &hdr) == OGG_ERR_INVALID_FLAGS);
    page[5] = 0x80;
    CHECK(rhn_ogg_read_page(page, w, &hdr) == OGG_ERR_INVALID_FLAGS);
    page[5] = FLAG_BOS | FLAG_EOS;
    /* 5. Bad CRC-32 (single bit flip in payload) */
    page[w - 1] ^= 0x01;
    CHECK(rhn_ogg_read_page(page, w, &hdr) == OGG_ERR_CRC_MISMATCH);
    page[w - 1] ^= 0x01;
    /* 6. Truncated lacing table */
    CHECK(rhn_ogg_read_page(page, 27, &hdr) == OGG_ERR_TRUNCATED);
    /* 7. Truncated payload */
    CHECK(rhn_ogg_read_page(page, w - 1, &hdr) == OGG_ERR_TRUNCATED);

    /* 8. Demuxer sequence gap */
    uint8_t s2[256];
    size_t w0 = 0, w1 = 0;
    CHECK(rhn_ogg_write_page(10ULL, 7u, 0u, FLAG_BOS, 1, pay, 4, s2, 128, &w0) == OGG_OK);
    CHECK(rhn_ogg_write_page(20ULL, 7u, 2u, FLAG_EOS, 1, pay, 4, s2 + w0, 128, &w1) == OGG_OK);
    OggDemuxer dm;
    OggPacketInfo pi;
    uint8_t pb[512];
    CHECK(rhn_ogg_demux_init(&dm, s2, w0 + w1) == OGG_OK);
    CHECK(rhn_ogg_demux_next_packet(&dm, s2, w0 + w1, pb, sizeof(pb), &pi) == OGG_OK);
    CHECK(rhn_ogg_demux_next_packet(&dm, s2, w0 + w1, pb, sizeof(pb), &pi) == OGG_ERR_SEQ_MISMATCH);

    /* 9. Missing BOS on first page */
    CHECK(rhn_ogg_write_page(10ULL, 7u, 0u, 0u, 1, pay, 4, s2, 128, &w0) == OGG_OK);
    CHECK(rhn_ogg_demux_init(&dm, s2, w0) == OGG_OK);
    CHECK(rhn_ogg_demux_next_packet(&dm, s2, w0, pb, sizeof(pb), &pi) == OGG_ERR_INVALID_FLAGS);

    /* 10. CONTINUED set on BOS page: rejected by writers AND by demuxer on raw wire page */
    CHECK(rhn_ogg_write_page(10ULL, 7u, 0u, FLAG_BOS | FLAG_CONT, 1, pay, 4, s2, 128, &w0) == OGG_ERR_INVALID_FLAGS);
    const uint8_t lac1[1] = { 4 };
    CHECK(rhn_ogg_write_page_segments(10ULL, 7u, 0u, FLAG_BOS | FLAG_CONT, lac1, 1, pay, 4, s2, 128, &w0)
          == OGG_ERR_INVALID_FLAGS);
    CHECK(rhn_ogg_write_page(10ULL, 7u, 0u, FLAG_BOS, 1, pay, 4, s2, 128, &w0) == OGG_OK);
    s2[5] = FLAG_BOS | FLAG_CONT;
    put_le32(s2 + 22, 0u);
    put_le32(s2 + 22, rhn_ogg_crc32(s2, w0));
    CHECK(rhn_ogg_demux_init(&dm, s2, w0) == OGG_OK);
    CHECK(rhn_ogg_demux_next_packet(&dm, s2, w0, pb, sizeof(pb), &pi) == OGG_ERR_BAD_CONTINUATION);

    /* 11. Unexpected CONTINUED on fresh page */
    CHECK(rhn_ogg_write_page(10ULL, 7u, 0u, FLAG_BOS, 1, pay, 4, s2, 128, &w0) == OGG_OK);
    CHECK(rhn_ogg_write_page(20ULL, 7u, 1u, FLAG_CONT | FLAG_EOS, 1, pay, 4, s2 + w0, 128, &w1) == OGG_OK);
    CHECK(rhn_ogg_demux_init(&dm, s2, w0 + w1) == OGG_OK);
    CHECK(rhn_ogg_demux_next_packet(&dm, s2, w0 + w1, pb, sizeof(pb), &pi) == OGG_OK);
    CHECK(rhn_ogg_demux_next_packet(&dm, s2, w0 + w1, pb, sizeof(pb), &pi) == OGG_ERR_BAD_CONTINUATION);

    /* 12. Missing CONTINUED on spanning continuation page */
    uint8_t p255[255];
    memset(p255, 0x42, 255);
    uint8_t s3[1024];
    CHECK(rhn_ogg_write_page(GRANULE_UNSET, 7u, 0u, FLAG_BOS, 0, p255, 255, s3, 512, &w0) == OGG_OK);
    CHECK(rhn_ogg_write_page(20ULL, 7u, 1u, FLAG_EOS, 1, pay, 4, s3 + w0, 512, &w1) == OGG_OK);
    CHECK(rhn_ogg_demux_init(&dm, s3, w0 + w1) == OGG_OK);
    CHECK(rhn_ogg_demux_next_packet(&dm, s3, w0 + w1, pb, sizeof(pb), &pi) == OGG_ERR_BAD_CONTINUATION);

    /* 13. Unfinished spanning packet at EOS */
    CHECK(rhn_ogg_write_page(GRANULE_UNSET, 7u, 0u, FLAG_BOS | FLAG_EOS, 0, p255, 255, s3, 512, &w0) == OGG_OK);
    CHECK(rhn_ogg_demux_init(&dm, s3, w0) == OGG_OK);
    CHECK(rhn_ogg_demux_next_packet(&dm, s3, w0, pb, sizeof(pb), &pi) == OGG_ERR_TRUNCATED);

    /* 13b. P2 #18 regression: stream truncated cleanly at page boundary (missing EOS) -> ERR_TRUNCATED */
    CHECK(rhn_ogg_write_page(10ULL, 7u, 0u, FLAG_BOS, 1, pay, 4, s2, 128, &w0) == OGG_OK);
    CHECK(rhn_ogg_demux_init(&dm, s2, w0) == OGG_OK);
    CHECK(rhn_ogg_demux_next_packet(&dm, s2, w0, pb, sizeof(pb), &pi) == OGG_OK);
    CHECK(rhn_ogg_demux_next_packet(&dm, s2, w0, pb, sizeof(pb), &pi) == OGG_ERR_TRUNCATED);

    /* 14. Corrupted uninitialized OggDemuxer */
    memset(&dm, 0, sizeof(dm));
    CHECK(rhn_ogg_demux_next_packet(&dm, page, w, pb, sizeof(pb), &pi) == OGG_ERR_INVALID_STATE);

    /* 15-21. OpusHead malformed variants */
    OggOpusHead oh;
    uint8_t bad_opus[32];
    memcpy(bad_opus, "OpusHead\x01\x02\x00\x00\x80\xBB\x00\x00\x00\x00\x00", 19);
    bad_opus[8] = 0; CHECK(rhn_ogg_parse_opus_head(bad_opus, 19, &oh) == OGG_ERR_INVALID_VERSION);
    bad_opus[8] = 16; CHECK(rhn_ogg_parse_opus_head(bad_opus, 19, &oh) == OGG_ERR_INVALID_VERSION);
    bad_opus[8] = 1; bad_opus[9] = 0; CHECK(rhn_ogg_parse_opus_head(bad_opus, 19, &oh) == OGG_ERR_INVALID_HEADER);
    bad_opus[9] = 3; CHECK(rhn_ogg_parse_opus_head(bad_opus, 19, &oh) == OGG_ERR_INVALID_HEADER); /* fam 0 > 2 ch */
    bad_opus[9] = 2; CHECK(rhn_ogg_parse_opus_head(bad_opus, 20, &oh) == OGG_ERR_INVALID_HEADER); /* fam 0 extra byte */
    bad_opus[18] = 1; bad_opus[19] = 0; bad_opus[20] = 0; bad_opus[21] = 0; bad_opus[22] = 0;
    CHECK(rhn_ogg_parse_opus_head(bad_opus, 23, &oh) == OGG_ERR_INVALID_HEADER); /* stream_count == 0 */
    bad_opus[19] = 1; bad_opus[20] = 2;
    CHECK(rhn_ogg_parse_opus_head(bad_opus, 23, &oh) == OGG_ERR_INVALID_HEADER); /* coupled > streams */
    bad_opus[20] = 1; bad_opus[21] = 2;
    CHECK(rhn_ogg_parse_opus_head(bad_opus, 23, &oh) == OGG_ERR_INVALID_HEADER); /* map idx >= streams+coupled */

    /* 22-26. Comment DoS & Vorbis ident CVEs */
    uint8_t bad_tags[20];
    memcpy(bad_tags, "OpusTags", 8); put_le32(bad_tags + 8, 0); put_le32(bad_tags + 12, 0xffffffffu);
    OggCommentHeader chdr;
    CHECK(rhn_ogg_parse_opus_tags(bad_tags, 16, &chdr) == OGG_ERR_TRUNCATED);

    uint8_t bad_vid[30];
    bad_vid[0] = 1; memcpy(bad_vid + 1, "vorbis", 6);
    put_le32(bad_vid + 7, 0); bad_vid[11] = 2; put_le32(bad_vid + 12, 48000);
    put_le32(bad_vid + 16, 0); put_le32(bad_vid + 20, 0); put_le32(bad_vid + 24, 0);
    bad_vid[28] = (8u << 4) | 11u; /* bs0 > bs1! */
    bad_vid[29] = 1;
    OggVorbisIdent vi;
    CHECK(rhn_ogg_parse_vorbis_ident(bad_vid, 30, &vi) == OGG_ERR_INVALID_HEADER);
    bad_vid[28] = (11u << 4) | 8u; bad_vid[29] = 0; /* framing = 0 */
    CHECK(rhn_ogg_parse_vorbis_ident(bad_vid, 30, &vi) == OGG_ERR_INVALID_HEADER);

    /* --checked-exports C ABI boundary suite */
    int32_t res = 0;
    CHECK(rhn_ogg_read_page_checked(NULL, 32, &hdr, &res) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_ogg_read_page_checked(page, w, NULL, &res) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_ogg_read_page_checked(page, w, &hdr, &res) == RHENIUM_CHECKED_OK && res == OGG_OK);
    size_t wr_chk = 0;
    /* Overlapping noalias payload & dst must be rejected by --checked-exports! */
    CHECK(rhn_ogg_write_page_checked(0, 1, 0, FLAG_BOS, 1, page, 4, page, sizeof(page), &wr_chk, &res)
          == RHENIUM_CHECKED_ERR_OVERLAP);
    CHECK(rhn_ogg_demux_init_checked(&dm, page, w, &res) == RHENIUM_CHECKED_OK && res == OGG_OK);
    CHECK(rhn_ogg_demux_next_packet_checked(&dm, page, w, page, w, &pi, &res) == RHENIUM_CHECKED_ERR_OVERLAP);

    printf("PASS: ogg.stream 25+ adversarial CVEs & --checked-exports C ABI boundary suite\n");
}

static void test_chunk_streaming_and_chaining(void) {
    /* Build a chained 2-link Ogg stream with a 150 KiB multi-page spanning packet in Link 1
       (multiplexed with a distractor serial) and multi-packet pages in Link 2. */
    const size_t big_len = 150000;
    uint8_t* big_pkt = (uint8_t*)malloc(big_len);
    uint8_t* ogg_buf = (uint8_t*)malloc(300000);
    uint8_t* pkt_out = (uint8_t*)malloc(200000);
    OggStreamDemuxer* st = (OggStreamDemuxer*)malloc(sizeof(OggStreamDemuxer));
    CHECK(big_pkt && ogg_buf && pkt_out && st);
    for (size_t i = 0; i < big_len; i++) big_pkt[i] = (uint8_t)((i * 37u + 13u) & 0xffu);

    size_t opos = 0, w = 0;
    const uint32_t s1 = 0x11112222u, s_other = 0x99998888u, s2 = 0x33334444u;
    const uint8_t p1_bos[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    const uint8_t p_other[4] = { 0xde, 0xad, 0xbe, 0xef };
    CHECK(rhn_ogg_write_page(0ULL, s1, 0u, FLAG_BOS, 1, p1_bos, sizeof(p1_bos), ogg_buf + opos, 2048, &w) == OGG_OK);
    opos += w;
    CHECK(rhn_ogg_write_page(0ULL, s_other, 0u, FLAG_BOS | FLAG_EOS, 1, p_other, sizeof(p_other), ogg_buf + opos, 2048, &w) == OGG_OK);
    opos += w;
    /* 150 KiB spanning packet across 3 pages (65025 + 65025 + 19950) */
    CHECK(rhn_ogg_write_page(GRANULE_UNSET, s1, 1u, 0u, 0, big_pkt, 65025, ogg_buf + opos, 70000, &w) == OGG_OK);
    opos += w;
    CHECK(rhn_ogg_write_page(GRANULE_UNSET, s1, 2u, FLAG_CONT, 0, big_pkt + 65025, 65025, ogg_buf + opos, 70000, &w) == OGG_OK);
    opos += w;
    CHECK(rhn_ogg_write_page(12345ULL, s1, 3u, FLAG_CONT | FLAG_EOS, 1, big_pkt + 130050, 19950, ogg_buf + opos, 70000, &w) == OGG_OK);
    opos += w;

    /* Link 2: chained logical stream with multi-packet page */
    const uint8_t p2_bos[6] = { 'L', 'I', 'N', 'K', '2', '!' };
    CHECK(rhn_ogg_write_page(0ULL, s2, 0u, FLAG_BOS, 1, p2_bos, sizeof(p2_bos), ogg_buf + opos, 2048, &w) == OGG_OK);
    opos += w;
    const uint8_t lac2[3] = { 5, 7, 3 };
    const uint8_t pay2[16] = "AAAAAbbbbbbbCCC";
    CHECK(rhn_ogg_write_page_segments(999ULL, s2, 1u, FLAG_EOS, lac2, 3, pay2, 15, ogg_buf + opos, 2048, &w) == OGG_OK);
    opos += w;

    /* Stream-decode across 1 B, 17 B, 256 B, 4096 B, and full-buffer chunk sizes */
    const size_t chunk_sizes[] = { 1, 17, 256, 4096, opos };
    for (size_t ci = 0; ci < sizeof(chunk_sizes) / sizeof(chunk_sizes[0]); ci++) {
        size_t csz = chunk_sizes[ci];
        rhn_ogg_stream_init(st);
        size_t pos = 0;
        int eof_sent = 0;
        int link = 1;
        int pkt_in_link = 0;
        for (size_t guard = 0; guard < opos * 4 + 8192; guard++) {
            if (pos < opos) {
                size_t step = (opos - pos < csz) ? (opos - pos) : csz;
                size_t cons = 0;
                CHECK(rhn_ogg_stream_feed(st, ogg_buf + pos, step, &cons) == OGG_OK);
                CHECK(cons <= step);
                pos += cons;
            } else if (!eof_sent) {
                CHECK(rhn_ogg_stream_set_eof(st) == OGG_OK);
                eof_sent = 1;
            }
            for (;;) {
                OggPacketInfo pi;
                int32_t rc = rhn_ogg_stream_next_packet(st, pkt_out, 200000, &pi);
                if (rc == OGG_OK) {
                    if (link == 1) {
                        if (pkt_in_link == 0) {
                            CHECK(pi.len == sizeof(p1_bos) && pi.is_bos == 1 && pi.serial == s1);
                            CHECK(memcmp(pkt_out, p1_bos, sizeof(p1_bos)) == 0);
                        } else if (pkt_in_link == 1) {
                            CHECK(pi.len == big_len && pi.spanned_pages == 1 && pi.is_eos == 1 && pi.granule_pos == 12345ULL);
                            CHECK(memcmp(pkt_out, big_pkt, big_len) == 0);
                        } else {
                            CHECK(0);
                        }
                    } else if (link == 2) {
                        if (pkt_in_link == 0) {
                            CHECK(pi.len == sizeof(p2_bos) && pi.is_bos == 1 && pi.serial == s2);
                            CHECK(memcmp(pkt_out, p2_bos, sizeof(p2_bos)) == 0);
                        } else if (pkt_in_link == 1) {
                            CHECK(pi.len == 5 && pi.granule_pos == GRANULE_UNSET && memcmp(pkt_out, "AAAAA", 5) == 0);
                        } else if (pkt_in_link == 2) {
                            CHECK(pi.len == 7 && pi.granule_pos == GRANULE_UNSET && memcmp(pkt_out, "bbbbbbb", 7) == 0);
                        } else if (pkt_in_link == 3) {
                            CHECK(pi.len == 3 && pi.is_eos == 1 && pi.granule_pos == 999ULL && memcmp(pkt_out, "CCC", 3) == 0);
                        } else {
                            CHECK(0);
                        }
                    }
                    pkt_in_link++;
                    continue;
                }
                if (rc == OGG_NEED_MORE) break;
                if (rc == OGG_EOS) {
                    if (link == 1) {
                        CHECK(pkt_in_link == 2);
                        CHECK(rhn_ogg_stream_reset_for_chain(st) == OGG_OK);
                        link = 2;
                        pkt_in_link = 0;
                        continue;
                    } else if (link == 2) {
                        CHECK(pkt_in_link == 4);
                        CHECK(rhn_ogg_stream_reset_for_chain(st) == OGG_OK);
                        link = 3;
                        pkt_in_link = 0;
                        continue;
                    } else {
                        goto chain_done;
                    }
                }
                CHECK(0);
            }
        }
    chain_done:
        CHECK(link == 3 && pkt_in_link == 0 && pos == opos);
    }

    /* Checked-exports checks on rhn_ogg_stream_* */
    int32_t res = 0;
    size_t cons = 0;
    OggPacketInfo pi;
    CHECK(rhn_ogg_stream_init_checked(NULL) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_ogg_stream_init_checked(st) == RHENIUM_CHECKED_OK);
    CHECK(rhn_ogg_stream_feed_checked(st, NULL, 10, &cons, &res) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_ogg_stream_feed_checked(st, (const uint8_t*)st, 10, &cons, &res) == RHENIUM_CHECKED_ERR_OVERLAP);
    CHECK(rhn_ogg_stream_next_packet_checked(st, (uint8_t*)st, 128, &pi, &res) == RHENIUM_CHECKED_ERR_OVERLAP);
    CHECK(rhn_ogg_stream_advance_to_next_bos_checked(NULL, &res) == RHENIUM_CHECKED_ERR_NULL_POINTER);

    /* Multiplexed stream where Stream A hits EOS before Stream B's trailing non-BOS pages:
     * (a) followed by clean EOF -> advance_to_next_bos returns 0 (clean EOF, no sticky error!)
     * (b) followed by Link 2 BOS -> advance_to_next_bos skips Stream B tail & returns 1 (chain ready!) */
    {
        uint8_t mux_buf[4096];
        size_t mpos = 0, mw = 0;
        const uint8_t a0[4] = { 'A', 'B', 'O', 'S' };
        const uint8_t b0[4] = { 'B', 'B', 'O', 'S' };
        const uint8_t a1[4] = { 'A', 'E', 'O', 'S' };
        const uint8_t b1[4] = { 'B', 'M', 'I', 'D' };
        const uint8_t b2[4] = { 'B', 'E', 'O', 'S' };
        const uint8_t c0[4] = { 'C', 'B', 'O', 'S' };
        CHECK(rhn_ogg_write_page(0, 0x101u, 0, FLAG_BOS, 1, a0, 4, mux_buf + mpos, sizeof(mux_buf) - mpos, &mw) == OGG_OK); mpos += mw;
        CHECK(rhn_ogg_write_page(0, 0x202u, 0, FLAG_BOS, 1, b0, 4, mux_buf + mpos, sizeof(mux_buf) - mpos, &mw) == OGG_OK); mpos += mw;
        CHECK(rhn_ogg_write_page(10, 0x101u, 1, FLAG_EOS, 1, a1, 4, mux_buf + mpos, sizeof(mux_buf) - mpos, &mw) == OGG_OK); mpos += mw;
        /* Trailing non-BOS pages from Stream B AFTER Stream A's EOS! */
        CHECK(rhn_ogg_write_page(20, 0x202u, 1, 0x00, 1, b1, 4, mux_buf + mpos, sizeof(mux_buf) - mpos, &mw) == OGG_OK); mpos += mw;
        CHECK(rhn_ogg_write_page(30, 0x202u, 2, FLAG_EOS, 1, b2, 4, mux_buf + mpos, sizeof(mux_buf) - mpos, &mw) == OGG_OK); mpos += mw;
        size_t mpos_no_link2 = mpos;
        CHECK(rhn_ogg_write_page(0, 0x303u, 0, FLAG_BOS | FLAG_EOS, 1, c0, 4, mux_buf + mpos, sizeof(mux_buf) - mpos, &mw) == OGG_OK); mpos += mw;

        /* Case (a): ends after Stream B's trailing pages -> clean EOF */
        rhn_ogg_stream_init(st);
        CHECK(rhn_ogg_stream_feed(st, mux_buf, mpos_no_link2, &cons) == OGG_OK && cons == mpos_no_link2);
        CHECK(rhn_ogg_stream_set_eof(st) == OGG_OK);
        CHECK(rhn_ogg_stream_next_packet(st, pkt_out, 256, &pi) == OGG_OK && pi.len == 4 && memcmp(pkt_out, a0, 4) == 0);
        CHECK(rhn_ogg_stream_next_packet(st, pkt_out, 256, &pi) == OGG_OK && pi.len == 4 && memcmp(pkt_out, a1, 4) == 0);
        CHECK(rhn_ogg_stream_next_packet(st, pkt_out, 256, &pi) == OGG_EOS);
        CHECK(rhn_ogg_stream_advance_to_next_bos(st) == OGG_OK); /* true EOF! */

        /* Case (b): Link 2 follows Stream B's trailing pages (fed in 13-byte chunks!) */
        rhn_ogg_stream_init(st);
        size_t moff = 0;
        int got_a = 0, got_c = 0, saw_chain = 0;
        while (moff < mpos) {
            size_t tk = (mpos - moff < 13u) ? (mpos - moff) : 13u;
            CHECK(rhn_ogg_stream_feed(st, mux_buf + moff, tk, &cons) == OGG_OK);
            moff += cons;
            for (;;) {
                int32_t rc = rhn_ogg_stream_next_packet(st, pkt_out, 256, &pi);
                if (rc == OGG_OK) {
                    if (!saw_chain) got_a++; else got_c++;
                    continue;
                }
                if (rc == OGG_EOS && !saw_chain) {
                    int32_t adv = rhn_ogg_stream_advance_to_next_bos(st);
                    if (adv == OGG_NEED_MORE) break;
                    CHECK(adv == OGG_EOS); /* real BOS of Link 2 found! */
                    CHECK(rhn_ogg_stream_reset_for_chain(st) == OGG_OK);
                    saw_chain = 1;
                    continue;
                }
                break;
            }
        }
        CHECK(rhn_ogg_stream_set_eof(st) == OGG_OK);
        CHECK(rhn_ogg_stream_next_packet(st, pkt_out, 256, &pi) == OGG_EOS);
        CHECK(rhn_ogg_stream_advance_to_next_bos(st) == OGG_OK);
        CHECK(got_a == 2 && saw_chain == 1 && got_c == 1);
    }

    free(st);
    free(pkt_out);
    free(ogg_buf);
    free(big_pkt);
    printf("PASS: OggStreamDemuxer chunk streaming (1B/17B/256B/4K, 150 KiB spanning, multiplex, 2-link chain, checked-exports)\n");
}

int main(void) {
    test_crc_and_page_roundtrip();
    test_spanning_150k_and_multiplex();
    test_stream_header_inspectors();
    test_real_ffmpeg_ogg_and_opus();
    test_adversarial_and_checked_exports();
    test_chunk_streaming_and_chaining();
    printf("ALL OGG TESTS PASSED (%llu assertions)\n", (unsigned long long)g_checks);
    return 0;
}
