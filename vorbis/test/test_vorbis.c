/*
 * Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Comprehensive differential (vs real `ffmpeg -c:a libvorbis` & `-c:a vorbis`,
 * including Vorbis I §6.2 Floor 0 Bark-scale LSP streams), incremental
 * `VorbisStreamDecoder` chunk-streaming parity (1 B..4 KiB chunks, chained and
 * multiplexed streams, Appendix A.2 trims), synthetic Residue 0 / lookup_type 2
 * / multi-channel, 63 adversarial payload, PROT_NONE guard-page prefix
 * truncation, and `--checked-exports` C ABI boundary test suite for
 * `vorbis.decoder`.
 */

#define _GNU_SOURCE
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "ogg_stream.h"
#include "vorbis_decoder.h"

#define V_OK 0
#define V_CHAINED_STREAM 1
#define V_NEED_MORE_DATA 2
#define V_EOF 3
#define V_ERR_INVALID_ARG (-1)
#define V_ERR_INVALID_STATE (-2)
#define V_ERR_TRUNCATED (-3)
#define V_ERR_INVALID_HEADER (-4)
#define V_ERR_INVALID_CODEBOOK (-5)
#define V_ERR_INVALID_FLOOR (-6)
#define V_ERR_INVALID_RESIDUE (-7)
#define V_ERR_INVALID_MAPPING (-8)
#define V_ERR_INVALID_MODE (-9)
#define V_ERR_INVALID_PACKET (-10)
#define V_ERR_UNSUPPORTED_FORMAT (-11)
#define V_ERR_OUTPUT_TOO_SMALL (-12)
#define V_ERR_INPUT_TOO_LARGE (-13)
#define V_ERR_WORKSPACE_TOO_SMALL (-14)
#define V_ERR_OGG_ERROR (-15)
#define V_ERR_CORRUPT_DATA (-16)

static uint64_t g_checks = 0;

#define CHECK(cond)                                                               \
    do {                                                                          \
        g_checks++;                                                               \
        if (!(cond)) {                                                            \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);     \
            exit(1);                                                              \
        }                                                                         \
    } while (0)

static void put_le32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

/* Tiny LSB-first bit writer for crafting synthetic Vorbis setup/audio packets & CVEs */
typedef struct {
    uint8_t* buf;
    size_t cap;
    size_t bit_pos;
} BitWriter;

static void bw_init(BitWriter* bw, uint8_t* buf, size_t cap) {
    bw->buf = buf;
    bw->cap = cap;
    bw->bit_pos = 0;
    memset(buf, 0, cap);
}

static void bw_write(BitWriter* bw, uint32_t val, int nbits) {
    for (int i = 0; i < nbits; i++) {
        size_t bi = bw->bit_pos >> 3;
        CHECK(bi < bw->cap);
        if ((val >> i) & 1u) {
            bw->buf[bi] |= (uint8_t)(1u << (bw->bit_pos & 7));
        }
        bw->bit_pos++;
    }
}

static size_t bw_bytes(const BitWriter* bw) {
    return (bw->bit_pos + 7u) >> 3;
}

static void make_ident_pkt(uint8_t pkt[30], uint8_t ch, uint32_t sr, uint8_t bs0_e, uint8_t bs1_e) {
    memset(pkt, 0, 30);
    pkt[0] = 1;
    memcpy(pkt + 1, "vorbis", 6);
    put_le32(pkt + 7, 0);
    pkt[11] = ch;
    put_le32(pkt + 12, sr);
    pkt[28] = (uint8_t)((bs1_e << 4) | (bs0_e & 0x0fu));
    pkt[29] = 1;
}

static size_t make_comment_pkt(uint8_t* pkt, size_t cap) {
    CHECK(cap >= 16);
    pkt[0] = 3;
    memcpy(pkt + 1, "vorbis", 6);
    put_le32(pkt + 7, 0);  /* vendor_len */
    put_le32(pkt + 11, 0); /* comment_count */
    pkt[15] = 1;           /* framing bit */
    return 16;
}

static uint32_t pack_vorbis_f32_int(int32_t v) {
    /* Exact Vorbis float32_pack for small integers: mant * 2^(exp - 788), exp=788 => scale=1 */
    uint32_t sign = (v < 0) ? 0x80000000u : 0u;
    uint32_t mag = (v < 0) ? (uint32_t)(-v) : (uint32_t)v;
    return sign | (788u << 21) | (mag & 0x1fffffu);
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

/* Helper: rewrite an Ogg file's pages with optional granule delta, backdated EOS, nil EOS, or injected bad packets */
static size_t rewrite_ogg_pages(
    const uint8_t* src,
    size_t src_len,
    uint8_t* dst,
    size_t dst_cap,
    int64_t granule_delta,
    int set_eos_zero,
    int use_nil_eos,
    uint64_t nil_eos_granule,
    int inject_undecodable
) {
    size_t soff = 0, doff = 0;
    uint32_t out_seq = 0;
    uint32_t page_idx = 0;
    uint32_t stream_serial = 0;
    while (soff < src_len) {
        OggPageHeader ph;
        CHECK(rhn_ogg_read_page(src + soff, src_len - soff, &ph) == 0);
        stream_serial = ph.serial;
        uint64_t g = ph.granule_pos;
        uint8_t flags = ph.flags;
        /* Only modify audio pages (page_idx >= 2, after Ident & Comment/Setup pages) */
        if (page_idx >= 2u && g != 0xffffffffffffffffULL) {
            if (set_eos_zero && (flags & 0x04u)) {
                g = 0ULL;
            } else if (granule_delta >= 0) {
                g += (uint64_t)granule_delta;
            } else {
                uint64_t sub = (uint64_t)(-granule_delta);
                CHECK(g >= sub);
                g -= sub;
            }
        }
        if (use_nil_eos && (flags & 0x04u)) {
            flags &= (uint8_t)~0x04u;
        }
        size_t w = 0;
        CHECK(rhn_ogg_write_page_segments(g, ph.serial, out_seq++, flags,
                                          src + soff + 27, ph.num_segments,
                                          src + soff + ph.header_len, ph.payload_len,
                                          dst + doff, dst_cap - doff, &w) == 0);
        doff += w;
        /* Inject a 0-byte packet and a packet_type=1 packet after first audio page (page_idx == 2) */
        if (inject_undecodable && page_idx == 2u) {
            const uint8_t bad_lac[2] = { 0u, 1u };
            const uint8_t bad_pay[1] = { 0x01u };
            CHECK(rhn_ogg_write_page_segments(0xffffffffffffffffULL, ph.serial, out_seq++, 0u,
                                              bad_lac, 2, bad_pay, 1,
                                              dst + doff, dst_cap - doff, &w) == 0);
            doff += w;
        }
        soff += ph.total_len;
        page_idx++;
    }
    if (use_nil_eos) {
        size_t w = 0;
        const uint8_t dummy = 0;
        CHECK(rhn_ogg_write_page(nil_eos_granule, stream_serial, out_seq++, 0x04u, 0u,
                                 &dummy, 0, dst + doff, dst_cap - doff, &w) == 0);
        doff += w;
    }
    return doff;
}

/* =========================================================================
 * 1. Real `ffmpeg` (`-c:a libvorbis` -> `-c:a vorbis`) Differential Audio Tests
 *    + Appendix A.2 Granule Trimming, Nil EOS, Chaining & §4.3.1 Discard Tests
 * ========================================================================= */
static size_t stream_decode_all_f32(
    VorbisStreamDecoder* st, uint8_t* pkt_scratch, size_t pkt_cap,
    const uint8_t* ogg_data, size_t ogg_len, size_t chunk_sz, size_t out_chunk_frames,
    int use_guard_page, float* out_pcm, size_t out_cap_samples,
    uint32_t* out_links, uint64_t link_frames_out[4], uint32_t link_sr_out[4], uint32_t link_ch_out[4]);
static size_t stream_decode_all_pcm16(
    VorbisStreamDecoder* st, uint8_t* pkt_scratch, size_t pkt_cap,
    const uint8_t* ogg_data, size_t ogg_len, size_t chunk_sz, size_t out_chunk_frames,
    int16_t* out_pcm, size_t out_cap_samples,
    uint32_t* out_links, uint64_t link_frames_out[4]);

static void test_ffmpeg_differential_suite(VorbisDecoder* dec) {
    char tmpdir[] = "/tmp/rhn_vorbis_test_XXXXXX";
    CHECK(mkdtemp(tmpdir) != NULL);

    struct Case {
        const char* label;
        const char* gen_fmt;
        const char* fname;
        uint32_t exp_ch;
        uint32_t exp_sr;
    } cases[] = {
        {
            "mono_44k_q4_sine",
            "ffmpeg -y -f lavfi -i 'sine=frequency=440:sample_rate=44100:duration=1.20' "
            "-ac 1 -c:a libvorbis -q:a 4 '%s' >/dev/null 2>&1",
            "mono_q4", 1, 44100
        },
        {
            "stereo_48k_q1_sweep",
            "ffmpeg -y -f lavfi -i 'aevalsrc=0.4*sin(2*PI*(220+880*t)*t)|0.4*sin(2*PI*(330+440*t)*t):s=48000:d=1.20' "
            "-c:a libvorbis -q:a 1 '%s' >/dev/null 2>&1",
            "st_q1", 2, 48000
        },
        {
            "stereo_48k_q8_chord",
            "ffmpeg -y -f lavfi -i 'aevalsrc=0.25*sin(2*PI*261.63*t)+0.25*sin(2*PI*329.63*t)+0.2*sin(2*PI*392.0*t)|"
            "0.25*sin(2*PI*523.25*t)+0.2*sin(2*PI*659.25*t):s=48000:d=1.20' "
            "-c:a libvorbis -q:a 8 '%s' >/dev/null 2>&1",
            "st_q8", 2, 48000
        },
        {
            "stereo_44k_q4_transients",
            "ffmpeg -y -f lavfi -i 'aevalsrc=0.6*sin(2*PI*440*t)*lt(mod(t\\,0.07)\\,0.004)+0.2*sin(2*PI*1320*t)|"
            "0.6*sin(2*PI*660*t)*lt(mod(t+0.035\\,0.07)\\,0.004)+0.2*sin(2*PI*990*t):s=44100:d=1.20' "
            "-c:a libvorbis -q:a 4 '%s' >/dev/null 2>&1",
            "trans", 2, 44100
        },
        {
            "mono_48k_q1_chirp",
            "ffmpeg -y -f lavfi -i 'aevalsrc=0.5*sin(2*PI*(150+1200*t)*t):s=48000:d=1.20' "
            "-ac 1 -c:a libvorbis -q:a 1 '%s' >/dev/null 2>&1",
            "mono_q1", 1, 48000
        },
        {
            "stereo_44k_q6_dual",
            "ffmpeg -y -f lavfi -i 'aevalsrc=0.35*sin(2*PI*300*t)+0.25*sin(2*PI*1700*t)|"
            "0.35*sin(2*PI*450*t)+0.25*sin(2*PI*2100*t):s=44100:d=1.20' "
            "-c:a libvorbis -q:a 6 '%s' >/dev/null 2>&1",
            "st_q6", 2, 44100
        },
        {
            "surround_51_48k_q4",
            "ffmpeg -y -f lavfi -i 'aevalsrc=0.3*sin(2*PI*220*t)|0.3*sin(2*PI*330*t)|0.25*sin(2*PI*440*t)|"
            "0.2*sin(2*PI*80*t)|0.25*sin(2*PI*550*t)|0.25*sin(2*PI*660*t):s=48000:d=1.20:c=5.1' "
            "-c:a libvorbis -q:a 4 '%s' >/dev/null 2>&1",
            "surr51_q4", 6, 48000
        },
    };

    const size_t MAX_SAMPLES = 512u * 1024u;
    uint8_t* pkt_scratch = (uint8_t*)malloc(65536);
    float* pcm_f32 = (float*)malloc(MAX_SAMPLES * sizeof(float));
    float* pcm_alt = (float*)malloc(MAX_SAMPLES * sizeof(float));
    int16_t* pcm_i16 = (int16_t*)malloc(MAX_SAMPLES * sizeof(int16_t));
    int16_t* pcm_i16_alt = (int16_t*)malloc(MAX_SAMPLES * sizeof(int16_t));
    CHECK(pkt_scratch && pcm_f32 && pcm_alt && pcm_i16 && pcm_i16_alt);

    uint8_t* saved_mono = NULL; size_t saved_mono_len = 0;
    float* saved_mono_pcm = NULL; uint64_t saved_mono_frames = 0;
    uint8_t* saved_stereo = NULL; size_t saved_stereo_len = 0;
    float* saved_stereo_pcm = NULL; uint64_t saved_stereo_frames = 0;

    int ran_any = 0;
    for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
        char ogg_path[256], ref_path[256], gen_cmd[1024], dec_cmd[640];
        snprintf(ogg_path, sizeof(ogg_path), "%s/%s.ogg", tmpdir, cases[c].fname);
        snprintf(ref_path, sizeof(ref_path), "%s/%s.f32", tmpdir, cases[c].fname);
        snprintf(gen_cmd, sizeof(gen_cmd), cases[c].gen_fmt, ogg_path);

        if (system(gen_cmd) != 0) {
            continue;
        }
        snprintf(dec_cmd, sizeof(dec_cmd),
                 "ffmpeg -y -v error -c:a vorbis -i '%s' -f f32le '%s' >/dev/null 2>&1",
                 ogg_path, ref_path);
        CHECK(system(dec_cmd) == 0);

        size_t ogg_len = 0, ref_bytes = 0;
        uint8_t* ogg_data = slurp_file(ogg_path, &ogg_len);
        uint8_t* ref_raw = slurp_file(ref_path, &ref_bytes);
        CHECK(ogg_data && ref_raw && (ref_bytes % 4u) == 0);
        size_t ref_samples = ref_bytes / 4u;
        const float* ref_f32 = (const float*)ref_raw;

        /* Decode end-to-end F32 via vorbis.decoder */
        VorbisStreamInfo info;
        int32_t rc = rhn_vorbis_decode_ogg_f32(dec, ogg_data, ogg_len, pkt_scratch, 65536,
                                               pcm_f32, MAX_SAMPLES, &info);
        CHECK(rc == V_OK);
        CHECK(info.bytes_consumed == ogg_len);
        CHECK(info.channels == cases[c].exp_ch);
        CHECK(info.sample_rate == cases[c].exp_sr);
        CHECK(info.blocksize_0 >= 64u && info.blocksize_1 <= 8192u && info.blocksize_0 <= info.blocksize_1);
        CHECK(info.total_frames > 0 && info.packets_decoded >= 5);

        /* P2 #17 regression: vorbis_get_info must reflect EOS-trimmed total_frames */
        VorbisStreamInfo gi;
        CHECK(rhn_vorbis_get_info(dec, &gi) == V_OK);
        CHECK(gi.total_frames == info.total_frames);

        /* P2 #25: exact frame-count parity with ffmpeg reference (zero silent truncation!) */
        size_t our_samples = (size_t)info.total_frames * info.channels;
        CHECK(our_samples == ref_samples);
        CHECK(our_samples >= 10000);

        /* Vorbis I §4.3.9 outputs native Vorbis channel order (5.1: FL, FC, FR, RL, RR, LFE),
         * whereas ffmpeg -f f32le remaps 5.1 to SMPTE order (FL, FR, FC, LFE, RL, RR). */
        static const uint32_t kVorbis51ToSmpte[6] = { 0, 2, 1, 4, 5, 3 };
        double sum_sq = 0.0, dot = 0.0, n_o = 0.0, n_r = 0.0, max_d = 0.0;
        for (size_t f = 0; f < (size_t)info.total_frames; f++) {
            for (uint32_t ch = 0; ch < info.channels; ch++) {
                uint32_t rch = (info.channels == 6u) ? kVorbis51ToSmpte[ch] : ch;
                double a = (double)pcm_f32[f * info.channels + ch];
                double b = (double)ref_f32[f * info.channels + rch];
                double d = fabs(a - b);
                if (d > max_d) max_d = d;
                sum_sq += d * d;
                dot += a * b;
                n_o += a * a;
                n_r += b * b;
            }
        }
        double rms = sqrt(sum_sq / (double)our_samples);
        double corr = dot / (sqrt(n_o) * sqrt(n_r));
        printf("  [diff %s] frames=%llu ch=%u sr=%u pkts=%u rms=%.3e max=%.3e corr=%.8f\n",
               cases[c].label, (unsigned long long)info.total_frames, info.channels, info.sample_rate,
               info.packets_decoded, rms, max_d, corr);
        CHECK(rms < 1e-6);
        CHECK(corr > 0.999999);

        /* Also verify end-to-end PCM16 matches F32 to <= 1 LSB! */
        VorbisStreamInfo info16;
        CHECK(rhn_vorbis_decode_ogg_pcm16(dec, ogg_data, ogg_len, pkt_scratch, 65536,
                                          pcm_i16, MAX_SAMPLES, &info16) == V_OK);
        CHECK(info16.total_frames == info.total_frames && info16.channels == info.channels);
        CHECK(info16.bytes_consumed == ogg_len);
        double pcm16_sq = 0.0;
        for (size_t f = 0; f < (size_t)info.total_frames; f++) {
            for (uint32_t ch = 0; ch < info.channels; ch++) {
                uint32_t rch = (info.channels == 6u) ? kVorbis51ToSmpte[ch] : ch;
                double a = (double)pcm_i16[f * info.channels + ch] / 32768.0;
                double b = (double)ref_f32[f * info.channels + rch];
                double d = a - b;
                pcm16_sq += d * d;
            }
        }
        double pcm16_rms = sqrt(pcm16_sq / (double)our_samples);
        CHECK(pcm16_rms < 1e-4);

        /* Save mono_q4 and st_q8 for chaining & Appendix A.2 granule/nil-EOS/discard tests */
        if (c == 0) {
            saved_mono = (uint8_t*)malloc(ogg_len);
            saved_mono_pcm = (float*)malloc(our_samples * sizeof(float));
            CHECK(saved_mono && saved_mono_pcm);
            memcpy(saved_mono, ogg_data, ogg_len);
            memcpy(saved_mono_pcm, pcm_f32, our_samples * sizeof(float));
            saved_mono_len = ogg_len;
            saved_mono_frames = info.total_frames;

            /* Verify PROT_NONE guard-page prefix truncations on first real file (0 over-reads!) */
            long pgsz = sysconf(_SC_PAGESIZE);
            CHECK(pgsz > 0);
            uint8_t* region = (uint8_t*)mmap(NULL, (size_t)pgsz * 3u, PROT_READ | PROT_WRITE,
                                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            CHECK(region != MAP_FAILED);
            CHECK(mprotect(region + (size_t)pgsz * 2u, (size_t)pgsz, PROT_NONE) == 0);
            size_t cap_pref = ogg_len < (size_t)pgsz * 2u ? ogg_len : (size_t)pgsz * 2u;
            for (size_t pref = 0; pref <= cap_pref; pref += (pref < 512 ? 1 : 37)) {
                uint8_t* base = region + (size_t)pgsz * 2u - pref;
                if (pref > 0) memcpy(base, ogg_data, pref);
                VorbisStreamInfo ginfo;
                (void)rhn_vorbis_decode_ogg_f32(dec, base, pref, pkt_scratch, 65536, pcm_alt, MAX_SAMPLES, &ginfo);
            }
            CHECK(munmap(region, (size_t)pgsz * 3u) == 0);
            printf("PASS: vorbis.decoder PROT_NONE guard-page truncation (0 over-reads across %zu B)\n", cap_pref);
        }
        if (c == 2) {
            saved_stereo = (uint8_t*)malloc(ogg_len);
            saved_stereo_pcm = (float*)malloc(our_samples * sizeof(float));
            CHECK(saved_stereo && saved_stereo_pcm);
            memcpy(saved_stereo, ogg_data, ogg_len);
            memcpy(saved_stereo_pcm, pcm_f32, our_samples * sizeof(float));
            saved_stereo_len = ogg_len;
            saved_stereo_frames = info.total_frames;

            /* P1 #2, #3, #5 regressions on real multi-page stereo_48k_q8_chord! */
            uint8_t* mod_buf = (uint8_t*)malloc(ogg_len + 4096u);
            CHECK(mod_buf != NULL);

            /* 2a. Positive start (+1,000,000 broadcast capture) */
            size_t mlen = rewrite_ogg_pages(ogg_data, ogg_len, mod_buf, ogg_len + 4096u, 1000000LL, 0, 0, 0, 0);
            VorbisStreamInfo mi;
            CHECK(rhn_vorbis_decode_ogg_f32(dec, mod_buf, mlen, pkt_scratch, 65536, pcm_alt, MAX_SAMPLES, &mi) == V_OK);
            CHECK(mi.total_frames == info.total_frames);
            CHECK(memcmp(pcm_alt, pcm_f32, our_samples * sizeof(float)) == 0);
            CHECK(rhn_vorbis_decode_ogg_pcm16(dec, mod_buf, mlen, pkt_scratch, 65536, pcm_i16_alt, MAX_SAMPLES, &mi) == V_OK);
            CHECK(mi.total_frames == info.total_frames);
            CHECK(memcmp(pcm_i16_alt, pcm_i16, our_samples * sizeof(int16_t)) == 0);

            /* 2b. Negative start (-100 sample-accurate leading trim on non-EOS first audio page) */
            mlen = rewrite_ogg_pages(ogg_data, ogg_len, mod_buf, ogg_len + 4096u, -100LL, 0, 0, 0, 0);
            CHECK(rhn_vorbis_decode_ogg_f32(dec, mod_buf, mlen, pkt_scratch, 65536, pcm_alt, MAX_SAMPLES, &mi) == V_OK);
            CHECK(mi.total_frames == info.total_frames - 100ULL);
            CHECK(memcmp(pcm_alt, pcm_f32 + 100u * info.channels, (size_t)mi.total_frames * info.channels * sizeof(float)) == 0);
            CHECK(rhn_vorbis_decode_ogg_pcm16(dec, mod_buf, mlen, pkt_scratch, 65536, pcm_i16_alt, MAX_SAMPLES, &mi) == V_OK);
            CHECK(mi.total_frames == info.total_frames - 100ULL);
            CHECK(memcmp(pcm_i16_alt, pcm_i16 + 100u * info.channels, (size_t)mi.total_frames * info.channels * sizeof(int16_t)) == 0);

            /* 2c. Backdated EOS granule (0) -> trims at most last packet, never wipes whole stream */
            mlen = rewrite_ogg_pages(ogg_data, ogg_len, mod_buf, ogg_len + 4096u, 0LL, 1, 0, 0, 0);
            CHECK(rhn_vorbis_decode_ogg_f32(dec, mod_buf, mlen, pkt_scratch, 65536, pcm_alt, MAX_SAMPLES, &mi) == V_OK);
            CHECK(mi.total_frames > info.total_frames - 4096ULL && mi.total_frames <= info.total_frames);

            /* 3. Nil 0-segment EOS page carrying trimmed granule (normal_frames - 123) */
            mlen = rewrite_ogg_pages(ogg_data, ogg_len, mod_buf, ogg_len + 4096u, 0LL, 0, 1, info.total_frames - 123ULL, 0);
            CHECK(rhn_vorbis_decode_ogg_f32(dec, mod_buf, mlen, pkt_scratch, 65536, pcm_alt, MAX_SAMPLES, &mi) == V_OK);
            CHECK(mi.total_frames == info.total_frames - 123ULL);
            CHECK(memcmp(pcm_alt, pcm_f32, (size_t)mi.total_frames * info.channels * sizeof(float)) == 0);

            /* 5. Mid-stream undecodable 0-byte & packet_type=1 packets discarded cleanly (§4.3.1) */
            mlen = rewrite_ogg_pages(ogg_data, ogg_len, mod_buf, ogg_len + 4096u, 0LL, 0, 0, 0, 1);
            CHECK(rhn_vorbis_decode_ogg_f32(dec, mod_buf, mlen, pkt_scratch, 65536, pcm_alt, MAX_SAMPLES, &mi) == V_OK);
            CHECK(mi.total_frames == info.total_frames);
            CHECK(memcmp(pcm_alt, pcm_f32, our_samples * sizeof(float)) == 0);

            free(mod_buf);
            printf("PASS: vorbis.decoder Appendix A.2 positive/negative/backdated granule, nil EOS & §4.3.1 discard\n");
        }

        free(ogg_data);
        free(ref_raw);
        unlink(ogg_path);
        unlink(ref_path);
        ran_any = 1;
    }
    CHECK(ran_any == 1);

    /* P1 #4 regression: chained Ogg Vorbis streams (mono 44.1 kHz + stereo 48 kHz) */
    CHECK(saved_mono && saved_stereo);
    size_t chain_len = saved_mono_len + saved_stereo_len;
    uint8_t* chain = (uint8_t*)malloc(chain_len);
    CHECK(chain != NULL);
    memcpy(chain, saved_mono, saved_mono_len);
    memcpy(chain + saved_mono_len, saved_stereo, saved_stereo_len);

    VorbisStreamInfo ci0, ci1;
    CHECK(rhn_vorbis_decode_ogg_f32(dec, chain, chain_len, pkt_scratch, 65536, pcm_f32, MAX_SAMPLES, &ci0)
          == V_CHAINED_STREAM);
    CHECK(ci0.bytes_consumed == saved_mono_len);
    CHECK(ci0.channels == 1u && ci0.sample_rate == 44100u && ci0.total_frames == saved_mono_frames);
    CHECK(memcmp(pcm_f32, saved_mono_pcm, (size_t)saved_mono_frames * sizeof(float)) == 0);

    CHECK(rhn_vorbis_decode_ogg_f32(dec, chain + ci0.bytes_consumed, chain_len - ci0.bytes_consumed,
                                    pkt_scratch, 65536, pcm_f32, MAX_SAMPLES, &ci1) == V_OK);
    CHECK(ci1.bytes_consumed == saved_stereo_len);
    CHECK(ci1.channels == 2u && ci1.sample_rate == 48000u && ci1.total_frames == saved_stereo_frames);
    CHECK(memcmp(pcm_f32, saved_stereo_pcm, (size_t)saved_stereo_frames * 2u * sizeof(float)) == 0);

    /* Also verify PCM16 chaining */
    int16_t* chain_i16_ref = (int16_t*)malloc((size_t)(saved_mono_frames + saved_stereo_frames * 2u) * sizeof(int16_t));
    CHECK(chain_i16_ref != NULL);
    CHECK(rhn_vorbis_decode_ogg_pcm16(dec, chain, chain_len, pkt_scratch, 65536, pcm_i16, MAX_SAMPLES, &ci0)
          == V_CHAINED_STREAM);
    CHECK(ci0.bytes_consumed == saved_mono_len && ci0.total_frames == saved_mono_frames);
    memcpy(chain_i16_ref, pcm_i16, (size_t)saved_mono_frames * sizeof(int16_t));
    CHECK(rhn_vorbis_decode_ogg_pcm16(dec, chain + ci0.bytes_consumed, chain_len - ci0.bytes_consumed,
                                      pkt_scratch, 65536, pcm_i16, MAX_SAMPLES, &ci1) == V_OK);
    CHECK(ci1.bytes_consumed == saved_stereo_len && ci1.total_frames == saved_stereo_frames);
    memcpy(chain_i16_ref + saved_mono_frames, pcm_i16, (size_t)saved_stereo_frames * 2u * sizeof(int16_t));
    printf("PASS: vorbis.decoder chained Ogg Vorbis streams (mono 44.1kHz -> stereo 48kHz, f32 & pcm16)\n");

    /* Zero-alloc VorbisStreamDecoder bit-exact chunk streaming across 1B/17B/256B/4KiB chunks:
     * single-link mono, stereo, negative-start trim, nil-EOS trim, 2-link chained stream, PROT_NONE, & truncation! */
    VorbisStreamDecoder* vst = (VorbisStreamDecoder*)malloc(sizeof(VorbisStreamDecoder));
    CHECK(vst != NULL);
    size_t chain_total_samps = (size_t)saved_mono_frames + (size_t)saved_stereo_frames * 2u;
    float* chain_f32_ref = (float*)malloc(chain_total_samps * sizeof(float));
    CHECK(chain_f32_ref != NULL);
    memcpy(chain_f32_ref, saved_mono_pcm, (size_t)saved_mono_frames * sizeof(float));
    memcpy(chain_f32_ref + saved_mono_frames, saved_stereo_pcm, (size_t)saved_stereo_frames * 2u * sizeof(float));

    const size_t chunk_sizes[4] = { 1u, 17u, 256u, 4096u };
    for (int ci = 0; ci < 4; ci++) {
        uint32_t nlinks = 0;
        uint64_t lframes[4] = {0};
        uint32_t lsr[4] = {0}, lch[4] = {0};
        int use_guard = (ci == 1 || ci == 2) ? 1 : 0; /* guard-page every 17B & 256B chunk */
        size_t out_chunk_f = (ci == 0) ? 77u : ((ci == 1) ? 131u : 1024u);
        size_t got = stream_decode_all_f32(
            vst, pkt_scratch, 65536, chain, chain_len, chunk_sizes[ci], out_chunk_f, use_guard,
            pcm_alt, MAX_SAMPLES, &nlinks, lframes, lsr, lch);
        CHECK(nlinks == 2u);
        CHECK(got == chain_total_samps);
        CHECK(lframes[0] == saved_mono_frames && lsr[0] == 44100u && lch[0] == 1u);
        CHECK(lframes[1] == saved_stereo_frames && lsr[1] == 48000u && lch[1] == 2u);
        CHECK(memcmp(pcm_alt, chain_f32_ref, chain_total_samps * sizeof(float)) == 0);

        size_t got16 = stream_decode_all_pcm16(
            vst, pkt_scratch, 65536, chain, chain_len, chunk_sizes[ci], out_chunk_f,
            pcm_i16_alt, MAX_SAMPLES, &nlinks, lframes);
        CHECK(nlinks == 2u && got16 == chain_total_samps);
        CHECK(lframes[0] == saved_mono_frames && lframes[1] == saved_stereo_frames);
        CHECK(memcmp(pcm_i16_alt, chain_i16_ref, chain_total_samps * sizeof(int16_t)) == 0);
    }

    /* Streaming Appendix A.2 negative-start trim (-100) & nil-EOS trim (-123) at 17-byte chunks */
    {
        uint8_t* smod = (uint8_t*)malloc(saved_stereo_len + 4096u);
        CHECK(smod != NULL);
        size_t smlen = rewrite_ogg_pages(saved_stereo, saved_stereo_len, smod, saved_stereo_len + 4096u, -100LL, 0, 0, 0, 0);
        uint32_t nl = 0; uint64_t lf[4] = {0}; uint32_t lsr[4] = {0}, lch[4] = {0};
        size_t sg = stream_decode_all_f32(vst, pkt_scratch, 65536, smod, smlen, 17u, 257u, 0,
                                          pcm_alt, MAX_SAMPLES, &nl, lf, lsr, lch);
        CHECK(nl == 1u && lf[0] == saved_stereo_frames - 100ULL && sg == (size_t)lf[0] * 2u);
        CHECK(memcmp(pcm_alt, saved_stereo_pcm + 200u, sg * sizeof(float)) == 0);

        smlen = rewrite_ogg_pages(saved_stereo, saved_stereo_len, smod, saved_stereo_len + 4096u, 0LL, 0, 1, saved_stereo_frames - 123ULL, 0);
        sg = stream_decode_all_f32(vst, pkt_scratch, 65536, smod, smlen, 17u, 257u, 0,
                                   pcm_alt, MAX_SAMPLES, &nl, lf, lsr, lch);
        CHECK(nl == 1u && lf[0] == saved_stereo_frames - 123ULL && sg == (size_t)lf[0] * 2u);
        CHECK(memcmp(pcm_alt, saved_stereo_pcm, sg * sizeof(float)) == 0);

        /* Truncated mid-stream EOF rejection */
        CHECK(rhn_vorbis_stream_init(vst) == V_OK);
        size_t fed = 0, got_f = 0;
        CHECK(rhn_vorbis_stream_feed(vst, saved_mono, 120u, &fed) == V_OK && fed == 120u);
        CHECK(rhn_vorbis_stream_set_eof(vst) == V_OK);
        CHECK(rhn_vorbis_stream_next_pcm_f32(vst, pkt_scratch, 65536, pcm_alt, 1024, &got_f) == V_ERR_TRUNCATED);
        free(smod);
    }

    /* Multiplexed Ogg: Stream B has trailing non-BOS pages AFTER Vorbis EOS,
     * tested BOTH ending cleanly at EOF AND followed by chained Link 2 (one-shot & 17B streaming!) */
    {
        uint8_t* mux = (uint8_t*)malloc(saved_mono_len + saved_stereo_len + 2048u);
        CHECK(mux != NULL);
        size_t mpos = 0, mw = 0;
        const uint8_t b_bos[4] = { 'B', '0', '0', '0' };
        const uint8_t b_mid[4] = { 'B', '1', '1', '1' };
        const uint8_t b_eos[4] = { 'B', '2', '2', '2' };
        /* Copy mono Vorbis BOS page first, inject Stream B BOS, then rest of mono Vorbis pages,
         * then Stream B trailing non-BOS pages AFTER mono Vorbis EOS! */
        OggPageHeader ph0;
        CHECK(rhn_ogg_read_page(saved_mono, saved_mono_len, &ph0) == 0);
        memcpy(mux + mpos, saved_mono, ph0.total_len); mpos += ph0.total_len;
        CHECK(rhn_ogg_write_page(0, 0xBEEFu, 0, 0x02, 1, b_bos, 4, mux + mpos, 256, &mw) == 0); mpos += mw;
        memcpy(mux + mpos, saved_mono + ph0.total_len, saved_mono_len - ph0.total_len);
        mpos += saved_mono_len - ph0.total_len;
        CHECK(rhn_ogg_write_page(10, 0xBEEFu, 1, 0x00, 1, b_mid, 4, mux + mpos, 256, &mw) == 0); mpos += mw;
        CHECK(rhn_ogg_write_page(20, 0xBEEFu, 2, 0x04, 1, b_eos, 4, mux + mpos, 256, &mw) == 0); mpos += mw;
        size_t mux_only_len = mpos;
        memcpy(mux + mpos, saved_stereo, saved_stereo_len); mpos += saved_stereo_len;

        /* (a) Multiplexed single-link -> clean EOF (both one-shot & 17B streaming, zero error!) */
        VorbisStreamInfo mi;
        CHECK(rhn_vorbis_decode_ogg_f32(dec, mux, mux_only_len, pkt_scratch, 65536, pcm_alt, MAX_SAMPLES, &mi) == V_OK);
        CHECK(mi.bytes_consumed == mux_only_len && mi.total_frames == saved_mono_frames);
        CHECK(memcmp(pcm_alt, saved_mono_pcm, (size_t)saved_mono_frames * sizeof(float)) == 0);

        uint32_t nl = 0; uint64_t lf[4] = {0}; uint32_t lsr[4] = {0}, lch[4] = {0};
        size_t sg = stream_decode_all_f32(vst, pkt_scratch, 65536, mux, mux_only_len, 17u, 257u, 0,
                                          pcm_alt, MAX_SAMPLES, &nl, lf, lsr, lch);
        CHECK(nl == 1u && lf[0] == saved_mono_frames && sg == (size_t)saved_mono_frames);
        CHECK(memcmp(pcm_alt, saved_mono_pcm, sg * sizeof(float)) == 0);

        /* (b) Multiplexed Link 1 + trailing Stream B non-BOS + Link 2 stereo -> exact 2 links! */
        CHECK(rhn_vorbis_decode_ogg_f32(dec, mux, mpos, pkt_scratch, 65536, pcm_alt, MAX_SAMPLES, &mi)
              == V_CHAINED_STREAM);
        CHECK(mi.bytes_consumed == mux_only_len && mi.total_frames == saved_mono_frames);
        sg = stream_decode_all_f32(vst, pkt_scratch, 65536, mux, mpos, 17u, 257u, 0,
                                   pcm_alt, MAX_SAMPLES, &nl, lf, lsr, lch);
        CHECK(nl == 2u && lf[0] == saved_mono_frames && lf[1] == saved_stereo_frames);
        CHECK(lsr[0] == 44100u && lch[0] == 1u && lsr[1] == 48000u && lch[1] == 2u);
        CHECK(memcmp(pcm_alt, chain_f32_ref, chain_total_samps * sizeof(float)) == 0);
        free(mux);
    }

    /* Long first audio page (>= 150 long-block packets on Page 1,
     * exceeding VORBIS_STREAM_PEND_SAMPLES / ch!) for stereo (ch=2) AND 5.1 (ch=6),
     * testing BOTH positive (+1,000,000) AND negative (-500 & -140,000) start offsets + EOS trim! */
    {
        const uint8_t test_chs[2] = { 2u, 6u };
        const int64_t test_offsets[3] = { 1000000LL, -500LL, -140000LL };
        const size_t MAX_LONG_SAMPS = 1200000u;
        float* lp_ref = (float*)malloc(MAX_LONG_SAMPS * sizeof(float));
        float* lp_str = (float*)malloc(MAX_LONG_SAMPS * sizeof(float));
        uint8_t* lp_ogg = (uint8_t*)malloc(65536u);
        CHECK(lp_ref && lp_str && lp_ogg);

        for (int ci = 0; ci < 2; ci++) {
            uint8_t ch = test_chs[ci];
            uint8_t ident[30], comment[32], setup[256];
            make_ident_pkt(ident, ch, 48000, 11, 11); /* bs0=bs1=2048 -> 1024 frames/packet */
            size_t com_len = make_comment_pkt(comment, sizeof(comment));

            BitWriter bw;
            bw_init(&bw, setup, sizeof(setup));
            bw_write(&bw, 5, 8);
            for (int k = 0; k < 6; k++) bw_write(&bw, (uint8_t)"vorbis"[k], 8);
            bw_write(&bw, 1, 8); /* 2 codebooks: CB 0 classbook, CB 1 residue VQ */
            /* CB 0: dim=1, entries=2, [1,1], lookup_type=0 */
            bw_write(&bw, 0x564342u, 24);
            bw_write(&bw, 1, 16); bw_write(&bw, 2, 24);
            bw_write(&bw, 0, 1); bw_write(&bw, 0, 1);
            bw_write(&bw, 0, 5); bw_write(&bw, 0, 5); bw_write(&bw, 0, 4);
            /* CB 1: dim=1, entries=2, [1,1], lookup_type=1 -> sym0=-1.0, sym1=+1.0 */
            bw_write(&bw, 0x564342u, 24);
            bw_write(&bw, 1, 16); bw_write(&bw, 2, 24);
            bw_write(&bw, 0, 1); bw_write(&bw, 0, 1);
            bw_write(&bw, 0, 5); bw_write(&bw, 0, 5); bw_write(&bw, 1, 4);
            bw_write(&bw, pack_vorbis_f32_int(-1), 32);
            bw_write(&bw, pack_vorbis_f32_int(2), 32);
            bw_write(&bw, 0, 4); bw_write(&bw, 0, 1);
            bw_write(&bw, 0, 1); bw_write(&bw, 1, 1);
            bw_write(&bw, 0, 6); bw_write(&bw, 0, 16); /* time */
            bw_write(&bw, 0, 6); bw_write(&bw, 1, 16); /* Floor 1: 0 partitions */
            bw_write(&bw, 0, 5); bw_write(&bw, 0, 2); bw_write(&bw, 8, 4);
            bw_write(&bw, 0, 6); bw_write(&bw, 1, 16); /* Residue 1: begin=0, end=2, part_size=2 */
            bw_write(&bw, 0, 24); bw_write(&bw, 2, 24); bw_write(&bw, 1, 24);
            bw_write(&bw, 0, 6); bw_write(&bw, 0, 8); bw_write(&bw, 1, 3); bw_write(&bw, 0, 1); bw_write(&bw, 1, 8);
            bw_write(&bw, 0, 6); bw_write(&bw, 0, 16); /* Mapping 0 */
            bw_write(&bw, 0, 1); bw_write(&bw, 0, 1); bw_write(&bw, 0, 2);
            bw_write(&bw, 0, 8); bw_write(&bw, 0, 8); bw_write(&bw, 0, 8);
            bw_write(&bw, 0, 6); bw_write(&bw, 0, 1); /* Mode 0: blockflag=0 (bs0=2048) */
            bw_write(&bw, 0, 16); bw_write(&bw, 0, 16); bw_write(&bw, 0, 8);
            bw_write(&bw, 1, 1);
            size_t setup_len = bw_bytes(&bw);

            /* 151 distinct non-zero audio packets on Page 1 -> 150 * 1024 = 153,600 frames on Page 1
             * (> 131,072 stereo & > 43,690 5.1!), plus 3 audio packets on Page 2 (EOS) with 300-frame EOS trim! */
            const int P1_PKTS = 151;
            const int P2_PKTS = 3;
            uint8_t p1_lac[151], p1_pay[151 * 24];
            size_t p1_off = 0;
            for (int k = 0; k < P1_PKTS; k++) {
                BitWriter pb;
                bw_init(&pb, p1_pay + p1_off, 24);
                bw_write(&pb, 0, 1); /* packet_type = 0 */
                for (int c = 0; c < ch; c++) {
                    bw_write(&pb, 1, 1); /* floor nonzero */
                    bw_write(&pb, (uint32_t)(180 + ((k * 7 + c * 11) % 60)), 8); /* y0 */
                    bw_write(&pb, (uint32_t)(180 + ((k * 13 + c * 5) % 60)), 8); /* y1 */
                }
                for (int c = 0; c < ch; c++) bw_write(&pb, 0, 1); /* class = 0 */
                for (int c = 0; c < ch; c++) {
                    bw_write(&pb, (uint32_t)((k + c) & 1), 1);
                    bw_write(&pb, (uint32_t)(((k >> 1) + c) & 1), 1);
                }
                size_t pb_len = bw_bytes(&pb);
                p1_lac[k] = (uint8_t)pb_len;
                p1_off += pb_len;
            }
            uint8_t p2_lac[3], p2_pay[3 * 24];
            size_t p2_off = 0;
            for (int k = 0; k < P2_PKTS; k++) {
                BitWriter pb;
                bw_init(&pb, p2_pay + p2_off, 24);
                bw_write(&pb, 0, 1);
                for (int c = 0; c < ch; c++) {
                    bw_write(&pb, 1, 1);
                    bw_write(&pb, (uint32_t)(210 + k * 5 + c), 8);
                    bw_write(&pb, (uint32_t)(190 + k * 7 + c), 8);
                }
                for (int c = 0; c < ch; c++) bw_write(&pb, 0, 1);
                for (int c = 0; c < ch; c++) { bw_write(&pb, (uint32_t)(k & 1), 1); bw_write(&pb, 1, 1); }
                size_t pb_len = bw_bytes(&pb);
                p2_lac[k] = (uint8_t)pb_len;
                p2_off += pb_len;
            }
            const int64_t p1_frames = (int64_t)(P1_PKTS - 1) * 1024LL; /* 153,600 */
            const int64_t total_raw = (int64_t)(P1_PKTS + P2_PKTS - 1) * 1024LL; /* 156,672 */

            for (int oi = 0; oi < 3; oi++) {
                int64_t off = test_offsets[oi];
                uint64_t g1 = (uint64_t)(p1_frames + off);
                /* End trim of 300 frames on EOS page! */
                uint64_t g2 = (uint64_t)(total_raw + off - 300LL);
                size_t lpos = 0, lw = 0;
                CHECK(rhn_ogg_write_page(0, 0xA200u + (uint32_t)ci, 0, 0x02, 1, ident, 30, lp_ogg + lpos, 65536 - lpos, &lw) == 0); lpos += lw;
                CHECK(rhn_ogg_write_page(0, 0xA200u + (uint32_t)ci, 1, 0x00, 1, comment, com_len, lp_ogg + lpos, 65536 - lpos, &lw) == 0); lpos += lw;
                CHECK(rhn_ogg_write_page(0, 0xA200u + (uint32_t)ci, 2, 0x00, 1, setup, setup_len, lp_ogg + lpos, 65536 - lpos, &lw) == 0); lpos += lw;
                CHECK(rhn_ogg_write_page_segments(g1, 0xA200u + (uint32_t)ci, 3, 0x00, p1_lac, P1_PKTS, p1_pay, p1_off, lp_ogg + lpos, 65536 - lpos, &lw) == 0); lpos += lw;
                CHECK(rhn_ogg_write_page_segments(g2, 0xA200u + (uint32_t)ci, 4, 0x04, p2_lac, P2_PKTS, p2_pay, p2_off, lp_ogg + lpos, 65536 - lpos, &lw) == 0); lpos += lw;

                VorbisStreamInfo oinfo;
                CHECK(rhn_vorbis_decode_ogg_f32(dec, lp_ogg, lpos, pkt_scratch, 65536, lp_ref, MAX_LONG_SAMPS, &oinfo) == V_OK);
                uint64_t exp_frames = (off < 0) ? (uint64_t)(total_raw + off - 300LL) : (uint64_t)(total_raw - 300LL);
                CHECK(oinfo.total_frames == exp_frames);
                /* Confirm signal is genuinely non-zero so memcmp proves exact sample alignment! */
                double lp_energy = 0.0;
                for (size_t s = 0; s < (size_t)oinfo.total_frames * ch; s++) lp_energy += (double)lp_ref[s] * lp_ref[s];
                CHECK(lp_energy > 1.0);

                uint32_t nl = 0; uint64_t lf[4] = {0}; uint32_t lsr[4] = {0}, lch[4] = {0};
                size_t sg = stream_decode_all_f32(vst, pkt_scratch, 65536, lp_ogg, lpos, 256u, 512u, 0,
                                                  lp_str, MAX_LONG_SAMPS, &nl, lf, lsr, lch);
                CHECK(nl == 1u && lf[0] == oinfo.total_frames && sg == (size_t)oinfo.total_frames * ch);
                CHECK(memcmp(lp_str, lp_ref, sg * sizeof(float)) == 0);
            }
        }
        free(lp_ref); free(lp_str); free(lp_ogg);
    }

    /* --checked-exports C ABI checks for rhn_vorbis_stream_* */
    {
        int32_t res = 0;
        size_t out_n = 0;
        VorbisStreamInfo sinfo;
        CHECK(rhn_vorbis_stream_init_checked(NULL, &res) == RHENIUM_CHECKED_ERR_NULL_POINTER);
        CHECK(rhn_vorbis_stream_init_checked(vst, &res) == RHENIUM_CHECKED_OK && res == V_OK);
        CHECK(rhn_vorbis_stream_feed_checked(vst, NULL, 16, &out_n, &res) == RHENIUM_CHECKED_ERR_NULL_POINTER);
        CHECK(rhn_vorbis_stream_get_info_checked(vst, NULL, &res) == RHENIUM_CHECKED_ERR_NULL_POINTER);
        CHECK(rhn_vorbis_stream_next_pcm_f32_checked(vst, NULL, 64, pcm_alt, 64, &out_n, &res)
              == RHENIUM_CHECKED_ERR_NULL_POINTER);
        CHECK(rhn_vorbis_stream_next_pcm_f32_checked(vst, pkt_scratch, 64, (float*)pkt_scratch, 16, &out_n, &res)
              == RHENIUM_CHECKED_ERR_OVERLAP);
        CHECK(rhn_vorbis_stream_get_info_checked(vst, &sinfo, &res) == RHENIUM_CHECKED_OK && res == V_NEED_MORE_DATA);
    }
    free(chain_f32_ref);
    free(chain_i16_ref);
    free(vst);
    printf("PASS: vorbis.decoder VorbisStreamDecoder chunk streaming (1B/17B/256B/4KiB, chained f32+pcm16, A.2 trims, PROT_NONE, checked-exports)\n");

    free(chain);
    free(saved_mono); free(saved_mono_pcm);
    free(saved_stereo); free(saved_stereo_pcm);
    free(pkt_scratch);
    free(pcm_f32);
    free(pcm_alt);
    free(pcm_i16);
    free(pcm_i16_alt);
    rmdir(tmpdir);
    printf("PASS: vorbis.decoder real ffmpeg differential audio tests (mono/stereo/5.1, 44.1/48kHz, q1/q4/q6/q8, transients)\n");
}

static size_t stream_decode_all_f32(
    VorbisStreamDecoder* st,
    uint8_t* pkt_scratch,
    size_t pkt_cap,
    const uint8_t* ogg_data,
    size_t ogg_len,
    size_t chunk_sz,
    size_t out_chunk_frames,
    int use_guard_page,
    float* out_pcm,
    size_t out_cap_samples,
    uint32_t* out_links,
    uint64_t link_frames_out[4],
    uint32_t link_sr_out[4],
    uint32_t link_ch_out[4]
) {
    CHECK(rhn_vorbis_stream_init(st) == V_OK);
    VorbisStreamInfo pre_info;
    CHECK(rhn_vorbis_stream_get_info(st, &pre_info) == V_NEED_MORE_DATA);

    uint8_t* guard_region = NULL;
    size_t pgsz = 0;
    if (use_guard_page) {
        long p = sysconf(_SC_PAGESIZE);
        CHECK(p > 0);
        pgsz = (size_t)p;
        guard_region = (uint8_t*)mmap(NULL, pgsz * 2u, PROT_READ | PROT_WRITE,
                                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        CHECK(guard_region != MAP_FAILED);
        CHECK(mprotect(guard_region + pgsz, pgsz, PROT_NONE) == 0);
    }

    size_t total_samples = 0;
    uint32_t cur_link = 0;
    int tested_small_out = 0;
    uint64_t cur_link_frames = 0;
    uint32_t cur_ch = 0, cur_sr = 0;

    for (size_t off = 0; off < ogg_len; ) {
        size_t take = ogg_len - off;
        if (take > chunk_sz) take = chunk_sz;
        const uint8_t* src_ptr = ogg_data + off;
        if (use_guard_page && take <= pgsz) {
            uint8_t* aligned = guard_region + pgsz - take;
            memcpy(aligned, src_ptr, take);
            src_ptr = aligned;
        }
        size_t consumed = 0;
        CHECK(rhn_vorbis_stream_feed(st, src_ptr, take, &consumed) == V_OK);
        CHECK(consumed <= take);
        off += consumed;

        for (;;) {
            if (!tested_small_out && cur_ch > 0) {
                /* Verify ERR_OUTPUT_TOO_SMALL does not drop frames */
                size_t zf = 99;
                float tiny[1] = {0.0f};
                int32_t s_rc = rhn_vorbis_stream_next_pcm_f32(st, pkt_scratch, pkt_cap, tiny, 0, &zf);
                if (s_rc == V_ERR_OUTPUT_TOO_SMALL) {
                    CHECK(zf == 0);
                    tested_small_out = 1;
                } else if (s_rc == V_NEED_MORE_DATA) {
                    break;
                } else if (s_rc == V_CHAINED_STREAM) {
                    CHECK(cur_link < 4u);
                    link_frames_out[cur_link] = cur_link_frames;
                    link_sr_out[cur_link] = cur_sr;
                    link_ch_out[cur_link] = cur_ch;
                    cur_link++;
                    cur_link_frames = 0;
                    cur_ch = 0; cur_sr = 0;
                    continue;
                } else {
                    CHECK(0 && "unexpected small-out rc");
                }
            }
            size_t cap_samps = out_cap_samples - total_samples;
            size_t req_samps = (cur_ch > 0 && out_chunk_frames * cur_ch < cap_samps)
                                   ? (out_chunk_frames * cur_ch)
                                   : (out_chunk_frames * 8u < cap_samps ? out_chunk_frames * 8u : cap_samps);
            size_t got_frames = 0;
            int32_t rc = rhn_vorbis_stream_next_pcm_f32(
                st, pkt_scratch, pkt_cap, out_pcm + total_samples, req_samps, &got_frames);
            if (rc == V_OK) {
                CHECK(got_frames > 0);
                VorbisStreamInfo gi;
                CHECK(rhn_vorbis_stream_get_info(st, &gi) == V_OK);
                cur_ch = gi.channels;
                cur_sr = gi.sample_rate;
                cur_link_frames += got_frames;
                CHECK(gi.total_frames == cur_link_frames);
                total_samples += got_frames * cur_ch;
                continue;
            }
            if (rc == V_CHAINED_STREAM) {
                CHECK(got_frames == 0);
                CHECK(cur_link < 4u);
                link_frames_out[cur_link] = cur_link_frames;
                link_sr_out[cur_link] = cur_sr;
                link_ch_out[cur_link] = cur_ch;
                cur_link++;
                cur_link_frames = 0;
                cur_ch = 0; cur_sr = 0;
                continue;
            }
            CHECK(rc == V_NEED_MORE_DATA);
            break;
        }
        /* Must make forward progress when buffer was full */
        CHECK(consumed > 0 || off < ogg_len);
    }

    CHECK(rhn_vorbis_stream_set_eof(st) == V_OK);
    for (;;) {
        size_t cap_samps = out_cap_samples - total_samples;
        size_t req_samps = (cur_ch > 0 && out_chunk_frames * cur_ch < cap_samps)
                               ? (out_chunk_frames * cur_ch)
                               : (out_chunk_frames * 8u < cap_samps ? out_chunk_frames * 8u : cap_samps);
        size_t got_frames = 0;
        int32_t rc = rhn_vorbis_stream_next_pcm_f32(
            st, pkt_scratch, pkt_cap, out_pcm + total_samples, req_samps, &got_frames);
        if (rc == V_OK) {
            CHECK(got_frames > 0);
            VorbisStreamInfo gi;
            CHECK(rhn_vorbis_stream_get_info(st, &gi) == V_OK);
            cur_ch = gi.channels;
            cur_sr = gi.sample_rate;
            cur_link_frames += got_frames;
            CHECK(gi.total_frames == cur_link_frames);
            total_samples += got_frames * cur_ch;
            continue;
        }
        if (rc == V_CHAINED_STREAM) {
            CHECK(got_frames == 0);
            CHECK(cur_link < 4u);
            link_frames_out[cur_link] = cur_link_frames;
            link_sr_out[cur_link] = cur_sr;
            link_ch_out[cur_link] = cur_ch;
            cur_link++;
            cur_link_frames = 0;
            cur_ch = 0; cur_sr = 0;
            continue;
        }
        CHECK(rc == V_EOF);
        CHECK(cur_link < 4u);
        link_frames_out[cur_link] = cur_link_frames;
        link_sr_out[cur_link] = cur_sr;
        link_ch_out[cur_link] = cur_ch;
        cur_link++;
        break;
    }

    if (guard_region) {
        CHECK(munmap(guard_region, pgsz * 2u) == 0);
    }
    *out_links = cur_link;
    return total_samples;
}

static size_t stream_decode_all_pcm16(
    VorbisStreamDecoder* st,
    uint8_t* pkt_scratch,
    size_t pkt_cap,
    const uint8_t* ogg_data,
    size_t ogg_len,
    size_t chunk_sz,
    size_t out_chunk_frames,
    int16_t* out_pcm,
    size_t out_cap_samples,
    uint32_t* out_links,
    uint64_t link_frames_out[4]
) {
    CHECK(rhn_vorbis_stream_init(st) == V_OK);
    size_t total_samples = 0;
    uint32_t cur_link = 0;
    uint64_t cur_link_frames = 0;
    uint32_t cur_ch = 0;

    for (size_t off = 0; off < ogg_len; ) {
        size_t take = ogg_len - off;
        if (take > chunk_sz) take = chunk_sz;
        size_t consumed = 0;
        CHECK(rhn_vorbis_stream_feed(st, ogg_data + off, take, &consumed) == V_OK);
        off += consumed;
        for (;;) {
            size_t cap_samps = out_cap_samples - total_samples;
            size_t req_samps = (cur_ch > 0 && out_chunk_frames * cur_ch < cap_samps)
                                   ? (out_chunk_frames * cur_ch)
                                   : (out_chunk_frames * 8u < cap_samps ? out_chunk_frames * 8u : cap_samps);
            size_t got_frames = 0;
            int32_t rc = rhn_vorbis_stream_next_pcm_pcm16(
                st, pkt_scratch, pkt_cap, out_pcm + total_samples, req_samps, &got_frames);
            if (rc == V_OK) {
                VorbisStreamInfo gi;
                CHECK(rhn_vorbis_stream_get_info(st, &gi) == V_OK);
                cur_ch = gi.channels;
                cur_link_frames += got_frames;
                total_samples += got_frames * cur_ch;
                continue;
            }
            if (rc == V_CHAINED_STREAM) {
                CHECK(cur_link < 4u);
                link_frames_out[cur_link++] = cur_link_frames;
                cur_link_frames = 0;
                cur_ch = 0;
                continue;
            }
            CHECK(rc == V_NEED_MORE_DATA);
            break;
        }
    }
    CHECK(rhn_vorbis_stream_set_eof(st) == V_OK);
    for (;;) {
        size_t cap_samps = out_cap_samples - total_samples;
        size_t req_samps = (cur_ch > 0 && out_chunk_frames * cur_ch < cap_samps)
                               ? (out_chunk_frames * cur_ch)
                               : (out_chunk_frames * 8u < cap_samps ? out_chunk_frames * 8u : cap_samps);
        size_t got_frames = 0;
        int32_t rc = rhn_vorbis_stream_next_pcm_pcm16(
            st, pkt_scratch, pkt_cap, out_pcm + total_samples, req_samps, &got_frames);
        if (rc == V_OK) {
            VorbisStreamInfo gi;
            CHECK(rhn_vorbis_stream_get_info(st, &gi) == V_OK);
            cur_ch = gi.channels;
            cur_link_frames += got_frames;
            total_samples += got_frames * cur_ch;
            continue;
        }
        if (rc == V_CHAINED_STREAM) {
            CHECK(cur_link < 4u);
            link_frames_out[cur_link++] = cur_link_frames;
            cur_link_frames = 0;
            cur_ch = 0;
            continue;
        }
        CHECK(rc == V_EOF);
        CHECK(cur_link < 4u);
        link_frames_out[cur_link++] = cur_link_frames;
        break;
    }
    *out_links = cur_link;
    return total_samples;
}

/* =========================================================================
 * 1b. Real Vorbis I §6.2 Floor 0 Differential Suite (vs ffmpeg -c:a vorbis)
 * ========================================================================= */
static uint32_t pack_vorbis_f32_dbl(double x) {
    if (x == 0.0) return 0u;
    uint32_t sign = (x < 0.0) ? 0x80000000u : 0u;
    double ax = fabs(x);
    int e = 0;
    double m = frexp(ax, &e);
    uint32_t mant = (uint32_t)llround(m * (double)(1u << 20));
    int exp_unbiased = e - 20;
    if (mant >= (1u << 21)) { mant >>= 1; exp_unbiased++; }
    return sign | ((uint32_t)(exp_unbiased + 788) << 21) | (mant & 0x1fffffu);
}

static size_t build_floor0_ogg(
    uint8_t* ogg_out,
    size_t ogg_cap,
    uint8_t channels,
    int order,
    int rate,
    int bms,
    int amp_bits,
    int amp_off,
    int num_books,
    int seq_p,
    uint32_t amp_val,
    int book_sel
) {
    uint8_t ident[30], comment[32], setup[2048], aud[256];
    make_ident_pkt(ident, channels, (uint32_t)rate, 6, 8); /* bs0=64, bs1=256 */
    size_t com_len = make_comment_pkt(comment, sizeof(comment));

    BitWriter bw;
    bw_init(&bw, setup, sizeof(setup));
    bw_write(&bw, 5, 8);
    for (int i = 0; i < 6; i++) bw_write(&bw, (uint8_t)"vorbis"[i], 8);
    bw_write(&bw, 2, 8); /* 3 codebooks: CB0 floor0 LSP VQ, CB1 classbook, CB2 residue VQ */

    /* CB 0: Floor 0 LSP VQ dim=2, entries=4, len=2, lookup_type=1, min=0.25, delta=0.25, mults={1,3} */
    bw_write(&bw, 0x564342u, 24);
    bw_write(&bw, 2, 16); bw_write(&bw, 4, 24);
    bw_write(&bw, 0, 1); bw_write(&bw, 0, 1);
    for (int i = 0; i < 4; i++) bw_write(&bw, 1, 5); /* len=2 */
    bw_write(&bw, 1, 4); /* lookup_type=1 */
    bw_write(&bw, pack_vorbis_f32_dbl(0.25), 32);
    bw_write(&bw, pack_vorbis_f32_dbl(0.25), 32);
    bw_write(&bw, 3, 4); /* value_bits=4 */
    bw_write(&bw, (uint32_t)seq_p, 1);
    bw_write(&bw, 1, 4); bw_write(&bw, 3, 4);

    /* CB 1: scalar classbook dim=1, entries=2, [1,1], lookup_type=0 */
    bw_write(&bw, 0x564342u, 24);
    bw_write(&bw, 1, 16); bw_write(&bw, 2, 24);
    bw_write(&bw, 0, 1); bw_write(&bw, 0, 1);
    bw_write(&bw, 0, 5); bw_write(&bw, 0, 5);
    bw_write(&bw, 0, 4);

    /* CB 2: residue VQ dim=2, entries=4, len=2, lookup_type=1, min=-0.5, delta=0.5, mults={0,3} */
    bw_write(&bw, 0x564342u, 24);
    bw_write(&bw, 2, 16); bw_write(&bw, 4, 24);
    bw_write(&bw, 0, 1); bw_write(&bw, 0, 1);
    for (int i = 0; i < 4; i++) bw_write(&bw, 1, 5);
    bw_write(&bw, 1, 4);
    bw_write(&bw, pack_vorbis_f32_dbl(-0.5), 32);
    bw_write(&bw, pack_vorbis_f32_dbl(0.5), 32);
    bw_write(&bw, 2, 4); /* value_bits=3 */
    bw_write(&bw, 0, 1);
    bw_write(&bw, 0, 3); bw_write(&bw, 3, 3);

    /* Time: 1 entry = 0 */
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 16);

    /* Floor 0 */
    bw_write(&bw, 0, 6);
    bw_write(&bw, 0, 16); /* floor_type = 0 */
    bw_write(&bw, (uint32_t)order, 8);
    bw_write(&bw, (uint32_t)rate, 16);
    bw_write(&bw, (uint32_t)bms, 16);
    bw_write(&bw, (uint32_t)amp_bits, 6);
    bw_write(&bw, (uint32_t)amp_off, 8);
    bw_write(&bw, (uint32_t)(num_books - 1), 4);
    for (int i = 0; i < num_books; i++) bw_write(&bw, 0, 8); /* all map to CB 0 */

    /* Residue 1: begin=0, end=32, part_size=4, cls=1, cbook=1, cascade=1, stage0=CB2 */
    bw_write(&bw, 0, 6);
    bw_write(&bw, 1, 16);
    bw_write(&bw, 0, 24); bw_write(&bw, 32, 24); bw_write(&bw, 3, 24);
    bw_write(&bw, 0, 6); bw_write(&bw, 1, 8);
    bw_write(&bw, 1, 3); bw_write(&bw, 0, 1); bw_write(&bw, 2, 8);

    /* Mapping 0 */
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 16);
    bw_write(&bw, 0, 1); bw_write(&bw, 0, 1); bw_write(&bw, 0, 2);
    bw_write(&bw, 0, 8); bw_write(&bw, 0, 8); bw_write(&bw, 0, 8);

    /* Mode 0 */
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 1);
    bw_write(&bw, 0, 16); bw_write(&bw, 0, 16); bw_write(&bw, 0, 8);
    bw_write(&bw, 1, 1);
    size_t setup_len = bw_bytes(&bw);

    /* Audio packet: mode 0, per-channel Floor 0 amp + book_sel + LSP symbols, Residue 1 */
    bw_init(&bw, aud, sizeof(aud));
    bw_write(&bw, 0, 1); /* packet_type = 0 */
    int nb_bits = 0, t = num_books;
    while (t > 0) { nb_bits++; t >>= 1; }
    int nvecs = (order + 1) / 2;
    for (int ch = 0; ch < channels; ch++) {
        bw_write(&bw, amp_val, amp_bits);
        bw_write(&bw, (uint32_t)book_sel, nb_bits);
        for (int v = 0; v < nvecs; v++) {
            uint32_t sym = (uint32_t)((v + ch) & 3);
            bw_write(&bw, (sym >> 1) & 1u, 1);
            bw_write(&bw, sym & 1u, 1);
        }
    }
    /* Residue 1: 8 partitions * channels: class=0, 2 vectors of dim 2 per partition */
    for (int part = 0; part < 8; part++) {
        for (int ch = 0; ch < channels; ch++) {
            bw_write(&bw, 0, 1); /* class = 0 */
        }
        for (int ch = 0; ch < channels; ch++) {
            uint32_t s0 = (uint32_t)((part + ch) & 3);
            uint32_t s1 = (uint32_t)((part + ch + 1) & 3);
            bw_write(&bw, (s0 >> 1) & 1u, 1); bw_write(&bw, s0 & 1u, 1);
            bw_write(&bw, (s1 >> 1) & 1u, 1); bw_write(&bw, s1 & 1u, 1);
        }
    }
    size_t aud_len = bw_bytes(&bw);

    size_t pos = 0, w = 0;
    CHECK(rhn_ogg_write_page(0, 0xF001u, 0, 0x02, 1, ident, 30, ogg_out + pos, ogg_cap - pos, &w) == 0);
    pos += w;
    CHECK(rhn_ogg_write_page(0, 0xF001u, 1, 0x00, 1, comment, com_len, ogg_out + pos, ogg_cap - pos, &w) == 0);
    pos += w;
    CHECK(rhn_ogg_write_page(0, 0xF001u, 2, 0x00, 1, setup, setup_len, ogg_out + pos, ogg_cap - pos, &w) == 0);
    pos += w;
    /* 3 audio packets -> 2*32 = 64 output frames */
    CHECK(rhn_ogg_write_page(0, 0xF001u, 3, 0x00, 1, aud, aud_len, ogg_out + pos, ogg_cap - pos, &w) == 0);
    pos += w;
    CHECK(rhn_ogg_write_page(32, 0xF001u, 4, 0x00, 1, aud, aud_len, ogg_out + pos, ogg_cap - pos, &w) == 0);
    pos += w;
    CHECK(rhn_ogg_write_page(64, 0xF001u, 5, 0x04, 1, aud, aud_len, ogg_out + pos, ogg_cap - pos, &w) == 0);
    pos += w;
    return pos;
}

static void test_floor0_differential_suite(VorbisDecoder* dec, VorbisStreamDecoder* st) {
    char tmpdir[] = "/tmp/rhn_vorbis_f0_XXXXXX";
    CHECK(mkdtemp(tmpdir) != NULL);

    struct F0Case {
        const char* name;
        uint8_t channels;
        int order, rate, bms, amp_bits, amp_off, num_books, seq_p;
        uint32_t amp;
        int book_sel;
        double rel_tol;
    } cases[] = {
        { "f0_even4_mono",   1, 4, 44100, 128, 8, 115, 1, 0,  60, 0, 2e-6 },
        { "f0_odd5_mono",    1, 5, 48000, 128, 8, 115, 2, 0,  60, 1, 2e-6 },
        { "f0_seqp_mono",    1, 4, 44100, 128, 8, 115, 1, 1,  40, 0, 2e-6 },
        { "f0_ord2_mono",    1, 2, 48000, 256, 7, 100, 3, 0,  50, 2, 2e-6 },
        { "f0_even4_stereo", 2, 4, 48000, 128, 8, 115, 2, 0,  60, 1, 2e-6 },
    };

    uint8_t* ogg_buf = (uint8_t*)malloc(16384);
    uint8_t* pkt_scratch = (uint8_t*)malloc(65536);
    float* pcm_rhn = (float*)malloc(4096 * sizeof(float));
    float* pcm_stream = (float*)malloc(4096 * sizeof(float));
    int16_t* pcm_i16 = (int16_t*)malloc(4096 * sizeof(int16_t));
    int16_t* pcm_i16_s = (int16_t*)malloc(4096 * sizeof(int16_t));
    CHECK(ogg_buf && pkt_scratch && pcm_rhn && pcm_stream && pcm_i16 && pcm_i16_s);

    for (size_t ci = 0; ci < sizeof(cases) / sizeof(cases[0]); ci++) {
        size_t olen = build_floor0_ogg(
            ogg_buf, 16384, cases[ci].channels, cases[ci].order, cases[ci].rate,
            cases[ci].bms, cases[ci].amp_bits, cases[ci].amp_off, cases[ci].num_books,
            cases[ci].seq_p, cases[ci].amp, cases[ci].book_sel);
        char ogg_path[256], ref_path[256], cmd[640];
        snprintf(ogg_path, sizeof(ogg_path), "%s/%s.ogg", tmpdir, cases[ci].name);
        snprintf(ref_path, sizeof(ref_path), "%s/%s.f32", tmpdir, cases[ci].name);
        FILE* f = fopen(ogg_path, "wb");
        CHECK(f && fwrite(ogg_buf, 1, olen, f) == olen);
        fclose(f);

        snprintf(cmd, sizeof(cmd),
                 "ffmpeg -hide_banner -loglevel error -y -c:a vorbis -i \"%s\" -f f32le -acodec pcm_f32le \"%s\"",
                 ogg_path, ref_path);
        CHECK(system(cmd) == 0);

        size_t ref_bytes = 0;
        uint8_t* ref_raw = slurp_file(ref_path, &ref_bytes);
        CHECK(ref_raw && ref_bytes > 0 && (ref_bytes % sizeof(float)) == 0);
        size_t ref_samples = ref_bytes / sizeof(float);
        const float* ref_f32 = (const float*)ref_raw;

        VorbisStreamInfo info;
        CHECK(rhn_vorbis_decode_ogg_f32(dec, ogg_buf, olen, pkt_scratch, 65536, pcm_rhn, 4096, &info) == V_OK);
        size_t n_samps = (size_t)info.total_frames * info.channels;
        CHECK(n_samps == ref_samples);
        CHECK(info.channels == cases[ci].channels && info.sample_rate == (uint32_t)cases[ci].rate);

        double sum_sq = 0.0, ref_sq = 0.0, dot = 0.0, our_sq = 0.0, max_e = 0.0;
        for (size_t i = 0; i < n_samps; i++) {
            CHECK(isfinite(pcm_rhn[i]));
            double a = (double)pcm_rhn[i], b = (double)ref_f32[i];
            double d = a - b;
            sum_sq += d * d;
            ref_sq += b * b;
            our_sq += a * a;
            dot += a * b;
            if (fabs(d) > max_e) max_e = fabs(d);
        }
        double rms = sqrt(sum_sq / (double)n_samps);
        double ref_rms = sqrt(ref_sq / (double)n_samps);
        double rel_rms = (ref_rms > 0.0) ? (rms / ref_rms) : rms;
        double corr = (our_sq > 0.0 && ref_sq > 0.0) ? (dot / sqrt(our_sq * ref_sq)) : 0.0;
        printf("  [floor0 %s] frames=%llu ch=%u rms=%.3e rel_rms=%.3e corr=%.10f\n",
               cases[ci].name, (unsigned long long)info.total_frames, info.channels, rms, rel_rms, corr);
        CHECK(rel_rms <= cases[ci].rel_tol);
        CHECK(corr >= 0.99999999);

        /* Also verify bit-exact parity via 17-byte chunked VorbisStreamDecoder (f32 & pcm16)! */
        CHECK(rhn_vorbis_decode_ogg_pcm16(dec, ogg_buf, olen, pkt_scratch, 65536, pcm_i16, 4096, &info) == V_OK);
        uint32_t nlinks = 0;
        uint64_t lframes[4] = {0};
        uint32_t lsr[4] = {0}, lch[4] = {0};
        size_t s_samps = stream_decode_all_f32(
            st, pkt_scratch, 65536, ogg_buf, olen, 17, 13, 0,
            pcm_stream, 4096, &nlinks, lframes, lsr, lch);
        CHECK(nlinks == 1u && s_samps == n_samps && lframes[0] == info.total_frames);
        CHECK(memcmp(pcm_stream, pcm_rhn, n_samps * sizeof(float)) == 0);
        size_t s_i16 = stream_decode_all_pcm16(
            st, pkt_scratch, 65536, ogg_buf, olen, 17, 13,
            pcm_i16_s, 4096, &nlinks, lframes);
        CHECK(nlinks == 1u && s_i16 == n_samps && lframes[0] == info.total_frames);
        CHECK(memcmp(pcm_i16_s, pcm_i16, n_samps * sizeof(int16_t)) == 0);

        free(ref_raw);
        unlink(ogg_path);
        unlink(ref_path);
    }

    free(ogg_buf); free(pkt_scratch); free(pcm_rhn); free(pcm_stream); free(pcm_i16); free(pcm_i16_s);
    rmdir(tmpdir);
    printf("PASS: vorbis.decoder Vorbis I §6.2 Floor 0 differential suite (even/odd/seq_p/ord2/stereo vs ffmpeg)\n");
}

/* Independent direct O(N^2) Vorbis I §4.3.6 IMDCT + Vorbis slope window for exact synthetic check */
static void ref_imdct_and_window_64(const double spec[32], double td_out[64]) {
    const double pi = 3.14159265358979323846;
    for (int n = 0; n < 64; n++) {
        double sum = 0.0;
        for (int k = 0; k < 32; k++) {
            sum += spec[k] * cos((pi / 64.0) * (2.0 * n + 1.0 + 32.0) * (k + 0.5));
        }
        double w_arg = (n < 32) ? ((n + 0.5) / 32.0) : ((63 - n + 0.5) / 32.0);
        double s = sin(0.5 * pi * w_arg);
        double win = sin(0.5 * pi * s * s);
        td_out[n] = sum * win;
    }
}

/* =========================================================================
 * 2. Synthetic Residue 0 + Lookup Type 2 + Multi-Submap + Errata/Edge Synthesis
 * ========================================================================= */
static void test_synthetic_residue0_and_lookup2(VorbisDecoder* dec) {
    uint8_t ident[30], comment[32], setup[512], audio[64];
    make_ident_pkt(ident, 2, 48000, 6, 7); /* bs0=64, bs1=128 */
    size_t com_len = make_comment_pkt(comment, sizeof(comment));

    /* 2a. Multi-submap (2 submaps!) + Residue 0 + lookup_type=2 + polar coupling + exact IMDCT match!
     *   CB 0: scalar 1-entry length-1 book (tests Errata 20150226: bit `1` MUST also decode sym 0!)
     *   CB 1: lookup_type=2 explicit VQ, 2 entries [1, 1], dim=4, sym 0=[0,0,0,0], sym 1=[+1,-1,+1,-1]
     *   CB 2: 0-used-entry VQ book (tests P2 #15: pass 0 skipped without aborting pass 1!)
     *   Floor 1: 0 partitions (x=[0, 256]), mult=1, rangebits=8 -> constant dB level y0=200 (0.04491009...)
     *   Residue 0 (idx 0): begin=0, end=32, part_size=16, cls=1, cbook=0, cascade=0b11 (pass 0=CB2, pass 1=CB1)
     *   Residue 1 (idx 1): begin=32, end=32 (tests P1 #7: valid empty residue begin == end!)
     *   Mapping 0: 2 submaps (ch0->submap 0 [res 0], ch1->submap 1 [res 1]), polar coupling (mag=0, ang=1)
     *   Mode 0: blockflag=0 (N=64), mapping=0
     */
    BitWriter bw;
    bw_init(&bw, setup, sizeof(setup));
    bw_write(&bw, 5, 8);
    const char* v = "vorbis";
    for (int i = 0; i < 6; i++) bw_write(&bw, (uint8_t)v[i], 8);
    bw_write(&bw, 2, 8); /* 3 codebooks (0, 1, 2) */

    /* CB 0: dim=1, entries=1, unordered dense [1], lookup_type=0 (single-entry book!) */
    bw_write(&bw, 0x564342u, 24);
    bw_write(&bw, 1, 16);
    bw_write(&bw, 1, 24);
    bw_write(&bw, 0, 1); /* unordered */
    bw_write(&bw, 0, 1); /* dense */
    bw_write(&bw, 0, 5); /* len 1 */
    bw_write(&bw, 0, 4); /* lookup_type 0 */

    /* CB 1: dim=4, entries=2, ordered [1, 1], lookup_type=2 (explicit VQ!) */
    bw_write(&bw, 0x564342u, 24);
    bw_write(&bw, 4, 16);
    bw_write(&bw, 2, 24);
    bw_write(&bw, 1, 1); /* ordered */
    bw_write(&bw, 0, 5); /* start len 1 */
    bw_write(&bw, 2, 2); /* 2 entries of len 1 */
    bw_write(&bw, 2, 4); /* lookup_type = 2 */
    bw_write(&bw, pack_vorbis_f32_int(-1), 32); /* min = -1.0 */
    bw_write(&bw, pack_vorbis_f32_int(1), 32);  /* delta = 1.0 */
    bw_write(&bw, 1, 4); /* value_bits = 2 */
    bw_write(&bw, 0, 1); /* seq_p = 0 */
    /* 2 * 4 = 8 multiplicands: sym 0 -> [1, 1, 1, 1] (=0.0), sym 1 -> [2, 0, 2, 0] (+1,-1,+1,-1) */
    uint32_t m8[8] = { 1, 1, 1, 1, 2, 0, 2, 0 };
    for (int i = 0; i < 8; i++) bw_write(&bw, m8[i], 2);

    /* CB 2: dim=4, entries=2, unordered sparse [unused, unused], lookup_type=1 (0 used entries!) */
    bw_write(&bw, 0x564342u, 24);
    bw_write(&bw, 4, 16);
    bw_write(&bw, 2, 24);
    bw_write(&bw, 0, 1); /* unordered */
    bw_write(&bw, 1, 1); /* sparse */
    bw_write(&bw, 0, 1); /* entry 0 unused */
    bw_write(&bw, 0, 1); /* entry 1 unused */
    bw_write(&bw, 1, 4); /* lookup_type = 1 */
    bw_write(&bw, 0, 32); bw_write(&bw, 0, 32); bw_write(&bw, 0, 4); bw_write(&bw, 0, 1);
    bw_write(&bw, 0, 1); /* 1 lookup value */

    /* Time transforms: 1 entry = 0 */
    bw_write(&bw, 0, 6);
    bw_write(&bw, 0, 16);

    /* Floors: 1 Floor 1 */
    bw_write(&bw, 0, 6);
    bw_write(&bw, 1, 16); /* floor_type 1 */
    bw_write(&bw, 0, 5);  /* 0 partitions */
    bw_write(&bw, 0, 2);  /* mult = 1 */
    bw_write(&bw, 8, 4);  /* rangebits = 8 -> x=[0, 256] */

    /* Residues: 2 residues (res 0: type 0 w/ 2 passes [unused CB2, real CB1]; res 1: begin==end==32!) */
    bw_write(&bw, 1, 6); /* 2 residues */
    /* Residue 0 */
    bw_write(&bw, 0, 16);  /* rtype = 0 */
    bw_write(&bw, 0, 24);  /* begin = 0 */
    bw_write(&bw, 32, 24); /* end = 32 */
    bw_write(&bw, 15, 24); /* part_size = 16 */
    bw_write(&bw, 0, 6);   /* classifications = 1 */
    bw_write(&bw, 0, 8);   /* classbook = 0 (single-entry book!) */
    bw_write(&bw, 3, 3);   /* cascade[0] low = 0b011 (pass 0 & pass 1) */
    bw_write(&bw, 0, 1);   /* no high bits */
    bw_write(&bw, 2, 8);   /* pass 0 book = CB 2 (0 used entries -> must skip!) */
    bw_write(&bw, 1, 8);   /* pass 1 book = CB 1 */
    /* Residue 1: begin == end == 32 (valid per §8.6.2!) */
    bw_write(&bw, 1, 16);  /* rtype = 1 */
    bw_write(&bw, 32, 24); /* begin = 32 */
    bw_write(&bw, 32, 24); /* end = 32 */
    bw_write(&bw, 15, 24); /* part_size = 16 */
    bw_write(&bw, 0, 6);   /* classifications = 1 */
    bw_write(&bw, 0, 8);   /* classbook = 0 */
    bw_write(&bw, 0, 3);   /* cascade[0] = 0 */
    bw_write(&bw, 0, 1);

    /* Mappings: 1 mapping with 2 submaps (ch0->0, ch1->1) and 1 polar coupling (mag=0, ang=1) */
    bw_write(&bw, 0, 6);
    bw_write(&bw, 0, 16); /* mapping_type = 0 */
    bw_write(&bw, 1, 1);  /* submaps flag = 1 */
    bw_write(&bw, 1, 4);  /* submaps = 1 + 1 = 2! */
    bw_write(&bw, 1, 1);  /* has polar coupling */
    bw_write(&bw, 0, 8);  /* 1 coupling step */
    bw_write(&bw, 0, 1);  /* mag = 0 */
    bw_write(&bw, 1, 1);  /* ang = 1 */
    bw_write(&bw, 0, 2);  /* reserved = 0 */
    bw_write(&bw, 0, 4);  /* ch 0 mux -> submap 0 */
    bw_write(&bw, 1, 4);  /* ch 1 mux -> submap 1 */
    /* Submap 0: time=0, floor=0, res=0 */
    bw_write(&bw, 0, 8); bw_write(&bw, 0, 8); bw_write(&bw, 0, 8);
    /* Submap 1: time=0, floor=0, res=1 (begin==end empty residue!) */
    bw_write(&bw, 0, 8); bw_write(&bw, 0, 8); bw_write(&bw, 1, 8);

    /* Modes: 1 mode (bf=0, mp=0) */
    bw_write(&bw, 0, 6);
    bw_write(&bw, 0, 1);  /* blockflag = 0 */
    bw_write(&bw, 0, 16); /* windowtype = 0 */
    bw_write(&bw, 0, 16); /* transformtype = 0 */
    bw_write(&bw, 0, 8);  /* mapping = 0 */
    bw_write(&bw, 1, 1);  /* framing = 1 */

    CHECK(rhn_vorbis_init(dec) == V_OK);
    CHECK(rhn_vorbis_decode_header(dec, ident, 30) == V_OK);
    CHECK(rhn_vorbis_decode_header(dec, comment, com_len) == V_OK);
    CHECK(rhn_vorbis_decode_header(dec, setup, bw_bytes(&bw)) == V_OK);

    /* Audio packet:
     *   Floor ch 0: nonzero=1, y0=200, y1=200; Floor ch 1: nonzero=1, y0=200, y1=200
     *   Submap 0 (ch 0 only, Residue 0):
     *     Pass 0: classword for p=0 written as bit `1` (tests Errata 20150226!), CB2 skipped;
     *             classword for p=1 written as bit `0`, CB2 skipped.
     *     Pass 1: p=0 -> 4 interleaved vectors sym=1 (+1,-1,+1,-1 at stride=4);
     *             p=1 -> 4 interleaved vectors sym=0 (0,0,0,0).
     *   Submap 1 (ch 1 only, Residue 1): begin==end -> 0 bits read, spec[1]=0.
     *   Polar coupling (mag=ch0, ang=ch1): for each bin i, a_val=0 -> (m>0 => nm=m,na=m; m<=0 => nm=m,na=m)!
     *   So BOTH ch0 and ch1 have identical spectrum = floor(200) * [+1,+1,+1,+1, -1,-1,-1,-1, +1,+1,+1,+1, -1,-1,-1,-1, 0..0]!
     */
    bw_init(&bw, audio, sizeof(audio));
    bw_write(&bw, 0, 1);   /* packet_type = 0 */
    bw_write(&bw, 1, 1); bw_write(&bw, 200, 8); bw_write(&bw, 200, 8); /* floor ch 0 */
    bw_write(&bw, 1, 1); bw_write(&bw, 200, 8); bw_write(&bw, 200, 8); /* floor ch 1 */
    bw_write(&bw, 1, 1); /* pass 0, p=0 classword = bit 1 (single-entry book Errata 20150226!) */
    bw_write(&bw, 0, 1); /* pass 0, p=1 classword = bit 0 */
    for (int s = 0; s < 4; s++) bw_write(&bw, 1, 1); /* pass 1, p=0 -> sym 1 */
    for (int s = 0; s < 4; s++) bw_write(&bw, 0, 1); /* pass 1, p=1 -> sym 0 */

    /* Build exact reference PCM for 2 identical packets (overlap-add of right half + left half) */
    const double fl200 = 0.045905059; /* FLOOR1_fromdB_LOOKUP[200] exact check via table below */
    (void)fl200;
    /* Exact Vorbis I §7.2.4 FLOOR1_fromdB_LOOKUP[200] = 0.045905059? Wait: compute exact from spec entry 200:
     * kFloor1FromDb[200] = 0.043414496f -> wait: verify directly from exact spec formula 10^(0.11512925*(i-255)/ln(10))?
     * Even cleaner: use exact Vorbis I table value for index 255 = 1.0f! Let's use y0=255, y1=255! */
    bw_init(&bw, audio, sizeof(audio));
    bw_write(&bw, 0, 1);
    bw_write(&bw, 1, 1); bw_write(&bw, 255, 8); bw_write(&bw, 255, 8); /* floor=1.0 exact! */
    bw_write(&bw, 1, 1); bw_write(&bw, 255, 8); bw_write(&bw, 255, 8); /* floor=1.0 exact! */
    bw_write(&bw, 1, 1); /* pass 0 p=0 single-entry bit `1`! */
    bw_write(&bw, 0, 1); /* pass 0 p=1 single-entry bit `0`! */
    for (int s = 0; s < 4; s++) bw_write(&bw, 1, 1); /* pass 1 p=0 sym 1 */
    for (int s = 0; s < 4; s++) bw_write(&bw, 0, 1); /* pass 1 p=1 sym 0 */

    double ref_spec[32];
    memset(ref_spec, 0, sizeof(ref_spec));
    /* Residue 0 stride=step=psize/dim=16/4=4: vec s puts (+1,-1,+1,-1) at s+0, s+4, s+8, s+12 */
    for (int s = 0; s < 4; s++) {
        ref_spec[s + 0] = 1.0;
        ref_spec[s + 4] = -1.0;
        ref_spec[s + 8] = 1.0;
        ref_spec[s + 12] = -1.0;
    }
    double ref_td[64];
    ref_imdct_and_window_64(ref_spec, ref_td);

    float out[128];
    size_t frames = 999;
    CHECK(rhn_vorbis_decode_packet_f32(dec, audio, bw_bytes(&bw), out, 128, &frames) == V_OK);
    CHECK(frames == 0);
    CHECK(rhn_vorbis_decode_packet_f32(dec, audio, bw_bytes(&bw), out, 63, &frames) == V_ERR_OUTPUT_TOO_SMALL);
    CHECK(rhn_vorbis_decode_packet_f32(dec, audio, bw_bytes(&bw), out, 64, &frames) == V_OK);
    CHECK(frames == 32);

    double sq = 0.0, energy = 0.0;
    for (size_t i = 0; i < 32; i++) {
        double exp_s = ref_td[32 + i] + ref_td[i];
        for (size_t ch = 0; ch < 2; ch++) {
            float got = out[i * 2 + ch];
            CHECK(isfinite(got));
            double d = (double)got - exp_s;
            sq += d * d;
            energy += (double)got * (double)got;
        }
    }
    double syn_rms = sqrt(sq / 64.0);
    CHECK(energy > 1.0 && syn_rms < 1e-6);

    /* 2b. P2 #13 regression: extreme codebook exponent=1023 must produce strictly finite f32 output! */
    bw_init(&bw, setup, sizeof(setup));
    bw_write(&bw, 5, 8);
    for (int i = 0; i < 6; i++) bw_write(&bw, (uint8_t)v[i], 8);
    bw_write(&bw, 0, 8); /* 1 codebook */
    bw_write(&bw, 0x564342u, 24);
    bw_write(&bw, 1, 16); bw_write(&bw, 2, 24); bw_write(&bw, 0, 1); bw_write(&bw, 0, 1);
    bw_write(&bw, 0, 5); bw_write(&bw, 0, 5);
    bw_write(&bw, 1, 4); /* lookup_type 1 */
    bw_write(&bw, (1023u << 21) | 1u, 32); /* extreme exponent 1023 -> clamped! */
    bw_write(&bw, (1023u << 21) | 1u, 32);
    bw_write(&bw, 3, 4); /* value_bits = 4 */
    bw_write(&bw, 0, 1);
    bw_write(&bw, 15, 4); bw_write(&bw, 15, 4);
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 16); /* time */
    bw_write(&bw, 0, 6); bw_write(&bw, 1, 16); bw_write(&bw, 0, 5); bw_write(&bw, 0, 2); bw_write(&bw, 8, 4);
    bw_write(&bw, 0, 6); bw_write(&bw, 1, 16); bw_write(&bw, 0, 24); bw_write(&bw, 16, 24);
    bw_write(&bw, 15, 24); bw_write(&bw, 0, 6); bw_write(&bw, 0, 8);
    bw_write(&bw, 1, 3); bw_write(&bw, 0, 1); bw_write(&bw, 0, 8);
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 16); bw_write(&bw, 0, 1); bw_write(&bw, 0, 1); bw_write(&bw, 0, 2);
    bw_write(&bw, 0, 8); bw_write(&bw, 0, 8); bw_write(&bw, 0, 8);
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 1); bw_write(&bw, 0, 16); bw_write(&bw, 0, 16); bw_write(&bw, 0, 8);
    bw_write(&bw, 1, 1);
    make_ident_pkt(ident, 1, 48000, 6, 7);
    CHECK(rhn_vorbis_init(dec) == V_OK);
    CHECK(rhn_vorbis_decode_header(dec, ident, 30) == V_OK);
    CHECK(rhn_vorbis_decode_header(dec, comment, com_len) == V_OK);
    CHECK(rhn_vorbis_decode_header(dec, setup, bw_bytes(&bw)) == V_OK);
    bw_init(&bw, audio, sizeof(audio));
    bw_write(&bw, 0, 1); bw_write(&bw, 1, 1); bw_write(&bw, 255, 8); bw_write(&bw, 255, 8);
    bw_write(&bw, 0, 1); for (int k = 0; k < 16; k++) bw_write(&bw, 1, 1);
    CHECK(rhn_vorbis_decode_packet_f32(dec, audio, bw_bytes(&bw), out, 64, &frames) == V_OK);
    CHECK(rhn_vorbis_decode_packet_f32(dec, audio, bw_bytes(&bw), out, 64, &frames) == V_OK && frames == 32);
    for (size_t i = 0; i < 32; i++) CHECK(isfinite(out[i]));

    printf("PASS: vorbis.decoder synthetic Residue 0 + lookup_type 2 + 2-submap + Errata 20150226 + begin==end + exp-clamp (rms=%.3e)\n",
           syn_rms);
}

/* Helper to feed Ident + Comment and test a crafted malformed Setup packet */
static int32_t feed_setup_cve(VorbisDecoder* dec, uint8_t ch, const uint8_t* setup, size_t setup_len) {
    uint8_t ident[30], comment[32];
    make_ident_pkt(ident, ch, 48000, 6, 8);
    size_t clen = make_comment_pkt(comment, sizeof(comment));
    CHECK(rhn_vorbis_init(dec) == V_OK);
    CHECK(rhn_vorbis_decode_header(dec, ident, 30) == V_OK);
    CHECK(rhn_vorbis_decode_header(dec, comment, clen) == V_OK);
    return rhn_vorbis_decode_header(dec, setup, setup_len);
}

/* Helper: write minimal valid Setup prefix up to end of 1 simple 2-entry [1,1] VQ codebook */
static void bw_write_setup_header_and_1cb(BitWriter* bw, uint32_t cb_dim, uint32_t ltype) {
    bw_write(bw, 5, 8);
    const char* v = "vorbis";
    for (int i = 0; i < 6; i++) bw_write(bw, (uint8_t)v[i], 8);
    bw_write(bw, 0, 8); /* 1 codebook */
    bw_write(bw, 0x564342u, 24);
    bw_write(bw, cb_dim, 16);
    bw_write(bw, 2, 24); /* 2 entries */
    bw_write(bw, 0, 1);  /* unordered */
    bw_write(bw, 0, 1);  /* dense */
    bw_write(bw, 0, 5);  /* len 1 */
    bw_write(bw, 0, 5);  /* len 1 */
    bw_write(bw, ltype, 4);
    if (ltype == 1) {
        bw_write(bw, 0, 32); bw_write(bw, 0, 32); bw_write(bw, 0, 4); bw_write(bw, 0, 1);
        /* lookup1_values(2, cb_dim) = (cb_dim==1 ? 2 : 1) */
        int lv = (cb_dim == 1) ? 2 : 1;
        for (int i = 0; i < lv; i++) bw_write(bw, 0, 1);
    }
    /* Time transforms: 1 entry = 0 */
    bw_write(bw, 0, 6);
    bw_write(bw, 0, 16);
}

/* =========================================================================
 * 3. 55+ Classic `libvorbis` / `stb_vorbis` CVE & Adversarial Malformed Payloads
 * ========================================================================= */
static void test_55_adversarial_cves(VorbisDecoder* dec) {
    uint8_t pkt[512], ident[30], comment[64];
    BitWriter bw;
    int cve_count = 0;

    /* --- A. Identification & Header Ordering CVEs (1..16) --- */
    /* 1. Uninitialized decoder rejected */
    memset(dec, 0, sizeof(*dec));
    make_ident_pkt(ident, 2, 48000, 6, 8);
    CHECK(rhn_vorbis_decode_header(dec, ident, 30) == V_ERR_INVALID_STATE); cve_count++;
    /* 2. Truncated ident (29 B) */
    CHECK(rhn_vorbis_init(dec) == V_OK);
    CHECK(rhn_vorbis_decode_header(dec, ident, 29) == V_ERR_TRUNCATED); cve_count++;
    /* 3. Oversized ident (31 B) */
    uint8_t id31[31]; memcpy(id31, ident, 30); id31[30] = 0;
    CHECK(rhn_vorbis_init(dec) == V_OK);
    CHECK(rhn_vorbis_decode_header(dec, id31, 31) == V_ERR_INVALID_HEADER); cve_count++;
    /* 4. Wrong packet type in ident */
    CHECK(rhn_vorbis_init(dec) == V_OK); ident[0] = 3;
    CHECK(rhn_vorbis_decode_header(dec, ident, 30) == V_ERR_INVALID_HEADER); cve_count++;
    /* 5. Bad magic */
    CHECK(rhn_vorbis_init(dec) == V_OK); ident[0] = 1; ident[2] = 'X';
    CHECK(rhn_vorbis_decode_header(dec, ident, 30) == V_ERR_INVALID_HEADER); cve_count++;
    /* 6. Nonzero Vorbis version */
    make_ident_pkt(ident, 2, 48000, 6, 8); put_le32(ident + 7, 1);
    CHECK(rhn_vorbis_init(dec) == V_OK);
    CHECK(rhn_vorbis_decode_header(dec, ident, 30) == V_ERR_INVALID_HEADER); cve_count++;
    /* 7. channels == 0 */
    make_ident_pkt(ident, 0, 48000, 6, 8);
    CHECK(rhn_vorbis_init(dec) == V_OK);
    CHECK(rhn_vorbis_decode_header(dec, ident, 30) == V_ERR_INVALID_HEADER); cve_count++;
    /* 8. channels == 9 (> 8) */
    make_ident_pkt(ident, 9, 48000, 6, 8);
    CHECK(rhn_vorbis_init(dec) == V_OK);
    CHECK(rhn_vorbis_decode_header(dec, ident, 30) == V_ERR_UNSUPPORTED_FORMAT); cve_count++;
    /* 9. sample_rate == 0 */
    make_ident_pkt(ident, 2, 0, 6, 8);
    CHECK(rhn_vorbis_init(dec) == V_OK);
    CHECK(rhn_vorbis_decode_header(dec, ident, 30) == V_ERR_INVALID_HEADER); cve_count++;
    /* 10. blocksize_0 > blocksize_1 (classic CVE!) */
    make_ident_pkt(ident, 2, 48000, 11, 8);
    CHECK(rhn_vorbis_init(dec) == V_OK);
    CHECK(rhn_vorbis_decode_header(dec, ident, 30) == V_ERR_INVALID_HEADER); cve_count++;
    /* 11. blocksize_0 exp < 6 (32) */
    make_ident_pkt(ident, 2, 48000, 5, 8);
    CHECK(rhn_vorbis_init(dec) == V_OK);
    CHECK(rhn_vorbis_decode_header(dec, ident, 30) == V_ERR_INVALID_HEADER); cve_count++;
    /* 12. blocksize_1 exp > 13 (16384) */
    make_ident_pkt(ident, 2, 48000, 6, 14);
    CHECK(rhn_vorbis_init(dec) == V_OK);
    CHECK(rhn_vorbis_decode_header(dec, ident, 30) == V_ERR_INVALID_HEADER); cve_count++;
    /* 13. Ident framing bit == 0 */
    make_ident_pkt(ident, 2, 48000, 6, 8); ident[29] = 0;
    CHECK(rhn_vorbis_init(dec) == V_OK);
    CHECK(rhn_vorbis_decode_header(dec, ident, 30) == V_ERR_INVALID_HEADER); cve_count++;
    /* 14. Comment header framing bit == 0 */
    make_ident_pkt(ident, 2, 48000, 6, 8);
    size_t clen = make_comment_pkt(comment, sizeof(comment)); comment[clen - 1] = 0;
    CHECK(rhn_vorbis_init(dec) == V_OK && rhn_vorbis_decode_header(dec, ident, 30) == V_OK);
    CHECK(rhn_vorbis_decode_header(dec, comment, clen) == V_ERR_INVALID_HEADER); cve_count++;
    /* 15. Comment header comment_count DoS (0xFFFFFFFF) + P2 #17 sticky vorbis_get_info check */
    make_comment_pkt(comment, sizeof(comment)); put_le32(comment + 11, 0xffffffffu);
    CHECK(rhn_vorbis_init(dec) == V_OK && rhn_vorbis_decode_header(dec, ident, 30) == V_OK);
    CHECK(rhn_vorbis_decode_header(dec, comment, 16) == V_ERR_TRUNCATED); cve_count++;
    VorbisStreamInfo sticky_si;
    CHECK(rhn_vorbis_get_info(dec, &sticky_si) == V_ERR_TRUNCATED);
    /* 16. Audio packet before Setup is ready */
    float dummy_out[16]; size_t dummy_f = 0;
    CHECK(rhn_vorbis_decode_packet_f32(dec, ident, 4, dummy_out, 16, &dummy_f) == V_ERR_INVALID_STATE); cve_count++;

    /* --- B. Codebook & Huffman CVEs (17..30) --- */
    /* 17. Setup truncated */
    CHECK(feed_setup_cve(dec, 2, (const uint8_t*)"\x05vorbis", 7) == V_ERR_TRUNCATED); cve_count++;
    /* 18. Setup wrong packet type */
    CHECK(feed_setup_cve(dec, 2, (const uint8_t*)"\x01vorbis\x00", 8) == V_ERR_INVALID_HEADER); cve_count++;
    /* 19. Codebook bad sync (!= 0x564342) */
    bw_init(&bw, pkt, sizeof(pkt));
    bw_write(&bw, 5, 8); for (int i=0;i<6;i++) bw_write(&bw, (uint8_t)"vorbis"[i], 8);
    bw_write(&bw, 0, 8); bw_write(&bw, 0x123456u, 24);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_CODEBOOK); cve_count++;

    /* 20. Oversubscribed Huffman tree: 3 entries of length 1! (CVE) */
    bw_init(&bw, pkt, sizeof(pkt));
    bw_write(&bw, 5, 8); for (int i=0;i<6;i++) bw_write(&bw, (uint8_t)"vorbis"[i], 8);
    bw_write(&bw, 0, 8); bw_write(&bw, 0x564342u, 24);
    bw_write(&bw, 1, 16); bw_write(&bw, 3, 24); bw_write(&bw, 0, 1); bw_write(&bw, 0, 1);
    bw_write(&bw, 0, 5); bw_write(&bw, 0, 5); bw_write(&bw, 0, 5); bw_write(&bw, 0, 4);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_CODEBOOK); cve_count++;

    /* 21. Oversubscribed Huffman tree: [1, 2, 2, 2] */
    bw_init(&bw, pkt, sizeof(pkt));
    bw_write(&bw, 5, 8); for (int i=0;i<6;i++) bw_write(&bw, (uint8_t)"vorbis"[i], 8);
    bw_write(&bw, 0, 8); bw_write(&bw, 0x564342u, 24);
    bw_write(&bw, 1, 16); bw_write(&bw, 4, 24); bw_write(&bw, 0, 1); bw_write(&bw, 0, 1);
    bw_write(&bw, 0, 5); bw_write(&bw, 1, 5); bw_write(&bw, 1, 5); bw_write(&bw, 1, 5); bw_write(&bw, 0, 4);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_CODEBOOK); cve_count++;

    /* 22. Undersubscribed (incomplete) Huffman tree: [2, 2, 2] */
    bw_init(&bw, pkt, sizeof(pkt));
    bw_write(&bw, 5, 8); for (int i=0;i<6;i++) bw_write(&bw, (uint8_t)"vorbis"[i], 8);
    bw_write(&bw, 0, 8); bw_write(&bw, 0x564342u, 24);
    bw_write(&bw, 1, 16); bw_write(&bw, 3, 24); bw_write(&bw, 0, 1); bw_write(&bw, 0, 1);
    bw_write(&bw, 1, 5); bw_write(&bw, 1, 5); bw_write(&bw, 1, 5); bw_write(&bw, 0, 4);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_CODEBOOK); cve_count++;

    /* 23. Undersubscribed single-entry codebook with len == 2 (must be len == 1!) */
    bw_init(&bw, pkt, sizeof(pkt));
    bw_write(&bw, 5, 8); for (int i=0;i<6;i++) bw_write(&bw, (uint8_t)"vorbis"[i], 8);
    bw_write(&bw, 0, 8); bw_write(&bw, 0x564342u, 24);
    bw_write(&bw, 1, 16); bw_write(&bw, 1, 24); bw_write(&bw, 0, 1); bw_write(&bw, 0, 1);
    bw_write(&bw, 1, 5); bw_write(&bw, 0, 4);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_CODEBOOK); cve_count++;

    /* 24. Invalid lookup_type == 3 */
    bw_init(&bw, pkt, sizeof(pkt));
    bw_write_setup_header_and_1cb(&bw, 1, 3);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_CODEBOOK); cve_count++;

    /* 25. Invalid lookup_type == 15 */
    bw_init(&bw, pkt, sizeof(pkt));
    bw_write_setup_header_and_1cb(&bw, 1, 15);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_CODEBOOK); cve_count++;

    /* 26. lookup_type == 1 with dim == 0 (div-by-zero CVE!) */
    bw_init(&bw, pkt, sizeof(pkt));
    bw_write(&bw, 5, 8); for (int i=0;i<6;i++) bw_write(&bw, (uint8_t)"vorbis"[i], 8);
    bw_write(&bw, 0, 8); bw_write(&bw, 0x564342u, 24);
    bw_write(&bw, 0, 16); bw_write(&bw, 2, 24); bw_write(&bw, 0, 1); bw_write(&bw, 0, 1);
    bw_write(&bw, 0, 5); bw_write(&bw, 0, 5); bw_write(&bw, 1, 4);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_CODEBOOK); cve_count++;

    /* 27. Ordered codebook num > remaining entries (CVE!) */
    bw_init(&bw, pkt, sizeof(pkt));
    bw_write(&bw, 5, 8); for (int i=0;i<6;i++) bw_write(&bw, (uint8_t)"vorbis"[i], 8);
    bw_write(&bw, 0, 8); bw_write(&bw, 0x564342u, 24);
    bw_write(&bw, 1, 16); bw_write(&bw, 2, 24); bw_write(&bw, 1, 1);
    bw_write(&bw, 0, 5); /* len 1 */
    bw_write(&bw, 3, 2); /* num=3 > rem=2! */
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_CODEBOOK); cve_count++;

    /* 28. Ordered codebook cur_len > 32 infinite-loop attempt (num=0 at len 32!) */
    bw_init(&bw, pkt, sizeof(pkt));
    bw_write(&bw, 5, 8); for (int i=0;i<6;i++) bw_write(&bw, (uint8_t)"vorbis"[i], 8);
    bw_write(&bw, 0, 8); bw_write(&bw, 0x564342u, 24);
    bw_write(&bw, 1, 16); bw_write(&bw, 2, 24); bw_write(&bw, 1, 1);
    bw_write(&bw, 31, 5); /* start len = 32 */
    bw_write(&bw, 0, 2);  /* 0 entries at len 32 -> len becomes 33 -> must reject! */
    bw_write(&bw, 2, 2);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_CODEBOOK); cve_count++;

    /* 29. lookup_type == 2 huge entries*dim workspace overflow attempt */
    bw_init(&bw, pkt, sizeof(pkt));
    bw_write(&bw, 5, 8); for (int i=0;i<6;i++) bw_write(&bw, (uint8_t)"vorbis"[i], 8);
    bw_write(&bw, 0, 8); bw_write(&bw, 0x564342u, 24);
    bw_write(&bw, 32768, 16); bw_write(&bw, 4, 24); bw_write(&bw, 0, 1); bw_write(&bw, 0, 1);
    bw_write(&bw, 1, 5); bw_write(&bw, 1, 5); bw_write(&bw, 1, 5); bw_write(&bw, 1, 5);
    bw_write(&bw, 2, 4); bw_write(&bw, 0, 32); bw_write(&bw, 0, 32); bw_write(&bw, 0, 4); bw_write(&bw, 0, 1);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_WORKSPACE_TOO_SMALL); cve_count++;

    /* 30. Nonzero time-domain transform (Vorbis I §4.2.4 violation) */
    bw_init(&bw, pkt, sizeof(pkt));
    bw_write(&bw, 5, 8); for (int i=0;i<6;i++) bw_write(&bw, (uint8_t)"vorbis"[i], 8);
    bw_write(&bw, 0, 8); bw_write(&bw, 0x564342u, 24);
    bw_write(&bw, 1, 16); bw_write(&bw, 2, 24); bw_write(&bw, 0, 1); bw_write(&bw, 0, 1);
    bw_write(&bw, 0, 5); bw_write(&bw, 0, 5); bw_write(&bw, 0, 4);
    bw_write(&bw, 0, 6); bw_write(&bw, 1, 16); /* time[0] = 1 != 0! */
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_HEADER); cve_count++;

    /* --- C. Floor 0 & Floor 1 CVEs (31..45) --- */
    /* 31a. Floor 0 truncated header */
    bw_init(&bw, pkt, sizeof(pkt)); bw_write_setup_header_and_1cb(&bw, 1, 1);
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 16);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_TRUNCATED); cve_count++;

    /* 31b. Floor 0 order == 0 */
    bw_init(&bw, pkt, sizeof(pkt)); bw_write_setup_header_and_1cb(&bw, 1, 1);
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 16);
    bw_write(&bw, 0, 8); bw_write(&bw, 44100, 16); bw_write(&bw, 128, 16);
    bw_write(&bw, 8, 6); bw_write(&bw, 60, 8); bw_write(&bw, 0, 4); bw_write(&bw, 0, 8);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_FLOOR); cve_count++;

    /* 31c. Floor 0 rate == 0 */
    bw_init(&bw, pkt, sizeof(pkt)); bw_write_setup_header_and_1cb(&bw, 1, 1);
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 16);
    bw_write(&bw, 4, 8); bw_write(&bw, 0, 16); bw_write(&bw, 128, 16);
    bw_write(&bw, 8, 6); bw_write(&bw, 60, 8); bw_write(&bw, 0, 4); bw_write(&bw, 0, 8);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_FLOOR); cve_count++;

    /* 31d. Floor 0 bark_map_size == 0 */
    bw_init(&bw, pkt, sizeof(pkt)); bw_write_setup_header_and_1cb(&bw, 1, 1);
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 16);
    bw_write(&bw, 4, 8); bw_write(&bw, 44100, 16); bw_write(&bw, 0, 16);
    bw_write(&bw, 8, 6); bw_write(&bw, 60, 8); bw_write(&bw, 0, 4); bw_write(&bw, 0, 8);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_FLOOR); cve_count++;

    /* 31e. Floor 0 book >= num_cbs */
    bw_init(&bw, pkt, sizeof(pkt)); bw_write_setup_header_and_1cb(&bw, 1, 1);
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 16);
    bw_write(&bw, 4, 8); bw_write(&bw, 44100, 16); bw_write(&bw, 128, 16);
    bw_write(&bw, 8, 6); bw_write(&bw, 60, 8); bw_write(&bw, 0, 4); bw_write(&bw, 5, 8);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_FLOOR); cve_count++;

    /* 31f. Floor 0 book.dim == 0 */
    bw_init(&bw, pkt, sizeof(pkt)); bw_write_setup_header_and_1cb(&bw, 0, 0);
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 16);
    bw_write(&bw, 4, 8); bw_write(&bw, 44100, 16); bw_write(&bw, 128, 16);
    bw_write(&bw, 8, 6); bw_write(&bw, 60, 8); bw_write(&bw, 0, 4); bw_write(&bw, 0, 8);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_FLOOR); cve_count++;

    /* 31g. Floor 0 book.lookup_type == 0 */
    bw_init(&bw, pkt, sizeof(pkt)); bw_write_setup_header_and_1cb(&bw, 1, 0);
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 16);
    bw_write(&bw, 4, 8); bw_write(&bw, 44100, 16); bw_write(&bw, 128, 16);
    bw_write(&bw, 8, 6); bw_write(&bw, 60, 8); bw_write(&bw, 0, 4); bw_write(&bw, 0, 8);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_FLOOR); cve_count++;

    /* 31h. Floor 0 packet amp==0 (silent) & book_sel >= num_books & max order=255 finiteness */
    {
        uint8_t f0_setup[512];
        bw_init(&bw, f0_setup, sizeof(f0_setup));
        bw_write_setup_header_and_1cb(&bw, 1, 1);
        bw_write(&bw, 0, 6); bw_write(&bw, 0, 16); /* Floor 0 */
        bw_write(&bw, 255, 8); bw_write(&bw, 48000, 16); bw_write(&bw, 128, 16);
        bw_write(&bw, 6, 6); bw_write(&bw, 255, 8); bw_write(&bw, 0, 4); bw_write(&bw, 0, 8);
        bw_write(&bw, 0, 6); bw_write(&bw, 0, 16); bw_write(&bw, 0, 24); bw_write(&bw, 32, 24);
        bw_write(&bw, 15, 24); bw_write(&bw, 0, 6); bw_write(&bw, 0, 8);
        bw_write(&bw, 1, 3); bw_write(&bw, 0, 1); bw_write(&bw, 0, 8);
        bw_write(&bw, 0, 6); bw_write(&bw, 0, 16); bw_write(&bw, 0, 1); bw_write(&bw, 0, 1); bw_write(&bw, 0, 2);
        bw_write(&bw, 0, 8); bw_write(&bw, 0, 8); bw_write(&bw, 0, 8);
        bw_write(&bw, 0, 6); bw_write(&bw, 0, 1); bw_write(&bw, 0, 16); bw_write(&bw, 0, 16); bw_write(&bw, 0, 8);
        bw_write(&bw, 1, 1);
        CHECK(feed_setup_cve(dec, 1, f0_setup, bw_bytes(&bw)) == V_OK);
        uint8_t f0_pkt[64];
        /* Packet 1: amp == 0 (silent) */
        bw_init(&bw, f0_pkt, sizeof(f0_pkt));
        bw_write(&bw, 0, 1); bw_write(&bw, 0, 6);
        float f0_out[64]; size_t f0_nf = 0;
        CHECK(rhn_vorbis_decode_packet_f32(dec, f0_pkt, bw_bytes(&bw), f0_out, 64, &f0_nf) == V_OK);
        /* Packet 2: amp > 0, book_sel = 1 >= num_books(1) -> must silently zero floor */
        bw_init(&bw, f0_pkt, sizeof(f0_pkt));
        bw_write(&bw, 0, 1); bw_write(&bw, 63, 6); bw_write(&bw, 1, 1);
        CHECK(rhn_vorbis_decode_packet_f32(dec, f0_pkt, bw_bytes(&bw), f0_out, 64, &f0_nf) == V_OK);
        for (size_t i = 0; i < f0_nf; i++) { CHECK(f0_out[i] == 0.0f); }
        /* Packet 3: amp = 63, book_sel = 0, order = 255 -> strictly finite output (no NaN/Inf) */
        bw_init(&bw, f0_pkt, sizeof(f0_pkt));
        bw_write(&bw, 0, 1); bw_write(&bw, 63, 6); bw_write(&bw, 0, 1);
        for (int i = 0; i < 300; i++) bw_write(&bw, (uint32_t)(i & 1), 1);
        CHECK(rhn_vorbis_decode_packet_f32(dec, f0_pkt, bw_bytes(&bw), f0_out, 64, &f0_nf) == V_OK);
        for (size_t i = 0; i < f0_nf; i++) { CHECK(isfinite(f0_out[i])); }
        cve_count++;
    }

    /* 32. Invalid Floor type 2 */
    bw_init(&bw, pkt, sizeof(pkt)); bw_write_setup_header_and_1cb(&bw, 1, 1);
    bw_write(&bw, 0, 6); bw_write(&bw, 2, 16);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_FLOOR); cve_count++;

    /* 33. Floor 1 masterbook OOB (>= cb_count) */
    bw_init(&bw, pkt, sizeof(pkt)); bw_write_setup_header_and_1cb(&bw, 1, 1);
    bw_write(&bw, 0, 6); bw_write(&bw, 1, 16);
    bw_write(&bw, 1, 5); bw_write(&bw, 0, 4); /* 1 part, class 0 */
    bw_write(&bw, 0, 3); bw_write(&bw, 1, 2); /* dim=1, sub=1 */
    bw_write(&bw, 5, 8); /* masterbook = 5 >= 1! */
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_FLOOR); cve_count++;

    /* 34. Floor 1 subclass book OOB */
    bw_init(&bw, pkt, sizeof(pkt)); bw_write_setup_header_and_1cb(&bw, 1, 1);
    bw_write(&bw, 0, 6); bw_write(&bw, 1, 16);
    bw_write(&bw, 1, 5); bw_write(&bw, 0, 4);
    bw_write(&bw, 0, 3); bw_write(&bw, 0, 2); /* dim=1, sub=0 */
    bw_write(&bw, 5, 8); /* subclass_book = 5-1 = 4 >= 1! */
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_FLOOR); cve_count++;

    /* 35. Floor 1 duplicate x_list values (x_list[2] == x_list[3] -> div-by-zero CVE!) */
    bw_init(&bw, pkt, sizeof(pkt)); bw_write_setup_header_and_1cb(&bw, 1, 1);
    bw_write(&bw, 0, 6); bw_write(&bw, 1, 16);
    bw_write(&bw, 1, 5); bw_write(&bw, 0, 4); /* 1 part, class 0 */
    bw_write(&bw, 1, 3); bw_write(&bw, 0, 2); bw_write(&bw, 0, 8); /* dim=2, sub=0, sb=-1 */
    bw_write(&bw, 0, 2); bw_write(&bw, 8, 4); /* mult=1, rbits=8 */
    bw_write(&bw, 42, 8); bw_write(&bw, 42, 8); /* DUPLICATE x=42! */
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_FLOOR); cve_count++;

    /* 36. Floor 1 x_list duplicates x_list[0] == 0 */
    bw_init(&bw, pkt, sizeof(pkt)); bw_write_setup_header_and_1cb(&bw, 1, 1);
    bw_write(&bw, 0, 6); bw_write(&bw, 1, 16);
    bw_write(&bw, 1, 5); bw_write(&bw, 0, 4);
    bw_write(&bw, 0, 3); bw_write(&bw, 0, 2); bw_write(&bw, 0, 8);
    bw_write(&bw, 0, 2); bw_write(&bw, 8, 4);
    bw_write(&bw, 0, 8); /* DUPLICATE x=0! */
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_FLOOR); cve_count++;

    /* 37. Floor 1 > 65 x_list values overflow CVE (9 partitions * dim 8 = 72 + 2 = 74 > 65!) */
    bw_init(&bw, pkt, sizeof(pkt)); bw_write_setup_header_and_1cb(&bw, 1, 1);
    bw_write(&bw, 0, 6); bw_write(&bw, 1, 16);
    bw_write(&bw, 9, 5); for (int i = 0; i < 9; i++) bw_write(&bw, 0, 4);
    bw_write(&bw, 7, 3); bw_write(&bw, 0, 2); bw_write(&bw, 0, 8); /* dim=8 */
    bw_write(&bw, 0, 2); bw_write(&bw, 8, 4);
    for (int i = 0; i < 72; i++) bw_write(&bw, (uint32_t)(i + 1), 8);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_FLOOR); cve_count++;

    /* 38. Floor 1 truncated x_list */
    bw_init(&bw, pkt, sizeof(pkt)); bw_write_setup_header_and_1cb(&bw, 1, 1);
    bw_write(&bw, 0, 6); bw_write(&bw, 1, 16);
    bw_write(&bw, 1, 5); bw_write(&bw, 0, 4);
    bw_write(&bw, 7, 3); bw_write(&bw, 0, 2); bw_write(&bw, 0, 8);
    bw_write(&bw, 0, 2); bw_write(&bw, 8, 4);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_TRUNCATED); cve_count++;

    /* --- D. Residue CVEs (39..46) --- */
    /* Helper macro to write valid 1-floor prefix */
    #define SETUP_THRU_FLOOR(dim_v, ltype_v) \
        bw_init(&bw, pkt, sizeof(pkt)); \
        bw_write_setup_header_and_1cb(&bw, (dim_v), (ltype_v)); \
        bw_write(&bw, 0, 6); bw_write(&bw, 1, 16); bw_write(&bw, 0, 5); bw_write(&bw, 0, 2); bw_write(&bw, 8, 4)

    /* 39. Invalid residue type 3 */
    SETUP_THRU_FLOOR(1, 1);
    bw_write(&bw, 0, 6); bw_write(&bw, 3, 16);
    bw_write(&bw, 0, 24); bw_write(&bw, 32, 24); bw_write(&bw, 15, 24); bw_write(&bw, 0, 6); bw_write(&bw, 0, 8);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_RESIDUE); cve_count++;

    /* 40. P2 #11 (§8.6.1): Residue classifications^classbook_dim > classbook_entries (2^2 = 4 > 2!) */
    SETUP_THRU_FLOOR(2, 1);
    bw_write(&bw, 0, 6); bw_write(&bw, 1, 16);
    bw_write(&bw, 0, 24); bw_write(&bw, 32, 24); bw_write(&bw, 15, 24); bw_write(&bw, 1, 6); bw_write(&bw, 0, 8);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_RESIDUE); cve_count++;

    /* 41. Residue begin > end */
    SETUP_THRU_FLOOR(1, 1);
    bw_write(&bw, 0, 6); bw_write(&bw, 2, 16);
    bw_write(&bw, 64, 24); bw_write(&bw, 32, 24); bw_write(&bw, 15, 24); bw_write(&bw, 0, 6); bw_write(&bw, 0, 8);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_RESIDUE); cve_count++;

    /* 42. Residue part_size > 65536 */
    SETUP_THRU_FLOOR(1, 1);
    bw_write(&bw, 0, 6); bw_write(&bw, 1, 16);
    bw_write(&bw, 0, 24); bw_write(&bw, 100000, 24); bw_write(&bw, 100000, 24); bw_write(&bw, 0, 6); bw_write(&bw, 0, 8);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_RESIDUE); cve_count++;

    /* 43. Residue classbook OOB */
    SETUP_THRU_FLOOR(1, 1);
    bw_write(&bw, 0, 6); bw_write(&bw, 1, 16);
    bw_write(&bw, 0, 24); bw_write(&bw, 32, 24); bw_write(&bw, 15, 24); bw_write(&bw, 0, 6); bw_write(&bw, 9, 8);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_RESIDUE); cve_count++;

    /* 44. Residue classbook dim == 0 (infinite loop CVE!) */
    SETUP_THRU_FLOOR(0, 0);
    bw_write(&bw, 0, 6); bw_write(&bw, 1, 16);
    bw_write(&bw, 0, 24); bw_write(&bw, 32, 24); bw_write(&bw, 15, 24); bw_write(&bw, 0, 6); bw_write(&bw, 0, 8);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_RESIDUE); cve_count++;

    /* 45. Residue stage book OOB */
    SETUP_THRU_FLOOR(1, 1);
    bw_write(&bw, 0, 6); bw_write(&bw, 1, 16);
    bw_write(&bw, 0, 24); bw_write(&bw, 32, 24); bw_write(&bw, 15, 24); bw_write(&bw, 0, 6); bw_write(&bw, 0, 8);
    bw_write(&bw, 1, 3); bw_write(&bw, 0, 1); bw_write(&bw, 7, 8); /* stage book 7 >= 1! */
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_RESIDUE); cve_count++;

    /* 46. Residue stage book lookup_type == 0 (non-VQ book used for residue!) */
    SETUP_THRU_FLOOR(1, 0);
    bw_write(&bw, 0, 6); bw_write(&bw, 1, 16);
    bw_write(&bw, 0, 24); bw_write(&bw, 32, 24); bw_write(&bw, 15, 24); bw_write(&bw, 0, 6); bw_write(&bw, 0, 8);
    bw_write(&bw, 1, 3); bw_write(&bw, 0, 1); bw_write(&bw, 0, 8); /* CB 0 has lookup_type=0! */
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_RESIDUE); cve_count++;

    /* --- E. Mapping, Mode, Framing & Audio Packet CVEs (47..56) --- */
    #define SETUP_THRU_RES() \
        SETUP_THRU_FLOOR(1, 1); \
        bw_write(&bw, 0, 6); bw_write(&bw, 1, 16); bw_write(&bw, 0, 24); bw_write(&bw, 32, 24); \
        bw_write(&bw, 15, 24); bw_write(&bw, 0, 6); bw_write(&bw, 0, 8); \
        bw_write(&bw, 1, 3); bw_write(&bw, 0, 1); bw_write(&bw, 0, 8)

    /* 47. Invalid mapping type != 0 */
    SETUP_THRU_RES();
    bw_write(&bw, 0, 6); bw_write(&bw, 1, 16);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_MAPPING); cve_count++;

    /* 48. Self-coupling mag == ang (CVE!) */
    SETUP_THRU_RES();
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 16); bw_write(&bw, 0, 1);
    bw_write(&bw, 1, 1); bw_write(&bw, 0, 8); bw_write(&bw, 1, 1); bw_write(&bw, 1, 1); /* mag=1, ang=1! */
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_MAPPING); cve_count++;

    /* 49. Polar coupling on mono stream (ch=1 -> mag=0 == ang=0!) */
    SETUP_THRU_RES();
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 16); bw_write(&bw, 0, 1);
    bw_write(&bw, 1, 1); bw_write(&bw, 0, 8);
    CHECK(feed_setup_cve(dec, 1, pkt, bw_bytes(&bw)) == V_ERR_INVALID_MAPPING); cve_count++;

    /* 50. Mapping nonzero reserved 2-bit field */
    SETUP_THRU_RES();
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 16); bw_write(&bw, 0, 1); bw_write(&bw, 0, 1);
    bw_write(&bw, 1, 2); /* reserved != 0 */
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_MAPPING); cve_count++;

    /* 51. Mapping submap_floor OOB */
    SETUP_THRU_RES();
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 16); bw_write(&bw, 0, 1); bw_write(&bw, 0, 1); bw_write(&bw, 0, 2);
    bw_write(&bw, 0, 8); bw_write(&bw, 3, 8); bw_write(&bw, 0, 8); /* floor 3 >= 1! */
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_MAPPING); cve_count++;

    /* 52. Mapping submap_residue OOB */
    SETUP_THRU_RES();
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 16); bw_write(&bw, 0, 1); bw_write(&bw, 0, 1); bw_write(&bw, 0, 2);
    bw_write(&bw, 0, 8); bw_write(&bw, 0, 8); bw_write(&bw, 3, 8); /* res 3 >= 1! */
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_MAPPING); cve_count++;

    /* 53. Mode nonzero windowtype */
    SETUP_THRU_RES();
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 16); bw_write(&bw, 0, 1); bw_write(&bw, 0, 1); bw_write(&bw, 0, 2);
    bw_write(&bw, 0, 8); bw_write(&bw, 0, 8); bw_write(&bw, 0, 8);
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 1); bw_write(&bw, 1, 16); bw_write(&bw, 0, 16); bw_write(&bw, 0, 8);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_MODE); cve_count++;

    /* 54. Mode mapping OOB */
    SETUP_THRU_RES();
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 16); bw_write(&bw, 0, 1); bw_write(&bw, 0, 1); bw_write(&bw, 0, 2);
    bw_write(&bw, 0, 8); bw_write(&bw, 0, 8); bw_write(&bw, 0, 8);
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 1); bw_write(&bw, 0, 16); bw_write(&bw, 0, 16); bw_write(&bw, 5, 8);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_MODE); cve_count++;

    /* 55. Setup framing bit == 0 */
    SETUP_THRU_RES();
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 16); bw_write(&bw, 0, 1); bw_write(&bw, 0, 1); bw_write(&bw, 0, 2);
    bw_write(&bw, 0, 8); bw_write(&bw, 0, 8); bw_write(&bw, 0, 8);
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 1); bw_write(&bw, 0, 16); bw_write(&bw, 0, 16); bw_write(&bw, 0, 8);
    bw_write(&bw, 0, 1); /* framing = 0! */
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_INVALID_HEADER); cve_count++;

    /* 56. Audio packet with non-zero packet_type bit + empty audio packet + truncated long block */
    SETUP_THRU_RES();
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 16); bw_write(&bw, 0, 1); bw_write(&bw, 0, 1); bw_write(&bw, 0, 2);
    bw_write(&bw, 0, 8); bw_write(&bw, 0, 8); bw_write(&bw, 0, 8);
    bw_write(&bw, 1, 6); /* 2 modes: mode 0 (bf=0), mode 1 (bf=1) */
    bw_write(&bw, 0, 1); bw_write(&bw, 0, 16); bw_write(&bw, 0, 16); bw_write(&bw, 0, 8);
    bw_write(&bw, 1, 1); bw_write(&bw, 0, 16); bw_write(&bw, 0, 16); bw_write(&bw, 0, 8);
    bw_write(&bw, 1, 1); /* framing = 1 */
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_OK);
    uint8_t bad_aud[2] = { 0x01, 0x00 }; /* packet_type = 1! */
    CHECK(rhn_vorbis_decode_packet_f32(dec, bad_aud, 1, dummy_out, 16, &dummy_f) == V_ERR_INVALID_PACKET);
    CHECK(rhn_vorbis_decode_packet_f32(dec, bad_aud, 0, dummy_out, 16, &dummy_f) == V_ERR_TRUNCATED);
    cve_count++;

    #undef SETUP_THRU_RES
    #undef SETUP_THRU_FLOOR

    /* --checked-exports C ABI boundary suite */
    int32_t res = 0;
    VorbisStreamInfo si;
    CHECK(rhn_vorbis_init_checked(NULL, &res) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_vorbis_init_checked(dec, &res) == RHENIUM_CHECKED_OK && res == V_OK);
    CHECK(rhn_vorbis_get_info_checked(dec, NULL, &res) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_vorbis_decode_header_checked(dec, NULL, 30, &res) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    uint8_t ogg_buf[64] = {0};
    /* Overlapping noalias ogg_src and pkt_scratch must be rejected! */
    CHECK(rhn_vorbis_decode_ogg_f32_checked(dec, ogg_buf, 32, ogg_buf, 32, dummy_out, 16, &si, &res)
          == RHENIUM_CHECKED_ERR_OVERLAP);
    CHECK(rhn_vorbis_decode_ogg_f32_checked(dec, NULL, 32, ogg_buf, 32, dummy_out, 16, &si, &res)
          == RHENIUM_CHECKED_ERR_NULL_POINTER);

    printf("PASS: vorbis.decoder %d adversarial CVEs & --checked-exports C ABI boundary suite\n", cve_count);
}

int main(void) {
    VorbisDecoder* dec = (VorbisDecoder*)malloc(sizeof(VorbisDecoder));
    VorbisStreamDecoder* st = (VorbisStreamDecoder*)malloc(sizeof(VorbisStreamDecoder));
    CHECK(dec != NULL && st != NULL);
    test_ffmpeg_differential_suite(dec);
    test_floor0_differential_suite(dec, st);
    test_synthetic_residue0_and_lookup2(dec);
    test_55_adversarial_cves(dec);
    free(st);
    free(dec);
    printf("ALL VORBIS TESTS PASSED (%llu assertions)\n", (unsigned long long)g_checks);
    return 0;
}
