/*
 * Copyright (c) 2026 Stanislav Pidhorskyi <stpidhorskyi@gmail.com>
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Comprehensive differential (vs real `ffmpeg -c:a libvorbis` & `-c:a vorbis`),
 * synthetic Residue 0 / lookup_type 2 / multi-channel, 55+ classic `libvorbis` &
 * `stb_vorbis` CVE & adversarial payload, PROT_NONE guard-page prefix truncation,
 * and `--checked-exports` C ABI boundary test suite for `vorbis.decoder`.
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
    CHECK(rhn_vorbis_decode_ogg_pcm16(dec, chain, chain_len, pkt_scratch, 65536, pcm_i16, MAX_SAMPLES, &ci0)
          == V_CHAINED_STREAM);
    CHECK(ci0.bytes_consumed == saved_mono_len && ci0.total_frames == saved_mono_frames);
    CHECK(rhn_vorbis_decode_ogg_pcm16(dec, chain + ci0.bytes_consumed, chain_len - ci0.bytes_consumed,
                                      pkt_scratch, 65536, pcm_i16, MAX_SAMPLES, &ci1) == V_OK);
    CHECK(ci1.bytes_consumed == saved_stereo_len && ci1.total_frames == saved_stereo_frames);
    printf("PASS: vorbis.decoder chained Ogg Vorbis streams (mono 44.1kHz -> stereo 48kHz, f32 & pcm16)\n");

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

    /* --- C. Floor 1 CVEs (31..38) --- */
    /* 31. Unsupported Floor 0 */
    bw_init(&bw, pkt, sizeof(pkt)); bw_write_setup_header_and_1cb(&bw, 1, 1);
    bw_write(&bw, 0, 6); bw_write(&bw, 0, 16);
    CHECK(feed_setup_cve(dec, 2, pkt, bw_bytes(&bw)) == V_ERR_UNSUPPORTED_FORMAT); cve_count++;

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
    CHECK(dec != NULL);
    test_ffmpeg_differential_suite(dec);
    test_synthetic_residue0_and_lookup2(dec);
    test_55_adversarial_cves(dec);
    free(dec);
    printf("ALL VORBIS TESTS PASSED (%llu assertions)\n", (unsigned long long)g_checks);
    return 0;
}
