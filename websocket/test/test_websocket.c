// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "websocket_frame.h"

_Static_assert(sizeof(WsFrameHeader) == 24, "WsFrameHeader LP64 zero-padding size");
_Static_assert(sizeof(WsUtf8State) == 4, "WsUtf8State LP64 zero-padding size");
_Static_assert(sizeof(WsClosePayload) == 8, "WsClosePayload LP64 zero-padding size");
_Static_assert(sizeof(WsMessageState) == 48, "WsMessageState LP64 zero-padding size");

#define ERR_OK                  0
#define ERR_INCOMPLETE          1
#define ERR_INVALID_ARG        -1
#define ERR_PROTOCOL           -2
#define ERR_PAYLOAD_TOO_LARGE  -3
#define ERR_INVALID_UTF8       -4
#define ERR_INVALID_CLOSE_CODE -5
#define ERR_BUF_TOO_SMALL      -6

#define WS_OP_CONTINUATION 0x0u
#define WS_OP_TEXT         0x1u
#define WS_OP_BINARY       0x2u
#define WS_OP_CLOSE        0x8u
#define WS_OP_PING         0x9u
#define WS_OP_PONG         0xau

#define WS_ROLE_ANY    0u
#define WS_ROLE_SERVER 1u
#define WS_ROLE_CLIENT 2u

#define WS_RSV_NONE 0x00u
#define WS_RSV1     0x04u
#define WS_RSV2     0x02u
#define WS_RSV3     0x01u

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        g_checks++;                                                                   \
        if (!(cond)) {                                                                \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));         \
            g_failures++;                                                             \
        }                                                                             \
    } while (0)

#define CHECK_EQ_I32(got, exp, msg)                                                   \
    do {                                                                              \
        int32_t _g = (got);                                                           \
        int32_t _e = (exp);                                                           \
        g_checks++;                                                                   \
        if (_g != _e) {                                                               \
            fprintf(stderr, "FAIL [%s:%d]: %s (got=%d exp=%d)\n",                     \
                    __FILE__, __LINE__, (msg), _g, _e);                               \
            g_failures++;                                                             \
        }                                                                             \
    } while (0)

#define CHECK_EQ_U64(got, exp, msg)                                                   \
    do {                                                                              \
        uint64_t _g = (got);                                                          \
        uint64_t _e = (exp);                                                          \
        g_checks++;                                                                   \
        if (_g != _e) {                                                               \
            fprintf(stderr, "FAIL [%s:%d]: %s (got=%llu exp=%llu)\n",                 \
                    __FILE__, __LINE__, (msg),                                        \
                    (unsigned long long)_g, (unsigned long long)_e);                  \
            g_failures++;                                                             \
        }                                                                             \
    } while (0)

static void ref_mask(uint8_t *buf, size_t len, const uint8_t key[4], uint64_t offset) {
    for (size_t i = 0; i < len; i++) {
        buf[i] ^= key[(offset + (uint64_t)i) & 3u];
    }
}

/* =========================================================================
 * 1. RFC 6455 §5.7 Official Framing Vectors
 * ========================================================================= */
static void test_rfc6455_official_vectors(void) {
    WsFrameHeader hdr;

    /* 1a. Single-frame unmasked text "Hello" */
    {
        const uint8_t wire[7] = { 0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f };
        CHECK_EQ_I32(rhn_ws_parse_frame_header(wire, sizeof(wire), WS_ROLE_CLIENT, WS_RSV_NONE, 1024, &hdr), ERR_OK, "rfc5.7 unmasked Hello");
        CHECK_EQ_U64(hdr.fin, 1, "fin=1");
        CHECK_EQ_U64(hdr.rsv, 0, "rsv=0");
        CHECK_EQ_U64(hdr.opcode, WS_OP_TEXT, "opcode=TEXT");
        CHECK_EQ_U64(hdr.masked, 0, "masked=0");
        CHECK_EQ_U64(hdr.header_len, 2, "header_len=2");
        CHECK_EQ_U64(hdr.payload_len, 5, "payload_len=5");
        CHECK_EQ_U64(hdr.is_control, 0, "not control");
        CHECK(memcmp(wire + hdr.header_len, "Hello", 5) == 0, "payload == Hello");
    }

    /* 1b. Single-frame masked text "Hello" (mask key 37 fa 21 3d) */
    {
        uint8_t wire[11] = { 0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58 };
        CHECK_EQ_I32(rhn_ws_parse_frame_header(wire, sizeof(wire), WS_ROLE_SERVER, WS_RSV_NONE, 1024, &hdr), ERR_OK, "rfc5.7 masked Hello");
        CHECK_EQ_U64(hdr.masked, 1, "masked=1");
        CHECK_EQ_U64(hdr.header_len, 6, "header_len=6");
        CHECK_EQ_U64(hdr.payload_len, 5, "payload_len=5");
        CHECK(hdr.mask_key[0] == 0x37 && hdr.mask_key[1] == 0xfa && hdr.mask_key[2] == 0x21 && hdr.mask_key[3] == 0x3d, "mask_key");
        CHECK_EQ_I32(rhn_ws_apply_mask(wire + 6, 5, hdr.mask_key, 4), ERR_OK, "unmask Hello");
        CHECK(memcmp(wire + 6, "Hello", 5) == 0, "unmasked == Hello");
    }

    /* 1c. Unmasked Ping "Hello" & Masked Pong "Hello" */
    {
        const uint8_t ping[7] = { 0x89, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f };
        CHECK_EQ_I32(rhn_ws_parse_frame_header(ping, sizeof(ping), WS_ROLE_CLIENT, WS_RSV_NONE, 1024, &hdr), ERR_OK, "rfc5.7 unmasked Ping");
        CHECK_EQ_U64(hdr.opcode, WS_OP_PING, "opcode=PING");
        CHECK_EQ_U64(hdr.is_control, 1, "is_control=1");

        uint8_t pong[11] = { 0x8a, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58 };
        CHECK_EQ_I32(rhn_ws_parse_frame_header(pong, sizeof(pong), WS_ROLE_SERVER, WS_RSV_NONE, 1024, &hdr), ERR_OK, "rfc5.7 masked Pong");
        CHECK_EQ_U64(hdr.opcode, WS_OP_PONG, "opcode=PONG");
        CHECK_EQ_U64(hdr.is_control, 1, "is_control=1");
        CHECK_EQ_I32(rhn_ws_apply_mask(pong + 6, 5, hdr.mask_key, 4), ERR_OK, "unmask Pong");
        CHECK(memcmp(pong + 6, "Hello", 5) == 0, "pong payload == Hello");
    }

    /* 1d. 256-byte binary message (16-bit length) & 65536-byte binary message (64-bit length) */
    {
        const uint8_t b256[4] = { 0x82, 0x7e, 0x01, 0x00 };
        CHECK_EQ_I32(rhn_ws_parse_frame_header(b256, sizeof(b256), WS_ROLE_CLIENT, WS_RSV_NONE, 100000, &hdr), ERR_OK, "rfc5.7 256B bin");
        CHECK_EQ_U64(hdr.header_len, 4, "256B header_len=4");
        CHECK_EQ_U64(hdr.payload_len, 256, "256B payload_len=256");

        const uint8_t b64k[10] = { 0x82, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00 };
        CHECK_EQ_I32(rhn_ws_parse_frame_header(b64k, sizeof(b64k), WS_ROLE_CLIENT, WS_RSV_NONE, 100000, &hdr), ERR_OK, "rfc5.7 64KiB bin");
        CHECK_EQ_U64(hdr.header_len, 10, "64KiB header_len=10");
        CHECK_EQ_U64(hdr.payload_len, 65536, "64KiB payload_len=65536");

        /* Max valid 63-bit length (0x7fffffffffffffff) with masked header = 14 bytes */
        const uint8_t bmax[14] = { 0x82, 0xff, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 2, 3, 4 };
        CHECK_EQ_I32(rhn_ws_parse_frame_header(bmax, sizeof(bmax), WS_ROLE_SERVER, WS_RSV_NONE, UINT64_C(0x7fffffffffffffff), &hdr), ERR_OK, "max 63-bit len");
        CHECK_EQ_U64(hdr.header_len, 14, "max header_len=14");
        CHECK_EQ_U64(hdr.payload_len, UINT64_C(0x7fffffffffffffff), "max payload_len=2^63-1");
    }
}

/* =========================================================================
 * 2. Autobahn Header Protocol & Adversarial Edge Cases
 * ========================================================================= */
static void test_header_adversarial(void) {
    WsFrameHeader hdr, z_hdr;
    memset(&z_hdr, 0, sizeof(z_hdr));
    uint8_t buf[16];
    memset(buf, 0, sizeof(buf));

    /* Incomplete prefixes: 0B, 1B, 16-bit trunc (2B,3B), 64-bit trunc (2..9B), mask trunc */
    memset(&hdr, 0xaa, sizeof(hdr));
    CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 0, WS_ROLE_ANY, WS_RSV_NONE, 1024, &hdr), ERR_INCOMPLETE, "0B incomplete");
    CHECK(memcmp(&hdr, &z_hdr, sizeof(hdr)) == 0, "0B hdr zeroed");
    CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 1, WS_ROLE_ANY, WS_RSV_NONE, 1024, &hdr), ERR_INCOMPLETE, "1B incomplete");

    buf[0] = 0x82; buf[1] = 126;
    CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 2, WS_ROLE_ANY, WS_RSV_NONE, 1024, &hdr), ERR_INCOMPLETE, "16b trunc 2B");
    CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 3, WS_ROLE_ANY, WS_RSV_NONE, 1024, &hdr), ERR_INCOMPLETE, "16b trunc 3B");

    buf[0] = 0x82; buf[1] = 127;
    for (size_t n = 2; n <= 9; n++) {
        CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, n, WS_ROLE_ANY, WS_RSV_NONE, 100000, &hdr), ERR_INCOMPLETE, "64b trunc");
    }

    /* Masked header truncated before mask_key */
    buf[0] = 0x82; buf[1] = 0x85; /* len=5, masked -> need 6B */
    CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 5, WS_ROLE_SERVER, WS_RSV_NONE, 1024, &hdr), ERR_INCOMPLETE, "masked 7b trunc 5B");
    buf[0] = 0x82; buf[1] = 0xfe; buf[2] = 0x01; buf[3] = 0x00; /* len=256, masked -> need 8B */
    CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 7, WS_ROLE_SERVER, WS_RSV_NONE, 1024, &hdr), ERR_INCOMPLETE, "masked 16b trunc 7B");
    buf[0] = 0x82; buf[1] = 0xff; memset(buf + 2, 0, 8); buf[7] = 1; /* len=65536, masked -> need 14B */
    CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 13, WS_ROLE_SERVER, WS_RSV_NONE, 100000, &hdr), ERR_INCOMPLETE, "masked 64b trunc 13B");

    /* Non-minimal 16-bit lengths: 0, 1, 125 MUST fail with ERR_PROTOCOL */
    const uint16_t bad16[3] = { 0, 1, 125 };
    for (size_t i = 0; i < 3; i++) {
        buf[0] = 0x82; buf[1] = 126;
        buf[2] = (uint8_t)(bad16[i] >> 8); buf[3] = (uint8_t)(bad16[i] & 0xffu);
        memset(&hdr, 0xaa, sizeof(hdr));
        CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 4, WS_ROLE_ANY, WS_RSV_NONE, 100000, &hdr), ERR_PROTOCOL, "non-minimal 16-bit len");
        CHECK(memcmp(&hdr, &z_hdr, sizeof(hdr)) == 0, "non-minimal 16-bit hdr zeroed");
    }

    /* Non-minimal 64-bit lengths: 0, 125, 126, 65535 MUST fail with ERR_PROTOCOL */
    const uint64_t bad64[4] = { 0, 125, 126, 65535 };
    for (size_t i = 0; i < 4; i++) {
        buf[0] = 0x82; buf[1] = 127;
        for (int b = 0; b < 8; b++) buf[2 + b] = (uint8_t)((bad64[i] >> (56 - b * 8)) & 0xffu);
        CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 10, WS_ROLE_ANY, WS_RSV_NONE, 100000, &hdr), ERR_PROTOCOL, "non-minimal 64-bit len");
    }

    /* MSB-set 64-bit lengths (RFC 6455 §5.2): 0x8000000000000000 & 0xffffffffffffffff -> ERR_PROTOCOL */
    buf[0] = 0x82; buf[1] = 127;
    memset(buf + 2, 0, 8); buf[2] = 0x80;
    CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 10, WS_ROLE_ANY, WS_RSV_NONE, UINT64_MAX, &hdr), ERR_PROTOCOL, "MSB=1 64-bit len 2^63");
    memset(buf + 2, 0xff, 8);
    CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 10, WS_ROLE_ANY, WS_RSV_NONE, UINT64_MAX, &hdr), ERR_PROTOCOL, "MSB=1 64-bit len all-1s");

    /* Reserved opcodes: 0x3..0x7 and 0xB..0xF -> ERR_PROTOCOL immediately on 2 bytes! */
    for (uint8_t op = 0; op < 16; op++) {
        bool valid_op = (op <= 2u) || (op >= 8u && op <= 10u);
        buf[0] = (uint8_t)(0x80u | op);
        buf[1] = 0x00;
        int32_t rc = rhn_ws_parse_frame_header(buf, 2, WS_ROLE_ANY, WS_RSV_NONE, 1024, &hdr);
        CHECK_EQ_I32(rc, valid_op ? ERR_OK : ERR_PROTOCOL, "opcode validity sweep 0..15");
    }

    /* RSV1/RSV2/RSV3 bit rejection & selective allowed_rsv (Autobahn 3.x) */
    for (uint8_t rsv = 1; rsv <= 7; rsv++) {
        buf[0] = (uint8_t)(0x81u | (rsv << 4));
        buf[1] = 0x00;
        CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 2, WS_ROLE_ANY, WS_RSV_NONE, 1024, &hdr), ERR_PROTOCOL, "disallowed RSV rejected");
    }
    buf[0] = 0xc1; buf[1] = 0x00; /* FIN=1, RSV1=1, TEXT */
    CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 2, WS_ROLE_ANY, WS_RSV1, 1024, &hdr), ERR_OK, "allowed RSV1 accepted");
    CHECK_EQ_U64(hdr.rsv, WS_RSV1, "hdr.rsv == WS_RSV1");
    buf[0] = 0xe1; buf[1] = 0x00; /* RSV1|RSV2 with only RSV1 allowed */
    CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 2, WS_ROLE_ANY, WS_RSV1, 1024, &hdr), ERR_PROTOCOL, "extra RSV2 rejected");

    /* Role MASK enforcement (RFC 6455 §5.1) */
    buf[0] = 0x81; buf[1] = 0x00; /* unmasked */
    CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 2, WS_ROLE_SERVER, WS_RSV_NONE, 1024, &hdr), ERR_PROTOCOL, "server rejects unmasked");
    CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 2, WS_ROLE_CLIENT, WS_RSV_NONE, 1024, &hdr), ERR_OK, "client accepts unmasked");
    buf[0] = 0x81; buf[1] = 0x80; /* masked */
    CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 6, WS_ROLE_CLIENT, WS_RSV_NONE, 1024, &hdr), ERR_PROTOCOL, "client rejects masked");
    CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 6, WS_ROLE_SERVER, WS_RSV_NONE, 1024, &hdr), ERR_OK, "server accepts masked");

    /* Control frames: fragmented (FIN=0) or len>125 (126/127) -> ERR_PROTOCOL immediately on 2B! */
    const uint8_t ctrls[3] = { WS_OP_CLOSE, WS_OP_PING, WS_OP_PONG };
    for (size_t i = 0; i < 3; i++) {
        buf[0] = ctrls[i]; buf[1] = 0x00; /* FIN=0 */
        CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 2, WS_ROLE_ANY, WS_RSV_NONE, 1024, &hdr), ERR_PROTOCOL, "fragmented control rejected");
        buf[0] = (uint8_t)(0x80u | ctrls[i]); buf[1] = 126; /* len=126 */
        CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 2, WS_ROLE_ANY, WS_RSV_NONE, 1024, &hdr), ERR_PROTOCOL, "control len 126 rejected at 2B");
        buf[1] = 127; /* len=127 */
        CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 2, WS_ROLE_ANY, WS_RSV_NONE, 1024, &hdr), ERR_PROTOCOL, "control len 127 rejected at 2B");
        buf[1] = 125; /* len=125 valid */
        CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 2, WS_ROLE_ANY, WS_RSV_NONE, 1024, &hdr), ERR_OK, "control len 125 accepted");
    }

    /* max_payload_len enforcement */
    buf[0] = 0x82; buf[1] = 100;
    CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 2, WS_ROLE_ANY, WS_RSV_NONE, 99, &hdr), ERR_PAYLOAD_TOO_LARGE, "payload > max rejected");
    CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 2, WS_ROLE_ANY, WS_RSV_NONE, 100, &hdr), ERR_OK, "payload == max accepted");

    /* Invalid role / allowed_rsv args */
    CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 2, 3, WS_RSV_NONE, 1024, &hdr), ERR_INVALID_ARG, "invalid role=3");
    CHECK_EQ_I32(rhn_ws_parse_frame_header(buf, 2, WS_ROLE_ANY, 8, 1024, &hdr), ERR_INVALID_ARG, "invalid allowed_rsv=8");
}

/* =========================================================================
 * 3. SIMD XOR Masking Differential & Streaming Offset Tests
 * ========================================================================= */
static void test_simd_masking(void) {
    const uint8_t key[4] = { 0xa5, 0x3c, 0xf1, 0x09 };
    const uint64_t offsets[7] = { 0, 1, 2, 3, 17, UINT64_MAX - 1u, UINT64_MAX };
    uint8_t a[140], b[140], dst[140];

    for (size_t oi = 0; oi < 7; oi++) {
        uint64_t off = offsets[oi];
        for (size_t len = 0; len <= 100; len++) {
            for (size_t i = 0; i < len; i++) {
                a[i] = (uint8_t)((i * 29u + oi * 7u + 3u) & 0xffu);
                b[i] = a[i];
            }
            ref_mask(b, len, key, off);
            CHECK_EQ_I32(rhn_ws_apply_mask_copy(a, len, dst, len, key, 4, off), ERR_OK, "mask_copy");
            CHECK(len == 0 || memcmp(dst, b, len) == 0, "mask_copy matches ref");
            CHECK_EQ_I32(rhn_ws_apply_mask_offset(a, len, key, 4, off), ERR_OK, "mask_offset in-place");
            CHECK(len == 0 || memcmp(a, b, len) == 0, "mask_offset matches ref");
            /* Applying twice is identity */
            CHECK_EQ_I32(rhn_ws_apply_mask_offset(a, len, key, 4, off), ERR_OK, "mask_offset round-trip");
            for (size_t i = 0; i < len; i++) {
                if (a[i] != (uint8_t)((i * 29u + oi * 7u + 3u) & 0xffu)) {
                    CHECK(0, "mask involutive identity");
                    break;
                }
            }
        }
    }

    /* Multi-chunk odd-boundary streaming unmasking of a 137-byte payload */
    uint8_t orig[137], masked[137];
    for (size_t i = 0; i < sizeof(orig); i++) orig[i] = (uint8_t)(i ^ 0x5au);
    memcpy(masked, orig, sizeof(orig));
    CHECK_EQ_I32(rhn_ws_apply_mask(masked, sizeof(masked), key, 4), ERR_OK, "mask 137B");
    const size_t chunks[] = { 1, 2, 19, 3, 32, 17, 1, 62 };
    size_t pos = 0;
    for (size_t c = 0; c < sizeof(chunks) / sizeof(chunks[0]); c++) {
        CHECK_EQ_I32(rhn_ws_apply_mask_offset(masked + pos, chunks[c], key, 4, (uint64_t)pos), ERR_OK, "stream unmask chunk");
        pos += chunks[c];
    }
    CHECK_EQ_U64(pos, sizeof(orig), "all 137B covered");
    CHECK(memcmp(masked, orig, sizeof(orig)) == 0, "streaming chunk unmask matches original");

    /* Invalid mask key len */
    CHECK_EQ_I32(rhn_ws_apply_mask(a, 16, key, 3), ERR_INVALID_ARG, "mask key len=3 rejected");
    CHECK_EQ_I32(rhn_ws_apply_mask_copy(a, 16, dst, 15, key, 4, 0), ERR_INVALID_ARG, "mask_copy len mismatch");
}

/* =========================================================================
 * 4. Strict RFC 3629 UTF-8 & Autobahn Section 6 Vectors
 * ========================================================================= */
static void test_utf8_autobahn(void) {
    /* Valid UTF-8 boundary cases including 48B SIMD ASCII prefix + multi-byte codepoints */
    const uint8_t valid_mix[] =
        "0123456789abcdef0123456789abcdef0123456789abcdef" /* 48B ASCII */
        "\xc2\x80"           /* U+0080 min 2B */
        "\xdf\xbf"           /* U+07FF max 2B */
        "\xe0\xa0\x80"       /* U+0800 min 3B */
        "\xed\x9f\xbf"       /* U+D7FF before surrogates */
        "\xee\x80\x80"       /* U+E000 after surrogates */
        "\xef\xbf\xbf"       /* U+FFFF max 3B */
        "\xf0\x90\x80\x80"   /* U+10000 min 4B */
        "\xf4\x8f\xbf\xbf"   /* U+10FFFF max Unicode */
        "\xe2\x82\xac"       /* Euro sign */
        "\xf0\x9f\x9a\x80";  /* Rocket emoji */
    size_t vlen = sizeof(valid_mix) - 1;
    CHECK_EQ_I32(rhn_ws_validate_utf8(valid_mix, vlen), ERR_OK, "valid UTF-8 boundaries");

    /* Stream valid_mix 1 byte at a time AND at every 2-chunk split */
    {
        WsUtf8State st;
        rhn_ws_utf8_init(&st);
        for (size_t i = 0; i < vlen; i++) {
            CHECK_EQ_I32(rhn_ws_utf8_update(&st, valid_mix + i, 1), ERR_OK, "utf8 1B stream");
        }
        CHECK_EQ_I32(rhn_ws_utf8_finish(&st), ERR_OK, "utf8 1B finish");
    }
    for (size_t sp = 0; sp <= vlen; sp++) {
        WsUtf8State st;
        rhn_ws_utf8_init(&st);
        CHECK_EQ_I32(rhn_ws_utf8_update(&st, valid_mix, sp), ERR_OK, "utf8 split part1");
        CHECK_EQ_I32(rhn_ws_utf8_update(&st, valid_mix + sp, vlen - sp), ERR_OK, "utf8 split part2");
        CHECK_EQ_I32(rhn_ws_utf8_finish(&st), ERR_OK, "utf8 split finish");
    }

    /* Invalid Autobahn 6.x UTF-8 sequences (all must fail!) */
    static const struct { const char *name; uint8_t bytes[8]; size_t len; } bad_utf8[] = {
        { "bare cont 0x80",       { 0x80 }, 1 },
        { "bare cont 0xbf",       { 0xbf }, 1 },
        { "overlong 2B C0 80",    { 0xc0, 0x80 }, 2 },
        { "overlong 2B C1 BF",    { 0xc1, 0xbf }, 2 },
        { "overlong 3B E0 80 80", { 0xe0, 0x80, 0x80 }, 3 },
        { "overlong 3B E0 9F BF", { 0xe0, 0x9f, 0xbf }, 3 },
        { "surrogate U+D800",     { 0xed, 0xa0, 0x80 }, 3 },
        { "surrogate U+DBFF",     { 0xed, 0xaf, 0xbf }, 3 },
        { "surrogate U+DC00",     { 0xed, 0xb0, 0x80 }, 3 },
        { "surrogate U+DFFF",     { 0xed, 0xbf, 0xbf }, 3 },
        { "overlong 4B F0 80..",  { 0xf0, 0x80, 0x80, 0x80 }, 4 },
        { "overlong 4B F0 8F..",  { 0xf0, 0x8f, 0xbf, 0xbf }, 4 },
        { "above 10FFFF F4 90..", { 0xf4, 0x90, 0x80, 0x80 }, 4 },
        { "invalid lead F5",      { 0xf5, 0x80, 0x80, 0x80 }, 4 },
        { "invalid byte FE",      { 0xfe }, 1 },
        { "invalid byte FF",      { 0xff }, 1 },
        { "trunc 2B",             { 0xc2 }, 1 },
        { "trunc 3B (1B)",        { 0xe2 }, 1 },
        { "trunc 3B (2B)",        { 0xe2, 0x82 }, 2 },
        { "trunc 4B (3B)",        { 0xf0, 0x9f, 0x9a }, 3 },
        { "trunc + ASCII",        { 0xe2, 0x82, 0x41 }, 3 },
    };
    for (size_t i = 0; i < sizeof(bad_utf8) / sizeof(bad_utf8[0]); i++) {
        CHECK_EQ_I32(rhn_ws_validate_utf8(bad_utf8[i].bytes, bad_utf8[i].len), ERR_INVALID_UTF8, bad_utf8[i].name);
    }

    /* L6: SIMD ASCII fast-path exit into invalid UTF-8 rejection at EVERY position 0..47 */
    {
        uint8_t ascii48[48];
        for (size_t pos = 0; pos < 48; pos++) {
            memset(ascii48, 'A', sizeof(ascii48));
            ascii48[pos] = 0x80; /* stray continuation byte inside 48B ASCII buffer */
            CHECK_EQ_I32(rhn_ws_validate_utf8(ascii48, sizeof(ascii48)), ERR_INVALID_UTF8, "SIMD UTF-8 bad 0x80 at pos");
            ascii48[pos] = 0xc0; /* overlong lead byte */
            CHECK_EQ_I32(rhn_ws_validate_utf8(ascii48, sizeof(ascii48)), ERR_INVALID_UTF8, "SIMD UTF-8 bad 0xC0 at pos");
            ascii48[pos] = 0xff; /* invalid 0xFF */
            CHECK_EQ_I32(rhn_ws_validate_utf8(ascii48, sizeof(ascii48)), ERR_INVALID_UTF8, "SIMD UTF-8 bad 0xFF at pos");
        }
    }

    /* Fail-fast check: 0xED 0xA0 fails immediately on byte 2 BEFORE byte 3 arrives! */
    {
        WsUtf8State st;
        rhn_ws_utf8_init(&st);
        const uint8_t b0 = 0xed, b1 = 0xa0, b2 = 0x80;
        CHECK_EQ_I32(rhn_ws_utf8_update(&st, &b0, 1), ERR_OK, "fail-fast ED lead ok");
        CHECK_EQ_I32(rhn_ws_utf8_update(&st, &b1, 1), ERR_INVALID_UTF8, "fail-fast ED A0 fails immediately on byte 2");
        CHECK_EQ_I32(rhn_ws_utf8_update(&st, &b2, 1), ERR_INVALID_UTF8, "sticky reject persists");
        CHECK_EQ_I32(rhn_ws_utf8_finish(&st), ERR_INVALID_UTF8, "finish stays rejected");
        st.state = 9; /* corrupted */
        CHECK_EQ_I32(rhn_ws_utf8_update(&st, &b0, 1), ERR_INVALID_ARG, "corrupted utf8 state rejected");
        CHECK_EQ_I32(rhn_ws_utf8_finish(&st), ERR_INVALID_ARG, "corrupted utf8 finish rejected");
    }
}

/* =========================================================================
 * 5. Close Payload Exhaustive 0..65535 Code Sweep & Validation (Autobahn 7.x)
 * ========================================================================= */
static void test_close_codes_and_payloads(void) {
    /* Exhaustive sweep over all 65,536 uint16_t values */
    for (uint32_t c = 0; c <= 65535u; c++) {
        bool exp = (c >= 1000u && c <= 1003u)
                || (c >= 1007u && c <= 1011u)
                || (c >= 3000u && c <= 4999u);
        if (rhn_ws_is_valid_close_code((uint16_t)c) != exp) {
            CHECK(0, "close code exhaustive mismatch");
            break;
        }
    }
    g_checks++; /* record sweep */

    /* Spot-check specifically mandated forbidden codes */
    const uint16_t forbidden[] = { 0, 999, 1004, 1005, 1006, 1012, 1013, 1014, 1015, 1016, 2999, 5000, 65535 };
    for (size_t i = 0; i < sizeof(forbidden) / sizeof(forbidden[0]); i++) {
        CHECK(!rhn_ws_is_valid_close_code(forbidden[i]), "forbidden close code rejected");
    }

    WsClosePayload cp, z_cp;
    memset(&z_cp, 0, sizeof(z_cp));
    uint8_t buf[130] = { 0 };
    size_t out_len = 999;

    /* 0-byte Close payload (including (NULL, 0)) -> valid, has_code=0 */
    CHECK_EQ_I32(rhn_ws_parse_close_payload(buf, 0, &cp), ERR_OK, "0B close valid");
    CHECK_EQ_U64(cp.has_code, 0, "0B close has_code=0");
    CHECK_EQ_I32(rhn_ws_parse_close_payload(NULL, 0, &cp), ERR_OK, "NULL,0 close valid");

    /* 1-byte Close payload -> ERR_INVALID_CLOSE_CODE (Autobahn 7.3.2) */
    buf[0] = 0x03;
    memset(&cp, 0xaa, sizeof(cp));
    CHECK_EQ_I32(rhn_ws_parse_close_payload(buf, 1, &cp), ERR_INVALID_CLOSE_CODE, "1B close rejected");
    CHECK(memcmp(&cp, &z_cp, sizeof(cp)) == 0, "1B close out zeroed");

    /* 126-byte Close payload -> ERR_PROTOCOL */
    memset(buf, 'a', sizeof(buf));
    buf[0] = 0x03; buf[1] = 0xe8;
    CHECK_EQ_I32(rhn_ws_parse_close_payload(buf, 126, &cp), ERR_PROTOCOL, "126B close rejected");

    /* Valid 125-byte Close payload (code 1000 + 123B ASCII reason) */
    CHECK_EQ_I32(rhn_ws_parse_close_payload(buf, 125, &cp), ERR_OK, "125B close accepted");
    CHECK_EQ_U64(cp.has_code, 1, "125B close has_code=1");
    CHECK_EQ_U64(cp.code, 1000, "125B close code=1000");
    CHECK_EQ_U64(cp.reason_offset, 2, "125B close reason_offset=2");
    CHECK_EQ_U64(cp.reason_len, 123, "125B close reason_len=123");

    /* Valid close code + invalid UTF-8 reason -> ERR_INVALID_UTF8 */
    const uint8_t bad_reason[5] = { 0x03, 0xe8, 0xed, 0xa0, 0x80 };
    memset(&cp, 0xaa, sizeof(cp));
    CHECK_EQ_I32(rhn_ws_parse_close_payload(bad_reason, 5, &cp), ERR_INVALID_UTF8, "close invalid UTF-8 reason");
    CHECK(memcmp(&cp, &z_cp, sizeof(cp)) == 0, "close bad utf8 zeroed");

    /* Encode close payload round-trip & atomic dst guard */
    const uint8_t reason[] = "bye \xe2\x82\xac";
    uint8_t dst[32];
    memset(dst, 0x55, sizeof(dst));
    uint8_t guard[32];
    memset(guard, 0x55, sizeof(guard));
    out_len = 999;
    CHECK_EQ_I32(rhn_ws_encode_close_payload(1000, reason, sizeof(reason) - 1, dst, 4, &out_len), ERR_BUF_TOO_SMALL, "encode close buf too small");
    CHECK_EQ_U64(out_len, 0, "encode close out_len=0");
    CHECK(memcmp(dst, guard, sizeof(dst)) == 0, "encode close dst untouched on error");

    CHECK_EQ_I32(rhn_ws_encode_close_payload(1005, reason, sizeof(reason) - 1, dst, sizeof(dst), &out_len), ERR_INVALID_CLOSE_CODE, "encode forbidden 1005");
    CHECK_EQ_I32(rhn_ws_encode_close_payload(1000, reason, sizeof(reason) - 1, dst, sizeof(dst), &out_len), ERR_OK, "encode close ok");
    CHECK_EQ_U64(out_len, 2 + sizeof(reason) - 1, "encode close len");
    CHECK_EQ_I32(rhn_ws_parse_close_payload(dst, out_len, &cp), ERR_OK, "encode->parse close rt");
    CHECK_EQ_U64(cp.code, 1000, "rt close code=1000");
    CHECK(memcmp(dst + cp.reason_offset, reason, cp.reason_len) == 0, "rt close reason");
}

/* =========================================================================
 * 6. Fragmentation & Control-Interleaving State Machine (Autobahn 5.x & 6.x)
 * ========================================================================= */
static void test_fragmentation_state_machine(void) {
    WsMessageState st;
    WsFrameHeader h;

    /* 6a. Fragmented Text with UTF-8 split mid-codepoint + interleaved Ping + Pong + empty Cont */
    CHECK_EQ_I32(rhn_ws_msg_init(&st, WS_ROLE_SERVER, WS_RSV_NONE, 1024), ERR_OK, "msg init");

    /* Fragment 1: Text FIN=0, payload = "hi " + [0xE2, 0x82] (first 2 bytes of Euro) */
    const uint8_t f1[5] = { 'h', 'i', ' ', 0xe2, 0x82 };
    memset(&h, 0, sizeof(h));
    h.fin = 0; h.opcode = WS_OP_TEXT; h.masked = 1; h.payload_len = 5;
    CHECK_EQ_I32(rhn_ws_msg_process_frame(&st, &h, f1, 5), ERR_OK, "frag1 mid-utf8 ok");
    CHECK_EQ_U64(st.active_opcode, WS_OP_TEXT, "active_opcode=TEXT");

    /* Interleaved Ping with non-UTF-8 binary bytes (RFC 6455 §5.5 allows arbitrary binary in Ping!) */
    const uint8_t ping_bin[4] = { 0xff, 0xfe, 0xed, 0xa0 };
    memset(&h, 0, sizeof(h));
    h.fin = 1; h.opcode = WS_OP_PING; h.masked = 1; h.payload_len = 4;
    CHECK_EQ_I32(rhn_ws_msg_process_frame(&st, &h, ping_bin, 4), ERR_OK, "interleaved binary Ping inside fragmented Text");
    CHECK_EQ_U64(st.active_opcode, WS_OP_TEXT, "Ping preserves active_opcode=TEXT");

    /* Empty Continuation frame FIN=0 */
    memset(&h, 0, sizeof(h));
    h.fin = 0; h.opcode = WS_OP_CONTINUATION; h.masked = 1; h.payload_len = 0;
    CHECK_EQ_I32(rhn_ws_msg_process_frame(&st, &h, ping_bin, 0), ERR_OK, "empty cont FIN=0 ok");

    /* Fragment 2: Continuation FIN=1, payload = [0xAC] (completes Euro) + [F0 9F 9A 80] (Rocket) */
    const uint8_t f2[5] = { 0xac, 0xf0, 0x9f, 0x9a, 0x80 };
    memset(&h, 0, sizeof(h));
    h.fin = 1; h.opcode = WS_OP_CONTINUATION; h.masked = 1; h.payload_len = 5;
    CHECK_EQ_I32(rhn_ws_msg_process_frame(&st, &h, f2, 5), ERR_OK, "frag2 completes UTF-8 cleanly");
    CHECK_EQ_U64(st.active_opcode, 0, "message complete -> idle");

    /* Interleaved streaming Close frame fed 1 byte at a time during fragmented Text! */
    const uint8_t f3[2] = { 0xf0, 0x9f }; /* first 2B of Rocket */
    memset(&h, 0, sizeof(h));
    h.fin = 0; h.opcode = WS_OP_TEXT; h.masked = 1; h.payload_len = 2;
    CHECK_EQ_I32(rhn_ws_msg_process_frame(&st, &h, f3, 2), ERR_OK, "start rocket frag");

    const uint8_t close_pl[6] = { 0x03, 0xe8, 'd', 'o', 'n', 'e' };
    memset(&h, 0, sizeof(h));
    h.fin = 1; h.opcode = WS_OP_CLOSE; h.masked = 1; h.payload_len = 6;
    CHECK_EQ_I32(rhn_ws_msg_begin_frame(&st, &h), ERR_OK, "stream close begin");
    for (size_t i = 0; i < 6; i++) {
        CHECK_EQ_I32(rhn_ws_msg_feed_payload(&st, close_pl + i, 1), ERR_OK, "stream close byte");
    }
    CHECK_EQ_I32(rhn_ws_msg_end_frame(&st), ERR_OK, "stream close end");
    CHECK_EQ_U64(st.close_received, 1, "close_received=1");
    CHECK_EQ_U64(st.close_code, 1000, "close_code=1000");

    /* Finish Rocket after interleaved Close */
    const uint8_t f4[2] = { 0x9a, 0x80 };
    memset(&h, 0, sizeof(h));
    h.fin = 1; h.opcode = WS_OP_CONTINUATION; h.masked = 1; h.payload_len = 2;
    CHECK_EQ_I32(rhn_ws_msg_process_frame(&st, &h, f4, 2), ERR_OK, "rocket finishes after interleaved Close");

    /* L2: Second empty Close frame preserves the FIRST Close frame's status code (1000) */
    memset(&h, 0, sizeof(h));
    h.fin = 1; h.opcode = WS_OP_CLOSE; h.masked = 1; h.payload_len = 0;
    CHECK_EQ_I32(rhn_ws_msg_process_frame(&st, &h, NULL, 0), ERR_OK, "second empty close (NULL,0) ok");
    CHECK_EQ_U64(st.close_received, 1, "close_received stays 1");
    CHECK_EQ_U64(st.close_code, 1000, "first close_code 1000 preserved");

    /* M1: RFC 7692 permessage-deflate compressed "Hello" (c1 07 f2 48 cd c9 c9 07 00) with WS_RSV1! */
    {
        const uint8_t rfc7692_hello[9] = { 0xc1, 0x07, 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00 };
        CHECK_EQ_I32(rhn_ws_msg_init(&st, WS_ROLE_CLIENT, WS_RSV1, 1024), ERR_OK, "init permessage-deflate");
        WsFrameHeader ph;
        CHECK_EQ_I32(rhn_ws_parse_frame_header(rfc7692_hello, sizeof(rfc7692_hello), WS_ROLE_CLIENT, WS_RSV1, 1024, &ph), ERR_OK, "parse RFC7692 RSV1 Hello");
        CHECK_EQ_U64(ph.rsv, WS_RSV1, "RFC7692 rsv=WS_RSV1");
        CHECK_EQ_I32(rhn_ws_msg_process_frame(&st, &ph, rfc7692_hello + ph.header_len, (size_t)ph.payload_len), ERR_OK, "M1 compressed Text accepted when RSV1 allowed");
        /* Confirm msg_rsv cleared after compressed msg: invalid uncompressed Text MUST fail! */
        const uint8_t bad_txt[2] = { 0xc0, 0x80 };
        memset(&h, 0, sizeof(h));
        h.fin = 1; h.rsv = 0; h.opcode = WS_OP_TEXT; h.payload_len = 2;
        CHECK_EQ_I32(rhn_ws_msg_process_frame(&st, &h, bad_txt, 2), ERR_INVALID_UTF8, "uncompressed bad UTF-8 rejected after compressed msg");
        CHECK_EQ_I32(rhn_ws_msg_init(&st, WS_ROLE_CLIENT, WS_RSV1, 1024), ERR_OK, "re-init after bad utf8");

        /* RFC 7692 §6.1: RSV1 MUST be rejected on control frames and continuation frames! */
        memset(&h, 0, sizeof(h));
        h.fin = 1; h.rsv = WS_RSV1; h.opcode = WS_OP_PING; h.payload_len = 0;
        CHECK_EQ_I32(rhn_ws_msg_begin_frame(&st, &h), ERR_PROTOCOL, "M1 RSV1 on Ping rejected");

        CHECK_EQ_I32(rhn_ws_msg_init(&st, WS_ROLE_CLIENT, WS_RSV1, 1024), ERR_OK, "re-init RSV1 cont test");
        memset(&h, 0, sizeof(h));
        h.fin = 0; h.rsv = WS_RSV1; h.opcode = WS_OP_TEXT; h.payload_len = 2;
        CHECK_EQ_I32(rhn_ws_msg_process_frame(&st, &h, rfc7692_hello + 2, 2), ERR_OK, "M1 compressed frag1 ok");
        h.fin = 1; h.rsv = WS_RSV1; h.opcode = WS_OP_CONTINUATION; h.payload_len = 2;
        CHECK_EQ_I32(rhn_ws_msg_begin_frame(&st, &h), ERR_PROTOCOL, "M1 RSV1 on Continuation rejected");
    }

    /* L1 & L6: State-machine error paths & corrupted state validation */
    {
        CHECK_EQ_I32(rhn_ws_msg_init(&st, 3, WS_RSV_NONE, 1024), ERR_INVALID_ARG, "L6 msg_init bad role");
        CHECK_EQ_I32(rhn_ws_msg_init(&st, WS_ROLE_ANY, 8, 1024), ERR_INVALID_ARG, "L6 msg_init bad rsv");
        CHECK_EQ_I32(rhn_ws_msg_init(&st, WS_ROLE_ANY, WS_RSV_NONE, UINT64_MAX), ERR_INVALID_ARG, "L6 msg_init max>2^63-1");

        /* Role mismatch, disallowed RSV, and oversized control frame in begin_frame */
        CHECK_EQ_I32(rhn_ws_msg_init(&st, WS_ROLE_SERVER, WS_RSV_NONE, 1024), ERR_OK, "L6 role check init");
        memset(&h, 0, sizeof(h));
        h.fin = 1; h.opcode = WS_OP_TEXT; h.masked = 0; h.payload_len = 0;
        CHECK_EQ_I32(rhn_ws_msg_begin_frame(&st, &h), ERR_PROTOCOL, "L6 begin_frame role mismatch");

        CHECK_EQ_I32(rhn_ws_msg_init(&st, WS_ROLE_ANY, WS_RSV_NONE, 1024), ERR_OK, "L6 rsv check init");
        h.rsv = WS_RSV1;
        CHECK_EQ_I32(rhn_ws_msg_begin_frame(&st, &h), ERR_PROTOCOL, "L6 begin_frame disallowed rsv");

        CHECK_EQ_I32(rhn_ws_msg_init(&st, WS_ROLE_ANY, WS_RSV_NONE, 1024), ERR_OK, "L6 ctrl check init");
        h.rsv = 0; h.opcode = WS_OP_PING; h.payload_len = 126;
        CHECK_EQ_I32(rhn_ws_msg_begin_frame(&st, &h), ERR_PROTOCOL, "L6 begin_frame ctrl>125");

        /* Feeding > frame_rem, ending frame early, beginning frame while active */
        CHECK_EQ_I32(rhn_ws_msg_init(&st, WS_ROLE_ANY, WS_RSV_NONE, 1024), ERR_OK, "L6 framing lifecycle init");
        h.opcode = WS_OP_BINARY; h.payload_len = 4;
        CHECK_EQ_I32(rhn_ws_msg_begin_frame(&st, &h), ERR_OK, "L6 begin 4B bin");
        CHECK_EQ_I32(rhn_ws_msg_begin_frame(&st, &h), ERR_INVALID_ARG, "L6 nested begin_frame rejected");
        CHECK_EQ_I32(rhn_ws_msg_end_frame(&st), ERR_INVALID_ARG, "L6 early end_frame (frame_rem=4) rejected");
        CHECK_EQ_I32(rhn_ws_msg_feed_payload(&st, f1, 5), ERR_INVALID_ARG, "L6 feed > frame_rem rejected");
        CHECK_EQ_I32(rhn_ws_msg_feed_payload(&st, f1, 4), ERR_OK, "L6 feed exact 4B ok");
        CHECK_EQ_I32(rhn_ws_msg_end_frame(&st), ERR_OK, "L6 end_frame ok");

        /* L1: Corrupted WsMessageState rejected cleanly */
        WsMessageState bad;
        CHECK_EQ_I32(rhn_ws_msg_init(&bad, WS_ROLE_ANY, WS_RSV_NONE, 1024), ERR_OK, "L1 corrupt init");
        bad.active_opcode = 0; bad.current_msg_len = 5; /* impossible: idle with nonzero len */
        CHECK_EQ_I32(rhn_ws_msg_begin_frame(&bad, &h), ERR_INVALID_ARG, "L1 idle w/ nonzero len rejected");

        CHECK_EQ_I32(rhn_ws_msg_init(&bad, WS_ROLE_ANY, WS_RSV_NONE, 1024), ERR_OK, "L1 corrupt init 2");
        h.opcode = WS_OP_CLOSE; h.payload_len = 2;
        CHECK_EQ_I32(rhn_ws_msg_begin_frame(&bad, &h), ERR_OK, "L1 start close");
        bad.close_bytes_seen = 3; /* tampered! */
        CHECK_EQ_I32(rhn_ws_msg_feed_payload(&bad, f1, 2), ERR_INVALID_ARG, "L1 close_bytes_seen=3 rejected");

        CHECK_EQ_I32(rhn_ws_msg_init(&bad, WS_ROLE_ANY, WS_RSV_NONE, 1024), ERR_OK, "L1 corrupt init 3");
        h.opcode = WS_OP_TEXT; h.payload_len = 2;
        CHECK_EQ_I32(rhn_ws_msg_begin_frame(&bad, &h), ERR_OK, "L1 start text");
        bad.active_opcode = WS_OP_BINARY; /* mismatched active_opcode vs frame_opcode=TEXT */
        CHECK_EQ_I32(rhn_ws_msg_feed_payload(&bad, f1, 2), ERR_INVALID_ARG, "L1 mismatched active/frame opcode rejected");

        CHECK_EQ_I32(rhn_ws_msg_init(&bad, WS_ROLE_ANY, WS_RSV_NONE, 1024), ERR_OK, "L1 corrupt init 4");
        h.opcode = WS_OP_TEXT; h.payload_len = 2;
        CHECK_EQ_I32(rhn_ws_msg_begin_frame(&bad, &h), ERR_OK, "L1 start text 4");
        bad.frame_rem = 5; /* > current_msg_len (2) */
        CHECK_EQ_I32(rhn_ws_msg_feed_payload(&bad, f1, 2), ERR_INVALID_ARG, "L1 frame_rem > current_msg_len rejected");
        bad.frame_rem = 2;
        bad.msg_rsv = WS_RSV1; /* disallowed by allowed_rsv=0 */
        CHECK_EQ_I32(rhn_ws_msg_feed_payload(&bad, f1, 2), ERR_INVALID_ARG, "L1 corrupted msg_rsv rejected");
    }

    /* 6b. Truncated UTF-8 at FIN=1 MUST fail with ERR_INVALID_UTF8 */
    CHECK_EQ_I32(rhn_ws_msg_init(&st, WS_ROLE_ANY, WS_RSV_NONE, 1024), ERR_OK, "re-init");
    memset(&h, 0, sizeof(h));
    h.fin = 0; h.opcode = WS_OP_TEXT; h.payload_len = 2;
    CHECK_EQ_I32(rhn_ws_msg_process_frame(&st, &h, f3, 2), ERR_OK, "half rocket ok");
    h.fin = 1; h.opcode = WS_OP_CONTINUATION; h.payload_len = 0;
    CHECK_EQ_I32(rhn_ws_msg_process_frame(&st, &h, f3, 0), ERR_INVALID_UTF8, "truncated UTF-8 at FIN=1 rejected");
    /* Sticky error rejects further calls */
    h.fin = 1; h.opcode = WS_OP_PING; h.payload_len = 0;
    CHECK_EQ_I32(rhn_ws_msg_begin_frame(&st, &h), ERR_INVALID_ARG, "sticky error rejects subsequent frames");

    /* 6c. Stray continuation when idle (FIN=0 and FIN=1) -> ERR_PROTOCOL */
    CHECK_EQ_I32(rhn_ws_msg_init(&st, WS_ROLE_ANY, WS_RSV_NONE, 1024), ERR_OK, "re-init stray cont");
    memset(&h, 0, sizeof(h));
    h.fin = 0; h.opcode = WS_OP_CONTINUATION; h.payload_len = 0;
    CHECK_EQ_I32(rhn_ws_msg_begin_frame(&st, &h), ERR_PROTOCOL, "stray cont FIN=0 rejected");

    CHECK_EQ_I32(rhn_ws_msg_init(&st, WS_ROLE_ANY, WS_RSV_NONE, 1024), ERR_OK, "re-init stray cont fin1");
    h.fin = 1;
    CHECK_EQ_I32(rhn_ws_msg_begin_frame(&st, &h), ERR_PROTOCOL, "stray cont FIN=1 rejected");

    /* 6d. Nested data frame (Text/Binary) before FIN=1 -> ERR_PROTOCOL */
    CHECK_EQ_I32(rhn_ws_msg_init(&st, WS_ROLE_ANY, WS_RSV_NONE, 1024), ERR_OK, "re-init nested data");
    memset(&h, 0, sizeof(h));
    h.fin = 0; h.opcode = WS_OP_BINARY; h.payload_len = 2;
    CHECK_EQ_I32(rhn_ws_msg_process_frame(&st, &h, f3, 2), ERR_OK, "start bin frag");
    h.fin = 1; h.opcode = WS_OP_TEXT; h.payload_len = 2;
    CHECK_EQ_I32(rhn_ws_msg_begin_frame(&st, &h), ERR_PROTOCOL, "nested TEXT inside BIN rejected");

    /* 6e. Cumulative fragmented message budget exceeded -> ERR_PAYLOAD_TOO_LARGE */
    CHECK_EQ_I32(rhn_ws_msg_init(&st, WS_ROLE_ANY, WS_RSV_NONE, 10), ERR_OK, "re-init budget=10");
    const uint8_t six[6] = { 1, 2, 3, 4, 5, 6 };
    memset(&h, 0, sizeof(h));
    h.fin = 0; h.opcode = WS_OP_BINARY; h.payload_len = 6;
    CHECK_EQ_I32(rhn_ws_msg_process_frame(&st, &h, six, 6), ERR_OK, "6/10 ok");
    h.fin = 1; h.opcode = WS_OP_CONTINUATION; h.payload_len = 5; /* 6 + 5 = 11 > 10! */
    CHECK_EQ_I32(rhn_ws_msg_begin_frame(&st, &h), ERR_PAYLOAD_TOO_LARGE, "cumulative 11 > 10 rejected");

    /* 6f. Streaming Close frame with invalid close code 1005 rejected fail-fast */
    CHECK_EQ_I32(rhn_ws_msg_init(&st, WS_ROLE_ANY, WS_RSV_NONE, 1024), ERR_OK, "re-init bad close");
    const uint8_t bad_close[2] = { 0x03, 0xed }; /* 1005 */
    memset(&h, 0, sizeof(h));
    h.fin = 1; h.opcode = WS_OP_CLOSE; h.payload_len = 2;
    CHECK_EQ_I32(rhn_ws_msg_process_frame(&st, &h, bad_close, 2), ERR_INVALID_CLOSE_CODE, "streaming close 1005 rejected");
}

/* =========================================================================
 * 7. Frame Encoder Round-Trips, Atomic Capacity, & --checked-exports Tests
 * ========================================================================= */
static void test_encoder_and_checked_exports(void) {
    /* Verify canonical header lengths across all 3 boundaries (125/126/65535/65536) */
    CHECK_EQ_U64(rhn_ws_encoded_header_len(0, false), 2, "hlen 0 unmasked");
    CHECK_EQ_U64(rhn_ws_encoded_header_len(125, false), 2, "hlen 125 unmasked");
    CHECK_EQ_U64(rhn_ws_encoded_header_len(125, true), 6, "hlen 125 masked");
    CHECK_EQ_U64(rhn_ws_encoded_header_len(126, false), 4, "hlen 126 unmasked");
    CHECK_EQ_U64(rhn_ws_encoded_header_len(65535, true), 8, "hlen 65535 masked");
    CHECK_EQ_U64(rhn_ws_encoded_header_len(65536, false), 10, "hlen 65536 unmasked");
    CHECK_EQ_U64(rhn_ws_encoded_header_len(65536, true), 14, "hlen 65536 masked");

    /* Round-trip encode -> parse -> unmask across 0B, 5B, 125B, 126B, 65535B, 65536B (masked & unmasked) */
    const size_t lens[] = { 0, 5, 125, 126, 1000, 65535, 65536 };
    uint8_t *payload = (uint8_t *)malloc(70000);
    uint8_t *wire = (uint8_t *)malloc(70020);
    CHECK(payload != NULL && wire != NULL, "alloc encode buffers");
    if (payload && wire) {
        for (size_t i = 0; i < 70000; i++) payload[i] = (uint8_t)((i * 17u + 11u) & 0xffu);
        for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
            for (uint8_t m = 0; m <= 1; m++) {
                WsFrameHeader inh;
                memset(&inh, 0, sizeof(inh));
                inh.fin = 1;
                inh.opcode = WS_OP_BINARY;
                inh.masked = m;
                inh.mask_key[0] = 0x12; inh.mask_key[1] = 0x34;
                inh.mask_key[2] = 0x56; inh.mask_key[3] = 0x78;

                size_t wlen = 0;
                CHECK_EQ_I32(rhn_ws_encode_frame(&inh, payload, lens[li], wire, 70020, &wlen), ERR_OK, "encode frame");
                size_t exp_hlen = rhn_ws_encoded_header_len((uint64_t)lens[li], m != 0);
                CHECK_EQ_U64(wlen, exp_hlen + lens[li], "encoded total len");

                WsFrameHeader parsed;
                uint8_t role = m ? WS_ROLE_SERVER : WS_ROLE_CLIENT;
                CHECK_EQ_I32(rhn_ws_parse_frame_header(wire, wlen, role, WS_RSV_NONE, 70000, &parsed), ERR_OK, "rt parse frame");
                CHECK_EQ_U64(parsed.header_len, exp_hlen, "rt header_len");
                CHECK_EQ_U64(parsed.payload_len, lens[li], "rt payload_len");
                if (m && lens[li] > 0) {
                    CHECK_EQ_I32(rhn_ws_apply_mask(wire + parsed.header_len, lens[li], parsed.mask_key, 4), ERR_OK, "rt unmask");
                }
                CHECK(lens[li] == 0 || memcmp(wire + parsed.header_len, payload, lens[li]) == 0, "rt payload matches");
            }
        }
        free(payload);
        free(wire);
    }

    /* Atomic ERR_BUF_TOO_SMALL check: dst must stay untouched! */
    uint8_t dst[32], guard[32];
    memset(dst, 0x55, sizeof(dst));
    memset(guard, 0x55, sizeof(guard));
    WsFrameHeader inh;
    memset(&inh, 0, sizeof(inh));
    inh.fin = 1; inh.opcode = WS_OP_TEXT; inh.masked = 1;
    inh.mask_key[0] = 1; inh.mask_key[1] = 2; inh.mask_key[2] = 3; inh.mask_key[3] = 4;
    const uint8_t hello[5] = { 'h', 'e', 'l', 'l', 'o' };
    size_t out_len = 999;
    CHECK_EQ_I32(rhn_ws_encode_frame(&inh, hello, 5, dst, 10, &out_len), ERR_BUF_TOO_SMALL, "encode frame atomic too small");
    CHECK_EQ_U64(out_len, 0, "out_len zeroed");
    CHECK(memcmp(dst, guard, sizeof(dst)) == 0, "dst untouched on ERR_BUF_TOO_SMALL");

    /* Encoder rejects invalid Close frames (1-byte, code 1005, bad UTF-8 reason) & fragmented control */
    inh.opcode = WS_OP_CLOSE; inh.masked = 0;
    CHECK_EQ_I32(rhn_ws_encode_frame(&inh, hello, 1, dst, sizeof(dst), &out_len), ERR_INVALID_CLOSE_CODE, "encode 1B close rejected");
    const uint8_t bad_c[2] = { 0x03, 0xed };
    CHECK_EQ_I32(rhn_ws_encode_frame(&inh, bad_c, 2, dst, sizeof(dst), &out_len), ERR_INVALID_CLOSE_CODE, "encode 1005 close rejected");
    inh.fin = 0; inh.opcode = WS_OP_PING;
    CHECK_EQ_I32(rhn_ws_encode_frame(&inh, hello, 5, dst, sizeof(dst), &out_len), ERR_INVALID_ARG, "encode fragmented ping rejected");

    /* L6: Direct rhn_ws_encode_frame_header tests across all 3 tiers + 1B Close + atomic dst guard */
    {
        uint8_t hbuf[16], hguard[16];
        memset(hbuf, 0x55, sizeof(hbuf));
        memset(hguard, 0x55, sizeof(hguard));
        WsFrameHeader eh;
        memset(&eh, 0, sizeof(eh));
        eh.fin = 1; eh.opcode = WS_OP_BINARY; eh.masked = 1;
        eh.mask_key[0] = 0xaa; eh.mask_key[1] = 0xbb; eh.mask_key[2] = 0xcc; eh.mask_key[3] = 0xdd;
        size_t hlen = 999;

        /* 64-bit header (14B) atomic ERR_BUF_TOO_SMALL */
        eh.payload_len = 70000;
        CHECK_EQ_I32(rhn_ws_encode_frame_header(&eh, hbuf, 13, &hlen), ERR_BUF_TOO_SMALL, "L6 hdr 64b too small");
        CHECK_EQ_U64(hlen, 0, "L6 hlen=0 on err");
        CHECK(memcmp(hbuf, hguard, sizeof(hbuf)) == 0, "L6 hbuf untouched on err");
        CHECK_EQ_I32(rhn_ws_encode_frame_header(&eh, hbuf, 14, &hlen), ERR_OK, "L6 hdr 64b ok");
        CHECK_EQ_U64(hlen, 14, "L6 hdr 64b len=14");

        /* 16-bit header (8B masked) & 7-bit header (2B unmasked) */
        eh.payload_len = 300;
        CHECK_EQ_I32(rhn_ws_encode_frame_header(&eh, hbuf, 8, &hlen), ERR_OK, "L6 hdr 16b ok");
        CHECK_EQ_U64(hlen, 8, "L6 hdr 16b len=8");
        eh.masked = 0; eh.payload_len = 42;
        CHECK_EQ_I32(rhn_ws_encode_frame_header(&eh, hbuf, 2, &hlen), ERR_OK, "L6 hdr 7b ok");
        CHECK_EQ_U64(hlen, 2, "L6 hdr 7b len=2");

        /* 1-byte Close header rejected */
        eh.opcode = WS_OP_CLOSE; eh.payload_len = 1;
        CHECK_EQ_I32(rhn_ws_encode_frame_header(&eh, hbuf, 16, &hlen), ERR_INVALID_CLOSE_CODE, "L6 hdr 1B Close rejected");
    }

    /* --checked-exports C-boundary wrappers */
    int32_t rc = -99;
    WsFrameHeader parsed;
    CHECK_EQ_U64(
        (uint64_t)rhn_ws_parse_frame_header_checked(NULL, 6, WS_ROLE_ANY, WS_RSV_NONE, 1024, &parsed, &rc),
        (uint64_t)RHENIUM_CHECKED_ERR_NULL_POINTER,
        "checked NULL input");
    CHECK_EQ_U64(
        (uint64_t)rhn_ws_parse_frame_header_checked(hello, 5, WS_ROLE_ANY, WS_RSV_NONE, 1024, NULL, &rc),
        (uint64_t)RHENIUM_CHECKED_ERR_NULL_POINTER,
        "checked NULL out hdr");
    /* L5: (NULL, 0) empty slice works cleanly under _checked wrapper */
    CHECK_EQ_U64(
        (uint64_t)rhn_ws_validate_utf8_checked(NULL, 0, &rc),
        (uint64_t)RHENIUM_CHECKED_OK,
        "checked (NULL, 0) utf8 status OK");
    CHECK_EQ_I32(rc, ERR_OK, "checked (NULL, 0) utf8 rc OK");
    /* L6: _checked msg_* wrappers */
    {
        WsMessageState mst;
        CHECK_EQ_U64(
            (uint64_t)rhn_ws_msg_init_checked(&mst, WS_ROLE_CLIENT, WS_RSV_NONE, 1024, &rc),
            (uint64_t)RHENIUM_CHECKED_OK,
            "L6 msg_init_checked ok");
        CHECK_EQ_I32(rc, ERR_OK, "L6 msg_init_checked rc=0");
        WsFrameHeader mh;
        memset(&mh, 0, sizeof(mh));
        mh.fin = 1; mh.opcode = WS_OP_PING; mh.payload_len = 0;
        CHECK_EQ_U64(
            (uint64_t)rhn_ws_msg_process_frame_checked(&mst, &mh, NULL, 0, &rc),
            (uint64_t)RHENIUM_CHECKED_OK,
            "L6 msg_process_frame_checked empty Ping (NULL,0) ok");
        CHECK_EQ_I32(rc, ERR_OK, "L6 msg_process_frame_checked rc=0");
    }
    /* Overlapping mask_key & buf in ws_apply_mask_checked -> ERR_OVERLAP */
    CHECK_EQ_U64(
        (uint64_t)rhn_ws_apply_mask_checked(dst, 16, dst + 4, 4, &rc),
        (uint64_t)RHENIUM_CHECKED_ERR_OVERLAP,
        "checked mask overlap rejected");
    /* Overlapping payload & dst in ws_encode_frame_checked -> ERR_OVERLAP */
    inh.fin = 1; inh.opcode = WS_OP_BINARY; inh.masked = 0;
    CHECK_EQ_U64(
        (uint64_t)rhn_ws_encode_frame_checked(&inh, dst, 8, dst, 32, &out_len, &rc),
        (uint64_t)RHENIUM_CHECKED_ERR_OVERLAP,
        "checked encode overlap rejected");
    /* Size overflow */
    CHECK_EQ_U64(
        (uint64_t)rhn_ws_validate_utf8_checked(hello, (size_t)-1, &rc),
        (uint64_t)RHENIUM_CHECKED_ERR_SIZE_OVERFLOW,
        "checked size overflow rejected");
    /* Valid checked call */
    const uint8_t ok_wire[7] = { 0x81, 0x05, 'H', 'e', 'l', 'l', 'o' };
    CHECK_EQ_U64(
        (uint64_t)rhn_ws_parse_frame_header_checked(ok_wire, 7, WS_ROLE_CLIENT, WS_RSV_NONE, 1024, &parsed, &rc),
        (uint64_t)RHENIUM_CHECKED_OK,
        "checked valid parse status");
    CHECK_EQ_I32(rc, ERR_OK, "checked valid parse rc");
}

int main(void) {
    test_rfc6455_official_vectors();
    test_header_adversarial();
    test_simd_masking();
    test_utf8_autobahn();
    test_close_codes_and_payloads();
    test_fragmentation_state_machine();
    test_encoder_and_checked_exports();

    if (g_failures > 0) {
        fprintf(stderr, "FAILED: %d/%d checks failed\n", g_failures, g_checks);
        return 1;
    }
    printf("PASS: websocket.frame RFC 6455 + Autobahn vectors + SIMD masking + UTF-8 + fragmentation (%d assertions)\n", g_checks);
    return 0;
}
