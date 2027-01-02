// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "net_packet.h"

#define ERR_OK                0
#define ERR_INVALID_ARG      -1
#define ERR_TRUNCATED        -2
#define ERR_MALFORMED        -3
#define ERR_BAD_CHECKSUM     -4
#define ERR_BUF_TOO_SMALL    -5
#define ERR_TOO_MANY_HEADERS -6

#define ETHERTYPE_IPV4  0x0800u
#define ETHERTYPE_ARP   0x0806u
#define ETHERTYPE_VLAN  0x8100u
#define ETHERTYPE_IPV6  0x86ddu
#define ETHERTYPE_QINQ  0x88a8u

#define IPPROTO_HOPOPTS  0u
#define IPPROTO_ICMP     1u
#define IPPROTO_TCP      6u
#define IPPROTO_UDP      17u
#define IPPROTO_ROUTING  43u
#define IPPROTO_FRAGMENT 44u
#define IPPROTO_ICMPV6   58u
#define IPPROTO_NONE     59u
#define IPPROTO_DSTOPTS  60u

#define TCP_FIN 0x01u
#define TCP_SYN 0x02u
#define TCP_RST 0x04u
#define TCP_PSH 0x08u
#define TCP_ACK 0x10u
#define TCP_URG 0x20u
#define TCP_ECE 0x40u
#define TCP_CWR 0x80u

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

#define CHECK_EQ_U32(got, exp, msg)                                                   \
    do {                                                                              \
        uint32_t _g = (got);                                                          \
        uint32_t _e = (exp);                                                          \
        g_checks++;                                                                   \
        if (_g != _e) {                                                               \
            fprintf(stderr, "FAIL [%s:%d]: %s (got=0x%x exp=0x%x)\n",                 \
                    __FILE__, __LINE__, (msg), _g, _e);                               \
            g_failures++;                                                             \
        }                                                                             \
    } while (0)

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t parse_hex(const char *hex, uint8_t *out, size_t max_out) {
    size_t n = 0;
    while (*hex) {
        if (*hex == ' ' || *hex == ':' || *hex == '\n' || *hex == '\t') {
            hex++;
            continue;
        }
        int hi = hex_nibble(hex[0]);
        int lo = hex_nibble(hex[1]);
        if (hi < 0 || lo < 0 || n >= max_out) {
            fprintf(stderr, "INTERNAL ERROR: bad hex test vector\n");
            exit(2);
        }
        out[n++] = (uint8_t)((hi << 4) | lo);
        hex += 2;
    }
    return n;
}

/* Independent textbook RFC 1071 reference implementation in C. */
static uint16_t ref_rfc1071(const uint8_t *buf, size_t len) {
    uint32_t sum = 0;
    size_t i = 0;
    while (i + 1 < len) {
        uint16_t w = (uint16_t)(((uint16_t)buf[i] << 8) | (uint16_t)buf[i + 1]);
        sum += w;
        i += 2;
    }
    if (i < len) {
        sum += (uint32_t)((uint16_t)buf[i] << 8);
    }
    while (sum >> 16) {
        sum = (sum & 0xffffu) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xffffu);
}

static uint64_t g_rng = 0x243f6a8885a308d3ULL;
static uint64_t xrand(void) {
    uint64_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng = x;
    return x;
}

/* =========================================================================
 * 1. RFC 1071 Checksum, Streaming Odd-Split, & RFC 1624 Tests
 * ========================================================================= */
static void test_rfc1071_checksums(void) {
    /* RFC 1071 Section 3 canonical example: 00 01 f2 03 f4 f5 f6 f7 -> 0x220d */
    static const uint8_t rfc1071_ex[8] = { 0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7 };
    uint16_t csum = 0;
    uint32_t sum = 0;
    CHECK_EQ_I32(rhn_inet_checksum_add(0, rfc1071_ex, sizeof(rfc1071_ex), &sum), ERR_OK, "rfc1071 add");
    CHECK_EQ_U32(sum, 0xddf2u, "rfc1071 section 3 intermediate sum");
    CHECK_EQ_U32(rhn_inet_checksum_fold(sum), 0x220du, "rfc1071 section 3 fold");
    CHECK_EQ_I32(rhn_inet_checksum(rfc1071_ex, sizeof(rfc1071_ex), &csum), ERR_OK, "rfc1071 oneshot");
    CHECK_EQ_U32(csum, 0x220du, "rfc1071 section 3 checksum");

    /* Empty buffer -> 0xffff */
    uint8_t dummy = 0;
    CHECK_EQ_I32(rhn_inet_checksum(&dummy, 0, &csum), ERR_OK, "empty checksum");
    CHECK_EQ_U32(csum, 0xffffu, "empty checksum == 0xffff");

    /* Single-byte odd edge cases */
    static const uint8_t one_ff[1] = { 0xff };
    CHECK_EQ_I32(rhn_inet_checksum(one_ff, 1, &csum), ERR_OK, "1-byte 0xff");
    CHECK_EQ_U32(csum, 0x00ffu, "1-byte 0xff -> 0x00ff");

    static const uint8_t one_00[1] = { 0x00 };
    CHECK_EQ_I32(rhn_inet_checksum(one_00, 1, &csum), ERR_OK, "1-byte 0x00");
    CHECK_EQ_U32(csum, 0xffffu, "1-byte 0x00 -> 0xffff");

    /* All 0xff (2, 3, 4, 5, 7, 16, 17 bytes) -> carry-folding stress */
    uint8_t all_ff[64];
    memset(all_ff, 0xff, sizeof(all_ff));
    for (size_t len = 0; len <= 33; len++) {
        CHECK_EQ_I32(rhn_inet_checksum(all_ff, len, &csum), ERR_OK, "all-0xff checksum");
        CHECK_EQ_U32(csum, ref_rfc1071(all_ff, len), "all-0xff matches ref");
    }

    /* Streaming odd-length chunk splits across all split positions */
    uint8_t payload[67];
    for (size_t i = 0; i < sizeof(payload); i++) {
        payload[i] = (uint8_t)((i * 37u + 13u) & 0xffu);
    }
    uint16_t full_ref = ref_rfc1071(payload, sizeof(payload));
    uint16_t full_rhn = 0;
    CHECK_EQ_I32(rhn_inet_checksum(payload, sizeof(payload), &full_rhn), ERR_OK, "full 67B csum");
    CHECK_EQ_U32(full_rhn, full_ref, "full 67B matches ref");

    for (size_t s1 = 0; s1 <= sizeof(payload); s1++) {
        InetChecksumState st;
        rhn_inet_checksum_init(&st);
        CHECK_EQ_I32(rhn_inet_checksum_update(&st, payload, s1), ERR_OK, "stream part1");
        CHECK_EQ_I32(rhn_inet_checksum_update(&st, payload + s1, sizeof(payload) - s1), ERR_OK, "stream part2");
        uint16_t got = 0;
        CHECK_EQ_I32(rhn_inet_checksum_finish(&st, &got), ERR_OK, "stream finish");
        CHECK_EQ_U32(got, full_ref, "2-chunk split (including odd) matches ref");
    }

    /* 3-chunk odd splits: 1 + 1 + 1 + ... byte-by-byte streaming */
    {
        InetChecksumState st;
        rhn_inet_checksum_init(&st);
        for (size_t i = 0; i < sizeof(payload); i++) {
            CHECK_EQ_I32(rhn_inet_checksum_update(&st, payload + i, 1), ERR_OK, "1B stream");
        }
        uint16_t got = 0;
        CHECK_EQ_I32(rhn_inet_checksum_finish(&st, &got), ERR_OK, "1B finish");
        CHECK_EQ_U32(got, full_ref, "byte-by-byte stream matches ref");
    }

    /* RFC 1624 Eq. 3 incremental u16 checksum update (including -0 / 0x0000 edge cases) */
    CHECK_EQ_U32(rhn_inet_checksum_update_u16(0x0000u, 0x5555u, 0x5555u), 0x0000u, "RFC1624 no-op -0");
    CHECK_EQ_U32(rhn_inet_checksum_update_u16(0xffffu, 0x0000u, 0x0000u), 0xffffu, "RFC1624 no-op +0");
    CHECK_EQ_U32(rhn_inet_checksum_update_u16(0x0000u, 0x0001u, 0x0002u), 0xfffeu, "RFC1624 -0 wrap");

    /* UDP-safe RFC 1624 variant (L2): preserves 0x0000 and maps 0x0000 result to 0xffff */
    CHECK_EQ_U32(rhn_inet_checksum_update_u16_udp(0x0000u, 0x0001u, 0x0002u), 0x0000u, "RFC1624 UDP preserves 0x0000");
    CHECK_EQ_U32(rhn_inet_checksum_update_u16_udp(0xfffeu, 0x0001u, 0x0000u), 0xffffu, "RFC1624 UDP maps 0x0000->0xffff");
    CHECK_EQ_U32(rhn_inet_checksum_update_u16_udp(0xffffu, 0x0001u, 0x0002u), 0xfffeu, "RFC1624 UDP normal update");

    /* Differential RFC 1624 test on 200 random IPv4 headers mutating word 4 (TTL/Proto) */
    for (int iter = 0; iter < 200; iter++) {
        uint8_t hdr[20];
        for (int j = 0; j < 20; j++) hdr[j] = (uint8_t)(xrand() & 0xffu);
        hdr[0] = 0x45;
        hdr[10] = 0;
        hdr[11] = 0;
        uint16_t old_csum = ref_rfc1071(hdr, 20);
        uint16_t old_word = (uint16_t)(((uint16_t)hdr[8] << 8) | hdr[9]);
        uint16_t new_word = (uint16_t)(xrand() & 0xffffu);
        uint16_t upd = rhn_inet_checksum_update_u16(old_csum, old_word, new_word);
        hdr[8] = (uint8_t)(new_word >> 8);
        hdr[9] = (uint8_t)(new_word & 0xffu);
        uint16_t expected = ref_rfc1071(hdr, 20);
        CHECK_EQ_U32(upd, expected, "RFC1624 matches full recompute");
    }
}

/* =========================================================================
 * 2. Real RFC & Wireshark Hex Packet Captures
 * ========================================================================= */
static void test_wireshark_captures(void) {
    uint8_t buf[256];

    /* --- Capture 1: Ethernet II + IPv4 + TCP SYN (with 20B TCP options, DO=10) ---
     * Real TCP SYN from 192.168.1.100:54321 -> 93.184.216.34:443
     * Options (20B): MSS=1460 (02 04 05 b4), SACK Permitted (04 02),
     *                Timestamps (08 0a ...), NOP (01), Window Scale=7 (03 03 07)
     */
    {
        const char *hex =
            /* Eth (14B) */
            "001122334455 aabbccddeeff 0800"
            /* IPv4 (20B): ver=4 ihl=5 dscp=0 ecn=0 len=60 id=0x1c46 DF ttl=64 proto=6 csum=0x268f
             * src=192.168.1.100 dst=93.184.216.34 */
            "45 00 00 3c 1c 46 40 00 40 06 26 8f c0 a8 01 64 5d b8 d8 22"
            /* TCP (40B): sport=54321(d431) dport=443(01bb) seq=0x12345678 ack=0 do=10(a0) flags=SYN(02)
             * win=64240(faf0) csum=0x1289 urg=0 + 20B options */
            "d4 31 01 bb 12 34 56 78 00 00 00 00 a0 02 fa f0 12 89 00 00"
            "02 04 05 b4 04 02 08 0a 01 02 03 04 00 00 00 00 01 03 03 07";
        size_t len = parse_hex(hex, buf, sizeof(buf));
        CHECK_EQ_U32((uint32_t)len, 74u, "cap1 len=74");

        uint16_t exp_ip4_csum = 0;
        CHECK_EQ_I32(rhn_ipv4_compute_checksum(buf + 14, 60, &exp_ip4_csum), ERR_OK, "cap1 ip4 csum");
        CHECK_EQ_U32(exp_ip4_csum, 0x268fu, "cap1 ip4 csum == 0x268f");
        uint16_t exp_tcp_csum = 0;
        CHECK_EQ_I32(rhn_tcp_checksum_ipv4(buf + 14 + 12, 4, buf + 14 + 16, 4, buf + 34, 40, &exp_tcp_csum), ERR_OK, "cap1 tcp csum");
        CHECK_EQ_U32(exp_tcp_csum, 0x1289u, "cap1 tcp csum == 0x1289");

        EthernetHeader eth;
        CHECK_EQ_I32(rhn_ethernet_parse(buf, len, &eth), ERR_OK, "cap1 eth parse");
        CHECK_EQ_U32(eth.ethertype, ETHERTYPE_IPV4, "cap1 ethertype");
        CHECK_EQ_U32(eth.vlan_count, 0u, "cap1 vlan_count=0");
        CHECK_EQ_U32(eth.header_len, 14u, "cap1 eth header_len=14");
        CHECK(eth.dst_mac[0] == 0x00 && eth.dst_mac[5] == 0x55, "cap1 dst_mac");
        CHECK(eth.src_mac[0] == 0xaa && eth.src_mac[5] == 0xff, "cap1 src_mac");

        Ipv4Header ip4;
        CHECK_EQ_I32(rhn_ipv4_parse(buf + eth.header_len, len - eth.header_len, &ip4), ERR_OK, "cap1 ip4 parse");
        CHECK_EQ_U32(ip4.version, 4u, "cap1 ip4 ver");
        CHECK_EQ_U32(ip4.ihl, 5u, "cap1 ip4 ihl");
        CHECK_EQ_U32(ip4.total_len, 60u, "cap1 ip4 total_len");
        CHECK_EQ_U32(ip4.identification, 0x1c46u, "cap1 ip4 id");
        CHECK_EQ_U32(ip4.flags, 0x02u, "cap1 ip4 DF");
        CHECK_EQ_U32(ip4.frag_offset, 0u, "cap1 ip4 frag_off");
        CHECK_EQ_U32(ip4.ttl, 64u, "cap1 ip4 ttl");
        CHECK_EQ_U32(ip4.protocol, IPPROTO_TCP, "cap1 ip4 proto");
        CHECK_EQ_U32(ip4.payload_len, 40u, "cap1 ip4 payload_len");
        CHECK_EQ_I32(rhn_ipv4_verify_checksum(buf + eth.header_len, len - eth.header_len), ERR_OK, "cap1 ip4 verify csum");

        const uint8_t *tcp_ptr = buf + eth.header_len + ip4.header_len;
        TcpHeader tcp;
        CHECK_EQ_I32(rhn_tcp_parse(tcp_ptr, ip4.payload_len, &tcp), ERR_OK, "cap1 tcp parse");
        CHECK_EQ_U32(tcp.src_port, 54321u, "cap1 tcp sport");
        CHECK_EQ_U32(tcp.dst_port, 443u, "cap1 tcp dport");
        CHECK_EQ_U32(tcp.seq_num, 0x12345678u, "cap1 tcp seq");
        CHECK_EQ_U32(tcp.ack_num, 0u, "cap1 tcp ack");
        CHECK_EQ_U32(tcp.data_offset, 10u, "cap1 tcp do=10");
        CHECK_EQ_U32(tcp.header_len, 40u, "cap1 tcp header_len=40");
        CHECK_EQ_U32(tcp.options_len, 20u, "cap1 tcp options_len=20");
        CHECK_EQ_U32((uint32_t)tcp.payload_len, 0u, "cap1 tcp payload_len=0");
        CHECK_EQ_U32(tcp.flags, TCP_SYN, "cap1 tcp SYN");
        CHECK_EQ_U32(tcp.window, 64240u, "cap1 tcp window");
        CHECK_EQ_I32(rhn_tcp_validate_options(tcp_ptr + 20, tcp.options_len), ERR_OK, "cap1 tcp opts valid");
        CHECK_EQ_I32(rhn_tcp_verify_checksum_ipv4(ip4.src_ip, 4, ip4.dst_ip, 4, tcp_ptr, ip4.payload_len), ERR_OK, "cap1 tcp verify csum");
    }

    /* --- Capture 2: Classic RFC/Wireshark IPv4 Header Example (Wikipedia / RFC 1071) ---
     * Exact canonical 20B IPv4 header: 45 00 00 73 00 00 40 00 40 11 b8 61 c0 a8 00 01 c0 a8 00 c7
     * Known checksum = 0xb861! (Zero patching — exact published bytes!)
     */
    {
        const char *hex = "4500 0073 0000 4000 4011 b861 c0a8 0001 c0a8 00c7";
        uint8_t ip_pkt[115];
        memset(ip_pkt, 0, sizeof(ip_pkt));
        size_t hlen = parse_hex(hex, ip_pkt, sizeof(ip_pkt));
        CHECK_EQ_U32((uint32_t)hlen, 20u, "cap2 hdr len");
        Ipv4Header ip4;
        CHECK_EQ_I32(rhn_ipv4_parse(ip_pkt, sizeof(ip_pkt), &ip4), ERR_OK, "cap2 canonical ipv4 parse");
        CHECK_EQ_U32(ip4.checksum, 0xb861u, "cap2 canonical csum field 0xb861");
        uint16_t calc = 0;
        CHECK_EQ_I32(rhn_ipv4_compute_checksum(ip_pkt, sizeof(ip_pkt), &calc), ERR_OK, "cap2 compute csum");
        CHECK_EQ_U32(calc, 0xb861u, "cap2 computed csum == 0xb861");
        CHECK_EQ_I32(rhn_ipv4_verify_checksum(ip_pkt, sizeof(ip_pkt)), ERR_OK, "cap2 verify csum");
    }

    /* --- Capture 3: Ethernet + 802.1Q VLAN (PCP=5, DEI=1, VID=100) + IPv4 + UDP (odd 5B payload "hello") + L2 padding --- */
    {
        const char *hex =
            /* Eth (14B) + 802.1Q (4B): TPID=0x8100, TCI=(5<<13)|(1<<12)|100=0xb064, ET=0x0800 */
            "ffffffffffff 020000000001 8100 b064 0800"
            /* IPv4 (20B): total_len=33 (20+8+5), proto=17(UDP), src=10.0.0.1 dst=10.0.0.2, csum=0x66c9 */
            "45 00 00 21 00 01 00 00 40 11 66 c9 0a 00 00 01 0a 00 00 02"
            /* UDP (8B + 5B "hello"): sport=1234(04d2) dport=53(0035) len=13(000d) csum=0xa2f8 */
            "04 d2 00 35 00 0d a2 f8 68 65 6c 6c 6f"
            /* 13 bytes of Ethernet L2 trailing zero padding (total 64B frame) */
            "00 00 00 00 00 00 00 00 00 00 00 00 00";
        size_t len = parse_hex(hex, buf, sizeof(buf));
        CHECK_EQ_U32((uint32_t)len, 64u, "cap3 padded frame len=64");

        uint16_t calc_udp = 0;
        CHECK_EQ_I32(rhn_udp_checksum_ipv4(buf + 18 + 12, 4, buf + 18 + 16, 4, buf + 38, len - 38, &calc_udp), ERR_OK, "cap3 udp calc");
        CHECK_EQ_U32(calc_udp, 0xa2f8u, "cap3 udp csum == 0xa2f8");

        EthernetHeader eth;
        CHECK_EQ_I32(rhn_ethernet_parse(buf, len, &eth), ERR_OK, "cap3 eth+vlan parse");
        CHECK_EQ_U32(eth.vlan_count, 1u, "cap3 vlan_count=1");
        CHECK_EQ_U32(eth.header_len, 18u, "cap3 eth header_len=18");
        CHECK_EQ_U32(eth.vlan_tpid[0], ETHERTYPE_VLAN, "cap3 tpid=0x8100");
        CHECK_EQ_U32(eth.vlan_tci[0], 0xb064u, "cap3 tci=0xb064");
        CHECK_EQ_U32(rhn_vlan_tci_pcp(eth.vlan_tci[0]), 5u, "cap3 pcp=5");
        CHECK(rhn_vlan_tci_dei(eth.vlan_tci[0]) == true, "cap3 dei=true");
        CHECK_EQ_U32(rhn_vlan_tci_vid(eth.vlan_tci[0]), 100u, "cap3 vid=100");
        CHECK_EQ_U32(rhn_vlan_tci_pack(5, true, 100), 0xb064u, "cap3 tci pack");
        CHECK_EQ_U32(eth.ethertype, ETHERTYPE_IPV4, "cap3 ethertype=ipv4");

        Ipv4Header ip4;
        CHECK_EQ_I32(rhn_ipv4_parse(buf + 18, len - 18, &ip4), ERR_OK, "cap3 ip4 parse w/ trailing L2 pad");
        CHECK_EQ_U32(ip4.total_len, 33u, "cap3 ip4 total_len=33 (excludes L2 pad)");
        CHECK_EQ_U32(ip4.payload_len, 13u, "cap3 ip4 payload_len=13");
        CHECK_EQ_I32(rhn_ipv4_verify_checksum(buf + 18, len - 18), ERR_OK, "cap3 ip4 verify csum");

        UdpHeader udp;
        /* Pass oversized buffer including L2 pad to confirm UDP uses udp.length=13, not buf.len=26! */
        CHECK_EQ_I32(rhn_udp_parse(buf + 38, len - 38, &udp), ERR_OK, "cap3 udp parse");
        CHECK_EQ_U32(udp.src_port, 1234u, "cap3 udp sport");
        CHECK_EQ_U32(udp.dst_port, 53u, "cap3 udp dport");
        CHECK_EQ_U32(udp.length, 13u, "cap3 udp len");
        CHECK_EQ_U32(udp.payload_len, 5u, "cap3 udp payload_len=5");
        CHECK_EQ_I32(rhn_udp_verify_checksum_ipv4(ip4.src_ip, 4, ip4.dst_ip, 4, buf + 38, len - 38), ERR_OK, "cap3 udp verify w/ pad");
    }

    /* --- Capture 4: Ethernet + QinQ (802.1ad S-TAG + 802.1Q C-TAG) + IPv4 + ICMPv4 Echo Request --- */
    {
        const char *hex =
            /* Eth + S-TAG(0x88a8, vid=200) + C-TAG(0x8100, vid=300) + IPv4(0x0800) */
            "000c29a1b2c3 005056d4e5f6 88a8 20c8 8100 012c 0800"
            /* IPv4 (20B): total_len=33 (20+8+5), proto=1(ICMP), csum=0xa31f, src=192.0.2.1 dst=198.51.100.2 */
            "45 b8 00 21 ab cd 40 00 3f 01 a3 1f c0 00 02 01 c6 33 64 02"
            /* ICMPv4 (8B + 5B odd payload "ping!"): type=8 code=0 csum=0xe5f9 id=0x1234 seq=0x0001 */
            "08 00 e5 f9 12 34 00 01 70 69 6e 67 21";
        size_t len = parse_hex(hex, buf, sizeof(buf));
        CHECK_EQ_U32((uint32_t)len, 55u, "cap4 len=55");

        EthernetHeader eth;
        CHECK_EQ_I32(rhn_ethernet_parse(buf, len, &eth), ERR_OK, "cap4 qinq eth parse");
        CHECK_EQ_U32(eth.vlan_count, 2u, "cap4 vlan_count=2");
        CHECK_EQ_U32(eth.header_len, 22u, "cap4 eth header_len=22");
        CHECK_EQ_U32(eth.vlan_tpid[0], ETHERTYPE_QINQ, "cap4 outer 0x88a8");
        CHECK_EQ_U32(rhn_vlan_tci_pcp(eth.vlan_tci[0]), 1u, "cap4 outer pcp=1");
        CHECK_EQ_U32(rhn_vlan_tci_vid(eth.vlan_tci[0]), 200u, "cap4 outer vid=200");
        CHECK_EQ_U32(eth.vlan_tpid[1], ETHERTYPE_VLAN, "cap4 inner 0x8100");
        CHECK_EQ_U32(rhn_vlan_tci_vid(eth.vlan_tci[1]), 300u, "cap4 inner vid=300");

        Ipv4Header ip4;
        CHECK_EQ_I32(rhn_ipv4_parse(buf + 22, len - 22, &ip4), ERR_OK, "cap4 ip4 parse");
        CHECK_EQ_U32(ip4.dscp, 46u, "cap4 dscp=46 (EF)");
        CHECK_EQ_U32(ip4.ecn, 0u, "cap4 ecn=0");
        CHECK_EQ_I32(rhn_ipv4_verify_checksum(buf + 22, len - 22), ERR_OK, "cap4 ip4 verify");

        IcmpHeader icmp;
        CHECK_EQ_I32(rhn_icmp_parse(buf + 42, ip4.payload_len, &icmp), ERR_OK, "cap4 icmp4 parse");
        CHECK_EQ_U32(icmp.icmp_type, 8u, "cap4 icmp type=8");
        CHECK_EQ_U32(icmp.code, 0u, "cap4 icmp code=0");
        CHECK_EQ_U32(icmp.echo_id, 0x1234u, "cap4 icmp echo_id");
        CHECK_EQ_U32(icmp.echo_seq, 0x0001u, "cap4 icmp echo_seq");
        CHECK_EQ_U32((uint32_t)icmp.payload_len, 5u, "cap4 icmp payload_len=5");
        CHECK_EQ_I32(rhn_icmpv4_verify_checksum(buf + 42, ip4.payload_len), ERR_OK, "cap4 icmp4 verify");
    }

    /* --- Capture 5: Ethernet + ARP Request (60-byte padded frame) --- */
    {
        const char *hex =
            "ffffffffffff 001b44113ab7 0806"
            "0001 0800 06 04 0001"
            "001b44113ab7 c0a8010a"
            "000000000000 c0a80101"
            "000000000000000000000000000000000000";
        size_t len = parse_hex(hex, buf, sizeof(buf));
        CHECK_EQ_U32((uint32_t)len, 60u, "cap5 arp frame=60B");

        EthernetHeader eth;
        CHECK_EQ_I32(rhn_ethernet_parse(buf, len, &eth), ERR_OK, "cap5 eth parse");
        CHECK_EQ_U32(eth.ethertype, ETHERTYPE_ARP, "cap5 ethertype=ARP");

        ArpPacket arp;
        CHECK_EQ_I32(rhn_arp_parse(buf + 14, len - 14, &arp), ERR_OK, "cap5 arp parse");
        CHECK_EQ_U32(arp.oper, 1u, "cap5 arp request");
        CHECK(arp.sender_ip[0] == 192 && arp.sender_ip[3] == 10, "cap5 sender_ip 192.168.1.10");
        CHECK(arp.target_ip[0] == 192 && arp.target_ip[3] == 1, "cap5 target_ip 192.168.1.1");
        CHECK(arp.sender_mac[0] == 0x00 && arp.sender_mac[5] == 0xb7, "cap5 sender_mac");
    }

    /* --- Capture 6: IPv6 + Hop-by-Hop(8B) + Routing(16B) + DestOpts(8B) + TCP(20B + 3B odd payload) --- */
    {
        const char *hex =
            /* IPv6 fixed (40B): ver=6 tc=0x28 flow=0xabcde payload_len=55(0x0037) nh=0(HBH) hop=64 */
            "62 8a bc de 00 37 00 40"
            "2001 0db8 0000 0000 0000 0000 0000 0001"
            "2001 0db8 0000 0000 0000 0000 0000 0002"
            /* Hop-by-Hop (8B): next=43(Routing), hdr_ext_len=0 -> 8B */
            "2b 00 01 04 00 00 00 00"
            /* Routing (16B): next=60(DestOpts), hdr_ext_len=1 -> 16B */
            "3c 01 02 00 00 00 00 00 00 00 00 00 00 00 00 00"
            /* DestOpts (8B): next=6(TCP), hdr_ext_len=0 -> 8B */
            "06 00 01 04 00 00 00 00"
            /* TCP (23B = 20B hdr + 3B "abc"): sport=8080(1f90) dport=80(0050) do=5 flags=PSH|ACK(18) csum=0x600f */
            "1f 90 00 50 00 00 00 01 00 00 00 02 50 18 10 00 60 0f 00 00 61 62 63";
        size_t len = parse_hex(hex, buf, sizeof(buf));
        CHECK_EQ_U32((uint32_t)len, 95u, "cap6 ipv6+3ext+tcp len=95");

        Ipv6Header ip6;
        Ipv6ExtWalkResult walk;
        CHECK_EQ_I32(rhn_ipv6_walk_extensions(buf, len, &ip6, &walk), ERR_OK, "cap6 ipv6 walk");
        CHECK_EQ_U32(ip6.version, 6u, "cap6 ver=6");
        CHECK_EQ_U32(ip6.traffic_class, 0x28u, "cap6 tc=0x28");
        CHECK_EQ_U32(ip6.flow_label, 0xabcdeu, "cap6 flow=0xabcde");
        CHECK_EQ_U32(ip6.payload_len, 55u, "cap6 payload_len=55");
        CHECK_EQ_U32(walk.ext_count, 3u, "cap6 ext_count=3");
        CHECK_EQ_U32(walk.upper_protocol, IPPROTO_TCP, "cap6 upper=TCP");
        CHECK_EQ_U32((uint32_t)walk.payload_offset, 72u, "cap6 payload_offset=72");
        CHECK_EQ_U32((uint32_t)walk.payload_len, 23u, "cap6 payload_len=23");
        CHECK_EQ_U32(walk.has_fragment, 0u, "cap6 no frag");
        CHECK_EQ_U32(walk.has_routing, 1u, "cap6 has_routing=1");
        CHECK_EQ_U32(walk.routing_type, 2u, "cap6 routing_type=2");
        CHECK_EQ_U32(walk.routing_segments_left, 0u, "cap6 routing_segments_left=0");

        TcpHeader tcp;
        CHECK_EQ_I32(rhn_tcp_parse(buf + walk.payload_offset, walk.payload_len, &tcp), ERR_OK, "cap6 tcp parse");
        CHECK_EQ_U32(tcp.src_port, 8080u, "cap6 tcp sport");
        CHECK_EQ_U32(tcp.dst_port, 80u, "cap6 tcp dport");
        CHECK_EQ_U32((uint32_t)tcp.payload_len, 3u, "cap6 tcp payload=3");
        CHECK_EQ_I32(rhn_tcp_verify_checksum_ipv6(ip6.src_ip, 16, ip6.dst_ip, 16, buf + walk.payload_offset, walk.payload_len), ERR_OK, "cap6 tcp6 csum");
    }

    /* --- Capture 7: IPv6 Fragment Header (initial frag=0,M=1 + DestOpts + UDP; non-initial frag>0) --- */
    {
        /* Initial fragment (frag_offset=0, M=1) -> DestOpts(8B) + UDP(16B) = 24B (RFC 8200 §4.5 mult of 8!) */
        const char *hex_first =
            "60 00 00 00 00 20 2c 40"
            "2001 0db8 0000 0000 0000 0000 0000 0010"
            "2001 0db8 0000 0000 0000 0000 0000 0020"
            /* Fragment (8B): next=60(DestOpts), res=0, off=0, M=1 (0x0001), id=0xdeadbeef */
            "3c 00 00 01 de ad be ef"
            /* DestOpts (8B): next=17(UDP), len=0 */
            "11 00 01 04 00 00 00 00"
            /* UDP (16B = 8B + 8B payload) */
            "13 88 13 89 00 10 00 00 68 65 6c 6c 6f 21 21 21";
        size_t len = parse_hex(hex_first, buf, sizeof(buf));
        Ipv6Header ip6;
        Ipv6ExtWalkResult walk;
        CHECK_EQ_I32(rhn_ipv6_walk_extensions(buf, len, &ip6, &walk), ERR_OK, "cap7a initial frag walk");
        CHECK_EQ_U32(walk.ext_count, 2u, "cap7a ext_count=2");
        CHECK_EQ_U32(walk.has_fragment, 1u, "cap7a has_frag=1");
        CHECK_EQ_U32(walk.frag_offset, 0u, "cap7a frag_off=0");
        CHECK_EQ_U32(walk.frag_more, 1u, "cap7a M=1");
        CHECK_EQ_U32(walk.is_non_first_frag, 0u, "cap7a is_non_first=0");
        CHECK_EQ_U32(walk.frag_id, 0xdeadbeefu, "cap7a frag_id");
        CHECK_EQ_U32(walk.upper_protocol, IPPROTO_UDP, "cap7a upper=UDP");
        CHECK_EQ_U32((uint32_t)walk.payload_offset, 56u, "cap7a payload_offset=56");
        CHECK_EQ_U32((uint32_t)walk.payload_len, 16u, "cap7a payload_len=16");

        /* Non-initial fragment: next=60(DestOpts), off=10(0x0050), M=0 -> MUST stop immediately! */
        const char *hex_nonfirst =
            "60 00 00 00 00 10 2c 40"
            "2001 0db8 0000 0000 0000 0000 0000 0010"
            "2001 0db8 0000 0000 0000 0000 0000 0020"
            /* Fragment (8B): next=60, res=0, off=10 (10<<3 = 0x0050), M=0, id=0xdeadbeef */
            "3c 00 00 50 de ad be ef"
            /* 8B of raw fragment payload (starting with bogus 0x00 0xff that MUST NOT be walked!) */
            "00 ff aa bb cc dd ee ff";
        len = parse_hex(hex_nonfirst, buf, sizeof(buf));
        CHECK_EQ_I32(rhn_ipv6_walk_extensions(buf, len, &ip6, &walk), ERR_OK, "cap7b non-first frag walk");
        CHECK_EQ_U32(walk.ext_count, 1u, "cap7b stops at ext_count=1");
        CHECK_EQ_U32(walk.has_fragment, 1u, "cap7b has_frag=1");
        CHECK_EQ_U32(walk.frag_offset, 10u, "cap7b frag_off=10");
        CHECK_EQ_U32(walk.frag_more, 0u, "cap7b M=0");
        CHECK_EQ_U32(walk.is_non_first_frag, 1u, "cap7b is_non_first=1");
        CHECK_EQ_U32(walk.upper_protocol, IPPROTO_DSTOPTS, "cap7b reports frag.next_header");
        CHECK_EQ_U32((uint32_t)walk.payload_offset, 48u, "cap7b payload_offset=48");
        CHECK_EQ_U32((uint32_t)walk.payload_len, 8u, "cap7b payload_len=8");
    }

    /* --- Capture 8: IPv6 + ICMPv6 Echo Request (RFC 4443) + No Next Header (59) --- */
    {
        const char *hex =
            "60 00 00 00 00 0d 3a 40"
            "fe80 0000 0000 0000 0200 5eff fe00 5301"
            "fe80 0000 0000 0000 0200 5eff fe00 5302"
            /* ICMPv6 Echo Request (13B = 8B + 5B "hello"): type=128 code=0 csum=0xda96 id=0x0042 seq=0x0007 */
            "80 00 da 96 00 42 00 07 68 65 6c 6c 6f";
        size_t len = parse_hex(hex, buf, sizeof(buf));

        Ipv6Header ip6;
        Ipv6ExtWalkResult walk;
        CHECK_EQ_I32(rhn_ipv6_walk_extensions(buf, len, &ip6, &walk), ERR_OK, "cap8 ipv6 icmp6 walk");
        CHECK_EQ_U32(walk.upper_protocol, IPPROTO_ICMPV6, "cap8 upper=ICMPv6");
        IcmpHeader icmp;
        CHECK_EQ_I32(rhn_icmp_parse(buf + walk.payload_offset, walk.payload_len, &icmp), ERR_OK, "cap8 icmp6 parse");
        CHECK_EQ_U32(icmp.icmp_type, 128u, "cap8 icmp6 type=128");
        CHECK_EQ_U32(icmp.echo_id, 0x0042u, "cap8 icmp6 id=0x42");
        CHECK_EQ_U32(icmp.echo_seq, 0x0007u, "cap8 icmp6 seq=7");
        CHECK_EQ_I32(rhn_icmpv6_verify_checksum(ip6.src_ip, 16, ip6.dst_ip, 16, buf + 40, 13), ERR_OK, "cap8 icmp6 csum");

        /* IPv6 No Next Header (59) with 0 payload */
        buf[4] = 0; buf[5] = 0; buf[6] = IPPROTO_NONE;
        CHECK_EQ_I32(rhn_ipv6_walk_extensions(buf, 40, &ip6, &walk), ERR_OK, "cap8b ipv6 NoNextHeader");
        CHECK_EQ_U32(walk.upper_protocol, IPPROTO_NONE, "cap8b upper=59");
        CHECK_EQ_U32((uint32_t)walk.payload_len, 0u, "cap8b payload_len=0");
    }
}

/* =========================================================================
 * 3. Round-Trip Serialize -> Parse -> Verify Tests (All Layers + Loopback)
 * ========================================================================= */
static void test_roundtrips(void) {
    uint8_t out[512];
    size_t out_len = 0;

    /* 3a. Ethernet II: 0 VLAN, 1 VLAN (802.1Q), 2 VLAN (QinQ) */
    for (uint8_t vc = 0; vc <= 2; vc++) {
        EthernetHeader in_eth;
        memset(&in_eth, 0, sizeof(in_eth));
        for (int i = 0; i < 6; i++) {
            in_eth.dst_mac[i] = (uint8_t)(0x10 + i);
            in_eth.src_mac[i] = (uint8_t)(0x20 + i);
        }
        in_eth.ethertype = ETHERTYPE_IPV6;
        in_eth.vlan_count = vc;
        if (vc >= 1) {
            in_eth.vlan_tpid[0] = (vc == 2) ? ETHERTYPE_QINQ : ETHERTYPE_VLAN;
            in_eth.vlan_tci[0] = rhn_vlan_tci_pack(3, false, 4094);
        }
        if (vc == 2) {
            in_eth.vlan_tpid[1] = ETHERTYPE_VLAN;
            in_eth.vlan_tci[1] = rhn_vlan_tci_pack(7, true, 123);
        }
        const uint8_t payload[5] = { 1, 2, 3, 4, 5 };
        CHECK_EQ_I32(rhn_ethernet_build(&in_eth, payload, sizeof(payload), out, sizeof(out), &out_len), ERR_OK, "eth build");
        CHECK_EQ_U32((uint32_t)out_len, (uint32_t)(14 + vc * 4 + 5), "eth build len");

        EthernetHeader parsed;
        CHECK_EQ_I32(rhn_ethernet_parse(out, out_len, &parsed), ERR_OK, "eth roundtrip parse");
        CHECK_EQ_U32(parsed.vlan_count, vc, "eth rt vlan_count");
        CHECK_EQ_U32(parsed.ethertype, ETHERTYPE_IPV6, "eth rt ethertype");
        CHECK(memcmp(parsed.dst_mac, in_eth.dst_mac, 6) == 0, "eth rt dst_mac");
        CHECK(memcmp(parsed.src_mac, in_eth.src_mac, 6) == 0, "eth rt src_mac");
        for (uint8_t i = 0; i < vc; i++) {
            CHECK_EQ_U32(parsed.vlan_tpid[i], in_eth.vlan_tpid[i], "eth rt tpid");
            CHECK_EQ_U32(parsed.vlan_tci[i], in_eth.vlan_tci[i], "eth rt tci");
        }
        CHECK(memcmp(out + parsed.header_len, payload, sizeof(payload)) == 0, "eth rt payload");
    }

    /* 3b. ARP Request & Reply (zero-defaulted htype/ptype/hlen/plen) */
    {
        ArpPacket in_arp;
        memset(&in_arp, 0, sizeof(in_arp));
        in_arp.oper = 2; /* REPLY */
        uint8_t smac[6] = { 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01 };
        uint8_t tmac[6] = { 0xca, 0xfe, 0xba, 0xbe, 0x00, 0x02 };
        uint8_t sip[4] = { 10, 20, 30, 40 };
        uint8_t tip[4] = { 10, 20, 30, 1 };
        memcpy(in_arp.sender_mac, smac, 6);
        memcpy(in_arp.target_mac, tmac, 6);
        memcpy(in_arp.sender_ip, sip, 4);
        memcpy(in_arp.target_ip, tip, 4);

        CHECK_EQ_I32(rhn_arp_build(&in_arp, out, sizeof(out), &out_len), ERR_OK, "arp build");
        CHECK_EQ_U32((uint32_t)out_len, 28u, "arp build len=28");
        ArpPacket parsed;
        CHECK_EQ_I32(rhn_arp_parse(out, out_len, &parsed), ERR_OK, "arp rt parse");
        CHECK_EQ_U32(parsed.htype, 1u, "arp rt htype");
        CHECK_EQ_U32(parsed.ptype, 0x0800u, "arp rt ptype");
        CHECK_EQ_U32(parsed.hlen, 6u, "arp rt hlen");
        CHECK_EQ_U32(parsed.plen, 4u, "arp rt plen");
        CHECK_EQ_U32(parsed.oper, 2u, "arp rt oper");
        CHECK(memcmp(parsed.sender_mac, smac, 6) == 0 && memcmp(parsed.target_ip, tip, 4) == 0, "arp rt fields");
    }

    /* 3c. IPv4 with 40B max options (IHL=15) + 8-byte aligned MF fragment + odd non-MF packet */
    {
        Ipv4Header in_ip;
        memset(&in_ip, 0, sizeof(in_ip));
        in_ip.dscp = 63;
        in_ip.ecn = 3;
        in_ip.identification = 0x9988;
        in_ip.flags = 0x03; /* DF|MF with 8-byte aligned payload */
        in_ip.frag_offset = 100;
        in_ip.ttl = 128;
        in_ip.protocol = IPPROTO_TCP;
        in_ip.src_ip[0] = 172; in_ip.src_ip[1] = 16; in_ip.src_ip[2] = 0; in_ip.src_ip[3] = 5;
        in_ip.dst_ip[0] = 172; in_ip.dst_ip[1] = 16; in_ip.dst_ip[2] = 0; in_ip.dst_ip[3] = 9;
        uint8_t opts[40];
        for (int i = 0; i < 40; i++) opts[i] = (uint8_t)(i + 1);
        const uint8_t payload[8] = { 'r', 'h', 'e', 'n', 'i', 'u', 'm', '!' };

        CHECK_EQ_I32(rhn_ipv4_build(&in_ip, opts, sizeof(opts), payload, sizeof(payload), out, sizeof(out), &out_len), ERR_OK, "ipv4 max opts build");
        CHECK_EQ_U32((uint32_t)out_len, 68u, "ipv4 max opts len=68");
        CHECK_EQ_I32(rhn_ipv4_verify_checksum(out, out_len), ERR_OK, "ipv4 max opts csum verify");
        Ipv4Header parsed;
        CHECK_EQ_I32(rhn_ipv4_parse(out, out_len, &parsed), ERR_OK, "ipv4 max opts rt parse");
        CHECK_EQ_U32(parsed.ihl, 15u, "ipv4 rt ihl=15");
        CHECK_EQ_U32(parsed.header_len, 60u, "ipv4 rt hlen=60");
        CHECK_EQ_U32(parsed.options_len, 40u, "ipv4 rt opts=40");
        CHECK_EQ_U32(parsed.payload_len, 8u, "ipv4 rt payload=8");
        CHECK_EQ_U32(parsed.dscp, 63u, "ipv4 rt dscp");
        CHECK_EQ_U32(parsed.ecn, 3u, "ipv4 rt ecn");
        CHECK_EQ_U32(parsed.flags, 3u, "ipv4 rt flags");
        CHECK_EQ_U32(parsed.frag_offset, 100u, "ipv4 rt frag_offset");
        CHECK(memcmp(out + 20, opts, 40) == 0 && memcmp(out + 60, payload, 8) == 0, "ipv4 rt bytes");
    }

    /* 3d. IPv6 + TCP + UDP + ICMPv4 + ICMPv6 round-trips + loopback aliasing */
    {
        const uint8_t lo4[4] = { 127, 0, 0, 1 };
        const uint8_t lo6[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
        const uint8_t tcp_opts[8] = { 0x02, 0x04, 0x05, 0xb4, 0x01, 0x01, 0x04, 0x02 };
        const uint8_t msg[9] = { 'n', 'e', 't', '.', 'p', 'a', 'c', 'k', '!' };

        TcpHeader in_tcp;
        memset(&in_tcp, 0, sizeof(in_tcp));
        in_tcp.src_port = 443;
        in_tcp.dst_port = 51234;
        in_tcp.seq_num = 0x11223344u;
        in_tcp.ack_num = 0x55667788u;
        in_tcp.reserved = 0x0a;
        in_tcp.flags = TCP_ACK | TCP_PSH | TCP_ECE | TCP_CWR;
        in_tcp.window = 32768;
        in_tcp.urgent_ptr = 7;

        /* Loopback src==dst under --checked-exports! */
        int32_t rc = -99;
        rhenium_checked_status_t st = rhn_tcp_build_ipv4_checked(
            lo4, 4, lo4, 4, &in_tcp, tcp_opts, sizeof(tcp_opts), msg, sizeof(msg), out, sizeof(out), &out_len, &rc);
        CHECK_EQ_U32((uint32_t)st, (uint32_t)RHENIUM_CHECKED_OK, "tcp4 loopback checked status");
        CHECK_EQ_I32(rc, ERR_OK, "tcp4 loopback build");
        CHECK_EQ_U32((uint32_t)out_len, 37u, "tcp4 build len=37");

        st = rhn_tcp_verify_checksum_ipv4_checked(lo4, 4, lo4, 4, out, out_len, &rc);
        CHECK_EQ_U32((uint32_t)st, (uint32_t)RHENIUM_CHECKED_OK, "tcp4 loopback verify checked");
        CHECK_EQ_I32(rc, ERR_OK, "tcp4 loopback verify");

        TcpHeader ptcp;
        CHECK_EQ_I32(rhn_tcp_parse(out, out_len, &ptcp), ERR_OK, "tcp4 rt parse");
        CHECK_EQ_U32(ptcp.src_port, 443u, "tcp4 rt sport");
        CHECK_EQ_U32(ptcp.reserved, 0x0au, "tcp4 rt reserved");
        CHECK_EQ_U32(ptcp.flags, (uint32_t)(TCP_ACK | TCP_PSH | TCP_ECE | TCP_CWR), "tcp4 rt flags");
        CHECK_EQ_U32(ptcp.options_len, 8u, "tcp4 rt opts=8");
        CHECK_EQ_U32((uint32_t)ptcp.payload_len, 9u, "tcp4 rt payload=9");
        CHECK_EQ_I32(rhn_tcp_validate_options(out + 20, ptcp.options_len), ERR_OK, "tcp4 rt opts valid");

        /* TCP/IPv6 loopback */
        st = rhn_tcp_build_ipv6_checked(
            lo6, 16, lo6, 16, &in_tcp, tcp_opts, sizeof(tcp_opts), msg, sizeof(msg), out, sizeof(out), &out_len, &rc);
        CHECK_EQ_U32((uint32_t)st, (uint32_t)RHENIUM_CHECKED_OK, "tcp6 loopback checked status");
        CHECK_EQ_I32(rc, ERR_OK, "tcp6 loopback build");
        CHECK_EQ_I32(rhn_tcp_verify_checksum_ipv6(lo6, 16, lo6, 16, out, out_len), ERR_OK, "tcp6 loopback verify");

        /* UDP/IPv4 & UDP/IPv6 including 0x0000 -> 0xffff transmit encoding! */
        UdpHeader in_udp;
        memset(&in_udp, 0, sizeof(in_udp));
        in_udp.src_port = 5353;
        in_udp.dst_port = 5353;
        CHECK_EQ_I32(rhn_udp_build_ipv4(lo4, 4, lo4, 4, &in_udp, msg, sizeof(msg), out, sizeof(out), &out_len), ERR_OK, "udp4 build");
        CHECK_EQ_I32(rhn_udp_verify_checksum_ipv4(lo4, 4, lo4, 4, out, out_len), ERR_OK, "udp4 verify");

        /* Craft exact payload that makes one's-complement sum == 0xffff so ~sum == 0x0000 -> MUST encode as 0xffff! */
        uint8_t zero_csum_payload[2] = { 0, 0 };
        UdpHeader zudp;
        memset(&zudp, 0, sizeof(zudp));
        zudp.src_port = 1000;
        zudp.dst_port = 2000;
        CHECK_EQ_I32(rhn_udp_build_ipv4(lo4, 4, lo4, 4, &zudp, zero_csum_payload, 2, out, sizeof(out), &out_len), ERR_OK, "udp4 probe");
        uint16_t probe_csum = (uint16_t)(((uint16_t)out[6] << 8) | out[7]);
        /* Adding `probe_csum` to payload raises sum to 0xffff so ~sum == 0x0000! */
        zero_csum_payload[0] = (uint8_t)(probe_csum >> 8);
        zero_csum_payload[1] = (uint8_t)(probe_csum & 0xffu);
        CHECK_EQ_I32(rhn_udp_build_ipv4(lo4, 4, lo4, 4, &zudp, zero_csum_payload, 2, out, sizeof(out), &out_len), ERR_OK, "udp4 zero->ffff build");
        UdpHeader pz;
        CHECK_EQ_I32(rhn_udp_parse(out, out_len, &pz), ERR_OK, "udp4 zero->ffff parse");
        CHECK_EQ_U32(pz.checksum, 0xffffu, "RFC 768 UDP/IPv4 computed 0x0000 encoded as 0xffff");
        CHECK_EQ_I32(rhn_udp_verify_checksum_ipv4(lo4, 4, lo4, 4, out, out_len), ERR_OK, "udp4 0xffff verify");

        /* Transmitted 0x0000 checksum: allowed on UDP/IPv4 (RFC 768), REJECTED on UDP/IPv6 (RFC 8200 §8.1) */
        out[6] = 0; out[7] = 0;
        CHECK_EQ_I32(rhn_udp_verify_checksum_ipv4(lo4, 4, lo4, 4, out, out_len), ERR_OK, "RFC 768 UDP/IPv4 zero csum accepted");

        /* Same 0x0000 -> 0xffff test for UDP/IPv6 */
        zero_csum_payload[0] = 0; zero_csum_payload[1] = 0;
        CHECK_EQ_I32(rhn_udp_build_ipv6(lo6, 16, lo6, 16, &zudp, zero_csum_payload, 2, out, sizeof(out), &out_len), ERR_OK, "udp6 probe");
        probe_csum = (uint16_t)(((uint16_t)out[6] << 8) | out[7]);
        zero_csum_payload[0] = (uint8_t)(probe_csum >> 8);
        zero_csum_payload[1] = (uint8_t)(probe_csum & 0xffu);
        CHECK_EQ_I32(rhn_udp_build_ipv6(lo6, 16, lo6, 16, &zudp, zero_csum_payload, 2, out, sizeof(out), &out_len), ERR_OK, "udp6 zero->ffff build");
        CHECK_EQ_I32(rhn_udp_parse(out, out_len, &pz), ERR_OK, "udp6 zero->ffff parse");
        CHECK_EQ_U32(pz.checksum, 0xffffu, "RFC 8200 UDP/IPv6 computed 0x0000 encoded as 0xffff");
        CHECK_EQ_I32(rhn_udp_verify_checksum_ipv6(lo6, 16, lo6, 16, out, out_len), ERR_OK, "udp6 0xffff verify");
        out[6] = 0; out[7] = 0;
        CHECK_EQ_I32(rhn_udp_verify_checksum_ipv6(lo6, 16, lo6, 16, out, out_len), ERR_BAD_CHECKSUM, "RFC 8200 §8.1 UDP/IPv6 zero csum REJECTED");

        /* ICMPv4 & ICMPv6 round-trip */
        IcmpHeader in_icmp;
        memset(&in_icmp, 0, sizeof(in_icmp));
        in_icmp.icmp_type = 8;
        in_icmp.code = 0;
        in_icmp.rest_of_header = rhn_icmp_pack_echo_rest(0xbeefu, 0x0042u);
        CHECK_EQ_I32(rhn_icmpv4_build(&in_icmp, msg, sizeof(msg), out, sizeof(out), &out_len), ERR_OK, "icmp4 build");
        CHECK_EQ_I32(rhn_icmpv4_verify_checksum(out, out_len), ERR_OK, "icmp4 verify");
        IcmpHeader picmp;
        CHECK_EQ_I32(rhn_icmp_parse(out, out_len, &picmp), ERR_OK, "icmp4 rt parse");
        CHECK_EQ_U32(picmp.echo_id, 0xbeefu, "icmp4 rt id");
        CHECK_EQ_U32(picmp.echo_seq, 0x0042u, "icmp4 rt seq");
        CHECK_EQ_U32((uint32_t)picmp.payload_len, 9u, "icmp4 rt plen");

        in_icmp.icmp_type = 128;
        CHECK_EQ_I32(rhn_icmpv6_build(lo6, 16, lo6, 16, &in_icmp, msg, sizeof(msg), out, sizeof(out), &out_len), ERR_OK, "icmp6 build");
        CHECK_EQ_I32(rhn_icmpv6_verify_checksum(lo6, 16, lo6, 16, out, out_len), ERR_OK, "icmp6 verify");

        /* IPv6 build + parse */
        Ipv6Header in_ip6;
        memset(&in_ip6, 0, sizeof(in_ip6));
        in_ip6.traffic_class = 0xe0;
        in_ip6.flow_label = 0x000fffffu;
        in_ip6.next_header = IPPROTO_ICMPV6;
        in_ip6.hop_limit = 255;
        memcpy(in_ip6.src_ip, lo6, 16);
        memcpy(in_ip6.dst_ip, lo6, 16);
        uint8_t ip6_frame[128];
        size_t ip6_len = 0;
        CHECK_EQ_I32(rhn_ipv6_build(&in_ip6, out, out_len, ip6_frame, sizeof(ip6_frame), &ip6_len), ERR_OK, "ipv6 build");
        CHECK_EQ_U32((uint32_t)ip6_len, (uint32_t)(40 + out_len), "ipv6 build len");
        Ipv6Header pip6;
        CHECK_EQ_I32(rhn_ipv6_parse(ip6_frame, ip6_len, &pip6), ERR_OK, "ipv6 rt parse");
        CHECK_EQ_U32(pip6.flow_label, 0x000fffffu, "ipv6 rt flow");
        CHECK_EQ_U32(pip6.traffic_class, 0xe0u, "ipv6 rt tc");
        CHECK_EQ_U32(pip6.hop_limit, 255u, "ipv6 rt hop");
    }
}

/* =========================================================================
 * 4. 50+ Adversarial CVE / Malformed / Boundary Payload Suite
 * ========================================================================= */
static void test_adversarial_cve_payloads(void) {
    uint8_t z[256];
    memset(z, 0, sizeof(z));
    uint8_t ip4_a[4] = { 10, 0, 0, 1 };
    uint8_t ip4_b[4] = { 10, 0, 0, 2 };
    uint8_t ip6_a[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    uint8_t ip6_b[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };

    EthernetHeader eth;
    ArpPacket arp;
    Ipv4Header ip4;
    Ipv6Header ip6;
    Ipv6ExtWalkResult walk;
    TcpHeader tcp;
    UdpHeader udp;
    IcmpHeader icmp;
    uint16_t csum = 0;
    size_t written = 999;

    /* CVE 01-08: Empty buffer to every parser (must fail cleanly and zero ENTIRE out struct!) */
    EthernetHeader z_eth; memset(&z_eth, 0, sizeof(z_eth));
    ArpPacket z_arp; memset(&z_arp, 0, sizeof(z_arp));
    Ipv4Header z_ip4; memset(&z_ip4, 0, sizeof(z_ip4));
    Ipv6Header z_ip6; memset(&z_ip6, 0, sizeof(z_ip6));
    Ipv6ExtWalkResult z_walk; memset(&z_walk, 0, sizeof(z_walk));
    TcpHeader z_tcp; memset(&z_tcp, 0, sizeof(z_tcp));
    UdpHeader z_udp; memset(&z_udp, 0, sizeof(z_udp));
    IcmpHeader z_icmp; memset(&z_icmp, 0, sizeof(z_icmp));

    memset(&eth, 0xaa, sizeof(eth));
    CHECK_EQ_I32(rhn_ethernet_parse(z, 0, &eth), ERR_TRUNCATED, "adv01 eth empty");
    CHECK(memcmp(&eth, &z_eth, sizeof(eth)) == 0, "adv01 eth fully zeroed");
    memset(&arp, 0xaa, sizeof(arp));
    CHECK_EQ_I32(rhn_arp_parse(z, 0, &arp), ERR_TRUNCATED, "adv02 arp empty");
    CHECK(memcmp(&arp, &z_arp, sizeof(arp)) == 0, "adv02 arp fully zeroed");
    memset(&ip4, 0xaa, sizeof(ip4));
    CHECK_EQ_I32(rhn_ipv4_parse(z, 0, &ip4), ERR_TRUNCATED, "adv03 ipv4 empty");
    CHECK(memcmp(&ip4, &z_ip4, sizeof(ip4)) == 0, "adv03 ipv4 fully zeroed");
    memset(&ip6, 0xaa, sizeof(ip6));
    CHECK_EQ_I32(rhn_ipv6_parse(z, 0, &ip6), ERR_TRUNCATED, "adv04 ipv6 empty");
    CHECK(memcmp(&ip6, &z_ip6, sizeof(ip6)) == 0, "adv04 ipv6 fully zeroed");
    memset(&ip6, 0xaa, sizeof(ip6)); memset(&walk, 0xaa, sizeof(walk));
    CHECK_EQ_I32(rhn_ipv6_walk_extensions(z, 0, &ip6, &walk), ERR_TRUNCATED, "adv05 ipv6 walk empty");
    CHECK(memcmp(&ip6, &z_ip6, sizeof(ip6)) == 0 && memcmp(&walk, &z_walk, sizeof(walk)) == 0, "adv05 ipv6 walk fully zeroed");
    memset(&tcp, 0xaa, sizeof(tcp));
    CHECK_EQ_I32(rhn_tcp_parse(z, 0, &tcp), ERR_TRUNCATED, "adv06 tcp empty");
    CHECK(memcmp(&tcp, &z_tcp, sizeof(tcp)) == 0, "adv06 tcp fully zeroed");
    memset(&udp, 0xaa, sizeof(udp));
    CHECK_EQ_I32(rhn_udp_parse(z, 0, &udp), ERR_TRUNCATED, "adv07 udp empty");
    CHECK(memcmp(&udp, &z_udp, sizeof(udp)) == 0, "adv07 udp fully zeroed");
    memset(&icmp, 0xaa, sizeof(icmp));
    CHECK_EQ_I32(rhn_icmp_parse(z, 0, &icmp), ERR_TRUNCATED, "adv08 icmp empty");
    CHECK(memcmp(&icmp, &z_icmp, sizeof(icmp)) == 0, "adv08 icmp fully zeroed");

    /* CVE 09-14: Ethernet truncation, VLAN truncation, 3-tag VLAN-hopping, 802.3 length */
    CHECK_EQ_I32(rhn_ethernet_parse(z, 13, &eth), ERR_TRUNCATED, "adv09 eth 13B");

    uint8_t eth_vlan[26];
    memset(eth_vlan, 0, sizeof(eth_vlan));
    eth_vlan[12] = 0x81; eth_vlan[13] = 0x00;
    CHECK_EQ_I32(rhn_ethernet_parse(eth_vlan, 14, &eth), ERR_TRUNCATED, "adv10 vlan trunc 14B");
    CHECK_EQ_I32(rhn_ethernet_parse(eth_vlan, 17, &eth), ERR_TRUNCATED, "adv11 vlan trunc 17B");

    eth_vlan[12] = 0x88; eth_vlan[13] = 0xa8;
    eth_vlan[16] = 0x81; eth_vlan[17] = 0x00;
    CHECK_EQ_I32(rhn_ethernet_parse(eth_vlan, 18, &eth), ERR_TRUNCATED, "adv12 qinq trunc 18B");
    CHECK_EQ_I32(rhn_ethernet_parse(eth_vlan, 21, &eth), ERR_TRUNCATED, "adv13 qinq trunc 21B");

    /* 3 stacked VLAN tags -> ERR_TOO_MANY_HEADERS */
    eth_vlan[20] = 0x81; eth_vlan[21] = 0x00;
    eth_vlan[24] = 0x08; eth_vlan[25] = 0x00;
    CHECK_EQ_I32(rhn_ethernet_parse(eth_vlan, 26, &eth), ERR_TOO_MANY_HEADERS, "adv14 3-tag VLAN stack");

    /* IEEE 802.3 length fields < 0x0600 */
    eth_vlan[12] = 0x05; eth_vlan[13] = 0xdc; /* 1500 */
    CHECK_EQ_I32(rhn_ethernet_parse(eth_vlan, 20, &eth), ERR_MALFORMED, "adv15 eth 802.3 len 1500");
    eth_vlan[12] = 0x05; eth_vlan[13] = 0xff;
    CHECK_EQ_I32(rhn_ethernet_parse(eth_vlan, 20, &eth), ERR_MALFORMED, "adv16 eth type 0x05ff");

    /* CVE 17-22: ARP malformed htype/ptype/hlen/plen/oper/truncated */
    uint8_t bad_arp[28];
    memset(bad_arp, 0, sizeof(bad_arp));
    bad_arp[1] = 1; bad_arp[2] = 0x08; bad_arp[4] = 6; bad_arp[5] = 4; bad_arp[7] = 1;
    CHECK_EQ_I32(rhn_arp_parse(bad_arp, 27, &arp), ERR_TRUNCATED, "adv17 arp 27B");
    bad_arp[1] = 2; /* bad htype */
    CHECK_EQ_I32(rhn_arp_parse(bad_arp, 28, &arp), ERR_MALFORMED, "adv18 arp htype=2");
    bad_arp[1] = 1; bad_arp[2] = 0x86; bad_arp[3] = 0xdd; /* bad ptype IPv6 */
    CHECK_EQ_I32(rhn_arp_parse(bad_arp, 28, &arp), ERR_MALFORMED, "adv19 arp ptype=ipv6");
    bad_arp[2] = 0x08; bad_arp[3] = 0x00; bad_arp[4] = 8; /* bad hlen */
    CHECK_EQ_I32(rhn_arp_parse(bad_arp, 28, &arp), ERR_MALFORMED, "adv20 arp hlen=8");
    bad_arp[4] = 6; bad_arp[5] = 16; /* bad plen */
    CHECK_EQ_I32(rhn_arp_parse(bad_arp, 28, &arp), ERR_MALFORMED, "adv21 arp plen=16");
    bad_arp[5] = 4; bad_arp[7] = 3; /* bad oper=3 */
    CHECK_EQ_I32(rhn_arp_parse(bad_arp, 28, &arp), ERR_MALFORMED, "adv22 arp oper=3");

    /* CVE 23-32: IPv4 IHL<5, wrong version, total_len<IHL*4, total_len>buf, Ping-of-Death, bad csum */
    uint8_t bad_ip4[64];
    memset(bad_ip4, 0, sizeof(bad_ip4));
    bad_ip4[0] = 0x45; bad_ip4[3] = 20;
    CHECK_EQ_I32(rhn_ipv4_parse(bad_ip4, 19, &ip4), ERR_TRUNCATED, "adv23 ipv4 19B");
    bad_ip4[0] = 0x65; /* version=6 */
    CHECK_EQ_I32(rhn_ipv4_parse(bad_ip4, 20, &ip4), ERR_MALFORMED, "adv24 ipv4 ver=6");
    for (uint8_t ihl = 0; ihl < 5; ihl++) {
        bad_ip4[0] = (uint8_t)(0x40u | ihl);
        CHECK_EQ_I32(rhn_ipv4_parse(bad_ip4, 20, &ip4), ERR_MALFORMED, "adv25 ipv4 IHL<5");
    }
    bad_ip4[0] = 0x45; bad_ip4[2] = 0; bad_ip4[3] = 19; /* total_len < IHL*4 */
    CHECK_EQ_I32(rhn_ipv4_parse(bad_ip4, 20, &ip4), ERR_MALFORMED, "adv26 ipv4 total_len=19 < 20");
    bad_ip4[0] = 0x4f; bad_ip4[2] = 0; bad_ip4[3] = 59; /* IHL=15 (60B), total_len=59 */
    CHECK_EQ_I32(rhn_ipv4_parse(bad_ip4, 64, &ip4), ERR_MALFORMED, "adv27 ipv4 IHL=15 total_len=59");
    bad_ip4[0] = 0x45; bad_ip4[2] = 0; bad_ip4[3] = 21; /* total_len > buf.len */
    CHECK_EQ_I32(rhn_ipv4_parse(bad_ip4, 20, &ip4), ERR_TRUNCATED, "adv28 ipv4 total_len>buf");
    bad_ip4[0] = 0x46; bad_ip4[2] = 0; bad_ip4[3] = 24; /* IHL=6, only 20B buf */
    CHECK_EQ_I32(rhn_ipv4_parse(bad_ip4, 20, &ip4), ERR_TRUNCATED, "adv29 ipv4 IHL=6 trunc");
    /* Ping of Death (H1): frag_offset=8191*8 + 28 = 65556 > 65535 AND subtle header-inclusive
     * edge case: IHL=5, frag_offset=8189 (65512), total_len=43 (20B hdr + 23B payload -> 65555 > 65535)! */
    bad_ip4[0] = 0x45; bad_ip4[2] = 0; bad_ip4[3] = 28;
    bad_ip4[6] = 0x1f; bad_ip4[7] = 0xff;
    CHECK_EQ_I32(rhn_ipv4_parse(bad_ip4, 28, &ip4), ERR_MALFORMED, "adv30 ipv4 Ping-of-Death off=8191");
    bad_ip4[0] = 0x45; bad_ip4[2] = 0; bad_ip4[3] = 43;
    bad_ip4[6] = 0x1f; bad_ip4[7] = 0xfd; /* 8189 * 8 = 65512; + 43 = 65555 > 65535 */
    CHECK_EQ_I32(rhn_ipv4_parse(bad_ip4, 43, &ip4), ERR_MALFORMED, "adv30b ipv4 Ping-of-Death H1 hdr-inclusive 65555");
    /* Exact 65535 accept boundary: off=8189 (65512) + total_len=23 (20B hdr + 3B payload) = 65535 */
    bad_ip4[3] = 23;
    CHECK_EQ_I32(rhn_ipv4_parse(bad_ip4, 23, &ip4), ERR_OK, "adv30c ipv4 exact 65535 boundary accepted");
    /* IPv4 non-final fragment (MF=1) with 7-byte payload not divisible by 8 (L1) */
    bad_ip4[0] = 0x45; bad_ip4[2] = 0; bad_ip4[3] = 27; /* payload=7 */
    bad_ip4[6] = 0x20; bad_ip4[7] = 0x00; /* MF=1, off=0 */
    CHECK_EQ_I32(rhn_ipv4_parse(bad_ip4, 27, &ip4), ERR_MALFORMED, "adv30d ipv4 MF=1 unaligned 7B payload");
    /* Bad IPv4 checksum */
    bad_ip4[6] = 0; bad_ip4[7] = 0;
    uint16_t good_c = ref_rfc1071(bad_ip4, 20);
    bad_ip4[10] = (uint8_t)((good_c ^ 1u) >> 8);
    bad_ip4[11] = (uint8_t)((good_c ^ 1u) & 0xffu);
    CHECK_EQ_I32(rhn_ipv4_verify_checksum(bad_ip4, 28), ERR_BAD_CHECKSUM, "adv31 ipv4 bad csum");

    /* CVE 32-41: IPv6 wrong version, truncated payload, truncated ext hdrs, late HBH, nested frag, IPv6 PoD, >16 ext chain */
    uint8_t bad_ip6[256];
    memset(bad_ip6, 0, sizeof(bad_ip6));
    bad_ip6[0] = 0x60;
    CHECK_EQ_I32(rhn_ipv6_parse(bad_ip6, 39, &ip6), ERR_TRUNCATED, "adv32 ipv6 39B");
    bad_ip6[0] = 0x40; /* version 4 */
    CHECK_EQ_I32(rhn_ipv6_parse(bad_ip6, 40, &ip6), ERR_MALFORMED, "adv33 ipv6 ver=4");
    bad_ip6[0] = 0x60; bad_ip6[4] = 0; bad_ip6[5] = 1; /* payload_len=1 on 40B buf */
    CHECK_EQ_I32(rhn_ipv6_parse(bad_ip6, 40, &ip6), ERR_TRUNCATED, "adv34 ipv6 payload_len>buf");

    /* Truncated Hop-by-Hop (only 7B payload) */
    bad_ip6[5] = 7; bad_ip6[6] = IPPROTO_HOPOPTS;
    CHECK_EQ_I32(rhn_ipv6_walk_extensions(bad_ip6, 47, &ip6, &walk), ERR_TRUNCATED, "adv35 ipv6 hbh 7B trunc");
    /* Hop-by-Hop claiming hdr_ext_len=255 (2048B) in 16B payload */
    bad_ip6[5] = 16; bad_ip6[6] = IPPROTO_HOPOPTS; bad_ip6[40] = IPPROTO_TCP; bad_ip6[41] = 255;
    CHECK_EQ_I32(rhn_ipv6_walk_extensions(bad_ip6, 56, &ip6, &walk), ERR_TRUNCATED, "adv36 ipv6 hbh ext_len=2048 trunc");
    /* Hop-by-Hop NOT at position 0 (Routing -> Hop-by-Hop, RFC 8200 §4.1 forbidden) */
    bad_ip6[5] = 16; bad_ip6[6] = IPPROTO_ROUTING;
    bad_ip6[40] = IPPROTO_HOPOPTS; bad_ip6[41] = 0;
    bad_ip6[48] = IPPROTO_TCP; bad_ip6[49] = 0;
    CHECK_EQ_I32(rhn_ipv6_walk_extensions(bad_ip6, 56, &ip6, &walk), ERR_MALFORMED, "adv37 ipv6 late Hop-by-Hop");
    /* Truncated Fragment header (7B) */
    bad_ip6[5] = 7; bad_ip6[6] = IPPROTO_FRAGMENT;
    CHECK_EQ_I32(rhn_ipv6_walk_extensions(bad_ip6, 47, &ip6, &walk), ERR_TRUNCATED, "adv38 ipv6 frag 7B trunc");
    /* Nested Fragment header */
    bad_ip6[5] = 16; bad_ip6[6] = IPPROTO_FRAGMENT;
    bad_ip6[40] = IPPROTO_FRAGMENT; bad_ip6[42] = 0; bad_ip6[43] = 1;
    bad_ip6[48] = IPPROTO_TCP; bad_ip6[50] = 0; bad_ip6[51] = 0;
    CHECK_EQ_I32(rhn_ipv6_walk_extensions(bad_ip6, 56, &ip6, &walk), ERR_MALFORMED, "adv39 ipv6 nested Fragment");
    /* IPv6 Fragment Ping of Death: frag_offset=8191 (0xfff8) + 8B payload -> 65536 > 65535 */
    bad_ip6[5] = 16; bad_ip6[6] = IPPROTO_FRAGMENT;
    bad_ip6[40] = IPPROTO_TCP; bad_ip6[42] = 0xff; bad_ip6[43] = 0xf8;
    CHECK_EQ_I32(rhn_ipv6_walk_extensions(bad_ip6, 56, &ip6, &walk), ERR_MALFORMED, "adv40 ipv6 Fragment PoD");
    /* H2 subtle IPv6 PoD: preceding 2048B DestOpts + Frag(off=8191) + 7B data -> reassembled payload 67583 > 65535 */
    {
        uint8_t pod6[40 + 2048 + 8 + 7];
        memset(pod6, 0, sizeof(pod6));
        pod6[0] = 0x60;
        uint16_t plen = (uint16_t)(2048 + 8 + 7);
        pod6[4] = (uint8_t)(plen >> 8); pod6[5] = (uint8_t)(plen & 0xffu);
        pod6[6] = IPPROTO_DSTOPTS;
        pod6[40] = IPPROTO_FRAGMENT; pod6[41] = 255; /* (255+1)*8 = 2048B DestOpts */
        pod6[40 + 2048] = IPPROTO_TCP;
        pod6[40 + 2048 + 2] = 0xff; pod6[40 + 2048 + 3] = 0xf8; /* off=8191, M=0 */
        CHECK_EQ_I32(rhn_ipv6_walk_extensions(pod6, sizeof(pod6), &ip6, &walk), ERR_MALFORMED, "adv40b ipv6 H2 PoD with preceding DestOpts");
    }
    /* Exact 65535 IPv6 reassembled payload accept boundary: 8B DestOpts + 8B Frag(off=8190) + 7B data = 65535 */
    {
        uint8_t ok6[40 + 8 + 8 + 7];
        memset(ok6, 0, sizeof(ok6));
        ok6[0] = 0x60;
        ok6[4] = 0; ok6[5] = 23; /* 8 + 8 + 7 */
        ok6[6] = IPPROTO_DSTOPTS;
        ok6[40] = IPPROTO_FRAGMENT; ok6[41] = 0; /* 8B DestOpts */
        ok6[48] = IPPROTO_TCP;
        ok6[50] = 0xff; ok6[51] = 0xf0; /* off=8190 (65520); 8 + 65520 + 7 = 65535 */
        CHECK_EQ_I32(rhn_ipv6_walk_extensions(ok6, sizeof(ok6), &ip6, &walk), ERR_OK, "adv40c ipv6 exact 65535 boundary accepted");
    }
    /* M1: IPv6 non-final fragment (M=1) with 9B payload not divisible by 8 -> ERR_MALFORMED */
    memset(bad_ip6, 0, sizeof(bad_ip6));
    bad_ip6[0] = 0x60; bad_ip6[5] = 17; bad_ip6[6] = IPPROTO_FRAGMENT;
    bad_ip6[40] = IPPROTO_UDP; bad_ip6[42] = 0; bad_ip6[43] = 1; /* off=0, M=1, rem=9 */
    CHECK_EQ_I32(rhn_ipv6_walk_extensions(bad_ip6, 57, &ip6, &walk), ERR_MALFORMED, "adv40d ipv6 M=1 unaligned 9B");
    /* L6 + R2-1: Routing Type 0 with segments_left=3 followed by Type 2 with segments_left=0:
     * MUST NOT allow the second Routing header to mask the first active RH0! */
    memset(bad_ip6, 0, sizeof(bad_ip6));
    bad_ip6[0] = 0x60; bad_ip6[5] = 16; bad_ip6[6] = IPPROTO_ROUTING;
    bad_ip6[40] = IPPROTO_ROUTING; bad_ip6[41] = 0; bad_ip6[42] = 0; bad_ip6[43] = 3; /* RH0, seg=3 */
    bad_ip6[48] = IPPROTO_NONE;    bad_ip6[49] = 0; bad_ip6[50] = 2; bad_ip6[51] = 0; /* RH2, seg=0 */
    CHECK_EQ_I32(rhn_ipv6_walk_extensions(bad_ip6, 56, &ip6, &walk), ERR_OK, "adv40e ipv6 double-routing metadata");
    CHECK_EQ_U32(walk.has_routing, 1u, "adv40e has_routing=1");
    CHECK_EQ_U32(walk.routing_count, 2u, "adv40e routing_count=2");
    CHECK_EQ_U32(walk.routing_type, 0u, "adv40e preserves first active RH0 type=0");
    CHECK_EQ_U32(walk.routing_segments_left, 3u, "adv40e preserves first active RH0 seg=3");
    /* 17 chained Destination Options headers -> ERR_TOO_MANY_HEADERS */
    memset(bad_ip6, 0, sizeof(bad_ip6));
    bad_ip6[0] = 0x60;
    bad_ip6[4] = 0; bad_ip6[5] = (uint8_t)(17 * 8);
    bad_ip6[6] = IPPROTO_DSTOPTS;
    for (int i = 0; i < 17; i++) {
        bad_ip6[40 + i * 8] = (i == 16) ? IPPROTO_NONE : IPPROTO_DSTOPTS;
        bad_ip6[40 + i * 8 + 1] = 0;
    }
    CHECK_EQ_I32(rhn_ipv6_walk_extensions(bad_ip6, 40 + 17 * 8, &ip6, &walk), ERR_TOO_MANY_HEADERS, "adv41 ipv6 >16 ext chain");

    /* CVE 42-50: TCP data_offset<5, truncated options, TLV len=0/1 infinite loop, truncated TLV, bad csum */
    uint8_t bad_tcp[60];
    memset(bad_tcp, 0, sizeof(bad_tcp));
    CHECK_EQ_I32(rhn_tcp_parse(bad_tcp, 19, &tcp), ERR_TRUNCATED, "adv42 tcp 19B");
    for (uint8_t doff = 0; doff < 5; doff++) {
        bad_tcp[12] = (uint8_t)(doff << 4);
        CHECK_EQ_I32(rhn_tcp_parse(bad_tcp, 20, &tcp), ERR_MALFORMED, "adv43 tcp data_offset<5");
    }
    bad_tcp[12] = 0x60; /* data_offset=6 (24B) on 20B buf */
    CHECK_EQ_I32(rhn_tcp_parse(bad_tcp, 20, &tcp), ERR_TRUNCATED, "adv44 tcp options trunc");
    const uint8_t opt_zero[4] = { 0x02, 0x00, 0x00, 0x00 }; /* TCP option length=0 infinite-loop DoS class */
    CHECK_EQ_I32(rhn_tcp_validate_options(opt_zero, 4), ERR_MALFORMED, "adv45 tcp opt len=0 DoS");
    /* L4: TCP builders must reject malformed TCP options too! */
    TcpHeader ok_tcp_b;
    memset(&ok_tcp_b, 0, sizeof(ok_tcp_b));
    written = 999;
    CHECK_EQ_I32(rhn_tcp_build_ipv4(ip4_a, 4, ip4_b, 4, &ok_tcp_b, opt_zero, 4, z, 0, z, 64, &written), ERR_INVALID_ARG, "adv45b tcp4 build rejects len=0 opt");
    CHECK_EQ_U32((uint32_t)written, 0u, "adv45b written zeroed");
    written = 999;
    CHECK_EQ_I32(rhn_tcp_build_ipv6(ip6_a, 16, ip6_b, 16, &ok_tcp_b, opt_zero, 4, z, 0, z, 64, &written), ERR_INVALID_ARG, "adv45c tcp6 build rejects len=0 opt");
    CHECK_EQ_U32((uint32_t)written, 0u, "adv45c written zeroed");
    const uint8_t opt_one[4] = { 0x02, 0x01, 0x00, 0x00 };
    CHECK_EQ_I32(rhn_tcp_validate_options(opt_one, 4), ERR_MALFORMED, "adv46 tcp opt len=1 CVE");
    const uint8_t opt_oob[4] = { 0x02, 0x08, 0x05, 0xb4 };
    CHECK_EQ_I32(rhn_tcp_validate_options(opt_oob, 4), ERR_TRUNCATED, "adv47 tcp opt len>slice");
    const uint8_t opt_dangle[4] = { 0x01, 0x01, 0x01, 0x02 };
    CHECK_EQ_I32(rhn_tcp_validate_options(opt_dangle, 4), ERR_TRUNCATED, "adv48 tcp opt dangling kind");
    CHECK_EQ_I32(rhn_tcp_validate_options(opt_zero, 3), ERR_MALFORMED, "adv49 tcp opt non-mult-4");
    bad_tcp[12] = 0x50;
    CHECK_EQ_I32(rhn_tcp_verify_checksum_ipv4(ip4_a, 4, ip4_b, 4, bad_tcp, 20), ERR_BAD_CHECKSUM, "adv50 tcp4 bad csum");
    CHECK_EQ_I32(rhn_tcp_verify_checksum_ipv6(ip6_a, 16, ip6_b, 16, bad_tcp, 20), ERR_BAD_CHECKSUM, "adv51 tcp6 bad csum");
    CHECK_EQ_I32(rhn_tcp_checksum_ipv4(ip4_a, 3, ip4_b, 4, bad_tcp, 20, &csum), ERR_INVALID_ARG, "adv52 tcp4 bad ip len");

    /* CVE 53-57: UDP len<8, len>buf, truncated, bad csum */
    uint8_t bad_udp[16];
    memset(bad_udp, 0, sizeof(bad_udp));
    CHECK_EQ_I32(rhn_udp_parse(bad_udp, 7, &udp), ERR_TRUNCATED, "adv53 udp 7B");
    for (uint16_t ulen = 0; ulen < 8; ulen++) {
        bad_udp[4] = 0; bad_udp[5] = (uint8_t)ulen;
        CHECK_EQ_I32(rhn_udp_parse(bad_udp, 16, &udp), ERR_MALFORMED, "adv54 udp len<8");
    }
    bad_udp[4] = 0; bad_udp[5] = 17; /* len=17 > 16 */
    CHECK_EQ_I32(rhn_udp_parse(bad_udp, 16, &udp), ERR_TRUNCATED, "adv55 udp len>buf");
    bad_udp[5] = 8; bad_udp[6] = 0x12; bad_udp[7] = 0x34;
    CHECK_EQ_I32(rhn_udp_verify_checksum_ipv4(ip4_a, 4, ip4_b, 4, bad_udp, 8), ERR_BAD_CHECKSUM, "adv56 udp4 bad csum");
    CHECK_EQ_I32(rhn_udp_verify_checksum_ipv6(ip6_a, 16, ip6_b, 16, bad_udp, 8), ERR_BAD_CHECKSUM, "adv57 udp6 bad csum");

    /* CVE 58-61: ICMP truncated, forged all-zero ICMPv4, valid 0xffff Echo Reply, ICMPv6 bad csum */
    uint8_t bad_icmp[8];
    memset(bad_icmp, 0, sizeof(bad_icmp));
    CHECK_EQ_I32(rhn_icmp_parse(bad_icmp, 7, &icmp), ERR_TRUNCATED, "adv58 icmp 7B");
    CHECK_EQ_I32(rhn_icmpv4_verify_checksum(bad_icmp, 8), ERR_BAD_CHECKSUM, "adv59 icmp4 forged all-zero REJECTED");
    bad_icmp[2] = 0xff; bad_icmp[3] = 0xff;
    CHECK_EQ_I32(rhn_icmpv4_verify_checksum(bad_icmp, 8), ERR_OK, "adv60 icmp4 all-zero w/ 0xffff ACCEPTED");
    CHECK_EQ_I32(rhn_icmpv6_verify_checksum(ip6_a, 16, ip6_b, 16, bad_icmp, 8), ERR_BAD_CHECKSUM, "adv61 icmp6 bad csum");

    /* CVE 62-66: Corrupted InetChecksumState + Builder invalid args / buffer too small */
    InetChecksumState bad_st;
    bad_st.acc = UINT64_MAX;
    bad_st.odd_byte = 0xab;
    bad_st.has_odd = 2; /* corrupted! */
    bad_st.pad0 = 0; bad_st.pad1 = 0;
    CHECK_EQ_I32(rhn_inet_checksum_update(&bad_st, z, 4), ERR_INVALID_ARG, "adv62 bad checksum has_odd=2");
    CHECK_EQ_I32(rhn_inet_checksum_finish(&bad_st, &csum), ERR_INVALID_ARG, "adv63 bad checksum finish has_odd=2");
    bad_st.has_odd = 0;
    CHECK_EQ_I32(rhn_inet_checksum_update(&bad_st, z, 4), ERR_OK, "adv64 UINT64_MAX acc folds safely");

    EthernetHeader bad_eth_b;
    memset(&bad_eth_b, 0, sizeof(bad_eth_b));
    bad_eth_b.ethertype = ETHERTYPE_IPV4;
    bad_eth_b.vlan_count = 3;
    written = 999;
    CHECK_EQ_I32(rhn_ethernet_build_header(&bad_eth_b, z, 64, &written), ERR_INVALID_ARG, "adv65 eth build vlan_count=3");
    CHECK_EQ_U32((uint32_t)written, 0u, "adv65 written=0");
    bad_eth_b.vlan_count = 0;
    written = 999;
    CHECK_EQ_I32(rhn_ethernet_build_header(&bad_eth_b, z, 13, &written), ERR_BUF_TOO_SMALL, "adv66 eth build buf too small");
    CHECK_EQ_U32((uint32_t)written, 0u, "adv66 written=0");

    /* L3: ethernet_build & ipv4_build MUST NOT partially mutate dst when payload doesn't fit */
    uint8_t guard_dst[32];
    memset(guard_dst, 0x55, sizeof(guard_dst));
    uint8_t guard_exp[32];
    memset(guard_exp, 0x55, sizeof(guard_exp));
    written = 999;
    CHECK_EQ_I32(rhn_ethernet_build(&bad_eth_b, z, 10, guard_dst, 20, &written), ERR_BUF_TOO_SMALL, "adv66b eth build atomic buf check");
    CHECK_EQ_U32((uint32_t)written, 0u, "adv66b written=0");
    CHECK(memcmp(guard_dst, guard_exp, sizeof(guard_dst)) == 0, "adv66b dst unmodified on ERR_BUF_TOO_SMALL");

    Ipv4Header bad_ip4_b;
    memset(&bad_ip4_b, 0, sizeof(bad_ip4_b));
    written = 999;
    CHECK_EQ_I32(rhn_ipv4_build(&bad_ip4_b, z, 0, z, 10, guard_dst, 25, &written), ERR_BUF_TOO_SMALL, "adv66c ipv4 build atomic buf check");
    CHECK_EQ_U32((uint32_t)written, 0u, "adv66c written=0");
    CHECK(memcmp(guard_dst, guard_exp, sizeof(guard_dst)) == 0, "adv66c dst unmodified on ERR_BUF_TOO_SMALL");

    bad_ip4_b.dscp = 64; /* > 63 */
    written = 999;
    CHECK_EQ_I32(rhn_ipv4_build_header(&bad_ip4_b, z, 0, 0, z, 64, &written), ERR_INVALID_ARG, "adv67 ipv4 build dscp=64");
    CHECK_EQ_U32((uint32_t)written, 0u, "adv67 written=0");
    bad_ip4_b.dscp = 0;
    /* H1 builder PoD: off=8189 (65512) + 20B hdr + 23B payload = 65555 > 65535 */
    bad_ip4_b.frag_offset = 8189;
    written = 999;
    CHECK_EQ_I32(rhn_ipv4_build_header(&bad_ip4_b, z, 0, 23, z, 64, &written), ERR_INVALID_ARG, "adv68 ipv4 build H1 PoD 65555");
    CHECK_EQ_U32((uint32_t)written, 0u, "adv68 written=0");
    /* L1 builder MF=1 with unaligned 7B payload */
    bad_ip4_b.frag_offset = 0;
    bad_ip4_b.flags = 0x01; /* MF=1 */
    written = 999;
    CHECK_EQ_I32(rhn_ipv4_build_header(&bad_ip4_b, z, 0, 7, z, 64, &written), ERR_INVALID_ARG, "adv68b ipv4 build MF=1 unaligned 7B");
    CHECK_EQ_U32((uint32_t)written, 0u, "adv68b written=0");

    /* L5: IPv4 transport limits cap at 65515 (65535 - 20B IPv4 min header) */
    {
        uint8_t *big = (uint8_t *)calloc(65536, 1);
        CHECK(big != NULL, "alloc 64K for L5 test");
        if (big != NULL) {
            big[12] = 0x50;
            CHECK_EQ_I32(rhn_tcp_checksum_ipv4(ip4_a, 4, ip4_b, 4, big, 65516, &csum), ERR_INVALID_ARG, "adv68c tcp4 csum >65515");
            CHECK_EQ_I32(rhn_tcp_verify_checksum_ipv4(ip4_a, 4, ip4_b, 4, big, 65516), ERR_INVALID_ARG, "adv68d tcp4 verify >65515");
            uint8_t *dst_big = (uint8_t *)calloc(65536, 1);
            CHECK(dst_big != NULL, "alloc dst_big for L5 test");
            if (dst_big != NULL) {
                written = 999;
                CHECK_EQ_I32(rhn_tcp_build_ipv4(ip4_a, 4, ip4_b, 4, &ok_tcp_b, z, 0, big, 65516 - 20, dst_big, 65536, &written), ERR_INVALID_ARG, "adv68e tcp4 build >65515");
                CHECK_EQ_U32((uint32_t)written, 0u, "adv68e written=0");
                UdpHeader ok_udp_b; memset(&ok_udp_b, 0, sizeof(ok_udp_b));
                written = 999;
                CHECK_EQ_I32(rhn_udp_build_ipv4(ip4_a, 4, ip4_b, 4, &ok_udp_b, big, 65516 - 8, dst_big, 65536, &written), ERR_INVALID_ARG, "adv68f udp4 build >65515");
                CHECK_EQ_U32((uint32_t)written, 0u, "adv68f written=0");
                IcmpHeader ok_icmp_b; memset(&ok_icmp_b, 0, sizeof(ok_icmp_b));
                written = 999;
                CHECK_EQ_I32(rhn_icmpv4_build(&ok_icmp_b, big, 65516 - 8, dst_big, 65536, &written), ERR_INVALID_ARG, "adv68g icmp4 build >65515");
                CHECK_EQ_U32((uint32_t)written, 0u, "adv68g written=0");
                free(dst_big);
            }
            free(big);
        }
    }

    Ipv6Header bad_ip6_b;
    memset(&bad_ip6_b, 0, sizeof(bad_ip6_b));
    bad_ip6_b.flow_label = 0x100000u; /* > 20 bits */
    written = 999;
    CHECK_EQ_I32(rhn_ipv6_build_header(&bad_ip6_b, z, 64, &written), ERR_INVALID_ARG, "adv69 ipv6 build flow>20b");
    CHECK_EQ_U32((uint32_t)written, 0u, "adv69 written=0");

    /* CVE 70-73: --checked-exports C-boundary validation (NULL, overlap, size overflow) */
    int32_t rc = -99;
    CHECK_EQ_U32(
        (uint32_t)rhn_ipv4_parse_checked(NULL, 20, &ip4, &rc),
        (uint32_t)RHENIUM_CHECKED_ERR_NULL_POINTER,
        "adv70 checked NULL slice");
    CHECK_EQ_U32(
        (uint32_t)rhn_ipv4_parse_checked(z, 20, NULL, &rc),
        (uint32_t)RHENIUM_CHECKED_ERR_NULL_POINTER,
        "adv71 checked NULL out struct");
    /* Overlapping payload and dst in ethernet_build_checked MUST be rejected with OVERLAP */
    EthernetHeader ok_eth;
    memset(&ok_eth, 0, sizeof(ok_eth));
    ok_eth.ethertype = ETHERTYPE_IPV4;
    CHECK_EQ_U32(
        (uint32_t)rhn_ethernet_build_checked(&ok_eth, z, 16, z, 64, &written, &rc),
        (uint32_t)RHENIUM_CHECKED_ERR_OVERLAP,
        "adv72 checked overlapping payload/dst");
    CHECK_EQ_U32(
        (uint32_t)rhn_ipv4_parse_checked(z, (size_t)-1, &ip4, &rc),
        (uint32_t)RHENIUM_CHECKED_ERR_SIZE_OVERFLOW,
        "adv73 checked size_t overflow");
}

int main(void) {
    test_rfc1071_checksums();
    test_wireshark_captures();
    test_roundtrips();
    test_adversarial_cve_payloads();

    if (g_failures > 0) {
        fprintf(stderr, "FAILED: %d/%d checks failed\n", g_failures, g_checks);
        return 1;
    }
    printf("PASS: net.packet C ABI + Wireshark captures + round-trip + 85+ adversarial CVE checks (%d assertions)\n", g_checks);
    return 0;
}
