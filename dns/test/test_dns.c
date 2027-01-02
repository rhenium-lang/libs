// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dns_wire.h"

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

typedef struct Pkt {
    uint8_t b[4096];
    size_t len;
} Pkt;

static void pkt_init(Pkt *p) { p->len = 0; }
static void pkt_u8(Pkt *p, uint8_t v) { p->b[p->len++] = v; }
static void pkt_u16(Pkt *p, uint16_t v) {
    p->b[p->len++] = (uint8_t)(v >> 8);
    p->b[p->len++] = (uint8_t)(v & 0xFFu);
}
static void pkt_u32(Pkt *p, uint32_t v) {
    p->b[p->len++] = (uint8_t)(v >> 24);
    p->b[p->len++] = (uint8_t)((v >> 16) & 0xFFu);
    p->b[p->len++] = (uint8_t)((v >> 8) & 0xFFu);
    p->b[p->len++] = (uint8_t)(v & 0xFFu);
}
static void pkt_bytes(Pkt *p, const void *src, size_t n) {
    memcpy(p->b + p->len, src, n);
    p->len += n;
}
static void pkt_ptr(Pkt *p, uint16_t off) {
    pkt_u16(p, (uint16_t)(0xC000u | (off & 0x3FFFu)));
}
static void pkt_hdr(Pkt *p, uint16_t id, uint16_t flags, uint16_t qd, uint16_t an, uint16_t ns, uint16_t ar) {
    pkt_init(p);
    pkt_u16(p, id);
    pkt_u16(p, flags);
    pkt_u16(p, qd);
    pkt_u16(p, an);
    pkt_u16(p, ns);
    pkt_u16(p, ar);
}

static int name_eq(const uint8_t *buf, size_t len, const char *lit) {
    size_t n = strlen(lit);
    return len == n && memcmp(buf, lit, n) == 0;
}

// ============================================================================
// Part 1: Full RFC 1035 + EDNS0 Multi-Section Compressed Packet Capture Test
// ============================================================================

static void test_full_compressed_response_and_all_rdata(void) {
    Pkt p;
    // 1 Question, 3 Answers (CNAME, A, AAAA), 2 Authority (NS, SOA), 4 Additional (MX, TXT, SRV, OPT)
    pkt_hdr(&p, 0xABCD, 0x8180, 1, 3, 2, 4);

    // Offset 12: QNAME = www.example.com (www at 12, example at 16, com at 24, root at 28)
    const uint16_t off_www = (uint16_t)p.len; // 12
    pkt_bytes(&p, "\x03www", 4);
    const uint16_t off_example = (uint16_t)p.len; // 16
    pkt_bytes(&p, "\x07" "example\x03" "com\x00", 13);
    pkt_u16(&p, 1); // QTYPE A
    pkt_u16(&p, 1); // QCLASS IN

    // Answer 1: www.example.com (ptr 12) CNAME -> edge.cdn.example.com (uses ptr 16!)
    pkt_ptr(&p, off_www);
    pkt_u16(&p, 5); // CNAME
    pkt_u16(&p, 1); // IN
    pkt_u32(&p, 300);
    pkt_u16(&p, 11); // \x04edge\x03cdn + ptr(16) = 5 + 4 + 2 = 11
    const uint16_t off_edge = (uint16_t)p.len;
    pkt_bytes(&p, "\x04" "edge\x03" "cdn", 9);
    pkt_ptr(&p, off_example);

    // Answer 2: edge.cdn.example.com (multi-hop ptr -> off_edge -> off_example!) A 93.184.216.34
    pkt_ptr(&p, off_edge);
    pkt_u16(&p, 1); // A
    pkt_u16(&p, 1);
    pkt_u32(&p, 120);
    pkt_u16(&p, 4);
    const uint8_t ip4[4] = {93, 184, 216, 34};
    pkt_bytes(&p, ip4, 4);

    // Answer 3: edge.cdn.example.com AAAA 2606:2800:0220:0001:0248:1893:25c8:1946
    pkt_ptr(&p, off_edge);
    pkt_u16(&p, 28); // AAAA
    pkt_u16(&p, 1);
    pkt_u32(&p, 120);
    pkt_u16(&p, 16);
    const uint8_t ip6[16] = {
        0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01,
        0x02, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46
    };
    pkt_bytes(&p, ip6, 16);

    // Authority 1: example.com NS a.iana-servers.net
    pkt_ptr(&p, off_example);
    pkt_u16(&p, 2); // NS
    pkt_u16(&p, 1);
    pkt_u32(&p, 86400);
    const uint8_t ns_wire[] = "\x01" "a\x0c" "iana-servers\x03" "net\x00";
    pkt_u16(&p, (uint16_t)(sizeof(ns_wire) - 1));
    pkt_bytes(&p, ns_wire, sizeof(ns_wire) - 1);

    // Authority 2: example.com SOA ns1.example.com hostmaster.example.com ...
    pkt_ptr(&p, off_example);
    pkt_u16(&p, 6); // SOA
    pkt_u16(&p, 1);
    pkt_u32(&p, 3600);
    // mname: \x03ns1 + ptr(example) = 6; rname: \x0ahostmaster + ptr(example) = 13; timers = 20 -> 39
    pkt_u16(&p, 39);
    pkt_bytes(&p, "\x03ns1", 4);
    pkt_ptr(&p, off_example);
    pkt_bytes(&p, "\x0a" "hostmaster", 11);
    pkt_ptr(&p, off_example);
    pkt_u32(&p, 2026010101u); // serial
    pkt_u32(&p, 7200u);       // refresh
    pkt_u32(&p, 900u);        // retry
    pkt_u32(&p, 1209600u);    // expire
    pkt_u32(&p, 86400u);      // minimum

    // Additional 1: example.com MX 10 mail.example.com
    pkt_ptr(&p, off_example);
    pkt_u16(&p, 15); // MX
    pkt_u16(&p, 1);
    pkt_u32(&p, 600);
    pkt_u16(&p, 9); // 2 + \x04mail(5) + ptr(2) = 9
    pkt_u16(&p, 10);
    pkt_bytes(&p, "\x04" "mail", 5);
    pkt_ptr(&p, off_example);

    // Additional 2: example.com TXT (2 segments concatenated!)
    pkt_ptr(&p, off_example);
    pkt_u16(&p, 16); // TXT
    pkt_u16(&p, 1);
    pkt_u32(&p, 300);
    const char *t1 = "v=spf1 ";
    const char *t2 = "include:_spf.example.com -all";
    pkt_u16(&p, (uint16_t)(1 + strlen(t1) + 1 + strlen(t2)));
    pkt_u8(&p, (uint8_t)strlen(t1));
    pkt_bytes(&p, t1, strlen(t1));
    pkt_u8(&p, (uint8_t)strlen(t2));
    pkt_bytes(&p, t2, strlen(t2));

    // Additional 3: _https._tcp.example.com SRV 10 20 443 www.example.com
    pkt_bytes(&p, "\x06_https\x04_tcp", 12);
    pkt_ptr(&p, off_example);
    pkt_u16(&p, 33); // SRV
    pkt_u16(&p, 1);
    pkt_u32(&p, 60);
    pkt_u16(&p, 8); // 6 + ptr(2)
    pkt_u16(&p, 10);
    pkt_u16(&p, 20);
    pkt_u16(&p, 443);
    pkt_ptr(&p, off_www);

    // Additional 4: EDNS0 OPT (UDP 4096, ext_rcode=0x01, ver=0, DO=1, 2 options)
    pkt_u8(&p, 0x00); // root name
    pkt_u16(&p, 41);  // OPT
    pkt_u16(&p, 4096); // UDP payload size
    pkt_u32(&p, 0x01008000u); // ext_rcode=1, ver=0, DO=1, Z=0
    // Option 1: NSID(3) len=4 "rhen"; Option 2: COOKIE(10) len=8
    pkt_u16(&p, 20);
    pkt_u16(&p, 3); pkt_u16(&p, 4); pkt_bytes(&p, "rhen", 4);
    pkt_u16(&p, 10); pkt_u16(&p, 8); pkt_bytes(&p, "\x01\x02\x03\x04\x05\x06\x07\x08", 8);

    // --- Parse with checked & unchecked APIs ---
    DnsCursor cur;
    DnsHeader hdr;
    int32_t rc = -99;
    rhenium_checked_status_t cst = rhn_dns_cursor_init_checked(p.b, p.len, &cur, &hdr, &rc);
    CHECK(cst == RHENIUM_CHECKED_OK && rc == 0, "cursor_init_checked");
    CHECK(hdr.id == 0xABCD && hdr.flags == 0x8180 && hdr.qdcount == 1
              && hdr.ancount == 3 && hdr.nscount == 2 && hdr.arcount == 4,
          "header counts exact");

    uint8_t name[256];
    DnsQuestion q;
    CHECK(rhn_dns_next_question(p.b, p.len, &cur, name, sizeof(name), &q) == 0, "question 0");
    CHECK(name_eq(name, q.name_len, "www.example.com") && q.qtype == 1 && q.qclass == 1 && q.wire_name_len == 17,
          "question 0 fields");
    CHECK(rhn_dns_next_question(p.b, p.len, &cur, name, sizeof(name), &q) == 1, "question EOF");

    // Also test lossless decode_name_wire on multi-hop compressed name!
    {
        uint8_t wbuf[256];
        size_t wlen = 0, wnext = 0;
        CHECK(rhn_dns_decode_name_wire(p.b, p.len, off_edge, wbuf, sizeof(wbuf), &wlen, &wnext) == 0,
              "decode_name_wire edge.cdn.example.com");
        const uint8_t exp_w[] = "\x04" "edge\x03" "cdn\x07" "example\x03" "com\x00";
        CHECK(wlen == sizeof(exp_w) - 1 && memcmp(wbuf, exp_w, wlen) == 0, "decode_name_wire exact bytes");
    }

    DnsRecord rr;
    uint8_t rbuf1[256], rbuf2[256];
    size_t rlen = 0;

    // Answer 1: CNAME
    CHECK(rhn_dns_next_record(p.b, p.len, &cur, name, sizeof(name), &rr) == 0
              && rr.section == 1 && rr.rtype == 5 && name_eq(name, rr.name_len, "www.example.com"),
          "RR AN[0] CNAME");
    CHECK(rhn_dns_decode_rdata_name(p.b, p.len, rr.rdata_offset, rr.rdlength, rbuf1, sizeof(rbuf1), &rlen) == 0
              && name_eq(rbuf1, rlen, "edge.cdn.example.com"),
          "RDATA CNAME multi-hop target");

    // Answer 2: A
    CHECK(rhn_dns_next_record(p.b, p.len, &cur, name, sizeof(name), &rr) == 0
              && rr.section == 1 && rr.rtype == 1 && name_eq(name, rr.name_len, "edge.cdn.example.com"),
          "RR AN[1] A multi-hop owner");
    DnsRdataA a_rec;
    CHECK(rhn_dns_decode_rdata_a(p.b, p.len, rr.rdata_offset, rr.rdlength, &a_rec) == 0
              && memcmp(a_rec.addr, ip4, 4) == 0,
          "RDATA A exact");

    // Answer 3: AAAA
    CHECK(rhn_dns_next_record(p.b, p.len, &cur, name, sizeof(name), &rr) == 0
              && rr.section == 1 && rr.rtype == 28,
          "RR AN[2] AAAA");
    DnsRdataAaaa aaaa_rec;
    CHECK(rhn_dns_decode_rdata_aaaa(p.b, p.len, rr.rdata_offset, rr.rdlength, &aaaa_rec) == 0
              && memcmp(aaaa_rec.addr, ip6, 16) == 0,
          "RDATA AAAA exact");

    // Authority 1: NS
    CHECK(rhn_dns_next_record(p.b, p.len, &cur, name, sizeof(name), &rr) == 0
              && rr.section == 2 && rr.rtype == 2 && name_eq(name, rr.name_len, "example.com"),
          "RR NS[0] NS");
    CHECK(rhn_dns_decode_rdata_name(p.b, p.len, rr.rdata_offset, rr.rdlength, rbuf1, sizeof(rbuf1), &rlen) == 0
              && name_eq(rbuf1, rlen, "a.iana-servers.net"),
          "RDATA NS exact");

    // Authority 2: SOA
    CHECK(rhn_dns_next_record(p.b, p.len, &cur, name, sizeof(name), &rr) == 0
              && rr.section == 2 && rr.rtype == 6,
          "RR NS[1] SOA");
    DnsRdataSoa soa;
    CHECK(rhn_dns_decode_rdata_soa(p.b, p.len, rr.rdata_offset, rr.rdlength,
                                   rbuf1, sizeof(rbuf1), rbuf2, sizeof(rbuf2), &soa) == 0
              && name_eq(rbuf1, soa.mname_len, "ns1.example.com")
              && name_eq(rbuf2, soa.rname_len, "hostmaster.example.com")
              && soa.serial == 2026010101u && soa.refresh == 7200u && soa.retry == 900u
              && soa.expire == 1209600u && soa.minimum == 86400u,
          "RDATA SOA exact");

    // Additional 1: MX
    CHECK(rhn_dns_next_record(p.b, p.len, &cur, name, sizeof(name), &rr) == 0
              && rr.section == 3 && rr.rtype == 15,
          "RR AR[0] MX");
    uint16_t pref = 0;
    CHECK(rhn_dns_decode_rdata_mx(p.b, p.len, rr.rdata_offset, rr.rdlength,
                                  &pref, rbuf1, sizeof(rbuf1), &rlen) == 0
              && pref == 10 && name_eq(rbuf1, rlen, "mail.example.com"),
          "RDATA MX exact");

    // Additional 2: TXT (concatenated + lossless DNS-SD segment iterator!)
    CHECK(rhn_dns_next_record(p.b, p.len, &cur, name, sizeof(name), &rr) == 0
              && rr.section == 3 && rr.rtype == 16,
          "RR AR[1] TXT");
    uint32_t segs = 0;
    CHECK(rhn_dns_decode_rdata_txt(p.b, p.len, rr.rdata_offset, rr.rdlength,
                                   rbuf1, sizeof(rbuf1), &rlen, &segs) == 0
              && segs == 2 && name_eq(rbuf1, rlen, "v=spf1 include:_spf.example.com -all"),
          "RDATA TXT 2-segment concat");
    {
        size_t tpos = rr.rdata_offset;
        DnsTxtSegment ts;
        CHECK(rhn_dns_next_txt_segment(p.b, p.len, rr.rdata_offset, rr.rdlength, &tpos, &ts) == 0
                  && ts.len == strlen(t1) && memcmp(p.b + ts.data_offset, t1, ts.len) == 0,
              "P2 TXT segment 0 exact");
        CHECK(rhn_dns_next_txt_segment(p.b, p.len, rr.rdata_offset, rr.rdlength, &tpos, &ts) == 0
                  && ts.len == strlen(t2) && memcmp(p.b + ts.data_offset, t2, ts.len) == 0,
              "P2 TXT segment 1 exact");
        CHECK(rhn_dns_next_txt_segment(p.b, p.len, rr.rdata_offset, rr.rdlength, &tpos, &ts) == 1,
              "P2 TXT segments EOF");
    }

    // Additional 3: SRV
    CHECK(rhn_dns_next_record(p.b, p.len, &cur, name, sizeof(name), &rr) == 0
              && rr.section == 3 && rr.rtype == 33 && name_eq(name, rr.name_len, "_https._tcp.example.com"),
          "RR AR[2] SRV");
    DnsRdataSrv srv;
    CHECK(rhn_dns_decode_rdata_srv(p.b, p.len, rr.rdata_offset, rr.rdlength,
                                   rbuf1, sizeof(rbuf1), &srv) == 0
              && srv.priority == 10 && srv.weight == 20 && srv.port == 443
              && name_eq(rbuf1, srv.target_len, "www.example.com"),
          "RDATA SRV exact");

    // Additional 4: EDNS0 OPT
    CHECK(rhn_dns_next_record(p.b, p.len, &cur, name, sizeof(name), &rr) == 0
              && rr.section == 3 && rr.rtype == 41 && name_eq(name, rr.name_len, "."),
          "RR AR[3] OPT");
    DnsRdataOpt opt;
    CHECK(rhn_dns_decode_rdata_opt(p.b, p.len, &rr, &opt) == 0
              && opt.udp_payload_size == 4096 && opt.extended_rcode == 1
              && opt.edns_version == 0 && opt.dnssec_ok == 1 && opt.z_flags == 0
              && opt.option_count == 2,
          "RDATA OPT unpacked");

    size_t opos = rr.rdata_offset;
    DnsEdnsOption eopt;
    CHECK(rhn_dns_next_edns_option(p.b, p.len, rr.rdata_offset, rr.rdlength, &opos, &eopt) == 0
              && eopt.code == 3 && eopt.len == 4 && memcmp(p.b + eopt.data_offset, "rhen", 4) == 0,
          "EDNS option 0 NSID");
    CHECK(rhn_dns_next_edns_option(p.b, p.len, rr.rdata_offset, rr.rdlength, &opos, &eopt) == 0
              && eopt.code == 10 && eopt.len == 8,
          "EDNS option 1 COOKIE");
    CHECK(rhn_dns_next_edns_option(p.b, p.len, rr.rdata_offset, rr.rdlength, &opos, &eopt) == 1,
          "EDNS options EOF");

    CHECK(rhn_dns_next_record(p.b, p.len, &cur, name, sizeof(name), &rr) == 1 && cur.pos == p.len,
          "packet fully consumed exact EOF");

    // P2: validate_packet passes on clean packet and rejects trailing garbage with DNS_ERR_TRAILING_DATA (-3)
    {
        DnsHeader vh;
        CHECK(rhn_dns_validate_packet(p.b, p.len, &vh) == 0 && vh.id == 0xABCD,
              "P2 validate_packet clean packet passes");
        pkt_u8(&p, 0x99);
        CHECK(rhn_dns_validate_packet(p.b, p.len, &vh) == -3,
              "P2 validate_packet rejects trailing garbage");
        DnsHeader zero_vh;
        memset(&zero_vh, 0, sizeof(zero_vh));
        CHECK(memcmp(&vh, &zero_vh, sizeof(vh)) == 0,
              "validate_packet zeroes out_hdr on error");
    }
}

// ============================================================================
// Part 2: Encoder -> Decoder Round-Trip & Boundary Tests
// ============================================================================

static void test_encoder_roundtrip_and_limits(void) {
    uint8_t wire[1024];
    size_t pos = 0;

    DnsHeader h = {.id = 0x1337, .flags = 0x0120, .qdcount = 1, .ancount = 1, .nscount = 0, .arcount = 1};
    CHECK(rhn_dns_encode_header(&h, wire, sizeof(wire), &pos) == 0 && pos == 12, "encode header");
    CHECK(rhn_dns_encode_question((const uint8_t *)"api.rhenium-lang.org.", 21, 1, 1, wire, sizeof(wire), &pos) == 0,
          "encode question with trailing dot");
    const uint8_t ip4[4] = {198, 51, 100, 7};
    CHECK(rhn_dns_encode_rr_raw((const uint8_t *)"api.rhenium-lang.org", 20, 1, 1, 600,
                                ip4, 4, wire, sizeof(wire), &pos) == 0,
          "encode A RR");
    const uint8_t opt_payload[6] = {0x00, 0x03, 0x00, 0x02, 'o', 'k'};
    CHECK(rhn_dns_encode_rr_opt(1232, 0, 0, 1, 0, opt_payload, 6, wire, sizeof(wire), &pos) == 0,
          "encode OPT RR");

    // Round-trip decode!
    DnsCursor cur;
    DnsHeader ph;
    CHECK(rhn_dns_cursor_init(wire, pos, &cur, &ph) == 0
              && ph.id == 0x1337 && ph.flags == 0x0120 && ph.qdcount == 1 && ph.ancount == 1 && ph.arcount == 1,
          "roundtrip header");
    uint8_t nbuf[256];
    DnsQuestion q;
    CHECK(rhn_dns_next_question(wire, pos, &cur, nbuf, sizeof(nbuf), &q) == 0
              && name_eq(nbuf, q.name_len, "api.rhenium-lang.org"),
          "roundtrip question");
    DnsRecord rr;
    CHECK(rhn_dns_next_record(wire, pos, &cur, nbuf, sizeof(nbuf), &rr) == 0
              && rr.section == 1 && rr.rtype == 1 && rr.ttl == 600,
          "roundtrip A RR");
    DnsRdataA ra;
    CHECK(rhn_dns_decode_rdata_a(wire, pos, rr.rdata_offset, rr.rdlength, &ra) == 0
              && memcmp(ra.addr, ip4, 4) == 0,
          "roundtrip A addr");
    CHECK(rhn_dns_next_record(wire, pos, &cur, nbuf, sizeof(nbuf), &rr) == 0
              && rr.section == 3 && rr.rtype == 41,
          "roundtrip OPT RR");
    DnsRdataOpt ro;
    CHECK(rhn_dns_decode_rdata_opt(wire, pos, &rr, &ro) == 0
              && ro.udp_payload_size == 1232 && ro.dnssec_ok == 1 && ro.option_count == 1,
          "roundtrip OPT fields");
    CHECK(cur.pos == pos, "roundtrip exact wire length");

    // Root name & max-255 wire name boundary tests
    {
        uint8_t tmp[300];
        size_t tp = 0;
        CHECK(rhn_dns_encode_name((const uint8_t *)".", 1, tmp, sizeof(tmp), &tp) == 0 && tp == 1 && tmp[0] == 0,
              "encode root '.'");
        tp = 0;
        CHECK(rhn_dns_encode_name((const uint8_t *)"", 0, tmp, sizeof(tmp), &tp) == 0 && tp == 1 && tmp[0] == 0,
              "encode root ''");

        // Exact 255 wire bytes: 63 + 1 + 63 + 1 + 63 + 1 + 61 + 1 + 1(root) = 255 (253 dotted chars)
        char max255[260];
        memset(max255, 'a', 63); max255[63] = '.';
        memset(max255 + 64, 'b', 63); max255[127] = '.';
        memset(max255 + 128, 'c', 63); max255[191] = '.';
        memset(max255 + 192, 'd', 61); max255[253] = '\0';
        tp = 0;
        CHECK(rhn_dns_encode_name((const uint8_t *)max255, 253, tmp, sizeof(tmp), &tp) == 0 && tp == 255,
              "encode exact 255-byte wire name");

        // 256 wire bytes rejected (-6)
        char over255[260];
        memcpy(over255, max255, 253);
        over255[253] = 'd'; // 62-byte last label -> 256 wire bytes!
        tp = 0;
        CHECK(rhn_dns_encode_name((const uint8_t *)over255, 254, tmp, sizeof(tmp), &tp) == -6,
              "reject 256-byte wire name");

        // 64-byte label rejected (-5)
        char lbl64[65];
        memset(lbl64, 'x', 64);
        tp = 0;
        CHECK(rhn_dns_encode_name((const uint8_t *)lbl64, 64, tmp, sizeof(tmp), &tp) == -5,
              "reject 64-byte label");

        // Syntax errors (-13): empty label, leading dot, double trailing dot, embedded NUL
        tp = 0;
        CHECK(rhn_dns_encode_name((const uint8_t *)"a..b", 4, tmp, sizeof(tmp), &tp) == -13, "reject a..b");
        tp = 0;
        CHECK(rhn_dns_encode_name((const uint8_t *)".a.b", 4, tmp, sizeof(tmp), &tp) == -13, "reject .a.b");
        tp = 0;
        CHECK(rhn_dns_encode_name((const uint8_t *)"a.b..", 5, tmp, sizeof(tmp), &tp) == -13, "reject a.b..");
        tp = 0;
        CHECK(rhn_dns_encode_name((const uint8_t *)"a\0b.com", 7, tmp, sizeof(tmp), &tp) == -13, "reject NUL in label");
    }
}

// ============================================================================
// Part 3: 35+ Adversarial Compression-Pointer Bombs & Wire CVEs
// ============================================================================

static void test_adversarial_dns_bombs(void) {
    uint8_t name[256];
    size_t nlen = 0, wlen = 0, next_off = 0;

    // 1. Self-loop pointer at offset 12: 0xC0 0x0C
    {
        Pkt p;
        pkt_hdr(&p, 1, 0, 1, 0, 0, 0);
        pkt_ptr(&p, 12);
        CHECK(rhn_dns_decode_name(p.b, p.len, 12, name, sizeof(name), &nlen, &wlen, &next_off) == -8,
              "reject self-loop 0xC0 0x0C");
    }

    // 2. 2-node mutual loop: offset 12 -> 14, offset 14 -> 12
    {
        Pkt p;
        pkt_hdr(&p, 1, 0, 1, 0, 0, 0);
        pkt_ptr(&p, 14); // at 12 (forward!)
        pkt_ptr(&p, 12); // at 14 (back to 12!)
        CHECK(rhn_dns_decode_name(p.b, p.len, 12, name, sizeof(name), &nlen, &wlen, &next_off) == -8,
              "reject 2-node mutual cycle (from 12)");
        CHECK(rhn_dns_decode_name(p.b, p.len, 14, name, sizeof(name), &nlen, &wlen, &next_off) == -8,
              "reject 2-node mutual cycle (from 14)");
    }

    // 3. Label followed by self-loop back into start of same name (`\x03foo\xC0\x0C`)
    {
        Pkt p;
        pkt_hdr(&p, 1, 0, 1, 0, 0, 0);
        pkt_bytes(&p, "\x03""foo", 4);
        pkt_ptr(&p, 12);
        CHECK(rhn_dns_decode_name(p.b, p.len, 12, name, sizeof(name), &nlen, &wlen, &next_off) == -8,
              "reject label + self-loop");
    }

    // 4. Pointer jumping into middle of label just read (`\x05hello\xC0\x0E`)
    {
        Pkt p;
        pkt_hdr(&p, 1, 0, 1, 0, 0, 0);
        pkt_bytes(&p, "\x05hello", 6);
        pkt_ptr(&p, 14);
        CHECK(rhn_dns_decode_name(p.b, p.len, 12, name, sizeof(name), &nlen, &wlen, &next_off) == -8,
              "reject overlapping pointer inside current label");
    }

    // 5. Forward pointer (`0xC0 0x10` at offset 12 pointing to valid name at 16)
    {
        Pkt p;
        pkt_hdr(&p, 1, 0, 1, 0, 0, 0);
        pkt_ptr(&p, 16);
        pkt_u16(&p, 0); // padding
        pkt_bytes(&p, "\x03""com\x00", 5);
        CHECK(rhn_dns_decode_name(p.b, p.len, 12, name, sizeof(name), &nlen, &wlen, &next_off) == -8,
              "reject forward pointer");
    }

    // 6. Pointer into 12-byte DNS header (`0xC0 0x00`, `0xC0 0x0B`)
    {
        Pkt p;
        pkt_hdr(&p, 1, 0, 1, 0, 0, 0);
        pkt_ptr(&p, 0);
        CHECK(rhn_dns_decode_name(p.b, p.len, 12, name, sizeof(name), &nlen, &wlen, &next_off) == -7,
              "reject pointer to header offset 0");
        p.b[13] = 11;
        CHECK(rhn_dns_decode_name(p.b, p.len, 12, name, sizeof(name), &nlen, &wlen, &next_off) == -7,
              "reject pointer to header offset 11");
    }

    // 7. Out-of-bounds pointer (`ptr >= msg.len`) & truncated 1-byte pointer
    {
        Pkt p;
        pkt_hdr(&p, 1, 0, 1, 0, 0, 0);
        pkt_ptr(&p, 14); // msg.len == 14 -> OOB!
        CHECK(rhn_dns_decode_name(p.b, p.len, 12, name, sizeof(name), &nlen, &wlen, &next_off) == -7,
              "reject pointer == msg.len");
        p.b[12] = 0xFF; p.b[13] = 0xFF;
        CHECK(rhn_dns_decode_name(p.b, p.len, 12, name, sizeof(name), &nlen, &wlen, &next_off) == -7,
              "reject pointer 0x3FFF OOB");
        CHECK(rhn_dns_decode_name(p.b, 13, 12, name, sizeof(name), &nlen, &wlen, &next_off) == -2,
              "reject truncated 1-byte pointer");
    }

    // 8. >128-hop backward pointer-to-pointer amplification bomb!
    {
        Pkt p;
        pkt_hdr(&p, 1, 0, 1, 0, 0, 0);
        pkt_u8(&p, 0x00); // root at offset 12
        uint16_t prev = 12;
        for (int i = 0; i < 130; i++) {
            uint16_t here = (uint16_t)p.len;
            pkt_ptr(&p, prev);
            prev = here;
        }
        CHECK(rhn_dns_decode_name(p.b, p.len, prev, name, sizeof(name), &nlen, &wlen, &next_off) == -9,
              "reject >128-hop pointer amplification bomb");
    }

    // 9. Compression-expanded >255-byte name bomb (4 labels of 63 bytes + 1 label of 1 byte -> 258 wire bytes!)
    {
        Pkt p;
        pkt_hdr(&p, 1, 0, 1, 0, 0, 0);
        uint16_t prev = (uint16_t)p.len; // 12: 63-byte label + root
        pkt_u8(&p, 63); for (int j = 0; j < 63; j++) pkt_u8(&p, 'a'); pkt_u8(&p, 0);
        for (int k = 0; k < 4; k++) {
            uint16_t here = (uint16_t)p.len;
            pkt_u8(&p, 63); for (int j = 0; j < 63; j++) pkt_u8(&p, (uint8_t)('b' + k));
            pkt_ptr(&p, prev);
            prev = here;
        }
        CHECK(rhn_dns_decode_name(p.b, p.len, prev, name, sizeof(name), &nlen, &wlen, &next_off) == -6,
              "reject >255-byte compression-expanded name bomb");
    }

    // 10. Reserved label types 0x40 and 0x80
    {
        Pkt p;
        pkt_hdr(&p, 1, 0, 1, 0, 0, 0);
        pkt_u8(&p, 0x41); pkt_u8(&p, 0x00);
        CHECK(rhn_dns_decode_name(p.b, p.len, 12, name, sizeof(name), &nlen, &wlen, &next_off) == -4,
              "reject reserved label type 0x40");
        p.b[12] = 0x81;
        CHECK(rhn_dns_decode_name(p.b, p.len, 12, name, sizeof(name), &nlen, &wlen, &next_off) == -4,
              "reject reserved label type 0x80");
    }

    // 11. Truncated header, label, question, RR header, RDATA
    {
        uint8_t tiny[11] = {0};
        DnsHeader h;
        CHECK(rhn_dns_parse_header(tiny, 11, &h) == -2, "reject 11-byte header");

        Pkt p;
        pkt_hdr(&p, 1, 0, 1, 0, 0, 0);
        pkt_bytes(&p, "\x05""ab", 3);
        CHECK(rhn_dns_decode_name(p.b, p.len, 12, name, sizeof(name), &nlen, &wlen, &next_off) == -2,
              "reject truncated label");

        pkt_hdr(&p, 1, 0, 1, 0, 0, 0);
        pkt_bytes(&p, "\x03""com", 4); // missing root 0x00
        CHECK(rhn_dns_decode_name(p.b, p.len, 12, name, sizeof(name), &nlen, &wlen, &next_off) == -2,
              "reject missing root terminator");

        pkt_hdr(&p, 1, 0, 1, 0, 0, 0);
        pkt_bytes(&p, "\x03""com\x00", 5);
        pkt_u16(&p, 1); // missing QCLASS
        DnsCursor cur;
        DnsQuestion q;
        CHECK(rhn_dns_cursor_init(p.b, p.len, &cur, &h) == 0, "init trunc q");
        CHECK(rhn_dns_next_question(p.b, p.len, &cur, name, sizeof(name), &q) == -2, "reject truncated question");

        // Truncated RDATA
        pkt_hdr(&p, 1, 0, 0, 1, 0, 0);
        pkt_u8(&p, 0x00);
        pkt_u16(&p, 1); pkt_u16(&p, 1); pkt_u32(&p, 60); pkt_u16(&p, 4);
        pkt_bytes(&p, "\x01\x02", 2); // claims 4, only 2 bytes!
        DnsRecord rr;
        CHECK(rhn_dns_cursor_init(p.b, p.len, &cur, &h) == 0, "init trunc rr");
        CHECK(rhn_dns_next_record(p.b, p.len, &cur, name, sizeof(name), &rr) == -2, "reject truncated RDATA");
    }

    // 12. Malformed RDATA (A/AAAA wrong len, CNAME/MX/SOA/SRV trailing garbage, TXT empty/truncated)
    {
        Pkt p;
        pkt_hdr(&p, 1, 0, 0, 0, 0, 0);
        pkt_bytes(&p, "\x01""a\x00\xFF", 4); // offset 12: name "a" (3 bytes) + 1 trailing garbage byte!
        DnsRdataA ra;
        CHECK(rhn_dns_decode_rdata_a(p.b, p.len, 12, 3, &ra) == -11, "reject 3-byte A RDATA");
        DnsRdataAaaa ra6;
        CHECK(rhn_dns_decode_rdata_aaaa(p.b, p.len, 12, 4, &ra6) == -11, "reject 4-byte AAAA RDATA");
        size_t rl = 0;
        CHECK(rhn_dns_decode_rdata_name(p.b, p.len, 12, 4, name, sizeof(name), &rl) == -11,
              "reject CNAME/NS trailing garbage");

        // TXT empty & truncated segment
        uint32_t segs = 0;
        CHECK(rhn_dns_decode_rdata_txt(p.b, p.len, 12, 0, name, sizeof(name), &rl, &segs) == -11,
              "reject empty TXT RDATA");
        p.b[12] = 10; // claims 10-byte segment, rdlength=3
        CHECK(rhn_dns_decode_rdata_txt(p.b, p.len, 12, 3, name, sizeof(name), &rl, &segs) == -11,
              "reject truncated TXT segment");
    }

    // 13. EDNS0 OPT RFC 6891 violations: wrong section, non-root owner, duplicate OPT, truncated option
    {
        DnsCursor cur;
        DnsHeader h;
        DnsRecord rr;

        // OPT in Answer section rejected (-12)
        Pkt p;
        pkt_hdr(&p, 1, 0, 0, 1, 0, 0);
        pkt_u8(&p, 0x00); pkt_u16(&p, 41); pkt_u16(&p, 1232); pkt_u32(&p, 0); pkt_u16(&p, 0);
        rhn_dns_cursor_init(p.b, p.len, &cur, &h);
        CHECK(rhn_dns_next_record(p.b, p.len, &cur, name, sizeof(name), &rr) == -12,
              "reject OPT in Answer section");

        // OPT with non-root owner name rejected (-12)
        pkt_hdr(&p, 1, 0, 0, 0, 0, 1);
        pkt_bytes(&p, "\x03""bad\x00", 5);
        pkt_u16(&p, 41); pkt_u16(&p, 1232); pkt_u32(&p, 0); pkt_u16(&p, 0);
        rhn_dns_cursor_init(p.b, p.len, &cur, &h);
        CHECK(rhn_dns_next_record(p.b, p.len, &cur, name, sizeof(name), &rr) == -12,
              "reject OPT with non-root owner name");

        // Duplicate OPT in Additional rejected (-12)
        pkt_hdr(&p, 1, 0, 0, 0, 0, 2);
        pkt_u8(&p, 0x00); pkt_u16(&p, 41); pkt_u16(&p, 1232); pkt_u32(&p, 0); pkt_u16(&p, 0);
        pkt_u8(&p, 0x00); pkt_u16(&p, 41); pkt_u16(&p, 1232); pkt_u32(&p, 0); pkt_u16(&p, 0);
        rhn_dns_cursor_init(p.b, p.len, &cur, &h);
        CHECK(rhn_dns_next_record(p.b, p.len, &cur, name, sizeof(name), &rr) == 0, "first OPT ok");
        CHECK(rhn_dns_next_record(p.b, p.len, &cur, name, sizeof(name), &rr) == -12, "reject duplicate OPT");

        // Truncated EDNS0 option TLV inside OPT RDATA
        pkt_hdr(&p, 1, 0, 0, 0, 0, 1);
        pkt_u8(&p, 0x00); pkt_u16(&p, 41); pkt_u16(&p, 1232); pkt_u32(&p, 0);
        pkt_u16(&p, 5); // claims 5 bytes: code(2) + len=4(2) + only 1 byte data!
        pkt_u16(&p, 3); pkt_u16(&p, 4); pkt_u8(&p, 0xAA);
        rhn_dns_cursor_init(p.b, p.len, &cur, &h);
        CHECK(rhn_dns_next_record(p.b, p.len, &cur, name, sizeof(name), &rr) == 0, "read OPT rr");
        DnsRdataOpt opt;
        CHECK(rhn_dns_decode_rdata_opt(p.b, p.len, &rr, &opt) == -12, "reject truncated EDNS0 option data");
    }

    // P0-1: Unambiguous RFC 1035 §5.1 escaping prevents label-dot and NUL spoofing!
    {
        uint8_t esc_buf[1024];
        size_t elen = 0, wlen_o = 0, noff = 0;

        // 1. Single label "example.com" (\x0bexample.com\x00) MUST decode to "example\.com", NOT "example.com"!
        Pkt p;
        pkt_hdr(&p, 1, 0, 1, 0, 0, 0);
        pkt_u8(&p, 11); pkt_bytes(&p, "example.com", 11); pkt_u8(&p, 0);
        CHECK(rhn_dns_decode_name(p.b, p.len, 12, esc_buf, sizeof(esc_buf), &elen, &wlen_o, &noff) == 0
                  && name_eq(esc_buf, elen, "example\\.com") && wlen_o == 13,
              "P0-1 single label with literal dot escapes to example\\.com");

        // Round-trip encode "example\.com" back to exact wire bytes!
        uint8_t enc[64];
        size_t ep = 0;
        CHECK(rhn_dns_encode_name(esc_buf, elen, enc, sizeof(enc), &ep) == 0
                  && ep == 13 && memcmp(enc, p.b + 12, 13) == 0,
              "P0-1 encode_name round-trips example\\.com to exact 1-label wire");

        // 2. Single label "." (\x01.\x00) MUST decode to "\.", NEVER matching root "."!
        pkt_hdr(&p, 1, 0, 1, 0, 0, 0);
        pkt_bytes(&p, "\x01.\x00", 3);
        CHECK(rhn_dns_decode_name(p.b, p.len, 12, esc_buf, sizeof(esc_buf), &elen, &wlen_o, &noff) == 0
                  && name_eq(esc_buf, elen, "\\.") && wlen_o == 3,
              "P0-1 literal dot label escapes to \\. (distinct from root .)");
        ep = 0;
        CHECK(rhn_dns_encode_name(esc_buf, elen, enc, sizeof(enc), &ep) == 0
                  && ep == 3 && memcmp(enc, "\x01.\x00", 3) == 0,
              "P0-1 encode_name round-trips \\. to \\x01.\\x00");

        // 3. Embedded NUL and space/backslash inside label MUST escape to \000, \032, \\ (zero raw NUL!)
        pkt_hdr(&p, 1, 0, 1, 0, 0, 0);
        pkt_u8(&p, 11); pkt_bytes(&p, "a\0b\\c d.com", 11); pkt_u8(&p, 0);
        CHECK(rhn_dns_decode_name(p.b, p.len, 12, esc_buf, sizeof(esc_buf), &elen, &wlen_o, &noff) == 0
                  && name_eq(esc_buf, elen, "a\\000b\\\\c\\032d\\.com")
                  && memchr(esc_buf, 0, elen) == NULL,
              "P0-1 NUL/backslash/space/dot escaped cleanly with zero raw NUL");
        ep = 0;
        CHECK(rhn_dns_encode_name(esc_buf, elen, enc, sizeof(enc), &ep) == 0
                  && ep == 13 && memcmp(enc, p.b + 12, 13) == 0,
              "P0-1 encode_name round-trips \\000/\\\\/\\032/\\. to exact wire bytes");

        // 4. Reject invalid \DDD > 255 and trailing lone backslash in encode_name
        ep = 0;
        CHECK(rhn_dns_encode_name((const uint8_t *)"a\\256b.com", 10, enc, sizeof(enc), &ep) == -13,
              "P0-1 reject \\256 out-of-range decimal escape");
        ep = 0;
        CHECK(rhn_dns_encode_name((const uint8_t *)"abc\\", 4, enc, sizeof(enc), &ep) == -13,
              "P0-1 reject trailing lone backslash");
    }

    // 14. --checked-exports C-boundary validation
    {
        DnsHeader h;
        int32_t rc = 0;
        CHECK(rhn_dns_parse_header_checked(NULL, 12, &h, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER,
              "checked-exports rejects null msg");
        uint8_t overlap[64];
        memset(overlap, 0, sizeof(overlap));
        size_t nl = 0, wl = 0, no = 0;
        CHECK(rhn_dns_decode_name_checked(overlap, 32, 12, overlap + 8, 32, &nl, &wl, &no, &rc)
                  == RHENIUM_CHECKED_ERR_OVERLAP,
              "checked-exports rejects overlapping msg and out_name");
        // Regression: rhn_dns_encode_rr_raw_checked allows read-only name/rdata aliasing
        const uint8_t shared[4] = {'a', 'b', 'c', 'd'};
        uint8_t rr_out[64];
        size_t rr_pos = 0;
        CHECK(rhn_dns_encode_rr_raw_checked(shared, 4, 1, 1, 60, shared, 4, rr_out, sizeof(rr_out), &rr_pos, &rc)
                  == RHENIUM_CHECKED_OK && rc == 0,
              "checked-exports allows read-only name/rdata aliasing in rhn_dns_encode_rr_raw_checked");
        CHECK(rhn_dns_encode_rr_raw_checked(rr_out, 4, 1, 1, 60, shared, 4, rr_out, sizeof(rr_out), &rr_pos, &rc)
                  == RHENIUM_CHECKED_ERR_OVERLAP,
              "checked-exports still rejects dst overlapping name in rhn_dns_encode_rr_raw_checked");
    }
}

int main(void) {
    test_full_compressed_response_and_all_rdata();
    test_encoder_roundtrip_and_limits();
    test_adversarial_dns_bombs();

    printf("dns tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
