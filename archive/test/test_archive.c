// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <zlib.h>

#include "gzip.h"
#include "tar.h"

static uint32_t g_checks = 0;

static void check_i32(const char *label, int32_t got, int32_t exp) {
    g_checks++;
    if (got != exp) {
        fprintf(stderr, "FAIL [%s]: got %d, expected %d\n", label, got, exp);
        exit(1);
    }
}

static void check_u32(const char *label, uint32_t got, uint32_t exp) {
    g_checks++;
    if (got != exp) {
        fprintf(stderr, "FAIL [%s]: got %u (0x%x), expected %u (0x%x)\n", label, got, got, exp, exp);
        exit(1);
    }
}

static void check_u64(const char *label, uint64_t got, uint64_t exp) {
    g_checks++;
    if (got != exp) {
        fprintf(stderr, "FAIL [%s]: got %llu, expected %llu\n",
                label, (unsigned long long)got, (unsigned long long)exp);
        exit(1);
    }
}

static void check_sz(const char *label, size_t got, size_t exp) {
    g_checks++;
    if (got != exp) {
        fprintf(stderr, "FAIL [%s]: got %zu, expected %zu\n", label, got, exp);
        exit(1);
    }
}

static void check_bytes(const char *label, const uint8_t *got, const uint8_t *exp, size_t n) {
    g_checks++;
    if (n > 0 && memcmp(got, exp, n) != 0) {
        fprintf(stderr, "FAIL [%s]: byte mismatch over %zu bytes\n", label, n);
        exit(1);
    }
}

// Helper: compress with system libz in gzip format (optional FEXTRA/FNAME/FCOMMENT/FHCRC).
static size_t libz_gzip_compress(
    const uint8_t *src, size_t src_len,
    uint8_t *dst, size_t dst_cap,
    int level,
    const uint8_t *extra, size_t extra_len,
    const char *fname, const char *comment,
    int hcrc
) {
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    int rc = deflateInit2(&zs, level, Z_DEFLATED, 16 + MAX_WBITS, 8, Z_DEFAULT_STRATEGY);
    if (rc != Z_OK) { fprintf(stderr, "libz deflateInit2 failed: %d\n", rc); exit(2); }

    gz_header hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.time = 0x65001234u;
    hdr.os = 3;
    hdr.hcrc = hcrc;
    if (extra && extra_len > 0) {
        hdr.extra = (Bytef *)extra;
        hdr.extra_len = (uInt)extra_len;
    }
    if (fname) hdr.name = (Bytef *)fname;
    if (comment) hdr.comment = (Bytef *)comment;
    if (deflateSetHeader(&zs, &hdr) != Z_OK) {
        fprintf(stderr, "libz deflateSetHeader failed\n"); exit(2);
    }

    zs.next_in = (Bytef *)src;
    zs.avail_in = (uInt)src_len;
    zs.next_out = dst;
    zs.avail_out = (uInt)dst_cap;
    rc = deflate(&zs, Z_FINISH);
    if (rc != Z_STREAM_END) {
        fprintf(stderr, "libz deflate failed: %d\n", rc); exit(2);
    }
    size_t out_n = (size_t)zs.total_out;
    deflateEnd(&zs);
    return out_n;
}

// Helper: decompress with system libz in gzip format.
static size_t libz_gzip_decompress(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap) {
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    int rc = inflateInit2(&zs, 16 + MAX_WBITS);
    if (rc != Z_OK) { fprintf(stderr, "libz inflateInit2 failed: %d\n", rc); exit(2); }
    zs.next_in = (Bytef *)src;
    zs.avail_in = (uInt)src_len;
    zs.next_out = dst;
    zs.avail_out = (uInt)dst_cap;
    rc = inflate(&zs, Z_FINISH);
    if (rc != Z_STREAM_END) {
        fprintf(stderr, "libz inflate failed: %d\n", rc); exit(2);
    }
    size_t out_n = (size_t)zs.total_out;
    inflateEnd(&zs);
    return out_n;
}

static size_t read_file_all(const char *path, uint8_t *buf, size_t cap) {
    FILE *fp = fopen(path, "rb");
    if (!fp) { fprintf(stderr, "cannot open %s\n", path); exit(2); }
    size_t n = fread(buf, 1, cap, fp);
    fclose(fp);
    return n;
}

static void write_file_all(const char *path, const uint8_t *buf, size_t len) {
    FILE *fp = fopen(path, "wb");
    if (!fp) { fprintf(stderr, "cannot write %s\n", path); exit(2); }
    if (len > 0 && fwrite(buf, 1, len, fp) != len) {
        fprintf(stderr, "short write %s\n", path); exit(2);
    }
    fclose(fp);
}

static void test_gzip(void) {
    static uint32_t def_ws[196608];
    static uint32_t inf_ws[6144];
    check_sz("gzip/inf_ws_len", rhn_gzip_inflate_workspace_u32_len(), 6144);
    check_sz("gzip/def_ws_len", rhn_gzip_deflate_workspace_u32_len(), 196608);

    // Prepare diverse payloads: empty, 1B, text, repetitive, random 32 KiB
    uint8_t *src = (uint8_t *)malloc(65536);
    uint8_t *comp = (uint8_t *)malloc(131072);
    uint8_t *decomp = (uint8_t *)malloc(131072);
    uint8_t *ref_out = (uint8_t *)malloc(131072);
    if (!src || !comp || !decomp || !ref_out) exit(2);

    static const size_t lens[] = { 0, 1, 7, 64, 1024, 16384, 49152 };
    static const uint8_t levels[] = { 0, 1, 6, 9 };

    for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
        size_t n = lens[li];
        uint32_t rng = 0xCAFE0001u + (uint32_t)li;
        for (size_t i = 0; i < n; i++) {
            if ((i & 31u) < 20u) {
                src[i] = (uint8_t)('A' + (i % 26u));
            } else {
                rng = rng * 1664525u + 1013904223u;
                src[i] = (uint8_t)(rng >> 24);
            }
        }

        for (size_t lv = 0; lv < sizeof(levels) / sizeof(levels[0]); lv++) {
            size_t bound = rhn_gzip_compress_bound(n);
            if (bound == 0 || bound > 131072) {
                fprintf(stderr, "unexpected compress bound %zu\n", bound);
                exit(1);
            }
            size_t comp_len = 0;
            check_i32("gzip/compress",
                      rhn_gzip_compress_ws(src, n, comp, 131072, levels[lv], def_ws, 196608, &comp_len),
                      0);

            // Decompress with Rhenium
            size_t dec_len = 0;
            uint32_t members = 0;
            check_i32("gzip/decompress_own",
                      rhn_gzip_decompress_ws(comp, comp_len, decomp, 131072, inf_ws, 6144, &dec_len, &members),
                      0);
            check_sz("gzip/dec_len", dec_len, n);
            check_u32("gzip/members_1", members, 1);
            check_bytes("gzip/roundtrip", decomp, src, n);

            // Differential: decompress Rhenium gzip output with system libz
            size_t z_len = libz_gzip_decompress(comp, comp_len, ref_out, 131072);
            check_sz("gzip/libz_dec_len", z_len, n);
            check_bytes("gzip/libz_dec_bytes", ref_out, src, n);
        }

        // Differential: compress with system libz (with FEXTRA + FNAME + FCOMMENT + FHCRC) and decode with Rhenium!
        const uint8_t extra[6] = { 'R', 'H', 2, 0, 0xAB, 0xCD };
        size_t zcomp_len = libz_gzip_compress(
            src, n, comp, 131072, 6, extra, 6, "sample.bin", "rhenium gzip diff test", 1
        );
        GzipHeaderInfo hinfo;
        check_i32("gzip/parse_libz_hdr", rhn_gzip_parse_header(comp, zcomp_len, 0, &hinfo), 0);
        check_u32("gzip/hdr_mtime", hinfo.mtime, 0x65001234u);
        check_u32("gzip/hdr_os", hinfo.os, 3u);
        check_u32("gzip/hdr_has_hcrc", hinfo.has_hcrc, 1u);
        check_u32("gzip/hdr_extra_len", hinfo.extra_len, 6u);
        check_bytes("gzip/hdr_extra_val", comp + hinfo.extra_offset, extra, 6);
        check_u32("gzip/hdr_fname_len", hinfo.fname_len, 10u);
        check_bytes("gzip/hdr_fname_val", comp + hinfo.fname_offset, (const uint8_t *)"sample.bin", 10);
        check_u32("gzip/hdr_comment_len", hinfo.fcomment_len, 22u);

        size_t dec_len = 0;
        uint32_t members = 0;
        check_i32("gzip/dec_libz_full_hdr",
                  rhn_gzip_decompress_ws(comp, zcomp_len, decomp, 131072, inf_ws, 6144, &dec_len, &members),
                  0);
        check_sz("gzip/dec_libz_len", dec_len, n);
        check_u32("gzip/dec_libz_members", members, 1);
        check_bytes("gzip/dec_libz_bytes", decomp, src, n);
    }

    // Extended Rhenium compressor with FEXTRA + FNAME + FCOMMENT + FHCRC -> verify with libz + own parser
    const uint8_t msg[] = "Hello, verified RFC 1952 multi-field Gzip world!";
    const uint8_t ex_data[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    const uint8_t fn[] = "hello.txt";
    const uint8_t fc[] = "verified header comment";
    size_t ex_comp_len = 0;
    check_i32("gzip/compress_ex",
              rhn_gzip_compress_ex_ws(
                  msg, sizeof(msg) - 1, comp, 131072, 6, 0x12345678u, 3,
                  ex_data, 4, fn, sizeof(fn) - 1, fc, sizeof(fc) - 1, 1,
                  def_ws, 196608, &ex_comp_len
              ),
              0);
    size_t zex_len = libz_gzip_decompress(comp, ex_comp_len, ref_out, 131072);
    check_sz("gzip/compress_ex_libz_len", zex_len, sizeof(msg) - 1);
    check_bytes("gzip/compress_ex_libz_bytes", ref_out, msg, sizeof(msg) - 1);

    GzipHeaderInfo eh;
    check_i32("gzip/parse_own_ex", rhn_gzip_parse_header(comp, ex_comp_len, 0, &eh), 0);
    check_u32("gzip/own_ex_mtime", eh.mtime, 0x12345678u);
    check_u32("gzip/own_ex_hcrc", eh.has_hcrc, 1u);
    check_u32("gzip/own_ex_extra", eh.extra_len, 4u);
    check_u32("gzip/own_ex_fname", eh.fname_len, (uint32_t)(sizeof(fn) - 1));
    check_u32("gzip/own_ex_fcomment", eh.fcomment_len, (uint32_t)(sizeof(fc) - 1));

    // Multi-member concatenated gzip stream (4 members: Rhenium + libz + empty + Rhenium-ex)
    const uint8_t m1[] = "First member payload. ";
    const uint8_t m2[] = "Second member from libz! ";
    const uint8_t m3[] = "";
    const uint8_t m4[] = "Fourth member with FHCRC+FNAME.";
    size_t off = 0, w1 = 0, w3 = 0, w4 = 0;
    check_i32("gzip/mm_m1", rhn_gzip_compress_ws(m1, sizeof(m1) - 1, comp + off, 131072 - off, 6, def_ws, 196608, &w1), 0);
    off += w1;
    size_t w2 = libz_gzip_compress(m2, sizeof(m2) - 1, comp + off, 131072 - off, 9, NULL, 0, "m2.txt", NULL, 1);
    off += w2;
    check_i32("gzip/mm_m3", rhn_gzip_compress_ws(m3, 0, comp + off, 131072 - off, 0, def_ws, 196608, &w3), 0);
    off += w3;
    check_i32("gzip/mm_m4",
              rhn_gzip_compress_ex_ws(m4, sizeof(m4) - 1, comp + off, 131072 - off, 3, 42, 3,
                                      ex_data, 4, fn, sizeof(fn) - 1, fc, sizeof(fc) - 1, 1,
                                      def_ws, 196608, &w4),
              0);
    off += w4;

    uint8_t expected_mm[256];
    size_t exp_mm_len = 0;
    memcpy(expected_mm + exp_mm_len, m1, sizeof(m1) - 1); exp_mm_len += sizeof(m1) - 1;
    memcpy(expected_mm + exp_mm_len, m2, sizeof(m2) - 1); exp_mm_len += sizeof(m2) - 1;
    memcpy(expected_mm + exp_mm_len, m4, sizeof(m4) - 1); exp_mm_len += sizeof(m4) - 1;

    size_t mm_dec_len = 0;
    uint32_t mm_count = 0;
    check_i32("gzip/mm_decode",
              rhn_gzip_decompress_ws(comp, off, decomp, 131072, inf_ws, 6144, &mm_dec_len, &mm_count),
              0);
    check_u32("gzip/mm_count", mm_count, 4u);
    check_sz("gzip/mm_len", mm_dec_len, exp_mm_len);
    check_bytes("gzip/mm_bytes", decomp, expected_mm, exp_mm_len);

    // Cross-verify multi-member stream with system `/usr/bin/gzip -dc`
    char tmpdir[] = "/tmp/rhn_gz_test_XXXXXX";
    if (!mkdtemp(tmpdir)) { fprintf(stderr, "mkdtemp failed\n"); exit(2); }
    char gz_path[256], out_path[256], cmd[600];
    snprintf(gz_path, sizeof(gz_path), "%s/multi.gz", tmpdir);
    snprintf(out_path, sizeof(out_path), "%s/multi.out", tmpdir);
    write_file_all(gz_path, comp, off);
    snprintf(cmd, sizeof(cmd), "gzip -dc '%s' > '%s'", gz_path, out_path);
    check_i32("gzip/sys_gzip_dc_rc", system(cmd), 0);
    size_t sys_len = read_file_all(out_path, ref_out, 131072);
    check_sz("gzip/sys_gzip_dc_len", sys_len, exp_mm_len);
    check_bytes("gzip/sys_gzip_dc_bytes", ref_out, expected_mm, exp_mm_len);

    // Also compress with system `gzip -c` and decompress with Rhenium
    char sys_gz_path[256];
    snprintf(sys_gz_path, sizeof(sys_gz_path), "%s/sys.gz", tmpdir);
    snprintf(cmd, sizeof(cmd), "gzip -9 -c '%s' > '%s'", out_path, sys_gz_path);
    check_i32("gzip/sys_gzip_c_rc", system(cmd), 0);
    size_t sys_gz_len = read_file_all(sys_gz_path, comp, 131072);
    size_t rhn_from_sys = 0;
    uint32_t sys_members = 0;
    check_i32("gzip/rhn_dec_sys_gzip",
              rhn_gzip_decompress_ws(comp, sys_gz_len, decomp, 131072, inf_ws, 6144, &rhn_from_sys, &sys_members),
              0);
    check_u32("gzip/rhn_dec_sys_members", sys_members, 1u);
    check_sz("gzip/rhn_dec_sys_len", rhn_from_sys, exp_mm_len);
    check_bytes("gzip/rhn_dec_sys_bytes", decomp, expected_mm, exp_mm_len);

    unlink(gz_path);
    unlink(out_path);
    unlink(sys_gz_path);
    rmdir(tmpdir);

    // Adversarial & corruption tests
    size_t dummy_out = 0;
    uint32_t dummy_mem = 0;
    check_i32("gzip/empty_input", rhn_gzip_decompress_ws(comp, 0, decomp, 1024, inf_ws, 6144, &dummy_out, &dummy_mem), -2);

    // Corrupt FHCRC on ex_comp
    check_i32("gzip/recompress_ex",
              rhn_gzip_compress_ex_ws(
                  msg, sizeof(msg) - 1, comp, 131072, 6, 0x12345678u, 3,
                  ex_data, 4, fn, sizeof(fn) - 1, fc, sizeof(fc) - 1, 1,
                  def_ws, 196608, &ex_comp_len
              ),
              0);
    GzipHeaderInfo eh2;
    check_i32("gzip/ex2_hdr", rhn_gzip_parse_header(comp, ex_comp_len, 0, &eh2), 0);
    // Flip a bit in FHCRC (last 2 bytes of header)
    comp[eh2.header_len - 1] ^= 0x01u;
    check_i32("gzip/corrupt_hcrc",
              rhn_gzip_decompress_ws(comp, ex_comp_len, decomp, 1024, inf_ws, 6144, &dummy_out, &dummy_mem),
              -4);
    // Regression: rhn_gzip_parse_header MUST zero all fields on error (no partial metadata leak!)
    {
        GzipHeaderInfo err_hdr, zero_hdr;
        memset(&err_hdr, 0xA5, sizeof(err_hdr));
        memset(&zero_hdr, 0, sizeof(zero_hdr));
        check_i32("gzip/corrupt_hcrc_parse", rhn_gzip_parse_header(comp, ex_comp_len, 0, &err_hdr), -4);
        check_bytes("gzip/corrupt_hcrc_zeroed", (const uint8_t *)&err_hdr, (const uint8_t *)&zero_hdr, sizeof(err_hdr));
    }
    comp[eh2.header_len - 1] ^= 0x01u;

    // Regression: rhn_gzip_compress_ex_ws_checked MUST allow read-only aliasing across src/extra/fname/fcomment
    {
        const uint8_t shared_meta[] = "same_meta";
        uint8_t alias_buf[512];
        size_t alias_len = 0;
        int32_t alias_rc = -99;
        rhenium_checked_status_t ast = rhn_gzip_compress_ex_ws_checked(
            shared_meta, 9, alias_buf, sizeof(alias_buf), 6, 1234u, 3,
            shared_meta, 9, shared_meta, 9, shared_meta, 9, 1,
            def_ws, 196608, &alias_len, &alias_rc
        );
        check_i32("gzip/checked_alias_st", (int32_t)ast, (int32_t)RHENIUM_CHECKED_OK);
        check_i32("gzip/checked_alias_rc", alias_rc, 0);
        check_i32("gzip/checked_alias_nonzero", alias_len > 18 ? 1 : 0, 1);
        // Output dst MUST still reject overlap with read-only inputs
        rhenium_checked_status_t ost = rhn_gzip_compress_ex_ws_checked(
            alias_buf, 9, alias_buf, sizeof(alias_buf), 6, 1234u, 3,
            shared_meta, 9, shared_meta, 9, shared_meta, 9, 1,
            def_ws, 196608, &alias_len, &alias_rc
        );
        check_i32("gzip/checked_out_overlap", (int32_t)ost, (int32_t)RHENIUM_CHECKED_ERR_OVERLAP);
    }

    // Flip reserved flag bit (0x20)
    comp[3] |= 0x20u;
    check_i32("gzip/reserved_flg",
              rhn_gzip_decompress_ws(comp, ex_comp_len, decomp, 1024, inf_ws, 6144, &dummy_out, &dummy_mem),
              -3);
    comp[3] &= (uint8_t)~0x20u;

    // Flip 1 bit in CRC32 trailer
    comp[ex_comp_len - 8] ^= 0x80u;
    check_i32("gzip/corrupt_crc32",
              rhn_gzip_decompress_ws(comp, ex_comp_len, decomp, 1024, inf_ws, 6144, &dummy_out, &dummy_mem),
              -6);
    comp[ex_comp_len - 8] ^= 0x80u;

    // Flip 1 bit in ISIZE trailer
    comp[ex_comp_len - 4] ^= 0x01u;
    check_i32("gzip/corrupt_isize",
              rhn_gzip_decompress_ws(comp, ex_comp_len, decomp, 1024, inf_ws, 6144, &dummy_out, &dummy_mem),
              -7);
    comp[ex_comp_len - 4] ^= 0x01u;

    // Truncated stream (drop 1 byte from trailer)
    check_i32("gzip/truncated_trailer",
              rhn_gzip_decompress_ws(comp, ex_comp_len - 1, decomp, 1024, inf_ws, 6144, &dummy_out, &dummy_mem),
              -2);

    // Output buffer too small
    check_i32("gzip/out_too_small",
              rhn_gzip_decompress_ws(comp, ex_comp_len, decomp, 4, inf_ws, 6144, &dummy_out, &dummy_mem),
              -8);

    // Trailing garbage after valid member -> must reject
    comp[ex_comp_len] = 0xAAu;
    check_i32("gzip/trailing_garbage",
              rhn_gzip_decompress_ws(comp, ex_comp_len + 1, decomp, 1024, inf_ws, 6144, &dummy_out, &dummy_mem),
              -2);

    // Truncated FEXTRA header (XLEN=100, only 14 bytes total) -> ERR_TRUNCATED (-2)
    uint8_t bad_hdr[20];
    memset(bad_hdr, 0, sizeof(bad_hdr));
    bad_hdr[0] = 0x1F; bad_hdr[1] = 0x8B; bad_hdr[2] = 8; bad_hdr[3] = 0x04; // FEXTRA
    bad_hdr[10] = 100; bad_hdr[11] = 0; // XLEN=100
    check_i32("gzip/trunc_fextra", rhn_gzip_parse_header(bad_hdr, 14, 0, &eh2), -2);

    // Unterminated FNAME (no NUL byte) -> ERR_TRUNCATED (-2)
    memset(bad_hdr, 'a', sizeof(bad_hdr));
    bad_hdr[0] = 0x1F; bad_hdr[1] = 0x8B; bad_hdr[2] = 8; bad_hdr[3] = 0x08; // FNAME
    check_i32("gzip/unterm_fname", rhn_gzip_parse_header(bad_hdr, 16, 0, &eh2), -2);

    // Embedded NUL in fname on compress
    const uint8_t bad_fn[5] = { 'a', 'b', 0, 'c', 'd' };
    check_i32("gzip/nul_fname",
              rhn_gzip_compress_ex_ws(msg, 5, comp, 1024, 6, 0, 3, ex_data, 0, bad_fn, 5, fc, 0, 0, def_ws, 196608, &dummy_out),
              -1);

    // Checked-export wrapper
    int32_t chk_rc = -99;
    size_t chk_out = 0;
    uint32_t chk_mem = 0;
    rhenium_checked_status_t cst = rhn_gzip_decompress_ws_checked(
        comp, ex_comp_len, decomp, 1024, inf_ws, 6144, &chk_out, &chk_mem, &chk_rc
    );
    check_i32("gzip/checked_st", (int32_t)cst, (int32_t)RHENIUM_CHECKED_OK);
    check_i32("gzip/checked_rc", chk_rc, 0);
    check_sz("gzip/checked_len", chk_out, sizeof(msg) - 1);

    free(src);
    free(comp);
    free(decomp);
    free(ref_out);
}

// Helper to compute & stamp unsigned or signed tar checksum on a 512-byte header.
static void stamp_tar_checksum(uint8_t hdr[512], int use_signed) {
    memset(hdr + 148, ' ', 8);
    int64_t sum = 0;
    for (int i = 0; i < 512; i++) {
        sum += use_signed ? (int64_t)(int8_t)hdr[i] : (int64_t)hdr[i];
    }
    char buf[16];
    snprintf(buf, sizeof(buf), "%06llo", (unsigned long long)sum);
    memcpy(hdr + 148, buf, 6);
    hdr[154] = '\0';
    hdr[155] = ' ';
}

static void test_tar(void) {
    // 1. Path sanitizer & symlink-escape test matrix
    static const char *safe_paths[] = {
        "file.txt", "dir/file.txt", "a/b/c/d/", "./rel/file.txt",
        "dir/..hidden", "dir/foo..bar", "a/b/...", "dir/sub/file.tar.gz",
    };
    for (size_t i = 0; i < sizeof(safe_paths) / sizeof(safe_paths[0]); i++) {
        check_i32("tar/safe_path", rhn_tar_validate_path((const uint8_t *)safe_paths[i], strlen(safe_paths[i])), 0);
    }

    static const char *unsafe_paths[] = {
        "", "/", "/etc/passwd", "../etc/passwd", "a/../../etc/passwd",
        "a/b/..", "..", "a/../b", "\\etc\\passwd", "a\\b\\c",
        "C:evil.txt", "C:/Windows/win.ini", "d:foo",
    };
    for (size_t i = 0; i < sizeof(unsafe_paths) / sizeof(unsafe_paths[0]); i++) {
        check_i32("tar/unsafe_path", rhn_tar_validate_path((const uint8_t *)unsafe_paths[i], strlen(unsafe_paths[i])), -8);
    }
    const uint8_t nul_path[7] = { 'a', '/', 'b', 0, 'c', '.', 't' };
    check_i32("tar/nul_path", rhn_tar_validate_path(nul_path, sizeof(nul_path)), -8);

    // Symlink & hardlink target validation
    check_i32("tar/sym_in_root", rhn_tar_validate_link_target((const uint8_t *)"a/b/link", 8, (const uint8_t *)"../file", 7, 0), 0);
    check_i32("tar/sym_to_root", rhn_tar_validate_link_target((const uint8_t *)"a/b/link", 8, (const uint8_t *)"../../top", 9, 0), 0);
    check_i32("tar/sym_escape1", rhn_tar_validate_link_target((const uint8_t *)"a/link", 6, (const uint8_t *)"../../etc/passwd", 16, 0), -8);
    check_i32("tar/sym_escape2", rhn_tar_validate_link_target((const uint8_t *)"link", 4, (const uint8_t *)"../escape", 9, 0), -8);
    check_i32("tar/sym_escape_mid", rhn_tar_validate_link_target((const uint8_t *)"a/link", 6, (const uint8_t *)"../x/../../outside", 18, 0), -8);
    check_i32("tar/sym_abs", rhn_tar_validate_link_target((const uint8_t *)"a/b/link", 8, (const uint8_t *)"/etc/shadow", 11, 0), -8);
    check_i32("tar/hard_dotdot", rhn_tar_validate_link_target((const uint8_t *)"a/b/hlink", 9, (const uint8_t *)"../file", 7, 1), -8);
    check_i32("tar/hard_ok", rhn_tar_validate_link_target((const uint8_t *)"a/b/hlink", 9, (const uint8_t *)"a/file", 6, 1), 0);

    // 2. Write multi-entry archive (regular, dir, symlink, ustar split >100B, PAX >260B)
    uint8_t *archive = (uint8_t *)malloc(131072);
    if (!archive) exit(2);

    TarWriter w;
    check_i32("tar/writer_init", rhn_tar_writer_init(&w, 131072), 0);

    const uint8_t empty[1] = { 0 };
    const uint8_t f1_data[] = "Verified POSIX ustar content!\n";
    const uint8_t f2_data[] = "Long path content via ustar prefix split.";
    const uint8_t f3_data[] = "Very long path content via automatic PAX extended header!";

    // Reject Tar-Slip path on write
    check_i32("tar/writer_reject_slip",
              rhn_tar_writer_add_entry(&w, archive, 131072, (const uint8_t *)"../evil", 7, '0',
                                       empty, 0, f1_data, 5, 0644, 1000, 1000, 1700000000ULL,
                                       (const uint8_t *)"user", 4, (const uint8_t *)"group", 5),
              -8);

    // Entry 0: directory
    check_i32("tar/write_dir",
              rhn_tar_writer_add_entry(&w, archive, 131072, (const uint8_t *)"proj/", 5, '5',
                                       empty, 0, empty, 0, 0755, 1000, 1000, 1700000001ULL,
                                       (const uint8_t *)"alice", 5, (const uint8_t *)"dev", 3),
              0);

    // Entry 1: regular file
    check_i32("tar/write_f1",
              rhn_tar_writer_add_entry(&w, archive, 131072, (const uint8_t *)"proj/hello.txt", 14, '0',
                                       empty, 0, f1_data, sizeof(f1_data) - 1, 0644, 1000, 1000, 1700000002ULL,
                                       (const uint8_t *)"alice", 5, (const uint8_t *)"dev", 3),
              0);

    // Entry 2: safe relative symlink
    check_i32("tar/write_sym",
              rhn_tar_writer_add_entry(&w, archive, 131072, (const uint8_t *)"proj/sub/link.txt", 17, '2',
                                       (const uint8_t *)"../hello.txt", 12, empty, 0, 0777, 1000, 1000, 1700000003ULL,
                                       (const uint8_t *)"alice", 5, (const uint8_t *)"dev", 3),
              0);

    // Entry 3: ustar prefix+name split (len = 135)
    char ustar_long[160];
    snprintf(ustar_long, sizeof(ustar_long),
             "deep/directory/hierarchy/for/posix/ustar/prefix/splitting/segment_a/segment_b/segment_c/payload_file_name.bin");
    check_i32("tar/write_ustar_split",
              rhn_tar_writer_add_entry(&w, archive, 131072, (const uint8_t *)ustar_long, strlen(ustar_long), '0',
                                       empty, 0, f2_data, sizeof(f2_data) - 1, 0644, 1000, 1000, 1700000004ULL,
                                       (const uint8_t *)"alice", 5, (const uint8_t *)"dev", 3),
              0);

    // Entry 4: PAX extended header path (len > 260)
    char pax_long[320];
    memset(pax_long, 0, sizeof(pax_long));
    strcpy(pax_long, "pax_root/");
    for (int i = 0; i < 20; i++) strcat(pax_long, "subdir_123456/");
    strcat(pax_long, "leaf_file.dat");
    check_i32("tar/write_pax_long",
              rhn_tar_writer_add_entry(&w, archive, 131072, (const uint8_t *)pax_long, strlen(pax_long), '0',
                                       empty, 0, f3_data, sizeof(f3_data) - 1, 0600, 1000, 1000, 1700000005ULL,
                                       (const uint8_t *)"alice", 5, (const uint8_t *)"dev", 3),
              0);

    size_t tar_len = 0;
    check_i32("tar/writer_finish", rhn_tar_writer_finish(&w, archive, 131072, &tar_len), 0);

    // Read back all 5 entries with Rhenium TarReader
    TarReader r;
    check_i32("tar/reader_init", rhn_tar_reader_init(&r, tar_len), 0);
    const char *exp_paths[5] = { "proj/", "proj/hello.txt", "proj/sub/link.txt", ustar_long, pax_long };
    const uint8_t exp_types[5] = { '5', '0', '2', '0', '0' };
    const uint8_t *exp_data[5] = { empty, f1_data, empty, f2_data, f3_data };
    const size_t exp_sizes[5] = { 0, sizeof(f1_data) - 1, 0, sizeof(f2_data) - 1, sizeof(f3_data) - 1 };

    uint8_t path_buf[512];
    for (int idx = 0; idx < 5; idx++) {
        TarEntry e;
        check_i32("tar/read_next", rhn_tar_reader_next(&r, archive, tar_len, &e), 0);
        check_i32("tar/validate_entry", rhn_tar_validate_entry_paths(archive, tar_len, &e), 0);
        check_u32("tar/entry_type", e.typeflag, exp_types[idx]);
        check_u64("tar/entry_size", e.size, (uint64_t)exp_sizes[idx]);
        size_t plen = 0;
        check_i32("tar/full_path", rhn_tar_entry_full_path(archive, tar_len, &e, path_buf, sizeof(path_buf), &plen), 0);
        check_sz("tar/full_path_len", plen, strlen(exp_paths[idx]));
        check_bytes("tar/full_path_bytes", path_buf, (const uint8_t *)exp_paths[idx], plen);
        if (exp_sizes[idx] > 0) {
            check_bytes("tar/entry_data", archive + e.data_offset, exp_data[idx], exp_sizes[idx]);
        }
    }
    TarEntry eof_e;
    check_i32("tar/read_eof", rhn_tar_reader_next(&r, archive, tar_len, &eof_e), 1);

    // 3. Differential test with system GNU `tar`:
    //    (a) Verify system GNU `tar` extracts our archive identically
    //    (b) Create real `--format=ustar` and `--format=posix` archives with GNU `tar` and parse with Rhenium!
    char tmpdir[] = "/tmp/rhn_tar_test_XXXXXX";
    if (!mkdtemp(tmpdir)) { fprintf(stderr, "mkdtemp failed\n"); exit(2); }
    char own_tar[256], gnu_ustar[256], gnu_pax[256], src_dir[256], out_file[256], cmd[4096];
    snprintf(own_tar, sizeof(own_tar), "%s/own.tar", tmpdir);
    snprintf(gnu_ustar, sizeof(gnu_ustar), "%s/gnu_ustar.tar", tmpdir);
    snprintf(gnu_pax, sizeof(gnu_pax), "%s/gnu_pax.tar", tmpdir);
    snprintf(src_dir, sizeof(src_dir), "%s/src", tmpdir);
    snprintf(out_file, sizeof(out_file), "%s/extracted.bin", tmpdir);
    write_file_all(own_tar, archive, tar_len);

    snprintf(cmd, sizeof(cmd), "tar -xOf '%s' 'proj/hello.txt' > '%s'", own_tar, out_file);
    check_i32("tar/gnu_extract_f1", system(cmd), 0);
    uint8_t ext_buf[512];
    size_t ext_n = read_file_all(out_file, ext_buf, sizeof(ext_buf));
    check_sz("tar/gnu_extract_f1_len", ext_n, sizeof(f1_data) - 1);
    check_bytes("tar/gnu_extract_f1_bytes", ext_buf, f1_data, sizeof(f1_data) - 1);

    snprintf(cmd, sizeof(cmd), "tar -xOf '%s' '%s' > '%s'", own_tar, pax_long, out_file);
    check_i32("tar/gnu_extract_pax", system(cmd), 0);
    ext_n = read_file_all(out_file, ext_buf, sizeof(ext_buf));
    check_sz("tar/gnu_extract_pax_len", ext_n, sizeof(f3_data) - 1);
    check_bytes("tar/gnu_extract_pax_bytes", ext_buf, f3_data, sizeof(f3_data) - 1);

    // Create real GNU tar archives (--format=ustar and --format=posix)
    snprintf(cmd, sizeof(cmd),
             "mkdir -p '%s/a/b' && printf 'alpha123' > '%s/a/alpha.txt' && "
             "printf 'beta456789' > '%s/a/b/beta.bin' && ln -s ../alpha.txt '%s/a/b/to_alpha' && "
             "tar --format=ustar -C '%s' -cf '%s' a && "
             "tar --format=posix -C '%s' -cf '%s' a",
             src_dir, src_dir, src_dir, src_dir, src_dir, gnu_ustar, src_dir, gnu_pax);
    check_i32("tar/gnu_create", system(cmd), 0);

    const char *gnu_files[2] = { gnu_ustar, gnu_pax };
    for (int gi = 0; gi < 2; gi++) {
        size_t glen = read_file_all(gnu_files[gi], archive, 131072);
        TarReader gr;
        check_i32("tar/gnu_read_init", rhn_tar_reader_init(&gr, glen), 0);
        int found_alpha = 0, found_beta = 0, found_link = 0;
        for (;;) {
            TarEntry e;
            int32_t rc = rhn_tar_reader_next(&gr, archive, glen, &e);
            if (rc == 1) break;
            check_i32("tar/gnu_read_entry", rc, 0);
            check_i32("tar/gnu_validate_entry", rhn_tar_validate_entry_paths(archive, glen, &e), 0);
            size_t plen = 0;
            check_i32("tar/gnu_full_path", rhn_tar_entry_full_path(archive, glen, &e, path_buf, sizeof(path_buf), &plen), 0);
            path_buf[plen] = '\0';
            if (strcmp((char *)path_buf, "a/alpha.txt") == 0) {
                check_u64("tar/gnu_alpha_sz", e.size, 8);
                check_bytes("tar/gnu_alpha_data", archive + e.data_offset, (const uint8_t *)"alpha123", 8);
                found_alpha = 1;
            } else if (strcmp((char *)path_buf, "a/b/beta.bin") == 0) {
                check_u64("tar/gnu_beta_sz", e.size, 10);
                check_bytes("tar/gnu_beta_data", archive + e.data_offset, (const uint8_t *)"beta456789", 10);
                found_beta = 1;
            } else if (strcmp((char *)path_buf, "a/b/to_alpha") == 0) {
                check_u32("tar/gnu_link_type", e.typeflag, '2');
                found_link = 1;
            }
        }
        check_i32("tar/gnu_found_alpha", found_alpha, 1);
        check_i32("tar/gnu_found_beta", found_beta, 1);
        check_i32("tar/gnu_found_link", found_link, 1);
    }

    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", tmpdir);
    check_i32("tar/cleanup", system(cmd), 0);

    // 4. Adversarial tar binary tests:
    //    (a) Signed checksum acceptance + 1-bit corrupt checksum rejection
    uint8_t craft[4096];
    memset(craft, 0, sizeof(craft));
    craft[0] = 0xC3; craft[1] = 0xA9; craft[2] = '.'; craft[3] = 't'; // UTF-8 high-bit filename
    memcpy(craft + 100, "0000644", 7);
    memcpy(craft + 108, "0000000", 7);
    memcpy(craft + 116, "0000000", 7);
    memcpy(craft + 124, "00000000000", 11);
    memcpy(craft + 136, "00000000000", 11);
    craft[156] = '0';
    memcpy(craft + 257, "ustar", 5);
    craft[262] = 0; craft[263] = '0'; craft[264] = '0';
    stamp_tar_checksum(craft, 1); // signed checksum!

    TarReader sr;
    TarEntry se;
    check_i32("tar/signed_init", rhn_tar_reader_init(&sr, 1536), 0);
    check_i32("tar/signed_ok", rhn_tar_reader_next(&sr, craft, 1536, &se), 0);
    check_i32("tar/signed_eof", rhn_tar_reader_next(&sr, craft, 1536, &se), 1);

    // Corrupt checksum by 1 bit
    craft[0] ^= 0x01;
    check_i32("tar/bad_cksum_init", rhn_tar_reader_init(&sr, 1536), 0);
    check_i32("tar/bad_cksum", rhn_tar_reader_next(&sr, craft, 1536, &se), -3);
    craft[0] ^= 0x01;

    // (b) GNU base-256 positive size (valid), negative base-256 size (overflow), >64-bit base-256 (overflow)
    memset(craft, 0, sizeof(craft));
    memcpy(craft, "b256.bin", 8);
    memcpy(craft + 100, "0000644", 7);
    craft[124] = 0x80; craft[135] = 0x05; // base-256 size = 5
    craft[156] = '0';
    memcpy(craft + 257, "ustar", 5);
    craft[263] = '0'; craft[264] = '0';
    stamp_tar_checksum(craft, 0);
    memcpy(craft + 512, "hello", 5);
    check_i32("tar/b256_init", rhn_tar_reader_init(&sr, 2048), 0);
    check_i32("tar/b256_ok", rhn_tar_reader_next(&sr, craft, 2048, &se), 0);
    check_u64("tar/b256_size", se.size, 5ULL);
    check_bytes("tar/b256_data", craft + se.data_offset, (const uint8_t *)"hello", 5);

    // Negative base-256 size (0xFF...) -> ERR_OVERFLOW (-5)
    memset(craft + 124, 0xFF, 12);
    stamp_tar_checksum(craft, 0);
    check_i32("tar/b256_neg_init", rhn_tar_reader_init(&sr, 2048), 0);
    check_i32("tar/b256_neg", rhn_tar_reader_next(&sr, craft, 2048, &se), -5);

    // >64-bit positive base-256 size (0x80 0x01 0x00...) -> ERR_OVERFLOW (-5)
    memset(craft + 124, 0x00, 12);
    craft[124] = 0x80; craft[125] = 0x01;
    stamp_tar_checksum(craft, 0);
    check_i32("tar/b256_ovf_init", rhn_tar_reader_init(&sr, 2048), 0);
    check_i32("tar/b256_ovf", rhn_tar_reader_next(&sr, craft, 2048, &se), -5);

    // Non-octal digit '8' in size -> ERR_INVALID_OCTAL (-4)
    memcpy(craft + 124, "00000000089", 11); craft[135] = 0;
    stamp_tar_checksum(craft, 0);
    check_i32("tar/bad_oct_init", rhn_tar_reader_init(&sr, 2048), 0);
    check_i32("tar/bad_oct", rhn_tar_reader_next(&sr, craft, 2048, &se), -4);

    // (c) Split ustar traversal attack: prefix="a", name="../../etc/passwd"
    memset(craft, 0, sizeof(craft));
    memcpy(craft, "../../etc/passwd", 16);
    memcpy(craft + 124, "00000000000", 11);
    craft[156] = '0';
    memcpy(craft + 257, "ustar", 5);
    craft[263] = '0'; craft[264] = '0';
    craft[345] = 'a';
    stamp_tar_checksum(craft, 0);
    check_i32("tar/split_slip_init", rhn_tar_reader_init(&sr, 1536), 0);
    check_i32("tar/split_slip_read", rhn_tar_reader_next(&sr, craft, 1536, &se), 0);
    check_i32("tar/split_slip_reject", rhn_tar_validate_entry_paths(craft, 1536, &se), -8);

    // (d) Single 512-byte zero block (missing second EOA zero block) -> ERR_TRUNCATED (-2)
    memset(craft, 0, 512);
    check_i32("tar/eoa_1blk_init", rhn_tar_reader_init(&sr, 512), 0);
    check_i32("tar/eoa_1blk", rhn_tar_reader_next(&sr, craft, 512, &se), -2);

    // (e) Non-zero second block after first zero block -> ERR_INVALID_HEADER (-6)
    memset(craft, 0, 1024);
    craft[600] = 'X';
    check_i32("tar/eoa_dirty2_init", rhn_tar_reader_init(&sr, 1024), 0);
    check_i32("tar/eoa_dirty2", rhn_tar_reader_next(&sr, craft, 1024, &se), -6);

    // (f) Audit P0-1 regression: trailing '/' or '/.' on symlink entry_path MUST NOT inflate depth!
    check_i32("tar_audit/p0_1_slash", rhn_tar_validate_link_target((const uint8_t *)"x/", 2, (const uint8_t *)"../outside", 10, 0), -8);
    check_i32("tar_audit/p0_1_dot", rhn_tar_validate_link_target((const uint8_t *)"a/.", 3, (const uint8_t *)"../outside", 10, 0), -8);
    check_i32("tar_audit/p0_1_root_dot", rhn_tar_validate_link_target((const uint8_t *)".", 1, (const uint8_t *)"a", 1, 0), -8);

    // (g) Audit P0-2 helper: stateful prior-symlink prefix traversal check
    check_i32("tar_audit/p0_2_chain1", rhn_tar_path_traverses_prefix((const uint8_t *)"d/e/evil", 8, (const uint8_t *)"d", 1), 1);
    check_i32("tar_audit/p0_2_chain2", rhn_tar_path_traverses_prefix((const uint8_t *)"./d/e", 5, (const uint8_t *)"d", 1), 1);
    check_i32("tar_audit/p0_2_exact", rhn_tar_path_traverses_prefix((const uint8_t *)"d", 1, (const uint8_t *)"d", 1), 1);
    check_i32("tar_audit/p0_2_diff", rhn_tar_path_traverses_prefix((const uint8_t *)"dir/evil", 8, (const uint8_t *)"d", 1), 0);

    // (h) Audit P0-3 regression: non-data types ('1' hardlink, '5' dir) with non-zero header size
    // MUST NOT skip block 1 (prevents hidden header smuggling & dir allocation-hint desync)!
    memset(craft, 0, sizeof(craft));
    // Block 0: hardlink 'h' -> 'a' with bogus size=512
    memcpy(craft, "h", 1);
    memcpy(craft + 100, "0000644", 7);
    memcpy(craft + 124, "00000001000", 11); // 512 in octal!
    craft[156] = '1'; // hardlink
    memcpy(craft + 157, "a", 1);
    memcpy(craft + 257, "ustar", 5); craft[263] = '0'; craft[264] = '0';
    stamp_tar_checksum(craft, 0);
    // Block 1: hidden regular file 'smuggled.txt' (must NOT be skipped!)
    memcpy(craft + 512, "smuggled.txt", 12);
    memcpy(craft + 512 + 100, "0000644", 7);
    memcpy(craft + 512 + 124, "00000000000", 11);
    craft[512 + 156] = '0';
    memcpy(craft + 512 + 257, "ustar", 5); craft[512 + 263] = '0'; craft[512 + 264] = '0';
    stamp_tar_checksum(craft + 512, 0);
    // Blocks 2-3: 1024 zero EOA bytes
    check_i32("tar_audit/p0_3_init", rhn_tar_reader_init(&sr, 2048), 0);
    check_i32("tar_audit/p0_3_e0", rhn_tar_reader_next(&sr, craft, 2048, &se), 0);
    check_u32("tar_audit/p0_3_e0_tf", se.typeflag, '1');
    check_u64("tar_audit/p0_3_e0_sz", se.size, 0ULL);
    check_i32("tar_audit/p0_3_e1", rhn_tar_reader_next(&sr, craft, 2048, &se), 0);
    check_u32("tar_audit/p0_3_e1_tf", se.typeflag, '0');
    check_bytes("tar_audit/p0_3_e1_name", craft + se.name_offset, (const uint8_t *)"smuggled.txt", 12);
    check_i32("tar_audit/p0_3_eof", rhn_tar_reader_next(&sr, craft, 2048, &se), 1);

    // (i) Audit P0-4 regression: uid/gid > 2097151 & mtime > 8589934591 MUST emit PAX (never truncate to uid=0 root!)
    {
        TarWriter hw;
        check_i32("tar_audit/p0_4_winit", rhn_tar_writer_init(&hw, 16384), 0);
        const uint8_t p4_data[] = "hi";
        check_i32("tar_audit/p0_4_add",
                  rhn_tar_writer_add_entry(
                      &hw, archive, 16384,
                      (const uint8_t *)"bigid.txt", 9, '0',
                      (const uint8_t *)"", 0, p4_data, 2,
                      0644u, 2097152u, 3000000u, 9000000000ULL,
                      (const uint8_t *)"u", 1, (const uint8_t *)"g", 1
                  ),
                  0);
        size_t hw_len = 0;
        check_i32("tar_audit/p0_4_fin", rhn_tar_writer_finish(&hw, archive, 16384, &hw_len), 0);
        TarReader hr;
        TarEntry he;
        check_i32("tar_audit/p0_4_rinit", rhn_tar_reader_init(&hr, hw_len), 0);
        check_i32("tar_audit/p0_4_read", rhn_tar_reader_next(&hr, archive, hw_len, &he), 0);
        check_u64("tar_audit/p0_4_uid", he.uid, 2097152ULL);
        check_u64("tar_audit/p0_4_gid", he.gid, 3000000ULL);
        check_u64("tar_audit/p0_4_mtime", he.mtime, 9000000000ULL);
        check_i32("tar_audit/p0_4_eof", rhn_tar_reader_next(&hr, archive, hw_len, &he), 1);
    }

    // (j) Audit P1-6 regression: PAX 'g' + 'x' empty-value deletion, negative PAX mtime, negative base-256 mtime
    {
        memset(craft, 0, sizeof(craft));
        // Block 0: PAX 'g' setting uid=5555 and mtime=-1.5 (negative -> clamped to 0)
        const char *g_rec = "12 uid=5555\n14 mtime=-1.5\n";
        const size_t g_len = strlen(g_rec);
        memcpy(craft, "PaxHeaders/g", 12);
        snprintf((char *)(craft + 124), 12, "%011zo", g_len);
        craft[156] = 'g';
        memcpy(craft + 257, "ustar", 5); craft[263] = '0'; craft[264] = '0';
        stamp_tar_checksum(craft, 0);
        memcpy(craft + 512, g_rec, g_len);
        // Block 2 (off 1024): PAX 'x' deleting uid via empty value ("7 uid=\n")
        const char *x_rec = "7 uid=\n";
        const size_t x_len = strlen(x_rec);
        memcpy(craft + 1024, "PaxHeaders/x", 12);
        snprintf((char *)(craft + 1024 + 124), 12, "%011zo", x_len);
        craft[1024 + 156] = 'X'; // also exercise Solaris 'X' PAX alias!
        memcpy(craft + 1024 + 257, "ustar", 5); craft[1024 + 263] = '0'; craft[1024 + 264] = '0';
        stamp_tar_checksum(craft + 1024, 0);
        memcpy(craft + 1536, x_rec, x_len);
        // Block 4 (off 2048): regular file with ustar uid=77 and negative base-256 mtime
        memcpy(craft + 2048, "pax_edge.txt", 12);
        memcpy(craft + 2048 + 100, "0000644", 7);
        memcpy(craft + 2048 + 108, "0000115", 7); // 77 in octal
        memcpy(craft + 2048 + 124, "00000000000", 11);
        memset(craft + 2048 + 136, 0xFF, 12); // negative base-256 mtime -> clamped to 0!
        craft[2048 + 156] = '0';
        memcpy(craft + 2048 + 257, "ustar", 5); craft[2048 + 263] = '0'; craft[2048 + 264] = '0';
        stamp_tar_checksum(craft + 2048, 0);
        // Blocks 5-6 (off 2560..3584): 1024 zero EOA bytes
        check_i32("tar_audit/p1_6_init", rhn_tar_reader_init(&sr, 3584), 0);
        check_i32("tar_audit/p1_6_read", rhn_tar_reader_next(&sr, craft, 3584, &se), 0);
        check_u64("tar_audit/p1_6_uid_deleted", se.uid, 77ULL); // 'x' deleted 'g' uid=5555 -> falls back to ustar 77!
        check_u64("tar_audit/p1_6_neg_mtime", se.mtime, 0ULL);  // negative PAX mtime=-1.5 clamped to 0!
        check_i32("tar_audit/p1_6_eof", rhn_tar_reader_next(&sr, craft, 3584, &se), 1);
    }

    // (k) Audit P1-5 regression: GNU tar --format=gnu with 'L' (>100B path) and 'K' (>100B symlink target)
    {
        char gtmp[] = "/tmp/rhn_gnu_lk_XXXXXX";
        if (!mkdtemp(gtmp)) { fprintf(stderr, "mkdtemp failed\n"); exit(2); }
        char long_name[140];
        memset(long_name, 'z', 120);
        long_name[120] = '\0';
        char gnu_tar_file[256], gcmd[4096];
        snprintf(gnu_tar_file, sizeof(gnu_tar_file), "%s/gnu_lk.tar", gtmp);
        snprintf(gcmd, sizeof(gcmd),
                 "mkdir -p '%s/d' && printf 'gnu_ok' > '%s/d/%s' && "
                 "ln -s '%s' '%s/d/lnk' && "
                 "tar --format=gnu -C '%s' -cf '%s' d",
                 gtmp, gtmp, long_name, long_name, gtmp, gtmp, gnu_tar_file);
        check_i32("tar_audit/p1_5_create", system(gcmd), 0);
        size_t glk_len = read_file_all(gnu_tar_file, archive, 131072);
        TarReader lr;
        check_i32("tar_audit/p1_5_init", rhn_tar_reader_init(&lr, glk_len), 0);
        int saw_long_file = 0, saw_long_link = 0;
        for (;;) {
            TarEntry le;
            int32_t rc = rhn_tar_reader_next(&lr, archive, glk_len, &le);
            if (rc == 1) break;
            check_i32("tar_audit/p1_5_next", rc, 0);
            check_i32("tar_audit/p1_5_valid", rhn_tar_validate_entry_paths(archive, glk_len, &le), 0);
            size_t plen = 0;
            check_i32("tar_audit/p1_5_path", rhn_tar_entry_full_path(archive, glk_len, &le, path_buf, sizeof(path_buf), &plen), 0);
            if (le.typeflag == '0' && plen == 122) {
                check_u64("tar_audit/p1_5_fsize", le.size, 6ULL);
                check_bytes("tar_audit/p1_5_fdata", archive + le.data_offset, (const uint8_t *)"gnu_ok", 6);
                saw_long_file = 1;
            } else if (le.typeflag == '2') {
                check_u32("tar_audit/p1_5_has_lk", le.has_pax_linkpath, 1u);
                check_u32("tar_audit/p1_5_lk_len", le.pax_linkpath_len, 120u);
                saw_long_link = 1;
            }
        }
        check_i32("tar_audit/p1_5_saw_file", saw_long_file, 1);
        check_i32("tar_audit/p1_5_saw_link", saw_long_link, 1);
        snprintf(gcmd, sizeof(gcmd), "rm -rf '%s'", gtmp);
        check_i32("tar_audit/p1_5_rm", system(gcmd), 0);
    }

    // (l) Checked-export wrapper
    int32_t chk_rc = -99;
    rhenium_checked_status_t cst = rhn_tar_validate_path_checked((const uint8_t *)"../etc/passwd", 13, &chk_rc);
    check_i32("tar/checked_st", (int32_t)cst, (int32_t)RHENIUM_CHECKED_OK);
    check_i32("tar/checked_rc", chk_rc, -8);

    free(archive);
}

int main(void) {
    test_gzip();
    test_tar();
    printf("PASS: archive suite (%u checks passed across Gzip RFC 1952 & POSIX ustar/PAX Tar)\n", g_checks);
    return 0;
}
