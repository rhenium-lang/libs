// Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
#define _POSIX_C_SOURCE 199309L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "chacha20_poly1305.h"
#include "sha256.h"
#include "blake3.h"

#ifdef WITH_OPENSSL
#include <openssl/evp.h>
#include <openssl/hmac.h>
#endif

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da < db) ? -1 : (da > db ? 1 : 0);
}

// Minimal standalone scalar C BLAKE3 reference (single-chunk + tree) for baseline comparison.
static const uint32_t B3_IV[8] = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u
};
static inline uint32_t rotr32_c(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }
static inline uint32_t load_le32_c(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline void b3_g_c(uint32_t s[16], size_t a, size_t b, size_t c, size_t d, uint32_t mx, uint32_t my) {
    s[a] = s[a] + s[b] + mx; s[d] = rotr32_c(s[d] ^ s[a], 16);
    s[c] = s[c] + s[d];      s[b] = rotr32_c(s[b] ^ s[c], 12);
    s[a] = s[a] + s[b] + my; s[d] = rotr32_c(s[d] ^ s[a], 8);
    s[c] = s[c] + s[d];      s[b] = rotr32_c(s[b] ^ s[c], 7);
}
static void b3_compress_c(const uint32_t cv[8], const uint32_t m[16], uint64_t ctr, uint32_t blen, uint32_t flags, uint32_t out[16]) {
    static const uint8_t perm[7][16] = {
        {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15},
        {2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8},
        {3,4,10,12,13,2,7,14,6,5,9,0,11,15,8,1},
        {10,7,12,9,14,3,13,15,4,0,11,2,5,8,1,6},
        {12,13,9,11,15,10,14,8,7,2,5,3,0,1,6,4},
        {9,14,11,5,8,12,15,1,13,3,0,10,2,6,4,7},
        {11,15,5,0,1,9,8,6,14,10,2,12,3,4,7,13},
    };
    uint32_t s[16] = {
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        B3_IV[0], B3_IV[1], B3_IV[2], B3_IV[3],
        (uint32_t)ctr, (uint32_t)(ctr >> 32), blen, flags
    };
    for (int r = 0; r < 7; r++) {
        const uint8_t *p = perm[r];
        b3_g_c(s,0,4,8,12,m[p[0]],m[p[1]]);   b3_g_c(s,1,5,9,13,m[p[2]],m[p[3]]);
        b3_g_c(s,2,6,10,14,m[p[4]],m[p[5]]);  b3_g_c(s,3,7,11,15,m[p[6]],m[p[7]]);
        b3_g_c(s,0,5,10,15,m[p[8]],m[p[9]]);  b3_g_c(s,1,6,11,12,m[p[10]],m[p[11]]);
        b3_g_c(s,2,7,8,13,m[p[12]],m[p[13]]); b3_g_c(s,3,4,9,14,m[p[14]],m[p[15]]);
    }
    for (int i = 0; i < 8; i++) { out[i] = s[i] ^ s[i + 8]; out[i + 8] = s[i + 8] ^ cv[i]; }
}
static void b3_scalar_c_hash(const uint8_t *in, size_t len, uint8_t out[32]) {
    uint32_t stack[54][8];
    size_t sp = 0;
    uint64_t chunk_ctr = 0;
    size_t pos = 0;
    while (len - pos > 1024) {
        uint32_t cv[8];
        memcpy(cv, B3_IV, sizeof(cv));
        for (size_t b = 0; b < 16; b++) {
            uint32_t m[16], o[16];
            for (size_t i = 0; i < 16; i++) m[i] = load_le32_c(in + pos + b * 64 + i * 4);
            uint32_t fl = (b == 0 ? 1u : 0u) | (b == 15 ? 2u : 0u);
            b3_compress_c(cv, m, chunk_ctr, 64, fl, o);
            memcpy(cv, o, 32);
        }
        uint64_t tc = ++chunk_ctr;
        while ((tc & 1u) == 0u) {
            uint32_t m[16], o[16];
            memcpy(m, stack[--sp], 32);
            memcpy(m + 8, cv, 32);
            b3_compress_c(B3_IV, m, 0, 64, 4u, o);
            memcpy(cv, o, 32);
            tc >>= 1;
        }
        memcpy(stack[sp++], cv, 32);
        pos += 1024;
    }
    // Final chunk
    size_t rem = len - pos;
    uint32_t cv[8];
    memcpy(cv, B3_IV, sizeof(cv));
    size_t blk = 0;
    while (rem > 64) {
        uint32_t m[16], o[16];
        for (size_t i = 0; i < 16; i++) m[i] = load_le32_c(in + pos + i * 4);
        b3_compress_c(cv, m, chunk_ctr, 64, blk == 0 ? 1u : 0u, o);
        memcpy(cv, o, 32);
        pos += 64; rem -= 64; blk++;
    }
    uint8_t tail[64] = {0};
    if (rem > 0) memcpy(tail, in + pos, rem);
    uint32_t m[16], o[16];
    for (size_t i = 0; i < 16; i++) m[i] = load_le32_c(tail + i * 4);
    uint32_t fl = 2u | (blk == 0 ? 1u : 0u) | (sp == 0 ? 8u : 0u);
    b3_compress_c(cv, m, chunk_ctr, (uint32_t)rem, fl, o);
    if (sp > 0) {
        memcpy(cv, o, 32);
        while (sp > 1) {
            memcpy(m, stack[--sp], 32);
            memcpy(m + 8, cv, 32);
            b3_compress_c(B3_IV, m, 0, 64, 4u, o);
            memcpy(cv, o, 32);
        }
        memcpy(m, stack[0], 32);
        memcpy(m + 8, cv, 32);
        b3_compress_c(B3_IV, m, 0, 64, 4u | 8u, o);
    }
    for (int i = 0; i < 8; i++) {
        out[i*4+0] = (uint8_t)(o[i]);
        out[i*4+1] = (uint8_t)(o[i] >> 8);
        out[i*4+2] = (uint8_t)(o[i] >> 16);
        out[i*4+3] = (uint8_t)(o[i] >> 24);
    }
}

static volatile uint8_t g_sink = 0;

static void bench_size(size_t sz) {
    uint8_t *pt = (uint8_t *)malloc(sz);
    uint8_t *ct = (uint8_t *)malloc(sz);
    uint8_t *dec = (uint8_t *)malloc(sz);
    uint8_t key[32], nonce[12], aad[16], tag[16], digest[32];
    for (size_t i = 0; i < sz; i++) pt[i] = (uint8_t)((i * 131 + 17) & 0xff);
    for (size_t i = 0; i < 32; i++) key[i] = (uint8_t)(i + 1);
    for (size_t i = 0; i < 12; i++) nonce[i] = (uint8_t)(i + 3);
    for (size_t i = 0; i < 16; i++) aad[i] = (uint8_t)(i + 7);

    // Choose iteration count targeting ~32 MiB per trial, 7 trials -> median.
    size_t target_bytes = (sz >= 1048576) ? (32ULL * 1048576ULL) : (16ULL * 1048576ULL);
    size_t iters = target_bytes / sz;
    if (iters < 16) iters = 16;
    const int trials = 7;
    double samples[7];

    // 1. Rhenium ChaCha20-Poly1305 seal
    for (int t = 0; t < trials; t++) {
        double t0 = now_sec();
        for (size_t k = 0; k < iters; k++) {
            nonce[0] = (uint8_t)k;
            rhn_chacha20_poly1305_seal(key, 32, nonce, 12, aad, 16, pt, sz, ct, sz, tag, 16);
            g_sink ^= tag[0];
        }
        samples[t] = ((double)sz * (double)iters) / (now_sec() - t0) / (1024.0 * 1024.0);
    }
    qsort(samples, trials, sizeof(double), cmp_double);
    double rhn_aead_seal = samples[trials / 2];

    // 2. Rhenium ChaCha20-Poly1305 open
    nonce[0] = 0;
    rhn_chacha20_poly1305_seal(key, 32, nonce, 12, aad, 16, pt, sz, ct, sz, tag, 16);
    for (int t = 0; t < trials; t++) {
        double t0 = now_sec();
        for (size_t k = 0; k < iters; k++) {
            rhn_chacha20_poly1305_open(key, 32, nonce, 12, aad, 16, ct, sz, tag, 16, dec, sz);
            g_sink ^= dec[0];
        }
        samples[t] = ((double)sz * (double)iters) / (now_sec() - t0) / (1024.0 * 1024.0);
    }
    qsort(samples, trials, sizeof(double), cmp_double);
    double rhn_aead_open = samples[trials / 2];

    // 3. Rhenium SHA-256
    for (int t = 0; t < trials; t++) {
        double t0 = now_sec();
        for (size_t k = 0; k < iters; k++) {
            rhn_sha256(pt, sz, digest, 32);
            g_sink ^= digest[0];
        }
        samples[t] = ((double)sz * (double)iters) / (now_sec() - t0) / (1024.0 * 1024.0);
    }
    qsort(samples, trials, sizeof(double), cmp_double);
    double rhn_sha = samples[trials / 2];

    // 4. Rhenium BLAKE3 hash
    for (int t = 0; t < trials; t++) {
        double t0 = now_sec();
        for (size_t k = 0; k < iters; k++) {
            rhn_blake3_hash(pt, sz, digest, 32);
            g_sink ^= digest[0];
        }
        samples[t] = ((double)sz * (double)iters) / (now_sec() - t0) / (1024.0 * 1024.0);
    }
    qsort(samples, trials, sizeof(double), cmp_double);
    double rhn_b3 = samples[trials / 2];

    // 5. Scalar C BLAKE3 reference
    size_t b3c_iters = iters / 4;
    if (b3c_iters < 4) b3c_iters = 4;
    for (int t = 0; t < trials; t++) {
        double t0 = now_sec();
        for (size_t k = 0; k < b3c_iters; k++) {
            b3_scalar_c_hash(pt, sz, digest);
            g_sink ^= digest[0];
        }
        samples[t] = ((double)sz * (double)b3c_iters) / (now_sec() - t0) / (1024.0 * 1024.0);
    }
    qsort(samples, trials, sizeof(double), cmp_double);
    double c_b3 = samples[trials / 2];

#ifdef WITH_OPENSSL
    EVP_CIPHER_CTX *ectx = EVP_CIPHER_CTX_new();
    for (int t = 0; t < trials; t++) {
        double t0 = now_sec();
        for (size_t k = 0; k < iters; k++) {
            int outl = 0, tmpl = 0;
            nonce[0] = (uint8_t)k;
            EVP_EncryptInit_ex(ectx, EVP_chacha20_poly1305(), NULL, NULL, NULL);
            EVP_CIPHER_CTX_ctrl(ectx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL);
            EVP_EncryptInit_ex(ectx, NULL, NULL, key, nonce);
            EVP_EncryptUpdate(ectx, NULL, &outl, aad, 16);
            EVP_EncryptUpdate(ectx, ct, &outl, pt, (int)sz);
            EVP_EncryptFinal_ex(ectx, ct + outl, &tmpl);
            EVP_CIPHER_CTX_ctrl(ectx, EVP_CTRL_AEAD_GET_TAG, 16, tag);
            g_sink ^= tag[0];
        }
        samples[t] = ((double)sz * (double)iters) / (now_sec() - t0) / (1024.0 * 1024.0);
    }
    qsort(samples, trials, sizeof(double), cmp_double);
    double ossl_aead_seal = samples[trials / 2];
    EVP_CIPHER_CTX_free(ectx);

    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    const EVP_MD *md = EVP_sha256();
    for (int t = 0; t < trials; t++) {
        double t0 = now_sec();
        for (size_t k = 0; k < iters; k++) {
            unsigned int olen = 0;
            EVP_DigestInit_ex(mctx, md, NULL);
            EVP_DigestUpdate(mctx, pt, sz);
            EVP_DigestFinal_ex(mctx, digest, &olen);
            g_sink ^= digest[0];
        }
        samples[t] = ((double)sz * (double)iters) / (now_sec() - t0) / (1024.0 * 1024.0);
    }
    qsort(samples, trials, sizeof(double), cmp_double);
    double ossl_sha = samples[trials / 2];
    EVP_MD_CTX_free(mctx);

    printf("| %8zu B | %8.1f | %8.1f | %8.1f (%4.2fx) | %8.1f | %8.1f (%4.2fx) | %8.1f | %8.1f (%4.2fx) |\n",
           sz, rhn_aead_seal, rhn_aead_open, ossl_aead_seal, rhn_aead_seal / ossl_aead_seal,
           rhn_sha, ossl_sha, rhn_sha / ossl_sha,
           rhn_b3, c_b3, rhn_b3 / c_b3);
#else
    printf("| %8zu B | %8.1f | %8.1f | %8.1f | %8.1f | %8.1f (%4.2fx) |\n",
           sz, rhn_aead_seal, rhn_aead_open, rhn_sha, rhn_b3, c_b3, rhn_b3 / c_b3);
#endif

    free(pt); free(ct); free(dec);
}

int main(void) {
#ifdef WITH_OPENSSL
    printf("| Size       | Rhn Seal | Rhn Open | OpenSSL Seal    | Rhn SHA2 | OpenSSL SHA2    | Rhn B3   | C-Scalar B3     |\n");
    printf("|------------|----------|----------|-----------------|----------|-----------------|----------|-----------------|\n");
#else
    printf("| Size       | Rhn Seal | Rhn Open | Rhn SHA2 | Rhn B3   | C-Scalar B3     |\n");
    printf("|------------|----------|----------|----------|----------|-----------------|\n");
#endif
    const size_t sizes[] = { 64, 1024, 16384, 65536, 1048576 };
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        bench_size(sizes[i]);
    }
    return 0;
}
