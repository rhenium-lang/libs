/*
 * Copyright (c) 2026-2027 Stanislav Pidhorskyi and Rhenium contributors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Comprehensive C ABI unit, adversarial, --checked-exports, and reference-model
 * differential fuzzing suite for all 5 Rhenium collections modules:
 *   - collections.ring   (ByteRing, U64Ring)
 *   - collections.bitset (BitSet)
 *   - collections.bloom  (Bloom filter + estimators)
 *   - collections.heap   (U64Heap, KvHeap min & max)
 *   - collections.lru    (Intrusive LruCache)
 */

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bitset.h"
#include "bloom.h"
#include "heap.h"
#include "lru.h"
#include "ring.h"

#define ERR_OK 0
#define ERR_INVALID_ARG (-1)
#define ERR_INVALID_STATE (-2)
#define ERR_EMPTY (-3)
#define ERR_FULL (-4)
#define ERR_NOT_FOUND (-5)
#define ERR_CAPACITY_TOO_LARGE (-6)

#define HEAP_MIN 0u
#define HEAP_MAX 1u

#define MAX_BYTE_RING_CAP 268435456u
#define MAX_U64_RING_CAP 33554432u
#define MAX_BITSET_BITS 268435456u
#define MAX_BLOOM_BITS 268435456u
#define MAX_BLOOM_HASHES 32u
#define MAX_HEAP_CAP 33554432u
#define MAX_LRU_CAP 1048576u

static uint64_t g_checks = 0;

#define CHECK(cond)                                                               \
    do {                                                                          \
        g_checks++;                                                               \
        if (!(cond)) {                                                            \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);     \
            exit(1);                                                              \
        }                                                                         \
    } while (0)

/* Deterministic SplitMix64 PRNG for reproducible fuzzing. */
static uint64_t rng_next(uint64_t* state) {
    uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

/* =========================================================================
 * 1. Ring Buffer Tests + Differential Fuzzing (ByteRing & U64Ring)
 * ========================================================================= */

static void fuzz_byte_ring_cap(size_t cap, uint64_t seed) {
    uint8_t* buf = (uint8_t*)calloc(cap, 1);
    uint8_t* ref = (uint8_t*)calloc(cap, 1);
    uint8_t* scratch = (uint8_t*)calloc(cap + 16, 1);
    uint8_t* got = (uint8_t*)calloc(cap + 16, 1);
    CHECK(buf && ref && scratch && got);

    ByteRing r;
    CHECK(rhn_byte_ring_init(&r, cap) == ERR_OK);
    CHECK(rhn_byte_ring_len(&r) == 0);
    CHECK(rhn_byte_ring_free(&r) == cap);

    size_t ref_len = 0;
    uint64_t st = seed;

    for (int step = 0; step < 1200; step++) {
        uint64_t op = rng_next(&st) % 10;
        if (op == 0) {
            /* push */
            uint8_t v = (uint8_t)(rng_next(&st) & 0xffu);
            int32_t rc = rhn_byte_ring_push(&r, buf, cap, v);
            if (ref_len == cap) {
                CHECK(rc == ERR_FULL);
            } else {
                CHECK(rc == ERR_OK);
                ref[ref_len++] = v;
            }
        } else if (op == 1) {
            /* pop */
            uint8_t v = 0xAA;
            int32_t rc = rhn_byte_ring_pop(&r, buf, cap, &v);
            if (ref_len == 0) {
                CHECK(rc == ERR_EMPTY);
            } else {
                CHECK(rc == ERR_OK);
                CHECK(v == ref[0]);
                memmove(ref, ref + 1, ref_len - 1);
                ref_len--;
            }
        } else if (op == 2) {
            /* peek_at */
            size_t idx = (size_t)(rng_next(&st) % (cap + 2));
            uint8_t v = 0xBB;
            int32_t rc = rhn_byte_ring_peek_at(&r, buf, cap, idx, &v);
            if (idx >= ref_len) {
                CHECK(rc == ERR_INVALID_ARG);
            } else {
                CHECK(rc == ERR_OK);
                CHECK(v == ref[idx]);
            }
        } else if (op == 3 || op == 4) {
            /* bulk write */
            size_t n = (size_t)(rng_next(&st) % (cap + 8));
            for (size_t i = 0; i < n; i++) {
                scratch[i] = (uint8_t)(rng_next(&st) & 0xffu);
            }
            size_t written = 99999;
            CHECK(rhn_byte_ring_write(&r, buf, cap, scratch, n, &written) == ERR_OK);
            size_t expect = cap - ref_len;
            if (n < expect) expect = n;
            CHECK(written == expect);
            if (expect > 0) {
                memcpy(ref + ref_len, scratch, expect);
                ref_len += expect;
            }
        } else if (op == 5 || op == 6) {
            /* bulk read */
            size_t n = (size_t)(rng_next(&st) % (cap + 8));
            memset(got, 0xCC, cap + 16);
            size_t nread = 99999;
            CHECK(rhn_byte_ring_read(&r, buf, cap, got, n, &nread) == ERR_OK);
            size_t expect = ref_len < n ? ref_len : n;
            CHECK(nread == expect);
            if (expect > 0) {
                CHECK(memcmp(got, ref, expect) == 0);
                memmove(ref, ref + expect, ref_len - expect);
                ref_len -= expect;
            }
        } else if (op == 7) {
            /* bulk peek */
            size_t n = (size_t)(rng_next(&st) % (cap + 8));
            memset(got, 0xDD, cap + 16);
            size_t npeek = 99999;
            CHECK(rhn_byte_ring_peek(&r, buf, cap, got, n, &npeek) == ERR_OK);
            size_t expect = ref_len < n ? ref_len : n;
            CHECK(npeek == expect);
            if (expect > 0) {
                CHECK(memcmp(got, ref, expect) == 0);
            }
        } else if (op == 8) {
            /* skip */
            size_t n = (size_t)(rng_next(&st) % (cap + 8));
            size_t skipped = 99999;
            CHECK(rhn_byte_ring_skip(&r, buf, cap, n, &skipped) == ERR_OK);
            size_t expect = ref_len < n ? ref_len : n;
            CHECK(skipped == expect);
            if (expect > 0) {
                memmove(ref, ref + expect, ref_len - expect);
                ref_len -= expect;
            }
        } else {
            /* occasional clear */
            if ((rng_next(&st) % 25) == 0) {
                CHECK(rhn_byte_ring_clear(&r, buf, cap) == ERR_OK);
                ref_len = 0;
            }
        }

        CHECK(rhn_byte_ring_len(&r) == ref_len);
        CHECK(rhn_byte_ring_free(&r) == cap - ref_len);
        /* Verify full peek matches reference on every 16th step */
        if ((step & 15) == 0 && ref_len > 0) {
            size_t npeek = 0;
            CHECK(rhn_byte_ring_peek(&r, buf, cap, got, cap, &npeek) == ERR_OK);
            CHECK(npeek == ref_len);
            CHECK(memcmp(got, ref, ref_len) == 0);
        }
    }

    free(buf);
    free(ref);
    free(scratch);
    free(got);
}

static void fuzz_u64_ring_cap(size_t cap, uint64_t seed) {
    uint64_t* buf = (uint64_t*)calloc(cap, sizeof(uint64_t));
    uint64_t* ref = (uint64_t*)calloc(cap, sizeof(uint64_t));
    uint64_t* scratch = (uint64_t*)calloc(cap + 8, sizeof(uint64_t));
    uint64_t* got = (uint64_t*)calloc(cap + 8, sizeof(uint64_t));
    CHECK(buf && ref && scratch && got);

    U64Ring r;
    CHECK(rhn_u64_ring_init(&r, cap) == ERR_OK);

    size_t ref_len = 0;
    uint64_t st = seed;

    for (int step = 0; step < 1000; step++) {
        uint64_t op = rng_next(&st) % 9;
        if (op == 0) {
            uint64_t v = rng_next(&st);
            int32_t rc = rhn_u64_ring_push(&r, buf, cap, v);
            if (ref_len == cap) {
                CHECK(rc == ERR_FULL);
            } else {
                CHECK(rc == ERR_OK);
                ref[ref_len++] = v;
            }
        } else if (op == 1) {
            uint64_t v = 0;
            int32_t rc = rhn_u64_ring_pop(&r, buf, cap, &v);
            if (ref_len == 0) {
                CHECK(rc == ERR_EMPTY);
            } else {
                CHECK(rc == ERR_OK);
                CHECK(v == ref[0]);
                memmove(ref, ref + 1, (ref_len - 1) * sizeof(uint64_t));
                ref_len--;
            }
        } else if (op == 2) {
            size_t idx = (size_t)(rng_next(&st) % (cap + 2));
            uint64_t v = 0;
            int32_t rc = rhn_u64_ring_peek_at(&r, buf, cap, idx, &v);
            if (idx >= ref_len) {
                CHECK(rc == ERR_INVALID_ARG);
            } else {
                CHECK(rc == ERR_OK);
                CHECK(v == ref[idx]);
            }
        } else if (op == 3 || op == 4) {
            size_t n = (size_t)(rng_next(&st) % (cap + 6));
            for (size_t i = 0; i < n; i++) scratch[i] = rng_next(&st);
            size_t written = 0;
            CHECK(rhn_u64_ring_write(&r, buf, cap, scratch, n, &written) == ERR_OK);
            size_t expect = cap - ref_len;
            if (n < expect) expect = n;
            CHECK(written == expect);
            if (expect > 0) {
                memcpy(ref + ref_len, scratch, expect * sizeof(uint64_t));
                ref_len += expect;
            }
        } else if (op == 5 || op == 6) {
            size_t n = (size_t)(rng_next(&st) % (cap + 6));
            size_t nread = 0;
            CHECK(rhn_u64_ring_read(&r, buf, cap, got, n, &nread) == ERR_OK);
            size_t expect = ref_len < n ? ref_len : n;
            CHECK(nread == expect);
            if (expect > 0) {
                CHECK(memcmp(got, ref, expect * sizeof(uint64_t)) == 0);
                memmove(ref, ref + expect, (ref_len - expect) * sizeof(uint64_t));
                ref_len -= expect;
            }
        } else if (op == 7) {
            size_t n = (size_t)(rng_next(&st) % (cap + 6));
            size_t npeek = 0;
            CHECK(rhn_u64_ring_peek(&r, buf, cap, got, n, &npeek) == ERR_OK);
            size_t expect = ref_len < n ? ref_len : n;
            CHECK(npeek == expect);
            if (expect > 0) {
                CHECK(memcmp(got, ref, expect * sizeof(uint64_t)) == 0);
            }
        } else {
            size_t n = (size_t)(rng_next(&st) % (cap + 6));
            size_t skipped = 0;
            CHECK(rhn_u64_ring_skip(&r, buf, cap, n, &skipped) == ERR_OK);
            size_t expect = ref_len < n ? ref_len : n;
            CHECK(skipped == expect);
            if (expect > 0) {
                memmove(ref, ref + expect, (ref_len - expect) * sizeof(uint64_t));
                ref_len -= expect;
            }
        }

        CHECK(rhn_u64_ring_len(&r) == ref_len);
        CHECK(rhn_u64_ring_free(&r) == cap - ref_len);
    }

    free(buf);
    free(ref);
    free(scratch);
    free(got);
}

static void test_ring(void) {
    ByteRing br;
    U64Ring ur;
    uint8_t bbuf[16];
    uint64_t ubuf[16];

    /* Invalid capacities */
    CHECK(rhn_byte_ring_init(&br, 0) == ERR_INVALID_ARG);
    CHECK(rhn_byte_ring_init(&br, (size_t)MAX_BYTE_RING_CAP + 1) == ERR_CAPACITY_TOO_LARGE);
    CHECK(rhn_u64_ring_init(&ur, 0) == ERR_INVALID_ARG);
    CHECK(rhn_u64_ring_init(&ur, (size_t)MAX_U64_RING_CAP + 1) == ERR_CAPACITY_TOO_LARGE);

    /* Uninitialized / corrupted state rejection */
    memset(&br, 0, sizeof(br));
    CHECK(rhn_byte_ring_len(&br) == 0);
    CHECK(rhn_byte_ring_free(&br) == 0);
    CHECK(rhn_byte_ring_push(&br, bbuf, 16, 1) == ERR_INVALID_STATE);

    CHECK(rhn_byte_ring_init(&br, 8) == ERR_OK);
    CHECK(br.is_pow2 == 1u && br.mask == 7u);
    CHECK(rhn_byte_ring_push(&br, bbuf, 7, 1) == ERR_INVALID_STATE); /* buf too small */
    br.head = 9; /* corrupt head >= cap */
    CHECK(rhn_byte_ring_push(&br, bbuf, 8, 1) == ERR_INVALID_STATE);
    CHECK(rhn_byte_ring_init(&br, 8) == ERR_OK);
    br.tail = 3; /* corrupt head/tail/count relation (count=0 but head!=tail) */
    CHECK(rhn_byte_ring_push(&br, bbuf, 8, 1) == ERR_INVALID_STATE);

    /* Non-power-of-2 metadata check */
    CHECK(rhn_byte_ring_init(&br, 7) == ERR_OK);
    CHECK(br.is_pow2 == 0u && br.mask == 0u);

    /* Explicit wrap-around bulk write + read for SIMD/scalar boundary (len >= 16) */
    uint8_t big_buf[37];
    uint8_t in32[32], out32[32];
    for (int i = 0; i < 32; i++) in32[i] = (uint8_t)(i * 7 + 3);
    CHECK(rhn_byte_ring_init(&br, 37) == ERR_OK);
    size_t w = 0, rd = 0, sk = 0;
    CHECK(rhn_byte_ring_write(&br, big_buf, 37, in32, 25, &w) == ERR_OK && w == 25);
    CHECK(rhn_byte_ring_skip(&br, big_buf, 37, 20, &sk) == ERR_OK && sk == 20);
    /* Now head=20, tail=25, count=5; writing 32 wraps across end! */
    CHECK(rhn_byte_ring_write(&br, big_buf, 37, in32, 32, &w) == ERR_OK && w == 32);
    CHECK(rhn_byte_ring_len(&br) == 37);
    CHECK(rhn_byte_ring_read(&br, big_buf, 37, out32, 5, &rd) == ERR_OK && rd == 5);
    CHECK(memcmp(out32, in32 + 20, 5) == 0);
    CHECK(rhn_byte_ring_read(&br, big_buf, 37, out32, 32, &rd) == ERR_OK && rd == 32);
    CHECK(memcmp(out32, in32, 32) == 0);
    CHECK(rhn_byte_ring_len(&br) == 0);

    /* Corrupt U64Ring checks + explicit rhn_u64_ring_clear & L2 metadata validation */
    CHECK(rhn_u64_ring_init(&ur, 8) == ERR_OK);
    CHECK(rhn_u64_ring_push(&ur, ubuf, 8, 999) == ERR_OK);
    CHECK(rhn_u64_ring_len(&ur) == 1 && rhn_u64_ring_free(&ur) == 7);
    CHECK(rhn_u64_ring_clear(&ur, ubuf, 8) == ERR_OK);
    CHECK(rhn_u64_ring_len(&ur) == 0 && rhn_u64_ring_free(&ur) == 8);
    CHECK(rhn_u64_ring_push(&ur, ubuf, 4, 42) == ERR_INVALID_STATE);
    CHECK(rhn_u64_ring_push(&ur, ubuf, 16, 42) == ERR_INVALID_STATE); /* buf larger than cap rejected */
    /* Corrupt tail breaks head/tail/count modular invariant -> len & free must return 0 */
    ur.tail = 3;
    CHECK(rhn_u64_ring_len(&ur) == 0 && rhn_u64_ring_free(&ur) == 0);
    ur.tail = 0;
    ur.magic ^= 1u;
    CHECK(rhn_u64_ring_push(&ur, ubuf, 8, 42) == ERR_INVALID_STATE);
    /* Verify out param zeroed on error */
    uint64_t out_u64 = 0xdeadbeefULL;
    CHECK(rhn_u64_ring_pop(&ur, ubuf, 8, &out_u64) == ERR_INVALID_STATE && out_u64 == 0);
    /* Same L2 check on ByteRing */
    CHECK(rhn_byte_ring_init(&br, 8) == ERR_OK);
    CHECK(rhn_byte_ring_push(&br, bbuf, 8, 7) == ERR_OK);
    br.mask = 3; /* invalid pow2 mask */
    CHECK(rhn_byte_ring_len(&br) == 0 && rhn_byte_ring_free(&br) == 0);

    /* Differential fuzz across pow2 and arbitrary capacities */
    const size_t caps[] = {1, 2, 3, 5, 7, 16, 37, 64};
    for (size_t i = 0; i < sizeof(caps) / sizeof(caps[0]); i++) {
        fuzz_byte_ring_cap(caps[i], 0x11110000ULL + i);
        fuzz_u64_ring_cap(caps[i], 0x22220000ULL + i);
    }
    printf("PASS: collections.ring (unit + wrap-around + differential fuzz)\n");
}

/* =========================================================================
 * 2. BitSet Tests + Differential Fuzzing
 * ========================================================================= */

static void fuzz_bitset_size(size_t num_bits, uint64_t seed) {
    size_t nwords = rhn_bitset_words_for_bits(num_bits);
    CHECK(nwords >= 1);
    uint64_t* a = (uint64_t*)calloc(nwords, sizeof(uint64_t));
    uint64_t* b = (uint64_t*)calloc(nwords, sizeof(uint64_t));
    uint64_t* dst = (uint64_t*)calloc(nwords, sizeof(uint64_t));
    uint8_t* ref_a = (uint8_t*)calloc(num_bits, 1);
    uint8_t* ref_b = (uint8_t*)calloc(num_bits, 1);
    CHECK(a && b && dst && ref_a && ref_b);

    /* Deliberately inject dirty padding bits in last word of a and b! */
    uint64_t dirty_mask = (num_bits & 63u) ? (~0ULL << (num_bits & 63u)) : 0ULL;
    a[nwords - 1] = dirty_mask;
    b[nwords - 1] = dirty_mask;

    uint64_t st = seed;
    for (int step = 0; step < 500; step++) {
        /* Occasionally re-dirty padding bits to ensure ALL ops mask them properly */
        if ((step & 7) == 0) {
            a[nwords - 1] |= dirty_mask;
            b[nwords - 1] |= dirty_mask;
        }
        uint64_t op = rng_next(&st) % 14;
        size_t idx = (size_t)(rng_next(&st) % num_bits);
        if (op == 0) {
            CHECK(rhn_bitset_set(a, nwords, num_bits, idx) == ERR_OK);
            ref_a[idx] = 1;
        } else if (op == 1) {
            CHECK(rhn_bitset_clear(a, nwords, num_bits, idx) == ERR_OK);
            ref_a[idx] = 0;
        } else if (op == 2) {
            CHECK(rhn_bitset_flip(a, nwords, num_bits, idx) == ERR_OK);
            ref_a[idx] ^= 1;
        } else if (op == 3) {
            CHECK(rhn_bitset_set(b, nwords, num_bits, idx) == ERR_OK);
            ref_b[idx] = 1;
        } else if (op == 4) {
            CHECK(rhn_bitset_flip(b, nwords, num_bits, idx) == ERR_OK);
            ref_b[idx] ^= 1;
        } else if (op == 5) {
            CHECK(rhn_bitset_not(a, nwords, num_bits) == ERR_OK);
            CHECK((a[nwords - 1] & dirty_mask) == 0);
            for (size_t i = 0; i < num_bits; i++) ref_a[i] ^= 1;
        } else if (op == 6) {
            dst[nwords - 1] = ~0ULL;
            CHECK(rhn_bitset_and(dst, nwords, a, nwords, b, nwords, num_bits) == ERR_OK);
            CHECK((dst[nwords - 1] & dirty_mask) == 0);
            for (size_t i = 0; i < num_bits; i++) {
                uint8_t bit = 9;
                CHECK(rhn_bitset_test(dst, nwords, num_bits, i, &bit) == ERR_OK);
                CHECK(bit == (ref_a[i] & ref_b[i]));
            }
        } else if (op == 7) {
            dst[nwords - 1] = ~0ULL;
            CHECK(rhn_bitset_or(dst, nwords, a, nwords, b, nwords, num_bits) == ERR_OK);
            CHECK((dst[nwords - 1] & dirty_mask) == 0);
            for (size_t i = 0; i < num_bits; i++) {
                uint8_t bit = 9;
                CHECK(rhn_bitset_test(dst, nwords, num_bits, i, &bit) == ERR_OK);
                CHECK(bit == (ref_a[i] | ref_b[i]));
            }
        } else if (op == 8) {
            dst[nwords - 1] = ~0ULL;
            CHECK(rhn_bitset_xor(dst, nwords, a, nwords, b, nwords, num_bits) == ERR_OK);
            CHECK((dst[nwords - 1] & dirty_mask) == 0);
            for (size_t i = 0; i < num_bits; i++) {
                uint8_t bit = 9;
                CHECK(rhn_bitset_test(dst, nwords, num_bits, i, &bit) == ERR_OK);
                CHECK(bit == (ref_a[i] ^ ref_b[i]));
            }
        } else if (op == 9) {
            CHECK(rhn_bitset_and_assign(a, nwords, b, nwords, num_bits) == ERR_OK);
            CHECK((a[nwords - 1] & dirty_mask) == 0);
            for (size_t i = 0; i < num_bits; i++) ref_a[i] &= ref_b[i];
        } else if (op == 10) {
            CHECK(rhn_bitset_or_assign(a, nwords, b, nwords, num_bits) == ERR_OK);
            CHECK((a[nwords - 1] & dirty_mask) == 0);
            for (size_t i = 0; i < num_bits; i++) ref_a[i] |= ref_b[i];
        } else if (op == 11) {
            CHECK(rhn_bitset_xor_assign(a, nwords, b, nwords, num_bits) == ERR_OK);
            CHECK((a[nwords - 1] & dirty_mask) == 0);
            for (size_t i = 0; i < num_bits; i++) ref_a[i] ^= ref_b[i];
        } else if (op == 12) {
            if ((rng_next(&st) & 15) == 0) {
                CHECK(rhn_bitset_clear_all(a, nwords, num_bits) == ERR_OK);
                CHECK((a[nwords - 1] & dirty_mask) == 0);
                memset(ref_a, 0, num_bits);
            }
        } else {
            if ((rng_next(&st) & 15) == 0) {
                CHECK(rhn_bitset_set_all(a, nwords, num_bits) == ERR_OK);
                CHECK((a[nwords - 1] & dirty_mask) == 0);
                memset(ref_a, 1, num_bits);
            }
        }

        /* Verify test, popcount, equals, find_first/next_set, find_first/next_zero */
        uint8_t bit = 9;
        CHECK(rhn_bitset_test(a, nwords, num_bits, idx, &bit) == ERR_OK);
        CHECK(bit == ref_a[idx]);

        size_t expect_pop = 0;
        uint8_t expect_eq = 1;
        for (size_t i = 0; i < num_bits; i++) {
            expect_pop += ref_a[i];
            if (ref_a[i] != ref_b[i]) expect_eq = 0;
        }
        size_t got_pop = 99999;
        CHECK(rhn_bitset_popcount(a, nwords, num_bits, &got_pop) == ERR_OK);
        CHECK(got_pop == expect_pop);

        uint8_t got_eq = 9;
        CHECK(rhn_bitset_equals(a, nwords, b, nwords, num_bits, &got_eq) == ERR_OK);
        CHECK(got_eq == expect_eq);

        /* find_first_set & find_next_set */
        size_t found = 0;
        int32_t rc = rhn_bitset_find_first_set(a, nwords, num_bits, &found);
        size_t expect_first_set = num_bits;
        for (size_t i = 0; i < num_bits; i++) {
            if (ref_a[i]) { expect_first_set = i; break; }
        }
        if (expect_first_set == num_bits) {
            CHECK(rc == ERR_NOT_FOUND);
        } else {
            CHECK(rc == ERR_OK && found == expect_first_set);
        }

        size_t from = (size_t)(rng_next(&st) % (num_bits + 2));
        rc = rhn_bitset_find_next_set(a, nwords, num_bits, from, &found);
        size_t expect_next_set = num_bits;
        for (size_t i = from; i < num_bits; i++) {
            if (ref_a[i]) { expect_next_set = i; break; }
        }
        if (expect_next_set == num_bits) {
            CHECK(rc == ERR_NOT_FOUND);
        } else {
            CHECK(rc == ERR_OK && found == expect_next_set);
        }

        /* find_first_zero & find_next_zero */
        rc = rhn_bitset_find_first_zero(a, nwords, num_bits, &found);
        size_t expect_first_zero = num_bits;
        for (size_t i = 0; i < num_bits; i++) {
            if (!ref_a[i]) { expect_first_zero = i; break; }
        }
        if (expect_first_zero == num_bits) {
            CHECK(rc == ERR_NOT_FOUND);
        } else {
            CHECK(rc == ERR_OK && found == expect_first_zero);
        }

        rc = rhn_bitset_find_next_zero(a, nwords, num_bits, from, &found);
        size_t expect_next_zero = num_bits;
        for (size_t i = from; i < num_bits; i++) {
            if (!ref_a[i]) { expect_next_zero = i; break; }
        }
        if (expect_next_zero == num_bits) {
            CHECK(rc == ERR_NOT_FOUND);
        } else {
            CHECK(rc == ERR_OK && found == expect_next_zero);
        }
    }

    free(a);
    free(b);
    free(dst);
    free(ref_a);
    free(ref_b);
}

static void test_bitset(void) {
    CHECK(rhn_bitset_words_for_bits(0) == 0);
    CHECK(rhn_bitset_words_for_bits(1) == 1);
    CHECK(rhn_bitset_words_for_bits(64) == 1);
    CHECK(rhn_bitset_words_for_bits(65) == 2);
    CHECK(rhn_bitset_words_for_bits(MAX_BITSET_BITS) == 4194304);
    CHECK(rhn_bitset_words_for_bits((size_t)MAX_BITSET_BITS + 1) == 0);

    /* num_bits == 0 edge cases */
    uint64_t dummy = 0xdeadbeefULL;
    size_t cnt = 99;
    uint8_t eq = 0;
    CHECK(rhn_bitset_clear_all(&dummy, 1, 0) == ERR_OK);
    CHECK(rhn_bitset_set_all(&dummy, 1, 0) == ERR_OK);
    CHECK(rhn_bitset_popcount(&dummy, 1, 0, &cnt) == ERR_OK && cnt == 0);
    CHECK(rhn_bitset_equals(&dummy, 1, &dummy, 1, 0, &eq) == ERR_OK && eq == 1);
    CHECK(rhn_bitset_find_first_set(&dummy, 1, 0, &cnt) == ERR_NOT_FOUND);
    CHECK(rhn_bitset_find_first_zero(&dummy, 1, 0, &cnt) == ERR_NOT_FOUND);
    CHECK(rhn_bitset_set(&dummy, 1, 0, 0) == ERR_INVALID_ARG);

    /* Out-of-bounds, SIZE_MAX, out-zeroing, & too-small buffer checks */
    uint64_t w[2] = {0, 0};
    eq = 77;
    CHECK(rhn_bitset_set(w, 1, 65, 0) == ERR_INVALID_ARG);
    CHECK(rhn_bitset_set(w, 2, 65, 65) == ERR_INVALID_ARG);
    CHECK(rhn_bitset_clear(w, 2, 65, 65) == ERR_INVALID_ARG);
    CHECK(rhn_bitset_flip(w, 2, 65, 65) == ERR_INVALID_ARG);
    CHECK(rhn_bitset_test(w, 2, 65, 65, &eq) == ERR_INVALID_ARG && eq == 0);
    CHECK(rhn_bitset_set(w, 2, (size_t)MAX_BITSET_BITS + 1, 0) == ERR_CAPACITY_TOO_LARGE);
    cnt = 1234;
    CHECK(rhn_bitset_find_next_set(w, 2, 65, SIZE_MAX, &cnt) == ERR_NOT_FOUND && cnt == 0);
    cnt = 1234;
    CHECK(rhn_bitset_find_next_zero(w, 2, 65, SIZE_MAX, &cnt) == ERR_NOT_FOUND && cnt == 0);

    const size_t sizes[] = {1, 2, 13, 63, 64, 65, 127, 128, 129, 259};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        fuzz_bitset_size(sizes[i], 0x33330000ULL + i);
    }
    printf("PASS: collections.bitset (unit + dirty padding + differential fuzz)\n");
}

/* =========================================================================
 * 3. Bloom Filter Tests (Zero False Negatives + Estimator vs libm + Union)
 * ========================================================================= */

static void test_bloom(void) {
    /* Sizing & estimator validation against libm */
    CHECK(rhn_bloom_words_for_bits(0) == 0);
    CHECK(rhn_bloom_words_for_bits(1) == 1);
    CHECK(rhn_bloom_words_for_bits(64) == 1);
    CHECK(rhn_bloom_words_for_bits(65) == 2);
    CHECK(rhn_bloom_words_for_bits(MAX_BLOOM_BITS) == 4194304);
    CHECK(rhn_bloom_words_for_bits((size_t)MAX_BLOOM_BITS + 1) == 0);

    CHECK(rhn_bloom_optimal_bits(0, 0.01) == 0);
    CHECK(rhn_bloom_optimal_bits(100, 0.0) == 0);
    CHECK(rhn_bloom_optimal_bits(100, 1.0) == 0);
    CHECK(rhn_bloom_optimal_bits(100, -0.5) == 0);
    CHECK(rhn_bloom_optimal_bits(100, NAN) == 0);
    CHECK(rhn_bloom_optimal_bits(100, INFINITY) == 0);
    CHECK(rhn_bloom_optimal_bits(1000000000ULL, 0.001) == 0); /* exceeds MAX_BLOOM_BITS */
    CHECK(rhn_bloom_optimal_bits(1, 0.9) == 1);               /* monotonic ceil */

    const uint64_t test_ns[] = {10, 100, 1000, 50000};
    const double test_ps[] = {0.5, 0.1, 0.01, 0.001, 1e-6};
    for (size_t i = 0; i < 4; i++) {
        for (size_t j = 0; j < 5; j++) {
            uint64_t n = test_ns[i];
            double p = test_ps[j];
            size_t got_m = rhn_bloom_optimal_bits(n, p);
            double ref_m = ceil(-(double)n * log(p) / (log(2.0) * log(2.0)));
            CHECK(got_m > 0);
            /* Must agree within +/- 1 bit of IEEE-754 libm ceiling */
            CHECK(fabs((double)got_m - ref_m) <= 1.0);

            uint32_t got_k = rhn_bloom_optimal_hashes(got_m, n);
            double ref_kf = ((double)got_m / (double)n) * log(2.0);
            uint32_t ref_k = ref_kf <= 1.0 ? 1u : (ref_kf >= 32.0 ? 32u : (uint32_t)floor(ref_kf + 0.5));
            CHECK(got_k == ref_k);

            double got_fp = rhn_bloom_estimate_fp_rate(got_m, got_k, n);
            double ref_fp = pow(1.0 - exp(-(double)got_k * (double)n / (double)got_m), (double)got_k);
            CHECK(fabs(got_fp - ref_fp) < 1e-12);
        }
    }

    CHECK(rhn_bloom_optimal_hashes(0, 100) == 0);
    CHECK(rhn_bloom_optimal_hashes(100, 0) == 0);
    CHECK(rhn_bloom_estimate_fp_rate(0, 3, 10) == 1.0);
    CHECK(rhn_bloom_estimate_fp_rate(100, 0, 10) == 1.0);
    CHECK(rhn_bloom_estimate_fp_rate(100, 3, 0) == 0.0);

    /* Zero false negatives across varied bit sizes (including 1, 63, 64, 65, 9586) */
    const size_t bit_sizes[] = {1, 63, 64, 65, 1000, 9586};
    const uint32_t k_vals[] = {1, 3, 7, 16, 32, 7};
    for (size_t c = 0; c < 6; c++) {
        size_t m = bit_sizes[c];
        uint32_t k = k_vals[c];
        size_t nw = rhn_bloom_words_for_bits(m);
        uint64_t* words = (uint64_t*)malloc(nw * sizeof(uint64_t));
        CHECK(words != NULL);
        memset(words, 0xFF, nw * sizeof(uint64_t)); /* dirty before init */

        BloomMeta meta;
        CHECK(rhn_bloom_init(&meta, words, nw, m, k) == ERR_OK);
        size_t pc = 999;
        CHECK(rhn_bloom_popcount(&meta, words, nw, &pc) == ERR_OK && pc == 0);

        /* Insert 200 byte slices of lengths 0..64 + 200 u64 keys */
        for (uint32_t i = 0; i < 200; i++) {
            uint8_t item[64];
            size_t len = i % 65;
            for (size_t j = 0; j < len; j++) item[j] = (uint8_t)((i * 31u + j * 17u) & 0xffu);
            CHECK(rhn_bloom_insert(&meta, words, nw, item, len) == ERR_OK);
            CHECK(rhn_bloom_insert_u64(&meta, words, nw, 0xabcdef0000000000ULL + i) == ERR_OK);
        }
        /* Check zero false negatives */
        for (uint32_t i = 0; i < 200; i++) {
            uint8_t item[64];
            size_t len = i % 65;
            for (size_t j = 0; j < len; j++) item[j] = (uint8_t)((i * 31u + j * 17u) & 0xffu);
            uint8_t present = 0;
            CHECK(rhn_bloom_might_contain(&meta, words, nw, item, len, &present) == ERR_OK);
            CHECK(present == 1);
            present = 0;
            CHECK(rhn_bloom_might_contain_u64(&meta, words, nw, 0xabcdef0000000000ULL + i, &present) == ERR_OK);
            CHECK(present == 1);
        }
        CHECK(rhn_bloom_popcount(&meta, words, nw, &pc) == ERR_OK);
        CHECK(pc > 0 && pc <= m);

        /* Clear & verify empty */
        CHECK(rhn_bloom_clear(&meta, words, nw) == ERR_OK);
        CHECK(rhn_bloom_popcount(&meta, words, nw, &pc) == ERR_OK && pc == 0);
        uint8_t present = 1;
        CHECK(rhn_bloom_might_contain_u64(&meta, words, nw, 0xabcdef0000000000ULL, &present) == ERR_OK);
        CHECK(present == 0);

        free(words);
    }

    /* Empirical FP rate + union compatibility test */
    size_t m = rhn_bloom_optimal_bits(1000, 0.01);
    uint32_t k = rhn_bloom_optimal_hashes(m, 1000);
    size_t nw = rhn_bloom_words_for_bits(m);
    uint64_t* wa = (uint64_t*)calloc(nw, sizeof(uint64_t));
    uint64_t* wb = (uint64_t*)calloc(nw, sizeof(uint64_t));
    uint64_t* wc = (uint64_t*)calloc(nw, sizeof(uint64_t));
    CHECK(wa && wb && wc);

    BloomMeta ma, mb, mc;
    CHECK(rhn_bloom_init(&ma, wa, nw, m, k) == ERR_OK);
    CHECK(rhn_bloom_init(&mb, wb, nw, m, k) == ERR_OK);
    CHECK(rhn_bloom_init_seeded(&mc, wc, nw, m, k, 12345ULL, 67890ULL) == ERR_OK);

    for (uint64_t i = 0; i < 500; i++) {
        CHECK(rhn_bloom_insert_u64(&ma, wa, nw, i) == ERR_OK);
    }
    for (uint64_t i = 500; i < 1000; i++) {
        CHECK(rhn_bloom_insert_u64(&mb, wb, nw, i) == ERR_OK);
    }
    /* Incompatible seed / num_bits / num_hashes union must fail */
    CHECK(rhn_bloom_union(&ma, wa, nw, &mc, wc, nw) == ERR_INVALID_ARG);
    BloomMeta md;
    CHECK(rhn_bloom_init(&md, wc, nw, m - 1, k) == ERR_OK);
    CHECK(rhn_bloom_union(&ma, wa, nw, &md, wc, nw) == ERR_INVALID_ARG);
    CHECK(rhn_bloom_init(&md, wc, nw, m, k + 1) == ERR_OK);
    CHECK(rhn_bloom_union(&ma, wa, nw, &md, wc, nw) == ERR_INVALID_ARG);

    /* Dirty padding bits in src/dst must be masked by bloom_union */
    uint64_t bdirty = (m & 63u) ? (~0ULL << (m & 63u)) : 0ULL;
    wa[nw - 1] |= bdirty;
    wb[nw - 1] |= bdirty;
    CHECK(rhn_bloom_union(&ma, wa, nw, &mb, wb, nw) == ERR_OK);
    CHECK((wa[nw - 1] & bdirty) == 0);
    /* All 1000 items must be present */
    for (uint64_t i = 0; i < 1000; i++) {
        uint8_t present = 0;
        CHECK(rhn_bloom_might_contain_u64(&ma, wa, nw, i, &present) == ERR_OK);
        CHECK(present == 1);
    }
    /* Measure FP rate over 10,000 disjoint keys at target p = 1e-2 */
    size_t fps = 0;
    for (uint64_t i = 100000; i < 110000; i++) {
        uint8_t present = 0;
        CHECK(rhn_bloom_might_contain_u64(&ma, wa, nw, i, &present) == ERR_OK);
        fps += present;
    }
    double emp_fp = (double)fps / 10000.0;
    CHECK(emp_fp > 0.002 && emp_fp < 0.025);

    /* H1 regression tests: empirical FP rates at p = 1e-4, p = 1e-6, and small composite m=576 */
    {
        /* Case A: n = 1,000, p = 1e-4 (m ~ 19,171, k = 13) over 200,000 queries */
        size_t m4 = rhn_bloom_optimal_bits(1000, 1e-4);
        uint32_t k4 = rhn_bloom_optimal_hashes(m4, 1000);
        size_t nw4 = rhn_bloom_words_for_bits(m4);
        uint64_t* w4 = (uint64_t*)calloc(nw4, sizeof(uint64_t));
        CHECK(w4 != NULL);
        BloomMeta bm4;
        CHECK(rhn_bloom_init(&bm4, w4, nw4, m4, k4) == ERR_OK);
        for (uint64_t i = 0; i < 1000; i++) {
            CHECK(rhn_bloom_insert_u64(&bm4, w4, nw4, i) == ERR_OK);
        }
        size_t fp4 = 0;
        for (uint64_t i = 1000000; i < 1200000; i++) {
            uint8_t pr4 = 0;
            CHECK(rhn_bloom_might_contain_u64(&bm4, w4, nw4, i, &pr4) == ERR_OK);
            fp4 += pr4;
        }
        double emp_fp4 = (double)fp4 / 200000.0;
        CHECK(emp_fp4 < 3.5e-4);
        free(w4);

        /* Case B: n = 1,000, p = 1e-6 (m ~ 28,756, k = 20) over 500,000 queries */
        size_t m6 = rhn_bloom_optimal_bits(1000, 1e-6);
        uint32_t k6 = rhn_bloom_optimal_hashes(m6, 1000);
        size_t nw6 = rhn_bloom_words_for_bits(m6);
        uint64_t* w6 = (uint64_t*)calloc(nw6, sizeof(uint64_t));
        CHECK(w6 != NULL);
        BloomMeta bm6;
        CHECK(rhn_bloom_init(&bm6, w6, nw6, m6, k6) == ERR_OK);
        for (uint64_t i = 0; i < 1000; i++) {
            CHECK(rhn_bloom_insert_u64(&bm6, w6, nw6, i) == ERR_OK);
        }
        size_t fp6 = 0;
        for (uint64_t i = 2000000; i < 2500000; i++) {
            uint8_t pr6 = 0;
            CHECK(rhn_bloom_might_contain_u64(&bm6, w6, nw6, i, &pr6) == ERR_OK);
            fp6 += pr6;
        }
        double emp_fp6 = (double)fp6 / 500000.0;
        CHECK(emp_fp6 < 1.5e-5);
        free(w6);

        /* Case C: n = 20, p = 1e-6 (small composite m = 576, k = 20) over 200,000 queries */
        size_t nw_c = rhn_bloom_words_for_bits(576);
        uint64_t* w_c = (uint64_t*)calloc(nw_c, sizeof(uint64_t));
        CHECK(w_c != NULL);
        BloomMeta bm_c;
        CHECK(rhn_bloom_init(&bm_c, w_c, nw_c, 576, 20) == ERR_OK);
        for (uint64_t i = 0; i < 20; i++) {
            CHECK(rhn_bloom_insert_u64(&bm_c, w_c, nw_c, i) == ERR_OK);
        }
        size_t fp_c = 0;
        for (uint64_t i = 3000000; i < 3200000; i++) {
            uint8_t prc = 0;
            CHECK(rhn_bloom_might_contain_u64(&bm_c, w_c, nw_c, i, &prc) == ERR_OK);
            fp_c += prc;
        }
        double emp_fp_c = (double)fp_c / 200000.0;
        CHECK(emp_fp_c < 2.5e-5);
        free(w_c);
        printf("PASS: collections.bloom (zero FN + libm estimators + union + empirical FP: 1e-2=%.4f, 1e-4=%.6f, 1e-6=%.7f, m576=%.7f)\n",
               emp_fp, emp_fp4, emp_fp6, emp_fp_c);
    }

    /* Corrupted state checks */
    ma.magic ^= 1u;
    uint8_t pr = 9;
    CHECK(rhn_bloom_might_contain_u64(&ma, wa, nw, 0, &pr) == ERR_INVALID_STATE && pr == 0);
    CHECK(rhn_bloom_init(&ma, wa, nw, 0, 3) == ERR_INVALID_ARG);
    CHECK(rhn_bloom_init(&ma, wa, nw, m, 0) == ERR_INVALID_ARG);
    CHECK(rhn_bloom_init(&ma, wa, nw, m, MAX_BLOOM_HASHES + 1) == ERR_INVALID_ARG);
    CHECK(rhn_bloom_init(&ma, wa, nw, (size_t)MAX_BLOOM_BITS + 1, 3) == ERR_CAPACITY_TOO_LARGE);

    free(wa);
    free(wb);
    free(wc);
}

/* =========================================================================
 * 4. Binary Heap Tests + Differential Fuzzing (U64Heap & KvHeap Min/Max)
 * ========================================================================= */

static size_t ref_find_best_u64(const uint64_t* arr, size_t n, uint32_t kind) {
    size_t best = 0;
    for (size_t i = 1; i < n; i++) {
        if ((kind == HEAP_MIN && arr[i] < arr[best]) || (kind == HEAP_MAX && arr[i] > arr[best])) {
            best = i;
        }
    }
    return best;
}

static size_t ref_find_best_kv(const HeapEntry* arr, size_t n, uint32_t kind) {
    size_t best = 0;
    for (size_t i = 1; i < n; i++) {
        if ((kind == HEAP_MIN && arr[i].key < arr[best].key) ||
            (kind == HEAP_MAX && arr[i].key > arr[best].key)) {
            best = i;
        }
    }
    return best;
}

static void fuzz_u64_heap(size_t cap, uint32_t kind, uint64_t seed) {
    uint64_t* buf = (uint64_t*)calloc(cap, sizeof(uint64_t));
    uint64_t* ref = (uint64_t*)calloc(cap, sizeof(uint64_t));
    CHECK(buf && ref);

    U64Heap h;
    CHECK(rhn_u64_heap_init(&h, cap, kind) == ERR_OK);
    size_t ref_n = 0;
    uint64_t st = seed;

    for (int step = 0; step < 1200; step++) {
        uint64_t op = rng_next(&st) % 10;
        if (op <= 3) {
            /* push (mix of distinct and duplicate keys) */
            uint64_t v = (rng_next(&st) & 3) ? rng_next(&st) : (rng_next(&st) % 16);
            int32_t rc = rhn_u64_heap_push(&h, buf, cap, v);
            if (ref_n == cap) {
                CHECK(rc == ERR_FULL);
            } else {
                CHECK(rc == ERR_OK);
                ref[ref_n++] = v;
            }
        } else if (op <= 6) {
            /* pop */
            uint64_t got = 0;
            int32_t rc = rhn_u64_heap_pop(&h, buf, cap, &got);
            if (ref_n == 0) {
                CHECK(rc == ERR_EMPTY);
            } else {
                CHECK(rc == ERR_OK);
                size_t bi = ref_find_best_u64(ref, ref_n, kind);
                CHECK(got == ref[bi]);
                ref[bi] = ref[--ref_n];
            }
        } else if (op == 7) {
            /* replace_root */
            uint64_t nv = rng_next(&st);
            uint64_t oldv = 0;
            int32_t rc = rhn_u64_heap_replace_root(&h, buf, cap, nv, &oldv);
            if (ref_n == 0) {
                CHECK(rc == ERR_EMPTY);
            } else {
                CHECK(rc == ERR_OK);
                size_t bi = ref_find_best_u64(ref, ref_n, kind);
                CHECK(oldv == ref[bi]);
                ref[bi] = nv;
            }
        } else if (op == 8) {
            /* heapify random array */
            size_t cnt = (size_t)(rng_next(&st) % (cap + 1));
            for (size_t i = 0; i < cnt; i++) {
                uint64_t v = (rng_next(&st) & 3) ? rng_next(&st) : (rng_next(&st) % 8);
                buf[i] = v;
                ref[i] = v;
            }
            ref_n = cnt;
            CHECK(rhn_u64_heap_heapify(&h, buf, cap, cnt, kind) == ERR_OK);
        } else {
            /* peek */
            uint64_t pv = 0;
            int32_t rc = rhn_u64_heap_peek(&h, buf, cap, &pv);
            if (ref_n == 0) {
                CHECK(rc == ERR_EMPTY);
            } else {
                CHECK(rc == ERR_OK);
                CHECK(pv == ref[ref_find_best_u64(ref, ref_n, kind)]);
            }
        }

        CHECK(rhn_u64_heap_len(&h) == ref_n);
        uint8_t valid = 0;
        CHECK(rhn_u64_heap_verify(&h, buf, cap, &valid) == ERR_OK);
        CHECK(valid == 1);
    }

    /* Drain remaining and verify monotonic order */
    uint64_t prev = (kind == HEAP_MIN) ? 0ULL : UINT64_MAX;
    while (ref_n > 0) {
        uint64_t v = 0;
        CHECK(rhn_u64_heap_pop(&h, buf, cap, &v) == ERR_OK);
        size_t bi = ref_find_best_u64(ref, ref_n, kind);
        CHECK(v == ref[bi]);
        if (kind == HEAP_MIN) CHECK(v >= prev);
        else CHECK(v <= prev);
        prev = v;
        ref[bi] = ref[--ref_n];
    }

    free(buf);
    free(ref);
}

static void fuzz_kv_heap(size_t cap, uint32_t kind, uint64_t seed) {
    HeapEntry* buf = (HeapEntry*)calloc(cap, sizeof(HeapEntry));
    HeapEntry* ref = (HeapEntry*)calloc(cap, sizeof(HeapEntry));
    CHECK(buf && ref);

    KvHeap h;
    CHECK(rhn_kv_heap_init(&h, cap, kind) == ERR_OK);
    size_t ref_n = 0;
    uint64_t st = seed;

    for (int step = 0; step < 1000; step++) {
        uint64_t op = rng_next(&st) % 9;
        if (op <= 3) {
            uint64_t k = (rng_next(&st) & 3) ? rng_next(&st) : (rng_next(&st) % 10);
            uint64_t v = rng_next(&st);
            int32_t rc = rhn_kv_heap_push(&h, buf, cap, k, v);
            if (ref_n == cap) {
                CHECK(rc == ERR_FULL);
            } else {
                CHECK(rc == ERR_OK);
                ref[ref_n].key = k;
                ref[ref_n].val = v;
                ref_n++;
            }
        } else if (op <= 6) {
            HeapEntry got = {0, 0};
            int32_t rc = rhn_kv_heap_pop(&h, buf, cap, &got);
            if (ref_n == 0) {
                CHECK(rc == ERR_EMPTY);
            } else {
                CHECK(rc == ERR_OK);
                uint64_t best_k = ref[ref_find_best_kv(ref, ref_n, kind)].key;
                CHECK(got.key == best_k);
                /* Locate matching (key, val) entry in ref multiset */
                size_t match = ref_n;
                for (size_t i = 0; i < ref_n; i++) {
                    if (ref[i].key == got.key && ref[i].val == got.val) {
                        match = i;
                        break;
                    }
                }
                CHECK(match < ref_n);
                ref[match] = ref[--ref_n];
            }
        } else if (op == 7) {
            uint64_t nk = rng_next(&st);
            uint64_t nv = rng_next(&st);
            HeapEntry old = {0, 0};
            int32_t rc = rhn_kv_heap_replace_root(&h, buf, cap, nk, nv, &old);
            if (ref_n == 0) {
                CHECK(rc == ERR_EMPTY);
            } else {
                CHECK(rc == ERR_OK);
                uint64_t best_k = ref[ref_find_best_kv(ref, ref_n, kind)].key;
                CHECK(old.key == best_k);
                size_t match = ref_n;
                for (size_t i = 0; i < ref_n; i++) {
                    if (ref[i].key == old.key && ref[i].val == old.val) {
                        match = i;
                        break;
                    }
                }
                CHECK(match < ref_n);
                ref[match].key = nk;
                ref[match].val = nv;
            }
        } else {
            size_t cnt = (size_t)(rng_next(&st) % (cap + 1));
            for (size_t i = 0; i < cnt; i++) {
                buf[i].key = rng_next(&st) % 32;
                buf[i].val = i * 100 + (uint64_t)step;
                ref[i] = buf[i];
            }
            ref_n = cnt;
            CHECK(rhn_kv_heap_heapify(&h, buf, cap, cnt, kind) == ERR_OK);
        }

        CHECK(rhn_kv_heap_len(&h) == ref_n);
        uint8_t valid = 0;
        CHECK(rhn_kv_heap_verify(&h, buf, cap, &valid) == ERR_OK);
        CHECK(valid == 1);
    }

    free(buf);
    free(ref);
}

static void test_heap(void) {
    U64Heap uh;
    KvHeap kh;
    uint64_t ubuf[16];
    HeapEntry kbuf[16];

    CHECK(rhn_u64_heap_init(&uh, 0, HEAP_MIN) == ERR_INVALID_ARG);
    CHECK(rhn_u64_heap_init(&uh, 16, 2u) == ERR_INVALID_ARG);
    CHECK(rhn_u64_heap_init(&uh, (size_t)MAX_HEAP_CAP + 1, HEAP_MIN) == ERR_CAPACITY_TOO_LARGE);
    CHECK(rhn_kv_heap_init(&kh, 0, HEAP_MAX) == ERR_INVALID_ARG);
    CHECK(rhn_kv_heap_init(&kh, 16, 99u) == ERR_INVALID_ARG);

    /* Verify detects manual corruption of heap property */
    uint64_t arr[7] = {10, 20, 30, 40, 50, 60, 70};
    CHECK(rhn_u64_heap_heapify(&uh, arr, 7, 7, HEAP_MIN) == ERR_OK);
    uint8_t valid = 0;
    CHECK(rhn_u64_heap_verify(&uh, arr, 7, &valid) == ERR_OK && valid == 1);
    arr[5] = 5; /* child 5 < parent 2 (30): violates min-heap! */
    CHECK(rhn_u64_heap_verify(&uh, arr, 7, &valid) == ERR_OK && valid == 0);
    /* Re-heapify repairs it */
    CHECK(rhn_u64_heap_heapify(&uh, arr, 7, 7, HEAP_MIN) == ERR_OK);
    CHECK(rhn_u64_heap_verify(&uh, arr, 7, &valid) == ERR_OK && valid == 1);
    CHECK(arr[0] == 5);

    /* L3: rejected heapify must preserve existing valid handle */
    CHECK(rhn_u64_heap_heapify(&uh, arr, 7, 99, HEAP_MIN) == ERR_INVALID_ARG);
    CHECK(rhn_u64_heap_len(&uh) == 7);
    CHECK(rhn_u64_heap_heapify(&uh, arr, 7, 7, 2u) == ERR_INVALID_ARG);
    CHECK(rhn_u64_heap_len(&uh) == 7);
    CHECK(rhn_u64_heap_verify(&uh, arr, 7, &valid) == ERR_OK && valid == 1);

    /* Corrupt metadata & L2 kind check in len */
    uh.kind = 2u;
    CHECK(rhn_u64_heap_len(&uh) == 0);
    uh.kind = HEAP_MIN;
    uh.len = 99;
    CHECK(rhn_u64_heap_verify(&uh, arr, 7, &valid) == ERR_INVALID_STATE && valid == 0);
    CHECK(rhn_u64_heap_clear(&uh, ubuf, 16) == ERR_INVALID_STATE);

    /* KvHeap peek + L3 rejected heapify preservation + L2 kind check */
    CHECK(rhn_kv_heap_init(&kh, 4, HEAP_MAX) == ERR_OK);
    HeapEntry pe = {99, 99};
    CHECK(rhn_kv_heap_peek(&kh, kbuf, 4, &pe) == ERR_EMPTY && pe.key == 0 && pe.val == 0);
    CHECK(rhn_kv_heap_push(&kh, kbuf, 4, 10, 100) == ERR_OK);
    CHECK(rhn_kv_heap_push(&kh, kbuf, 4, 50, 500) == ERR_OK);
    CHECK(rhn_kv_heap_peek(&kh, kbuf, 4, &pe) == ERR_OK && pe.key == 50 && pe.val == 500);
    CHECK(rhn_kv_heap_heapify(&kh, kbuf, 4, 9, HEAP_MAX) == ERR_INVALID_ARG);
    CHECK(rhn_kv_heap_len(&kh) == 2); /* preserved! */
    kh.kind = 5u;
    CHECK(rhn_kv_heap_len(&kh) == 0);
    kh.kind = HEAP_MAX;
    CHECK(rhn_kv_heap_clear(&kh, kbuf, 4) == ERR_OK);
    CHECK(rhn_kv_heap_verify(&kh, kbuf, 3, &valid) == ERR_INVALID_STATE);
    CHECK(rhn_kv_heap_verify(&kh, kbuf, 5, &valid) == ERR_INVALID_STATE); /* buf larger than cap rejected */

    const size_t caps[] = {1, 2, 3, 7, 16, 65};
    for (size_t i = 0; i < sizeof(caps) / sizeof(caps[0]); i++) {
        fuzz_u64_heap(caps[i], HEAP_MIN, 0x44440000ULL + i);
        fuzz_u64_heap(caps[i], HEAP_MAX, 0x55550000ULL + i);
        fuzz_kv_heap(caps[i], HEAP_MIN, 0x66660000ULL + i);
        fuzz_kv_heap(caps[i], HEAP_MAX, 0x77770000ULL + i);
    }
    printf("PASS: collections.heap (U64 & Kv Min/Max + heapify + corruption + differential fuzz)\n");
}

/* =========================================================================
 * 5. Intrusive LRU Cache Tests + Tombstone Churn + Differential Fuzzing
 * ========================================================================= */

typedef struct RefLruEntry {
    uint64_t key;
    uint64_t val;
} RefLruEntry;

/* Exact array-based LRU reference oracle: index 0 = MRU, index len-1 = LRU. */
typedef struct RefLru {
    RefLruEntry* items;
    size_t len;
    size_t cap;
} RefLru;

static int ref_lru_find(const RefLru* r, uint64_t key) {
    for (size_t i = 0; i < r->len; i++) {
        if (r->items[i].key == key) return (int)i;
    }
    return -1;
}

static void ref_lru_promote(RefLru* r, size_t idx) {
    if (idx == 0) return;
    RefLruEntry e = r->items[idx];
    memmove(r->items + 1, r->items, idx * sizeof(RefLruEntry));
    r->items[0] = e;
}

static void fuzz_lru_cap(size_t cap, int steps, uint64_t key_domain, uint64_t seed) {
    size_t nbuckets = rhn_lru_min_buckets(cap);
    CHECK(nbuckets >= 4 && nbuckets >= 2 * cap && (nbuckets & (nbuckets - 1)) == 0);

    LruSlot* slots = (LruSlot*)calloc(cap, sizeof(LruSlot));
    uint32_t* buckets = (uint32_t*)calloc(nbuckets, sizeof(uint32_t));
    RefLru ref;
    ref.items = (RefLruEntry*)calloc(cap, sizeof(RefLruEntry));
    ref.len = 0;
    ref.cap = cap;
    CHECK(slots && buckets && ref.items);

    LruCache c;
    CHECK(rhn_lru_init(&c, slots, cap, buckets, nbuckets) == ERR_OK);
    CHECK(rhn_lru_len(&c) == 0);
    CHECK(rhn_lru_cap(&c) == cap);

    uint64_t st = seed;
    for (int step = 0; step < steps; step++) {
        uint64_t op = rng_next(&st) % 10;
        uint64_t key = (key_domain == 0) ? rng_next(&st) : (rng_next(&st) % key_domain);
        if (op <= 3) {
            /* put */
            uint64_t val = rng_next(&st);
            uint8_t ev = 9;
            uint64_t evk = 0, evv = 0;
            CHECK(rhn_lru_put(&c, slots, cap, buckets, nbuckets, key, val, &ev, &evk, &evv) == ERR_OK);
            int idx = ref_lru_find(&ref, key);
            if (idx >= 0) {
                CHECK(ev == 0);
                ref.items[idx].val = val;
                ref_lru_promote(&ref, (size_t)idx);
            } else if (ref.len < ref.cap) {
                CHECK(ev == 0);
                memmove(ref.items + 1, ref.items, ref.len * sizeof(RefLruEntry));
                ref.items[0].key = key;
                ref.items[0].val = val;
                ref.len++;
            } else {
                CHECK(ev == 1);
                CHECK(evk == ref.items[ref.len - 1].key);
                CHECK(evv == ref.items[ref.len - 1].val);
                if (ref.cap > 1) {
                    memmove(ref.items + 1, ref.items, (ref.cap - 1) * sizeof(RefLruEntry));
                }
                ref.items[0].key = key;
                ref.items[0].val = val;
            }
        } else if (op <= 5) {
            /* get (promotes to MRU) */
            uint64_t val = 0;
            int32_t rc = rhn_lru_get(&c, slots, cap, buckets, nbuckets, key, &val);
            int idx = ref_lru_find(&ref, key);
            if (idx < 0) {
                CHECK(rc == ERR_NOT_FOUND);
            } else {
                CHECK(rc == ERR_OK);
                CHECK(val == ref.items[idx].val);
                ref_lru_promote(&ref, (size_t)idx);
            }
        } else if (op == 6) {
            /* peek (does NOT promote) */
            uint64_t val = 0;
            int32_t rc = rhn_lru_peek(&c, slots, cap, buckets, nbuckets, key, &val);
            int idx = ref_lru_find(&ref, key);
            if (idx < 0) {
                CHECK(rc == ERR_NOT_FOUND);
            } else {
                CHECK(rc == ERR_OK);
                CHECK(val == ref.items[idx].val);
            }
        } else if (op == 7) {
            /* delete */
            uint64_t val = 0;
            int32_t rc = rhn_lru_delete(&c, slots, cap, buckets, nbuckets, key, &val);
            int idx = ref_lru_find(&ref, key);
            if (idx < 0) {
                CHECK(rc == ERR_NOT_FOUND);
            } else {
                CHECK(rc == ERR_OK);
                CHECK(val == ref.items[idx].val);
                memmove(ref.items + idx, ref.items + idx + 1,
                        (ref.len - (size_t)idx - 1) * sizeof(RefLruEntry));
                ref.len--;
            }
        } else if (op == 8) {
            /* evict_lru */
            uint64_t k = 0, v = 0;
            int32_t rc = rhn_lru_evict_lru(&c, slots, cap, buckets, nbuckets, &k, &v);
            if (ref.len == 0) {
                CHECK(rc == ERR_EMPTY);
            } else {
                CHECK(rc == ERR_OK);
                CHECK(k == ref.items[ref.len - 1].key);
                CHECK(v == ref.items[ref.len - 1].val);
                ref.len--;
            }
        } else {
            /* occasional clear */
            if ((rng_next(&st) % 50) == 0) {
                CHECK(rhn_lru_clear(&c, slots, cap, buckets, nbuckets) == ERR_OK);
                ref.len = 0;
            }
        }

        CHECK(rhn_lru_len(&c) == ref.len);
        /* Verify MRU & LRU endpoints match reference */
        uint64_t mk = 0, mv = 0, lk = 0, lv = 0;
        int32_t mrc = rhn_lru_peek_mru(&c, slots, cap, buckets, nbuckets, &mk, &mv);
        int32_t lrc = rhn_lru_peek_lru(&c, slots, cap, buckets, nbuckets, &lk, &lv);
        if (ref.len == 0) {
            CHECK(mrc == ERR_EMPTY && lrc == ERR_EMPTY);
        } else {
            CHECK(mrc == ERR_OK && lrc == ERR_OK);
            CHECK(mk == ref.items[0].key && mv == ref.items[0].val);
            CHECK(lk == ref.items[ref.len - 1].key && lv == ref.items[ref.len - 1].val);
        }

        /* Full structural verification (every step for small runs, every 8th for giant churn) */
        if (steps <= 2000 || (step & 7) == 0) {
            uint8_t valid = 0;
            CHECK(rhn_lru_verify(&c, slots, cap, buckets, nbuckets, &valid) == ERR_OK);
            CHECK(valid == 1);
        }
    }

    /* Final structural verify */
    uint8_t valid = 0;
    CHECK(rhn_lru_verify(&c, slots, cap, buckets, nbuckets, &valid) == ERR_OK);
    CHECK(valid == 1);

    free(slots);
    free(buckets);
    free(ref.items);
}

static void test_lru(void) {
    CHECK(rhn_lru_min_buckets(0) == 0);
    CHECK(rhn_lru_min_buckets(1) == 4);
    CHECK(rhn_lru_min_buckets(2) == 4);
    CHECK(rhn_lru_min_buckets(3) == 8);
    CHECK(rhn_lru_min_buckets(4) == 8);
    CHECK(rhn_lru_min_buckets(5) == 16);
    CHECK(rhn_lru_min_buckets(MAX_LRU_CAP) == 2097152);
    CHECK(rhn_lru_min_buckets((size_t)MAX_LRU_CAP + 1) == 0);

    /* Invalid init checks */
    LruCache c;
    LruSlot slots[8];
    uint32_t buckets[16];
    CHECK(rhn_lru_init(&c, slots, 0, buckets, 16) == ERR_INVALID_ARG);
    CHECK(rhn_lru_init(&c, slots, 4, buckets, 6) == ERR_INVALID_ARG);  /* not power of 2 */
    CHECK(rhn_lru_init(&c, slots, 4, buckets, 4) == ERR_INVALID_ARG);  /* < 2*cap */
    CHECK(rhn_lru_init(&c, slots, 1, buckets, 2) == ERR_INVALID_ARG);  /* < 4 */

    /* Tampering / corruption detection */
    CHECK(rhn_lru_init(&c, slots, 4, buckets, 8) == ERR_OK);
    uint8_t ev = 0;
    uint64_t evk = 0, evv = 0;
    CHECK(rhn_lru_put(&c, slots, 4, buckets, 8, 100, 1, &ev, &evk, &evv) == ERR_OK);
    CHECK(rhn_lru_put(&c, slots, 4, buckets, 8, 200, 2, &ev, &evk, &evv) == ERR_OK);
    uint8_t valid = 0;
    CHECK(rhn_lru_verify(&c, slots, 4, buckets, 8, &valid) == ERR_OK && valid == 1);

    /* Corrupt doubly-linked list next pointer to create a self-loop */
    uint32_t saved_next = slots[c.head].next;
    slots[c.head].next = c.head;
    CHECK(rhn_lru_verify(&c, slots, 4, buckets, 8, &valid) == ERR_OK && valid == 0);
    slots[c.head].next = saved_next;
    CHECK(rhn_lru_verify(&c, slots, 4, buckets, 8, &valid) == ERR_OK && valid == 1);

    /* Corrupt bucket entry */
    uint32_t bidx = slots[c.head].bucket_idx;
    uint32_t saved_b = buckets[bidx];
    buckets[bidx] = 0xFFFFFFFFu;
    CHECK(rhn_lru_verify(&c, slots, 4, buckets, 8, &valid) == ERR_OK && valid == 0);
    buckets[bidx] = saved_b;
    CHECK(rhn_lru_verify(&c, slots, 4, buckets, 8, &valid) == ERR_OK && valid == 1);

    /* M2 tests: lru_verify must reject duplicate keys, unreachable keys, and tombstones >= bucket_count/4 */
    {
        uint32_t h_slot = c.head;
        uint32_t t_slot = c.tail;
        CHECK(h_slot != t_slot);
        /* 1) Duplicate key: overwrite tail slot's key with head slot's key */
        uint64_t saved_tk = slots[t_slot].key;
        slots[t_slot].key = slots[h_slot].key;
        CHECK(rhn_lru_verify(&c, slots, 4, buckets, 8, &valid) == ERR_OK && valid == 0);
        /* 2) Unreachable key: overwrite tail slot's key with an unrelated key whose bucket chain misses it */
        slots[t_slot].key = 0xdeadbeefcafebabeULL;
        CHECK(rhn_lru_verify(&c, slots, 4, buckets, 8, &valid) == ERR_OK && valid == 0);
        slots[t_slot].key = saved_tk;
        CHECK(rhn_lru_verify(&c, slots, 4, buckets, 8, &valid) == ERR_OK && valid == 1);

        /* 3) Tombstone bound: bucket_count=8 -> max allowed tombstones is 1 (< 8/4 = 2) */
        size_t marked = 0;
        size_t bpos[2] = {0, 0};
        for (size_t b = 0; b < 8 && marked < 2; b++) {
            if (buckets[b] == 0xFFFFFFFFu) {
                buckets[b] = 0xFFFFFFFEu;
                bpos[marked++] = b;
            }
        }
        CHECK(marked == 2);
        c.tombstones = 2;
        CHECK(rhn_lru_verify(&c, slots, 4, buckets, 8, &valid) == ERR_OK && valid == 0);
        buckets[bpos[0]] = 0xFFFFFFFFu;
        buckets[bpos[1]] = 0xFFFFFFFFu;
        c.tombstones = 0;
        CHECK(rhn_lru_verify(&c, slots, 4, buckets, 8, &valid) == ERR_OK && valid == 1);
    }

    /* M3 tests: atomic unlink & no value mutation on failed update; fail-closed rehash protection */
    {
        uint32_t h_slot = c.head;
        uint32_t t_slot = c.tail;
        uint32_t saved_h_next = slots[h_slot].next;
        /* Break head->next backlink while keeping tail->prev == head */
        slots[h_slot].next = 0xFFFFFFFFu;
        /* Updating tail key (200 or 100) must fail unlink WITHOUT mutating tail's value or head! */
        uint64_t orig_t_key = slots[t_slot].key;
        uint64_t orig_t_val = slots[t_slot].val;
        CHECK(rhn_lru_put(&c, slots, 4, buckets, 8, orig_t_key, 999999, &ev, &evk, &evv) == ERR_INVALID_STATE);
        CHECK(slots[t_slot].val == orig_t_val);
        CHECK(c.head == h_slot && c.tail == t_slot);
        /* Restore */
        slots[h_slot].next = saved_h_next;
        CHECK(rhn_lru_verify(&c, slots, 4, buckets, 8, &valid) == ERR_OK && valid == 1);

        /* L2: corrupted bucket_mask causes lru_len / lru_cap to return 0 */
        c.bucket_mask = 0;
        CHECK(rhn_lru_len(&c) == 0 && rhn_lru_cap(&c) == 0);
        c.bucket_mask = 7;
        CHECK(rhn_lru_len(&c) == 2 && rhn_lru_cap(&c) == 4);
    }

    /* M1 tests: keyed SipHash-2-4 via lru_init_seeded, seed preservation on clear, & adversarial keys */
    {
        LruCache c1, c2;
        LruSlot s1[8], s2[8];
        uint32_t b1[16], b2[16];
        CHECK(rhn_lru_init_seeded(&c1, s1, 8, b1, 16, 0x0706050403020100ULL, 0x0f0e0d0c0b0a0908ULL) == ERR_OK);
        CHECK(rhn_lru_init_seeded(&c2, s2, 8, b2, 16, 0xaaaaaaaaaaaaaaaaULL, 0x5555555555555555ULL) == ERR_OK);
        /* Insert former SplitMix64 collision keys + extra keys */
        const uint64_t adv_keys[4] = {
            0xe6ead423ecc4d66bULL, 0x0a15553bcffb2ebeULL, 0x0000000000000000ULL, 0xffffffffffffffffULL
        };
        int diff_buckets = 0;
        for (int i = 0; i < 4; i++) {
            CHECK(rhn_lru_put(&c1, s1, 8, b1, 16, adv_keys[i], (uint64_t)(i + 1), &ev, &evk, &evv) == ERR_OK);
            CHECK(rhn_lru_put(&c2, s2, 8, b2, 16, adv_keys[i], (uint64_t)(i + 1), &ev, &evk, &evv) == ERR_OK);
            if (s1[c1.head].bucket_idx != s2[c2.head].bucket_idx) diff_buckets++;
        }
        CHECK(diff_buckets >= 1);
        /* Verify lru_clear preserves seeds */
        CHECK(rhn_lru_clear(&c1, s1, 8, b1, 16) == ERR_OK);
        CHECK(c1.seed1 == 0x0706050403020100ULL && c1.seed2 == 0x0f0e0d0c0b0a0908ULL);
        CHECK(rhn_lru_verify(&c1, s1, 8, b1, 16, &valid) == ERR_OK && valid == 1);
    }

    /* Differential fuzz across capacities 1..64 */
    const size_t caps[] = {1, 2, 3, 4, 8, 17, 64};
    for (size_t i = 0; i < sizeof(caps) / sizeof(caps[0]); i++) {
        fuzz_lru_cap(caps[i], 1000, caps[i] * 2 + 2, 0x88880000ULL + i);
    }

    /* Heavy tombstone churn test: 15,000 ops with fresh unique keys on cap=8 (forces many rehashes!) */
    fuzz_lru_cap(8, 15000, 0, 0x99990001ULL);
    printf("PASS: collections.lru (unit + SipHash-2-4 seeded + M2/M3 hardening + 15k churn + fuzz)\n");
}

/* =========================================================================
 * 6. --checked-exports C ABI Boundary Tests across all 5 modules
 * ========================================================================= */

static void test_checked_exports(void) {
    /* 1. Ring checked exports: NULL, overlap, valid */
    ByteRing br;
    uint8_t buf[16];
    size_t out_n = 0;
    int32_t rc = -99;
    CHECK(rhn_byte_ring_init_checked(NULL, 16, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_byte_ring_init_checked(&br, 16, NULL) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_byte_ring_init_checked(&br, 16, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    /* Overlap between noalias buf and noalias src */
    CHECK(rhn_byte_ring_write_checked(&br, buf, 16, buf, 4, &out_n, &rc) == RHENIUM_CHECKED_ERR_OVERLAP);
    CHECK(rhn_byte_ring_write_checked(&br, buf, 16, NULL, 4, &out_n, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);

    /* 2. BitSet checked exports: NULL, overlap, misaligned */
    uint64_t bw_bs[2] = {0, 0}, bw1[2] = {0, 0}, bw2[2] = {0, 0}, hw[2] = {0, 0};
    uint8_t raw_unaligned[32];
    uint64_t* misaligned_u64 = (uint64_t*)(raw_unaligned + 1);
    CHECK(rhn_bitset_and_checked(bw_bs, 2, bw_bs, 2, bw2, 2, 100, &rc) == RHENIUM_CHECKED_ERR_OVERLAP);
    CHECK(rhn_bitset_set_checked(NULL, 2, 100, 0, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_bitset_set_checked(misaligned_u64, 2, 100, 0, &rc) == RHENIUM_CHECKED_ERR_MISALIGNED);
    CHECK(rhn_bitset_set_checked(bw_bs, 2, 100, 5, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);

    /* 3. Bloom checked exports: NULL, overlap, valid */
    BloomMeta bm;
    CHECK(rhn_bloom_init_checked(NULL, bw1, 2, 100, 3, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_bloom_init_checked(&bm, bw1, 2, 100, 3, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_bloom_union_checked(&bm, bw1, 2, &bm, bw1, 2, &rc) == RHENIUM_CHECKED_ERR_OVERLAP);
    size_t bpc = 0;
    CHECK(rhn_bloom_popcount_checked(&bm, bw1, 2, &bpc, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && bpc == 0);

    /* 4. Heap checked exports: NULL, misaligned, valid */
    U64Heap uh;
    CHECK(rhn_u64_heap_init_checked(NULL, 2, HEAP_MIN, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_u64_heap_init_checked(&uh, 2, HEAP_MIN, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_u64_heap_push_checked(&uh, misaligned_u64, 2, 42, &rc) == RHENIUM_CHECKED_ERR_MISALIGNED);
    CHECK(rhn_u64_heap_push_checked(&uh, hw, 2, 42, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);

    /* 5. LRU checked exports: NULL, overlap, misaligned, valid (init, init_seeded, put, get, delete, verify) */
    LruCache lc;
    LruSlot ls[4];
    uint32_t lb[8];
    uint32_t* misaligned_u32 = (uint32_t*)(raw_unaligned + 1);
    CHECK(rhn_lru_init_checked(NULL, ls, 4, lb, 8, &rc) == RHENIUM_CHECKED_ERR_NULL_POINTER);
    CHECK(rhn_lru_init_checked(&lc, ls, 4, misaligned_u32, 8, &rc) == RHENIUM_CHECKED_ERR_MISALIGNED);
    CHECK(rhn_lru_init_checked(&lc, ls, 4, (uint32_t*)ls, 8, &rc) == RHENIUM_CHECKED_ERR_OVERLAP);
    CHECK(rhn_lru_init_seeded_checked(&lc, ls, 4, lb, 8, 11ULL, 22ULL, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    uint8_t ev = 0, valid = 0;
    uint64_t evk = 0, evv = 0, gotv = 0;
    CHECK(rhn_lru_put_checked(&lc, ls, 4, lb, 8, 77ULL, 88ULL, &ev, &evk, &evv, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_lru_get_checked(&lc, ls, 4, lb, 8, 77ULL, &gotv, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && gotv == 88ULL);
    CHECK(rhn_lru_verify_checked(&lc, ls, 4, lb, 8, &valid, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && valid == 1);
    CHECK(rhn_lru_delete_checked(&lc, ls, 4, lb, 8, 77ULL, &gotv, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && gotv == 88ULL);

    /* Additional checked wrappers across ring, bitset, bloom, heap */
    uint8_t rb_in[4] = {1, 2, 3, 4}, rb_out[4] = {0};
    CHECK(rhn_byte_ring_write_checked(&br, buf, 16, rb_in, 4, &out_n, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && out_n == 4);
    CHECK(rhn_byte_ring_read_checked(&br, buf, 16, rb_out, 4, &out_n, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && out_n == 4);
    CHECK(memcmp(rb_in, rb_out, 4) == 0);
    size_t bit_found = 0;
    CHECK(rhn_bitset_find_first_set_checked(bw_bs, 2, 100, &bit_found, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && bit_found == 5);
    BloomMeta bm2;
    CHECK(rhn_bloom_init_checked(&bm2, bw2, 2, 100, 3, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_bloom_insert_u64_checked(&bm2, bw2, 2, 12345ULL, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    CHECK(rhn_bloom_union_checked(&bm, bw1, 2, &bm2, bw2, 2, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK);
    uint64_t hpop = 0;
    CHECK(rhn_u64_heap_pop_checked(&uh, hw, 2, &hpop, &rc) == RHENIUM_CHECKED_OK && rc == ERR_OK && hpop == 42);

    printf("PASS: collections --checked-exports C ABI boundary suite\n");
}

int main(void) {
    test_ring();
    test_bitset();
    test_bloom();
    test_heap();
    test_lru();
    test_checked_exports();
    printf("ALL COLLECTIONS TESTS PASSED (%llu assertions)\n", (unsigned long long)g_checks);
    return 0;
}
