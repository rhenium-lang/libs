# Verified Zero-Allocation Core Data Structures (`collections`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation, caller-buffer-backed core data structures written in pure Rhenium. Memory, bounds, arithmetic, aliasing, and loop-termination safety are statically certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, **1,409/1,409** elementary kernel-checked obligations across 5 modules, `domain_step=0`, empty `nm -u`, zero `ud2`/`int3` trap instructions, `<= 4 KiB` call-graph stack budget), and functional correctness is verified by reference-model differential fuzzing across all 5 modules.

## Modules & Verification Summary

| Module | File | Data Structures | Elementary Obligations (`domain_step=0`) |
| --- | --- | --- | ---: |
| `collections.ring` | `ring.rhn` | `ByteRing` (`u8[]`), `U64Ring` (`u64[]`) | 278 / 278 |
| `collections.bitset` | `bitset.rhn` | Caller-slice `u64[]` BitSet | 298 / 298 |
| `collections.bloom` | `bloom.rhn` | `BloomMeta` + `u64[]` Bloom Filter & estimators | 253 / 253 |
| `collections.heap` | `heap.rhn` | `U64Heap` (`u64[]`), `KvHeap` (`HeapEntry[]`) Min/Max | 159 / 159 |
| `collections.lru` | `lru.rhn` | `LruCache` + `LruSlot[]` + `u32[]` open-addressed hash table | 421 / 421 |

## Module Details

### `collections.ring` (`ring.rhn`)
- Fixed-capacity byte (`ByteRing`, up to `268,435,456` bytes) and `u64` (`U64Ring`, up to `33,554,432` elements) FIFO ring buffers over caller-owned slices.
- Supports both **power-of-2** capacities (fast bitmask wrap) and **arbitrary non-power-of-2** capacities.
- Operations: `init`, `clear`, `len`, `free`, single-element `push`, `pop`, `peek_at`, and wrap-around bulk `write`, `read`, `peek`, `skip`.
- Validates all metadata fields (`magic`, `cap`, `head`, `tail`, `count`, `is_pow2`, `mask`, modular `head`/`tail`/`count` invariant) on every entry point, and requires exact backing slice length `buf.len == cap` (`ERR_INVALID_STATE` on mismatch or corrupted metadata).

### `collections.bitset` (`bitset.rhn`)
- Caller-slice `u64[]` bitset supporting `0 .. 268,435,456` bits (`32 MiB`), requiring `words.len >= rhn_bitset_words_for_bits(num_bits)` when `num_bits > 0`.
- Operations: `clear_all`, `set_all`, `set`, `clear`, `flip`, `test`, 3-operand `and` / `or` / `xor`, in-place `and_assign` / `or_assign` / `xor_assign`, `not`, `equals`, `popcount` (`popcnt64`), and `ctz64`-accelerated `find_first_set`, `find_next_set`, `find_first_zero`, and `find_next_zero`.
- Masks trailing padding bits beyond `num_bits` on every read and bulk write so unused high bits in the final word are zeroed by bulk writes and never affect `popcount`, `equals`, or `find_*` results.

### `collections.bloom` (`bloom.rhn`)
- Caller-slice `u64[]` Bloom filter (`1 .. 268,435,456` bits, `1 .. 32` hash probes), requiring `words.len >= rhn_bloom_words_for_bits(num_bits)`.
- Uses full-width 64-bit keyed double hashing (`g_i = fmix64_a((h1 + i * (h2 | 1)) ^ (i * C))`) reduced per probe via Lemire wide-multiply range reduction (`lemire_reduce_u64(g_i, m)`), avoiding modular subgroup collapse across composite `m` and preserving theoretical false-positive rates down to `1e-6` and below.
- Operations: `init`, `init_seeded`, `clear`, `insert` / `might_contain` (arbitrary byte slices), `insert_u64` / `might_contain_u64` (`u64` keys), compatible-filter `union` (verifying identical `num_bits`, `num_hashes`, and seeds), and `popcount`.
- Freestanding (zero `libm`) sizing and probability helpers: `bloom_words_for_bits`, `bloom_optimal_bits`, `bloom_optimal_hashes`, and `bloom_estimate_fp_rate`.

### `collections.heap` (`heap.rhn`)
- Caller-slice binary heaps for scalar `u64` (`U64Heap`) and `(u64 key, u64 val)` priority-queue entries (`KvHeap`, ordered by `key`), supporting both `HEAP_MIN = 0` and `HEAP_MAX = 1` up to `33,554,432` entries, requiring exact backing slice length `buf.len == cap`.
- Operations: `init`, `clear`, `len`, `peek`, `push` (sift-up), `pop` (sift-down), `replace_root` (single sift-down), Floyd's linear-time $O(n)$ `heapify` (validating arguments before mutating `h`), and `verify` (full parent/child heap-property checker).

### `collections.lru` (`lru.rhn`)
- Fixed-capacity intrusive `u64 -> u64` LRU cache backed by caller-owned `LruSlot[cap]` (`1 .. 1,048,576` slots, exact `slots.len == cap`) and a power-of-2 open-addressed hash bucket table `u32[bucket_count]` (`bucket_count >= rhn_lru_min_buckets(cap) >= max(4, 2 * cap)`, up to `4,194,304` buckets, exact `buckets.len == bucket_count`).
- Zero pointers and zero heap allocation: doubly-linked MRU/LRU list links, free-list links, and hash buckets use bounded `u32` slot indices with sentinel `LRU_NONE = 0xFFFF_FFFF`.
- Bucket hashing uses **keyed SipHash-2-4** over the 8-byte `u64` key. Initialize with `lru_init_seeded` using a per-instance random 128-bit `(seed1, seed2)` when keys may be attacker-controlled (preventing hash-flooding); `lru_init` uses fixed default seeds suitable for trusted keys.
- Operations: `lru_min_buckets`, `init`, `init_seeded`, `clear` (preserving configured seeds), `len`, `cap`, `get` (promotes to MRU), `peek` (non-mutating), `put` (update/insert/evict-LRU returning evicted `(key, val)`), `delete`, `evict_lru`, `peek_mru`, `peek_lru`, and full structural verifier `verify` (checking list symmetry, free list, bucket bijection, key reachability, absence of duplicates, and tombstone bound).
- Automatically performs a zero-allocation in-place bucket rehash whenever tombstones reach `bucket_count / 4`. List link mutations validate neighbors atomically before writing, and any post-mutation corruption fails closed by zeroing `c.magic`.

## C ABI Error Codes, Constants & `--checked-exports` Contract

All C ABI entry points validate metadata and slice bounds at runtime and ship with `--checked-exports` `*_checked` wrappers checking non-null pointers, alignment, and `noalias` non-overlap.

| Code | Constant | Meaning |
| ---: | --- | --- |
| `0` | `ERR_OK` | Operation succeeded. |
| `-1` | `ERR_INVALID_ARG` | Invalid argument (out-of-range index, invalid capacity/kind, undersized bitset/bloom slice, incompatible Bloom union, invalid LRU bucket count). |
| `-2` | `ERR_INVALID_STATE` | Uninitialized or corrupted metadata/links, or backing buffer length mismatch (`buf.len != cap` for ring/heap/LRU, or `words.len < words_for_bits(num_bits)` for Bloom). |
| `-3` | `ERR_EMPTY` | Operation requires at least one element (`pop`, `peek`, `replace_root`, `evict_lru`, `peek_mru`, `peek_lru`). |
| `-4` | `ERR_FULL` | Container is at capacity (`push`). |
| `-5` | `ERR_NOT_FOUND` | Key or matching bit not present (`find_*`, `lru_get`, `lru_peek`, `lru_delete`). |
| `-6` | `ERR_CAPACITY_TOO_LARGE` | Requested capacity or bit count exceeds module maximum. |

Heap kind constants: `HEAP_MIN = 0`, `HEAP_MAX = 1`. Limits: `MAX_BYTE_RING_CAP = 268,435,456`, `MAX_U64_RING_CAP = 33,554,432`, `MAX_BITSET_BITS = 268,435,456`, `MAX_BLOOM_BITS = 268,435,456`, `MAX_BLOOM_HASHES = 32`, `MAX_HEAP_CAP = 33,554,432`, `MAX_LRU_CAP = 1,048,576`, `MAX_LRU_BUCKETS = 4,194,304`.

When calling `*_checked` wrappers:
- Check **both** `status == RHENIUM_CHECKED_OK` and `*out_result == 0`.
- Read-only metadata structs take `Struct*` in the generated headers while the verified Rhenium implementation enforces read-only access (no `modifies` clause on those parameters). Because checked wrappers treat pointer arguments conservatively for overlap checking, pass two distinct `BloomMeta` structs to `rhn_bloom_union_checked` rather than aliasing `dst_meta == src_meta`.

## Freestanding Guarantees

`make check` verifies across all 5 compiled object files (`ring.o`, `bitset.o`, `bloom.o`, `heap.o`, `lru.o`) that:
- `nm -u` is completely empty (zero Rhenium runtime symbols, zero libc `memcpy`/`memset`, zero `libm` dependencies in `librhenium_collections.a`),
- `objdump -d` contains zero `ud2`/`int3` trap instructions, and
- `rheniumc --check --max-stack-bytes=4096` succeeds for every module.

## Build, Certify & Test

Requires GNU Make 4.3+ (grouped targets `&:`).

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

The C test suite (`test/test_collections.c`, compiled with `-Wall -Wextra -Werror`) runs unit tests, dirty-padding write & read masking checks, adversarial corruption & fail-closed tests, 15,000-op LRU tombstone churn + rehash stress, SipHash-2-4 seeded LRU tests, Bloom empirical false-positive validation at `1e-2`, `1e-4`, and `1e-6` plus `libm` estimator comparisons, reference-model differential fuzzing across all 5 modules, `--checked-exports` boundary checks, and native Rhenium `.rhi` client composition (`test/pos_collections_clients.rhn`).

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option. See [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) for upstream copyright and license notices.
