# Verified Hashing & Keyed PRF (`hash.crc32c`, `hash.xxh64`, `hash.siphash`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation (`--no-abort-alloc`) non-cryptographic checksum, high-speed hash, and constant-time keyed PRF modules written in Rhenium and certified with kernel-only proofs (`--verify-translation --checked-exports`, `domain_step=0`, zero Rhenium runtime dependencies).

## Modules

- **`hash.crc32c` (`crc32c.rhn`):**
  - Slice-by-8 Castagnoli CRC-32C (RFC 3720 / iSCSI / NVMe / RocksDB / gRPC, reflected polynomial `0x82F63B78`).
  - Streaming (`crc32c_init`, `crc32c_update`, `crc32c_final`), incremental (`crc32c_extend`), and one-shot (`crc32c`).
  - C ABI entry points process arbitrarily large buffers in verified 512 MiB chunks.
- **`hash.xxh64` (`xxh64.rhn`):**
  - Full xxHash64 specification: 4-stripe 32-byte accumulator loop, 8/4/1-byte tails, and 64-bit avalanche finalizer.
  - One-shot (`xxh64`) and caller-owned zero-allocation streaming (`Xxh64State` with `init` / `update` / non-destructive `digest`), validated across arbitrary chunk boundaries and seeds.
- **`hash.siphash` (`siphash.rhn`):**
  - Constant-time **SipHash-2-4** and **SipHash-1-3** keyed PRFs for DoS-resistant hash tables and short-message authentication.
  - All 128-bit keys (`secret u64 k0, k1` or 16-byte `secret u8[]`), state words (`v0..v3`), and streaming tail buffers carry Rhenium's compile-time `secret` qualifier, statically rejecting secret-dependent branches, memory indices, divisions, shifts, and implicit leaks.
  - Supports one-shot, streaming (`SipHashState` with automatic state zeroization on finalization), and `ct_select`-barriered constant-time tag verification (`rhn_siphash24_verify`, `rhn_siphash13_verify`).

## Build, Certify & Test

```bash
make lib RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option. See [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) for upstream copyright and license notices.
