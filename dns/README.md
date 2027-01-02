# Verified DNS Wire Parser & Encoder (`dns.wire`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation RFC 1035 + EDNS0 (RFC 6891) DNS wire parser and encoder written in pure Rhenium and certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, `domain_step=0`, freestanding object file with zero external runtime dependencies).

## Features & Security Invariants

- **Streaming Packet Parser (`DnsCursor`) & Whole-Packet Validator (`rhn_dns_validate_packet`):**
  - Parses 12-byte RFC 1035 headers (`rhn_dns_parse_header` / `rhn_dns_cursor_init`), Questions (`rhn_dns_next_question`), and Resource Records across Answer, Authority, and Additional sections (`rhn_dns_next_record`) with zero heap allocation, plus full-packet validation rejecting trailing garbage (`DNS_ERR_TRAILING_DATA`).
- **Mathematically Proved Compression-Pointer Loop Immunity & Anti-Spoofing Escaping:**
  - `decode_name` emits unambiguous RFC 1035 §5.1 escaped presentation text (`\.`, `\\`, and `\DDD` for bytes outside `0x21..0x7E` including NUL; worst-case length `DNS_MAX_ESCAPED_NAME = 1,004` bytes), eliminating label-dot spoofing (`example\.com` vs `example.com`) and C-string NUL truncation; `decode_name_wire` emits lossless uncompressed wire bytes (max `255` bytes).
  - Enforces RFC 1035 max 63-byte labels and max 255-byte expanded wire names, and rejects reserved label types (`0x40`/`0x80`), header pointers (`< 12`), out-of-bounds pointers (`>= msg.len`), forward pointers, self-pointers, mutual cycles, and overlapping back-jumps via a monotonically shrinking `jump_limit` (`ptr < jump_limit && ptr < cur`) plus a 128-hop cap, proved terminating with `decreases (256 - wire_len) + (DNS_MAX_PTR_HOPS - hops)`.
- **Strict RDATA Decoders:**
  - `A` (exact 4 bytes), `AAAA` (exact 16 bytes), `CNAME`/`NS`/`PTR` (exact RDLENGTH match), `MX` (preference + exchange name), `TXT` (both concatenated `rhn_dns_decode_rdata_txt` and lossless DNS-SD segment cursor `rhn_dns_next_txt_segment`), `SOA` (`mname`, `rname`, and 5 big-endian `u32` timers), `SRV` (RFC 2782), and `OPT`/EDNS0 (RFC 6891: Additional section only, root owner name only, single OPT per packet, full EDNS option TLV bounds validation + streaming `rhn_dns_next_edns_option`).
- **DNS Wire Encoder:**
  - Encodes 12-byte headers, RFC 1035 §5.1 presentation domain names (supporting `\.`, `\\`, and `\DDD` `000..255` escapes with bijective round-trip parity; validates label `<= 63`, wire `<= 255`, rejects empty labels `..`, leading dots, malformed escapes, and raw NUL bytes), Questions, raw RRs, and EDNS0 `OPT` pseudo-RRs.

## C ABI & Limits

- Maximum DNS message length: **65,535 bytes** (full DNS-over-TCP 16-bit wire range).
- Every `rhn_dns_*` export ships with a `<sym>_checked` `--checked-exports` C-boundary wrapper.

## Build, Certify & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option.
