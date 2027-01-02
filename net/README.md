# Verified Network Packet Parser, Builder & RFC 1071 Checksum (`net.packet`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation network wire-framing and RFC 1071 checksum library written in Rhenium and certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, `domain_step=0`, `const=0`, zero Rhenium runtime or heap-allocator symbols).

## Scope & Standards

- **RFC 1071 Internet Checksum & RFC 1624 Incremental Update:**
  - One-shot `inet_checksum`, even-aligned `inet_checksum_add` / `inet_checksum_fold`, arbitrary odd-boundary streaming `InetChecksumState` (`init` / `update` / `finish`), RFC 1624 Equation 3 incremental 16-bit update (`inet_checksum_update_u16` for IPv4/TCP/ICMP and `inet_checksum_update_u16_udp` preserving `0x0000` / encoding `0x0000 -> 0xffff` for UDP), and IPv4 / RFC 8200 §8.1 IPv6 pseudo-header helpers.
- **Ethernet II & VLAN Tagging (IEEE 802.3 §3.2.6, 802.1Q, 802.1ad QinQ):**
  - Parses and serializes 0, 1 (`0x8100` C-TAG or `0x88A8` S-TAG), or 2 (QinQ) stacked VLAN tags (`14`, `18`, or `22` bytes), with TCI bitfield helpers (`PCP`, `DEI`, `VID`).
  - Rejects IEEE 802.3 length values `< 0x0600` (`ERR_MALFORMED`), truncated VLAN tags (`ERR_TRUNCATED`), and > 2 stacked VLAN tags (`ERR_TOO_MANY_HEADERS`). Accepts both 802.1ad (`0x88A8` outer) and legacy double-`0x8100` QinQ; callers requiring strict S-TAG outer / C-TAG inner policy can inspect `vlan_tpid[0]` and `vlan_tpid[1]`.
- **ARP (RFC 826, IPv4-over-Ethernet):**
  - Strict validation of `htype=1`, `ptype=0x0800`, `hlen=6`, `plen=4`, and `oper` (`1` = request, `2` = reply), tolerating trailing Ethernet L2 padding beyond byte 28.
- **IPv4 (RFC 791, RFC 2474 DSCP, RFC 3168 ECN):**
  - Strict `version == 4`, `IHL >= 5` (`header_len` in `20..=60`), `total_len >= IHL * 4`, `total_len <= buf.len`, RFC 791 Ping-of-Death guard including header (`frag_offset * 8 + total_len <= 65535`; downstream reassemblers must still re-check with fragment 0's header length), and RFC 791 §3.2 non-final fragment alignment (`MF=1 ==> payload_len % 8 == 0`).
  - Header checksum computation (`ipv4_compute_checksum`), verification (`ipv4_verify_checksum`), and header/packet builders with 4-byte-aligned IPv4 options up to 40 bytes.
- **IPv6 Fixed Header & Bounded Extension-Header Walker (RFC 8200):**
  - Fixed 40-byte header parser/builder (`version == 6`, 20-bit `flow_label`, `40 + payload_len <= buf.len`).
  - Safe bounded extension-header walker (`ipv6_walk_extensions`) walking Hop-by-Hop (`0`, enforced at index 0 only per RFC 8200 §4.1), Routing (`43`, exposing `has_routing`, `routing_count`, and preserving the first active `routing_type` / `routing_segments_left > 0` so a trailing Routing header cannot mask an active RH0 or RFC 8200 §8.1 final-destination pseudo-header condition), Fragment (`44`, rejecting nested Fragment headers, non-final fragments not divisible by 8 bytes, and full reassembled Payload Length overflow `frag_offset * 8 + hdr.payload_len > 65543`, and stopping immediately on non-initial fragments `frag_offset > 0`), and Destination Options (`60`), with statically proved termination (`<= 16` headers) and zero OOB.
  - Other extension/security headers (such as AH `51`, ESP `50`, Mobility `135`, HIP `139`, Shim6 `140`) stop the walk and are reported in `upper_protocol`; option TLVs inside Hop-by-Hop and Destination Options are not parsed.
- **TCP (RFC 9293):**
  - Strict `data_offset >= 5` (`header_len` in `20..=60`, `<= buf.len`), options slice metadata plus bounded RFC 9293 §3.1 TLV framing validator (`tcp_validate_options`, rejecting `len < 2` infinite-loop options and truncated TLVs; per-option semantic lengths are left to higher-level TCP stacks), flags + reserved bits, IPv4 (`<= 65515` bytes) & IPv6 pseudo-header checksums, and builders (which validate options before serializing).
- **UDP (RFC 768 & RFC 8200 §8.1):**
  - Strict `length >= 8` and `length <= buf.len` (and `<= 65515` over IPv4), checksum computation encoding `0x0000` as `0xffff`, IPv4 optional zero-checksum acceptance (RFC 768; callers requiring checksummed UDP/IPv4 should additionally check `hdr.checksum != 0`), mandatory IPv6 zero-checksum rejection (`ERR_BAD_CHECKSUM`, RFC 8200 §8.1), and builders.
- **ICMPv4 (RFC 792) & ICMPv6 (RFC 4443):**
  - Common 8-byte header parser with Echo `(id, seq)` helpers, ICMPv4 direct checksum (rejecting forged all-zero checksums), ICMPv6 IPv6-pseudo-header checksum, and builders.

## C ABI Status Codes, Builder Semantics & `--checked-exports`

Every `rhn_*` function returning `int32_t` uses a uniform status convention:

| Code | Constant | Meaning |
| ---: | --- | --- |
| `0` | `ERR_OK` | Operation succeeded (and checksum verified where applicable). |
| `-1` | `ERR_INVALID_ARG` | Invalid argument, slice length exceeding limit (`MAX_PACKET_SIZE = 16 MiB`, `MAX_CHECKSUM_SIZE = 256 MiB`, IPv4 transport `65515` B), invalid header builder field, or corrupted `InetChecksumState.has_odd > 1`. |
| `-2` | `ERR_TRUNCATED` | Input buffer shorter than required header, VLAN tag, `total_len`, `payload_len`, extension header, or option TLV. |
| `-3` | `ERR_MALFORMED` | Protocol invariant violation (`version`, `IHL < 5`, `total_len < IHL*4`, `data_offset < 5`, UDP `length < 8`, Ping-of-Death fragment offset, unaligned non-final fragment, late Hop-by-Hop, nested Fragment, TCP option `len < 2`, etc.). |
| `-4` | `ERR_BAD_CHECKSUM` | Checksum verification failed (or zero UDP checksum over IPv6). |
| `-5` | `ERR_BUF_TOO_SMALL` | Caller-provided destination buffer is too small for the serialized header or packet. |
| `-6` | `ERR_TOO_MANY_HEADERS` | More than 2 stacked VLAN tags or more than 16 IPv6 extension headers. |

Error-path and builder contracts:
- All parsers zero-initialize their output struct on error; all builders and checksum compute helpers zero `out_len` / `out_csum` / `out_sum` on error and verify full `dst` capacity before writing any bytes to `dst`. `rhn_inet_checksum_update` leaves `InetChecksumState` unmodified when returning `ERR_INVALID_ARG`.
- Builders derive wire-framing fields (`version`, `ihl`, `total_len`, `data_offset`, `length`, `checksum`, and IPv6 `payload_len` in `ipv6_build`) from the supplied options/payload slices rather than copying caller-supplied values of those derived fields.
- Input header structs use `out Struct` (`Struct*` in C) so Rhenium safe code reads them by reference without `unsafe` raw pointer dereferencing; builders do not mutate the input header struct.
- Every `export c` symbol ships with a `<sym>_checked` boundary wrapper validating non-null pointers, alignment, size overflow, and writable-output non-overlap. When a `_checked` wrapper returns a non-`RHENIUM_CHECKED_OK` status, the kernel is not invoked and output parameters are left unmodified. Read-only input slices (`src_ip`, `dst_ip`, `options`, `payload`, packet slices) may safely alias each other (for example, loopback `127.0.0.1 -> 127.0.0.1` or `::1 -> ::1`, or pointers into the same received packet buffer).

## Build, Certify & Test

```bash
make lib   RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option.
